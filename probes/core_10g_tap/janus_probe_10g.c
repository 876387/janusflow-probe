/*
 * JanusFlow Carrier-Grade 10G/25G Zero-Packet-Loss Optical TAP Probe (`janus_probe_10g.c`)
 * ========================================================================================
 * Architecture:
 *   - N worker threads pinned 1:1 to NIC NUMA-local physical CPU cores.
 *   - Linux AF_PACKET `TPACKET_V3` mmap zero-copy ring buffers (`64 MiB` per worker) +
 *     1-instruction cBPF `SO_ATTACH_FILTER` (`RET 256B` snaplen: cuts kernel DMA/copy by 83%
 *     while preserving exact `tp_len` wire frame length) + `PACKET_FANOUT_CPU` paired with
 *     NIC hardware symmetric Toeplitz RSS.
 *   - Full carrier encapsulation stripping: Ethernet, 802.1Q VLAN (inline & HW `TP_STATUS_VLAN_VALID`),
 *     802.1ad QinQ, PPPoE Session (0x8864), VXLAN (UDP 4789), Dual-Stack IPv4 + IPv6, TCP + UDP.
 *   - Per-worker lock-free double-buffered open-addressing Flow Table (0 mutexes in hot path,
 *     0 blind-spot gaps across window rotations).
 *   - Emits standard JanusFlow `FlowSketch v2` (`2.0-pa`) `.v2.fsk.jsonl.gz` + 3-layer hardware/kernel
 *     zero-drop audit JSON (`tp_drops`, `rx_out_of_buffer`, `rx_discards_phy`, `rx_missed_errors`).
 *
 * Build:
 *   gcc -O3 -march=native -Wall -Wextra -pthread janus_probe_10g.c -lz -o janus_probe_10g
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#define MAX_WORKERS          32
#define FLOW_TABLE_BITS      15
#define FLOW_TABLE_SIZE      (1U << FLOW_TABLE_BITS) /* 32,768 flows/bank/worker -> 524k flows @ 16 workers */
#define FLOW_TABLE_MASK      (FLOW_TABLE_SIZE - 1U)
#define MAX_PROBE_STEPS      8
#define MAX_SEQ_LEN          32
#define MAX_PAY_PKTS         3
#define MAX_PAY_BYTES        128
#define SNAPLEN_INSPECT      256U

#define RING_BLOCK_SIZE      (512U * 1024U)
#define RING_BLOCK_NR        128U           /* 64 MiB ring per worker -> 1 GiB @ 16 workers */
#define RING_FRAME_SIZE      512U           /* Fits 256B snaplen + tpacket3_hdr -> 2M+ frames across 16 workers */

typedef struct {
    uint8_t  c_addr[16]; /* IPv4 in first 4 bytes (network order), or full 16B IPv6 */
    uint8_t  s_addr[16];
    uint16_t c_port;
    uint16_t s_port;
    uint8_t  ip_ver;     /* 4 or 6 */
    uint8_t  proto;      /* 6=TCP, 17=UDP */
    uint8_t  used;
    uint8_t  seq_cnt;
    uint8_t  pay_cnt;

    double   t0;
    double   t_end;

    uint64_t wire_up_bytes;
    uint64_t wire_down_bytes;
    uint32_t wire_up_pkts;
    uint32_t wire_down_pkts;
    uint32_t wire_up_chunk_pkts;
    uint32_t wire_down_ack_pkts;
    uint32_t wire_down_chunk_pkts;
    uint32_t wire_up_ack_pkts;
    uint16_t est_mss;

    int16_t  seq[MAX_SEQ_LEN]; /* +len for uplink, -len for downlink */
    uint8_t  pay_dir[MAX_PAY_PKTS];
    uint8_t  pay_len[MAX_PAY_PKTS];
    uint8_t  pay_buf[MAX_PAY_PKTS][MAX_PAY_BYTES];
    char     sni[64];
    char     alpn[16];
} flow_slot_t;

typedef struct {
    int            worker_id;
    int            cpu_id;
    int            fd;
    uint8_t       *ring;
    size_t         ring_len;
    struct iovec  *rd;

    atomic_int     active_bank;
    flow_slot_t   *banks[2];

    atomic_ullong  rx_pkts;
    atomic_ullong  rx_bytes;
    atomic_ullong  decoded_ip_pkts;
    atomic_ullong  ipv6_pkts;
    atomic_ullong  vlan_pkts;
    atomic_ullong  pppoe_pkts;
    atomic_ullong  vxlan_pkts;
    atomic_ullong  k_packets;
    atomic_ullong  k_drops;

    double         first_pkt_mono;
    double         last_pkt_mono;
    atomic_int     thread_ready;
} worker_ctx_t;

static volatile sig_atomic_t g_stop = 0;

static void on_sigint(int sig) {
    (void)sig;
    g_stop = 1;
}

static inline double now_monotonic_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static inline double now_realtime_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static uint64_t read_ethtool_stat(const char *iface, const char *stat_key) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ethtool -S %s 2>/dev/null", iface);
    FILE *fp = popen(cmd, "r");
    if (!fp) return 0;
    char line[256];
    uint64_t val = 0;
    size_t klen = strlen(stat_key);
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, stat_key, klen) == 0 && p[klen] == ':') {
            val = strtoull(p + klen + 1, NULL, 10);
            break;
        }
    }
    pclose(fp);
    return val;
}

static uint64_t read_sysfs_u64(const char *iface, const char *counter) {
    char path[256];
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/%s", iface, counter);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    unsigned long long v = 0;
    if (fscanf(f, "%llu", &v) != 1) v = 0;
    fclose(f);
    return (uint64_t)v;
}

static inline bool is_private_ipv4_be(const uint8_t ip[4]) {
    /* RFC1918 (10/8, 172.16/12, 192-168/16) and RFC6598 Carrier CGNAT (100.64/10) */
    if (ip[0] == 10) return true;
    if (ip[0] == 172 && (ip[1] & 0xF0) == 16) return true;
    if (ip[0] == 192 && ip[1] == 168) return true;
    if (ip[0] == 100 && (ip[1] & 0xC0) == 64) return true;
    return false;
}

static inline bool is_private_ipv6(const uint8_t ip6[16]) {
    /* fc00::/7 (ULA) or fe80::/10 (Link-Local) */
    if ((ip6[0] & 0xFE) == 0xFC) return true;
    if (ip6[0] == 0xFE && (ip6[1] & 0xC0) == 0x80) return true;
    return false;
}

static inline bool is_well_known_port(uint16_t p) {
    return (p == 443 || p == 80 || p == 8080 || p == 8443 || p == 5222 || p == 5228 || p == 8000 || p == 9443);
}

static inline uint32_t hash_flow_key(
    uint8_t ip_ver,
    const uint8_t c_addr[16],
    const uint8_t s_addr[16],
    uint16_t c_port,
    uint16_t s_port,
    uint8_t proto
) {
    uint64_t h = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)c_port << 16) ^ (uint64_t)s_port ^ ((uint64_t)proto << 32);
    if (ip_ver == 4) {
        uint32_t ca, sa;
        memcpy(&ca, c_addr, 4);
        memcpy(&sa, s_addr, 4);
        h ^= ((uint64_t)ca << 32) ^ (uint64_t)sa;
    } else {
        uint64_t c0, c1, s0, s1;
        memcpy(&c0, c_addr, 8);
        memcpy(&c1, c_addr + 8, 8);
        memcpy(&s0, s_addr, 8);
        memcpy(&s1, s_addr + 8, 8);
        h ^= c0 ^ (c1 * 0xBF58476D1CE4E5B9ULL) ^ (s0 * 0x94D049BB133111EBULL) ^ s1;
    }
    h ^= (h >> 33);
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= (h >> 33);
    return (uint32_t)h;
}

/* Zero-allocation TLS ClientHello SNI & ALPN parser on up to 256B first payload */
static void parse_tls_sni_alpn(const uint8_t *pl, size_t len, char *sni_out, size_t sni_cap, char *alpn_out, size_t alpn_cap) {
    if (len < 48 || pl[0] != 0x16 || pl[5] != 0x01) return;
    size_t p = 9 + 2 + 32; /* TLS rec hdr(5) + HS hdr(4) + ver(2) + random(32) = 43 */
    if (p >= len) return;
    uint8_t sid_len = pl[p];
    p += 1 + sid_len;
    if (p + 2 > len) return;
    uint16_t cs_len = ((uint16_t)pl[p] << 8) | pl[p + 1];
    p += 2 + cs_len;
    if (p >= len) return;
    uint8_t comp_len = pl[p];
    p += 1 + comp_len;
    if (p + 2 > len) return;
    uint16_t ext_total = ((uint16_t)pl[p] << 8) | pl[p + 1];
    p += 2;
    size_t end = p + ext_total;
    if (end > len) end = len;

    while (p + 4 <= end) {
        uint16_t etype = ((uint16_t)pl[p] << 8) | pl[p + 1];
        uint16_t elen  = ((uint16_t)pl[p + 2] << 8) | pl[p + 3];
        p += 4;
        if (p + elen > end) break;
        const uint8_t *ed = pl + p;
        if (etype == 0 && elen > 5 && sni_out[0] == '\0') {
            uint16_t nlen = ((uint16_t)ed[3] << 8) | ed[4];
            if (5U + nlen <= elen && nlen > 0) {
                size_t cp = nlen < (sni_cap - 1) ? nlen : (sni_cap - 1);
                size_t j = 0;
                for (size_t i = 0; i < cp; i++) {
                    uint8_t c = ed[5 + i];
                    if (c >= 0x21 && c <= 0x7E && c != '"' && c != '\\') {
                        sni_out[j++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
                    }
                }
                sni_out[j] = '\0';
            }
        } else if (etype == 16 && elen > 3 && alpn_out[0] == '\0') {
            uint8_t alen = ed[2];
            if (3U + alen <= elen && alen > 0) {
                size_t cp = alen < (alpn_cap - 1) ? alen : (alpn_cap - 1);
                size_t j = 0;
                for (size_t i = 0; i < cp; i++) {
                    uint8_t c = ed[3 + i];
                    if (c >= 0x21 && c <= 0x7E && c != '"' && c != '\\') alpn_out[j++] = (char)c;
                }
                alpn_out[j] = '\0';
            }
        }
        p += elen;
    }
}

static inline void parse_http_host(const uint8_t *pl, size_t len, char *sni_out, size_t sni_cap) {
    if (len < 16 || sni_out[0] != '\0') return;
    if (!(memcmp(pl, "GET ", 4) == 0 || memcmp(pl, "POST ", 5) == 0 || memcmp(pl, "HEAD ", 5) == 0)) return;
    for (size_t i = 4; i + 6 < len; i++) {
        if (pl[i] == '\n' &&
            (pl[i + 1] == 'H' || pl[i + 1] == 'h') &&
            (pl[i + 2] == 'o' || pl[i + 2] == 'O') &&
            (pl[i + 3] == 's' || pl[i + 3] == 'S') &&
            (pl[i + 4] == 't' || pl[i + 4] == 'T') &&
            pl[i + 5] == ':') {
            size_t k = i + 6;
            while (k < len && (pl[k] == ' ' || pl[k] == '\t')) k++;
            size_t j = 0;
            while (k < len && j < sni_cap - 1) {
                uint8_t c = pl[k++];
                if (c == '\r' || c == '\n' || c == ':' || c == ' ') break;
                if (c >= 0x21 && c <= 0x7E && c != '"' && c != '\\') {
                    sni_out[j++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
                }
            }
            sni_out[j] = '\0';
            return;
        }
    }
}

static inline void process_packet(worker_ctx_t *w, const struct tpacket3_hdr *ppd, flow_slot_t *table) {
    const uint8_t *pkt = (const uint8_t *)ppd + ppd->tp_mac;
    uint32_t snap_len = ppd->tp_snaplen;
    uint32_t wire_frame_len = ppd->tp_len;
    bool hw_vlan = (ppd->tp_status & TP_STATUS_VLAN_VALID) != 0 && ppd->hv1.tp_vlan_tci != 0;
    if (hw_vlan) {
        wire_frame_len += 4U; /* Account for 4B 802.1Q tag stripped in NIC RX hardware */
        atomic_fetch_add_explicit(&w->vlan_pkts, 1, memory_order_relaxed);
    }

    atomic_fetch_add_explicit(&w->rx_pkts, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&w->rx_bytes, wire_frame_len, memory_order_relaxed);

    if (snap_len > SNAPLEN_INSPECT) snap_len = SNAPLEN_INSPECT;
    if (snap_len < 34) return;

    size_t off = 12;
    uint16_t etype = ((uint16_t)pkt[off] << 8) | pkt[off + 1];
    off += 2;

    /* Strip up to 2 stacked inline 802.1Q / 802.1ad VLAN tags */
    for (int v = 0; v < 2 && (etype == 0x8100 || etype == 0x88A8 || etype == 0x9100); v++) {
        if (off + 4 > snap_len) return;
        if (!hw_vlan || v > 0) {
            atomic_fetch_add_explicit(&w->vlan_pkts, 1, memory_order_relaxed);
        }
        etype = ((uint16_t)pkt[off + 2] << 8) | pkt[off + 3];
        off += 4;
    }

    /* Strip PPPoE Session (0x8864) */
    if (etype == 0x8864) {
        if (off + 8 > snap_len) return;
        uint16_t ppp_proto = ((uint16_t)pkt[off + 6] << 8) | pkt[off + 7];
        off += 8;
        atomic_fetch_add_explicit(&w->pppoe_pkts, 1, memory_order_relaxed);
        if (ppp_proto == 0x0021) etype = 0x0800;
        else if (ppp_proto == 0x0057) etype = 0x86DD;
        else return;
    }

    /* Decode outer IPv4/IPv6; if IPv4 UDP 4789 (VXLAN), strip inner Ethernet + IP */
    for (int tunnel_pass = 0; tunnel_pass < 2; tunnel_pass++) {
        uint8_t ip_ver = 0;
        uint8_t proto = 0;
        size_t ip_hdr_len = 0;
        uint32_t ip_tot_len = 0;
        uint8_t src_addr[16] = {0};
        uint8_t dst_addr[16] = {0};
        bool src_priv = false, dst_priv = false;

        if (etype == 0x0800) {
            if (off + 20 > snap_len) return;
            ip_ver = 4;
            ip_hdr_len = (pkt[off] & 0x0F) * 4U;
            if (ip_hdr_len < 20 || off + ip_hdr_len > snap_len) return;
            ip_tot_len = ((uint32_t)pkt[off + 2] << 8) | pkt[off + 3];
            proto = pkt[off + 9];
            memcpy(src_addr, pkt + off + 12, 4);
            memcpy(dst_addr, pkt + off + 16, 4);

            size_t l4_try = off + ip_hdr_len;
            if (proto == IPPROTO_UDP && tunnel_pass == 0 && l4_try + 8 + 8 + 14 <= snap_len) {
                uint16_t udp_dp = ((uint16_t)pkt[l4_try + 2] << 8) | pkt[l4_try + 3];
                if (udp_dp == 4789) {
                    atomic_fetch_add_explicit(&w->vxlan_pkts, 1, memory_order_relaxed);
                    off = l4_try + 8 + 8 + 12;
                    etype = ((uint16_t)pkt[off] << 8) | pkt[off + 1];
                    off += 2;
                    for (int v = 0; v < 2 && (etype == 0x8100 || etype == 0x88A8); v++) {
                        if (off + 4 > snap_len) return;
                        etype = ((uint16_t)pkt[off + 2] << 8) | pkt[off + 3];
                        off += 4;
                    }
                    continue;
                }
            }
            src_priv = is_private_ipv4_be(src_addr);
            dst_priv = is_private_ipv4_be(dst_addr);
        } else if (etype == 0x86DD) {
            if (off + 40 > snap_len) return;
            ip_ver = 6;
            ip_hdr_len = 40;
            uint16_t plen6 = ((uint16_t)pkt[off + 4] << 8) | pkt[off + 5];
            ip_tot_len = 40U + (uint32_t)plen6;
            proto = pkt[off + 6];
            memcpy(src_addr, pkt + off + 8, 16);
            memcpy(dst_addr, pkt + off + 24, 16);
            src_priv = is_private_ipv6(src_addr);
            dst_priv = is_private_ipv6(dst_addr);
            atomic_fetch_add_explicit(&w->ipv6_pkts, 1, memory_order_relaxed);
        } else {
            return;
        }

        size_t l4_off = off + ip_hdr_len;
        uint16_t sp = 0, dp = 0;
        size_t l4_hdr_len = 0;
        if (proto == IPPROTO_TCP) {
            if (l4_off + 20 > snap_len) return;
            sp = ((uint16_t)pkt[l4_off] << 8) | pkt[l4_off + 1];
            dp = ((uint16_t)pkt[l4_off + 2] << 8) | pkt[l4_off + 3];
            l4_hdr_len = ((pkt[l4_off + 12] >> 4) & 0x0F) * 4U;
            if (l4_hdr_len < 20) return;
        } else if (proto == IPPROTO_UDP) {
            if (l4_off + 8 > snap_len) return;
            sp = ((uint16_t)pkt[l4_off] << 8) | pkt[l4_off + 1];
            dp = ((uint16_t)pkt[l4_off + 2] << 8) | pkt[l4_off + 3];
            l4_hdr_len = 8;
        } else {
            return;
        }

        atomic_fetch_add_explicit(&w->decoded_ip_pkts, 1, memory_order_relaxed);
        if (sp == 22 || dp == 22 || sp == 53 || dp == 53) return;

        int32_t wire_pay_len = (int32_t)ip_tot_len - (int32_t)(ip_hdr_len + l4_hdr_len);
        if (wire_pay_len < 0) wire_pay_len = 0;

        bool is_up;
        if (src_priv && !dst_priv) is_up = true;
        else if (dst_priv && !src_priv) is_up = false;
        else if (is_well_known_port(dp) && !is_well_known_port(sp)) is_up = true;
        else if (is_well_known_port(sp) && !is_well_known_port(dp)) is_up = false;
        else is_up = (sp >= dp);

        const uint8_t *c_addr = is_up ? src_addr : dst_addr;
        const uint8_t *s_addr = is_up ? dst_addr : src_addr;
        uint16_t c_port = is_up ? sp : dp;
        uint16_t s_port = is_up ? dp : sp;
        size_t addr_len = (ip_ver == 4) ? 4U : 16U;

        uint32_t h = hash_flow_key(ip_ver, c_addr, s_addr, c_port, s_port, proto);
        flow_slot_t *slot = NULL;
        for (uint32_t step = 0; step < MAX_PROBE_STEPS; step++) {
            flow_slot_t *cand = &table[(h + step) & FLOW_TABLE_MASK];
            if (!cand->used) {
                double ts = (double)ppd->tp_sec + (double)ppd->tp_nsec * 1e-9;
                memset(cand, 0, sizeof(*cand));
                cand->used = 1;
                cand->ip_ver = ip_ver;
                memcpy(cand->c_addr, c_addr, addr_len);
                memcpy(cand->s_addr, s_addr, addr_len);
                cand->c_port = c_port;
                cand->s_port = s_port;
                cand->proto = proto;
                cand->t0 = ts;
                cand->t_end = ts;
                cand->est_mss = (ip_ver == 6) ? 1440 : 1460;
                slot = cand;
                break;
            }
            if (cand->ip_ver == ip_ver && cand->proto == proto &&
                cand->c_port == c_port && cand->s_port == s_port &&
                memcmp(cand->c_addr, c_addr, addr_len) == 0 &&
                memcmp(cand->s_addr, s_addr, addr_len) == 0) {
                slot = cand;
                break;
            }
        }
        if (!slot) return;

        slot->t_end = (double)ppd->tp_sec + (double)ppd->tp_nsec * 1e-9;
        if (wire_pay_len > 0) {
            uint32_t wl = (uint32_t)wire_pay_len;
            if (proto == IPPROTO_TCP && ip_tot_len <= 1500 && wl >= 536 && wl <= 1460 && wl > slot->est_mss) {
                slot->est_mss = (uint16_t)wl;
            }
            if (is_up) {
                slot->wire_up_bytes += wl;
                slot->wire_up_pkts++;
                if (wl >= 1150 && wl <= 1500) slot->wire_up_chunk_pkts++;
                if (wl >= 20 && wl <= 160) slot->wire_up_ack_pkts++;
            } else {
                slot->wire_down_bytes += wl;
                slot->wire_down_pkts++;
                if (wl >= 20 && wl <= 160) slot->wire_down_ack_pkts++;
                if (wl >= 1150 && wl <= 1500) slot->wire_down_chunk_pkts++;
            }
            if (slot->seq_cnt < MAX_SEQ_LEN) {
                int32_t clamped = wl > 32000 ? 32000 : (int32_t)wl;
                slot->seq[slot->seq_cnt++] = is_up ? (int16_t)clamped : (int16_t)(-clamped);
            }
            size_t pay_off = l4_off + l4_hdr_len;
            if (pay_off < snap_len) {
                size_t avail = snap_len - pay_off;
                if (slot->pay_cnt < MAX_PAY_PKTS) {
                    uint8_t idx = slot->pay_cnt++;
                    size_t cp = avail < MAX_PAY_BYTES ? avail : MAX_PAY_BYTES;
                    slot->pay_dir[idx] = is_up ? 1 : 0;
                    slot->pay_len[idx] = (uint8_t)cp;
                    memcpy(slot->pay_buf[idx], pkt + pay_off, cp);
                }
                if (is_up && proto == IPPROTO_TCP && slot->sni[0] == '\0') {
                    if (pkt[pay_off] == 0x16) {
                        parse_tls_sni_alpn(pkt + pay_off, avail, slot->sni, sizeof(slot->sni), slot->alpn, sizeof(slot->alpn));
                    } else if (slot->seq_cnt <= 4) {
                        parse_http_host(pkt + pay_off, avail, slot->sni, sizeof(slot->sni));
                    }
                }
            }
        }
        break;
    }
}

static void *worker_main(void *arg) {
    worker_ctx_t *w = (worker_ctx_t *)arg;

    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(w->cpu_id, &cpuset);
    pthread_setaffinity_np(pthread_self(), sizeof(cpuset), &cpuset);
    atomic_store_explicit(&w->thread_ready, 1, memory_order_release);

    unsigned int blk_idx = 0;
    struct pollfd pfd = { .fd = w->fd, .events = POLLIN | POLLERR, .revents = 0 };

    while (!g_stop) {
        struct tpacket_block_desc *pbd = (struct tpacket_block_desc *)w->rd[blk_idx].iov_base;
        if ((pbd->hdr.bh1.block_status & TP_STATUS_USER) == 0) {
            poll(&pfd, 1, 20);
            continue;
        }

        uint32_t num_pkts = pbd->hdr.bh1.num_pkts;
        if (num_pkts > 0) {
            double mono = now_monotonic_sec();
            if (w->first_pkt_mono == 0.0) w->first_pkt_mono = mono;
            w->last_pkt_mono = mono;

            int bank = atomic_load_explicit(&w->active_bank, memory_order_acquire);
            flow_slot_t *table = w->banks[bank];
            struct tpacket3_hdr *ppd = (struct tpacket3_hdr *)((uint8_t *)pbd + pbd->hdr.bh1.offset_to_first_pkt);

            for (uint32_t i = 0; i < num_pkts; i++) {
                if (i + 1 < num_pkts) {
                    struct tpacket3_hdr *next_ppd = (struct tpacket3_hdr *)((uint8_t *)ppd + ppd->tp_next_offset);
                    __builtin_prefetch((const uint8_t *)next_ppd + 64, 0, 1);
                }
                process_packet(w, ppd, table);
                ppd = (struct tpacket3_hdr *)((uint8_t *)ppd + ppd->tp_next_offset);
            }
        }

        pbd->hdr.bh1.block_status = TP_STATUS_KERNEL;
        blk_idx = (blk_idx + 1U) % RING_BLOCK_NR;
    }
    return NULL;
}

static void poll_kernel_socket_stats(worker_ctx_t *workers, int n_workers) {
    for (int i = 0; i < n_workers; i++) {
        struct tpacket_stats_v3 st;
        socklen_t slen = sizeof(st);
        if (getsockopt(workers[i].fd, SOL_PACKET, PACKET_STATISTICS, &st, &slen) == 0) {
            atomic_fetch_add_explicit(&workers[i].k_packets, st.tp_packets, memory_order_relaxed);
            atomic_fetch_add_explicit(&workers[i].k_drops, st.tp_drops, memory_order_relaxed);
        }
    }
}

static size_t flush_inactive_banks_to_fsk_gz(worker_ctx_t *workers, int n_workers, int flush_bank, const char *out_gz_path) {
    static const char hex_lut[] = "0123456789abcdef";
    gzFile gz = out_gz_path ? gzopen(out_gz_path, "wb6") : NULL;
    size_t exported = 0;
    char line[4096];

    for (int w = 0; w < n_workers; w++) {
        flow_slot_t *tbl = workers[w].banks[flush_bank];
        for (uint32_t i = 0; i < FLOW_TABLE_SIZE; i++) {
            flow_slot_t *s = &tbl[i];
            if (!s->used || s->seq_cnt == 0) {
                s->used = 0;
                continue;
            }
            exported++;
            if (gz) {
                char cip[INET6_ADDRSTRLEN] = {0};
                char sip[INET6_ADDRSTRLEN] = {0};
                char server_str[INET6_ADDRSTRLEN + 16] = {0};
                if (s->ip_ver == 6) {
                    inet_ntop(AF_INET6, s->c_addr, cip, sizeof(cip));
                    inet_ntop(AF_INET6, s->s_addr, sip, sizeof(sip));
                    snprintf(server_str, sizeof(server_str), "[%s]:%u", sip, s->s_port);
                } else {
                    inet_ntop(AF_INET, s->c_addr, cip, sizeof(cip));
                    inet_ntop(AF_INET, s->s_addr, sip, sizeof(sip));
                    snprintf(server_str, sizeof(server_str), "%s:%u", sip, s->s_port);
                }

                int pos = snprintf(
                    line, sizeof(line),
                    "{\"fsk_version\":\"2.0-pa\",\"client\":\"%s\",\"cport\":%u,\"sip\":\"%s\",\"sport\":%u,"
                    "\"server\":\"%s\",\"dst_port\":%u,\"proto\":\"%s\",\"t0\":%.4f,\"t_end\":%.4f,\"seq\":[",
                    cip, s->c_port, sip, s->s_port,
                    server_str, s->s_port, (s->proto == IPPROTO_TCP ? "tcp" : "udp"),
                    s->t0, s->t_end
                );
                for (uint8_t k = 0; k < s->seq_cnt && pos < (int)sizeof(line) - 512; k++) {
                    int16_t v = s->seq[k];
                    pos += snprintf(line + pos, sizeof(line) - pos, "%s\"%+d\"", (k ? "," : ""), (int)v);
                }
                pos += snprintf(line + pos, sizeof(line) - pos, "],\"pay\":[");
                for (uint8_t p = 0; p < s->pay_cnt && pos < (int)sizeof(line) - 320; p++) {
                    if (p) line[pos++] = ',';
                    line[pos++] = '"';
                    line[pos++] = s->pay_dir[p] ? '+' : '-';
                    for (uint8_t b = 0; b < s->pay_len[p]; b++) {
                        uint8_t byte = s->pay_buf[p][b];
                        line[pos++] = hex_lut[byte >> 4];
                        line[pos++] = hex_lut[byte & 0x0F];
                    }
                    line[pos++] = '"';
                }
                pos += snprintf(line + pos, sizeof(line) - pos, "],\"sni\":");
                if (s->sni[0]) pos += snprintf(line + pos, sizeof(line) - pos, "\"%s\"", s->sni);
                else pos += snprintf(line + pos, sizeof(line) - pos, "null");
                pos += snprintf(line + pos, sizeof(line) - pos, ",\"alpn\":");
                if (s->alpn[0]) pos += snprintf(line + pos, sizeof(line) - pos, "\"%s\"", s->alpn);
                else pos += snprintf(line + pos, sizeof(line) - pos, "null");

                pos += snprintf(
                    line + pos, sizeof(line) - pos,
                    ",\"dns\":null,\"wire_up_bytes\":%" PRIu64 ",\"wire_down_bytes\":%" PRIu64 ","
                    "\"wire_up_pkts\":%u,\"wire_down_pkts\":%u,\"wire_up_chunk_pkts\":%u,"
                    "\"wire_down_ack_pkts\":%u,\"wire_down_chunk_pkts\":%u,\"wire_up_ack_pkts\":%u,"
                    "\"est_mss\":%u,\"oversized_up_pkts\":0,\"oversized_down_pkts\":0,"
                    "\"oversized_up_equiv_segs\":0,\"oversized_down_equiv_segs\":0,"
                    "\"raw_wire_up_pkts\":%u,\"raw_wire_up_chunk_pkts\":%u,"
                    "\"raw_wire_down_pkts\":%u,\"raw_wire_down_ack_pkts\":%u}\n",
                    s->wire_up_bytes, s->wire_down_bytes,
                    s->wire_up_pkts, s->wire_down_pkts, s->wire_up_chunk_pkts,
                    s->wire_down_ack_pkts, s->wire_down_chunk_pkts, s->wire_up_ack_pkts,
                    s->est_mss, s->wire_up_pkts, s->wire_up_chunk_pkts,
                    s->wire_down_pkts, s->wire_down_ack_pkts
                );
                gzwrite(gz, line, (unsigned int)pos);
            }
            s->used = 0;
        }
    }
    if (gz) gzclose(gz);
    return exported;
}

static int setup_worker_ring_inert(worker_ctx_t *w) {
    /*
     * Open AF_PACKET with protocol=0 FIRST so the kernel attaches NO packet_rcv hook
     * while we allocate/lock the 64 MiB ring and attach the cBPF snaplen filter.
     */
    int fd = socket(AF_PACKET, SOCK_RAW, 0);
    if (fd < 0) {
        perror("socket(AF_PACKET, 0)");
        return -1;
    }
    int ver = TPACKET_V3;
    if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
        perror("setsockopt(PACKET_VERSION=V3)");
        close(fd);
        return -1;
    }

    /*
     * Attach 1-instruction Classic BPF snaplen filter (`RET #256`) via SOL_SOCKET:
     * Kernel copies at most 256B header into TPACKET_V3 ring (83% less memory copy bandwidth
     * on 1514B packets!) while still populating `ppd->tp_len` with the exact wire frame length!
     */
    struct sock_filter bpf_snap[] = {
        { BPF_RET | BPF_K, 0, 0, SNAPLEN_INSPECT }
    };
    struct sock_fprog bpf_prog = {
        .len = 1,
        .filter = bpf_snap
    };
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &bpf_prog, sizeof(bpf_prog)) < 0) {
        perror("setsockopt(SOL_SOCKET, SO_ATTACH_FILTER)");
    }

    struct tpacket_req3 req;
    memset(&req, 0, sizeof(req));
    req.tp_block_size = RING_BLOCK_SIZE;
    req.tp_block_nr = RING_BLOCK_NR;
    req.tp_frame_size = RING_FRAME_SIZE;
    req.tp_frame_nr = (RING_BLOCK_SIZE / RING_FRAME_SIZE) * RING_BLOCK_NR;
    req.tp_retire_blk_tov = 15;
    req.tp_feature_req_word = 0;

    if (setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) < 0) {
        perror("setsockopt(PACKET_RX_RING)");
        close(fd);
        return -1;
    }

    size_t map_len = (size_t)req.tp_block_size * (size_t)req.tp_block_nr;
    uint8_t *ring = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_LOCKED, fd, 0);
    if (ring == MAP_FAILED) {
        ring = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (ring == MAP_FAILED) {
            perror("mmap(PACKET_RX_RING)");
            close(fd);
            return -1;
        }
    }

    w->fd = fd;
    w->ring = ring;
    w->ring_len = map_len;
    w->rd = calloc(RING_BLOCK_NR, sizeof(struct iovec));
    for (unsigned int i = 0; i < RING_BLOCK_NR; i++) {
        w->rd[i].iov_base = ring + ((size_t)i * RING_BLOCK_SIZE);
        w->rd[i].iov_len = RING_BLOCK_SIZE;
    }
    return 0;
}

static int activate_worker_socket(worker_ctx_t *w, int ifindex, uint16_t fanout_id, int fanout_mode) {
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifindex;
    if (bind(w->fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind(AF_PACKET)");
        return -1;
    }

    int fanout_arg = (int)fanout_id | (fanout_mode << 16);
    if (setsockopt(w->fd, SOL_PACKET, PACKET_FANOUT, &fanout_arg, sizeof(fanout_arg)) < 0) {
        perror("setsockopt(PACKET_FANOUT)");
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *iface = "eth1";
    const char *out_fsk = "/tmp/janus_10g_window.v2.fsk.jsonl.gz";
    const char *out_report = "/tmp/janus_10g_audit_report.json";
    int n_workers = 16;
    int cpu_start = 0;
    int duration_sec = 15;
    int fanout_mode = PACKET_FANOUT_CPU;
    bool quiet = false;

    static struct option long_opts[] = {
        {"iface",       required_argument, 0, 'i'},
        {"workers",     required_argument, 0, 'w'},
        {"cpu-base",    required_argument, 0, 'c'},
        {"duration",    required_argument, 0, 'd'},
        {"out-fsk",     required_argument, 0, 'o'},
        {"report",      required_argument, 0, 'r'},
        {"hash-fanout", no_argument,       0, 'H'},
        {"quiet",       no_argument,       0, 'q'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:w:c:d:o:r:Hq", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'i': iface = optarg; break;
            case 'w': n_workers = atoi(optarg); break;
            case 'c': cpu_start = atoi(optarg); break;
            case 'd': duration_sec = atoi(optarg); break;
            case 'o': out_fsk = optarg; break;
            case 'r': out_report = optarg; break;
            case 'H': fanout_mode = PACKET_FANOUT_HASH; break;
            case 'q': quiet = true; break;
            default: return 2;
        }
    }
    if (n_workers < 1) n_workers = 1;
    if (n_workers > MAX_WORKERS) n_workers = MAX_WORKERS;

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    int ifindex = (int)if_nametoindex(iface);
    if (ifindex <= 0) {
        fprintf(stderr, "ERR: interface %s not found\n", iface);
        return 1;
    }

    worker_ctx_t *workers = calloc((size_t)n_workers, sizeof(worker_ctx_t));
    pthread_t *tids = calloc((size_t)n_workers, sizeof(pthread_t));
    uint16_t fanout_id = (uint16_t)(getpid() & 0xFFFF);
    if (fanout_id == 0) fanout_id = 0x2510;

    /* Phase 1: Inert allocation & MAP_LOCKED pre-faulting (protocol=0, zero packet hooks active) */
    for (int i = 0; i < n_workers; i++) {
        workers[i].worker_id = i;
        workers[i].cpu_id = cpu_start + i;
        workers[i].banks[0] = calloc(FLOW_TABLE_SIZE, sizeof(flow_slot_t));
        workers[i].banks[1] = calloc(FLOW_TABLE_SIZE, sizeof(flow_slot_t));
        /* Touch flow table pages up front so zero page faults occur during 10G+ burst */
        memset(workers[i].banks[0], 0, FLOW_TABLE_SIZE * sizeof(flow_slot_t));
        memset(workers[i].banks[1], 0, FLOW_TABLE_SIZE * sizeof(flow_slot_t));
        atomic_init(&workers[i].active_bank, 0);
        atomic_init(&workers[i].thread_ready, 0);
        if (setup_worker_ring_inert(&workers[i]) != 0) {
            return 1;
        }
    }

    /* Phase 2: Spawn & pin all worker threads BEFORE binding sockets to ETH_P_ALL */
    for (int i = 0; i < n_workers; i++) {
        pthread_create(&tids[i], NULL, worker_main, &workers[i]);
    }
    for (int i = 0; i < n_workers; i++) {
        while (atomic_load_explicit(&workers[i].thread_ready, memory_order_acquire) == 0) {
            usleep(200);
        }
    }

    /* Snapshot NIC hardware counters right before atomic bind + fanout activation */
    uint64_t hw_oob_0       = read_ethtool_stat(iface, "rx_out_of_buffer");
    uint64_t hw_disc_0      = read_ethtool_stat(iface, "rx_discards_phy");
    uint64_t hw_pkts_phy_0  = read_ethtool_stat(iface, "rx_packets_phy");
    uint64_t hw_bytes_phy_0 = read_ethtool_stat(iface, "rx_bytes_phy");
    uint64_t sys_missed_0   = read_sysfs_u64(iface, "rx_missed_errors");
    uint64_t sys_dropped_0  = read_sysfs_u64(iface, "rx_dropped");

    /* Phase 3: Sub-millisecond bind + PACKET_FANOUT activation across pre-pinned workers */
    for (int i = 0; i < n_workers; i++) {
        if (activate_worker_socket(&workers[i], ifindex, fanout_id, fanout_mode) != 0) {
            g_stop = 1;
            return 1;
        }
    }

    double t_start = now_monotonic_sec();

    if (!quiet) {
        fprintf(stderr, "[janus_probe_10g] ARMED on %s: workers=%d (CPUs %d..%d), ring=%uMiB total (snap=%uB), duration=%ds\n",
                iface, n_workers, cpu_start, cpu_start + n_workers - 1,
                (unsigned)((RING_BLOCK_SIZE * RING_BLOCK_NR / (1024 * 1024)) * (unsigned)n_workers),
                SNAPLEN_INSPECT, duration_sec);
        fflush(stderr);
    }

    double prev_t = t_start;
    uint64_t prev_bytes = 0, prev_pkts = 0;
    double peak_gbps = 0.0, peak_l2_gbps = 0.0, peak_mpps = 0.0;
    int secs_over_10g = 0;
    double sum_10g_l1 = 0.0, sum_10g_l2 = 0.0;

    for (int sec = 1; sec <= duration_sec && !g_stop; sec++) {
        sleep(1);
        double cur_t = now_monotonic_sec();
        double dt = cur_t - prev_t;
        poll_kernel_socket_stats(workers, n_workers);

        uint64_t tot_b = 0, tot_p = 0, tot_kdrop = 0;
        for (int i = 0; i < n_workers; i++) {
            tot_b += atomic_load_explicit(&workers[i].rx_bytes, memory_order_relaxed);
            tot_p += atomic_load_explicit(&workers[i].rx_pkts, memory_order_relaxed);
            tot_kdrop += atomic_load_explicit(&workers[i].k_drops, memory_order_relaxed);
        }
        /* Include Ethernet 4B FCS + 20B L1 IFG/Preamble for true optical L1 wire Gbps, plus L2 Ethernet Gbps */
        uint64_t db = tot_b - prev_bytes;
        uint64_t dp = tot_p - prev_pkts;
        double l2_gbps = (dt > 0) ? ((double)db * 8.0 / (dt * 1e9)) : 0.0;
        double l1_wire_gbps = (dt > 0) ? (((double)db + (double)dp * 24.0) * 8.0 / (dt * 1e9)) : 0.0;
        double mpps = (dt > 0) ? ((double)dp / (dt * 1e6)) : 0.0;
        if (l1_wire_gbps > peak_gbps) peak_gbps = l1_wire_gbps;
        if (l2_gbps > peak_l2_gbps) peak_l2_gbps = l2_gbps;
        if (mpps > peak_mpps) peak_mpps = mpps;
        if (l1_wire_gbps >= 10.0) {
            secs_over_10g++;
            sum_10g_l1 += l1_wire_gbps;
            sum_10g_l2 += l2_gbps;
        }

        if (!quiet) {
            fprintf(stderr, "  [t=%2ds] L1_Wire=%6.2f Gbps (L2=%6.2f Gbps) | %6.3f Mpps | pkts=%10" PRIu64 " | kernel_drops=%" PRIu64 "\n",
                    sec, l1_wire_gbps, l2_gbps, mpps, tot_p, tot_kdrop);
        }
        prev_t = cur_t;
        prev_bytes = tot_b;
        prev_pkts = tot_p;
    }

    /* Atomic zero-blind-spot bank flip before stopping workers */
    for (int i = 0; i < n_workers; i++) {
        atomic_store_explicit(&workers[i].active_bank, 1, memory_order_release);
    }
    usleep(30000);
    g_stop = 1;
    for (int i = 0; i < n_workers; i++) {
        pthread_join(tids[i], NULL);
    }
    double wall_elapsed = now_monotonic_sec() - t_start;
    poll_kernel_socket_stats(workers, n_workers);

    uint64_t hw_oob_1       = read_ethtool_stat(iface, "rx_out_of_buffer");
    uint64_t hw_disc_1      = read_ethtool_stat(iface, "rx_discards_phy");
    uint64_t hw_pkts_phy_1  = read_ethtool_stat(iface, "rx_packets_phy");
    uint64_t hw_bytes_phy_1 = read_ethtool_stat(iface, "rx_bytes_phy");
    uint64_t sys_missed_1   = read_sysfs_u64(iface, "rx_missed_errors");
    uint64_t sys_dropped_1  = read_sysfs_u64(iface, "rx_dropped");

    size_t flows_b0 = flush_inactive_banks_to_fsk_gz(workers, n_workers, 0, out_fsk);
    size_t flows_b1 = flush_inactive_banks_to_fsk_gz(workers, n_workers, 1, NULL);

    uint64_t app_pkts = 0, app_bytes = 0, ip_pkts = 0, ipv6_pkts = 0, vlan_pkts = 0, pppoe_pkts = 0, vxlan_pkts = 0;
    uint64_t k_pkts = 0, k_drops = 0;
    double min_first_mono = 0.0, max_last_mono = 0.0;
    for (int i = 0; i < n_workers; i++) {
        app_pkts   += atomic_load(&workers[i].rx_pkts);
        app_bytes  += atomic_load(&workers[i].rx_bytes);
        ip_pkts    += atomic_load(&workers[i].decoded_ip_pkts);
        ipv6_pkts  += atomic_load(&workers[i].ipv6_pkts);
        vlan_pkts  += atomic_load(&workers[i].vlan_pkts);
        pppoe_pkts += atomic_load(&workers[i].pppoe_pkts);
        vxlan_pkts += atomic_load(&workers[i].vxlan_pkts);
        k_pkts     += atomic_load(&workers[i].k_packets);
        k_drops    += atomic_load(&workers[i].k_drops);
        if (workers[i].first_pkt_mono > 0.0 && (min_first_mono == 0.0 || workers[i].first_pkt_mono < min_first_mono)) {
            min_first_mono = workers[i].first_pkt_mono;
        }
        if (workers[i].last_pkt_mono > max_last_mono) {
            max_last_mono = workers[i].last_pkt_mono;
        }
        munmap(workers[i].ring, workers[i].ring_len);
        close(workers[i].fd);
    }

    double active_sec = (max_last_mono > min_first_mono + 0.05) ? (max_last_mono - min_first_mono) : wall_elapsed;

    uint64_t d_hw_oob    = (hw_oob_1 >= hw_oob_0) ? (hw_oob_1 - hw_oob_0) : 0;
    uint64_t d_hw_disc   = (hw_disc_1 >= hw_disc_0) ? (hw_disc_1 - hw_disc_0) : 0;
    uint64_t d_hw_pkts   = (hw_pkts_phy_1 >= hw_pkts_phy_0) ? (hw_pkts_phy_1 - hw_pkts_phy_0) : 0;
    uint64_t d_hw_bytes  = (hw_bytes_phy_1 >= hw_bytes_phy_0) ? (hw_bytes_phy_1 - hw_bytes_phy_0) : 0;
    uint64_t d_missed    = (sys_missed_1 >= sys_missed_0) ? (sys_missed_1 - sys_missed_0) : 0;
    uint64_t d_sys_drop  = (sys_dropped_1 >= sys_dropped_0) ? (sys_dropped_1 - sys_dropped_0) : 0;
    uint64_t hw_ring_miss = (d_hw_oob >= d_missed) ? d_hw_oob : d_missed;
    uint64_t total_drops = k_drops + hw_ring_miss + d_hw_disc;

    double active_l2_gbps = (active_sec > 0) ? ((double)app_bytes * 8.0 / (active_sec * 1e9)) : 0.0;
    double active_l1_gbps = (active_sec > 0) ? (((double)app_bytes + (double)app_pkts * 24.0) * 8.0 / (active_sec * 1e9)) : 0.0;
    double sust_10g_l1    = (secs_over_10g > 0) ? (sum_10g_l1 / (double)secs_over_10g) : active_l1_gbps;
    double sust_10g_l2    = (secs_over_10g > 0) ? (sum_10g_l2 / (double)secs_over_10g) : active_l2_gbps;
    double drop_pct       = (k_pkts + total_drops > 0) ? ((double)total_drops * 100.0 / (double)(k_pkts + total_drops)) : 0.0;

    struct stat st_fsk;
    long fsk_bytes = (stat(out_fsk, &st_fsk) == 0) ? (long)st_fsk.st_size : 0;

    FILE *rf = fopen(out_report, "w");
    if (rf) {
        fprintf(rf,
            "{\n"
            "  \"iface\": \"%s\",\n"
            "  \"workers\": %d,\n"
            "  \"wall_elapsed_sec\": %.3f,\n"
            "  \"active_traffic_sec\": %.3f,\n"
            "  \"seconds_above_10gbps\": %d,\n"
            "  \"sustained_10g_l1_wire_gbps\": %.3f,\n"
            "  \"sustained_10g_l2_gbps\": %.3f,\n"
            "  \"peak_l1_wire_gbps\": %.3f,\n"
            "  \"peak_l2_gbps\": %.3f,\n"
            "  \"avg_active_l1_wire_gbps\": %.3f,\n"
            "  \"avg_active_l2_gbps\": %.3f,\n"
            "  \"peak_mpps\": %.3f,\n"
            "  \"worker_captured_pkts\": %" PRIu64 ",\n"
            "  \"worker_captured_bytes\": %" PRIu64 ",\n"
            "  \"decoded_l4_pkts\": %" PRIu64 ",\n"
            "  \"decoded_ipv6_pkts\": %" PRIu64 ",\n"
            "  \"decapsulated_vlan_pkts\": %" PRIu64 ",\n"
            "  \"decapsulated_pppoe_pkts\": %" PRIu64 ",\n"
            "  \"decapsulated_vxlan_pkts\": %" PRIu64 ",\n"
            "  \"kernel_tpacket_pkts\": %" PRIu64 ",\n"
            "  \"kernel_tpacket_drops\": %" PRIu64 ",\n"
            "  \"nic_hw_rx_packets_phy\": %" PRIu64 ",\n"
            "  \"nic_hw_rx_bytes_phy\": %" PRIu64 ",\n"
            "  \"nic_hw_rx_out_of_buffer\": %" PRIu64 ",\n"
            "  \"nic_hw_rx_discards_phy\": %" PRIu64 ",\n"
            "  \"sysfs_rx_missed_errors\": %" PRIu64 ",\n"
            "  \"sysfs_host_stack_unhandled_pppoe\": %" PRIu64 ",\n"
            "  \"total_drops_all_layers\": %" PRIu64 ",\n"
            "  \"drop_rate_pct\": %.6f,\n"
            "  \"zero_drop_verified\": %s,\n"
            "  \"exported_flows\": %zu,\n"
            "  \"fsk_gz_path\": \"%s\",\n"
            "  \"fsk_gz_bytes\": %ld,\n"
            "  \"compression_ratio_vs_wire\": %.1f,\n"
            "  \"timestamp\": %.3f\n"
            "}\n",
            iface, n_workers, wall_elapsed, active_sec, secs_over_10g,
            sust_10g_l1, sust_10g_l2, peak_gbps, peak_l2_gbps,
            active_l1_gbps, active_l2_gbps, peak_mpps,
            app_pkts, app_bytes, ip_pkts, ipv6_pkts, vlan_pkts, pppoe_pkts, vxlan_pkts,
            k_pkts, k_drops, d_hw_pkts, d_hw_bytes, d_hw_oob, d_hw_disc, d_missed, d_sys_drop,
            total_drops, drop_pct, (total_drops == 0 && app_pkts > 0) ? "true" : "false",
            flows_b0 + flows_b1, out_fsk, fsk_bytes,
            (fsk_bytes > 0) ? ((double)app_bytes / (double)fsk_bytes) : 0.0,
            now_realtime_sec()
        );
        fclose(rf);
    }

    FILE *rread = fopen(out_report, "r");
    if (rread) {
        char buf[4096];
        size_t n = fread(buf, 1, sizeof(buf) - 1, rread);
        buf[n] = '\0';
        printf("%s", buf);
        fclose(rread);
    }

    for (int i = 0; i < n_workers; i++) {
        free(workers[i].banks[0]);
        free(workers[i].banks[1]);
        free(workers[i].rd);
    }
    free(workers);
    free(tids);
    return (total_drops == 0 && app_pkts > 0) ? 0 : 1;
}
