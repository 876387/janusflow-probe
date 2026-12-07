/*
 * JanusFlow Carrier-Grade 10G/25G Optical TAP Mirror Traffic Generator (`janus_10g_carrier_gen.c`)
 * =================================================================================================
 * Generates authentic non-TSO wire-sized (`<= 1518B`) carrier broadband & metro mirror frames over
 * raw `AF_PACKET` + `sendmmsg(vlen=64)` to benchmark 10Gbps+ Zero-Packet-Loss probes:
 *   - 37.5% 802.1Q VLAN (101..104) + IPv4 CGNAT (100.64.x.y) TLS 1.3 ClientHello (SNI + ALPN h2) + Video/Web chunks
 *   - 31.2% 802.1Q VLAN (201) + PPPoE Session (0x8864) broadband subscribers (including high-uplink PCDN swarm flows)
 *   - 18.8% IPv6 Dual-Stack (240e:390::/32 China Telecom -> CDN) HTTPS flows
 *   - 12.5% VXLAN (UDP 4789, VNI 500) MEC/DC inner Ethernet + IPv4 HTTPS flows
 *
 * Every packet carries valid IPv4 header checksums so NIC hardware Toeplitz RSS hashes full 5-tuples
 * across all RX queues. Strictly pinned to 4 CPU cores (default CPUs 32..35) with precise pacing.
 *
 * Build:
 *   gcc -O3 -Wall -Wextra -pthread janus_10g_carrier_gen.c -o janus_10g_carrier_gen
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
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
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define BATCH_VLEN        64
#define FLOWS_IN_BATCH    16
#define MAX_FRAME_BUF     1536

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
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

static bool parse_mac(const char *s, uint8_t mac[6]) {
    unsigned int b[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) return false;
    for (int i = 0; i < 6; i++) mac[i] = (uint8_t)b[i];
    return true;
}

static size_t build_tls_client_hello(uint8_t *out, const char *sni, const char *alpn) {
    size_t sni_len = strlen(sni);
    size_t alpn_len = strlen(alpn);
    size_t ext_sni_len = 5 + sni_len;
    size_t ext_alpn_len = 3 + alpn_len;
    size_t ext_total = (4 + ext_sni_len) + (4 + ext_alpn_len);
    size_t hs_body_len = 2 + 32 + 1 + 4 + 2 + 2 + ext_total;
    size_t rec_len = 4 + hs_body_len;

    size_t p = 0;
    out[p++] = 0x16;
    out[p++] = 0x03; out[p++] = 0x01;
    out[p++] = (uint8_t)(rec_len >> 8); out[p++] = (uint8_t)(rec_len & 0xFF);

    out[p++] = 0x01;
    out[p++] = 0x00;
    out[p++] = (uint8_t)(hs_body_len >> 8); out[p++] = (uint8_t)(hs_body_len & 0xFF);
    out[p++] = 0x03; out[p++] = 0x03;
    for (int i = 0; i < 32; i++) out[p++] = (uint8_t)(0xA0 + i);
    out[p++] = 0x00;
    out[p++] = 0x00; out[p++] = 0x02;
    out[p++] = 0x13; out[p++] = 0x01;
    out[p++] = 0x01; out[p++] = 0x00;

    out[p++] = (uint8_t)(ext_total >> 8); out[p++] = (uint8_t)(ext_total & 0xFF);
    /* Extension 0: server_name */
    out[p++] = 0x00; out[p++] = 0x00;
    out[p++] = (uint8_t)(ext_sni_len >> 8); out[p++] = (uint8_t)(ext_sni_len & 0xFF);
    out[p++] = (uint8_t)((sni_len + 3) >> 8); out[p++] = (uint8_t)((sni_len + 3) & 0xFF);
    out[p++] = 0x00;
    out[p++] = (uint8_t)(sni_len >> 8); out[p++] = (uint8_t)(sni_len & 0xFF);
    memcpy(out + p, sni, sni_len); p += sni_len;

    /* Extension 16: ALPN */
    out[p++] = 0x00; out[p++] = 0x10;
    out[p++] = (uint8_t)(ext_alpn_len >> 8); out[p++] = (uint8_t)(ext_alpn_len & 0xFF);
    out[p++] = (uint8_t)((alpn_len + 1) >> 8); out[p++] = (uint8_t)((alpn_len + 1) & 0xFF);
    out[p++] = (uint8_t)alpn_len;
    memcpy(out + p, alpn, alpn_len); p += alpn_len;
    return p;
}

static inline uint16_t ipv4_csum(const uint8_t *hdr, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i += 2) {
        sum += ((uint32_t)hdr[i] << 8) | hdr[i + 1];
    }
    while (sum >> 16) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum);
}

static size_t write_ipv4_tcp(
    uint8_t *buf,
    uint32_t src_ip_h,
    uint32_t dst_ip_h,
    uint16_t sp,
    uint16_t dp,
    const uint8_t *pay,
    size_t pay_len
) {
    uint16_t tot_len = (uint16_t)(20 + 20 + pay_len);
    memset(buf, 0, 40);
    buf[0] = 0x45;
    buf[2] = (uint8_t)(tot_len >> 8);
    buf[3] = (uint8_t)(tot_len & 0xFF);
    buf[6] = 0x40;
    buf[8] = 64;
    buf[9] = IPPROTO_TCP;
    uint32_t s_be = htonl(src_ip_h), d_be = htonl(dst_ip_h);
    memcpy(buf + 12, &s_be, 4);
    memcpy(buf + 16, &d_be, 4);
    uint16_t csum = ipv4_csum(buf, 20);
    buf[10] = (uint8_t)(csum >> 8);
    buf[11] = (uint8_t)(csum & 0xFF);

    uint8_t *tcp = buf + 20;
    tcp[0] = (uint8_t)(sp >> 8); tcp[1] = (uint8_t)(sp & 0xFF);
    tcp[2] = (uint8_t)(dp >> 8); tcp[3] = (uint8_t)(dp & 0xFF);
    tcp[4] = 0x01; tcp[8] = 0x02;
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14] = 0x04; tcp[15] = 0x00;
    if (pay_len > 0) {
        if (pay) memcpy(buf + 40, pay, pay_len);
        else memset(buf + 40, 0x5A, pay_len);
    }
    return (size_t)tot_len;
}

typedef struct {
    int           tid;
    int           cpu_id;
    int           ifindex;
    uint8_t       src_mac[6];
    uint8_t       dst_mac[6];
    double        target_gbps_per_thread;
    int           duration_sec;
    int           bank_count;

    atomic_ullong tx_pkts;
    atomic_ullong tx_l2_bytes;
} gen_thread_t;

static const char *SNI_CATALOG[8] = {
    "www.bilibili.com",
    "v.douyin.com",
    "szshort.weixin.qq.com",
    "m.jd.com",
    "pan.baidu.com",
    "api.m.taobao.com",
    "music.163.com",
    "live.kuaishou.com"
};

static void populate_batch_templates(
    gen_thread_t *g,
    uint8_t bufs[BATCH_VLEN][MAX_FRAME_BUF],
    uint16_t lens[BATCH_VLEN],
    uint16_t cport_offs[BATCH_VLEN],
    uint16_t outer_usp_offs[BATCH_VLEN],
    uint16_t peer_ip_offs[BATCH_VLEN],
    uint16_t ip4_hdr_offs[BATCH_VLEN]
) {
    uint8_t ch_bufs[8][256];
    size_t ch_lens[8];
    for (int i = 0; i < 8; i++) {
        ch_lens[i] = build_tls_client_hello(ch_bufs[i], SNI_CATALOG[i], "h2");
    }

    for (int fl = 0; fl < FLOWS_IN_BATCH; fl++) {
        uint32_t sub_ip = (100U << 24) | (64U << 16) | ((uint32_t)g->tid << 8) | (uint32_t)(fl + 1);
        uint32_t ppp_ip = (10U << 24)  | (80U << 16) | ((uint32_t)g->tid << 8) | (uint32_t)(fl + 1);
        uint32_t cdn_ip = (180U << 24) | (101U << 16) | (49U << 8) | (uint32_t)(10 + (fl % 8));
        uint32_t pcdn_peer = (114U << 24) | (230U << 16) | (88U << 8) | (uint32_t)(30 + fl);
        uint16_t init_cport = (uint16_t)(12000 + fl);
        int sidx = fl % 8;

        for (int step = 0; step < 4; step++) {
            int k = fl * 4 + step;
            uint8_t *f = bufs[k];
            memset(f, 0, MAX_FRAME_BUF);
            memcpy(f, g->dst_mac, 6);
            memcpy(f + 6, g->src_mac, 6);
            outer_usp_offs[k] = 0;
            peer_ip_offs[k] = 0;
            ip4_hdr_offs[k] = 0;

            if (fl < 6) {
                /* Flows 0..5: 802.1Q VLAN (101..104) + IPv4 CGNAT HTTPS */
                uint16_t vlan_id = (uint16_t)(101 + (fl & 3));
                f[12] = 0x81; f[13] = 0x00;
                f[14] = (uint8_t)(vlan_id >> 8); f[15] = (uint8_t)(vlan_id & 0xFF);
                f[16] = 0x08; f[17] = 0x00;
                size_t iplen;
                if (step == 0) {
                    iplen = write_ipv4_tcp(f + 18, sub_ip, cdn_ip, init_cport, 443, ch_bufs[sidx], ch_lens[sidx]);
                    cport_offs[k] = 18 + 20 + 0; /* sp */
                } else if (step == 3) {
                    iplen = write_ipv4_tcp(f + 18, sub_ip, cdn_ip, init_cport, 443, NULL, 56);
                    cport_offs[k] = 18 + 20 + 0;
                } else {
                    iplen = write_ipv4_tcp(f + 18, cdn_ip, sub_ip, 443, init_cport, NULL, 1420);
                    cport_offs[k] = 18 + 20 + 2; /* dp */
                }
                lens[k] = (uint16_t)(18 + iplen);
            } else if (fl < 11) {
                /* Flows 6..10: 802.1Q VLAN 201 + PPPoE Session (0x8864) */
                f[12] = 0x81; f[13] = 0x00;
                f[14] = 0x00; f[15] = 201;
                f[16] = 0x88; f[17] = 0x64;
                f[18] = 0x11; f[19] = 0x00;
                f[20] = 0x12; f[21] = (uint8_t)(0x30 + g->tid);
                size_t iplen;
                if (fl < 9) {
                    /*
                     * Flows 6..7: True multi-province P2P PCDN swarm node (rotates across 64 /16 peer subnets!)
                     * Flow 8: Enterprise NAS centralized cloud backup (1 fixed /24 -> triggers guardrail exemption!)
                     */
                    if (step < 3) {
                        uint8_t pcdn_hdr[8] = {0x17, 0x03, 0x03, 0x05, 0x60, 0x91, 0xA2, 0xB3};
                        iplen = write_ipv4_tcp(f + 26, ppp_ip, pcdn_peer, init_cport, 48888, NULL, 1380);
                        memcpy(f + 26 + 40, pcdn_hdr, 8);
                        cport_offs[k] = 26 + 20 + 0;
                        if (fl < 8) {
                            peer_ip_offs[k] = 26 + 16; /* dst_ip */
                            ip4_hdr_offs[k] = 26;
                        }
                    } else {
                        iplen = write_ipv4_tcp(f + 26, pcdn_peer, ppp_ip, 48888, init_cport, NULL, 48);
                        cport_offs[k] = 26 + 20 + 2;
                        if (fl < 8) {
                            peer_ip_offs[k] = 26 + 12; /* src_ip */
                            ip4_hdr_offs[k] = 26;
                        }
                    }
                } else {
                    /* Flows 9..10: Normal PPPoE home fiber HTTPS */
                    if (step == 0) {
                        iplen = write_ipv4_tcp(f + 26, ppp_ip, cdn_ip, init_cport, 443, ch_bufs[sidx], ch_lens[sidx]);
                        cport_offs[k] = 26 + 20 + 0;
                    } else {
                        iplen = write_ipv4_tcp(f + 26, cdn_ip, ppp_ip, 443, init_cport, NULL, 1400);
                        cport_offs[k] = 26 + 20 + 2;
                    }
                }
                uint16_t ppp_len = (uint16_t)(iplen + 2);
                f[22] = (uint8_t)(ppp_len >> 8); f[23] = (uint8_t)(ppp_len & 0xFF);
                f[24] = 0x00; f[25] = 0x21;
                lens[k] = (uint16_t)(26 + iplen);
            } else if (fl < 14) {
                /* Flows 11..13: Dual-Stack IPv6 (240e:390:: China Telecom -> 240e:97c:: CDN) */
                f[12] = 0x86; f[13] = 0xDD;
                uint8_t *ip6 = f + 14;
                bool is_up = (step == 0 || step == 3);
                size_t pay_len = (step == 0) ? ch_lens[sidx] : (step == 3 ? 64 : 1400);
                uint16_t plen6 = (uint16_t)(20 + pay_len);
                ip6[0] = 0x60;
                ip6[4] = (uint8_t)(plen6 >> 8); ip6[5] = (uint8_t)(plen6 & 0xFF);
                ip6[6] = IPPROTO_TCP;
                ip6[7] = 64;
                uint8_t cli6[16] = {0x24,0x0e,0x03,0x90, 0x00,0x10,(uint8_t)g->tid,0x01, 0,0,0,0, 0,0,0,(uint8_t)(fl+1)};
                uint8_t srv6[16] = {0x24,0x0e,0x09,0x7c, 0x00,0x20,0x00,0x01, 0,0,0,0, 0,0,0,(uint8_t)(1 + sidx)};
                memcpy(ip6 + 8,  is_up ? cli6 : srv6, 16);
                memcpy(ip6 + 24, is_up ? srv6 : cli6, 16);

                uint8_t *tcp = ip6 + 40;
                uint16_t sp = is_up ? init_cport : 443;
                uint16_t dp = is_up ? 443 : init_cport;
                tcp[0] = (uint8_t)(sp >> 8); tcp[1] = (uint8_t)(sp & 0xFF);
                tcp[2] = (uint8_t)(dp >> 8); tcp[3] = (uint8_t)(dp & 0xFF);
                tcp[12] = 0x50; tcp[13] = 0x18; tcp[14] = 0x04;
                if (step == 0) memcpy(tcp + 20, ch_bufs[sidx], pay_len);
                else memset(tcp + 20, 0x6B, pay_len);
                cport_offs[k] = (uint16_t)(14 + 40 + (is_up ? 0 : 2));
                lens[k] = (uint16_t)(14 + 40 + plen6);
            } else {
                /* Flows 14..15: VXLAN (UDP 4789, VNI 500) inner Ethernet + IPv4 HTTPS */
                f[12] = 0x08; f[13] = 0x00;
                uint8_t *vxlan_eth = f + 14 + 20 + 8 + 8;
                memcpy(vxlan_eth, g->dst_mac, 6);
                memcpy(vxlan_eth + 6, g->src_mac, 6);
                vxlan_eth[12] = 0x08; vxlan_eth[13] = 0x00;
                size_t inner_iplen;
                if (step == 0) {
                    inner_iplen = write_ipv4_tcp(vxlan_eth + 14, sub_ip, cdn_ip, init_cport, 443, ch_bufs[sidx], ch_lens[sidx]);
                    cport_offs[k] = (uint16_t)(14 + 20 + 8 + 8 + 14 + 20 + 0);
                } else {
                    inner_iplen = write_ipv4_tcp(vxlan_eth + 14, cdn_ip, sub_ip, 443, init_cport, NULL, 1340);
                    cport_offs[k] = (uint16_t)(14 + 20 + 8 + 8 + 14 + 20 + 2);
                }

                uint8_t *vx = f + 14 + 20 + 8;
                vx[0] = 0x08; vx[4] = 0x00; vx[5] = 0x01; vx[6] = 0xF4;

                uint16_t udp_len = (uint16_t)(8 + 8 + 14 + inner_iplen);
                uint8_t *udp = f + 14 + 20;
                uint16_t usp = (uint16_t)(46080 + fl);
                udp[0] = (uint8_t)(usp >> 8); udp[1] = (uint8_t)(usp & 0xFF);
                udp[2] = (uint8_t)(4789 >> 8); udp[3] = (uint8_t)(4789 & 0xFF);
                udp[4] = (uint8_t)(udp_len >> 8); udp[5] = (uint8_t)(udp_len & 0xFF);
                outer_usp_offs[k] = 14 + 20 + 0;

                uint16_t outer_tot = (uint16_t)(20 + udp_len);
                uint8_t *oip = f + 14;
                oip[0] = 0x45;
                oip[2] = (uint8_t)(outer_tot >> 8); oip[3] = (uint8_t)(outer_tot & 0xFF);
                oip[6] = 0x40; oip[8] = 64; oip[9] = IPPROTO_UDP;
                oip[12] = 10; oip[13] = 250; oip[14] = (uint8_t)g->tid; oip[15] = (uint8_t)(fl + 1);
                oip[16] = 10; oip[17] = 250; oip[18] = 99; oip[19] = (uint8_t)(1 + (fl & 3));
                uint16_t oc = ipv4_csum(oip, 20);
                oip[10] = (uint8_t)(oc >> 8); oip[11] = (uint8_t)(oc & 0xFF);

                lens[k] = (uint16_t)(14 + outer_tot);
            }
        }
    }
}

static void *gen_worker(void *arg) {
    gen_thread_t *g = (gen_thread_t *)arg;

    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(g->cpu_id, &cpuset);
    pthread_setaffinity_np(pthread_self(), sizeof(cpuset), &cpuset);

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        perror("socket(AF_PACKET TX)");
        return NULL;
    }
    int sndbuf = 32 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
#ifdef PACKET_QDISC_BYPASS
    int qdisc_bypass = 1;
    setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &qdisc_bypass, sizeof(qdisc_bypass));
#endif

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = g->ifindex;
    sll.sll_halen = 6;
    memcpy(sll.sll_addr, g->dst_mac, 6);
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind(TX)");
        close(fd);
        return NULL;
    }

    uint8_t (*bufs)[MAX_FRAME_BUF] = aligned_alloc(64, BATCH_VLEN * MAX_FRAME_BUF);
    uint16_t lens[BATCH_VLEN];
    uint16_t cport_offs[BATCH_VLEN];
    uint16_t outer_usp_offs[BATCH_VLEN];
    uint16_t peer_ip_offs[BATCH_VLEN];
    uint16_t ip4_hdr_offs[BATCH_VLEN];
    populate_batch_templates(g, bufs, lens, cport_offs, outer_usp_offs, peer_ip_offs, ip4_hdr_offs);

    struct mmsghdr msgs[BATCH_VLEN];
    struct iovec iovs[BATCH_VLEN];
    memset(msgs, 0, sizeof(msgs));
    for (int k = 0; k < BATCH_VLEN; k++) {
        iovs[k].iov_base = bufs[k];
        iovs[k].iov_len = lens[k];
        msgs[k].msg_hdr.msg_iov = &iovs[k];
        msgs[k].msg_hdr.msg_iovlen = 1;
    }

    double ns_per_bit = (g->target_gbps_per_thread > 0.0) ? (1.0 / g->target_gbps_per_thread) : 0.0;
    uint64_t sent_l1_bits = 0;
    uint32_t batch_seq = 0;
    uint32_t banks = (g->bank_count > 0) ? (uint32_t)g->bank_count : 64U;
    uint64_t t0_ns = now_ns();
    uint64_t end_ns = t0_ns + (uint64_t)g->duration_sec * 1000000000ULL;

    while (!g_stop) {
        uint64_t cur = now_ns();
        if (cur >= end_ns) break;

        /* Rotate subscriber port across `banks` -> `16 * banks * n_threads` complete bidirectional flows! */
        uint16_t bank_idx = (uint16_t)(batch_seq % banks);
        batch_seq++;
        uint16_t base_port = (uint16_t)(10240U + (uint16_t)(g->tid * 8192U) + bank_idx * 32U);
        for (int k = 0; k < BATCH_VLEN; k++) {
            uint16_t cp = (uint16_t)(base_port + (k >> 2));
            uint16_t off = cport_offs[k];
            bufs[k][off]     = (uint8_t)(cp >> 8);
            bufs[k][off + 1] = (uint8_t)(cp & 0xFF);
            if (outer_usp_offs[k] > 0) {
                uint16_t uoff = outer_usp_offs[k];
                bufs[k][uoff]     = (uint8_t)(cp >> 8);
                bufs[k][uoff + 1] = (uint8_t)(cp & 0xFF);
            }
            if (peer_ip_offs[k] > 0) {
                uint16_t poff = peer_ip_offs[k];
                uint16_t hoff = ip4_hdr_offs[k];
                bufs[k][poff]     = (uint8_t)(36U + (bank_idx & 0x3FU)); /* Public WAN octets 36..99 */
                bufs[k][poff + 1] = (uint8_t)(10U + ((bank_idx * 7U + (k >> 2)) & 0x7FU));
                bufs[k][hoff + 10] = 0;
                bufs[k][hoff + 11] = 0;
                uint16_t cs = ipv4_csum(bufs[k] + hoff, 20);
                bufs[k][hoff + 10] = (uint8_t)(cs >> 8);
                bufs[k][hoff + 11] = (uint8_t)(cs & 0xFF);
            }
        }

        int n = sendmmsg(fd, msgs, BATCH_VLEN, 0);
        if (n > 0) {
            uint64_t b_l2 = 0;
            for (int i = 0; i < n; i++) b_l2 += lens[i];
            atomic_fetch_add_explicit(&g->tx_pkts, (uint64_t)n, memory_order_relaxed);
            atomic_fetch_add_explicit(&g->tx_l2_bytes, b_l2, memory_order_relaxed);
            sent_l1_bits += (b_l2 + (uint64_t)n * 24ULL) * 8ULL;

            if (ns_per_bit > 0.0) {
                uint64_t ideal_ns = t0_ns + (uint64_t)((double)sent_l1_bits * ns_per_bit);
                uint64_t now2 = now_ns();
                if (ideal_ns > now2 + 2000ULL) {
                    struct timespec req = {
                        .tv_sec = (time_t)((ideal_ns - now2) / 1000000000ULL),
                        .tv_nsec = (long)((ideal_ns - now2) % 1000000000ULL)
                    };
                    nanosleep(&req, NULL);
                }
            }
        }
    }

    free(bufs);
    close(fd);
    return NULL;
}

int main(int argc, char **argv) {
    const char *iface = "eth1";
    const char *dst_mac_s = "02:00:00:00:00:02";
    const char *src_mac_s = "02:00:00:00:00:01";
    int n_threads = 4;
    int cpu_base = 32;
    int duration_sec = 14;
    int bank_count = 64;
    double target_gbps = 12.5;

    static struct option opts[] = {
        {"iface",       required_argument, 0, 'i'},
        {"dst-mac",     required_argument, 0, 'D'},
        {"src-mac",     required_argument, 0, 'S'},
        {"threads",     required_argument, 0, 't'},
        {"cpu-base",    required_argument, 0, 'c'},
        {"duration",    required_argument, 0, 'd'},
        {"target-gbps", required_argument, 0, 'g'},
        {"banks",       required_argument, 0, 'b'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:D:S:t:c:d:g:b:", opts, NULL)) != -1) {
        switch (opt) {
            case 'i': iface = optarg; break;
            case 'D': dst_mac_s = optarg; break;
            case 'S': src_mac_s = optarg; break;
            case 't': n_threads = atoi(optarg); break;
            case 'c': cpu_base = atoi(optarg); break;
            case 'd': duration_sec = atoi(optarg); break;
            case 'g': target_gbps = atof(optarg); break;
            case 'b': bank_count = atoi(optarg); break;
            default: return 2;
        }
    }

    uint8_t dst_mac[6], src_mac[6];
    if (!parse_mac(dst_mac_s, dst_mac) || !parse_mac(src_mac_s, src_mac)) {
        fprintf(stderr, "Invalid MAC format\n");
        return 1;
    }

    int ifindex = (int)if_nametoindex(iface);
    if (ifindex <= 0) {
        fprintf(stderr, "Interface %s not found\n", iface);
        return 1;
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    uint64_t phy_tx_pkts_0  = read_ethtool_stat(iface, "tx_packets_phy");
    uint64_t phy_tx_bytes_0 = read_ethtool_stat(iface, "tx_bytes_phy");

    gen_thread_t *ths = calloc((size_t)n_threads, sizeof(gen_thread_t));
    pthread_t *tids = calloc((size_t)n_threads, sizeof(pthread_t));
    uint64_t t0 = now_ns();

    for (int i = 0; i < n_threads; i++) {
        ths[i].tid = i;
        ths[i].cpu_id = cpu_base + i;
        ths[i].ifindex = ifindex;
        memcpy(ths[i].dst_mac, dst_mac, 6);
        memcpy(ths[i].src_mac, src_mac, 6);
        ths[i].target_gbps_per_thread = (target_gbps > 0.0) ? (target_gbps / (double)n_threads) : 0.0;
        ths[i].duration_sec = duration_sec;
        ths[i].bank_count = bank_count;
        pthread_create(&tids[i], NULL, gen_worker, &ths[i]);
    }

    for (int i = 0; i < n_threads; i++) {
        pthread_join(tids[i], NULL);
    }
    double elapsed = (double)(now_ns() - t0) * 1e-9;
    usleep(48000);

    uint64_t phy_tx_pkts_1  = read_ethtool_stat(iface, "tx_packets_phy");
    uint64_t phy_tx_bytes_1 = read_ethtool_stat(iface, "tx_bytes_phy");

    uint64_t app_pkts = 0, app_l2 = 0;
    for (int i = 0; i < n_threads; i++) {
        app_pkts += atomic_load(&ths[i].tx_pkts);
        app_l2   += atomic_load(&ths[i].tx_l2_bytes);
    }

    uint64_t d_phy_pkts  = (phy_tx_pkts_1 >= phy_tx_pkts_0) ? (phy_tx_pkts_1 - phy_tx_pkts_0) : 0;
    uint64_t d_phy_bytes = (phy_tx_bytes_1 >= phy_tx_bytes_0) ? (phy_tx_bytes_1 - phy_tx_bytes_0) : 0;
    double l1_gbps = (elapsed > 0) ? (((double)app_l2 + (double)app_pkts * 24.0) * 8.0 / (elapsed * 1e9)) : 0.0;
    double l2_gbps = (elapsed > 0) ? ((double)app_l2 * 8.0 / (elapsed * 1e9)) : 0.0;
    double mpps    = (elapsed > 0) ? ((double)app_pkts / (elapsed * 1e6)) : 0.0;

    printf(
        "{\n"
        "  \"iface\": \"%s\",\n"
        "  \"threads\": %d,\n"
        "  \"cpu_range\": \"%d..%d\",\n"
        "  \"unique_subscriber_flows\": %d,\n"
        "  \"elapsed_sec\": %.3f,\n"
        "  \"tx_l1_wire_gbps\": %.3f,\n"
        "  \"tx_l2_gbps\": %.3f,\n"
        "  \"tx_mpps\": %.3f,\n"
        "  \"app_tx_pkts\": %" PRIu64 ",\n"
        "  \"app_tx_l2_bytes\": %" PRIu64 ",\n"
        "  \"nic_hw_tx_packets_phy\": %" PRIu64 ",\n"
        "  \"nic_hw_tx_bytes_phy\": %" PRIu64 "\n"
        "}\n",
        iface, n_threads, cpu_base, cpu_base + n_threads - 1,
        n_threads * bank_count * FLOWS_IN_BATCH,
        elapsed, l1_gbps, l2_gbps, mpps, app_pkts, app_l2, d_phy_pkts, d_phy_bytes
    );

    free(ths);
    free(tids);
    return 0;
}
