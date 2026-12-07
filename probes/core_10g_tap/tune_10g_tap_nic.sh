#!/usr/bin/env bash
# JanusFlow (雅努斯流 · janusflow.cn / JanusFlow.net / atooli.com)
# Core Network 10G/25G/40G Optical TAP / Switch SPAN Mirror NIC Zero-Drop Hardening Script
# Usage: sudo bash tune_10g_tap_nic.sh <mirror_iface> [channels=16] [cpu_base=0]

set -euo pipefail

IFACE="${1:-}"
CHANNELS="${2:-21}"
CPU_BASE="${3:-0}"

if [[ -z "$IFACE" ]]; then
    echo "Usage: sudo bash $0 <mirror_iface> [channels=21] [cpu_base=0] (e.g. eth1 21 0)" >&2
    exit 1
fi

if ! ip link show "$IFACE" >/dev/null 2>&1; then
    echo "{\"status\":\"error\",\"iface\":\"$IFACE\",\"message\":\"Interface not found\"}" >&2
    exit 1
fi

# 1. Put mirror interface into silent RX-only promiscuous mode (flush IPs, disable ARP & IPv6 SLAAC)
ip addr flush dev "$IFACE" || true
ip link set dev "$IFACE" mtu 1500 arp off multicast on promisc on up
if [[ -w "/proc/sys/net/ipv6/conf/${IFACE}/disable_ipv6" ]]; then
    echo 1 > "/proc/sys/net/ipv6/conf/${IFACE}/disable_ipv6" || true
fi

# 2. Tune kernel socket & backlog limits for 10G/25G burst absorption
sysctl -qw net.core.rmem_max=536870912 2>/dev/null || true
sysctl -qw net.core.netdev_max_backlog=262144 2>/dev/null || true
sysctl -qw net.core.netdev_budget=600 2>/dev/null || true
sysctl -qw net.core.netdev_budget_usecs=8000 2>/dev/null || true

# 3. Disable packet-coalescing offloads (TSO / GSO / GRO / LRO / RXVLAN) to preserve wire packet lengths
if command -v ethtool >/dev/null 2>&1; then
    ethtool -K "$IFACE" tso off gso off gro off lro off rxvlan off 2>/dev/null || \
    ethtool -K "$IFACE" tso off gso off gro off lro off 2>/dev/null || \
    ethtool -K "$IFACE" tso off gso off gro off 2>/dev/null || true

    # 4. Set multi-queue RSS channel count (prefer odd/coprime queue count like 21 or 15 so symmetric
    #    0x6d5a Toeplitz never experiences 2^k parity rank collapse)
    MAX_COMB=$(ethtool -l "$IFACE" 2>/dev/null | awk '/Pre-set maximums:/{f=1;next} /Current hardware/{f=0} f && /Combined:/{print $2; exit}' || true)
    if [[ -n "${MAX_COMB:-}" && "$MAX_COMB" =~ ^[0-9]+$ && "$CHANNELS" -gt "$MAX_COMB" ]]; then
        CHANNELS="$MAX_COMB"
        if (( CHANNELS > 2 && CHANNELS % 2 == 0 )); then
            CHANNELS=$((CHANNELS - 1))
        fi
    fi
    ethtool -L "$IFACE" combined "$CHANNELS" 2>/dev/null || true

    # 5. Maximize NIC hardware RX ring buffer size (8192 on Mellanox ConnectX-4/5/6, fallback 4096/2048)
    ethtool -G "$IFACE" rx 8192 2>/dev/null || \
    ethtool -G "$IFACE" rx 4096 2>/dev/null || \
    ethtool -G "$IFACE" rx 2048 2>/dev/null || true

    # 6. Configure symmetric RSS Toeplitz hash key + equal indirection table across $CHANNELS queues
    SYM_KEY="6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a:6d:5a"
    ethtool -X "$IFACE" equal "$CHANNELS" hkey "$SYM_KEY" 2>/dev/null || \
    ethtool -X "$IFACE" hkey "$SYM_KEY" 2>/dev/null || true

    # 7. Pin $IFACE's own PCIe function MSI-X completion IRQs 1:1 to NUMA-local cores [CPU_BASE .. CPU_BASE+CHANNELS-1]
    #    and set 'performance' cpufreq governor on NUMA node 0 cores to prevent C-state/frequency ramp microburst drops
    for gov in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
        [[ -w "$gov" ]] && echo performance > "$gov" 2>/dev/null || true
    done
    PCI_PATH=$(readlink -f "/sys/class/net/${IFACE}/device" 2>/dev/null || true)
    PCI_BDF=$(basename "$PCI_PATH" 2>/dev/null || true)
    PINNED_IRQS=0
    if [[ -n "$PCI_BDF" && "$PCI_BDF" == *:*:*.* ]]; then
        for ((q=0; q<CHANNELS; q++)); do
            IRQ_NUM=$(awk -v pat="mlx5_comp${q}@pci:${PCI_BDF}" '$0 ~ pat {gsub(":", "", $1); print $1; exit}' /proc/interrupts || true)
            if [[ -z "$IRQ_NUM" ]]; then
                IRQ_NUM=$(awk -v pat="${IFACE}-TxRx-${q}$" '$0 ~ pat {gsub(":", "", $1); print $1; exit}' /proc/interrupts || true)
            fi
            if [[ -n "$IRQ_NUM" && -w "/proc/irq/${IRQ_NUM}/smp_affinity_list" ]]; then
                TARGET_CPU=$((CPU_BASE + q))
                echo "$TARGET_CPU" > "/proc/irq/${IRQ_NUM}/smp_affinity_list" 2>/dev/null && PINNED_IRQS=$((PINNED_IRQS + 1)) || true
            fi
        done
    fi

    TSO_ST=$(ethtool -k "$IFACE" | awk -F': ' '/tcp-segmentation-offload/{print $2}' | awk '{print $1}')
    GSO_ST=$(ethtool -k "$IFACE" | awk -F': ' '/generic-segmentation-offload/{print $2}' | awk '{print $1}')
    GRO_ST=$(ethtool -k "$IFACE" | awk -F': ' '/generic-receive-offload/{print $2}' | awk '{print $1}')
    RX_RING=$(ethtool -g "$IFACE" 2>/dev/null | awk '/Current hardware settings:/{f=1;next} f && /^RX:/{print $2; exit}')
    NUMA_NODE=$(cat "/sys/class/net/${IFACE}/device/numa_node" 2>/dev/null || echo "-1")
    echo "{\"status\":\"ok\",\"iface\":\"$IFACE\",\"pci_bdf\":\"$PCI_BDF\",\"numa_node\":$NUMA_NODE,\"channels\":$CHANNELS,\"rx_ring\":${RX_RING:-0},\"pinned_irqs\":$PINNED_IRQS,\"promisc\":\"on\",\"tso\":\"$TSO_ST\",\"gso\":\"$GSO_ST\",\"gro\":\"$GRO_ST\"}"
else
    echo "{\"status\":\"warn\",\"iface\":\"$IFACE\",\"message\":\"ethtool not installed; promisc enabled\"}"
fi
