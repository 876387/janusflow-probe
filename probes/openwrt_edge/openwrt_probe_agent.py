#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
JanusFlow (雅努斯流 · janusflow.cn / JanusFlow.net / atooli.com)
Standalone Edge OpenWrt / Linux Gateway FlowSketch v2 Probe Agent (`openwrt_probe_agent.py`).

Features:
  - Runs on stock OpenWrt (`python3-light` + `python3-openssl` + `tcpdump-mini`) with zero third-party pip packages.
  - Captures packet headers only (`snaplen=256`) into `/var/run/janusflow` RAM directory (zero flash wear).
  - Optionally snapshots `/proc/net/nf_conntrack` byte counters to enrich long-lived elephant flows.
  - Compresses raw captures by 50x~150x locally into `.v2.fsk.jsonl.gz` FlowSketch v2 (`2.0-pa`) before
    transmitting over TLS 1.3 + HMAC-SHA256 v2 to the JanusFlow Dual-Tower Gateway.

Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
# Resolve the `janusflow_probe` library from (1) a git checkout, (2) the router/server install
# prefix used by the bundled installers, or (3) a regular `pip install`.
for _cand in (HERE.parent.parent / "src", Path("/usr/lib/janusflow")):
    if (_cand / "janusflow_probe").is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

from janusflow_probe.client import DEFAULT_PUBLIC_ENDPOINT, ClawNexusClient, load_credentials  # noqa: E402
from janusflow_probe.flowsketch import (  # noqa: E402
    build_synthetic_demo_pcap_bytes,
    convert_pcap_file_to_flowsketch_gz,
    parse_capture_bytes_to_flow_records,
)

CONNTRACK_PROC_PATH = Path("/proc/net/nf_conntrack")
MEMINFO_PROC_PATH = Path("/proc/meminfo")
_STOP_REQUESTED = False
_ACTIVE_CAPTURE_PGID: Optional[int] = None


def read_available_ram_mb(meminfo_text: Optional[str] = None) -> Optional[float]:
    """
    Estimate reclaimable/available RAM in MiB on OpenWrt / Linux from `/proc/meminfo`.
    Falls back to `MemFree + Buffers + Cached` on older kernels without `MemAvailable`.
    """
    raw = meminfo_text
    if raw is None:
        if not MEMINFO_PROC_PATH.exists():
            return None
        try:
            raw = MEMINFO_PROC_PATH.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None
    vals_kb: Dict[str, int] = {}
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":") and parts[1].isdigit():
            vals_kb[parts[0][:-1]] = int(parts[1])
    if "MemAvailable" in vals_kb:
        return round(vals_kb["MemAvailable"] / 1024.0, 2)
    if "MemFree" in vals_kb:
        avail_kb = vals_kb["MemFree"] + vals_kb.get("Buffers", 0) + vals_kb.get("Cached", 0)
        return round(avail_kb / 1024.0, 2)
    return None


def reap_stale_probe_tcpdumps(work_dir: Path, proc_root: Path = Path("/proc")) -> int:
    """
    BusyBox-safe `/proc` orphan reaper for OpenWrt routers where `pkill` is unavailable.
    Terminates any leftover `tcpdump` process writing to `work_dir / owrt_*.pcap` whose
    parent exited (`PPid == 1`) with `SIGINT -> SIGKILL` escalation, and removes stale
    temporary capture files only when their owning `<pid>` is no longer alive.
    """
    orphan_pids: List[int] = []
    work_prefix = str(work_dir)
    if proc_root.is_dir():
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == os.getpid():
                continue
            try:
                cmdline_raw = (entry / "cmdline").read_bytes()
                if not cmdline_raw:
                    continue
                cmdline = cmdline_raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore")
                if "tcpdump" not in cmdline or work_prefix not in cmdline or "owrt_" not in cmdline:
                    continue
                status_txt = (entry / "status").read_text(encoding="utf-8", errors="ignore")
                m_ppid = re.search(r"^PPid:\s+(\d+)", status_txt, re.MULTILINE)
                if m_ppid and int(m_ppid.group(1)) == 1:
                    os.kill(pid, signal.SIGINT)
                    orphan_pids.append(pid)
            except OSError:
                continue
    if orphan_pids:
        time.sleep(0.3)
        for pid in orphan_pids:
            if (proc_root / str(pid)).exists():
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
    if work_dir.is_dir():
        my_pid = os.getpid()
        for stale in work_dir.glob("owrt_*"):
            m_owner = re.match(r"^owrt_(\d+)_", stale.name)
            if m_owner:
                owner_pid = int(m_owner.group(1))
                if owner_pid == my_pid:
                    continue
                # Preserve active captures owned by a concurrent live daemon/instance
                if proc_root.is_dir() and (proc_root / str(owner_pid)).exists():
                    continue
            stale.unlink(missing_ok=True)
    return len(orphan_pids)


def _set_sacrificial_oom_score(score: int = 300) -> None:
    """
    Ensure probe agent (`+200`) and transient `tcpdump` capture children (`+300`) are reclaimed
    before critical OpenWrt wireless/DHCP daemons (`wpad`, `hostapd`, `dnsmasq`, `netifd`).
    """
    try:
        Path("/proc/self/oom_score_adj").write_text(f"{int(score)}\n", encoding="utf-8")
    except OSError:
        pass


def _interruptible_sleep(seconds: float) -> None:
    deadline = time.monotonic() + max(0.0, float(seconds))
    while not _STOP_REQUESTED:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        time.sleep(min(0.25, rem))


def _terminate_pg_fast(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "posix":
        for sig, wait_s in ((signal.SIGINT, 1.2), (signal.SIGKILL, 0.8)):
            try:
                os.killpg(proc.pid, sig)
            except OSError:
                break
            t_end = time.monotonic() + wait_s
            while time.monotonic() < t_end:
                if proc.poll() is not None:
                    return
                time.sleep(0.1)
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass


def run_bounded_tcpdump(cmd: List[str], timeout_sec: float) -> subprocess.CompletedProcess:
    """
    Run `tcpdump` in an isolated POSIX process group with sub-2s `SIGINT -> SIGKILL`
    teardown (well inside OpenWrt `procd`'s 5s stop timeout) so restarts, timeouts, or
    SSH disconnects never leak zombie `tcpdump` processes on BusyBox OpenWrt routers.
    """
    global _ACTIVE_CAPTURE_PGID
    if _STOP_REQUESTED:
        return subprocess.CompletedProcess(cmd, -signal.SIGINT, "", "stopped_before_spawn")

    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
        popen_kwargs["preexec_fn"] = lambda: _set_sacrificial_oom_score(300)

    proc = subprocess.Popen(cmd, **popen_kwargs)
    if os.name == "posix":
        _ACTIVE_CAPTURE_PGID = proc.pid
    try:
        deadline = time.monotonic() + max(1.0, float(timeout_sec))
        while proc.poll() is None:
            if _STOP_REQUESTED or time.monotonic() >= deadline:
                _terminate_pg_fast(proc)
                break
            time.sleep(0.25)
        out, err = proc.communicate(timeout=2.0)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    except Exception:
        _terminate_pg_fast(proc)
        out, err = proc.communicate()
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    finally:
        _ACTIVE_CAPTURE_PGID = None


def snapshot_openwrt_conntrack(max_entries: int = 2048) -> List[Dict[str, Any]]:
    """
    Parse `/proc/net/nf_conntrack` on OpenWrt / Linux gateways to extract bidirectional byte counters
    for active TCP/UDP flows without spawning external subprocesses.
    """
    if not CONNTRACK_PROC_PATH.exists():
        return []
    entries: List[Dict[str, Any]] = []
    kv_re = re.compile(r"(\w+)=([^\s]+)")
    try:
        with CONNTRACK_PROC_PATH.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if len(entries) >= max_entries:
                    break
                parts = line.strip().split()
                if len(parts) < 6:
                    continue
                proto = parts[2].lower()
                if proto not in ("tcp", "udp"):
                    continue
                kvs = kv_re.findall(line)
                src_ips = [v for k, v in kvs if k == "src"]
                dst_ips = [v for k, v in kvs if k == "dst"]
                sports = [v for k, v in kvs if k == "sport"]
                dports = [v for k, v in kvs if k == "dport"]
                bytes_list = [v for k, v in kvs if k == "bytes"]
                pkts_list = [v for k, v in kvs if k == "packets"]
                if len(src_ips) >= 1 and len(dst_ips) >= 1 and len(sports) >= 1 and len(dports) >= 1:
                    entries.append(
                        {
                            "proto": proto,
                            "src": src_ips[0],
                            "dst": dst_ips[0],
                            "sport": int(sports[0]),
                            "dport": int(dports[0]),
                            "orig_bytes": int(bytes_list[0]) if len(bytes_list) >= 1 else 0,
                            "reply_bytes": int(bytes_list[1]) if len(bytes_list) >= 2 else 0,
                            "orig_pkts": int(pkts_list[0]) if len(pkts_list) >= 1 else 0,
                            "reply_pkts": int(pkts_list[1]) if len(pkts_list) >= 2 else 0,
                        }
                    )
    except Exception:
        return []
    return entries


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="janusflow-openwrt-probe",
        description="JanusFlow Edge OpenWrt / Linux Gateway FlowSketch v2 Probe Agent",
    )
    ap.add_argument("--endpoint", default=None, help=f"Gateway URL (default: {DEFAULT_PUBLIC_ENDPOINT})")
    ap.add_argument("--api-key", default=None, help="API Key (or env JANUSFLOW_API_KEY / CLAW_API_KEY)")
    ap.add_argument("--secret", default=None, help="HMAC Sign Secret (or env JANUSFLOW_SIGN_SECRET / CLAW_SIGN_SECRET)")
    ap.add_argument("--iface", default="br-lan", help="OpenWrt capture interface (e.g. br-lan, eth0, pppoe-wan)")
    ap.add_argument("--device-id", default="openwrt-gw-01", help="Unique gateway identifier")
    ap.add_argument("--local-cidr", default="10.0.0.0/8", help="Comma-separated LAN CIDRs")
    ap.add_argument("--interval", type=int, default=60, help="Capture window in seconds (default 60)")
    ap.add_argument("--snaplen", type=int, default=256, help="Header snaplen in bytes (default 256)")
    ap.add_argument("--ring-kb", type=int, default=256, help="Bounded kernel AF_PACKET ring buffer in KiB (default 256)")
    ap.add_argument("--max-packets", type=int, default=48000, help="Hard per-window packet cap to prevent RAM directory exhaustion (default 48000)")
    ap.add_argument("--min-free-ram-mb", type=float, default=16.0, help="Pause capture window if router available RAM drops below threshold MiB (default 16.0)")
    ap.add_argument("--mode", choices=["both", "profile", "pcdn"], default="both")
    ap.add_argument("--include-conntrack", action="store_true", help="Attach /proc/net/nf_conntrack byte counters")
    ap.add_argument("--work-dir", default="/var/run/janusflow", help="In-memory working directory")
    ap.add_argument("--once", action="store_true", help="Run one window and exit")
    ap.add_argument("--self-test", action="store_true", help="Run offline FlowSketch v2 self-test and exit")
    args = ap.parse_args()

    if args.self_test:
        demo_pcap = build_synthetic_demo_pcap_bytes(include_tso_superframe=True)
        recs = parse_capture_bytes_to_flow_records(demo_pcap, filename="openwrt_selftest.pcap")
        print(
            json.dumps(
                {
                    "status": "ok",
                    "agent": "janusflow-openwrt-probe",
                    "flows_extracted": len(recs),
                    "sample_sni": recs[0].get("sni") if recs else None,
                    "conntrack_readable": CONNTRACK_PROC_PATH.exists(),
                    "available_ram_mb": read_available_ram_mb(),
                    "ring_kb": max(64, int(args.ring_kb)),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    creds = load_credentials(endpoint=args.endpoint, api_key=args.api_key, sign_secret=args.secret)
    client = ClawNexusClient(
        endpoint=creds["endpoint"],
        api_key=creds["api_key"],
        sign_secret=creds["sign_secret"],
        spki_pins=creds["spki_pins"],
        timeout=60.0,
    )

    tcpdump_bin = shutil.which("tcpdump")
    if not tcpdump_bin:
        print(
            json.dumps(
                {
                    "status": "error",
                    "message": "tcpdump not found. Run: opkg update && opkg install tcpdump-mini",
                }
            ),
            file=sys.stderr,
        )
        return 1

    work_dir = Path(args.work_dir)
    try:
        work_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        work_dir = Path("/tmp/janusflow_openwrt")
        work_dir.mkdir(parents=True, exist_ok=True)

    def _handle_stop_signal(signum: int, _frame: Any) -> None:
        global _STOP_REQUESTED
        _STOP_REQUESTED = True
        pgid = _ACTIVE_CAPTURE_PGID
        if pgid is not None and os.name == "posix":
            try:
                os.killpg(pgid, signal.SIGINT)
            except OSError:
                pass

    signal.signal(signal.SIGTERM, _handle_stop_signal)
    signal.signal(signal.SIGINT, _handle_stop_signal)
    _set_sacrificial_oom_score(200)
    reap_stale_probe_tcpdumps(work_dir)

    cycle = 0
    while not _STOP_REQUESTED:
        cycle += 1
        avail_mb = read_available_ram_mb()
        if avail_mb is not None and avail_mb < float(args.min_free_ram_mb):
            reap_stale_probe_tcpdumps(work_dir)
            print(
                json.dumps(
                    {
                        "event": "low_ram_guard_backoff",
                        "cycle": cycle,
                        "available_ram_mb": avail_mb,
                        "min_free_ram_mb": float(args.min_free_ram_mb),
                        "note": "Yielding capture cycle to protect OpenWrt wpad/hostapd Wi-Fi AP and dnsmasq DHCP.",
                    },
                    ensure_ascii=False,
                ),
                file=sys.stderr,
            )
            if args.once:
                return 0
            _interruptible_sleep(min(15.0, max(3.0, float(args.interval) * 0.25)))
            continue

        pcap_p = work_dir / f"owrt_{os.getpid()}_{cycle}.pcap"
        fsk_p = work_dir / f"owrt_{os.getpid()}_{cycle}.v2.fsk.jsonl.gz"
        try:
            win_sec = max(5, int(args.interval))
            ring_kb = max(64, min(2048, int(args.ring_kb)))
            max_pkts = max(1000, int(args.max_packets))
            cmd = [
                tcpdump_bin,
                "-i",
                args.iface,
                "-nn",
                "-U",
                "-B",
                str(ring_kb),
                "-c",
                str(max_pkts),
                "-s",
                str(max(128, int(args.snaplen))),
                "-G",
                str(win_sec),
                "-W",
                "1",
                "-w",
                str(pcap_p),
                "ip",
                "or",
                "ip6",
                "or",
                "pppoes",
                "or",
                "vlan",
            ]
            run_bounded_tcpdump(cmd, timeout_sec=win_sec + 12.0)
            if _STOP_REQUESTED:
                break
            if not pcap_p.exists() or pcap_p.stat().st_size <= 24:
                if args.once:
                    return 0
                _interruptible_sleep(2.0)
                continue

            sketch_meta = convert_pcap_file_to_flowsketch_gz(pcap_p, output_path=fsk_p)
            pcap_p.unlink(missing_ok=True)

            fields: Dict[str, str] = {"device_id": args.device_id}
            if args.local_cidr.strip():
                fields["local_cidr"] = args.local_cidr.strip()
            if args.include_conntrack:
                ct_rows = snapshot_openwrt_conntrack()
                if ct_rows:
                    fields["conntrack_bytes_json"] = json.dumps(ct_rows, separators=(",", ":"))

            report: Dict[str, Any] = {
                "ts": int(time.time()),
                "cycle": cycle,
                "device_id": args.device_id,
                "iface": args.iface,
                "sketch_meta": sketch_meta,
            }
            if args.mode in ("both", "profile"):
                st_p, res_p = client.upload_multipart("/api/v2/traffic/profile-period", file_path=fsk_p, fields=fields)
                report["profile_status"] = st_p
                report["profile"] = res_p
            if args.mode in ("both", "pcdn"):
                st_c, res_c = client.upload_multipart("/api/v2/traffic/pcdn-scan", file_path=fsk_p, fields=fields)
                report["pcdn_status"] = st_c
                report["pcdn"] = res_c

            print(json.dumps(report, ensure_ascii=False))
        finally:
            pcap_p.unlink(missing_ok=True)
            fsk_p.unlink(missing_ok=True)

        if args.once:
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
