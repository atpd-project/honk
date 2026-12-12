#!/usr/bin/env python3
"""Linux NFQUEUE 320 A/B benchmark (nfqueue_enable: true vs false).

Sets up an isolated 3-netns LAN -> honk -> WAN gateway topology and measures
ambiguous LAN-forwarded UDP performance under `domain(...) -> proxy` + `fallback: direct`:
  1. First-packet delivery rate & RTT P50/P95/P99 across 1,000 new UDP flows
  2. High-concurrency ambiguous UDP new-flow rate (UDP CPS, 8 workers)
  3. Steady-state 64B UDP echo PPS & P99 after verdict
  4. Steady-state 1200B QUIC-like UDP throughput (iperf3 -u) + CPU% + Peak HWM
  5. Real NFQUEUE 320 proof (nftables table counters + honk /stats)
"""

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

NS_LAN = "nfq_lan"
NS_PROXY = "nfq_proxy"
NS_WAN = "nfq_wan"
TARGET_IP = "203.0.113.10"
ECHO_PORT = 19001
IPERF_PORT = 19002


def run(cmd, check=True, capture=False, timeout=None):
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
        timeout=timeout,
    )


def ns_exec(ns, cmd, **kwargs):
    return run(["ip", "netns", "exec", ns, *cmd], **kwargs)


def cleanup_netns():
    for ns in (NS_LAN, NS_PROXY, NS_WAN):
        run(["ip", "netns", "del", ns], check=False, capture=True)
    for link in ("nfq_lan0", "nfq_wan0"):
        run(["ip", "link", "del", link], check=False, capture=True)


def setup_topology():
    cleanup_netns()
    for ns in (NS_LAN, NS_PROXY, NS_WAN):
        run(["ip", "netns", "add", ns])
        ns_exec(ns, ["ip", "link", "set", "lo", "up"])

    run(["ip", "link", "add", "nfq_lan0", "type", "veth", "peer", "name", "p_lan0"])
    run(["ip", "link", "set", "nfq_lan0", "netns", NS_LAN])
    run(["ip", "link", "set", "p_lan0", "netns", NS_PROXY])

    run(["ip", "link", "add", "p_wan0", "type", "veth", "peer", "name", "nfq_wan0"])
    run(["ip", "link", "set", "p_wan0", "netns", NS_PROXY])
    run(["ip", "link", "set", "nfq_wan0", "netns", NS_WAN])

    ns_exec(NS_LAN, ["ip", "addr", "add", "10.220.0.2/24", "dev", "nfq_lan0"])
    ns_exec(NS_LAN, ["ip", "link", "set", "nfq_lan0", "up"])
    ns_exec(NS_LAN, ["ip", "route", "add", "default", "via", "10.220.0.1"])

    ns_exec(NS_PROXY, ["ip", "addr", "add", "10.220.0.1/24", "dev", "p_lan0"])
    ns_exec(NS_PROXY, ["ip", "link", "set", "p_lan0", "up"])
    ns_exec(NS_PROXY, ["ip", "addr", "add", "10.221.0.1/24", "dev", "p_wan0"])
    ns_exec(NS_PROXY, ["ip", "link", "set", "p_wan0", "up"])
    ns_exec(NS_PROXY, ["ip", "route", "add", "default", "via", "10.221.0.2"])
    ns_exec(NS_PROXY, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
    ns_exec(NS_PROXY, ["sysctl", "-q", "-w", "net.ipv4.conf.all.rp_filter=0"])
    ns_exec(NS_PROXY, ["sysctl", "-q", "-w", "net.ipv4.conf.p_lan0.rp_filter=0"])
    ns_exec(NS_PROXY, ["sysctl", "-q", "-w", "net.ipv4.conf.p_wan0.rp_filter=0"])

    ns_exec(NS_WAN, ["ip", "addr", "add", "10.221.0.2/24", "dev", "nfq_wan0"])
    ns_exec(NS_WAN, ["ip", "addr", "add", f"{TARGET_IP}/32", "dev", "lo"])
    ns_exec(NS_WAN, ["ip", "link", "set", "nfq_wan0", "up"])
    ns_exec(NS_WAN, ["ip", "route", "add", "10.220.0.0/24", "via", "10.221.0.1"])

    # Disable offloads on veth if needed for clean checksum/nfqueue behavior; keep GSO/GRO enabled
    ns_exec(NS_LAN, ["ping", "-c", "1", "-W", "2", TARGET_IP], capture=True)


def write_honk_config(cfg_path: Path, data_dir: Path, nfqueue_enable: bool):
    val = "true" if nfqueue_enable else "false"
    cfg_path.write_text(
        f"""global {{
    lan_interface: p_lan0
    wan_interface: p_wan0
    log_level: warn
    dial_mode: domain
    allow_insecure: true
    auto_config_kernel_parameter: false
    nfqueue_enable: {val}
    data_dir: '{data_dir}'
    udp_warm_node_count: 0
    preconnect_node_count: 0
}}

experimental {{
    clash_api {{
        external_controller: '127.0.0.1:9090'
    }}
}}

node {{
    dummy: 'socks5://127.0.0.1:1'
}}

group {{
    proxy {{
        filter: name(dummy)
        policy: fixed(0)
    }}
}}

routing {{
    domain(suffix: example.invalid) -> proxy
    fallback: direct
}}
"""
    )


def wait_honk_ready(honk_proc=None, log_path: Path = None, timeout_s=15.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if honk_proc is not None and honk_proc.poll() is not None:
            tail = log_path.read_text(errors="replace")[-2000:] if log_path and log_path.exists() else ""
            raise RuntimeError(f"honk exited early (rc={honk_proc.returncode}):\n{tail}")
        res = ns_exec(
            NS_PROXY,
            ["curl", "-fsS", "http://127.0.0.1:9090/version"],
            check=False,
            capture=True,
        )
        if res.returncode == 0:
            return
        time.sleep(0.1)
    tail = log_path.read_text(errors="replace")[-2000:] if log_path and log_path.exists() else ""
    raise RuntimeError(f"honk clash_api did not become ready within timeout:\n{tail}")


def read_proc_stats(pid: int):
    hwm_mib = 0.0
    rss_mib = 0.0
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                hwm_mib = int(line.split()[1]) / 1024.0
            elif line.startswith("VmRSS:"):
                rss_mib = int(line.split()[1]) / 1024.0
    except OSError:
        pass
    cpu_ticks = 0
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        cpu_ticks = int(fields[11]) + int(fields[12])
    except (OSError, IndexError, ValueError):
        pass
    return hwm_mib, rss_mib, cpu_ticks


def fetch_honk_stats():
    res = ns_exec(
        NS_PROXY,
        ["curl", "-fsS", "http://127.0.0.1:9090/stats"],
        check=False,
        capture=True,
    )
    if res.returncode == 0 and res.stdout:
        try:
            return json.loads(res.stdout)
        except json.JSONDecodeError:
            pass
    return {}


def fetch_nft_nfqueue_summary():
    res = ns_exec(
        NS_PROXY,
        ["nft", "list", "table", "inet", "honk_nfqueue"],
        check=False,
        capture=True,
    )
    return res.stdout.strip() if res.returncode == 0 else "(not installed)"


UDP_ECHO_SCRIPT = r"""
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 * 1024 * 1024)
s.bind(("0.0.0.0", port))
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(data, addr)
"""

UDP_FIRST_PKT_SCRIPT = r"""
import json, socket, statistics, sys, time
target_ip, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
payload = b"nfq-first-pkt-" + b"x" * 50
ok = 0
rtts = []
for i in range(count):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    t0 = time.perf_counter()
    try:
        s.sendto(payload, (target_ip, port))
        data, _ = s.recvfrom(2048)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if len(data) == len(payload):
            ok += 1
            rtts.append(dt_ms)
    except OSError:
        pass
    finally:
        s.close()
rtts.sort()
def pct(p):
    if not rtts:
        return 0.0
    idx = min(len(rtts) - 1, int(len(rtts) * p))
    return round(rtts[idx], 3)
print(json.dumps({
    "sent": count,
    "delivered": ok,
    "delivery_pct": round(ok * 100.0 / count, 2),
    "p50_ms": pct(0.50),
    "p95_ms": pct(0.95),
    "p99_ms": pct(0.99),
}))
"""

UDP_CPS_SCRIPT = r"""
import concurrent.futures, json, socket, sys, time
target_ip, port, workers, duration = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
payload = b"nfq-cps-" + b"a" * 56
deadline = time.monotonic() + duration

def worker():
    ok = 0
    drops = 0
    rtts = []
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        t0 = time.perf_counter()
        try:
            s.sendto(payload, (target_ip, port))
            data, _ = s.recvfrom(2048)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if len(data) == len(payload):
                ok += 1
                if len(rtts) < 5000:
                    rtts.append(dt_ms)
            else:
                drops += 1
        except OSError:
            drops += 1
        finally:
            s.close()
    return ok, drops, rtts

t_start = time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    results = list(ex.map(lambda _: worker(), range(workers)))
elapsed = time.perf_counter() - t_start
total_ok = sum(r[0] for r in results)
total_drops = sum(r[1] for r in results)
rtts = sorted(x for r in results for x in r[2])
def pct(p):
    return round(rtts[min(len(rtts) - 1, int(len(rtts) * p))], 3) if rtts else 0.0
print(json.dumps({
    "flows_ok": total_ok,
    "flows_drop": total_drops,
    "flows_per_sec": round(total_ok / elapsed, 1),
    "p50_ms": pct(0.50),
    "p95_ms": pct(0.95),
    "p99_ms": pct(0.99),
}))
"""

UDP_STEADY_SCRIPT = r"""
import concurrent.futures, json, socket, sys, time
target_ip, port, workers, duration = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
payload = b"nfq-steady-" + b"b" * 53
deadline = time.monotonic() + duration

def worker():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    # Warm up first packet so verdict completes before steady-state loop.
    try:
        s.sendto(payload, (target_ip, port))
        s.recvfrom(2048)
    except OSError:
        pass
    ok = 0
    rtts = []
    while time.monotonic() < deadline:
        t0 = time.perf_counter()
        try:
            s.sendto(payload, (target_ip, port))
            data, _ = s.recvfrom(2048)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if len(data) == len(payload):
                ok += 1
                if len(rtts) < 5000:
                    rtts.append(dt_ms)
        except OSError:
            pass
    s.close()
    return ok, rtts

t_start = time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    results = list(ex.map(lambda _: worker(), range(workers)))
elapsed = time.perf_counter() - t_start
total_ok = sum(r[0] for r in results)
rtts = sorted(x for r in results for x in r[1])
def pct(p):
    return round(rtts[min(len(rtts) - 1, int(len(rtts) * p))], 3) if rtts else 0.0
print(json.dumps({
    "pps": round(total_ok / elapsed, 1),
    "p50_ms": pct(0.50),
    "p99_ms": pct(0.99),
}))
"""


def run_iperf_udp(duration: int):
    res = ns_exec(
        NS_LAN,
        [
            "iperf3",
            "-c",
            TARGET_IP,
            "-p",
            str(IPERF_PORT),
            "-u",
            "-b",
            "0",
            "-l",
            "1200",
            "-t",
            str(duration),
            "-J",
        ],
        check=False,
        capture=True,
        timeout=duration + 25,
    )
    if res.returncode != 0:
        return {"mbps": 0.0, "loss_pct": 100.0, "error": (res.stdout or "")[-300:]}
    try:
        data = json.loads(res.stdout)
        end = data.get("end", {})
        sum_recv = end.get("sum_received") or end.get("sum") or {}
        mbps = round(float(sum_recv.get("bits_per_second", 0.0)) / 1e6, 1)
        loss_pct = round(float(sum_recv.get("lost_percent", 0.0)), 2)
        return {"mbps": mbps, "loss_pct": loss_pct}
    except Exception as e:
        return {"mbps": 0.0, "loss_pct": 100.0, "error": str(e)}


def bench_mode(honk_bin: Path, ebpf_obj: Path, nfqueue_enable: bool, duration: int, out_dir: Path):
    mode_name = "nfqueue_on" if nfqueue_enable else "nfqueue_off"
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"honk_{mode_name}_"))
    cfg_path = tmp_dir / "config.dae"
    data_dir = tmp_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    write_honk_config(cfg_path, data_dir, nfqueue_enable)

    pin_dir = Path(f"/sys/fs/bpf/nfq_bench_{mode_name}")
    shutil.rmtree(pin_dir, ignore_errors=True)
    pin_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / f"{mode_name}.log"
    log_file = log_path.open("w")
    env = os.environ.copy()
    env["HONK_EBPF_OBJECT"] = str(ebpf_obj)
    start_sh = (
        "set -e; "
        "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; "
        "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
        f"rm -rf '{pin_dir}' && mkdir -p '{pin_dir}'; "
        f"exec '{honk_bin}' -c '{cfg_path}' --data-dir '{data_dir}' "
        f"--bpf-object '{ebpf_obj}' --bpf-pin-root '{pin_dir}'"
    )
    honk_proc = subprocess.Popen(
        ["ip", "netns", "exec", NS_PROXY, "sh", "-c", start_sh],
        stdout=log_file,
        stderr=subprocess.STDOUT,
        env=env,
    )

    try:
        wait_honk_ready(honk_proc=honk_proc, log_path=log_path)
        clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        _, _, cpu0 = read_proc_stats(honk_proc.pid)
        t0 = time.monotonic()

        # 1. First-packet delivery & RTT across 1,000 new ambiguous LAN UDP flows
        r_first = ns_exec(
            NS_LAN,
            ["python3", "-c", UDP_FIRST_PKT_SCRIPT, TARGET_IP, str(ECHO_PORT), "1000"],
            capture=True,
            timeout=120,
        )
        first_pkt = json.loads(r_first.stdout)

        # 2. High-concurrency ambiguous UDP CPS (8 workers)
        r_cps = ns_exec(
            NS_LAN,
            ["python3", "-c", UDP_CPS_SCRIPT, TARGET_IP, str(ECHO_PORT), "8", str(duration)],
            capture=True,
            timeout=duration + 30,
        )
        udp_cps = json.loads(r_cps.stdout)

        # 3. Steady-state 64B UDP echo (8 workers)
        r_steady = ns_exec(
            NS_LAN,
            ["python3", "-c", UDP_STEADY_SCRIPT, TARGET_IP, str(ECHO_PORT), "8", str(duration)],
            capture=True,
            timeout=duration + 30,
        )
        udp_steady = json.loads(r_steady.stdout)

        # 4. Steady-state 1200B QUIC-like UDP throughput
        _, _, cpu_iperf0 = read_proc_stats(honk_proc.pid)
        t_iperf0 = time.monotonic()
        udp_1200 = run_iperf_udp(duration)
        hwm_mib, rss_mib, cpu_iperf1 = read_proc_stats(honk_proc.pid)
        iperf_cpu_pct = round(
            ((cpu_iperf1 - cpu_iperf0) / clk_tck) / max(0.1, time.monotonic() - t_iperf0) * 100.0,
            1,
        )
        total_cpu_pct = round(
            ((cpu_iperf1 - cpu0) / clk_tck) / max(0.1, time.monotonic() - t0) * 100.0,
            1,
        )

        stats = fetch_honk_stats()
        nft_table = fetch_nft_nfqueue_summary()

        return {
            "mode": mode_name,
            "nfqueue_enable": nfqueue_enable,
            "first_packet": first_pkt,
            "udp_cps": udp_cps,
            "udp_steady_64b": udp_steady,
            "udp_1200b": udp_1200,
            "iperf_honk_cpu_pct": iperf_cpu_pct,
            "overall_honk_cpu_pct": total_cpu_pct,
            "peak_hwm_mib": round(hwm_mib, 1),
            "rss_mib": round(rss_mib, 1),
            "nfqueue_stats": stats.get("nfqueue") or stats.get("udp_nfqueue") or {},
            "nft_table_present": "honk_nfqueue" in nft_table,
        }
    finally:
        honk_proc.send_signal(signal.SIGTERM)
        try:
            honk_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            honk_proc.kill()
            honk_proc.wait()
        log_file.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def render_summary(on: dict, off: dict, kernel: str) -> str:
    lines = [
        "# Linux NFQUEUE 320 A/B Benchmark (`nfqueue_enable: true` vs `false`)",
        "",
        f"- **Kernel**: `{kernel}` | **Topology**: `nfq_lan -> honk (p_lan0/p_wan0) -> nfq_wan`",
        "- **Rule**: `domain(suffix: example.invalid) -> proxy; fallback: direct` (forces every new LAN UDP flow through ambiguous-UDP staging)",
        "",
        "| Metric | `nfqueue_enable: true` (NFQUEUE 320) | `nfqueue_enable: false` (Userspace TPROXY) | Delta |",
        "|---|---:|---:|---:|",
        f"| **First-packet delivery (1000 flows)** | {on['first_packet']['delivery_pct']:.2f}% ({on['first_packet']['delivered']}/1000) | {off['first_packet']['delivery_pct']:.2f}% ({off['first_packet']['delivered']}/1000) | {on['first_packet']['delivery_pct'] - off['first_packet']['delivery_pct']:+.2f}pp |",
        f"| **First-packet RTT P50 / P95 / P99** | {on['first_packet']['p50_ms']} / {on['first_packet']['p95_ms']} / {on['first_packet']['p99_ms']} ms | {off['first_packet']['p50_ms']} / {off['first_packet']['p95_ms']} / {off['first_packet']['p99_ms']} ms | - |",
        f"| **Ambiguous UDP CPS (8 workers)** | **{on['udp_cps']['flows_per_sec']:.1f} flows/s** (P99 {on['udp_cps']['p99_ms']} ms, drops {on['udp_cps']['flows_drop']}) | {off['udp_cps']['flows_per_sec']:.1f} flows/s (P99 {off['udp_cps']['p99_ms']} ms, drops {off['udp_cps']['flows_drop']}) | {(on['udp_cps']['flows_per_sec'] / max(1.0, off['udp_cps']['flows_per_sec']) - 1) * 100:+.1f}% |",
        f"| **Steady-state 64B UDP Echo** | **{on['udp_steady_64b']['pps']:.1f} PPS** (P99 {on['udp_steady_64b']['p99_ms']} ms) | {off['udp_steady_64b']['pps']:.1f} PPS (P99 {off['udp_steady_64b']['p99_ms']} ms) | {(on['udp_steady_64b']['pps'] / max(1.0, off['udp_steady_64b']['pps']) - 1) * 100:+.1f}% |",
        f"| **Steady-state 1200B UDP Throughput** | **{on['udp_1200b']['mbps']:.1f} Mbps** (loss {on['udp_1200b']['loss_pct']}%) | {off['udp_1200b']['mbps']:.1f} Mbps (loss {off['udp_1200b']['loss_pct']}%) | {(on['udp_1200b']['mbps'] / max(1.0, off['udp_1200b']['mbps']) - 1) * 100:+.1f}% |",
        f"| **honk CPU% during 1200B UDP** | **{on['iperf_honk_cpu_pct']:.1f}%** | {off['iperf_honk_cpu_pct']:.1f}% | {on['iperf_honk_cpu_pct'] - off['iperf_honk_cpu_pct']:+.1f}pp |",
        f"| **Peak HWM / RSS (MiB)** | **{on['peak_hwm_mib']} / {on['rss_mib']} MiB** | {off['peak_hwm_mib']} / {off['rss_mib']} MiB | {on['peak_hwm_mib'] - off['peak_hwm_mib']:+.1f} MiB |",
        f"| **`inet honk_nfqueue` nftables active** | `{on['nft_table_present']}` | `{off['nft_table_present']}` | - |",
        "",
        "### NFQUEUE Verdict Stats (`/stats`)",
        "```json",
        json.dumps(on["nfqueue_stats"], indent=2),
        "```",
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--honk-bin", required=True)
    parser.add_argument("--ebpf-obj", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--duration", type=int, default=8)
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    setup_topology()

    echo_proc = subprocess.Popen(
        ["ip", "netns", "exec", NS_WAN, "python3", "-c", UDP_ECHO_SCRIPT, str(ECHO_PORT)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    iperf_proc = subprocess.Popen(
        ["ip", "netns", "exec", NS_WAN, "iperf3", "-s", "-p", str(IPERF_PORT)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)

    try:
        res_on = bench_mode(Path(args.honk_bin), Path(args.ebpf_obj), True, args.duration, out_dir)
        res_off = bench_mode(Path(args.honk_bin), Path(args.ebpf_obj), False, args.duration, out_dir)
        kernel = os.uname().release
        report = {"kernel": kernel, "nfqueue_on": res_on, "nfqueue_off": res_off}
        (out_dir / "nfqueue-report.json").write_text(json.dumps(report, indent=2))
        summary = render_summary(res_on, res_off, kernel)
        (out_dir / "summary.md").write_text(summary)
        print(summary)
    finally:
        for p in (echo_proc, iperf_proc):
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        cleanup_netns()


if __name__ == "__main__":
    main()
