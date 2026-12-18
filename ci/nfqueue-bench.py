#!/usr/bin/env python3
"""Linux NFQUEUE 320 A/B benchmark across Direct, SS AEAD UDP, and Hysteria2 UDP.

Sets up an isolated 3-netns LAN -> honk -> WAN gateway topology with `/opt/bench/bin/shoes`
as upstream proxy server and measures ambiguous LAN-forwarded UDP performance under
`nfqueue_enable: true` vs `nfqueue_enable: false`:
  - direct:   `domain(suffix: example.invalid) -> proxy; fallback: direct`
  - ss_aead:  `domain(suffix: example.invalid) -> direct; dip(203.0.113.10/32) -> proxy`
  - hy2:      `domain(suffix: example.invalid) -> direct; dip(203.0.113.10/32) -> proxy`

For each scenario, measures:
  1. First-packet delivery rate & RTT P50/P95/P99 across 200 new ambiguous UDP flows
  2. High-concurrency ambiguous UDP CPS (8 workers)
  3. Steady-state 64B UDP Echo PPS & P50/P99
  4. Steady-state 1200B QUIC-like UDP bidirectional throughput (Mbps) & loss%
  5. honk-core CPU% and Peak HWM / RSS
"""

import argparse
import base64
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

NS_LAN = "nfq_lan"
NS_PROXY = "nfq_proxy"
NS_WAN = "nfq_wan"
UPSTREAM_IP = "10.221.0.2"
TARGET_IP = "203.0.113.10"
ECHO_PORT = 19001
SS_PORT = 18388
HY2_PORT = 18443
SS_METHOD = "aes-128-gcm"
SS_PASSWORD = "honk-nfqueue-bench-ss-pass"
HY2_PASSWORD = "honk-nfqueue-bench-hy2-pass"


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

    ns_exec(NS_WAN, ["ip", "addr", "add", f"{UPSTREAM_IP}/24", "dev", "nfq_wan0"])
    ns_exec(NS_WAN, ["ip", "addr", "add", f"{TARGET_IP}/32", "dev", "lo"])
    ns_exec(NS_WAN, ["ip", "link", "set", "nfq_wan0", "up"])
    ns_exec(NS_WAN, ["ip", "route", "add", "10.220.0.0/24", "via", "10.221.0.1"])

    ns_exec(NS_LAN, ["ping", "-c", "1", "-W", "2", TARGET_IP], capture=True)


def generate_tls_cert(workdir: Path):
    cert = workdir / "bench.crt"
    key = workdir / "bench.key"
    run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "7",
            "-nodes",
            "-subj",
            "/CN=bench.internal",
            "-addext",
            "subjectAltName=DNS:bench.internal,IP:10.221.0.2",
        ],
        capture=True,
    )
    return cert, key


def start_shoes_upstream(shoes_bin: Path, workdir: Path):
    cert, key = generate_tls_cert(workdir)
    cfg = workdir / "shoes_nfq.yaml"
    cfg.write_text(
        f'- address: "{UPSTREAM_IP}:{SS_PORT}"\n'
        f'  protocol:\n'
        f'    type: shadowsocks\n'
        f'    cipher: "{SS_METHOD}"\n'
        f'    password: "{SS_PASSWORD}"\n'
        f'    udp_enabled: true\n'
        f'  rules:\n'
        f'    - mask: 0.0.0.0/0\n'
        f'      action: allow\n'
        f'      client_chain: direct\n\n'
        f'- address: "{UPSTREAM_IP}:{HY2_PORT}"\n'
        f'  transport: quic\n'
        f'  protocol:\n'
        f'    type: hysteria2\n'
        f'    password: "{HY2_PASSWORD}"\n'
        f'    udp_enabled: true\n'
        f'  quic_settings:\n'
        f'    cert: "{cert}"\n'
        f'    key: "{key}"\n'
        f'    alpn_protocols: h3\n'
        f'  rules:\n'
        f'    - mask: 0.0.0.0/0\n'
        f'      action: allow\n'
        f'      client_chain: direct\n'
    )
    log = (workdir / "shoes.log").open("w")
    proc = subprocess.Popen(
        [
            "ip",
            "netns",
            "exec",
            NS_WAN,
            "sh",
            "-c",
            f"ulimit -n 524288 2>/dev/null || true; exec '{shoes_bin}' '{cfg}'",
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    time.sleep(0.8)
    if proc.poll() is not None:
        log.close()
        raise RuntimeError(f"shoes exited early:\n{(workdir / 'shoes.log').read_text()}")
    return proc, log


def write_honk_config(cfg_path: Path, data_dir: Path, proto: str, nfqueue_enable: bool):
    if proto == "direct":
        outbounds = [
            {
                "type": "socks",
                "tag": "dummy",
                "server": "127.0.0.1",
                "server_port": 1,
            }
        ]
        rules = [
            {"ip_cidr": [f"{UPSTREAM_IP}/32"], "outbound": "direct", "must": True},
            {"domain_suffix": ["example.invalid"], "outbound": "proxy"},
        ]
    elif proto == "ss_aead":
        outbounds = [
            {
                "type": "shadowsocks",
                "tag": "ss_node",
                "server": UPSTREAM_IP,
                "server_port": SS_PORT,
                "method": SS_METHOD,
                "password": SS_PASSWORD,
            }
        ]
        rules = [
            {"ip_cidr": [f"{UPSTREAM_IP}/32"], "outbound": "direct", "must": True},
            {"domain_suffix": ["example.invalid"], "outbound": "direct"},
            {"ip_cidr": [f"{TARGET_IP}/32"], "outbound": "proxy"},
        ]
    elif proto == "hy2":
        outbounds = [
            {
                "type": "hysteria2",
                "tag": "hy2_node",
                "server": UPSTREAM_IP,
                "server_port": HY2_PORT,
                "password": HY2_PASSWORD,
                "tls": {
                    "enabled": True,
                    "server_name": "bench.internal",
                    "insecure": True,
                },
            }
        ]
        rules = [
            {"ip_cidr": [f"{UPSTREAM_IP}/32"], "outbound": "direct", "must": True},
            {"domain_suffix": ["example.invalid"], "outbound": "direct"},
            {"ip_cidr": [f"{TARGET_IP}/32"], "outbound": "proxy"},
        ]
    else:
        raise ValueError(f"unknown proto: {proto}")

    outbounds.extend([
        {
            "type": "selector",
            "tag": "proxy",
            "filters": ["name(regex: '.*')"],
        },
        {"type": "direct", "tag": "direct"},
    ])
    payload = {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "ebpf",
                "tag": "ebpf-in",
                "lan_interface": ["p_lan0"],
                "wan_interface": ["p_wan0"],
                "dial_mode": "domain",
                "auto_config_kernel_parameter": False,
                "nfqueue_enable": nfqueue_enable,
            }
        ],
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": "direct",
        },
        "experimental": {
            "runtime": {
                "data_dir": str(data_dir),
                "udp_warm_node_count": 0,
                "preconnect_node_count": 0,
            },
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "secret": "",
                "default_mode": "Rule",
            }
        },
    }
    cfg_path.write_text(json.dumps(payload, indent=2) + "\n")


def write_singbox_config(cfg_path: Path, proto: str):
    if proto == "direct":
        outbounds = [{"type": "direct", "tag": "direct"}]
        rules = [
            {"ip_cidr": [f"{UPSTREAM_IP}/32"], "outbound": "direct"},
            {"domain_suffix": ["example.invalid"], "outbound": "direct"},
        ]
    elif proto == "ss_aead":
        outbounds = [
            {
                "type": "shadowsocks",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": SS_PORT,
                "method": SS_METHOD,
                "password": SS_PASSWORD,
            },
            {"type": "direct", "tag": "direct"},
        ]
        rules = [
            {"ip_cidr": [f"{UPSTREAM_IP}/32"], "outbound": "direct"},
            {"domain_suffix": ["example.invalid"], "outbound": "direct"},
            {"ip_cidr": [f"{TARGET_IP}/32"], "outbound": "target"},
        ]
    elif proto == "hy2":
        outbounds = [
            {
                "type": "hysteria2",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": HY2_PORT,
                "password": HY2_PASSWORD,
                "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
            },
            {"type": "direct", "tag": "direct"},
        ]
        rules = [
            {"ip_cidr": [f"{UPSTREAM_IP}/32"], "outbound": "direct"},
            {"domain_suffix": ["example.invalid"], "outbound": "direct"},
            {"ip_cidr": [f"{TARGET_IP}/32"], "outbound": "target"},
        ]
    else:
        raise ValueError(f"unknown proto: {proto}")

    cfg = {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "ebpf",
                "tag": "ebpf-in",
                "network": ["tcp", "udp"],
                "local": {"enabled": False},
                "shared": {
                    "enabled": True,
                    "data_plane": "socket_assign",
                    "interface": ["p_lan0"],
                    "dns_mode": "hijack",
                    "bypass_private_address": False,
                },
            }
        ],
        "outbounds": outbounds,
        "route": {
            "default_interface": "p_wan0",
            "rules": rules,
            "final": "direct",
        },
        "experimental": {
            "clash_api": {"external_controller": "127.0.0.1:9090"},
        },
    }
    cfg_path.write_text(json.dumps(cfg, indent=2))


def wait_honk_ready(honk_proc=None, log_path: Path = None, timeout_s=15.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if honk_proc is not None and honk_proc.poll() is not None:
            tail = log_path.read_text()[-1500:] if log_path and log_path.exists() else ""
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
    tail = log_path.read_text()[-1500:] if log_path and log_path.exists() else ""
    raise RuntimeError(f"honk clash_api did not become ready:\n{tail}")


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


def fetch_nft_nfqueue_present():
    res = ns_exec(
        NS_PROXY,
        ["nft", "list", "table", "inet", "honk_nfqueue"],
        check=False,
        capture=True,
    )
    return res.returncode == 0 and "honk_nfqueue" in (res.stdout or "")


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
import json, socket, sys, time
target_ip, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
payload = b"nfq-first-pkt-" + b"x" * 50
ok = 0
rtts = []
for i in range(count):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.08)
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
    return round(rtts[min(len(rtts) - 1, int(len(rtts) * p))], 3) if rtts else 0.0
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
        s.settimeout(0.08)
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
target_ip, port, pkt_size, workers, duration = (
    sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
)
payload = (b"nfq-steady-" + b"b" * pkt_size)[:pkt_size]
deadline = time.monotonic() + duration

def worker():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.08)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    # Warm up first packet so verdict completes before steady-state measurement.
    try:
        s.sendto(payload, (target_ip, port))
        s.recvfrom(4096)
    except OSError:
        pass
    ok = 0
    drops = 0
    rtts = []
    while time.monotonic() < deadline:
        t0 = time.perf_counter()
        try:
            s.sendto(payload, (target_ip, port))
            data, _ = s.recvfrom(4096)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if len(data) == len(payload):
                ok += 1
                if len(rtts) < 5000:
                    rtts.append(dt_ms)
            else:
                drops += 1
        except OSError:
            drops += 1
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
pps = total_ok / elapsed
# Bidirectional echo moves pkt_size * 2 bytes per round-trip
mbps = (total_ok * pkt_size * 2 * 8) / elapsed / 1e6
loss_pct = (total_drops * 100.0 / (total_ok + total_drops)) if (total_ok + total_drops) else 100.0
print(json.dumps({
    "pps": round(pps, 1),
    "mbps": round(mbps, 1),
    "loss_pct": round(loss_pct, 2),
    "p50_ms": pct(0.50),
    "p99_ms": pct(0.99),
}))
"""



UDP_SINK_C = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    int port = atoi(argv[1]);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    int rcvbuf = 16 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct timeval tv = {0, 100000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        return 1;
    }

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    enum { BATCH = 64 };
    static unsigned char bufs[BATCH][2048];
    struct iovec iovs[BATCH];
    struct mmsghdr msgs[BATCH];
    for (int i = 0; i < BATCH; i++) {
        memset(&msgs[i], 0, sizeof(msgs[i]));
        iovs[i].iov_base = bufs[i];
        iovs[i].iov_len = sizeof(bufs[i]);
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    uint64_t pkts = 0, bytes = 0;
    double first_ts = 0.0, last_ts = 0.0;
    while (!g_stop) {
        int n = recvmmsg(fd, msgs, BATCH, 0, NULL);
        if (n > 0) {
            double t = now_sec();
            if (first_ts == 0.0) first_ts = t;
            last_ts = t;
            for (int i = 0; i < n; i++) {
                pkts++;
                bytes += msgs[i].msg_len;
            }
        }
    }
    double elapsed = (last_ts > first_ts) ? (last_ts - first_ts) : 1.0;
    double mbps = (bytes * 8.0) / elapsed / 1e6;
    printf("{\"rx_pkts\": %llu, \"rx_bytes\": %llu, \"elapsed_s\": %.3f, \"rx_mbps\": %.1f}\n",
           (unsigned long long)pkts, (unsigned long long)bytes, elapsed, mbps);
    fflush(stdout);
    close(fd);
    return 0;
}
"""

UDP_BLAST_C = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

struct worker_arg {
    const char *ip;
    int port;
    int pkt_size;
    double duration;
    uint64_t tx_pkts;
    uint64_t tx_bytes;
};

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static void *worker_fn(void *p) {
    struct worker_arg *arg = (struct worker_arg *)p;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int sndbuf = 8 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(arg->port);
    inet_pton(AF_INET, arg->ip, &dst.sin_addr);
    connect(fd, (struct sockaddr *)&dst, sizeof(dst));

    unsigned char payload[1500];
    memset(payload, 'U', sizeof(payload));
    // Warm up first packet so NFQUEUE verdict completes before streaming.
    send(fd, payload, arg->pkt_size, 0);
    usleep(30000);

    enum { BATCH = 64 };
    struct iovec iovs[BATCH];
    struct mmsghdr msgs[BATCH];
    for (int i = 0; i < BATCH; i++) {
        memset(&msgs[i], 0, sizeof(msgs[i]));
        iovs[i].iov_base = payload;
        iovs[i].iov_len = arg->pkt_size;
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    double end = now_sec() + arg->duration;
    uint64_t pkts = 0;
    while (now_sec() < end) {
        int n = sendmmsg(fd, msgs, BATCH, 0);
        if (n > 0) pkts += n;
    }
    close(fd);
    arg->tx_pkts = pkts;
    arg->tx_bytes = pkts * (uint64_t)arg->pkt_size;
    return NULL;
}

int main(int argc, char **argv) {
    const char *ip = argv[1];
    int port = atoi(argv[2]);
    int pkt_size = atoi(argv[3]);
    int workers = atoi(argv[4]);
    double duration = atof(argv[5]);

    pthread_t th[32];
    struct worker_arg args[32];
    if (workers > 32) workers = 32;
    double t0 = now_sec();
    for (int i = 0; i < workers; i++) {
        args[i].ip = ip;
        args[i].port = port;
        args[i].pkt_size = pkt_size;
        args[i].duration = duration;
        args[i].tx_pkts = 0;
        args[i].tx_bytes = 0;
        pthread_create(&th[i], NULL, worker_fn, &args[i]);
    }
    uint64_t total_pkts = 0, total_bytes = 0;
    for (int i = 0; i < workers; i++) {
        pthread_join(th[i], NULL);
        total_pkts += args[i].tx_pkts;
        total_bytes += args[i].tx_bytes;
    }
    double elapsed = now_sec() - t0;
    double mbps = (total_bytes * 8.0) / elapsed / 1e6;
    printf("{\"tx_pkts\": %llu, \"tx_bytes\": %llu, \"tx_mbps\": %.1f}\n",
           (unsigned long long)total_pkts, (unsigned long long)total_bytes, mbps);
    return 0;
}
"""


def compile_udp_tools(workdir: Path):
    sink_c = workdir / "udp_sink.c"
    blast_c = workdir / "udp_blast.c"
    sink_bin = workdir / "udp_sink"
    blast_bin = workdir / "udp_blast"
    sink_c.write_text(UDP_SINK_C)
    blast_c.write_text(UDP_BLAST_C)
    run(["cc", "-O2", "-o", str(sink_bin), str(sink_c)])
    run(["cc", "-O2", "-pthread", "-o", str(blast_bin), str(blast_c)])
    return sink_bin, blast_bin


def run_oneway_udp_bw(sink_bin: Path, blast_bin: Path, duration: int, port: int = 19003):
    sink_proc = subprocess.Popen(
        ["ip", "netns", "exec", NS_WAN, str(sink_bin), str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.2)
    try:
        r_blast = ns_exec(
            NS_LAN,
            [str(blast_bin), TARGET_IP, str(port), "1200", "4", str(duration)],
            capture=True,
            timeout=duration + 20,
        )
        time.sleep(0.25)
    finally:
        sink_proc.send_signal(signal.SIGTERM)
        sink_out, _ = sink_proc.communicate(timeout=5)
    tx = json.loads(r_blast.stdout.strip().splitlines()[-1])
    rx = json.loads(sink_out.strip().splitlines()[-1]) if sink_out.strip() else {"rx_pkts": 0, "rx_mbps": 0.0}
    tx_pkts = max(1, tx.get("tx_pkts", 0))
    rx_pkts = rx.get("rx_pkts", 0)
    loss_pct = max(0.0, round((1.0 - rx_pkts / tx_pkts) * 100.0, 2))
    return {
        "rx_mbps": rx.get("rx_mbps", 0.0),
        "tx_mbps": tx.get("tx_mbps", 0.0),
        "rx_pkts": rx_pkts,
        "tx_pkts": tx.get("tx_pkts", 0),
        "loss_pct": loss_pct,
    }


def run_udp_suite(engine_pid: int, sink_bin: Path, blast_bin: Path, duration: int):
    clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    _, _, cpu0 = read_proc_stats(engine_pid)
    t0 = time.monotonic()

    r_first = ns_exec(
        NS_LAN,
        ["python3", "-c", UDP_FIRST_PKT_SCRIPT, TARGET_IP, str(ECHO_PORT), "200"],
        capture=True,
        timeout=90,
    )
    first_pkt = json.loads(r_first.stdout)

    r_64 = ns_exec(
        NS_LAN,
        ["python3", "-c", UDP_STEADY_SCRIPT, TARGET_IP, str(ECHO_PORT), "64", "8", str(duration)],
        capture=True,
        timeout=duration + 30,
    )
    udp_64 = json.loads(r_64.stdout)

    _, _, cpu_b0 = read_proc_stats(engine_pid)
    t_b0 = time.monotonic()
    udp_1200 = run_oneway_udp_bw(sink_bin, blast_bin, duration)
    hwm_mib, rss_mib, cpu_b1 = read_proc_stats(engine_pid)

    r_cps = ns_exec(
        NS_LAN,
        ["python3", "-c", UDP_CPS_SCRIPT, TARGET_IP, str(ECHO_PORT), "8", str(duration)],
        capture=True,
        timeout=duration + 30,
    )
    udp_cps = json.loads(r_cps.stdout)

    bulk_cpu_pct = round(
        ((cpu_b1 - cpu_b0) / clk_tck) / max(0.1, time.monotonic() - t_b0) * 100.0, 1
    )
    overall_cpu_pct = round(
        ((cpu_b1 - cpu0) / clk_tck) / max(0.1, time.monotonic() - t0) * 100.0, 1
    )
    return {
        "first_packet": first_pkt,
        "udp_cps": udp_cps,
        "udp_64b": udp_64,
        "udp_1200b": udp_1200,
        "bulk_cpu_pct": bulk_cpu_pct,
        "overall_cpu_pct": overall_cpu_pct,
        "peak_hwm_mib": round(hwm_mib, 1),
        "rss_mib": round(rss_mib, 1),
    }


def bench_scenario(
    honk_bin: Path,
    ebpf_obj: Path,
    sink_bin: Path,
    blast_bin: Path,
    proto: str,
    nfqueue_enable: bool,
    duration: int,
    out_dir: Path,
):
    tag = f"honk_{proto}_{'nfq_on' if nfqueue_enable else 'nfq_off'}"
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"{tag}_"))
    cfg_path = tmp_dir / "config.json"
    data_dir = tmp_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    write_honk_config(cfg_path, data_dir, proto, nfqueue_enable)

    pin_dir = Path(f"/sys/fs/bpf/nfq_bench_{tag}")
    log_path = out_dir / f"{tag}.log"
    log_file = log_path.open("w")
    env = os.environ.copy()
    env["HONK_EBPF_OBJECT"] = str(ebpf_obj)
    start_sh = (
        "set -e; "
        "ulimit -n 524288 2>/dev/null || true; "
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
        metrics = run_udp_suite(honk_proc.pid, sink_bin, blast_bin, duration)
        return {
            "tag": tag,
            "engine": "honk",
            "mode": "NFQ ON (`320`)" if nfqueue_enable else "NFQ OFF",
            "proto": proto,
            "nfqueue_enable": nfqueue_enable,
            **metrics,
            "nft_table_present": fetch_nft_nfqueue_present(),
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
        shutil.rmtree(pin_dir, ignore_errors=True)


def bench_singbox_scenario(
    singbox_bin: Path,
    sink_bin: Path,
    blast_bin: Path,
    proto: str,
    duration: int,
    out_dir: Path,
):
    tag = f"singbox_{proto}_ebpf"
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"{tag}_"))
    cfg_path = tmp_dir / "config.json"
    write_singbox_config(cfg_path, proto)

    log_path = out_dir / f"{tag}.log"
    log_file = log_path.open("w")
    start_sh = (
        "set -e; "
        "ulimit -n 524288 2>/dev/null || true; "
        "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; "
        "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
        f"exec '{singbox_bin}' run -c '{cfg_path}'"
    )
    sb_proc = subprocess.Popen(
        ["ip", "netns", "exec", NS_PROXY, "sh", "-c", start_sh],
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )

    try:
        wait_honk_ready(honk_proc=sb_proc, log_path=log_path)
        time.sleep(0.3)
        metrics = run_udp_suite(sb_proc.pid, sink_bin, blast_bin, duration)
        return {
            "tag": tag,
            "engine": "sing-box",
            "mode": "eBPF (`socket_assign`)",
            "proto": proto,
            "nfqueue_enable": False,
            **metrics,
            "nft_table_present": False,
        }
    finally:
        sb_proc.send_signal(signal.SIGTERM)
        try:
            sb_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sb_proc.kill()
            sb_proc.wait()
        log_file.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        ns_exec(NS_PROXY, ["tc", "qdisc", "del", "dev", "p_lan0", "clsact"], check=False, capture=True)


def render_summary(results: list, kernel: str) -> str:
    lines = [
        "# Linux Gateway UDP Benchmark: `honk (NFQUEUE 320)` vs `sing-box (eBPF socket_assign)`",
        "",
        f"- **Kernel**: `{kernel}` | **Topology**: `nfq_lan -> gateway (p_lan0/p_wan0) -> nfq_wan (shoes)`",
        "- **Ambiguous LAN UDP routing**: every scenario includes a `domain` rule before target/fallback so every new LAN UDP flow traverses real gateway routing.",
        "",
        "| Protocol | Engine / Mode | First-Pkt Delivery (200) | First-Pkt P50 / P99 | Ambiguous UDP CPS (8w) | 64B Steady Echo (PPS / P99) | 1200B UDP Bandwidth (rx / loss) | Bulk CPU% | Peak HWM / RSS |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        fp = r["first_packet"]
        cps = r["udp_cps"]
        u64 = r["udp_64b"]
        u1200 = r["udp_1200b"]
        if u1200["rx_mbps"] >= 1000.0:
            bw_str = f"**{u1200['rx_mbps'] / 1000.0:.2f} Gbps** ({u1200['loss_pct']}%)"
        else:
            bw_str = f"**{u1200['rx_mbps']:.1f} Mbps** ({u1200['loss_pct']}%)"
        label = f"**{r['engine']}** {r['mode']}"
        lines.append(
            f"| **{r['proto']}** | {label} "
            f"| {fp['delivery_pct']:.1f}% ({fp['delivered']}/{fp['sent']}) "
            f"| {fp['p50_ms']} / {fp['p99_ms']} ms "
            f"| {cps['flows_per_sec']:.1f} /s (P99 {cps['p99_ms']} ms) "
            f"| {u64['pps']:.0f} PPS / {u64['p99_ms']} ms "
            f"| {bw_str} "
            f"| {r['bulk_cpu_pct']:.1f}% "
            f"| {r['peak_hwm_mib']} / {r['rss_mib']} MiB |"
        )
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--honk-bin", required=True)
    parser.add_argument("--ebpf-obj", required=True)
    parser.add_argument("--singbox-bin", default="")
    parser.add_argument("--shoes-bin", default="/opt/bench/bin/shoes")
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
    sink_bin, blast_bin = compile_udp_tools(out_dir)
    shoes_proc, shoes_log = start_shoes_upstream(Path(args.shoes_bin), out_dir)
    time.sleep(0.4)

    singbox_bin = Path(args.singbox_bin) if args.singbox_bin else None
    results = []
    try:
        for proto in ("direct", "ss_aead", "hy2"):
            for nfq in (True, False):
                results.append(
                    bench_scenario(
                        Path(args.honk_bin),
                        Path(args.ebpf_obj),
                        sink_bin,
                        blast_bin,
                        proto,
                        nfq,
                        args.duration,
                        out_dir,
                    )
                )
            if singbox_bin and singbox_bin.exists():
                results.append(
                    bench_singbox_scenario(
                        singbox_bin,
                        sink_bin,
                        blast_bin,
                        proto,
                        args.duration,
                        out_dir,
                    )
                )
        kernel = os.uname().release
        report = {"kernel": kernel, "results": results}
        (out_dir / "nfqueue-report.json").write_text(json.dumps(report, indent=2))
        summary = render_summary(results, kernel)
        (out_dir / "summary.md").write_text(summary)
        print(summary)
    finally:
        for p in (echo_proc, shoes_proc):
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        shoes_log.close()
        cleanup_netns()


if __name__ == "__main__":
    main()
