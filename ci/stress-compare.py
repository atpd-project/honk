#!/usr/bin/env python3
"""Compare honk-core and sing-box under reproducible netns stress tests.

Creates three isolated network namespaces (ns_client -> ns_proxy -> ns_upstream)
so traffic passes cleanly through the proxy under test without touching host routes:
  1. Transparent datapath comparison: honk (eBPF + NFQUEUE) vs sing-box TUN
     (default Go stack / optional gVisor) and eBPF in Direct mode.
  2. Encrypted protocol forwarding comparison: VLESS+TLS, Shadowsocks
     (aes-128-gcm), and Snell v6 against local sing-box servers running in ns_upstream.
  3. Large-ruleset DNS filtering/caching, concurrent keep-alive connection RSS
     scaling, and post-idle memory recovery (jemalloc vs Go GC).
"""

from __future__ import annotations

import argparse
import base64
import bisect
import csv
import json
import math
import os
import re
import resource
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# RFC 5737 / isolated bench addressing inside netns only.
CLIENT_IP = "10.201.1.2"
PROXY_LAN_IP = "10.201.1.1"
PROXY_WAN_IP = "10.201.2.1"
UPSTREAM_IP = "10.201.2.2"
TARGET_IP = "203.0.113.10"

VLESS_PORT = 14431
SS_PORT = 14432
SNELL_PORT = 14433
VLESS_VISION_PORT = 14434
HY2_PORT = 14435
SS2022_PORT = 14436
TROJAN_PORT = 14437
VMESS_PORT = 14438
ANYTLS_PORT = 14439
TUIC_PORT = 14440
SB_UPSTREAM_OFFSET = 1000
SHOES_UPSTREAM_OFFSET = 2000
VLESS_UUID = "00000000-0000-4000-8000-000000000001"
SS_METHOD = "aes-128-gcm"
SS_PASSWORD = "honk-bench-ss-password"
SS2022_METHOD = "2022-blake3-aes-128-gcm"
SS2022_PSK = base64.b64encode(b"0123456789abcdef").decode()
SNELL_PSK = "honk-snell-v6-bench-psk"
HY2_PASSWORD = "honk-bench-hy2-password"
TROJAN_PASSWORD = "honk-bench-trojan-password"

SHOES_SUPPORTED = {"vless-tls", "vless-vision", "ss-aead", "snell-v6", "hy2"}
MEOW_SUPPORTED = {"direct", "vless-tls", "vless-vision", "ss-aead", "ss-2022", "snell-v6", "hy2", "trojan", "vmess", "anytls"}
CONCORD_SUPPORTED = {"direct", "vless-tls", "vless-vision", "ss-aead", "ss-2022", "snell-v6", "hy2", "trojan"}

NUM_EXACT_RULES = 550
NUM_SUFFIX_RULES = 550
REGEX_RULES = [
    r"^ads?[0-9]*\.bench-ad\.invalid$",
    r"^track(er|ing)?-.*\.bench-ad\.invalid$",
    r"^logger-.*\.dailymotion\.invalid$",
    r"^pixel\..*\.doubleclick\.invalid$",
    r"^adservice\..*\.invalid$",
    r"^metrics-[0-9]+\.invalid$",
    r"^telemetry\..*\.example\.invalid$",
    r"^banner-[a-z]+\.promo\.invalid$",
]

# Fast C responder for ns_upstream (UDP echo on :5202 + DNS authoritative on :53)
# so target latency and PPS limits never bottleneck before the proxy engine.
UPSTREAM_RESPONDER_C = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int bind_udp(const char *ip, uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); exit(1); }
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof(yes));
    int rcv = 4 * 1024 * 1024, snd = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) { exit(1); }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); exit(1); }
    return fd;
}

static void *echo_worker(void *arg) {
    const char *ip = (const char *)arg;
    int fd = bind_udp(ip, 5202);
    char buf[4096];
    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &plen);
        if (n > 0) sendto(fd, buf, (size_t)n, 0, (struct sockaddr *)&peer, plen);
    }
    return NULL;
}

static void *dns_worker(void *arg) {
    const char *ip = (const char *)arg;
    int fd = bind_udp(ip, 53);
    unsigned char buf[1500];
    unsigned char resp[1500];
    uint32_t target_be = inet_addr("203.0.113.10");
    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &plen);
        if (n < 12) continue;
        // Walk QNAME to end of question section.
        ssize_t pos = 12;
        while (pos < n && buf[pos] != 0) {
            uint8_t lab = buf[pos];
            if ((lab & 0xC0) == 0xC0) { pos += 2; break; }
            pos += 1 + lab;
        }
        if (pos >= n) continue;
        if (buf[pos] == 0) pos += 1;
        if (pos + 4 > n) continue;
        uint16_t qtype = ((uint16_t)buf[pos] << 8) | buf[pos + 1];
        ssize_t qend = pos + 4;
        if (qend > 1400) continue;
        memcpy(resp, buf, (size_t)qend);
        resp[2] = (buf[2] & 0x01) | 0x81; // QR=1, RD preserved
        resp[3] = 0x80;                    // RA=1, RCODE=0
        resp[4] = 0; resp[5] = 1;          // QDCOUNT=1
        resp[6] = 0; resp[7] = (qtype == 1) ? 1 : 0; // ANCOUNT=1 for A, 0 NODATA for AAAA/other
        resp[8] = 0; resp[9] = 0;
        resp[10] = 0; resp[11] = 0;
        ssize_t rlen = qend;
        if (qtype == 1) {
            unsigned char ans[16] = {
                0xC0, 0x0C,             // Name ptr to offset 12
                0x00, 0x01,             // TYPE A
                0x00, 0x01,             // CLASS IN
                0x00, 0x00, 0x00, 0x3C, // TTL 60s
                0x00, 0x04,             // RDLENGTH 4
                0, 0, 0, 0
            };
            memcpy(ans + 12, &target_be, 4);
            memcpy(resp + rlen, ans, sizeof(ans));
            rlen += sizeof(ans);
        }
        sendto(fd, resp, (size_t)rlen, 0, (struct sockaddr *)&peer, plen);
    }
    return NULL;
}

int main(int argc, char **argv) {
    const char *ip = argc > 1 ? argv[1] : "203.0.113.10";
    pthread_t t[8];
    for (int i = 0; i < 4; ++i) pthread_create(&t[i], NULL, echo_worker, (void *)ip);
    for (int i = 4; i < 8; ++i) pthread_create(&t[i], NULL, dns_worker, (void *)ip);
    for (int i = 0; i < 8; ++i) pthread_join(t[i], NULL);
    return 0;
}
"""


@dataclass
class SamplePoint:
    t_sec: float
    scenario: str
    phase: str
    vmrss_kib: int
    vmhwm_kib: int
    pss_kib: int
    pss_anon_kib: int
    cpu_pct: float
    user_cpu_pct: float
    sys_cpu_pct: float
    threads: int
    fd_count: int
    ctxt_voluntary: int
    ctxt_nonvoluntary: int


class ProcSampler:
    """Samples /proc/<pid> stats every 200ms in a background thread."""

    def __init__(self, pid: int, scenario: str, interval: float = 0.2) -> None:
        self.pid = pid
        self.scenario = scenario
        self.interval = interval
        self.phase = "startup"
        self.samples: list[SamplePoint] = []
        self._stop = threading.Event()
        self._t0 = time.monotonic()
        self._clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        self._prev_utime: int | None = None
        self._prev_stime: int | None = None
        self._prev_ts: float | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)

    def _read_once(self) -> SamplePoint | None:
        base = f"/proc/{self.pid}"
        try:
            status_txt = Path(f"{base}/status").read_text()
            stat_txt = Path(f"{base}/stat").read_text()
            smaps_txt = Path(f"{base}/smaps_rollup").read_text()
            fd_count = len(os.listdir(f"{base}/fd"))
        except OSError:
            return None

        now = time.monotonic()
        kv: dict[str, int] = {}
        for line in status_txt.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            m = re.search(r"(\d+)", v)
            if m:
                kv[k.strip()] = int(m.group(1))

        smaps_kv: dict[str, int] = {}
        for line in smaps_txt.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            m = re.search(r"(\d+)", v)
            if m:
                smaps_kv[k.strip()] = int(m.group(1))

        # Parse stat after final ')' to tolerate spaces in comm
        rparen = stat_txt.rfind(")")
        fields = stat_txt[rparen + 2 :].split()
        utime = int(fields[11])
        stime = int(fields[12])

        cpu_pct = user_pct = sys_pct = 0.0
        if self._prev_ts is not None and self._prev_utime is not None and self._prev_stime is not None:
            dt = max(now - self._prev_ts, 1e-6)
            du = (utime - self._prev_utime) / self._clk_tck
            ds = (stime - self._prev_stime) / self._clk_tck
            user_pct = 100.0 * du / dt
            sys_pct = 100.0 * ds / dt
            cpu_pct = user_pct + sys_pct

        self._prev_ts = now
        self._prev_utime = utime
        self._prev_stime = stime

        return SamplePoint(
            t_sec=round(now - self._t0, 3),
            scenario=self.scenario,
            phase=self.phase,
            vmrss_kib=kv.get("VmRSS", 0),
            vmhwm_kib=kv.get("VmHWM", 0),
            pss_kib=smaps_kv.get("Pss", 0),
            pss_anon_kib=smaps_kv.get("Pss_Anon", 0),
            cpu_pct=round(cpu_pct, 2),
            user_cpu_pct=round(user_pct, 2),
            sys_cpu_pct=round(sys_pct, 2),
            threads=kv.get("Threads", 0),
            fd_count=fd_count,
            ctxt_voluntary=kv.get("voluntary_ctxt_switches", 0),
            ctxt_nonvoluntary=kv.get("nonvoluntary_ctxt_switches", 0),
        )

    def _run(self) -> None:
        while not self._stop.is_set():
            pt = self._read_once()
            if pt is not None:
                self.samples.append(pt)
            self._stop.wait(self.interval)

    def summarize_phase(self, phase: str) -> dict[str, Any]:
        pts = [p for p in self.samples if p.phase == phase]
        if not pts:
            return {}
        return {
            "rss_median_mib": round(statistics.median(p.vmrss_kib for p in pts) / 1024, 2),
            "rss_max_mib": round(max(p.vmrss_kib for p in pts) / 1024, 2),
            "hwm_mib": round(max(p.vmhwm_kib for p in pts) / 1024, 2),
            "pss_anon_max_mib": round(max(p.pss_anon_kib for p in pts) / 1024, 2),
            "cpu_avg_pct": round(statistics.mean(p.cpu_pct for p in pts), 1),
            "user_cpu_avg_pct": round(statistics.mean(p.user_cpu_pct for p in pts), 1),
            "sys_cpu_avg_pct": round(statistics.mean(p.sys_cpu_pct for p in pts), 1),
            "fd_max": max(p.fd_count for p in pts),
            "threads_max": max(p.threads for p in pts),
        }


def run_cmd(cmd: list[str], *, check: bool = True, timeout: int | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=check, timeout=timeout)


def ns_cmd(ns: str, cmd: list[str]) -> list[str]:
    return ["ip", "netns", "exec", ns, *cmd]


def setup_namespaces() -> None:
    cleanup_namespaces()
    for ns in ("ns_client", "ns_proxy", "ns_upstream"):
        run_cmd(["ip", "netns", "add", ns])
        run_cmd(ns_cmd(ns, ["ip", "link", "set", "lo", "up"]))

    # veth pair: ns_client (c_lan0) <-> ns_proxy (p_lan0)
    run_cmd(["ip", "link", "add", "c_lan0", "type", "veth", "peer", "name", "p_lan0"])
    run_cmd(["ip", "link", "set", "c_lan0", "netns", "ns_client"])
    run_cmd(["ip", "link", "set", "p_lan0", "netns", "ns_proxy"])
    run_cmd(ns_cmd("ns_client", ["ip", "addr", "add", f"{CLIENT_IP}/24", "dev", "c_lan0"]))
    run_cmd(ns_cmd("ns_client", ["ip", "link", "set", "c_lan0", "up"]))
    run_cmd(ns_cmd("ns_client", ["ip", "route", "add", "default", "via", PROXY_LAN_IP]))
    run_cmd(ns_cmd("ns_proxy", ["ip", "addr", "add", f"{PROXY_LAN_IP}/24", "dev", "p_lan0"]))
    run_cmd(ns_cmd("ns_proxy", ["ip", "link", "set", "p_lan0", "up"]))

    # veth pair: ns_proxy (p_wan0) <-> ns_upstream (u_wan0)
    run_cmd(["ip", "link", "add", "p_wan0", "type", "veth", "peer", "name", "u_wan0"])
    run_cmd(["ip", "link", "set", "p_wan0", "netns", "ns_proxy"])
    run_cmd(["ip", "link", "set", "u_wan0", "netns", "ns_upstream"])
    run_cmd(ns_cmd("ns_proxy", ["ip", "addr", "add", f"{PROXY_WAN_IP}/24", "dev", "p_wan0"]))
    run_cmd(ns_cmd("ns_proxy", ["ip", "link", "set", "p_wan0", "up"]))
    run_cmd(ns_cmd("ns_proxy", ["ip", "route", "add", "default", "via", UPSTREAM_IP]))
    run_cmd(ns_cmd("ns_proxy", ["sysctl", "-qw", "net.ipv4.ip_forward=1"]))
    run_cmd(ns_cmd("ns_proxy", ["sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0"]))
    run_cmd(ns_cmd("ns_proxy", ["sysctl", "-qw", "net.ipv4.conf.p_lan0.rp_filter=0"]))
    run_cmd(ns_cmd("ns_proxy", ["sysctl", "-qw", "net.ipv4.conf.p_wan0.rp_filter=0"]))

    run_cmd(ns_cmd("ns_upstream", ["ip", "addr", "add", f"{UPSTREAM_IP}/24", "dev", "u_wan0"]))
    run_cmd(ns_cmd("ns_upstream", ["ip", "addr", "add", f"{TARGET_IP}/32", "dev", "lo"]))
    run_cmd(ns_cmd("ns_upstream", ["ip", "link", "set", "u_wan0", "up"]))
    run_cmd(ns_cmd("ns_upstream", ["ip", "route", "add", "10.201.1.0/24", "via", PROXY_WAN_IP]))
    run_cmd(ns_cmd("ns_upstream", ["sysctl", "-qw", "net.ipv4.ip_forward=1"]))


def cleanup_namespaces() -> None:
    for ns in ("ns_client", "ns_proxy", "ns_upstream"):
        subprocess.run(["ip", "netns", "del", ns], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def generate_tls_cert(workdir: Path) -> tuple[Path, Path]:
    cert = workdir / "bench.crt"
    key = workdir / "bench.key"
    ext = workdir / "ext.cnf"
    ext.write_text(f"subjectAltName=IP:{UPSTREAM_IP},DNS:bench.internal\n")
    run_cmd([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "7", "-subj", "/CN=bench.internal",
        "-addext", f"subjectAltName=IP:{UPSTREAM_IP},DNS:bench.internal",
        "-keyout", str(key), "-out", str(cert),
    ])
    return cert, key


def build_synthetic_rules() -> tuple[list[str], list[str]]:
    exact = [f"exact-{i:04d}.bench-ad.invalid" for i in range(NUM_EXACT_RULES)]
    suffix = [f"sfx-{i:04d}.bench-track.invalid" for i in range(NUM_SUFFIX_RULES)]
    return exact, suffix


def start_upstream_services(
    workdir: Path,
    singbox_bin: str,
    shoes_bin: str = "",
    honk_server_bin: str = "",
    *,
    compare_shoes: bool = False,
    server_compare_only: bool = False,
) -> list[subprocess.Popen[str]]:
    procs: list[subprocess.Popen[str]] = []
    os.chmod(workdir, 0o755)
    web_root = workdir / "www"
    web_root.mkdir(parents=True, exist_ok=True)
    os.chmod(web_root, 0o755)
    (web_root / "healthz").write_text("ok\n")
    (web_root / "small.bin").write_bytes(b"honk-singbox-stress-payload\n" * 4)
    (web_root / "1m.bin").write_bytes(os.urandom(1024 * 1024))
    (web_root / "snell_sub.yaml").write_text(f"""proxies:
  - name: snell_node
    type: snell
    server: {UPSTREAM_IP}
    port: {SNELL_PORT}
    psk: {SNELL_PSK}
    version: 6
    mode: default
    reuse: false
""")
    for asset in ("healthz", "small.bin", "1m.bin", "snell_sub.yaml"):
        os.chmod(web_root / asset, 0o644)
    if shoes_bin and compare_shoes:
        (web_root / "snell_sub_shoes.yaml").write_text(f"""proxies:
  - name: snell_node
    type: snell
    server: {UPSTREAM_IP}
    port: {SNELL_PORT + SHOES_UPSTREAM_OFFSET}
    psk: {SNELL_PSK}
    version: 6
    mode: default
    reuse: false
""")
        os.chmod(web_root / "snell_sub_shoes.yaml", 0o644)

    nginx_conf = workdir / "nginx.conf"
    nginx_pid = workdir / "nginx.pid"
    nginx_conf.write_text(f"""
worker_processes 4;
worker_rlimit_nofile 65535;
pid {nginx_pid};
error_log {workdir}/nginx_err.log warn;
events {{ worker_connections 8192; }}
http {{
    access_log off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    keepalive_requests 100000;
    server {{
        listen {TARGET_IP}:80 reuseport backlog=8192;
        root {web_root};
        location /healthz {{ return 200 "ok\\n"; }}
    }}
}}
""")
    procs.append(subprocess.Popen(
        ns_cmd("ns_upstream", ["nginx", "-g", "daemon off;", "-c", str(nginx_conf)]),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
    ))
    procs.append(subprocess.Popen(
        ns_cmd("ns_upstream", ["iperf3", "-s", "-B", TARGET_IP, "-p", "5201"]),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
    ))

    # Build & run C responder (UDP echo + authoritative DNS)
    c_src = workdir / "upstream_responder.c"
    c_bin = workdir / "upstream_responder"
    c_src.write_text(UPSTREAM_RESPONDER_C)
    run_cmd(["gcc", "-O2", str(c_src), "-pthread", "-o", str(c_bin)])
    procs.append(subprocess.Popen(
        ns_cmd("ns_upstream", [str(c_bin), TARGET_IP]),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
    ))

    cert, key = generate_tls_cert(workdir)
    ready_ports: list[tuple[str, int]] = [(TARGET_IP, 80), (TARGET_IP, 5201)]
    log_paths: list[Path] = []

    if honk_server_bin:
        honk_srv_cfg = workdir / "honk_upstream_server.json"
        honk_srv_cfg.write_text(json.dumps({
            "log": {"level": "warn"},
            "inbounds": [
                {
                    "tag": "in_vless_tls",
                    "type": "vless",
                    "listen": f"{UPSTREAM_IP}:{VLESS_PORT}",
                    "uuid": VLESS_UUID,
                    "tls": {
                        "enabled": True,
                        "certificate_path": str(cert),
                        "key_path": str(key),
                    },
                },
                {
                    "tag": "in_ss",
                    "type": "ss",
                    "listen": f"{UPSTREAM_IP}:{SS_PORT}",
                    "method": SS_METHOD,
                    "password": SS_PASSWORD,
                    "udp": True,
                },
                {
                    "tag": "in_ss2022",
                    "type": "ss",
                    "listen": f"{UPSTREAM_IP}:{SS2022_PORT}",
                    "method": SS2022_METHOD,
                    "password": SS2022_PSK,
                    "udp": True,
                },
                {
                    "tag": "in_snell_v6",
                    "type": "snell",
                    "listen": f"{UPSTREAM_IP}:{SNELL_PORT}",
                    "password": SNELL_PSK,
                    "version": 6,
                    "snell_mode": "default",
                    "udp": True,
                },
                {
                    "tag": "in_vless_vision",
                    "type": "vless",
                    "listen": f"{UPSTREAM_IP}:{VLESS_VISION_PORT}",
                    "uuid": VLESS_UUID,
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": True,
                        "certificate_path": str(cert),
                        "key_path": str(key),
                    },
                },
                {
                    "tag": "in_hy2",
                    "type": "hysteria2",
                    "listen": f"{UPSTREAM_IP}:{HY2_PORT}",
                    "password": HY2_PASSWORD,
                    "tls": {
                        "enabled": True,
                        "certificate_path": str(cert),
                        "key_path": str(key),
                    },
                },
                {
                    "tag": "in_trojan",
                    "type": "trojan",
                    "listen": f"{UPSTREAM_IP}:{TROJAN_PORT}",
                    "password": TROJAN_PASSWORD,
                    "tls": {
                        "enabled": True,
                        "certificate_path": str(cert),
                        "key_path": str(key),
                    },
                },
                {
                    "tag": "in_vmess",
                    "type": "vmess",
                    "listen": f"{UPSTREAM_IP}:{VMESS_PORT}",
                    "uuid": VLESS_UUID,
                },
                {
                    "tag": "in_anytls",
                    "type": "anytls",
                    "listen": f"{UPSTREAM_IP}:{ANYTLS_PORT}",
                    "password": TROJAN_PASSWORD,
                    "tls": {
                        "enabled": True,
                        "certificate_path": str(cert),
                        "key_path": str(key),
                    },
                },
                {
                    "tag": "in_tuic",
                    "type": "tuic",
                    "listen": f"{UPSTREAM_IP}:{TUIC_PORT}",
                    "uuid": VLESS_UUID,
                    "password": TROJAN_PASSWORD,
                    "congestion_control": "bbr",
                    "tls": {
                        "enabled": True,
                        "certificate_path": str(cert),
                        "key_path": str(key),
                    },
                },
            ],
            "route": {"final": "direct"},
        }, indent=2))
        honk_log_path = workdir / "upstream_honk.log"
        log_paths.append(honk_log_path)
        honk_srv_log = open(honk_log_path, "w")
        procs.append(subprocess.Popen(
            ns_cmd("ns_upstream", [honk_server_bin, "--config", str(honk_srv_cfg)]),
            stdout=honk_srv_log, stderr=subprocess.STDOUT, text=True,
        ))
        ready_ports.extend([
            (UPSTREAM_IP, VLESS_PORT),
            (UPSTREAM_IP, SS_PORT),
            (UPSTREAM_IP, SS2022_PORT),
            (UPSTREAM_IP, SNELL_PORT),
            (UPSTREAM_IP, VLESS_VISION_PORT),
            (UPSTREAM_IP, TROJAN_PORT),
            (UPSTREAM_IP, VMESS_PORT),
            (UPSTREAM_IP, ANYTLS_PORT),
        ])

    if shoes_bin and (not honk_server_bin or compare_shoes):
        sh_off = SHOES_UPSTREAM_OFFSET if honk_server_bin else 0
        shoes_cfg = workdir / "shoes_upstream_server.yaml"
        shoes_cfg.write_text(
            f'- address: "{UPSTREAM_IP}:{VLESS_PORT + sh_off}"\n'
            f'  transport: tcp\n'
            f'  protocol:\n'
            f'    type: tls\n'
            f'    sni_targets:\n'
            f'      bench.internal:\n'
            f'        cert: "{cert}"\n'
            f'        key: "{key}"\n'
            f'        protocol:\n'
            f'          type: vless\n'
            f'          user_id: "{VLESS_UUID}"\n'
            f'  rules:\n'
            f'    - mask: 0.0.0.0/0\n'
            f'      action: allow\n'
            f'      client_chain: direct\n\n'
            f'- address: "{UPSTREAM_IP}:{SS_PORT + sh_off}"\n'
            f'  protocol:\n'
            f'    type: shadowsocks\n'
            f'    cipher: "{SS_METHOD}"\n'
            f'    password: "{SS_PASSWORD}"\n'
            f'    udp_enabled: true\n'
            f'  rules:\n'
            f'    - mask: 0.0.0.0/0\n'
            f'      action: allow\n'
            f'      client_chain: direct\n\n'
            f'- address: "{UPSTREAM_IP}:{SNELL_PORT + sh_off}"\n'
            f'  transport: tcp\n'
            f'  protocol:\n'
            f'    type: snell\n'
            f'    cipher: "aes-128-gcm"\n'
            f'    password: "{SNELL_PSK}"\n'
            f'    version: "v6"\n'
            f'    mode: "default"\n'
            f'    udp_enabled: true\n'
            f'  rules:\n'
            f'    - mask: 0.0.0.0/0\n'
            f'      action: allow\n'
            f'      client_chain: direct\n\n'
            f'- address: "{UPSTREAM_IP}:{VLESS_VISION_PORT + sh_off}"\n'
            f'  transport: tcp\n'
            f'  protocol:\n'
            f'    type: tls\n'
            f'    sni_targets:\n'
            f'      bench.internal:\n'
            f'        cert: "{cert}"\n'
            f'        key: "{key}"\n'
            f'        vision: true\n'
            f'        protocol:\n'
            f'          type: vless\n'
            f'          user_id: "{VLESS_UUID}"\n'
            f'          udp_enabled: true\n'
            f'  rules:\n'
            f'    - mask: 0.0.0.0/0\n'
            f'      action: allow\n'
            f'      client_chain: direct\n\n'
            f'- address: "{UPSTREAM_IP}:{HY2_PORT + sh_off}"\n'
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
        shoes_log_path = workdir / "upstream_shoes.log"
        log_paths.append(shoes_log_path)
        shoes_log = open(shoes_log_path, "w")
        procs.append(subprocess.Popen(
            ns_cmd("ns_upstream", [shoes_bin, str(shoes_cfg)]),
            stdout=shoes_log, stderr=subprocess.STDOUT, text=True,
        ))
        ready_ports.extend([
            (UPSTREAM_IP, VLESS_PORT + sh_off),
            (UPSTREAM_IP, SS_PORT + sh_off),
            (UPSTREAM_IP, SNELL_PORT + sh_off),
            (UPSTREAM_IP, VLESS_VISION_PORT + sh_off),
        ])
    if not server_compare_only and (not shoes_bin or honk_server_bin):
        # True dual-end: when honk_server_bin is active, also run sing-box upstream server
        # on +SB_UPSTREAM_OFFSET ports so sing-box router hits sing-box server while honk router hits honk server.
        sb_off = SB_UPSTREAM_OFFSET if honk_server_bin else 0
        sb_inbounds: list[dict[str, Any]] = [
            {
                "type": "vless",
                "tag": "vless-in",
                "listen": UPSTREAM_IP,
                "listen_port": VLESS_PORT + sb_off,
                "users": [{"uuid": VLESS_UUID}],
                "tls": {
                    "enabled": True,
                    "server_name": "bench.internal",
                    "certificate_path": str(cert),
                    "key_path": str(key),
                },
            },
            {
                "type": "shadowsocks",
                "tag": "ss-in",
                "listen": UPSTREAM_IP,
                "listen_port": SS_PORT + sb_off,
                "method": SS_METHOD,
                "password": SS_PASSWORD,
            },
            {
                "type": "shadowsocks",
                "tag": "ss2022-in",
                "listen": UPSTREAM_IP,
                "listen_port": SS2022_PORT + sb_off,
                "method": SS2022_METHOD,
                "password": SS2022_PSK,
            },
            {
                "type": "vless",
                "tag": "vless-vision-in",
                "listen": UPSTREAM_IP,
                "listen_port": VLESS_VISION_PORT + sb_off,
                "users": [{"uuid": VLESS_UUID, "flow": "xtls-rprx-vision"}],
                "tls": {
                    "enabled": True,
                    "server_name": "bench.internal",
                    "certificate_path": str(cert),
                    "key_path": str(key),
                },
            },
            {
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": UPSTREAM_IP,
                "listen_port": HY2_PORT + sb_off,
                "users": [{"password": HY2_PASSWORD}],
                "tls": {
                    "enabled": True,
                    "server_name": "bench.internal",
                    "certificate_path": str(cert),
                    "key_path": str(key),
                },
            },
            {
                "type": "trojan",
                "tag": "trojan-in",
                "listen": UPSTREAM_IP,
                "listen_port": TROJAN_PORT + sb_off,
                "users": [{"password": TROJAN_PASSWORD}],
                "tls": {
                    "enabled": True,
                    "server_name": "bench.internal",
                    "certificate_path": str(cert),
                    "key_path": str(key),
                },
            },
            {
                "type": "vmess",
                "tag": "vmess-in",
                "listen": UPSTREAM_IP,
                "listen_port": VMESS_PORT + sb_off,
                "users": [{"uuid": VLESS_UUID, "alterId": 0}],
            },
            {
                "type": "anytls",
                "tag": "anytls-in",
                "listen": UPSTREAM_IP,
                "listen_port": ANYTLS_PORT + sb_off,
                "users": [{"name": "alice", "password": TROJAN_PASSWORD}],
                "tls": {
                    "enabled": True,
                    "server_name": "bench.internal",
                    "certificate_path": str(cert),
                    "key_path": str(key),
                },
            },
            {
                "type": "tuic",
                "tag": "tuic-in",
                "listen": UPSTREAM_IP,
                "listen_port": TUIC_PORT + sb_off,
                "users": [{"uuid": VLESS_UUID, "password": TROJAN_PASSWORD}],
                "congestion_control": "bbr",
                "tls": {
                    "enabled": True,
                    "server_name": "bench.internal",
                    "certificate_path": str(cert),
                    "key_path": str(key),
                    "alpn": ["h3"],
                },
            },
        ]
        if not honk_server_bin:
            sb_inbounds.append({
                "type": "snell",
                "tag": "snell-in",
                "listen": UPSTREAM_IP,
                "listen_port": SNELL_PORT,
                "version": 6,
                "psk": SNELL_PSK,
                "mode": "default",
            })
        sb_server_cfg = workdir / "singbox_upstream_server.json"
        sb_server_cfg.write_text(json.dumps({
            "log": {"level": "warn"},
            "inbounds": sb_inbounds,
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"},
        }, indent=2))
        sb_log_path = workdir / "upstream_sb.log"
        log_paths.append(sb_log_path)
        sb_log = open(sb_log_path, "w")
        procs.append(subprocess.Popen(
            ns_cmd("ns_upstream", [singbox_bin, "run", "--disable-color", "-c", str(sb_server_cfg)]),
            stdout=sb_log, stderr=subprocess.STDOUT, text=True,
        ))
        ready_ports.extend([
            (UPSTREAM_IP, VLESS_PORT + sb_off),
            (UPSTREAM_IP, SS_PORT + sb_off),
            (UPSTREAM_IP, SS2022_PORT + sb_off),
            (UPSTREAM_IP, VLESS_VISION_PORT + sb_off),
            (UPSTREAM_IP, TROJAN_PORT + sb_off),
            (UPSTREAM_IP, VMESS_PORT + sb_off),
            (UPSTREAM_IP, ANYTLS_PORT + sb_off),
        ])
        if not honk_server_bin:
            ready_ports.append((UPSTREAM_IP, SNELL_PORT))

    # Wait until HTTP, iperf3, and all upstream proxy sockets are ready inside ns_upstream.
    probe_expr = ", ".join(f"socket.create_connection(({ip!r}, {port}), 0.5).close()" for ip, port in ready_ports)
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        res = run_cmd(ns_cmd("ns_client", [
            "python3", "-c",
            f"import socket; [{probe_expr}]",
        ]), check=False)
        if res.returncode == 0:
            break
        time.sleep(0.2)
    else:
        tails = "\n---\n".join(
            f"{lp.name}:\n{lp.read_text(errors='replace')[-1500:]}"
            for lp in log_paths if lp.exists()
        )
        raise RuntimeError(f"Upstream bench services failed to become ready in ns_upstream:\n{tails}")
    return procs


def write_honk_config(
    path: Path,
    data_dir: Path,
    outbound_mode: str,
    exact: list[str],
    suffix: list[str],
    *,
    port_offset: int = 0,
    snell_sub_name: str = "snell_sub.yaml",
) -> None:
    outbounds: list[dict[str, object]] = []
    subscriptions: list[dict[str, object]] = []
    if outbound_mode == "direct":
        target_group = "direct"
    elif outbound_mode == "vless-tls":
        outbounds.append({
            "type": "vless",
            "tag": "vless_node",
            "server": UPSTREAM_IP,
            "server_port": VLESS_PORT + port_offset,
            "uuid": VLESS_UUID,
            "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
        })
        target_group = "proxy"
    elif outbound_mode == "vless-vision":
        outbounds.append({
            "type": "vless",
            "tag": "vless_vision_node",
            "server": UPSTREAM_IP,
            "server_port": VLESS_VISION_PORT + port_offset,
            "uuid": VLESS_UUID,
            "flow": "xtls-rprx-vision",
            "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
        })
        target_group = "proxy"
    elif outbound_mode == "hy2":
        outbounds.append({
            "type": "hysteria2",
            "tag": "hy2_node",
            "server": UPSTREAM_IP,
            "server_port": HY2_PORT + port_offset,
            "password": HY2_PASSWORD,
            "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
        })
        target_group = "proxy"
    elif outbound_mode == "trojan":
        outbounds.append({
            "type": "trojan",
            "tag": "trojan_node",
            "server": UPSTREAM_IP,
            "server_port": TROJAN_PORT + port_offset,
            "password": TROJAN_PASSWORD,
            "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
        })
        target_group = "proxy"
    elif outbound_mode == "vmess":
        outbounds.append({
            "type": "vmess",
            "tag": "vmess_node",
            "server": UPSTREAM_IP,
            "server_port": VMESS_PORT + port_offset,
            "uuid": VLESS_UUID,
            "security": "aes-128-gcm",
        })
        target_group = "proxy"
    elif outbound_mode == "anytls":
        outbounds.append({
            "type": "anytls",
            "tag": "anytls_node",
            "server": UPSTREAM_IP,
            "server_port": ANYTLS_PORT + port_offset,
            "password": TROJAN_PASSWORD,
            "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
        })
        target_group = "proxy"
    elif outbound_mode == "tuic":
        outbounds.append({
            "type": "tuic",
            "tag": "tuic_node",
            "server": UPSTREAM_IP,
            "server_port": TUIC_PORT + port_offset,
            "uuid": VLESS_UUID,
            "password": TROJAN_PASSWORD,
            "congestion_control": "bbr",
            "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True, "alpn": ["h3"]},
        })
        target_group = "proxy"
    elif outbound_mode == "ss-aead":
        outbounds.append({
            "type": "shadowsocks",
            "tag": "ss_node",
            "server": UPSTREAM_IP,
            "server_port": SS_PORT + port_offset,
            "method": SS_METHOD,
            "password": SS_PASSWORD,
        })
        target_group = "proxy"
    elif outbound_mode == "ss-2022":
        outbounds.append({
            "type": "shadowsocks",
            "tag": "ss2022_node",
            "server": UPSTREAM_IP,
            "server_port": SS2022_PORT + port_offset,
            "method": SS2022_METHOD,
            "password": SS2022_PSK,
        })
        target_group = "proxy"
    elif outbound_mode == "snell-v6":
        subscriptions.append({
            "tag": "snell_sub",
            "type": "remote",
            "url": f"http://{TARGET_IP}/{snell_sub_name}",
            "cache": False,
            "download_detour": "direct",
        })
        target_group = "proxy"
    else:
        raise ValueError(outbound_mode)

    if target_group == "proxy":
        outbounds.append({"type": "selector", "tag": "proxy", "filter": ".*"})
    outbounds.append({"type": "direct", "tag": "direct"})

    dns_rules = [{"domain": [d], "action": "reject"} for d in exact]
    dns_rules.extend({"domain_suffix": [d], "action": "reject"} for d in suffix)
    dns_rules.extend({"domain_regex": [r], "action": "reject"} for r in REGEX_RULES)

    routing_rules: list[dict[str, object]] = [
        {"ip_cidr": [f"{UPSTREAM_IP}/32"], "outbound": "direct", "must": True},
        {"ip_cidr": ["10.201.1.0/24"], "outbound": "direct", "must": True},
    ]
    routing_rules.extend({"domain": [d], "outbound": "block"} for d in exact[:100])
    routing_rules.append({"ip_cidr": [f"{TARGET_IP}/32"], "outbound": target_group})

    payload: dict[str, object] = {
        "log": {"level": "info"},
        "inbounds": [
            {
                "type": "ebpf",
                "tag": "ebpf-in",
                "wan_interface": ["p_wan0"],
                "lan_interface": ["p_lan0"],
                "dial_mode": "ip",
                "auto_config_kernel_parameter": True,
                "nfqueue_enable": True,
            }
        ],
        "outbounds": outbounds,
        "providers": subscriptions,
        "dns": {
            "servers": [
                {"tag": "bench_dns", "type": "udp", "server": TARGET_IP, "server_port": 53}
            ],
            "rules": dns_rules,
            "final": "bench_dns",
        },
        "route": {
            "rules": routing_rules,
            "final": "direct",
        },
        "experimental": {
            "runtime": {
                "data_dir": str(data_dir),
                "udp_warm_node_count": 0,
                "preconnect_node_count": 0,
                "tcp_check_url": [f"http://{TARGET_IP}/healthz"],
                "tcp_check_http_method": "HEAD",
                "udp_check_dns": [f"{TARGET_IP}:53"],
                "check_interval_secs": 300,
                "check_tolerance_ms": 30,
            },
            "clash_api": {
                "external_controller": "127.0.0.1:19090",
                "secret": "",
                "default_mode": "Rule",
            }
        },
    }
    path.write_text(json.dumps(payload, indent=2) + "\n")


def write_singbox_config(
    path: Path,
    inbound_mode: str,
    outbound_mode: str,
    exact: list[str],
    suffix: list[str],
    port_offset: int = 0,
) -> None:
    if outbound_mode == "direct":
        outbounds = [{"type": "direct", "tag": "target"}]
    elif outbound_mode == "vless-tls":
        outbounds = [
            {
                "type": "vless",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": VLESS_PORT + port_offset,
                "uuid": VLESS_UUID,
                "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
            },
            {"type": "direct", "tag": "direct"},
        ]
    elif outbound_mode == "vless-vision":
        outbounds = [
            {
                "type": "vless",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": VLESS_VISION_PORT + port_offset,
                "uuid": VLESS_UUID,
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
            },
            {"type": "direct", "tag": "direct"},
        ]
    elif outbound_mode == "hy2":
        outbounds = [
            {
                "type": "hysteria2",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": HY2_PORT + port_offset,
                "password": HY2_PASSWORD,
                "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
            },
            {"type": "direct", "tag": "direct"},
        ]
    elif outbound_mode == "ss-aead":
        outbounds = [
            {
                "type": "shadowsocks",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": SS_PORT + port_offset,
                "method": SS_METHOD,
                "password": SS_PASSWORD,
            },
            {"type": "direct", "tag": "direct"},
        ]
    elif outbound_mode == "ss-2022":
        outbounds = [
            {
                "type": "shadowsocks",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": SS2022_PORT + port_offset,
                "method": SS2022_METHOD,
                "password": SS2022_PSK,
            },
            {"type": "direct", "tag": "direct"},
        ]
    elif outbound_mode == "snell-v6":
        outbounds = [
            {
                "type": "snell",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": SNELL_PORT,
                "version": 6,
                "psk": SNELL_PSK,
                "reuse": False,
                "mode": "default",
            },
            {"type": "direct", "tag": "direct"},
        ]
    elif outbound_mode == "trojan":
        outbounds = [
            {
                "type": "trojan",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": TROJAN_PORT + port_offset,
                "password": TROJAN_PASSWORD,
                "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
            },
            {"type": "direct", "tag": "direct"},
        ]
    elif outbound_mode == "vmess":
        outbounds = [
            {
                "type": "vmess",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": VMESS_PORT + port_offset,
                "uuid": VLESS_UUID,
                "security": "aes-128-gcm",
                "alter_id": 0,
            },
            {"type": "direct", "tag": "direct"},
        ]
    elif outbound_mode == "anytls":
        outbounds = [
            {
                "type": "anytls",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": ANYTLS_PORT + port_offset,
                "password": TROJAN_PASSWORD,
                "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True},
            },
            {"type": "direct", "tag": "direct"},
        ]
    elif outbound_mode == "tuic":
        outbounds = [
            {
                "type": "tuic",
                "tag": "target",
                "server": UPSTREAM_IP,
                "server_port": TUIC_PORT + port_offset,
                "uuid": VLESS_UUID,
                "password": TROJAN_PASSWORD,
                "congestion_control": "bbr",
                "tls": {"enabled": True, "server_name": "bench.internal", "insecure": True, "alpn": ["h3"]},
            },
            {"type": "direct", "tag": "direct"},
        ]
    else:
        raise ValueError(outbound_mode)

    if outbound_mode == "direct":
        outbounds.append({"type": "direct", "tag": "direct"})

    seen_tags = set()
    dedup_outbounds = []
    for o in outbounds:
        if o["tag"] not in seen_tags:
            dedup_outbounds.append(o)
            seen_tags.add(o["tag"])

    if inbound_mode in ("default_go", "system", "gvisor"):
        inbound: dict[str, Any] = {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "sb_tun0",
            "address": ["172.19.0.1/30"],
            "mtu": 1500,
            "auto_route": True,
            "auto_redirect": True,
            "strict_route": True,
            "route_exclude_address": [f"{UPSTREAM_IP}/32", "10.201.1.0/24"],
        }
        if inbound_mode != "default_go":
            inbound["stack"] = inbound_mode
    elif inbound_mode in ("ebpf_socket_assign", "ebpf_packet_rewrite"):
        data_plane = inbound_mode.removeprefix("ebpf_")
        inbound = {
            "type": "ebpf",
            "tag": "ebpf-in",
            "network": ["tcp", "udp"],
            "local": {"enabled": False},
            "shared": {
                "enabled": True,
                "data_plane": data_plane,
                "interface": ["p_lan0"],
                "dns_mode": "hijack",
                "bypass_private_address": False,
            },
        }
    else:
        raise ValueError(f"Unknown sing-box inbound mode: {inbound_mode}")

    cfg = {
        "log": {"level": "warn"},
        "dns": {
            "servers": [{"type": "udp", "tag": "bench_dns", "server": TARGET_IP, "server_port": 53}],
            "rules": [
                {"domain": exact, "domain_suffix": suffix, "domain_regex": REGEX_RULES, "action": "reject"},
            ],
            "final": "bench_dns",
        },
        "inbounds": [inbound],
        "outbounds": dedup_outbounds,
        "route": {
            "default_interface": "p_wan0",
            "rules": [
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_cidr": [f"{UPSTREAM_IP}/32", "10.201.1.0/24"], "outbound": "direct"},
                {"domain": exact[:100], "action": "reject"},
                {"ip_cidr": [f"{TARGET_IP}/32"], "outbound": "target"},
            ],
            "final": "direct",
        },
        "experimental": {
            "clash_api": {"external_controller": "127.0.0.1:19090"},
        },
    }
    path.write_text(json.dumps(cfg))


def write_meow_config(
    path: Path,
    inbound_mode: str,
    outbound_mode: str,
    exact: list[str],
    suffix: list[str],
) -> None:
    if outbound_mode == "direct":
        proxies: list[dict[str, Any]] = []
        target_name = "DIRECT"
    elif outbound_mode == "vless-tls":
        proxies = [{
            "name": "target",
            "type": "vless",
            "server": UPSTREAM_IP,
            "port": VLESS_PORT,
            "uuid": VLESS_UUID,
            "tls": True,
            "servername": "bench.internal",
            "skip-cert-verify": True,
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "vless-vision":
        proxies = [{
            "name": "target",
            "type": "vless",
            "server": UPSTREAM_IP,
            "port": VLESS_VISION_PORT,
            "uuid": VLESS_UUID,
            "flow": "xtls-rprx-vision",
            "tls": True,
            "servername": "bench.internal",
            "skip-cert-verify": True,
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "ss-aead":
        proxies = [{
            "name": "target",
            "type": "ss",
            "server": UPSTREAM_IP,
            "port": SS_PORT,
            "cipher": SS_METHOD,
            "password": SS_PASSWORD,
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "snell-v6":
        proxies = [{
            "name": "target",
            "type": "snell",
            "server": UPSTREAM_IP,
            "port": SNELL_PORT,
            "version": 6,
            "psk": SNELL_PSK,
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "hy2":
        proxies = [{
            "name": "target",
            "type": "hysteria2",
            "server": UPSTREAM_IP,
            "port": HY2_PORT,
            "password": HY2_PASSWORD,
            "sni": "bench.internal",
            "skip-cert-verify": True,
        }]
        target_name = "target"
    elif outbound_mode == "ss-2022":
        proxies = [{
            "name": "target",
            "type": "ss",
            "server": UPSTREAM_IP,
            "port": SS2022_PORT,
            "cipher": SS2022_METHOD,
            "password": SS2022_PSK,
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "trojan":
        proxies = [{
            "name": "target",
            "type": "trojan",
            "server": UPSTREAM_IP,
            "port": TROJAN_PORT,
            "password": TROJAN_PASSWORD,
            "sni": "bench.internal",
            "skip-cert-verify": True,
        }]
        target_name = "target"
    elif outbound_mode == "vmess":
        proxies = [{
            "name": "target",
            "type": "vmess",
            "server": UPSTREAM_IP,
            "port": VMESS_PORT,
            "uuid": VLESS_UUID,
            "alterId": 0,
            "cipher": "aes-128-gcm",
        }]
        target_name = "target"
    elif outbound_mode == "anytls":
        proxies = [{
            "name": "target",
            "type": "anytls",
            "server": UPSTREAM_IP,
            "port": ANYTLS_PORT,
            "password": TROJAN_PASSWORD,
            "sni": "bench.internal",
            "skip-cert-verify": True,
        }]
        target_name = "target"
    else:
        raise ValueError(outbound_mode)

    rules = [
        f"IP-CIDR,{UPSTREAM_IP}/32,DIRECT,no-resolve",
        "IP-CIDR,10.201.1.0/24,DIRECT,no-resolve",
    ]
    rules.extend(f"DOMAIN,{d},REJECT" for d in exact[:100])
    rules.extend(f"DOMAIN-SUFFIX,{d},REJECT" for d in suffix[:100])
    rules.extend(f"DOMAIN-REGEX,{rx},REJECT" for rx in REGEX_RULES)
    rules.append(f"IP-CIDR,{TARGET_IP}/32,{target_name},no-resolve")
    rules.append("MATCH,DIRECT")

    cfg: dict[str, Any] = {
        "mode": "rule",
        "log-level": "warning",
        "external-controller": "127.0.0.1:19090",
        "interface-name": "p_wan0",
        "routing-mark": 255,
        "logbook": {"enable": False},
        "dns": {
            "enable": True,
            "listen": "0.0.0.0:1053",
            "enhanced-mode": "redir-host",
            "nameserver": [f"{TARGET_IP}:53"],
        },
        "proxies": proxies,
        "rules": rules,
    }
    if inbound_mode == "tproxy":
        cfg["listeners"] = [{
            "name": "tproxy-gw",
            "type": "tproxy",
            "listen": "0.0.0.0",
            "port": 7893,
            "transparent": True,
            "udp": True,
            "firewall": False,
        }]
    elif inbound_mode == "tun_system":
        cfg["tun"] = {
            "enable": True,
            "stack": "system",
            "device": "meow_tun0",
            "mtu": 1500,
            "auto-route": True,
            "outbound-interface": "p_wan0",
            "dns-hijack": ["any:53"],
        }
    else:
        raise ValueError(f"Unknown meow inbound mode: {inbound_mode}")

    path.write_text(json.dumps(cfg))


def write_concord_config(
    path: Path,
    inbound_mode: str,
    outbound_mode: str,
    exact: list[str],
    suffix: list[str],
) -> None:
    if outbound_mode == "direct":
        proxies: list[dict[str, Any]] = []
        target_name = "DIRECT"
    elif outbound_mode == "vless-tls":
        proxies = [{
            "name": "target",
            "type": "vless",
            "server": UPSTREAM_IP,
            "port": VLESS_PORT,
            "uuid": VLESS_UUID,
            "tls": True,
            "servername": "bench.internal",
            "skip-cert-verify": True,
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "vless-vision":
        proxies = [{
            "name": "target",
            "type": "vless",
            "server": UPSTREAM_IP,
            "port": VLESS_VISION_PORT,
            "uuid": VLESS_UUID,
            "flow": "xtls-rprx-vision",
            "tls": True,
            "servername": "bench.internal",
            "skip-cert-verify": True,
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "ss-aead":
        proxies = [{
            "name": "target",
            "type": "ss",
            "server": UPSTREAM_IP,
            "port": SS_PORT,
            "cipher": SS_METHOD,
            "password": SS_PASSWORD,
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "ss-2022":
        proxies = [{
            "name": "target",
            "type": "ss",
            "server": UPSTREAM_IP,
            "port": SS2022_PORT,
            "cipher": SS2022_METHOD,
            "password": SS2022_PSK,
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "snell-v6":
        proxies = [{
            "name": "target",
            "type": "snell",
            "server": UPSTREAM_IP,
            "port": SNELL_PORT,
            "version": 6,
            "psk": SNELL_PSK,
            "mode": "default",
            "udp": True,
        }]
        target_name = "target"
    elif outbound_mode == "hy2":
        proxies = [{
            "name": "target",
            "type": "hysteria2",
            "server": UPSTREAM_IP,
            "port": HY2_PORT,
            "password": HY2_PASSWORD,
            "sni": "bench.internal",
            "skip-cert-verify": True,
        }]
        target_name = "target"
    elif outbound_mode == "trojan":
        proxies = [{
            "name": "target",
            "type": "trojan",
            "server": UPSTREAM_IP,
            "port": TROJAN_PORT,
            "password": TROJAN_PASSWORD,
            "sni": "bench.internal",
            "skip-cert-verify": True,
        }]
        target_name = "target"
    else:
        raise ValueError(outbound_mode)

    rules = [
        f"IP-CIDR,{UPSTREAM_IP}/32,DIRECT,no-resolve",
        "IP-CIDR,10.201.1.0/24,DIRECT,no-resolve",
    ]
    rules.extend(f"DOMAIN,{d},REJECT" for d in exact[:100])
    rules.extend(f"DOMAIN-SUFFIX,{d},REJECT" for d in suffix[:100])
    rules.extend(f"DOMAIN-REGEX,{rx},REJECT" for rx in REGEX_RULES)
    rules.append(f"IP-CIDR,{TARGET_IP}/32,{target_name},no-resolve")
    rules.append("MATCH,DIRECT")

    cfg: dict[str, Any] = {
        "mode": "rule",
        "log-level": "error",
        "ipv6": False,
        "find-process-mode": "off",
        "external-controller": "127.0.0.1:19090",
        "interface-name": "p_wan0",
        "routing-mark": 255,
        "dns": {
            "enable": True,
            "listen": "0.0.0.0:1053",
            "enhanced-mode": "redir-host",
            "nameserver": [TARGET_IP],
        },
        "proxies": proxies,
        "rules": rules,
    }
    if inbound_mode == "tproxy":
        cfg["bind-address"] = "0.0.0.0"
        cfg["tproxy-port"] = 7893
    elif inbound_mode == "tun_system":
        cfg["tun"] = {
            "enable": True,
            "device": "concord_tun0",
            "mtu": 1500,
            "auto-route": True,
            "auto-detect-interface": True,
            "dns-hijack": ["any:53"],
        }
    else:
        raise ValueError(f"Unknown concord inbound mode: {inbound_mode}")

    path.write_text(json.dumps(cfg))


def print_verifier_cost(name: str) -> None:
    """Prints per-program verifier work, the main cold-start cost."""
    res = run_cmd(([] if os.geteuid() == 0 else ["sudo"]) + ["bpftool", "prog", "show"], check=False)
    if res.returncode != 0:
        print(f"verifier-cost {name}: bpftool unavailable: {res.stderr.strip()[-200:]}", flush=True)
        return
    # Plain output: "<id>: <type>  name <name> ..." then indented detail lines
    # that carry "xlated <n>B" and "verified_insns <n>".
    for block in re.split(r"\n(?=\d+: )", res.stdout.strip()):
        head = block.splitlines()[0]
        if " name sd_" in head:
            continue
        xlated = re.search(r"xlated (\d+)B", block)
        verified = re.search(r"verified_insns (\d+)", block)
        print(f"verifier-cost {name}: {head.strip()[:80]} "
              f"xlated={xlated.group(1) if xlated else '?'} "
              f"verified_insns={verified.group(1) if verified else '?'}", flush=True)


def wait_proxy_ready(proc: subprocess.Popen[str], log_path: Path) -> float:
    t0 = time.monotonic()
    t0_wall = time.time()
    deadline = t0 + 20.0
    probes = 0
    while time.monotonic() < deadline:
        probes += 1
        if proc.poll() is not None:
            raise RuntimeError(f"Proxy exited prematurely ({proc.returncode}):\n{log_path.read_text()[-4000:]}")
        api = run_cmd(ns_cmd("ns_proxy", [
            "curl", "-fsS", "--max-time", "1", "http://127.0.0.1:19090/version",
        ]), check=False)
        if api.returncode == 0:
            probe_t = time.monotonic()
            r = run_cmd(ns_cmd("ns_client", [
                "curl", "-fsS", "--max-time", "1", f"http://{TARGET_IP}/small.bin",
            ]), check=False)
            # Readiness probes that reach the data path, for cold-start diagnosis.
            # t0_wall lines the probe up with the proxy's own log timestamps.
            print(f"ready-probe {log_path.stem}: t0_wall={t0_wall:.6f} probes={probes} "
                  f"t={(probe_t - t0) * 1000:.1f}ms "
                  f"rc={r.returncode} took={(time.monotonic() - probe_t) * 1000:.1f}ms "
                  f"err={r.stderr.strip()[-120:]!r}", flush=True)
            if r.returncode == 0 and "honk-singbox-stress-payload" in r.stdout and proc.poll() is None:
                return (time.monotonic() - t0) * 1000.0
        time.sleep(0.01)
    raise RuntimeError(f"Proxy did not pass Clash API + HTTP readiness within 20s:\n{log_path.read_text()[-4000:]}")


DROP_COUNTERS = {
    "Udp": ("InErrors", "RcvbufErrors", "SndbufErrors"),
    "Tcp": ("RetransSegs",),
    "TcpExt": ("TCPBacklogDrop", "PruneCalled", "RcvPruned", "TCPRcvQDrop", "TCPOFODrop", "TCPZeroWindowDrop"),
}


def read_drop_counters() -> dict[str, int]:
    """Snapshot drop-related SNMP counters in every bench netns."""
    counters: dict[str, int] = {}
    for ns in ("ns_client", "ns_proxy", "ns_upstream"):
        res = run_cmd(ns_cmd(ns, ["cat", "/proc/net/snmp", "/proc/net/netstat"]), check=False)
        lines = res.stdout.splitlines()
        for head, vals in zip(lines[::2], lines[1::2]):
            proto, _, names = head.partition(":")
            wanted = DROP_COUNTERS.get(proto, ())
            for key, val in zip(names.split(), vals.partition(":")[2].split()):
                if key in wanted:
                    counters[f"{ns}.{proto}.{key}"] = int(val)
    return counters


def drop_delta(before: dict[str, int], after: dict[str, int]) -> dict[str, int]:
    return {k: after[k] - before.get(k, 0) for k in after if after[k] != before.get(k, 0)}


def run_iperf_tcp(duration: int, streams: int, *, reverse: bool = False) -> dict[str, Any]:
    before = read_drop_counters()
    result = _run_iperf_tcp(duration, streams, reverse=reverse)
    result["drops"] = drop_delta(before, read_drop_counters())
    return result


def _run_iperf_tcp(duration: int, streams: int, *, reverse: bool = False) -> dict[str, Any]:
    cmd = ["iperf3", "-c", TARGET_IP, "-p", "5201", "-P", str(streams), "-t", str(duration), "-O", "2", "-J"]
    if reverse:
        cmd.append("-R")
    res = run_cmd(ns_cmd("ns_client", cmd), check=False, timeout=duration + 25)
    if res.returncode != 0:
        return {"error": res.stderr[-400:], "gbps": 0.0, "retransmits": -1}
    data = json.loads(res.stdout)
    end = data.get("end", {})
    sent = end.get("sum_sent", {})
    recv = end.get("sum_received", {})
    bps = recv.get("bits_per_second") or sent.get("bits_per_second") or 0.0
    return {
        "gbps": round(bps / 1e9, 3),
        "retransmits": sent.get("retransmits", 0),
    }


def run_iperf_udp(duration: int, pkt_size: int, rate_mbps: str) -> dict[str, Any]:
    res = run_cmd(ns_cmd("ns_client", [
        "iperf3", "-c", TARGET_IP, "-p", "5201", "-u", "-l", str(pkt_size), "-b", rate_mbps,
        "-t", str(duration), "-O", "2", "-J",
    ]), check=False, timeout=duration + 25)
    if res.returncode != 0:
        return {"error": res.stderr[-400:], "pps": 0.0, "mbps": 0.0, "loss_pct": 100.0, "jitter_ms": 0.0}
    data = json.loads(res.stdout)
    s = data.get("end", {}).get("sum", {})
    bps = s.get("bits_per_second", 0.0)
    pkts = s.get("packets", 0)
    lost = s.get("lost_packets", 0)
    sec = max(s.get("seconds", duration), 1e-6)
    pps = max(0, pkts - lost) / sec
    return {
        "mbps": round(bps / 1e6, 2),
        "pps": round(pps, 0),
        "loss_pct": round(s.get("lost_percent", 0.0), 3),
        "jitter_ms": round(s.get("jitter_ms", 0.0), 3),
    }


def parse_latency_to_ms(val: str) -> float:
    m = re.match(r"^([0-9.]+)\s*(us|ms|s)$", val.strip())
    if not m:
        return 0.0
    num = float(m.group(1))
    unit = m.group(2)
    return {"us": num / 1000.0, "ms": num, "s": num * 1000.0}[unit]


def run_wrk(duration: int, threads: int, conns: int, close_conn: bool = False) -> dict[str, Any]:
    cmd = ["wrk", f"-t{threads}", f"-c{conns}", f"-d{duration}s", "--latency"]
    if close_conn:
        cmd.extend(["-H", "Connection: close"])
    cmd.append(f"http://{TARGET_IP}/small.bin")
    res = run_cmd(ns_cmd("ns_client", cmd), check=False, timeout=duration + 25)
    txt = res.stdout
    qps = 0.0
    if m := re.search(r"Requests/sec:\s*([0-9.]+)", txt):
        qps = float(m.group(1))
    lat: dict[str, float] = {}
    for pct in ("50", "75", "90", "99"):
        if m := re.search(rf"^\s*{pct}%\s+([0-9.]+\s*(?:us|ms|s))", txt, re.M):
            lat[f"p{pct}_ms"] = round(parse_latency_to_ms(m.group(1)), 3)
    errors = 0
    if m := re.search(r"Socket errors:.*?connect\s+(\d+),\s+read\s+(\d+),\s+write\s+(\d+),\s+timeout\s+(\d+)", txt):
        errors = sum(int(m.group(i)) for i in range(1, 5))
    return {"rps": round(qps, 1), "errors": errors, **lat}


def run_udp_echo_pps(duration: int, workers: int) -> dict[str, Any]:
    script = f"""
import socket, threading, time, statistics
t_end = time.monotonic() + {duration}
latencies = []
counts = [0] * {workers}
lock = threading.Lock()
def worker(idx):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.25)
    s.connect(('{TARGET_IP}', 5202))
    payload = b'x' * 64
    local_lats = []
    while time.monotonic() < t_end:
        t0 = time.perf_counter()
        try:
            s.send(payload)
            s.recv(128)
            local_lats.append((time.perf_counter() - t0) * 1000.0)
            counts[idx] += 1
        except OSError:
            pass
    s.close()
    with lock:
        latencies.extend(local_lats[::10])
threads = [threading.Thread(target=worker, args=(i,)) for i in range({workers})]
for t in threads: t.start()
for t in threads: t.join()
latencies.sort()
p95 = latencies[int(len(latencies) * 0.95)] if latencies else 0.0
p99 = latencies[int(len(latencies) * 0.99)] if latencies else 0.0
import json
print(json.dumps({{"pps": round(sum(counts) / {duration}, 1), "p95_ms": round(p95, 3), "p99_ms": round(p99, 3)}}))
"""
    res = run_cmd(ns_cmd("ns_client", ["python3", "-c", script]), timeout=duration + 20)
    return json.loads(res.stdout)


def run_dns_stress(duration: int, exact: list[str]) -> dict[str, Any]:
    sample_rejects = json.dumps(exact[:50])
    script = f"""
import socket, struct, threading, time, json, random
rejects = {sample_rejects}
def build_q(name, qid):
    hdr = struct.pack('!HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    qname = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\\x00'
    return hdr + qname + struct.pack('!HH', 1, 1)

queries_ok = [build_q(f'hit-{{i % 32}}.bench.test', i + 1) for i in range(64)]
queries_rej = [build_q(rejects[i % len(rejects)], 1000 + i) for i in range(64)]
t_end = time.monotonic() + {duration}
ok_cnt = [0] * 8
rej_cnt = [0] * 8
lats = []
lock = threading.Lock()

def worker(idx):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    s.connect(('{TARGET_IP}', 53))
    local_lats = []
    i = 0
    while time.monotonic() < t_end:
        is_rej = (i & 3) == 0
        pkt = (queries_rej if is_rej else queries_ok)[i & 63]
        t0 = time.perf_counter()
        try:
            s.send(pkt)
            s.recv(512)
            local_lats.append((time.perf_counter() - t0) * 1000.0)
            if is_rej: rej_cnt[idx] += 1
            else: ok_cnt[idx] += 1
        except OSError:
            pass
        i += 1
    s.close()
    with lock:
        lats.extend(local_lats[::10])

threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
for t in threads: t.start()
for t in threads: t.join()
lats.sort()
total = sum(ok_cnt) + sum(rej_cnt)
print(json.dumps({{
    "qps": round(total / {duration}, 1),
    "accepted": sum(ok_cnt),
    "rejected": sum(rej_cnt),
    "p95_ms": round(lats[int(len(lats) * 0.95)] if lats else 0.0, 3),
    "p99_ms": round(lats[int(len(lats) * 0.99)] if lats else 0.0, 3),
}}))
"""
    res = run_cmd(ns_cmd("ns_client", ["python3", "-c", script]), timeout=duration + 20)
    return json.loads(res.stdout)


def run_long_conn_hold(max_conns: int, sampler: ProcSampler) -> dict[str, Any]:
    """Open `max_conns` persistent keep-alive HTTP sockets, hold 5s, close & settle 12s."""
    script = f"""
import json, resource, socket, time
lim = max(4096, {max_conns} * 2)
resource.setrlimit(resource.RLIMIT_NOFILE, (lim, lim))
conns = []
for _ in range({max_conns}):
    try:
        s = socket.create_connection(('{TARGET_IP}', 80), timeout=2.0)
        s.sendall(b'GET /healthz HTTP/1.1\\r\\nHost: bench.test\\r\\nConnection: keep-alive\\r\\n\\r\\n')
        s.recv(128)
        conns.append(s)
    except OSError:
        break
time.sleep(5.0)
opened = len(conns)
for s in conns:
    s.close()
print(json.dumps({{"opened": opened}}))
"""
    sampler.phase = f"conns_{max_conns}"
    res = subprocess.run(
        ns_cmd("ns_client", ["python3", "-c", script]),
        text=True,
        capture_output=True,
        timeout=90,
    )
    if res.returncode != 0:
        raise RuntimeError(f"run_long_conn_hold failed ({res.returncode}): {res.stderr.strip()}")
    opened = json.loads(res.stdout)["opened"]
    hold_stats = sampler.summarize_phase(f"conns_{max_conns}")
    sampler.phase = "recovery_idle"
    time.sleep(12.0)
    rec_stats = sampler.summarize_phase("recovery_idle")
    return {"opened": opened, "hold": hold_stats, "after_12s_recovery": rec_stats}


def cleanup_proxy_ns() -> None:
    """Removes leftover nft tables/sb_tun0/dae0/TC qdiscs/bpf pins in ns_proxy between A/B runs."""
    for cleanup_cmd in (
        ["nft", "flush", "ruleset"],
        ["ip", "link", "del", "sb_tun0"],
        ["ip", "link", "del", "meow_tun0"],
        ["ip", "link", "del", "concord_tun0"],
        ["ip", "link", "del", "dae0"],
        ["ip", "rule", "del", "fwmark", "1", "table", "100"],
        ["ip", "route", "flush", "table", "100"],
        ["ip", "rule", "del", "pref", "9199"],
        ["ip", "route", "flush", "table", "1835364215"],
        ["sh", "-c", "for p in $(seq 9000 9010); do ip rule del pref $p 2>/dev/null || true; done"],
        ["ip", "route", "flush", "table", "2022"],
        ["tc", "qdisc", "del", "dev", "p_lan0", "clsact"],
        ["tc", "qdisc", "del", "dev", "p_wan0", "clsact"],
    ):
        subprocess.run(ns_cmd("ns_proxy", cleanup_cmd), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for pin_pattern in ("sing-box*", "stress_*"):
        for pin_path in Path("/sys/fs/bpf").glob(pin_pattern):
            shutil.rmtree(pin_path, ignore_errors=True)


BPF_SYSCALL_RE = re.compile(r"bpf\((BPF_[A-Z_]+),(.*)\) += (-?\d+).*<([\d.]+)>$")
STRACE_LINE_RE = re.compile(r"^(\d+) +([\d.]+) +(.*)$")
UNFINISHED = " <unfinished ...>"
RESUMED = "<... bpf resumed>"


def parse_bpf_strace(text: str) -> list[dict[str, Any]]:
    """bpf(2) calls from `strace -f -ttt -T`, joining calls split across threads."""
    pending: dict[str, tuple[float, str]] = {}
    calls: list[dict[str, Any]] = []
    prog_names: dict[str, str] = {}
    for line in text.splitlines():
        m = STRACE_LINE_RE.match(line)
        if not m:
            continue
        tid, start, rest = m.group(1), float(m.group(2)), m.group(3)
        if rest.endswith(UNFINISHED):
            pending[tid] = (start, rest[: -len(UNFINISHED)])
            continue
        if rest.startswith(RESUMED):
            if tid not in pending:
                continue
            start, head = pending.pop(tid)
            rest = head + rest[len(RESUMED):]
        m = BPF_SYSCALL_RE.search(rest)
        if not m:
            continue
        cmd_name, args, ret, secs = m.group(1), m.group(2), m.group(3), float(m.group(4))
        name = re.search(r'(?:map_name|prog_name)="([^"]*)"', args)
        label = name.group(1) if name else ""
        if cmd_name == "BPF_PROG_LOAD" and not ret.startswith("-"):
            prog_names[ret] = label
        if cmd_name == "BPF_LINK_CREATE":
            fields = dict(re.findall(r"\b(prog_fd|target_fd|target_ifindex|attach_type)=([\w]+)", args))
            prog = prog_names.get(fields.get("prog_fd", ""), "fd" + fields.get("prog_fd", "?"))
            target = fields.get("target_ifindex") or fields.get("target_fd", "?")
            label = f"{prog}->{fields.get('attach_type', '?')}@{target}"
        calls.append({"tid": tid, "start": start, "cmd": cmd_name, "label": label, "ret": ret, "secs": secs})
    return sorted(calls, key=lambda c: c["start"])


VERIFIER_INSN_RE = re.compile(r"^(\d+): \(")
VERIFIER_LINFO_RE = re.compile(r"^; .* @ (\S+):(\d+)$")
VERIFIER_SUBPROG_RE = re.compile(r"^func#(\d+) @(\d+)$")
VERIFIER_GLOBAL_RE = re.compile(r"^(?:Func#(\d+) \('(\w+)'\) is global|Validating (\w+)\(\) func#(\d+))")
RUST_FN_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:unsafe\s+)?(?:extern\s+\"C\"\s+)?fn\s+(\w+)")


def summarize_verifier_log(text: str, src_root: Path) -> dict[str, Any]:
    """Processed-instruction counts of a level-1 verifier log, by source line and enclosing fn.

    Inlined code keeps its own line info, so a helper's cost lands on the helper.
    """
    starts: dict[int, tuple[str, int]] = {}
    visits: list[int] = []
    stats = ""
    pending: tuple[str, int] | None = None
    subprog_starts: list[int] = []
    subprog_names: dict[int, str] = {}
    for line in text.splitlines():
        if m := VERIFIER_SUBPROG_RE.match(line):
            subprog_starts.append(int(m.group(2)))
        elif m := VERIFIER_GLOBAL_RE.match(line):
            number = int(m.group(1) or m.group(4))
            subprog_names[number] = m.group(2) or m.group(3)
        elif m := VERIFIER_LINFO_RE.match(line):
            pending = (m.group(1), int(m.group(2)))
        elif m := VERIFIER_INSN_RE.match(line):
            idx = int(m.group(1))
            if pending is not None:
                starts.setdefault(idx, pending)
                pending = None
            visits.append(idx)
        elif line.startswith("processed "):
            stats = line
    order = sorted(starts)
    by_line: dict[tuple[str, int], int] = {}
    for idx in visits:
        i = bisect.bisect_right(order, idx) - 1
        loc = starts[order[i]] if i >= 0 else ("?", 0)
        by_line[loc] = by_line.get(loc, 0) + 1

    sources: dict[str, list[str] | None] = {}

    def enclosing_fn(path: str, lineno: int) -> str:
        if path not in sources:
            rel = path[path.find("crates/"):] if "crates/" in path else None
            try:
                sources[path] = (src_root / rel).read_text().splitlines() if rel else None
            except OSError:
                sources[path] = None
        lines = sources[path]
        short = path.rsplit("/", 1)[-1]
        if not lines:
            return f"{short}:?"
        for j in range(min(lineno, len(lines)) - 1, -1, -1):
            if m := RUST_FN_RE.match(lines[j]):
                return f"{short}:{m.group(1)}"
        return f"{short}:?"

    by_fn: dict[str, int] = {}
    for (path, lineno), n in by_line.items():
        key = enclosing_fn(path, lineno) if path != "?" else "?"
        by_fn[key] = by_fn.get(key, 0) + n
    # The kernel log names only global subprograms; statics stay numbered.
    by_subprog: dict[str, int] = {}
    for idx in visits:
        k = bisect.bisect_right(subprog_starts, idx) - 1
        key = subprog_names.get(k, "main" if k == 0 else f"static#{k}") if k >= 0 else "?"
        by_subprog[key] = by_subprog.get(key, 0) + 1
    return {"stats": stats, "visited": len(visits), "by_fn": by_fn, "by_line": by_line, "by_subprog": by_subprog}


def profile_honk_verifier(cmd: list[str], workdir: Path, log_dir: Path, src_root: Path) -> None:
    """One extra honk start with ci/verifier-log-shim.c, printing where each TC program's verifier time goes."""
    log_path = workdir / "honk_verifier_profile.log"
    with open(log_path, "w") as log_fh:
        proc = subprocess.Popen(ns_cmd("ns_proxy", cmd), stdout=log_fh, stderr=subprocess.STDOUT, text=True)
        try:
            wait_proxy_ready(proc, log_path)
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            cleanup_proxy_ns()
    for path in sorted(log_dir.glob("*.log")):
        text = path.read_text(errors="replace")
        summary = summarize_verifier_log(text, src_root)
        name = path.stem
        print(f"verifier-profile: {name} visited={summary['visited']} {text.splitlines()[0]} {summary['stats']}", flush=True)
        if summary["visited"] < 2000:
            continue
        total = summary["visited"]
        for fn_name, n in sorted(summary["by_fn"].items(), key=lambda kv: -kv[1])[:30]:
            print(f"verifier-profile: {name} fn {fn_name} insns={n} pct={100 * n / total:.1f}", flush=True)
        for subprog, n in sorted(summary["by_subprog"].items(), key=lambda kv: -kv[1])[:20]:
            print(f"verifier-profile: {name} subprog {subprog} insns={n} pct={100 * n / total:.1f}", flush=True)
        for (src, lineno), n in sorted(summary["by_line"].items(), key=lambda kv: -kv[1])[:20]:
            print(f"verifier-profile: {name} line {src.rsplit('/', 1)[-1]}:{lineno} insns={n}", flush=True)
        subprocess.run(["gzip", "-f", str(path)], check=False)


FGRAPH_RE = re.compile(r"^\s*(\d+)\)\s+(\S+)\s+\|\s*(?:[+!#*@$&]\s*)?([\d.]+ us)?\s*\|\s*(.*)$")


def summarize_function_graph(text: str) -> dict[str, list[float]]:
    """Inclusive microseconds per traced kernel function from a function_graph trace, keyed by depth-indented name."""
    stacks: dict[str, list[str]] = {}
    totals: dict[str, list[float]] = {}
    for line in text.splitlines():
        m = FGRAPH_RE.match(line)
        if not m:
            continue
        _cpu, task, dur, body = m.groups()
        body = body.strip()
        stack = stacks.setdefault(task, [])
        if body.endswith("{"):
            stack.append(body[:-1].strip().rstrip("()").strip())
        elif body.startswith("}"):
            name = stack.pop() if stack else "?"
            if dur:
                key = "  " * len(stack) + name
                totals.setdefault(key, []).append(float(dur.split()[0]))
        elif body.endswith(";") and dur:
            key = "  " * len(stack) + body[:-1].strip().rstrip("()").strip()
            totals.setdefault(key, []).append(float(dur.split()[0]))
    return totals


def probe_tc_attach_costs() -> None:
    """A/B wall time of TCX link creation and in-place link update against clsact.

    A trivial classifier is attached to fresh veth devices in the shape honk uses:
    three devices, ingress and egress each. TCX links are timed in-process; clsact
    goes through `tc`, so a `tc filter show` baseline is subtracted from each call.
    """
    import ctypes
    import struct

    print(f"tc-attach-probe: cpus={os.cpu_count()} affinity={len(os.sched_getaffinity(0))}", flush=True)
    libc = ctypes.CDLL(None, use_errno=True)
    nr_bpf = {"x86_64": 321, "aarch64": 280}[os.uname().machine]

    def bpf(cmd: int, attr: bytes) -> int:
        buf = ctypes.create_string_buffer(attr, 128)
        ret = libc.syscall(nr_bpf, cmd, buf, 128)
        if ret < 0:
            raise OSError(ctypes.get_errno(), f"bpf cmd {cmd}")
        return ret

    insns = ctypes.create_string_buffer(struct.pack("<BBhiBBhi", 0xB7, 0, 0, 0, 0x95, 0, 0, 0), 16)
    license_ = ctypes.create_string_buffer(b"GPL")
    prog_fd = bpf(5, struct.pack("<IIQQ", 3, 2, ctypes.addressof(insns), ctypes.addressof(license_)))
    prog2_fd = bpf(5, struct.pack("<IIQQ", 3, 2, ctypes.addressof(insns), ctypes.addressof(license_)))
    pin = "/sys/fs/bpf/stress_tc_probe"
    run_cmd(["rm", "-f", pin], check=False)
    path = ctypes.create_string_buffer(pin.encode())
    bpf(6, struct.pack("<QII", ctypes.addressof(path), prog_fd, 0))

    def tc_ms(args: list[str]) -> float:
        t0 = time.perf_counter()
        run_cmd(["tc", *args], check=True)
        return (time.perf_counter() - t0) * 1000

    devices = [f"hkprobe{i}" for i in range(6)]
    links: list[int] = []
    try:
        for dev in devices:
            run_cmd(["ip", "link", "add", dev, "type", "veth", "peer", "name", f"{dev}p"], check=True)
        for rnd in range(2):
            tcx = []
            for dev in devices[rnd * 3:rnd * 3 + 3]:
                ifindex = socket.if_nametoindex(dev)
                for attach_type, direction in ((46, "ingress"), (47, "egress")):
                    t0 = time.perf_counter()
                    links.append(bpf(28, struct.pack("<IIII", prog_fd, ifindex, attach_type, 0)))
                    tcx.append((time.perf_counter() - t0) * 1000)
            print(f"tc-attach-probe: round={rnd} tcx ms={[round(x, 2) for x in tcx]} total_ms={sum(tcx):.1f}", flush=True)
            update = []
            for fd in links:
                t0 = time.perf_counter()
                bpf(29, struct.pack("<IIII", fd, prog2_fd, 0, 0))
                update.append((time.perf_counter() - t0) * 1000)
            print(f"tc-attach-probe: round={rnd} tcx link_update ms={[round(x, 3) for x in update]} total_ms={sum(update):.2f}", flush=True)
            for fd in links:
                os.close(fd)
            links.clear()
            clsact = []
            for dev in devices[rnd * 3:rnd * 3 + 3]:
                run_cmd(["tc", "qdisc", "del", "dev", dev, "clsact"], check=False)
                base = statistics.median([tc_ms(["qdisc", "show", "dev", dev]) for _ in range(3)])
                cost = [tc_ms(["qdisc", "add", "dev", dev, "clsact"]) - base]
                for direction in ("ingress", "egress"):
                    cost.append(tc_ms(["filter", "add", "dev", dev, direction, "bpf", "da", "pinned", pin]) - base)
                clsact.extend(cost)
            print(f"tc-attach-probe: round={rnd} clsact ms(qdisc,in,eg per dev)={[round(x, 2) for x in clsact]} total_ms={sum(clsact):.1f}", flush=True)
    finally:
        for fd in links:
            os.close(fd)
        for dev in devices:
            run_cmd(["ip", "link", "del", dev], check=False)
        run_cmd(["rm", "-f", pin], check=False)
        os.close(prog_fd)
        os.close(prog2_fd)


def profile_honk_bpf_check(cmd: list[str], workdir: Path) -> None:
    """One extra honk start with ftrace function_graph under bpf_check: where verifier/JIT time goes."""
    tracing = Path("/sys/kernel/tracing")
    if not (tracing / "current_tracer").exists():
        subprocess.run(["mount", "-t", "tracefs", "tracefs", str(tracing)], check=False)

    def put(name: str, value: str) -> None:
        (tracing / name).write_text(value)

    log_path = workdir / "honk_bpf_check_profile.log"
    put("tracing_on", "0")
    put("current_tracer", "nop")
    put("buffer_size_kb", "65536")
    put("set_graph_function", "bpf_check")
    put("max_graph_depth", "5")
    put("options/funcgraph-proc", "1")
    put("current_tracer", "function_graph")
    put("trace", "")
    try:
        with open(log_path, "w") as log_fh:
            put("tracing_on", "1")
            proc = subprocess.Popen(ns_cmd("ns_proxy", cmd), stdout=log_fh, stderr=subprocess.STDOUT, text=True)
            try:
                wait_proxy_ready(proc, log_path)
            finally:
                put("tracing_on", "0")
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                cleanup_proxy_ns()
        text = (tracing / "trace").read_text(errors="replace")
    finally:
        put("current_tracer", "nop")
        put("set_graph_function", "")
        put("options/funcgraph-proc", "0")
        put("trace", "")
    (workdir / "honk_bpf_check_trace.log").write_text(text)
    totals = summarize_function_graph(text)
    for key, durs in sorted(totals.items(), key=lambda kv: -sum(kv[1]))[:60]:
        print(f"bpf-check-profile: {key} n={len(durs)} total_ms={sum(durs) / 1000:.2f} max_ms={max(durs) / 1000:.2f}", flush=True)


def profile_honk_bpf_syscalls(cmd: list[str], workdir: Path) -> None:
    """One extra honk cold start under strace, timing each bpf(2) call by map/program/link target."""
    log_path = workdir / "honk_bpf_profile.log"
    trace_path = workdir / "honk_bpf_profile_strace.log"
    with open(log_path, "w") as log_fh:
        proc = subprocess.Popen(ns_cmd("ns_proxy", cmd), stdout=log_fh, stderr=subprocess.STDOUT, text=True)
        try:
            ready_ms = wait_proxy_ready(proc, log_path)
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            cleanup_proxy_ns()
    calls = parse_bpf_strace(trace_path.read_text())
    totals: dict[str, list[float]] = {}
    for call in calls:
        totals.setdefault(call["cmd"], []).append(call["secs"])
    print(f"bpf-profile: cold_start_ms={ready_ms:.1f} (under strace)", flush=True)
    for cmd_name, secs in sorted(totals.items(), key=lambda kv: -sum(kv[1])):
        print(f"bpf-profile: {cmd_name} n={len(secs)} total_ms={sum(secs) * 1000:.2f}", flush=True)
    for call in sorted(calls, key=lambda c: -c["secs"])[:25]:
        print(f"bpf-profile: top {call['cmd']} {call['label'] or '-'} ms={call['secs'] * 1000:.2f}", flush=True)
    if calls:
        t0 = calls[0]["start"]
        for call in calls:
            if call["cmd"] in ("BPF_PROG_LOAD", "BPF_LINK_CREATE", "BPF_BTF_LOAD") or call["secs"] >= 0.001:
                print(
                    f"bpf-profile: at={(call['start'] - t0) * 1000:7.2f} ms={call['secs'] * 1000:6.2f} "
                    f"tid={call['tid']} {call['cmd']} {call['label'] or '-'} = {call['ret']}",
                    flush=True,
                )


def benchmark_scenario(
    *,
    name: str,
    engine: str,
    proxy_cmd: list[str],
    workdir: Path,
    duration: int,
    concurrency: int,
    max_conns: int,
    full_suite: bool,
    measure_bidirectional: bool = False,
    exact_rules: list[str],
) -> tuple[dict[str, Any], list[SamplePoint]]:
    log_path = workdir / f"{name}.log"
    log_fh = open(log_path, "w")

    def raise_nofile() -> None:
        resource.setrlimit(resource.RLIMIT_NOFILE, (65535, 65535))

    proc = subprocess.Popen(
        ns_cmd("ns_proxy", proxy_cmd),
        stdout=log_fh,
        stderr=subprocess.STDOUT,
        text=True,
        preexec_fn=raise_nofile,
    )
    sampler = ProcSampler(proc.pid, name, interval=0.2)
    sampler.start()
    result: dict[str, Any] = {"name": name, "engine": engine}
    try:
        ready_ms = wait_proxy_ready(proc, log_path)
        result["cold_start_ms"] = round(ready_ms, 1)
        if engine == "honk":
            print_verifier_cost(name)
        sampler.phase = "idle_startup"
        time.sleep(2.0)
        result["idle_startup"] = sampler.summarize_phase("idle_startup")

        sampler.phase = "tcp_throughput"
        result["tcp_1stream"] = run_iperf_tcp(duration, 1)
        result["tcp_8stream"] = run_iperf_tcp(duration, 8)
        if measure_bidirectional:
            result["tcp_8stream_dl"] = run_iperf_tcp(duration, 8, reverse=True)
        result["tcp_throughput_stats"] = sampler.summarize_phase("tcp_throughput")

        sampler.phase = "http_keepalive"
        result["http_keepalive"] = run_wrk(duration, 4, concurrency, close_conn=False)
        result["http_keepalive_stats"] = sampler.summarize_phase("http_keepalive")

        if full_suite or measure_bidirectional:
            sampler.phase = "http_cps"
            result["http_cps"] = run_wrk(duration, 4, min(concurrency, 64), close_conn=True)
            result["http_cps_stats"] = sampler.summarize_phase("http_cps")

        if full_suite:
            sampler.phase = "udp_echo"
            result["udp_echo_64b"] = run_udp_echo_pps(duration, 16)
            result["udp_iperf_1200b"] = run_iperf_udp(duration, 1200, "200M")
            result["udp_stats"] = sampler.summarize_phase("udp_echo")

            sampler.phase = "dns_stress"
            result["dns_stress"] = run_dns_stress(duration, exact_rules)
            result["dns_stats"] = sampler.summarize_phase("dns_stress")

            result["conn_scaling"] = run_long_conn_hold(max_conns, sampler)

        if proc.poll() is not None:
            raise RuntimeError(
                f"Proxy {name} exited mid-benchmark ({proc.returncode}):\n{log_path.read_text()[-4000:]}"
            )
    finally:
        sampler.stop()
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        log_fh.close()
        cleanup_proxy_ns()

    all_pts = sampler.samples
    if len(all_pts) < 5:
        raise RuntimeError(f"Too few proc samples ({len(all_pts)}) recorded for {name}")
    peak_hwm_mib = round(max(p.vmhwm_kib for p in all_pts) / 1024, 2)
    if peak_hwm_mib < 3.0:
        raise RuntimeError(f"Suspiciously low Peak HWM ({peak_hwm_mib} MiB) for {name}")
    result["overall_peak_hwm_mib"] = peak_hwm_mib
    result["overall_max_pss_anon_mib"] = round(max(p.pss_anon_kib for p in all_pts) / 1024, 2)
    idle_s = result.get("idle_startup") or {}
    steady_s = result.get("http_keepalive_stats") or result.get("tcp_throughput_stats") or {}
    if isinstance(idle_s.get("hwm_mib"), (int, float)):
        result["startup_hwm_mib"] = idle_s["hwm_mib"]
    if isinstance(idle_s.get("pss_anon_max_mib"), (int, float)):
        result["startup_anon_pss_mib"] = idle_s["pss_anon_max_mib"]
    if isinstance(steady_s.get("rss_median_mib"), (int, float)):
        result["steady_rss_mib"] = steady_s["rss_median_mib"]
    if isinstance(steady_s.get("pss_anon_max_mib"), (int, float)):
        result["steady_anon_pss_mib"] = steady_s["pss_anon_max_mib"]
    return result, all_pts


def generate_markdown_summary(report: dict[str, Any]) -> str:
    results = report["scenarios"]
    by_name = {r["name"]: r for r in results}
    meow_meta = ""
    if report["meta"].get("meow_size_mib"):
        meow_meta = f" | **meow binary**: `{report['meta']['meow_size_mib']:.2f} MiB` (`{report['meta'].get('meow_version', '')}`)"
    concord_meta = ""
    if report["meta"].get("concord_size_mib"):
        concord_meta = f" | **concord binary**: `{report['meta']['concord_size_mib']:.2f} MiB`" + (
            f" (`{report['meta'].get('concord_rev', '')}`)" if report["meta"].get("concord_rev") else ""
        )
    engines = ["honk", "sing-box"]
    if meow_meta:
        engines.append("meow-rs")
    if concord_meta:
        engines.append("concord")
    title_str = f"# {' vs '.join(engines)} Benchmark Comparison"
    has_dl = any("tcp_8stream_dl" in r for r in results)
    dl_hdr = " TCP 8s DL (Gbps) |" if has_dl else ""
    dl_sep = "---:|" if has_dl else ""
    lines = [
        title_str,
        "",
        f"- **honk-core binary**: `{report['meta']['honk_size_mib']:.2f} MiB` | **sing-box binary**: `{report['meta']['singbox_size_mib']:.2f} MiB` (`{report['meta']['singbox_version']}`){meow_meta}{concord_meta}",
        f"- **Kernel**: `{report['meta']['uname']}` | **Workload**: `{report['meta']['duration']}s` per stage, `{report['meta']['concurrency']}` HTTP conns, `{report['meta']['max_conns']}` hold conns",
        f"- **Upstream Mode**: `{report['meta'].get('upstream_mode', 'dual-end')}`",
        "",
        "## Overview Matrix",
        "",
        f"| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) |{dl_hdr} TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |",
        f"|---|---:|---:|---:|---:|{dl_sep}---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        idle = r.get("idle_startup", {}).get("rss_median_mib", "-")
        hwm = r.get("overall_peak_hwm_mib", "-")
        tcp8 = r.get("tcp_8stream", {}).get("gbps", "-")
        tcp8_dl = f" {r.get('tcp_8stream_dl', {}).get('gbps', '-')} |" if has_dl else ""
        tcp_cpu = r.get("tcp_throughput_stats", {}).get("cpu_avg_pct", "-")
        http = r.get("http_keepalive", {})
        http_s = f"{http.get('rps', '-')} / {http.get('p99_ms', '-')}"
        cps = r.get("http_cps", {}).get("rps", "-")
        udp = r.get("udp_echo_64b", {})
        udp_s = f"{udp.get('pps', '-')} / {udp.get('p99_ms', '-')}" if udp else "-"
        udp_cpu = r.get("udp_stats", {}).get("cpu_avg_pct", "-") if udp else "-"
        dns = r.get("dns_stress", {})
        dns_s = f"{dns.get('qps', '-')} ({dns.get('p99_ms', '-')})" if dns else "-"
        rec = r.get("conn_scaling", {}).get("after_12s_recovery", {}).get("rss_median_mib", "-")
        lines.append(
            f"| `{r['name']}` | {r.get('cold_start_ms', '-')} | {idle} | {hwm} | {tcp8} |{tcp8_dl} {tcp_cpu} | {http_s} | {cps} | {udp_s} | {udp_cpu} | {dns_s} | {rec} |"
        )

    # Grouped side-by-side protocol summary table
    has_meow = any(r["name"].startswith("meow_") for r in results)
    has_concord = any(r["name"].startswith("concord_") for r in results)
    proto_rows = [
        ("Direct", "honk_direct", "singbox_ebpf_socket_assign_direct", "singbox_tun_go_direct", "meow_tproxy_direct", "meow_tun_system_direct", "concord_tproxy_direct", "concord_tun_system_direct"),
        ("VLESS+TLS", "honk_vless_tls", "singbox_ebpf_vless_tls", "singbox_tun_go_vless_tls", "meow_tproxy_vless_tls", "meow_tun_system_vless_tls", "concord_tproxy_vless_tls", "concord_tun_system_vless_tls"),
        ("VLESS+Vision", "honk_vless_vision", "singbox_ebpf_vless_vision", "singbox_tun_go_vless_vision", "meow_tproxy_vless_vision", "meow_tun_system_vless_vision", "concord_tproxy_vless_vision", "concord_tun_system_vless_vision"),
        ("SS AEAD", "honk_ss_aead", "singbox_ebpf_ss_aead", "singbox_tun_go_ss_aead", "meow_tproxy_ss_aead", "meow_tun_system_ss_aead", "concord_tproxy_ss_aead", "concord_tun_system_ss_aead"),
        ("SS-2022", "honk_ss_2022", "singbox_ebpf_ss_2022", "singbox_tun_go_ss_2022", "meow_tproxy_ss_2022", "meow_tun_system_ss_2022", "concord_tproxy_ss_2022", "concord_tun_system_ss_2022"),
        ("Snell v6", "honk_snell_v6", "singbox_ebpf_snell_v6", "singbox_tun_go_snell_v6", "meow_tproxy_snell_v6", "meow_tun_system_snell_v6", "concord_tproxy_snell_v6", "concord_tun_system_snell_v6"),
        ("Hysteria2", "honk_hy2", "singbox_ebpf_hy2", "singbox_tun_go_hy2", "meow_tproxy_hy2", "meow_tun_system_hy2", "concord_tproxy_hy2", "concord_tun_system_hy2"),
        ("Trojan+TLS", "honk_trojan", "singbox_ebpf_trojan", "singbox_tun_go_trojan", "meow_tproxy_trojan", "meow_tun_system_trojan", "concord_tproxy_trojan", "concord_tun_system_trojan"),
        ("VMess", "honk_vmess", "singbox_ebpf_vmess", "singbox_tun_go_vmess", "meow_tproxy_vmess", "meow_tun_system_vmess", "concord_tproxy_vmess", "concord_tun_system_vmess"),
        ("AnyTLS", "honk_anytls", "singbox_ebpf_anytls", "singbox_tun_go_anytls", "meow_tproxy_anytls", "meow_tun_system_anytls", "concord_tproxy_anytls", "concord_tun_system_anytls"),
        ("TUIC", "honk_tuic", "singbox_ebpf_tuic", "singbox_tun_go_tuic", "meow_tproxy_tuic", "meow_tun_system_tuic", "concord_tproxy_tuic", "concord_tun_system_tuic"),
    ]
    def _cell(k: str) -> str:
        r = by_name.get(k)
        if not r:
            return "-"
        g = r.get("tcp_8stream", {}).get("gbps")
        ka = r.get("http_keepalive", {}).get("rps")
        hwm = r.get("overall_peak_hwm_mib")
        g_s = f"{g:.2f}G" if isinstance(g, (int, float)) else "-"
        ka_s = f"{ka/1000:.1f}k" if isinstance(ka, (int, float)) else "-"
        h_s = f"{hwm:.1f}M" if isinstance(hwm, (int, float)) else "-"
        return f"{g_s} / {ka_s} / {h_s}"

    extra_cols = []
    if has_meow:
        extra_cols.extend(["`meow-rs` TProxy", "`meow-rs` TUN sys"])
    if has_concord:
        extra_cols.extend(["`concord` TProxy", "`concord` TUN sys"])
    hdr_cols = ["Protocol", "`honk` eBPF", "`sing-box` eBPF", "`sing-box` TUN Go", *extra_cols]
    lines += [
        "",
        "## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)",
        "",
        "| " + " | ".join(hdr_cols) + " |",
        "|---|" + "|".join("---:" for _ in hdr_cols[1:]) + "|",
    ]
    for plabel, k_hk, k_sbe, k_sbt, k_mtp, k_mtun, k_ctp, k_ctun in proto_rows:
        row_cells = [_cell(k_hk), _cell(k_sbe), _cell(k_sbt)]
        if has_meow:
            row_cells.extend([_cell(k_mtp), _cell(k_mtun)])
        if has_concord:
            row_cells.extend([_cell(k_ctp), _cell(k_ctun)])
        lines.append(f"| **{plabel}** | " + " | ".join(row_cells) + " |")

    # Pairwise Direct / VLESS / SS / SS-2022 / Snell / Hy2 delta table
    pairs = [
        ("Direct (honk eBPF vs sing-box eBPF socket_assign)", "honk_direct", "singbox_ebpf_socket_assign_direct"),
        ("Direct (honk eBPF vs sing-box TUN Go stack)", "honk_direct", "singbox_tun_go_direct"),
        ("Direct (honk eBPF vs sing-box TUN gvisor)", "honk_direct", "singbox_tun_gvisor_direct"),
        ("VLESS+TLS (honk eBPF vs sing-box eBPF)", "honk_vless_tls", "singbox_ebpf_vless_tls"),
        ("VLESS+TLS (honk eBPF vs sing-box TUN Go stack)", "honk_vless_tls", "singbox_tun_go_vless_tls"),
        ("VLESS+Vision (honk eBPF vs sing-box eBPF)", "honk_vless_vision", "singbox_ebpf_vless_vision"),
        ("VLESS+Vision (honk eBPF vs sing-box TUN Go stack)", "honk_vless_vision", "singbox_tun_go_vless_vision"),
        ("Shadowsocks AEAD (honk eBPF vs sing-box eBPF)", "honk_ss_aead", "singbox_ebpf_ss_aead"),
        ("Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack)", "honk_ss_aead", "singbox_tun_go_ss_aead"),
        ("Shadowsocks 2022 (honk eBPF vs sing-box eBPF)", "honk_ss_2022", "singbox_ebpf_ss_2022"),
        ("Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack)", "honk_ss_2022", "singbox_tun_go_ss_2022"),
        ("Snell v6 (honk eBPF vs sing-box eBPF)", "honk_snell_v6", "singbox_ebpf_snell_v6"),
        ("Snell v6 (honk eBPF vs sing-box TUN Go stack)", "honk_snell_v6", "singbox_tun_go_snell_v6"),
        ("Hysteria2 (honk eBPF vs sing-box eBPF)", "honk_hy2", "singbox_ebpf_hy2"),
        ("Hysteria2 (honk eBPF vs sing-box TUN Go stack)", "honk_hy2", "singbox_tun_go_hy2"),
        ("Direct (honk eBPF vs meow-rs TProxy)", "honk_direct", "meow_tproxy_direct"),
        ("Direct (honk eBPF vs meow-rs TUN system)", "honk_direct", "meow_tun_system_direct"),
        ("VLESS+TLS (honk eBPF vs meow-rs TProxy)", "honk_vless_tls", "meow_tproxy_vless_tls"),
        ("VLESS+TLS (honk eBPF vs meow-rs TUN system)", "honk_vless_tls", "meow_tun_system_vless_tls"),
        ("VLESS+Vision (honk eBPF vs meow-rs TProxy)", "honk_vless_vision", "meow_tproxy_vless_vision"),
        ("VLESS+Vision (honk eBPF vs meow-rs TUN system)", "honk_vless_vision", "meow_tun_system_vless_vision"),
        ("Shadowsocks AEAD (honk eBPF vs meow-rs TProxy)", "honk_ss_aead", "meow_tproxy_ss_aead"),
        ("Shadowsocks AEAD (honk eBPF vs meow-rs TUN system)", "honk_ss_aead", "meow_tun_system_ss_aead"),
        ("Snell v6 (honk eBPF vs meow-rs TProxy)", "honk_snell_v6", "meow_tproxy_snell_v6"),
        ("Snell v6 (honk eBPF vs meow-rs TUN system)", "honk_snell_v6", "meow_tun_system_snell_v6"),
        ("Hysteria2 (honk eBPF vs meow-rs TProxy)", "honk_hy2", "meow_tproxy_hy2"),
        ("Hysteria2 (honk eBPF vs meow-rs TUN system)", "honk_hy2", "meow_tun_system_hy2"),
        ("Direct (honk eBPF vs concord TProxy)", "honk_direct", "concord_tproxy_direct"),
        ("Direct (honk eBPF vs concord TUN system)", "honk_direct", "concord_tun_system_direct"),
        ("VLESS+TLS (honk eBPF vs concord TProxy)", "honk_vless_tls", "concord_tproxy_vless_tls"),
        ("VLESS+TLS (honk eBPF vs concord TUN system)", "honk_vless_tls", "concord_tun_system_vless_tls"),
        ("VLESS+Vision (honk eBPF vs concord TProxy)", "honk_vless_vision", "concord_tproxy_vless_vision"),
        ("VLESS+Vision (honk eBPF vs concord TUN system)", "honk_vless_vision", "concord_tun_system_vless_vision"),
        ("Shadowsocks AEAD (honk eBPF vs concord TProxy)", "honk_ss_aead", "concord_tproxy_ss_aead"),
        ("Shadowsocks AEAD (honk eBPF vs concord TUN system)", "honk_ss_aead", "concord_tun_system_ss_aead"),
        ("Shadowsocks 2022 (honk eBPF vs concord TProxy)", "honk_ss_2022", "concord_tproxy_ss_2022"),
        ("Shadowsocks 2022 (honk eBPF vs concord TUN system)", "honk_ss_2022", "concord_tun_system_ss_2022"),
        ("Snell v6 (honk eBPF vs concord TProxy)", "honk_snell_v6", "concord_tproxy_snell_v6"),
        ("Snell v6 (honk eBPF vs concord TUN system)", "honk_snell_v6", "concord_tun_system_snell_v6"),
        ("Hysteria2 (honk eBPF vs concord TProxy)", "honk_hy2", "concord_tproxy_hy2"),
        ("Hysteria2 (honk eBPF vs concord TUN system)", "honk_hy2", "concord_tun_system_hy2"),
    ]
    lines += [
        "",
        "## Pairwise Delta (`honk` vs `sing-box`)",
        "",
        "| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |",
        "|---|---:|---:|---:|",
    ]
    for label, hk_k, sb_k in pairs:
        if hk_k in by_name and sb_k in by_name:
            hk, sb = by_name[hk_k], by_name[sb_k]
            def delta_pct(a: float, b: float, higher_better: bool = True) -> str:
                if not b:
                    return "-"
                d = (a - b) / b * 100.0
                sign = "+" if d >= 0 else ""
                good = (d >= 0) if higher_better else (d <= 0)
                other = (
                    "concord"
                    if sb_k.startswith("concord_")
                    else ("meow-rs" if sb_k.startswith("meow_") else "sing-box")
                )
                return f"{sign}{d:.1f}% {'(honk better)' if good else f'({other} better)'}"

            t_d = delta_pct(hk["tcp_8stream"]["gbps"], sb["tcp_8stream"]["gbps"], True)
            h_d = delta_pct(hk["http_keepalive"]["rps"], sb["http_keepalive"]["rps"], True)
            m_d = delta_pct(hk["overall_peak_hwm_mib"], sb["overall_peak_hwm_mib"], False)
            lines.append(f"| {label} | {t_d} | {h_d} | {m_d} |")

    has_shoes = any(r["name"].startswith("honk_shoes_") for r in results)
    if has_shoes:
        lines += [
            "",
            "## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)",
            "",
            "| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for plabel, slug in [
            ("VLESS+TLS", "vless_tls"),
            ("VLESS+Vision", "vless_vision"),
            ("SS AEAD", "ss_aead"),
            ("Snell v6", "snell_v6"),
            ("Hysteria2", "hy2"),
        ]:
            hk = by_name.get(f"honk_{slug}")
            sh = by_name.get(f"honk_shoes_{slug}")
            if not (hk and sh):
                continue

            def srv_cmp(a: float | None, b: float | None, fmt_fn) -> tuple[str, str, str]:
                sa = fmt_fn(a) if isinstance(a, (int, float)) else "-"
                sb = fmt_fn(b) if isinstance(b, (int, float)) else "-"
                if not isinstance(a, (int, float)) or not isinstance(b, (int, float)) or b == 0:
                    return sa, sb, "-"
                d = (a - b) / b * 100.0
                return sa, sb, f"{'+' if d >= 0 else ''}{d:.1f}%"

            u1, u2, ud = srv_cmp(hk.get("tcp_8stream", {}).get("gbps"), sh.get("tcp_8stream", {}).get("gbps"), lambda v: f"{v:.3f}")
            d1, d2, dd = srv_cmp(hk.get("tcp_8stream_dl", {}).get("gbps"), sh.get("tcp_8stream_dl", {}).get("gbps"), lambda v: f"{v:.3f}")
            k1, k2, kd = srv_cmp(hk.get("http_keepalive", {}).get("rps"), sh.get("http_keepalive", {}).get("rps"), lambda v: f"{v:.1f}")
            c1, c2, cd = srv_cmp(hk.get("http_cps", {}).get("rps"), sh.get("http_cps", {}).get("rps"), lambda v: f"{v:.1f}")
            lines.append(
                f"| **{plabel}** | {u1} | {u2} | {ud} | {d1} | {d2} | {dd} | {k1} | {k2} | {kd} | {c1} | {c2} | {cd} |"
            )

    # Mermaid charts (GitHub renders xychart-beta natively in step summaries)
    short_labels = {
        "honk_direct": "honk direct",
        "singbox_ebpf_socket_assign_direct": "sb sock direct",
        "singbox_ebpf_packet_rewrite_direct": "sb pkt direct",
        "singbox_tun_go_direct": "sb tun direct",
        "singbox_tun_gvisor_direct": "sb gvisor direct",
        "honk_vless_tls": "honk vless",
        "honk_shoes_vless_tls": "shoes vless",
        "singbox_ebpf_vless_tls": "sb ebpf vless",
        "singbox_tun_go_vless_tls": "sb tun vless",
        "honk_vless_vision": "honk vision",
        "honk_shoes_vless_vision": "shoes vision",
        "singbox_ebpf_vless_vision": "sb ebpf vision",
        "singbox_tun_go_vless_vision": "sb tun vision",
        "honk_ss_aead": "honk ss",
        "honk_shoes_ss_aead": "shoes ss",
        "singbox_ebpf_ss_aead": "sb ebpf ss",
        "singbox_tun_go_ss_aead": "sb tun ss",
        "honk_ss_2022": "honk ss2022",
        "singbox_ebpf_ss_2022": "sb ebpf ss2022",
        "singbox_tun_go_ss_2022": "sb tun ss2022",
        "honk_snell_v6": "honk snell6",
        "honk_shoes_snell_v6": "shoes snell6",
        "singbox_ebpf_snell_v6": "sb ebpf snell6",
        "singbox_tun_go_snell_v6": "sb tun snell6",
        "honk_hy2": "honk hy2",
        "honk_shoes_hy2": "shoes hy2",
        "singbox_ebpf_hy2": "sb ebpf hy2",
        "singbox_tun_go_hy2": "sb tun hy2",
        "meow_tproxy_direct": "meow tp direct",
        "meow_tun_system_direct": "meow tun direct",
        "meow_tproxy_vless_tls": "meow tp vless",
        "meow_tun_system_vless_tls": "meow tun vless",
        "meow_tproxy_vless_vision": "meow tp vision",
        "meow_tun_system_vless_vision": "meow tun vision",
        "meow_tproxy_ss_aead": "meow tp ss",
        "meow_tun_system_ss_aead": "meow tun ss",
        "meow_tproxy_snell_v6": "meow tp snell6",
        "meow_tun_system_snell_v6": "meow tun snell6",
        "meow_tproxy_hy2": "meow tp hy2",
        "meow_tun_system_hy2": "meow tun hy2",
        "concord_tproxy_direct": "concord tp direct",
        "concord_tun_system_direct": "concord tun direct",
        "concord_tproxy_vless_tls": "concord tp vless",
        "concord_tun_system_vless_tls": "concord tun vless",
        "concord_tproxy_vless_vision": "concord tp vision",
        "concord_tun_system_vless_vision": "concord tun vision",
        "concord_tproxy_ss_aead": "concord tp ss",
        "concord_tun_system_ss_aead": "concord tun ss",
        "concord_tproxy_ss_2022": "concord tp ss2022",
        "concord_tun_system_ss_2022": "concord tun ss2022",
        "concord_tproxy_snell_v6": "concord tp snell6",
        "concord_tun_system_snell_v6": "concord tun snell6",
        "concord_tproxy_hy2": "concord tp hy2",
        "concord_tun_system_hy2": "concord tun hy2",
    }
    labels_q = ", ".join(f'"{short_labels.get(r["name"], r["name"])}"' for r in results)
    tcp_vals = ", ".join(str(r.get("tcp_8stream", {}).get("gbps", 0)) for r in results)
    tcp_ymax = max(5, int(math.ceil(max((r.get("tcp_8stream", {}).get("gbps", 0) for r in results), default=5) * 1.25)))
    hwm_vals = ", ".join(str(r.get("overall_peak_hwm_mib", 0)) for r in results)
    hwm_ymax = max(100, int(max((r.get("overall_peak_hwm_mib", 0) for r in results), default=50) * 1.25))
    http_vals = ", ".join(str(r.get("http_keepalive", {}).get("rps", 0)) for r in results)
    http_ymax = max(1000, int(max((r.get("http_keepalive", {}).get("rps", 0) for r in results), default=1000) * 1.2))

    lines += ["", "## Visual Charts", ""]
    charts = [
        ("8-Stream TCP Throughput (Gbps, higher is better)", "Gbps", tcp_ymax, tcp_vals),
        ("Peak Physical Memory VmHWM (MiB, lower is better)", "MiB", hwm_ymax, hwm_vals),
        ("HTTP Keep-Alive Throughput (Req/sec, higher is better)", "Req/sec", http_ymax, http_vals),
    ]
    for title, unit, ymax, vals in charts:
        lines += [
            "```mermaid",
            "xychart-beta horizontal",
            f'  title "{title}"',
            f"  x-axis [{labels_q}]",
            f'  y-axis "{unit}" 0 --> {ymax}',
            f"  bar [{vals}]",
            "```",
            "",
        ]
    drop_rows = []
    for r in results:
        for test in ("tcp_1stream", "tcp_8stream", "tcp_8stream_dl"):
            drops = (r.get(test) or {}).get("drops")
            if drops:
                cells = ", ".join(f"`{k}` {v}" for k, v in sorted(drops.items()))
                drop_rows.append(f"| `{r['name']}` | `{test}` | {cells} |")
    if drop_rows:
        lines += [
            "## Kernel Drop Counters (delta per iperf run)",
            "",
            "| Scenario | Test | Non-zero counters |",
            "|---|---|---|",
            *drop_rows,
            "",
        ]
    return "\n".join(lines)


def try_generate_png_charts(report: dict[str, Any], out_dir: Path) -> None:
    try:
        from datetime import datetime, timezone, timedelta
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.patches import Patch
        from matplotlib.ticker import FuncFormatter
    except ImportError:
        return

    charts_dir = out_dir / "charts"
    charts_dir.mkdir(parents=True, exist_ok=True)
    scenarios = report["scenarios"]
    names = [s["name"] for s in scenarios]

    def bar_color(name: str) -> str:
        if name.startswith("honk_shoes_"):
            return "#9467bd"
        if name.startswith("honk_"):
            return "#1f77b4"
        if name.startswith("singbox_ebpf_"):
            return "#ff7f0e"
        if name.startswith("singbox_tun_"):
            return "#ffb366"
        if name.startswith("meow_tproxy_"):
            return "#2ca02c"
        if name.startswith("meow_tun_"):
            return "#17becf"
        if name.startswith("concord_tproxy_"):
            return "#e377c2"
        if name.startswith("concord_tun_"):
            return "#bcbd22"
        return "#7f7f7f"

    colors = [bar_color(n) for n in names]
    has_meow = any(n.startswith("meow_") for n in names)
    has_concord = any(n.startswith("concord_") for n in names)
    has_shoes = any(n.startswith("honk_shoes_") for n in names)

    fig_h = max(12.0, round(len(scenarios) * 0.44 + 2.2, 1))
    fig, axes = plt.subplots(2, 2, figsize=(18, fig_h))
    chart_engines = ["honk-core", "sing-box"]
    if has_meow:
        chart_engines.append("meow-rs")
    if has_concord:
        chart_engines.append("concord")
    title = f"{' vs '.join(chart_engines)} Stress Comparison"
    ts_utc8 = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M (UTC+8)")
    meta = report.get("meta", {})
    subtitle = f"Kernel {meta.get('uname', '-')}  |  {meta.get('duration', '-')}s/stage  |  {ts_utc8}"
    fig.suptitle(title, fontsize=15, fontweight="bold", y=0.992)
    fig.text(0.99, 0.974, subtitle, ha="right", va="top", fontsize=9.5, color="#555555")

    legend_items = [
        Patch(facecolor="#1f77b4", label="honk (eBPF)"),
        Patch(facecolor="#ff7f0e", label="sing-box (eBPF)"),
        Patch(facecolor="#ffb366", label="sing-box (TUN Go)"),
    ]
    if has_shoes:
        legend_items.append(Patch(facecolor="#9467bd", label="honk client -> shoes"))
    if has_meow:
        legend_items += [
            Patch(facecolor="#2ca02c", label="meow-rs (TProxy)"),
            Patch(facecolor="#17becf", label="meow-rs (TUN sys)"),
        ]
    if has_concord:
        legend_items += [
            Patch(facecolor="#e377c2", label="concord (TProxy)"),
            Patch(facecolor="#bcbd22", label="concord (TUN sys)"),
        ]
    fig.legend(
        handles=legend_items,
        loc="upper left",
        bbox_to_anchor=(0.01, 0.980),
        ncol=len(legend_items),
        frameon=False,
        fontsize=9.5,
    )

    # Identify protocol group boundaries for subtle horizontal dividers
    def proto_key(name: str) -> str:
        for suf in ("_direct", "_vless_tls", "_vless_vision", "_ss_aead", "_ss_2022", "_snell_v6", "_hy2"):
            if name.endswith(suf):
                return suf
        return name

    dividers = [
        i - 0.5
        for i in range(1, len(names))
        if proto_key(names[i]) != proto_key(names[i - 1])
    ]

    panels = [
        (axes[0, 0], "TCP 8-Stream Throughput (Gbps, higher is better)", [s.get("tcp_8stream", {}).get("gbps", 0) for s in scenarios], lambda v: f"{v:.2f}"),
        (axes[0, 1], "HTTP Keep-Alive RPS (higher is better)", [s.get("http_keepalive", {}).get("rps", 0) for s in scenarios], lambda v: f"{v/1000:.1f}k" if v >= 1000 else f"{v:.0f}"),
        (axes[1, 0], "HTTP P99 Latency (ms, lower is better)", [s.get("http_keepalive", {}).get("p99_ms", 0) for s in scenarios], lambda v: f"{v:.2f}"),
        (axes[1, 1], "Peak Memory VmHWM (MiB, lower is better)", [s.get("overall_peak_hwm_mib", 0) for s in scenarios], lambda v: f"{v:.1f}"),
    ]

    for idx, (ax, ptitle, vals, fmt) in enumerate(panels):
        bars = ax.barh(names, vals, color=colors, height=0.72)
        ax.set_title(ptitle, fontsize=11, fontweight="bold")
        ax.invert_yaxis()
        ax.grid(axis="x", linestyle="--", alpha=0.35)
        ax.set_axisbelow(True)
        for y in dividers:
            ax.axhline(y, color="#cccccc", linewidth=0.8, linestyle="-")
        vmax = max(vals) if vals else 1.0
        ax.set_xlim(0, vmax * 1.16 if vmax > 0 else 1.0)
        if idx == 1:
            ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{int(x / 1000)}k" if x >= 1000 else str(int(x))))
        for bar, v in zip(bars, vals):
            ax.text(
                v + (vmax * 0.012 if vmax > 0 else 0.05),
                bar.get_y() + bar.get_height() / 2,
                fmt(v),
                va="center",
                ha="left",
                fontsize=7.8,
                color="#222222",
            )
        ax.tick_params(axis="y", labelsize=8.2)

    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.955))
    fig.savefig(charts_dir / "overview.png", dpi=150)
    plt.close(fig)

def parse_protocols(raw: str) -> set[str] | None:
    """Parse comma/space-separated protocol names into canonical mode keys, or None for all."""
    tokens = [t.strip().lower().replace("_", "-") for t in raw.replace(",", " ").split() if t.strip()]
    if not tokens or tokens == ["all"]:
        return None
    valid = {"direct", "vless-tls", "vless-vision", "ss-aead", "ss-2022", "snell-v6", "hy2", "trojan", "vmess", "anytls", "tuic"}
    aliases = {"hysteria2": "hy2", "ss": "ss-aead", "snell": "snell-v6", "trojan-tls": "trojan", "tuic-v5": "tuic"}
    selected: set[str] = set()
    unknown: list[str] = []
    for tok in tokens:
        canon = aliases.get(tok, tok)
        if canon in valid:
            selected.add(canon)
        else:
            unknown.append(tok)
    if unknown:
        raise SystemExit(
            f"error: unknown protocol(s) {unknown}; valid: {', '.join(sorted(valid))}"
        )
    return selected


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--honk-bin", required=True)
    ap.add_argument("--honk-server-bin", default="")
    ap.add_argument("--singbox-bin", required=True)
    ap.add_argument("--shoes-bin", default="")
    ap.add_argument("--meow-bin", default="")
    ap.add_argument("--concord-bin", default="")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--duration", type=int, default=15)
    ap.add_argument("--concurrency", type=int, default=128)
    ap.add_argument("--max-conns", type=int, default=1000)
    ap.add_argument("--include-gvisor", action="store_true")
    ap.add_argument("--compare-shoes", action="store_true")
    ap.add_argument("--server-compare-only", action="store_true")
    ap.add_argument("--protocols", default="", help="Comma-separated protocol filter (empty = all)")
    args = ap.parse_args()
    selected_protocols = parse_protocols(args.protocols)
    if args.server_compare_only:
        args.compare_shoes = True
    if args.compare_shoes and not args.shoes_bin:
        ap.error("--compare-shoes requires --shoes-bin")

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    exact_rules, suffix_rules = build_synthetic_rules()

    workdir = Path(tempfile.mkdtemp(prefix="honk-stress-"))
    upstream_procs: list[subprocess.Popen[str]] = []
    try:
        setup_namespaces()
        upstream_procs = start_upstream_services(
            workdir,
            args.singbox_bin,
            args.shoes_bin,
            args.honk_server_bin,
            compare_shoes=args.compare_shoes,
            server_compare_only=args.server_compare_only,
        )

        plan: list[tuple[str, str, str, str, bool]] = []
        if not args.server_compare_only and (selected_protocols is None or "direct" in selected_protocols):
            plan.extend([
                ("honk_direct", "honk", "ebpf", "direct", True),
                ("singbox_ebpf_socket_assign_direct", "sing-box", "ebpf_socket_assign", "direct", True),
                ("singbox_tun_go_direct", "sing-box", "default_go", "direct", True),
            ])
            if args.include_gvisor:
                plan.append(("singbox_tun_gvisor_direct", "sing-box", "gvisor", "direct", True))
            if args.meow_bin:
                plan.extend([
                    ("meow_tproxy_direct", "meow-rs", "tproxy", "direct", True),
                    ("meow_tun_system_direct", "meow-rs", "tun_system", "direct", True),
                ])
            if args.concord_bin:
                plan.extend([
                    ("concord_tproxy_direct", "concord", "tproxy", "direct", True),
                    ("concord_tun_system_direct", "concord", "tun_system", "direct", True),
                ])
        for mode_slug, mode_key in [
            ("vless_tls", "vless-tls"),
            ("vless_vision", "vless-vision"),
            ("ss_aead", "ss-aead"),
            ("ss_2022", "ss-2022"),
            ("snell_v6", "snell-v6"),
            ("hy2", "hy2"),
            ("trojan", "trojan"),
            ("vmess", "vmess"),
            ("anytls", "anytls"),
            ("tuic", "tuic"),
        ]:
            if selected_protocols is not None and mode_key not in selected_protocols:
                continue
            if args.server_compare_only and mode_key not in SHOES_SUPPORTED:
                continue
            plan.append((f"honk_{mode_slug}", "honk", "ebpf", mode_key, False))
            if args.compare_shoes and mode_key in SHOES_SUPPORTED:
                plan.append((f"honk_shoes_{mode_slug}", "honk", "ebpf", mode_key, False))
            if not args.server_compare_only:
                plan.extend([
                    (f"singbox_ebpf_{mode_slug}", "sing-box", "ebpf_socket_assign", mode_key, False),
                    (f"singbox_tun_go_{mode_slug}", "sing-box", "default_go", mode_key, False),
                ])
                if args.meow_bin and mode_key in MEOW_SUPPORTED:
                    plan.extend([
                        (f"meow_tproxy_{mode_slug}", "meow-rs", "tproxy", mode_key, False),
                        (f"meow_tun_system_{mode_slug}", "meow-rs", "tun_system", mode_key, False),
                    ])
                if args.concord_bin and mode_key in CONCORD_SUPPORTED:
                    plan.extend([
                        (f"concord_tproxy_{mode_slug}", "concord", "tproxy", mode_key, False),
                        (f"concord_tun_system_{mode_slug}", "concord", "tun_system", mode_key, False),
                    ])
        if not plan:
            ap.error("no scenarios selected by --protocols")

        scenarios: list[dict[str, Any]] = []
        csv_rows: list[SamplePoint] = []
        for idx, (sc_name, engine, stack, mode, full_suite) in enumerate(plan):
            if mode != "direct":
                # Fail-closed guard: block raw kernel IP forwarding of benchmark traffic in proxied modes.
                run_cmd(ns_cmd("ns_proxy", ["sh", "-c", (
                    "set -e; "
                    "nft delete table inet stress_guard 2>/dev/null || true; "
                    "nft add table inet stress_guard; "
                    "nft 'add chain inet stress_guard forward { type filter hook forward priority 0 ; policy accept ; }'; "
                    f"nft add rule inet stress_guard forward iifname p_lan0 oifname p_wan0 ip daddr {TARGET_IP} counter drop"
                )]))
            if engine == "honk":
                cfg_path = workdir / f"{sc_name}.json"
                data_dir = workdir / f"data_{sc_name}"
                pin_dir = Path("/sys/fs/bpf") / f"stress_{sc_name}"
                data_dir.mkdir(parents=True, exist_ok=True)
                port_offset = (
                    SHOES_UPSTREAM_OFFSET
                    if sc_name.startswith("honk_shoes_") and args.honk_server_bin
                    else 0
                )
                snell_sub_name = (
                    "snell_sub_shoes.yaml"
                    if sc_name.startswith("honk_shoes_")
                    else "snell_sub.yaml"
                )
                write_honk_config(
                    cfg_path,
                    data_dir,
                    mode,
                    exact_rules,
                    suffix_rules,
                    port_offset=port_offset,
                    snell_sub_name=snell_sub_name,
                )
                mount_prefix = (
                    "set -e; "
                    "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; "
                    "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
                    f"rm -rf '{pin_dir}' && mkdir -p '{pin_dir}'; "
                    f"exec '{args.honk_bin}' -c '{cfg_path}' --data-dir '{data_dir}' --bpf-pin-root '{pin_dir}'"
                )
                cmd = ["sh", "-c", mount_prefix]
            elif engine == "sing-box":
                cfg_path = workdir / f"{sc_name}.json"
                sb_off = SB_UPSTREAM_OFFSET if args.honk_server_bin else 0
                write_singbox_config(cfg_path, stack, mode, exact_rules, suffix_rules, port_offset=sb_off)
                if stack.startswith("ebpf"):
                    mount_prefix = (
                        "set -e; "
                        "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; "
                        "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
                        f"exec '{args.singbox_bin}' run --disable-color -c '{cfg_path}'"
                    )
                    cmd = ["sh", "-c", mount_prefix]
                else:
                    cmd = [args.singbox_bin, "run", "--disable-color", "-c", str(cfg_path)]
            elif engine == "meow-rs":
                cfg_path = workdir / f"{sc_name}.yaml"
                meow_home = workdir / f"meow_{sc_name}"
                meow_home.mkdir(parents=True, exist_ok=True)
                write_meow_config(cfg_path, stack, mode, exact_rules, suffix_rules)
                if stack == "tproxy":
                    run_cmd(ns_cmd("ns_proxy", ["sh", "-c", (
                        "set -e; "
                        "ip rule del fwmark 1 table 100 2>/dev/null || true; "
                        "ip route flush table 100 2>/dev/null || true; "
                        "ip rule add fwmark 1 table 100; "
                        "ip route add local 0.0.0.0/0 dev lo table 100; "
                        "nft delete table inet meow_gw 2>/dev/null || true; "
                        "nft add table inet meow_gw; "
                        "nft 'add chain inet meow_gw prerouting { type filter hook prerouting priority mangle; policy accept; }'; "
                        "nft 'add chain inet meow_gw dns_nat { type nat hook prerouting priority dstnat; policy accept; }'; "
                        f"nft add rule inet meow_gw dns_nat iifname p_lan0 ip daddr {TARGET_IP} udp dport 53 redirect to :1053; "
                        f"nft add rule inet meow_gw prerouting iifname p_lan0 ip daddr {TARGET_IP} udp dport 53 return; "
                        f"nft add rule inet meow_gw prerouting iifname p_lan0 ip daddr {TARGET_IP} meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:7893 meta mark set 1 accept"
                    )]))
                elif stack == "tun_system":
                    # meow-rs Linux TUN auto-route uses iif lo rules for table 1835364215;
                    # steer forwarded LAN traffic from p_lan0 into meow_tun0's routing table.
                    run_cmd(ns_cmd("ns_proxy", ["sh", "-c", (
                        "set -e; "
                        "ip rule del pref 9199 2>/dev/null || true; "
                        f"ip rule add pref 9199 iif p_lan0 to {TARGET_IP}/32 lookup 1835364215"
                    )]))
                cmd = [args.meow_bin, "-f", str(cfg_path), "-d", str(meow_home)]
            elif engine == "concord":
                cfg_path = workdir / f"{sc_name}.yaml"
                concord_home = workdir / f"concord_{sc_name}"
                concord_home.mkdir(parents=True, exist_ok=True)
                write_concord_config(cfg_path, stack, mode, exact_rules, suffix_rules)
                if stack == "tproxy":
                    run_cmd(ns_cmd("ns_proxy", ["sh", "-c", (
                        "set -e; "
                        "ip rule del fwmark 1 table 100 2>/dev/null || true; "
                        "ip route flush table 100 2>/dev/null || true; "
                        "ip rule add fwmark 1 table 100; "
                        "ip route add local 0.0.0.0/0 dev lo table 100; "
                        "nft delete table inet concord_gw 2>/dev/null || true; "
                        "nft add table inet concord_gw; "
                        "nft 'add chain inet concord_gw prerouting { type filter hook prerouting priority mangle; policy accept; }'; "
                        "nft 'add chain inet concord_gw dns_nat { type nat hook prerouting priority dstnat; policy accept; }'; "
                        f"nft add rule inet concord_gw dns_nat iifname p_lan0 ip daddr {TARGET_IP} udp dport 53 redirect to :1053; "
                        f"nft add rule inet concord_gw prerouting iifname p_lan0 ip daddr {TARGET_IP} udp dport 53 return; "
                        f"nft add rule inet concord_gw prerouting iifname p_lan0 ip daddr {TARGET_IP} meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:7893 meta mark set 1 accept"
                    )]))
                cmd = [args.concord_bin, "run", "-c", str(cfg_path), "-d", str(concord_home)]

            print(f"[{idx + 1}/{len(plan)}] Running scenario {sc_name}...", flush=True)
            res, pts = benchmark_scenario(
                name=sc_name,
                engine=engine,
                proxy_cmd=cmd,
                workdir=workdir,
                duration=args.duration,
                concurrency=args.concurrency,
                max_conns=args.max_conns,
                full_suite=full_suite,
                measure_bidirectional=args.compare_shoes,
                exact_rules=exact_rules,
            )
            scenarios.append(res)
            csv_rows.extend(pts)

        if not args.server_compare_only:
            honk_profile_cmd = [
                "sh", "-c",
                "set -e; "
                "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; "
                "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
                "rm -rf /sys/fs/bpf/stress_profile && mkdir -p /sys/fs/bpf/stress_profile; "
                "export RUST_LOG=info,honk_core::ebpf::real::bindings=debug; "
                f"exec strace -f --seccomp-bpf -ttt -T -e trace=bpf -o '{workdir / 'honk_bpf_profile_strace.log'}' "
                f"'{args.honk_bin}' -c '{workdir / 'honk_direct.json'}' --data-dir '{workdir / 'data_honk_direct'}' "
                "--bpf-pin-root /sys/fs/bpf/stress_profile",
            ]
            try:
                profile_honk_bpf_syscalls(honk_profile_cmd, workdir)
            except Exception as exc:  # diagnostic only; keep the benchmark report
                print(f"bpf-profile: failed: {exc!s:.400}", flush=True)

            repo_root = Path(__file__).resolve().parent.parent
            shim = workdir / "verifier-log-shim.so"
            verifier_log_dir = workdir / "verifier_logs"
            try:
                run_cmd(["gcc", "-O2", "-shared", "-fPIC", "-o", str(shim),
                         str(repo_root / "ci" / "verifier-log-shim.c"), "-ldl"])
                verifier_log_dir.mkdir(exist_ok=True)
                honk_verifier_cmd = [
                    "sh", "-c",
                    "set -e; "
                    "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; "
                    "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
                    "rm -rf /sys/fs/bpf/stress_verifier && mkdir -p /sys/fs/bpf/stress_verifier; "
                    f"exec env LD_PRELOAD='{shim}' HONK_VERIFIER_LOG_DIR='{verifier_log_dir}' "
                    f"'{args.honk_bin}' -c '{workdir / 'honk_direct.json'}' --data-dir '{workdir / 'data_honk_direct'}' "
                    "--bpf-pin-root /sys/fs/bpf/stress_verifier",
                ]
                profile_honk_verifier(honk_verifier_cmd, workdir, verifier_log_dir, repo_root)
            except Exception as exc:  # diagnostic only; keep the benchmark report
                print(f"verifier-profile: failed: {exc!s:.400}", flush=True)
            try:
                profile_honk_bpf_check([
                    "sh", "-c",
                    "set -e; "
                    "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; "
                    "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
                    "rm -rf /sys/fs/bpf/stress_bpf_check && mkdir -p /sys/fs/bpf/stress_bpf_check; "
                    f"exec '{args.honk_bin}' -c '{workdir / 'honk_direct.json'}' --data-dir '{workdir / 'data_honk_direct'}' "
                    "--bpf-pin-root /sys/fs/bpf/stress_bpf_check",
                ], workdir)
            except Exception as exc:  # diagnostic only; keep the benchmark report
                print(f"bpf-check-profile: failed: {exc!s:.400}", flush=True)
            try:
                probe_tc_attach_costs()
            except Exception as exc:  # diagnostic only; keep the benchmark report
                print(f"tc-attach-probe: failed: {exc!s:.400}", flush=True)

        sb_ver = run_cmd([args.singbox_bin, "version"]).stdout.splitlines()[0].strip()
        meow_ver = run_cmd([args.meow_bin, "-v"]).stdout.splitlines()[0].strip() if args.meow_bin else ""
        concord_rev = Path("/opt/bench/concord.rev").read_text().strip() if Path("/opt/bench/concord.rev").exists() else ""
        report = {
            "meta": {
                "honk_size_mib": round(os.stat(args.honk_bin).st_size / (1024 * 1024), 2),
                "singbox_size_mib": round(os.stat(args.singbox_bin).st_size / (1024 * 1024), 2),
                "singbox_version": sb_ver,
                **({
                    "meow_size_mib": round(os.stat(args.meow_bin).st_size / (1024 * 1024), 2),
                    "meow_version": meow_ver,
                } if args.meow_bin else {}),
                **({
                    "concord_size_mib": round(os.stat(args.concord_bin).st_size / (1024 * 1024), 2),
                    "concord_rev": concord_rev,
                } if args.concord_bin else {}),
                "uname": os.uname().release,
                "upstream_mode": (
                    "honk server vs shoes (honk eBPF client)"
                    if args.server_compare_only
                    else (
                        "dual-end (honk↔honk vs sing-box↔sing-box) + shoes"
                        if args.compare_shoes
                        else (
                            "dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)"
                            if args.honk_server_bin
                            else ("shoes" if args.shoes_bin else "sing-box")
                        )
                    )
                ),
                "duration": args.duration,
                "concurrency": args.concurrency,
                "max_conns": args.max_conns,
            },
            "scenarios": scenarios,
        }
        (out_dir / "stress-report.json").write_text(json.dumps(report, indent=2))
        (out_dir / "summary.md").write_text(generate_markdown_summary(report))
        with open(out_dir / "timeseries.csv", "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=[f.name for f in SamplePoint.__dataclass_fields__.values()])
            writer.writeheader()
            for pt in csv_rows:
                writer.writerow(asdict(pt))
        try_generate_png_charts(report, out_dir)
    finally:
        for p in upstream_procs:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        cleanup_namespaces()
        # Preserve scenario logs into out_dir/logs if present
        logs_out = out_dir / "logs"
        logs_out.mkdir(parents=True, exist_ok=True)
        for lp in workdir.glob("*.log"):
            shutil.copy2(lp, logs_out / lp.name)
        if (workdir / "verifier_logs").is_dir():
            shutil.copytree(workdir / "verifier_logs", logs_out / "verifier", dirs_exist_ok=True)
        shutil.rmtree(workdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
