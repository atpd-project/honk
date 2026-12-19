#!/usr/bin/env python3
"""
End-to-end functional interop and stress benchmark for the unified `honk` binary
(client <-> server across Mixed, SS AEAD, SS-2022, VLESS plain/TLS+Vision/REALITY+Vision,
Trojan, Hysteria2, plus REALITY & ShadowTLS v3 fallback verification).
"""

import argparse
import asyncio
import base64
import copy
import hashlib
import http.client
import json
import multiprocessing
import os
import platform
import re
import shutil
import signal
import socket
import struct
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TARGET_HTTP_PORT = 18080
FALLBACK_TLS_PORT = 18443

UUID_STR = "b5bc10a6-5c72-4fd0-9f62-15c2b9f8a7d3"
SHORT_ID = "0123456789abcdef"
SS_PASS = "honk-e2e-secret-pass"
SS2022_PSK = base64.b64encode(b"0123456789abcdef").decode("ascii")
SS2022_IPSK = base64.b64encode(b"server-ipsk-1234").decode("ascii")
SS2022_UPSK = base64.b64encode(b"alice-upsk-56789").decode("ascii")
TROJAN_PASS = "honk-trojan-secret"
HY2_PASS = "honk-hy2-secret"
SNELL_PSK = "honk-snell-secret-psk-1234"
SHADOWTLS_PASS = "honk-shadowtls-secret"

# Precompute deterministic 64 KiB & 1 MiB payloads for fast integrity verification.
CHUNK_64K = bytes((i * 31 + 17) & 0xFF for i in range(65536))
CHUNK_64K_SHA256 = hashlib.sha256(CHUNK_64K).hexdigest()
CHUNK_1M = (CHUNK_64K * 16)


class TargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/ping":
            body = b"pong-honk-e2e"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/verify64k":
            self.send_response(200)
            self.send_header("Content-Length", str(len(CHUNK_64K)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(CHUNK_64K)
        elif parsed.path == "/bulk":
            qs = urllib.parse.parse_qs(parsed.query)
            mb = int(qs.get("mb", ["16"])[0])
            total = mb * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Length", str(total))
            self.send_header("Connection", "close")
            self.end_headers()
            rem = total
            while rem > 0:
                n = min(rem, len(CHUNK_1M))
                self.wfile.write(CHUNK_1M[:n])
                rem -= n
        elif parsed.path == "/fallback":
            body = b"FALLBACK-OK"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()


class BackloggedHTTPServer(ThreadingHTTPServer):
    # The default backlog of 5 drops some of 32 simultaneous REALITY dials to
    # the fallback target, which then retry about a second later.
    request_queue_size = 128


# Spawn, not fork: by the time the pool starts, the harness runs server threads.
MP = multiprocessing.get_context("spawn")
# The target server's process and the 4-stream download pool, set by main().
TARGET_PROC = None
BENCH_POOL = None


def serve_target(ready) -> None:
    """Bench target HTTP server in its own process, so it never shares a GIL with the clients."""
    srv = ThreadingHTTPServer(("127.0.0.1", TARGET_HTTP_PORT), TargetHandler)
    ready.set()
    srv.serve_forever()


def start_servers(cert_path: str, key_path: str):
    ready = MP.Event()
    target_proc = MP.Process(target=serve_target, args=(ready,), daemon=True)
    target_proc.start()
    if not ready.wait(30):
        raise RuntimeError("target HTTP server did not start")

    tls_srv = BackloggedHTTPServer(("127.0.0.1", FALLBACK_TLS_PORT), TargetHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    # OpenSSL acknowledges SNI only with a callback installed; without that empty
    # extension sing-box's REALITY server cannot pad its EncryptedExtensions to match.
    ctx.sni_callback = lambda _sock, _name, _ctx: None
    # Handshake in each handler thread: REALITY servers abandon the target's
    # handshake mid-way, which would otherwise stall the shared accept loop.
    tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True, do_handshake_on_connect=False)
    t_tls = threading.Thread(target=tls_srv.serve_forever, daemon=True)
    t_tls.start()

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_sock.bind(("127.0.0.1", 19997))

    def udp_echo_loop():
        while True:
            try:
                data, peer = udp_sock.recvfrom(65535)
                udp_sock.sendto(b"echo:" + data, peer)
            except OSError:
                break

    threading.Thread(target=udp_echo_loop, daemon=True).start()
    return target_proc, tls_srv


def udp_echo_via_socks5(proxy_port: int, payload: bytes, target_port: int = 19997, timeout: float = 5.0) -> bytes:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout) as ctrl:
        ctrl.settimeout(timeout)
        ctrl.sendall(b"\x05\x01\x00")
        assert ctrl.recv(2) == b"\x05\x00", "SOCKS5 UDP auth failed"
        # CMD = 0x03 (UDP ASSOCIATE), ATYP = IPv4 0.0.0.0:0
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep = ctrl.recv(10)
        assert len(rep) >= 10 and rep[0] == 0x05 and rep[1] == 0x00, f"UDP ASSOCIATE rejected: {rep!r}"
        bnd_ip = socket.inet_ntoa(rep[4:8])
        bnd_port = struct.unpack("!H", rep[8:10])[0]
        if bnd_ip == "0.0.0.0":
            bnd_ip = "127.0.0.1"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(timeout)
            dgram = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port) + payload
            udp.sendto(dgram, (bnd_ip, bnd_port))
            resp, _ = udp.recvfrom(65535)
            assert len(resp) > 10 and resp[:4] == b"\x00\x00\x00\x01", f"bad SOCKS5 UDP header: {resp[:10]!r}"
            return resp[10:]


def gen_tls_and_x25519(workdir: str):
    cert_path = os.path.join(workdir, "server.crt")
    key_path = os.path.join(workdir, "server.key")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            key_path,
            "-out",
            cert_path,
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1,"
            + ",".join(f"DNS:reality-pad-{i:02d}.localhost" for i in range(16)),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    x_key = os.path.join(workdir, "x25519.der")
    x_pub = os.path.join(workdir, "x25519_pub.der")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER", "-out", x_key],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "pkey", "-inform", "DER", "-in", x_key, "-pubout", "-outform", "DER", "-out", x_pub],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open(x_key, "rb") as f:
        priv_raw = f.read()[-32:]
    with open(x_pub, "rb") as f:
        pub_raw = f.read()[-32:]
    priv_b64 = base64.urlsafe_b64encode(priv_raw).decode("ascii").rstrip("=")
    pub_b64 = base64.urlsafe_b64encode(pub_raw).decode("ascii").rstrip("=")
    return cert_path, key_path, priv_b64, pub_b64


def wait_port(port: int, timeout: float = 10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port 127.0.0.1:{port} did not open within {timeout}s")


def http_get_via_http_proxy(proxy_port: int, path: str, host_header: str = f"127.0.0.1:{TARGET_HTTP_PORT}") -> bytes:
    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=20)
    conn.request("GET", f"http://{host_header}{path}", headers={"Host": host_header})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    if resp.status != 200:
        raise RuntimeError(f"HTTP status {resp.status} for {path}")
    return data


def http_get_via_socks5(proxy_port: int, path: str) -> bytes:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=20)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + TARGET_HTTP_PORT.to_bytes(2, "big")
    s.sendall(req)
    rep = s.recv(10)
    assert len(rep) >= 4 and rep[1] == 0x00, f"SOCKS5 reply error: {rep!r}"
    http_req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{TARGET_HTTP_PORT}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    s.sendall(http_req)
    chunks = []
    while True:
        buf = s.recv(65536)
        if not buf:
            break
        chunks.append(buf)
    s.close()
    raw = b"".join(chunks)
    header, _, body = raw.partition(b"\r\n\r\n")
    if b"200 OK" not in header:
        raise RuntimeError(f"SOCKS5 HTTP error: {header[:120]!r}")
    return body


def test_tls_fallback(port: int) -> bool:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            tls.sendall(
                f"GET /fallback HTTP/1.1\r\nHost: localhost:{FALLBACK_TLS_PORT}\r\nConnection: close\r\n\r\n".encode()
            )
            data = b""
            while True:
                buf = tls.recv(4096)
                if not buf:
                    break
                data += buf
    return b"FALLBACK-OK" in data


STREAM_RUNS = 5


def rate_cell(res: dict, prefix: str) -> str:
    return f"{res[f'{prefix}_mbs']:.1f} MB/s ({res[f'{prefix}_min_mbs']:.0f}–{res[f'{prefix}_max_mbs']:.0f})"


def shorten_cpu_name(cpu: str) -> str:
    s = re.sub(r"\((?:R|TM)\)", "", cpu)
    s = re.sub(r"\b\d+-Core Processor\b|\bProcessor\b|\bCPU\b", "", s)
    s = re.sub(r"\s*@\s*\S+", "", s)
    return " ".join(s.split())


def classify_linux_tier(sb_results: dict) -> str:
    vp = sb_results.get("vless-plain")
    if isinstance(vp, dict) and "single_mbs" in vp:
        s1 = float(vp["single_mbs"])
        if s1 >= 750.0:
            return "fast"
        if s1 >= 640.0:
            return "mid"
        return "slow"
    return "unknown"


def collect_runner_info(sb_results: dict) -> dict:
    cpu = ""
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    cpu = " ".join(line.split(":", 1)[1].split())
                    break
    except OSError:
        pass
    if not cpu:
        cpu = " ".join((platform.processor() or platform.machine()).split())

    ram_gib = 0.0
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    ram_gib = round(kb / (1024 * 1024), 1)
                    break
    except (OSError, ValueError, IndexError):
        pass

    cores = os.cpu_count() or 0
    tier = classify_linux_tier(sb_results)
    info = {
        "cpu": cpu,
        "cpu_short": shorten_cpu_name(cpu),
        "cores": cores,
        "ram_gib": ram_gib,
        "os": platform.system(),
        "arch": platform.machine(),
        "tier": tier,
    }
    if os.environ.get("ImageOS"):
        info["image"] = os.environ["ImageOS"]
    if os.environ.get("RUNNER_NAME"):
        info["runner_name"] = os.environ["RUNNER_NAME"]
    vp = sb_results.get("vless-plain")
    if isinstance(vp, dict) and "single_mbs" in vp:
        info["sb_vless_plain_1s"] = round(float(vp["single_mbs"]), 1)
    ss22 = sb_results.get("ss-2022")
    if isinstance(ss22, dict) and "par4_mbs" in ss22:
        info["sb_ss2022_4s"] = round(float(ss22["par4_mbs"]), 1)
    return info


def download_bulk(proxy_port: int, mb: int) -> int:
    """Download /bulk through the proxy, counting bytes into a reused buffer."""
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=20) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + TARGET_HTTP_PORT.to_bytes(2, "big"))
        rep = s.recv(10)
        assert len(rep) >= 4 and rep[1] == 0x00, f"SOCKS5 reply error: {rep!r}"
        s.sendall(
            f"GET /bulk?mb={mb} HTTP/1.1\r\nHost: 127.0.0.1:{TARGET_HTTP_PORT}\r\nConnection: close\r\n\r\n".encode()
        )
        hdr = b""
        while b"\r\n\r\n" not in hdr:
            chunk = s.recv(4096)
            if not chunk:
                raise RuntimeError("EOF before HTTP headers")
            hdr += chunk
        total = len(hdr.partition(b"\r\n\r\n")[2])
        buf = memoryview(bytearray(256 * 1024))
        while n := s.recv_into(buf):
            total += n
        return total


def par4_download(proxy_port: int, mb: int) -> tuple[int, float]:
    """One 4-stream download in a pool worker; returns bytes and the worker's CPU ms."""
    cpu0 = time.process_time()
    n = download_bulk(proxy_port, mb)
    return n, (time.process_time() - cpu0) * 1000.0


def process_cpu_ms(pid: int):
    """User + system CPU time of a process from /proc, or None once it is gone."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
    except OSError:
        return None
    return (int(fields[11]) + int(fields[12])) * 1000.0 / os.sysconf("SC_CLK_TCK")


def thread_cpu_ms(pid: int) -> dict:
    """CPU ms of each thread of a process, keyed by (tid, thread name)."""
    out = {}
    try:
        tids = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return out
    for tid in tids:
        try:
            with open(f"/proc/{pid}/task/{tid}/stat") as f:
                head, _, tail = f.read().rpartition(")")
        except OSError:
            continue
        fields = tail.split()
        comm = head.partition("(")[2]
        out[(tid, comm)] = (int(fields[11]) + int(fields[12])) * 1000.0 / os.sysconf("SC_CLK_TCK")
    return out


def print_busiest_threads(name: str, role: str, before: dict, after: dict, wall_s: float) -> None:
    busy = sorted(((after[k] - before.get(k, 0.0), k) for k in after), reverse=True)[:4]
    cells = ", ".join(f"{comm}/{tid}={ms / (wall_s * 1000.0):.2f}" for ms, (tid, comm) in busy)
    print(f"[threads] {name} {role} busiest threads (cores): {cells}", flush=True)


def print_par4_cpu(name: str, res: dict) -> None:
    roles = [r for r in ("client", "server", "target", "downloaders", "harness") if f"par4_cpu_ms_per_mb_{r}" in res]
    if roles:
        cells = ", ".join(
            f"{r}={res[f'par4_cpu_ms_per_mb_{r}']:.3f} ms ({res[f'par4_cores_{r}']:.2f} cores)" for r in roles
        )
        print(f"[cpu] {name} 4-stream CPU per MB: {cells}", flush=True)


def bench_protocol(name: str, proxy_port: int, bulk_mb: int = 32, parallel_mb: int = 16, cpu_pids=None):
    # 1. Single-stream throughput: one download swings widely between runs on
    # unchanged code, so report the median and range of several.
    expected_len = bulk_mb * 1024 * 1024
    singles = []
    for _ in range(STREAM_RUNS):
        t0 = time.perf_counter()
        got = download_bulk(proxy_port, bulk_mb)
        dt = time.perf_counter() - t0
        assert got == expected_len, f"{name}: short read {got} != {expected_len}"
        singles.append(bulk_mb / dt)
    single_mbs = statistics.median(singles)

    # 2. 4-stream parallel throughput
    def par4_worker(errs: list[str]) -> None:
        try:
            d = http_get_via_socks5(proxy_port, f"/bulk?mb={parallel_mb}")
            if len(d) != parallel_mb * 1024 * 1024:
                errs.append(f"short read {len(d)}")
        except Exception as e:
            errs.append(str(e))

    par4s = []
    par4_wall_s = 0.0
    downloader_cpu_ms = 0.0
    cpu_pids = {**(cpu_pids or {}), **({"target": TARGET_PROC.pid} if TARGET_PROC else {})}
    cpu0 = {role: process_cpu_ms(pid) for role, pid in cpu_pids.items()}
    # Hysteria2 multiplexes all streams over one QUIC connection; show whether one thread saturates.
    thread_roles = [r for r in ("client", "server") if r in cpu_pids] if "hysteria2" in name else []
    threads0 = {r: thread_cpu_ms(cpu_pids[r]) for r in thread_roles}
    for _ in range(STREAM_RUNS):
        errs = []
        t0 = time.perf_counter()
        if BENCH_POOL is not None:
            # One process per stream, so the clients do not share a GIL.
            try:
                done = BENCH_POOL.starmap(par4_download, [(proxy_port, parallel_mb)] * 4)
            except Exception as e:
                done = []
                errs.append(str(e))
            errs += [f"short read {n}" for n, _ in done if n != parallel_mb * 1024 * 1024]
            downloader_cpu_ms += sum(cpu for _, cpu in done)
        else:
            threads = [threading.Thread(target=par4_worker, args=(errs,)) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        dt4 = time.perf_counter() - t0
        assert not errs, f"{name} 4-stream errors: {errs}"
        par4s.append((parallel_mb * 4) / dt4)
        par4_wall_s += dt4
    par_mbs = statistics.median(par4s)
    # CPU per MB and average busy cores over every 4-stream run.
    par4_cpu = {}
    par4_mb = parallel_mb * 4 * STREAM_RUNS
    for r in thread_roles:
        print_busiest_threads(name, r, threads0[r], thread_cpu_ms(cpu_pids[r]), par4_wall_s)
    if BENCH_POOL is not None:
        par4_cpu["par4_cpu_ms_per_mb_downloaders"] = round(downloader_cpu_ms / par4_mb, 3)
        par4_cpu["par4_cores_downloaders"] = round(downloader_cpu_ms / (par4_wall_s * 1000.0), 2)
    for role, pid in cpu_pids.items():
        cpu1 = process_cpu_ms(pid)
        if cpu0[role] is not None and cpu1 is not None:
            par4_cpu[f"par4_cpu_ms_per_mb_{role}"] = round((cpu1 - cpu0[role]) / par4_mb, 3)
            par4_cpu[f"par4_cores_{role}"] = round((cpu1 - cpu0[role]) / (par4_wall_s * 1000.0), 2)

    # 3. 32-way concurrency latency (3 rounds = 96 requests)
    latencies = []
    lat_lock = threading.Lock()
    lat_errs = []

    def lat_worker():
        for _ in range(3):
            ts = time.perf_counter()
            try:
                body = http_get_via_socks5(proxy_port, "/ping")
                assert body == b"pong-honk-e2e"
                ms = (time.perf_counter() - ts) * 1000.0
                with lat_lock:
                    latencies.append(ms)
            except Exception as e:
                with lat_lock:
                    lat_errs.append(str(e))

    threads = [threading.Thread(target=lat_worker) for _ in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not lat_errs, f"{name} concurrency errors: {lat_errs[:5]}"
    latencies.sort()
    p50 = statistics.median(latencies)
    p95 = latencies[int(len(latencies) * 0.95)]
    pmax = latencies[-1]
    return {
        "name": name,
        "single_mbs": single_mbs,
        "single_min_mbs": min(singles),
        "single_max_mbs": max(singles),
        "par4_mbs": par_mbs,
        "par4_min_mbs": min(par4s),
        "par4_max_mbs": max(par4s),
        "p50_ms": p50,
        "p95_ms": p95,
        "max_ms": pmax,
        "reqs": len(latencies),
        **par4_cpu,
    }


TLS_TRACE_TARGET = "honk_inbound::tls_trace"


def print_tls_trace_summary(log_path: str) -> None:
    """Median and p10/p90 of each stage the honk server's TLS handshake trace logged."""
    rows = []
    with open(log_path) as f:
        for line in f:
            if TLS_TRACE_TARGET in line:
                plain = re.sub(r"\x1b\[[0-9;]*m", "", line)
                rows.append({k: int(v) for k, v in re.findall(r"(\w+_us)=(\d+)", plain)})
    rows = [r for r in rows if r]
    print(f"[tls-trace] honk server TLS handshakes traced: {len(rows)}", flush=True)
    for key in rows[0] if rows else []:
        vals = sorted(r[key] for r in rows if key in r)
        print(
            f"[tls-trace] {key}: p50={statistics.median(vals):.0f} "
            f"p10={vals[len(vals) // 10]} p90={vals[9 * len(vals) // 10]} max={vals[-1]}",
            flush=True,
        )


def profile_protocols() -> set[str]:
    return {n for n in os.environ.get("HONK_SYSCALL_PROFILE", "").split(",") if n}


def syscall_profile(label: str, procs: dict, proxy_port: int, parallel_mb: int = 16) -> None:
    """Count syscalls per process during one extra 4-stream transfer.

    Runs after the timed benchmark so tracing overhead never reaches the
    reported numbers. Attaches to every thread: `-p` alone traces one TID.
    """
    if not shutil.which("strace"):
        print(f"[syscalls] {label}: strace not installed, skipped", flush=True)
        return
    tracers = []
    for role, pid in procs.items():
        tids = sorted(os.listdir(f"/proc/{pid}/task"))
        out = tempfile.NamedTemporaryFile(prefix=f"strace-{role}-", suffix=".txt", delete=False).name
        cmd = ["sudo", "-n", "strace", "-c", "-qq", "-o", out]
        for tid in tids:
            cmd += ["-p", tid]
        tracers.append((role, out, subprocess.Popen(cmd, stderr=subprocess.DEVNULL)))
    time.sleep(1.0)
    threads = [
        threading.Thread(target=http_get_via_socks5, args=(proxy_port, f"/bulk?mb={parallel_mb}"))
        for _ in range(4)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for role, out, tracer in tracers:
        tracer.send_signal(signal.SIGINT)
        try:
            tracer.wait(timeout=15)
        except subprocess.TimeoutExpired:
            tracer.kill()
        with open(out) as f:
            print(f"[syscalls] {label} {role} ({4 * parallel_mb} MiB, 4 streams):\n{f.read()}", flush=True)


REALITY_TRACE_PORT_OFFSET = 10000


def trace_singbox_reality_once(singbox_bin: str, workdir: str, sb_cfg: dict, sb_client_cfg: dict, name: str) -> None:
    """Replay one failed sing-box exchange with a trace-level pair on spare ports.

    Runs only after a failure, so passing and timed runs pay nothing."""
    srv_in = copy.deepcopy(next(i for i in sb_cfg["inbounds"] if i["tag"] == f"sb-{name}"))
    cli_in = copy.deepcopy(next(i for i in sb_client_cfg["inbounds"] if i["tag"] == f"in-{name}"))
    cli_out = copy.deepcopy(next(o for o in sb_client_cfg["outbounds"] if o["tag"] == f"out-{name}"))
    srv_in["listen_port"] += REALITY_TRACE_PORT_OFFSET
    cli_in["listen_port"] += REALITY_TRACE_PORT_OFFSET
    cli_out["server_port"] = srv_in["listen_port"]
    pairs = [
        ("server", {"log": {"level": "trace"}, "inbounds": [srv_in], "outbounds": [{"type": "direct", "tag": "direct"}]}),
        ("client", {"log": {"level": "trace"}, "inbounds": [cli_in], "outbounds": [cli_out]}),
    ]
    procs = []
    try:
        for role, cfg in pairs:
            cfg_path = os.path.join(workdir, f"singbox_trace_{role}.json")
            with open(cfg_path, "w") as f:
                json.dump(cfg, f)
            log = open(os.path.join(workdir, f"singbox_trace_{role}.log"), "w")
            procs.append((role, log, subprocess.Popen([singbox_bin, "run", "-c", cfg_path], stdout=log, stderr=subprocess.STDOUT)))
        wait_port(srv_in["listen_port"], timeout=10.0)
        wait_port(cli_in["listen_port"], timeout=10.0)
        try:
            http_get_via_socks5(cli_in["listen_port"], "/ping")
            print(f"[bench-singbox] trace replay of {name} succeeded", flush=True)
        except Exception as exc:
            print(f"[bench-singbox] trace replay of {name} failed: {exc}", flush=True)
    except Exception as exc:
        print(f"[bench-singbox] trace replay of {name} could not run: {exc}", flush=True)
    finally:
        for role, log, proc in procs:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()
            with open(os.path.join(workdir, f"singbox_trace_{role}.log")) as f:
                print(f"--- sing-box trace {role} ({name}) ---\n{f.read()[-6000:]}", flush=True)


def singbox_supports_naive_outbound(singbox_bin: str) -> bool:
    try:
        out = subprocess.check_output(
            [singbox_bin, "version"], stderr=subprocess.STDOUT, text=True, timeout=5
        )
        return "with_naive_outbound" in out
    except Exception:
        return False


def build_singbox_client_config(
    sb_protocols,
    pub_b64: str,
    server_base_port: int,
    cert_path: str,
    include_naive: bool = True,
) -> dict:
    outbounds = [
            {
                "type": "shadowsocks",
                "tag": "out-ss-aes256",
                "server": "127.0.0.1",
                "server_port": server_base_port + 2,
                "method": "aes-256-gcm",
                "password": SS_PASS,
            },
            {
                "type": "shadowsocks",
                "tag": "out-ss-chacha20",
                "server": "127.0.0.1",
                "server_port": server_base_port + 3,
                "method": "chacha20-ietf-poly1305",
                "password": SS_PASS,
            },
            {
                "type": "shadowsocks",
                "tag": "out-ss-2022",
                "server": "127.0.0.1",
                "server_port": server_base_port + 12,
                "method": "2022-blake3-aes-128-gcm",
                "password": SS2022_PSK,
            },
            {
                "type": "shadowsocks",
                "tag": "out-ss-2022-multi",
                "server": "127.0.0.1",
                "server_port": server_base_port + 13,
                "method": "2022-blake3-aes-128-gcm",
                "password": f"{SS2022_IPSK}:{SS2022_UPSK}",
            },
            {
                "type": "vless",
                "tag": "out-vless-plain",
                "server": "127.0.0.1",
                "server_port": server_base_port + 4,
                "uuid": UUID_STR,
            },
            {
                "type": "vless",
                "tag": "out-vless-tls-vision",
                "server": "127.0.0.1",
                "server_port": server_base_port + 5,
                "uuid": UUID_STR,
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "insecure": True,
                },
            },
            {
                "type": "vless",
                "tag": "out-vless-reality-vision",
                "server": "127.0.0.1",
                "server_port": server_base_port + 6,
                "uuid": UUID_STR,
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {
                        "enabled": True,
                        "public_key": pub_b64,
                        "short_id": SHORT_ID,
                    },
                },
            },
            {
                "type": "trojan",
                "tag": "out-trojan-tls",
                "server": "127.0.0.1",
                "server_port": server_base_port + 7,
                "password": TROJAN_PASS,
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "insecure": True,
                },
            },
            {
                "type": "hysteria2",
                "tag": "out-hysteria2",
                "server": "127.0.0.1",
                "server_port": server_base_port + 8,
                "password": HY2_PASS,
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "insecure": True,
                },
            },
            {
                "type": "snell",
                "tag": "out-snell-v6",
                "server": "127.0.0.1",
                "server_port": server_base_port + 10,
                "version": 6,
                "psk": SNELL_PSK,
                "mode": "default",
            },
            {
                "type": "vmess",
                "tag": "out-vmess",
                "server": "127.0.0.1",
                "server_port": server_base_port + 14,
                "uuid": UUID_STR,
                "security": "aes-128-gcm",
                "alter_id": 0,
            },
            {
                "type": "anytls",
                "tag": "out-anytls",
                "server": "127.0.0.1",
                "server_port": server_base_port + 15,
                "password": TROJAN_PASS,
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "insecure": True,
                },
            },
            {
                "type": "tuic",
                "tag": "out-tuic",
                "server": "127.0.0.1",
                "server_port": server_base_port + 16,
                "uuid": UUID_STR,
                "password": TROJAN_PASS,
                "congestion_control": "bbr",
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "insecure": True,
                    "alpn": ["h3"],
                },
            },
            {
                "type": "http",
                "tag": "out-http",
                "server": "127.0.0.1",
                "server_port": server_base_port + 1,
            },
            {
                "type": "socks",
                "tag": "out-socks",
                "server": "127.0.0.1",
                "server_port": server_base_port + 1,
            },
            {
                "type": "shadowtls",
                "tag": "out-shadowtls-detour",
                "server": "127.0.0.1",
                "server_port": server_base_port + 11,
                "version": 3,
                "password": SHADOWTLS_PASS,
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "insecure": True,
                },
            },
            {
                "type": "shadowsocks",
                "tag": "out-shadowtls",
                "server": "127.0.0.1",
                "server_port": server_base_port + 2,
                "method": "aes-256-gcm",
                "password": SS_PASS,
                "detour": "out-shadowtls-detour",
            },
    ]
    if include_naive:
        outbounds.append(
            {
                "type": "naive",
                "tag": "out-naive",
                "server": "127.0.0.1",
                "server_port": server_base_port + 17,
                "username": "alice",
                "password": TROJAN_PASS,
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "certificate_path": cert_path,
                },
            }
        )
    return {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": f"in-{name}",
                "listen": "127.0.0.1",
                "listen_port": cport,
            }
            for name, cport in sb_protocols
        ],
        "outbounds": outbounds,
        "route": {
            "rules": [
                {"inbound": [f"in-{name}"], "outbound": f"out-{name}"}
                for name, _ in sb_protocols
            ]
        },
    }


def run_singbox_client_against(
    singbox_bin: str,
    workdir: str,
    selected_protocols: set[str] | None,
    pub_b64: str,
    cert_path: str,
    server_base_port: int,
    client_port_base: int,
    server_pid: int,
    tag: str,
    server_log_path: str | None = None,
    sb_server_cfg: dict | None = None,
) -> dict:
    """Benchmark `sing-box` client against either a running `sing-box` or `honk` server."""
    sb_protocols = [
        ("ss-aes256", client_port_base + 2),
        ("ss-chacha20", client_port_base + 3),
        ("ss-2022", client_port_base + 12),
        ("ss-2022-multi", client_port_base + 13),
        ("vless-plain", client_port_base + 4),
        ("vless-tls-vision", client_port_base + 5),
        ("vless-reality-vision", client_port_base + 6),
        ("trojan-tls", client_port_base + 7),
        ("hysteria2", client_port_base + 8),
        ("snell-v6", client_port_base + 10),
        ("vmess", client_port_base + 14),
        ("anytls", client_port_base + 15),
        ("tuic", client_port_base + 16),
        ("naive", client_port_base + 17),
        ("http", client_port_base + 18),
        ("socks", client_port_base + 19),
        ("shadowtls", client_port_base + 20),
    ]
    include_naive = singbox_supports_naive_outbound(singbox_bin)
    if not include_naive:
        sb_protocols = [item for item in sb_protocols if item[0] != "naive"]
    if selected_protocols is not None:
        sb_protocols = [item for item in sb_protocols if item[0] in selected_protocols]

    sb_client_cfg = build_singbox_client_config(
        sb_protocols, pub_b64, server_base_port, cert_path, include_naive=include_naive
    )
    sb_client_cfg_path = os.path.join(workdir, f"singbox_client_{tag}.json")
    with open(sb_client_cfg_path, "w") as f:
        json.dump(sb_client_cfg, f)

    sb_client_log_path = os.path.join(workdir, f"singbox_client_{tag}.log")
    sb_client_log = open(sb_client_log_path, "w")
    sb_client_proc = None
    results = {}
    try:
        sb_client_proc = subprocess.Popen(
            [singbox_bin, "run", "-c", sb_client_cfg_path],
            stdout=sb_client_log,
            stderr=subprocess.STDOUT,
        )
        try:
            for _, cport in sb_protocols:
                wait_port(cport, timeout=10.0)
        except Exception:
            sb_client_log.flush()
            with open(sb_client_log_path) as f:
                cli_tail = f.read()[-2000:]
            if cli_tail.strip():
                print(f"=== SING-BOX CLIENT ({tag}) LOG ===\n{cli_tail}", file=sys.stderr, flush=True)
            raise

        for name, cport in sb_protocols:
            print(f"[bench-singbox] running {name} (sing-box client <-> {tag} server)...", flush=True)
            try:
                body = http_get_via_socks5(cport, "/verify64k")
                assert hashlib.sha256(body).hexdigest() == CHUNK_64K_SHA256, "SHA-256 mismatch"
                results[name] = bench_protocol(
                    f"sing-box/{tag}/{name}",
                    cport,
                    bulk_mb=32,
                    parallel_mb=16,
                    cpu_pids={"client": sb_client_proc.pid, "server": server_pid, "harness": os.getpid()},
                )
                print_par4_cpu(f"sing-box/{tag}/{name}", results[name])
                if name in profile_protocols():
                    syscall_profile(
                        f"sing-box/{tag}/{name}",
                        {"server": server_pid, "client": sb_client_proc.pid},
                        cport,
                    )
            except Exception as exc:
                print(f"[bench-singbox] WARN {tag}/{name} failed: {exc}", flush=True)
                if server_log_path and os.path.exists(server_log_path):
                    with open(server_log_path) as f:
                        srv_tail = f.read()[-1500:]
                    if srv_tail.strip():
                        print(f"--- {os.path.basename(server_log_path)} ({name}) ---\n{srv_tail}", flush=True)
                sb_client_log.flush()
                with open(sb_client_log_path) as f:
                    cli_tail = f.read()[-1500:]
                if cli_tail.strip():
                    print(f"--- singbox_client_{tag}.log ({name}) ---\n{cli_tail}", flush=True)
                if name == "vless-reality-vision" and sb_server_cfg is not None:
                    trace_singbox_reality_once(singbox_bin, workdir, sb_server_cfg, sb_client_cfg, name)
        return results
    finally:
        if sb_client_proc is not None:
            sb_client_proc.terminate()
        sb_client_log.close()


def run_singbox_control_group(
    singbox_bin: str,
    honk_bin: str,
    workdir: str,
    cert_path: str,
    key_path: str,
    priv_b64: str,
    pub_b64: str,
    selected_protocols: set[str] | None = None,
):
    """Run an identical server-side control group using `sing-box` on ports 22002..22012."""
    sb_cfg = {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "sb-mixed",
                "listen": "127.0.0.1",
                "listen_port": 22001,
            },
            {
                "type": "shadowtls",
                "tag": "sb-shadowtls",
                "listen": "127.0.0.1",
                "listen_port": 22011,
                "version": 3,
                "users": [{"password": SHADOWTLS_PASS}],
                "handshake": {"server": "127.0.0.1", "server_port": FALLBACK_TLS_PORT},
                "detour": "sb-ss-aes256",
            },
            {
                "type": "shadowsocks",
                "tag": "sb-ss-aes256",
                "listen": "127.0.0.1",
                "listen_port": 22002,
                "method": "aes-256-gcm",
                "password": SS_PASS,
            },
            {
                "type": "shadowsocks",
                "tag": "sb-ss-chacha20",
                "listen": "127.0.0.1",
                "listen_port": 22003,
                "method": "chacha20-ietf-poly1305",
                "password": SS_PASS,
            },
            {
                "type": "shadowsocks",
                "tag": "sb-ss-2022",
                "listen": "127.0.0.1",
                "listen_port": 22012,
                "method": "2022-blake3-aes-128-gcm",
                "password": SS2022_PSK,
            },
            {
                "type": "shadowsocks",
                "tag": "sb-ss-2022-multi",
                "listen": "127.0.0.1",
                "listen_port": 22013,
                "method": "2022-blake3-aes-128-gcm",
                "password": SS2022_IPSK,
                "users": [{"name": "alice", "password": SS2022_UPSK}],
            },
            {
                "type": "vless",
                "tag": "sb-vless-plain",
                "listen": "127.0.0.1",
                "listen_port": 22004,
                "users": [{"uuid": UUID_STR}],
            },
            {
                "type": "vless",
                "tag": "sb-vless-tls-vision",
                "listen": "127.0.0.1",
                "listen_port": 22005,
                "users": [{"uuid": UUID_STR, "flow": "xtls-rprx-vision"}],
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "certificate_path": cert_path,
                    "key_path": key_path,
                },
            },
            {
                "type": "vless",
                "tag": "sb-vless-reality-vision",
                "listen": "127.0.0.1",
                "listen_port": 22006,
                "users": [{"uuid": UUID_STR, "flow": "xtls-rprx-vision"}],
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "reality": {
                        "enabled": True,
                        "handshake": {"server": "127.0.0.1", "server_port": FALLBACK_TLS_PORT},
                        "private_key": priv_b64,
                        "short_id": [SHORT_ID],
                    },
                },
            },
            {
                "type": "trojan",
                "tag": "sb-trojan-tls",
                "listen": "127.0.0.1",
                "listen_port": 22007,
                "users": [{"password": TROJAN_PASS}],
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "certificate_path": cert_path,
                    "key_path": key_path,
                },
            },
            {
                "type": "hysteria2",
                "tag": "sb-hysteria2",
                "listen": "127.0.0.1",
                "listen_port": 22008,
                "users": [{"password": HY2_PASS}],
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "certificate_path": cert_path,
                    "key_path": key_path,
                },
            },
            {
                "type": "snell",
                "tag": "sb-snell-v6",
                "listen": "127.0.0.1",
                "listen_port": 22010,
                "version": 6,
                "psk": SNELL_PSK,
                "mode": "default",
            },
            {
                "type": "vmess",
                "tag": "sb-vmess",
                "listen": "127.0.0.1",
                "listen_port": 22014,
                "users": [{"uuid": UUID_STR, "alterId": 0}],
            },
            {
                "type": "anytls",
                "tag": "sb-anytls",
                "listen": "127.0.0.1",
                "listen_port": 22015,
                "users": [{"name": "alice", "password": TROJAN_PASS}],
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "certificate_path": cert_path,
                    "key_path": key_path,
                },
            },
            {
                "type": "tuic",
                "tag": "sb-tuic",
                "listen": "127.0.0.1",
                "listen_port": 22016,
                "users": [{"uuid": UUID_STR, "password": TROJAN_PASS}],
                "congestion_control": "bbr",
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "certificate_path": cert_path,
                    "key_path": key_path,
                    "alpn": ["h3"],
                },
            },
            {
                "type": "naive",
                "tag": "sb-naive",
                "listen": "127.0.0.1",
                "listen_port": 22017,
                "users": [{"username": "alice", "password": TROJAN_PASS}],
                "tls": {
                    "enabled": True,
                    "server_name": "localhost",
                    "certificate_path": cert_path,
                    "key_path": key_path,
                },
            },
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
    }
    sb_cfg_path = os.path.join(workdir, "singbox_server.json")
    with open(sb_cfg_path, "w") as f:
        json.dump(sb_cfg, f)

    sb_srv_log_path = os.path.join(workdir, "singbox_server.log")
    sb_log = open(sb_srv_log_path, "w")
    sb_proc = subprocess.Popen(
        [singbox_bin, "run", "-c", sb_cfg_path],
        stdout=sb_log,
        stderr=subprocess.STDOUT,
    )
    results = {}
    try:
        for p in [22001, 22002, 22003, 22004, 22005, 22006, 22007, 22010, 22011, 22012, 22013, 22014, 22015, 22017]:
            wait_port(p, timeout=10.0)
        sb_log.flush()
        results = run_singbox_client_against(
            singbox_bin,
            workdir,
            selected_protocols,
            pub_b64,
            cert_path,
            server_base_port=22000,
            client_port_base=23000,
            server_pid=sb_proc.pid,
            tag="singbox",
            server_log_path=sb_srv_log_path,
            sb_server_cfg=sb_cfg,
        )
        return results
    except Exception as exc:
        sb_log.flush()
        with open(sb_srv_log_path) as f:
            print("=== SING-BOX SERVER LOG ===\n" + f.read()[-2000:], file=sys.stderr)
        print(f"[bench-singbox] WARN control group error: {exc}", file=sys.stderr)
        return results
    finally:
        sb_proc.terminate()
        sb_log.close()


def run_shoes_server_group(shoes_bin, honk_bin, workdir, cert_path, key_path, priv_b64, pub_b64, client_protocols, env):
    """Swap only the server: the same honk client per protocol against a shoes server on ports 240xx."""

    def tls(protocol, vision=False):
        return {"type": "tls", "default_target": {"cert": cert_path, "key": key_path, "vision": vision, "protocol": protocol}}

    servers = {
        "ss-aes256": {"type": "shadowsocks", "cipher": "aes-256-gcm", "password": SS_PASS},
        "ss-chacha20": {"type": "shadowsocks", "cipher": "chacha20-ietf-poly1305", "password": SS_PASS},
        "ss-2022": {"type": "shadowsocks", "cipher": "2022-blake3-aes-128-gcm", "password": SS2022_PSK},
        "vless-plain": {"type": "vless", "user_id": UUID_STR},
        "vless-tls-vision": tls({"type": "vless", "user_id": UUID_STR}, vision=True),
        "vless-reality-vision": {
            "type": "tls",
            "reality_targets": {
                "localhost": {
                    "private_key": priv_b64,
                    "short_ids": [SHORT_ID],
                    "dest": f"127.0.0.1:{FALLBACK_TLS_PORT}",
                    "vision": True,
                    "protocol": {"type": "vless", "user_id": UUID_STR},
                }
            },
        },
        "trojan-tls": tls({"type": "trojan", "password": TROJAN_PASS}),
        "snell-v6": {"type": "snell", "cipher": "aes-128-gcm", "password": SNELL_PSK, "version": "v6"},
    }
    cfg = []
    legs = []
    for name, cport, uri in client_protocols:
        if name != "hysteria2" and name not in servers:
            print(f"[bench-shoes] skip {name}: no shoes server equivalent", flush=True)
            continue
        sport = int(re.search(r"@127\.0\.0\.1:(\d+)", uri).group(1)) + 4000
        if name == "hysteria2":
            entry = {
                "address": f"127.0.0.1:{sport}",
                "transport": "quic",
                "quic_settings": {"cert": cert_path, "key": key_path, "alpn_protocols": ["h3"]},
                "protocol": {"type": "hysteria2", "password": HY2_PASS},
            }
        else:
            entry = {"address": f"127.0.0.1:{sport}", "protocol": servers[name]}
        cfg.append(entry)
        legs.append((name, cport + 4000, sport, re.sub(r"@127\.0\.0\.1:\d+", f"@127.0.0.1:{sport}", uri)))

    cfg_path = os.path.join(workdir, "shoes_server.yaml")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)  # JSON is valid YAML
    log = open(os.path.join(workdir, "shoes_server.log"), "w")
    server = subprocess.Popen([shoes_bin, "--no-reload", cfg_path], stdout=log, stderr=subprocess.STDOUT)
    clients = []
    results = {}
    try:
        for name, cport, sport, uri in legs:
            if name != "hysteria2":
                wait_port(sport, timeout=15.0)
            ccfg = os.path.join(workdir, f"shoes_client_{name}.json")
            node = dict(node_for_protocol(name, sport, pub_b64))
            node["tag"] = "target_node"
            with open(ccfg, "w") as f:
                json.dump(
                    {
                        "log": {"level": "warn"},
                        "inbounds": [
                            {
                                "tag": "local_in",
                                "type": "mixed",
                                "listen": f"127.0.0.1:{cport}",
                            }
                        ],
                        "outbounds": [
                            node,
                            {
                                "tag": "proxy",
                                "type": "selector",
                                "outbounds": ["target_node"],
                            },
                        ],
                        "route": {"final": "proxy"},
                    },
                    f,
                    indent=2,
                )
            clog = open(os.path.join(workdir, f"shoes_client_{name}.log"), "w")
            clients.append(subprocess.Popen([honk_bin, "--config", ccfg], stdout=clog, stderr=subprocess.STDOUT, env=env))
            wait_port(cport, timeout=10.0)
            print(f"[bench-shoes] running {name} (honk client <-> shoes server)...", flush=True)
            try:
                body = http_get_via_socks5(cport, "/verify64k")
                assert hashlib.sha256(body).hexdigest() == CHUNK_64K_SHA256, "SHA-256 mismatch"
                results[name] = bench_protocol(
                    f"shoes/{name}",
                    cport,
                    bulk_mb=32,
                    parallel_mb=16,
                    cpu_pids={"client": clients[-1].pid, "server": server.pid, "harness": os.getpid()},
                )
                print_par4_cpu(f"shoes/{name}", results[name])
            except Exception as exc:
                print(f"[bench-shoes] WARN {name} failed: {exc}", flush=True)
    except Exception as exc:
        print(f"[bench-shoes] WARN group error: {exc}", flush=True)
    finally:
        for proc in clients + [server]:
            proc.terminate()
        log.close()
        with open(os.path.join(workdir, "shoes_server.log")) as f:
            tail = f.read()[-4000:]
        if tail.strip():
            print(f"--- shoes_server.log ---\n{tail}", flush=True)
    return results


def node_for_protocol(name: str, sport: int, pub_b64: str) -> dict[str, object]:
    if name == "ss-aes256":
        return {"tag": name, "type": "shadowsocks", "server": "127.0.0.1", "server_port": sport, "method": "aes-256-gcm", "password": SS_PASS}
    if name == "ss-chacha20":
        return {"tag": name, "type": "shadowsocks", "server": "127.0.0.1", "server_port": sport, "method": "chacha20-ietf-poly1305", "password": SS_PASS}
    if name == "ss-2022":
        return {"tag": name, "type": "shadowsocks", "server": "127.0.0.1", "server_port": sport, "method": "2022-blake3-aes-128-gcm", "password": SS2022_PSK}
    if name == "ss-2022-multi":
        return {"tag": name, "type": "shadowsocks", "server": "127.0.0.1", "server_port": sport, "method": "2022-blake3-aes-128-gcm", "password": f"{SS2022_IPSK}:{SS2022_UPSK}"}
    if name == "vless-plain":
        return {"tag": name, "type": "vless", "server": "127.0.0.1", "server_port": sport, "uuid": UUID_STR}
    if name == "vless-tls-vision":
        return {"tag": name, "type": "vless", "server": "127.0.0.1", "server_port": sport, "uuid": UUID_STR, "flow": "xtls-rprx-vision", "tls": {"enabled": True, "server_name": "localhost", "insecure": True}}
    if name == "vless-reality-vision":
        return {"tag": name, "type": "vless", "server": "127.0.0.1", "server_port": sport, "uuid": UUID_STR, "flow": "xtls-rprx-vision", "tls": {"enabled": True, "server_name": "localhost", "reality": {"enabled": True, "public_key": pub_b64, "short_id": SHORT_ID}}}
    if name == "trojan-tls":
        return {"tag": name, "type": "trojan", "server": "127.0.0.1", "server_port": sport, "password": TROJAN_PASS, "tls": {"enabled": True, "server_name": "localhost", "insecure": True}}
    if name == "hysteria2":
        return {"tag": name, "type": "hysteria2", "server": "127.0.0.1", "server_port": sport, "password": HY2_PASS, "tls": {"enabled": True, "server_name": "localhost", "insecure": True}}
    if name == "snell-v6":
        return {"tag": name, "type": "snell", "server": "127.0.0.1", "server_port": sport, "psk": SNELL_PSK, "version": 6, "mode": "default"}
    if name == "vmess":
        return {"tag": name, "type": "vmess", "server": "127.0.0.1", "server_port": sport, "uuid": UUID_STR, "security": "aes-128-gcm"}
    if name == "anytls":
        return {"tag": name, "type": "anytls", "server": "127.0.0.1", "server_port": sport, "password": TROJAN_PASS, "tls": {"enabled": True, "server_name": "localhost", "insecure": True}}
    if name == "tuic":
        return {"tag": name, "type": "tuic", "server": "127.0.0.1", "server_port": sport, "uuid": UUID_STR, "password": TROJAN_PASS, "congestion_control": "bbr", "tls": {"enabled": True, "server_name": "localhost", "insecure": True, "alpn": ["h3"]}}
    if name == "naive":
        return {"tag": name, "type": "naive", "server": "127.0.0.1", "server_port": sport, "username": "alice", "password": TROJAN_PASS, "tls": {"enabled": True, "server_name": "localhost", "insecure": True}}
    if name == "http":
        return {"tag": name, "type": "http", "server": "127.0.0.1", "server_port": sport}
    if name == "socks":
        return {"tag": name, "type": "socks", "server": "127.0.0.1", "server_port": sport}
    if name == "shadowtls":
        return {"tag": name, "type": "shadowsocks", "server": "127.0.0.1", "server_port": 20002, "method": "aes-256-gcm", "password": SS_PASS, "detour": "shadowtls_detour"}
    raise ValueError(name)


def run_concord_client_group(concord_bin, workdir, client_protocols, server_pid):
    """Compare concord client against the same running honk server on Linux."""
    ss2022_multi_pass = f"{SS2022_IPSK}:{SS2022_UPSK}"
    proxy_defs = {
        "ss-aes256": {"name": "proxy", "type": "ss", "server": "127.0.0.1", "port": 20002, "cipher": "aes-256-gcm", "password": SS_PASS},
        "ss-chacha20": {"name": "proxy", "type": "ss", "server": "127.0.0.1", "port": 20003, "cipher": "chacha20-ietf-poly1305", "password": SS_PASS},
        "ss-2022": {"name": "proxy", "type": "ss", "server": "127.0.0.1", "port": 20012, "cipher": "2022-blake3-aes-128-gcm", "password": SS2022_PSK},
        "ss-2022-multi": {"name": "proxy", "type": "ss", "server": "127.0.0.1", "port": 20013, "cipher": "2022-blake3-aes-128-gcm", "password": ss2022_multi_pass},
        "vless-plain": {"name": "proxy", "type": "vless", "server": "127.0.0.1", "port": 20004, "uuid": UUID_STR},
        "vless-tls-vision": {"name": "proxy", "type": "vless", "server": "127.0.0.1", "port": 20005, "uuid": UUID_STR, "flow": "xtls-rprx-vision", "tls": True, "servername": "localhost", "skip-cert-verify": True},
        "trojan-tls": {"name": "proxy", "type": "trojan", "server": "127.0.0.1", "port": 20007, "password": TROJAN_PASS, "sni": "localhost", "skip-cert-verify": True},
        "hysteria2": {"name": "proxy", "type": "hysteria2", "server": "127.0.0.1", "port": 20008, "password": HY2_PASS, "sni": "localhost", "skip-cert-verify": True},
        "snell-v6": {"name": "proxy", "type": "snell", "server": "127.0.0.1", "port": 20010, "psk": SNELL_PSK, "version": 6, "mode": "default"},
    }
    results = {}
    for name, cport, _ in client_protocols:
        proxy_cfg = proxy_defs.get(name)
        if not proxy_cfg:
            print(f"[bench-concord] skip {name}: not mapped", flush=True)
            continue
        concord_cport = cport + 5000
        ccfg = os.path.join(workdir, f"concord_client_{name}.yaml")
        cdir = os.path.join(workdir, f"concord_home_{name}")
        os.makedirs(cdir, exist_ok=True)
        with open(ccfg, "w") as f:
            f.write(
                f"mixed-port: {concord_cport}\n"
                'bind-address: "127.0.0.1"\n'
                "dns: {enable: false}\n"
                "ipv6: false\n"
                "log-level: error\n"
                "find-process-mode: off\n"
                f"proxies:\n  - {json.dumps(proxy_cfg)}\n"
                'rules:\n  - "MATCH,proxy"\n'
            )
        clog_path = os.path.join(workdir, f"concord_client_{name}.log")
        clog = open(clog_path, "w")
        proc = subprocess.Popen([concord_bin, "run", "-c", ccfg, "-d", cdir], stdout=clog, stderr=subprocess.STDOUT)
        try:
            wait_port(concord_cport, timeout=15.0)
            print(f"[bench-concord] running {name} (concord client <-> honk server)...", flush=True)
            body = http_get_via_socks5(concord_cport, "/verify64k")
            assert hashlib.sha256(body).hexdigest() == CHUNK_64K_SHA256, "SHA-256 mismatch"
            results[name] = bench_protocol(
                f"concord/{name}",
                concord_cport,
                bulk_mb=32,
                parallel_mb=16,
                cpu_pids={"client": proc.pid, "server": server_pid, "harness": os.getpid()},
            )
            print_par4_cpu(f"concord/{name}", results[name])
        except Exception as exc:
            print(f"[bench-concord] WARN {name} failed: {exc}", flush=True)
            clog.flush()
            with open(clog_path, errors="replace") as f:
                tail = f.read()[-3000:]
            if tail.strip():
                print(f"--- concord_client_{name}.log ---\n{tail}", flush=True)
        finally:
            proc.terminate()
            clog.close()
    return results


def parse_protocols(raw: str) -> set[str] | None:
    tokens = [t.strip().lower().replace("_", "-") for t in raw.replace(",", " ").split() if t.strip()]
    if not tokens or tokens == ["all"]:
        return None
    valid = {
        "ss-aes256",
        "ss-chacha20",
        "ss-2022",
        "ss-2022-multi",
        "vless-plain",
        "vless-tls-vision",
        "vless-reality-vision",
        "trojan-tls",
        "hysteria2",
        "snell-v6",
        "vmess",
        "anytls",
        "tuic",
        "naive",
        "http",
        "socks",
        "shadowtls",
    }
    aliases = {
        "hy2": "hysteria2",
        "vless-vision": "vless-tls-vision",
        "ss-aead": "ss-aes256",
        "snell": "snell-v6",
        "tuic-v5": "tuic",
    }
    selected: set[str] = set()
    unknown: list[str] = []
    for tok in tokens:
        canon = aliases.get(tok, tok)
        if canon in valid:
            selected.add(canon)
        else:
            unknown.append(tok)
    if unknown:
        raise SystemExit(f"error: unknown protocol(s) {unknown}; valid: {', '.join(sorted(valid))}")
    return selected


def main():
    parser = argparse.ArgumentParser(description="Unified honk E2E & stress benchmark")
    parser.add_argument("honk_bin", help="Path to unified honk binary")
    parser.add_argument("--sing-box", dest="singbox_bin", default=None, help="Optional path to sing-box binary for server control group")
    parser.add_argument("--shoes", dest="shoes_bin", default=None, help="Optional path to shoes binary; benches the honk client against a shoes server")
    parser.add_argument("--concord", dest="concord_bin", default=None, help="Optional path to concord binary; benches the concord client against the honk server")
    parser.add_argument("--json-out", dest="json_out", default=None, help="Optional path to write structured JSON report")
    parser.add_argument("--md-out", dest="md_out", default=None, help="Optional path to write Markdown summary report")
    parser.add_argument("--protocols", dest="protocols", default="", help="Comma-separated protocol filter (empty = all)")
    args = parser.parse_args()
    selected_protocols = parse_protocols(args.protocols)
    honk_bin = args.honk_bin

    with tempfile.TemporaryDirectory(prefix="honk-e2e-") as workdir:
        cert_path, key_path, priv_b64, pub_b64 = gen_tls_and_x25519(workdir)
        global TARGET_PROC, BENCH_POOL
        TARGET_PROC, tls_srv = start_servers(cert_path, key_path)
        BENCH_POOL = MP.Pool(4)

        server_cfg = os.path.join(workdir, "server.json")
        with open(server_cfg, "w") as f:
            json.dump(
                {
                    "log": {"level": "warn"},
                    "inbounds": [
                        {"tag": "in_mixed", "type": "mixed", "listen": "127.0.0.1:20001"},
                        {"tag": "in_ss_aead", "type": "ss", "listen": "127.0.0.1:20002", "method": "aes-256-gcm", "password": SS_PASS},
                        {"tag": "in_ss_chacha", "type": "ss", "listen": "127.0.0.1:20003", "method": "chacha20-ietf-poly1305", "password": SS_PASS},
                        {"tag": "in_vless_plain", "type": "vless", "listen": "127.0.0.1:20004", "uuid": UUID_STR},
                        {"tag": "in_vless_vision", "type": "vless", "listen": "127.0.0.1:20005", "uuid": UUID_STR, "flow": "xtls-rprx-vision", "tls": {"enabled": True, "certificate_path": cert_path, "key_path": key_path}},
                        {"tag": "in_vless_reality", "type": "vless", "listen": "127.0.0.1:20006", "uuid": UUID_STR, "flow": "xtls-rprx-vision", "tls": {"enabled": True, "server_name": ["localhost"], "reality": {"enabled": True, "handshake": {"server": "127.0.0.1", "server_port": FALLBACK_TLS_PORT}, "private_key": priv_b64, "short_id": [SHORT_ID]}}},
                        {"tag": "in_trojan", "type": "trojan", "listen": "127.0.0.1:20007", "password": TROJAN_PASS, "tls": {"enabled": True, "certificate_path": cert_path, "key_path": key_path}},
                        {"tag": "in_hy2", "type": "hysteria2", "listen": "127.0.0.1:20008", "password": HY2_PASS, "tls": {"enabled": True, "certificate_path": cert_path, "key_path": key_path}},
                        {"tag": "in_snell_v4", "type": "snell", "listen": "127.0.0.1:20009", "password": SNELL_PSK, "version": 4},
                        {"tag": "in_snell_v6", "type": "snell", "listen": "127.0.0.1:20010", "password": SNELL_PSK, "version": 6},
                        {"tag": "in_shadowtls", "type": "shadowtls", "listen": "127.0.0.1:20011", "password": SHADOWTLS_PASS, "handshake_dest": f"127.0.0.1:{FALLBACK_TLS_PORT}", "inner_dest": "127.0.0.1:20002"},
                        {"tag": "in_ss2022", "type": "ss", "listen": "127.0.0.1:20012", "method": "2022-blake3-aes-128-gcm", "password": SS2022_PSK},
                        {"tag": "in_ss2022_multi", "type": "ss", "listen": "127.0.0.1:20013", "method": "2022-blake3-aes-128-gcm", "password": SS2022_IPSK, "users": [{"name": "alice", "credential": SS2022_UPSK}]},
                        {"tag": "in_vmess", "type": "vmess", "listen": "127.0.0.1:20014", "uuid": UUID_STR},
                        {"tag": "in_anytls", "type": "anytls", "listen": "127.0.0.1:20015", "password": TROJAN_PASS, "tls": {"enabled": True, "certificate_path": cert_path, "key_path": key_path}},
                        {"tag": "in_tuic", "type": "tuic", "listen": "127.0.0.1:20016", "uuid": UUID_STR, "password": TROJAN_PASS, "congestion_control": "bbr", "tls": {"enabled": True, "certificate_path": cert_path, "key_path": key_path}},
                        {"tag": "in_naive", "type": "naive", "listen": "127.0.0.1:20017", "users": [{"name": "alice", "credential": TROJAN_PASS}], "tls": {"enabled": True, "certificate_path": cert_path, "key_path": key_path, "alpn": ["h2"]}},
                    ],
                    "route": {"final": "direct"},
                },
                f,
                indent=2,
            )

        ss_aead_b64 = base64.b64encode(f"aes-256-gcm:{SS_PASS}".encode()).decode()
        ss_chacha_b64 = base64.b64encode(f"chacha20-ietf-poly1305:{SS_PASS}".encode()).decode()
        ss2022_b64 = base64.b64encode(f"2022-blake3-aes-128-gcm:{SS2022_PSK}".encode()).decode()
        ss2022_multi_b64 = base64.b64encode(
            f"2022-blake3-aes-128-gcm:{SS2022_IPSK}:{SS2022_UPSK}".encode()
        ).decode()

        client_protocols = [
            ("ss-aes256", 21002, f"ss://{ss_aead_b64}@127.0.0.1:20002#ss-aes256"),
            ("ss-chacha20", 21003, f"ss://{ss_chacha_b64}@127.0.0.1:20003#ss-chacha20"),
            ("ss-2022", 21012, f"ss://{ss2022_b64}@127.0.0.1:20012#ss-2022"),
            ("ss-2022-multi", 21013, f"ss://{ss2022_multi_b64}@127.0.0.1:20013#ss-2022-multi"),
            ("vless-plain", 21004, f"vless://{UUID_STR}@127.0.0.1:20004?security=none#vless-plain"),
            (
                "vless-tls-vision",
                21005,
                f"vless://{UUID_STR}@127.0.0.1:20005?security=tls&sni=localhost&allowInsecure=1&flow=xtls-rprx-vision#vless-tls-vision",
            ),
            (
                "vless-reality-vision",
                21006,
                f"vless://{UUID_STR}@127.0.0.1:20006?security=reality&sni=localhost&pbk={pub_b64}&sid={SHORT_ID}&flow=xtls-rprx-vision#vless-reality-vision",
            ),
            (
                "trojan-tls",
                21007,
                f"trojan://{TROJAN_PASS}@127.0.0.1:20007?sni=localhost&allowInsecure=1#trojan-tls",
            ),
            (
                "hysteria2",
                21008,
                f"hysteria2://{HY2_PASS}@127.0.0.1:20008?sni=localhost&insecure=1#hysteria2",
            ),
            (
                "snell-v6",
                21010,
                f"snell://{SNELL_PSK}@127.0.0.1:20010?version=6&mode=default#snell-v6",
            ),
            (
                "vmess",
                21014,
                f"vmess://{UUID_STR}@127.0.0.1:20014#vmess",
            ),
            (
                "anytls",
                21015,
                f"anytls://{TROJAN_PASS}@127.0.0.1:20015?sni=localhost&insecure=1#anytls",
            ),
            (
                "tuic",
                21016,
                f"tuic://{UUID_STR}:{TROJAN_PASS}@127.0.0.1:20016?sni=localhost&allow_insecure=1#tuic",
            ),
            (
                "naive",
                21017,
                f"naive+https://alice:{TROJAN_PASS}@127.0.0.1:20017?sni=localhost&insecure=1#naive",
            ),
            (
                "http",
                21018,
                "http://127.0.0.1:20001#http",
            ),
            (
                "socks",
                21019,
                "socks5://127.0.0.1:20001#socks",
            ),
            (
                "shadowtls",
                21020,
                f"ss://{ss_aead_b64}@127.0.0.1:20011#shadowtls",
            ),
        ]
        if selected_protocols is not None:
            client_protocols = [item for item in client_protocols if item[0] in selected_protocols]
        if not client_protocols:
            raise RuntimeError("No protocols selected by --protocols")

        proc_env = os.environ.copy()
        proc_env["RUST_LOG"] = "warn"
        server_log = open(os.path.join(workdir, "server.log"), "w")
        # Also logs each server TLS handshake timeline (honk_inbound::tls_trace).
        server_env = {
            **proc_env,
            "RUST_LOG": f"{proc_env['RUST_LOG']},{TLS_TRACE_TARGET}=debug",
        }
        server_proc = subprocess.Popen(
            [honk_bin, "--config", server_cfg],
            stdout=server_log,
            stderr=subprocess.STDOUT,
            env=server_env,
        )
        client_procs = []
        try:
            for p in [20001, 20002, 20003, 20004, 20005, 20006, 20007, 20009, 20010, 20011, 20012, 20013, 20014, 20015, 20017]:
                wait_port(p, timeout=15.0)

            # Spawn one lightweight client honk per protocol (routing all traffic to its node).
            for name, cport, uri in client_protocols:
                sport = int(re.search(r"(?:@|//)127\.0\.0\.1:(\d+)", uri).group(1))
                ccfg = os.path.join(workdir, f"client_{name}.json")
                node = dict(node_for_protocol(name, sport, pub_b64))
                node["tag"] = "target_node"
                client_outbounds: list[dict[str, object]] = [node]
                if name == "shadowtls":
                    client_outbounds.insert(
                        0,
                        {
                            "tag": "shadowtls_detour",
                            "type": "shadowtls",
                            "server": "127.0.0.1",
                            "server_port": sport,
                            "version": 3,
                            "password": SHADOWTLS_PASS,
                            "tls": {
                                "enabled": True,
                                "server_name": "localhost",
                                "insecure": True,
                            },
                        },
                    )
                client_outbounds.append(
                    {
                        "tag": "proxy",
                        "type": "selector",
                        "outbounds": ["target_node"],
                    }
                )
                with open(ccfg, "w") as f:
                    json.dump(
                        {
                            "log": {"level": "warn"},
                            "inbounds": [
                                {
                                    "tag": "local_in",
                                    "type": "mixed",
                                    "listen": f"127.0.0.1:{cport}",
                                }
                            ],
                            "outbounds": client_outbounds,
                            "route": {
                                "rules": [
                                    {"domain_suffix": ["blocked.invalid"], "outbound": "block"}
                                ],
                                "final": "proxy",
                            },
                        },
                        f,
                        indent=2,
                    )
                clog = open(os.path.join(workdir, f"client_{name}.log"), "w")
                proc = subprocess.Popen(
                    [honk_bin, "--config", ccfg],
                    stdout=clog,
                    stderr=subprocess.STDOUT,
                    env=proc_env,
                )
                client_procs.append((name, cport, proc, clog))
                wait_port(cport, timeout=10.0)

            func_results = []
            failures = []

            # 1. Mixed HTTP + SOCKS5 direct to server
            for label, fn in [
                ("mixed-http", lambda: http_get_via_http_proxy(20001, "/verify64k")),
                ("mixed-socks5", lambda: http_get_via_socks5(20001, "/verify64k")),
            ]:
                try:
                    body = fn()
                    assert hashlib.sha256(body).hexdigest() == CHUNK_64K_SHA256
                    print(f"[e2e] PASS {label}", flush=True)
                    func_results.append((label, "PASS", "64 KiB SHA-256 verified"))
                except Exception as e:
                    print(f"[e2e] FAIL {label}: {e}", flush=True)
                    failures.append((label, str(e)))
                    func_results.append((label, "FAIL", str(e)))

            # 2. Full client -> protocol -> server -> target E2E
            passing_bench_protocols = []
            for name, cport, _ in client_protocols:
                try:
                    body = http_get_via_socks5(cport, "/verify64k")
                    assert hashlib.sha256(body).hexdigest() == CHUNK_64K_SHA256, f"{name} SHA-256 mismatch"
                    print(f"[e2e] PASS {name}", flush=True)
                    func_results.append((name, "PASS", "64 KiB SHA-256 verified"))
                    passing_bench_protocols.append((name, cport))
                except Exception as e:
                    print(f"[e2e] FAIL {name}: {e}", flush=True)
                    failures.append((name, str(e)))
                    func_results.append((name, "FAIL", str(e)))

            # 2b. Full UDP E2E via SOCKS5 UDP ASSOCIATE -> protocol -> server -> UDP echo
            udp_cases = [
                ("mixed-udp", None, 20001),
                ("ss-aes256-udp", "ss-aes256", 21002),
                ("ss-2022-udp", "ss-2022", 21012),
                ("vless-plain-udp", "vless-plain", 21004),
                ("trojan-tls-udp", "trojan-tls", 21007),
                ("hysteria2-udp", "hysteria2", 21008),
                ("vmess-udp", "vmess", 21014),
                ("anytls-udp", "anytls", 21015),
                ("tuic-udp", "tuic", 21016),
            ]
            for label, proto_key, cport in udp_cases:
                if proto_key is not None and selected_protocols is not None and proto_key not in selected_protocols:
                    continue
                try:
                    msg = f"honk-udp-{label}".encode()
                    got = udp_echo_via_socks5(cport, msg)
                    assert got == b"echo:" + msg, f"{label} mismatch: {got!r}"
                    print(f"[e2e] PASS {label}", flush=True)
                    func_results.append((label, "PASS", "SOCKS5 UDP echo verified"))
                except Exception as e:
                    print(f"[e2e] FAIL {label}: {e}", flush=True)
                    failures.append((label, str(e)))
                    func_results.append((label, "FAIL", str(e)))

            # 3. Routing block rule check
            try:
                http_get_via_http_proxy(client_protocols[0][1], "/ping", host_header="sub.blocked.invalid:80")
                failures.append(("routing-block", "blocked.invalid was not rejected"))
                func_results.append(("routing-block", "FAIL", "blocked.invalid was not rejected"))
            except Exception:
                print("[e2e] PASS routing-block", flush=True)
                func_results.append(("routing-block", "PASS", "domain(suffix: blocked.invalid) rejected"))

            # 4. Unauthenticated fallback verification for REALITY & ShadowTLS v3
            for label, port, desc in [
                ("vless-reality-fallback", 20006, "unauthorized TLS spliced to fallback_dest"),
                ("shadowtls-v3-fallback", 20011, "unauthorized TLS spliced to handshake_dest"),
            ]:
                try:
                    assert test_tls_fallback(port), f"{label} did not return FALLBACK-OK"
                    print(f"[e2e] PASS {label}", flush=True)
                    func_results.append((label, "PASS", desc))
                except Exception as e:
                    print(f"[e2e] FAIL {label}: {e}", flush=True)
                    failures.append((label, str(e)))
                    func_results.append((label, "FAIL", str(e)))

            if failures:
                raise RuntimeError(f"E2E functional failures: {failures}")

            # 5. Stress & throughput benchmarks (honk server)
            bench_results = []
            for name, cport in passing_bench_protocols:
                print(f"[bench-honk] running {name}...", flush=True)
                client_pid = next(proc.pid for cname, _, proc, _ in client_procs if cname == name)
                bench_results.append(
                    bench_protocol(
                        name,
                        cport,
                        bulk_mb=32,
                        parallel_mb=16,
                        cpu_pids={"client": client_pid, "server": server_proc.pid, "harness": os.getpid()},
                    )
                )
                print_par4_cpu(name, bench_results[-1])
                if name in profile_protocols():
                    syscall_profile(name, {"server": server_proc.pid, "client": client_pid}, cport)

            # 6. Optional sing-box & meow-rs server control groups (same runner, same honk client, same certs/keys)
            sb_results = {}
            if args.singbox_bin and os.path.exists(args.singbox_bin):
                print("\n[control-group] Starting sing-box server control group...", flush=True)
                sb_results = run_singbox_control_group(
                    args.singbox_bin,
                    honk_bin,
                    workdir,
                    cert_path,
                    key_path,
                    priv_b64,
                    pub_b64,
                    selected_protocols,
                )

            shoes_results = {}
            if args.shoes_bin and os.path.exists(args.shoes_bin):
                print("\n[server-swap] Starting shoes server group...", flush=True)
                shoes_results = run_shoes_server_group(
                    args.shoes_bin, honk_bin, workdir, cert_path, key_path, priv_b64, pub_b64, client_protocols, proc_env
                )

            concord_results = {}
            if args.concord_bin and os.path.exists(args.concord_bin):
                print("\n[client-swap] Starting concord client group...", flush=True)
                concord_results = run_concord_client_group(
                    args.concord_bin, workdir, client_protocols, server_proc.pid
                )

            sb_on_honk_results = {}
            if args.singbox_bin and os.path.exists(args.singbox_bin):
                print("\n[client-swap] Starting sing-box client -> honk server group...", flush=True)
                server_log.flush()
                sb_on_honk_results = run_singbox_client_against(
                    args.singbox_bin,
                    workdir,
                    selected_protocols,
                    pub_b64,
                    cert_path,
                    server_base_port=20000,
                    client_port_base=26000,
                    server_pid=server_proc.pid,
                    tag="honk",
                    server_log_path=os.path.join(workdir, "server.log"),
                )

            runner_info = collect_runner_info(sb_results)
            print(
                f"[runner] cpu={runner_info['cpu']} cores={runner_info['cores']} "
                f"ram={runner_info['ram_gib']}GiB tier={runner_info['tier']}",
                flush=True,
            )

            # Print and write Markdown summary
            tier_suffix = f" | **Tier**: `{runner_info['tier']}`" if runner_info["tier"] != "unknown" else ""
            lines = [
                "## Unified `honk` Functional E2E & Stress Benchmark",
                "",
                f"- **Runner**: `{runner_info['cpu']}` ({runner_info['cores']} vCPU, {runner_info['ram_gib']} GiB RAM, {runner_info['os']}/{runner_info['arch']}){tier_suffix}",
                "",
                "### 1. Functional Interop & Fallback Matrix",
                "",
                "| Test Case | Status | Details |",
                "| :--- | :---: | :--- |",
            ]
            for name, status, detail in func_results:
                lines.append(f"| `{name}` | **{status}** | {detail} |")

            lines += [
                "",
                "### 2. End-to-End Speed Comparison (`honk↔honk` vs `sing-box↔sing-box`)",
                "",
                f"1-Stream and 4-Stream are each the median of {STREAM_RUNS} runs, with their min–max in parentheses.",
                "",
            ]
            if sb_results:
                lines += [
                    "| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |",
                    "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
                ]
                for b in bench_results:
                    sb = sb_results.get(b["name"])
                    sb_s1 = rate_cell(sb, "single") if sb else "-"
                    sb_s4 = rate_cell(sb, "par4") if sb else "-"
                    d1 = f"{(b['single_mbs'] / sb['single_mbs'] - 1.0) * 100:+.1f}%" if sb else "-"
                    d4 = f"{(b['par4_mbs'] / sb['par4_mbs'] - 1.0) * 100:+.1f}%" if sb else "-"
                    sb_p50 = f"{sb['p50_ms']:.2f}" if sb else "-"
                    lines.append(
                        f"| `{b['name']}` | **{rate_cell(b, 'single')}** | {sb_s1} | {d1} "
                        f"| **{rate_cell(b, 'par4')}** | {sb_s4} | {d4} "
                        f"| {b['p50_ms']:.2f} / {sb_p50} ms |"
                    )
            else:
                lines += [
                    "| Protocol | 1-Stream (32 MiB) | 4-Stream (64 MiB) | 32-way p50 | 32-way p95 | 32-way Max | Errors |",
                    "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
                ]
                for b in bench_results:
                    lines.append(
                        f"| `{b['name']}` | **{b['single_mbs']:.1f} MB/s** ({b['single_mbs']*8:.0f} Mbps) "
                        f"| **{b['par4_mbs']:.1f} MB/s** ({b['par4_mbs']*8:.0f} Mbps) "
                        f"| {b['p50_ms']:.2f} ms | {b['p95_ms']:.2f} ms | {b['max_ms']:.2f} ms | 0/{b['reqs']} |"
                    )

            if shoes_results:
                lines += [
                    "",
                    "### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)",
                    "",
                    "| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |",
                    "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
                ]
                for b in bench_results:
                    sh = shoes_results.get(b["name"])
                    if not sh:
                        lines.append(f"| `{b['name']}` | {rate_cell(b, 'single')} | - | - | {rate_cell(b, 'par4')} | - | - |")
                        continue
                    lines.append(
                        f"| `{b['name']}` | {rate_cell(b, 'single')} | {rate_cell(sh, 'single')} "
                        f"| {(b['single_mbs'] / sh['single_mbs'] - 1.0) * 100:+.1f}% "
                        f"| {rate_cell(b, 'par4')} | {rate_cell(sh, 'par4')} "
                        f"| {(b['par4_mbs'] / sh['par4_mbs'] - 1.0) * 100:+.1f}% |"
                    )

            sec_num = 4
            for opp_name, opp_results in (("concord", concord_results), ("sing-box", sb_on_honk_results)):
                if not opp_results:
                    continue
                lines += [
                    "",
                    f"### {sec_num}. Client Swap (`honk` client → `honk` server vs `{opp_name}` client → `honk` server)",
                    "",
                    f"| Protocol | `honk` 1-Stream | `{opp_name}` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `{opp_name}` 4-Stream | 4-Stream Δ | p50 (`honk` / `{opp_name}`) |",
                    "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
                ]
                for b in bench_results:
                    opp = opp_results.get(b["name"])
                    if not opp:
                        lines.append(
                            f"| `{b['name']}` | {rate_cell(b, 'single')} | - | - | {rate_cell(b, 'par4')} | - | - | {b['p50_ms']:.2f} / - ms |"
                        )
                        continue
                    lines.append(
                        f"| `{b['name']}` | {rate_cell(b, 'single')} | {rate_cell(opp, 'single')} "
                        f"| {(b['single_mbs'] / opp['single_mbs'] - 1.0) * 100:+.1f}% "
                        f"| {rate_cell(b, 'par4')} | {rate_cell(opp, 'par4')} "
                        f"| {(b['par4_mbs'] / opp['par4_mbs'] - 1.0) * 100:+.1f}% "
                        f"| {b['p50_ms']:.2f} / {opp['p50_ms']:.2f} ms |"
                    )
                sec_num += 1

            report = "\n".join(lines) + "\n"
            print("\n" + report, flush=True)
            if args.md_out:
                os.makedirs(os.path.dirname(os.path.abspath(args.md_out)), exist_ok=True)
                with open(args.md_out, "w") as mf:
                    mf.write(report)
            if args.json_out:
                os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
                with open(args.json_out, "w") as jf:
                    json.dump(
                        {
                            "commit": os.environ.get("GITHUB_SHA", ""),
                            "runner": runner_info,
                            "functional": [
                                {"case": n, "status": s, "detail": d}
                                for n, s, d in func_results
                            ],
                            "honk_server": bench_results,
                            "singbox_server": sb_results,
                            "shoes_server": shoes_results,
                            "concord_client": concord_results,
                            "singbox_on_honk_client": sb_on_honk_results,
                        },
                        jf,
                        indent=2,
                    )
            summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_file:
                with open(summary_file, "a") as sf:
                    sf.write(report)
        except Exception:
            print("=== SERVER LOG ===", file=sys.stderr)
            server_log.flush()
            with open(os.path.join(workdir, "server.log")) as f:
                print("".join(l for l in f if TLS_TRACE_TARGET not in l)[-4000:], file=sys.stderr)
            for name, _, _, clog in client_procs:
                clog.flush()
                with open(os.path.join(workdir, f"client_{name}.log")) as f:
                    content = f.read()[-2000:]
                if content.strip():
                    print(f"=== CLIENT {name} LOG ===", file=sys.stderr)
                    print(content, file=sys.stderr)
            raise
        finally:
            server_proc.terminate()
            for _, _, proc, clog in client_procs:
                proc.terminate()
                clog.close()
            server_log.close()
            print_tls_trace_summary(os.path.join(workdir, "server.log"))
            BENCH_POOL.terminate()
            TARGET_PROC.terminate()
            tls_srv.shutdown()


if __name__ == "__main__":
    main()
