#!/usr/bin/env python3
"""Windows honk.exe multi-protocol client <-> server E2E & speed comparison.

Verifies real Windows `honk.exe` client dialing SS AEAD (AES-256-GCM /
ChaCha20-Poly1305), SS-2022, VLESS Plain, VLESS+TLS+Vision, Trojan+TLS, and
Hysteria2 against `honk.exe` server, plus Mixed HTTP/SOCKS5 and routing block
rules. When `--sing-box` is provided, also runs the identical dual-end
throughput & latency benchmark on `sing-box.exe <-> sing-box.exe` and writes a
Markdown comparison report.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import http.server
import json
import multiprocessing
import os
import platform
import re
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

UUID_STR = "11111111-2222-3333-4444-555555555555"
SS_PASS = "honk-win-ss-pass"
SS2022_PSK = base64.b64encode(b"0123456789abcdef").decode("ascii")
TROJAN_PASS = "honk-win-trojan-pass"
HY2_PASS = "honk-win-hy2-pass"
SNELL_PSK = "honk-win-snell-psk-1234"
CHUNK_64K = bytes((i * 31 + 17) & 0xFF for i in range(65536))
CHUNK_64K_SHA256 = hashlib.sha256(CHUNK_64K).hexdigest()
BLOB_CHUNK = b"H" * (256 * 1024)


class TargetHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/verify64k":
            body = CHUNK_64K
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/blob":
            qs = urllib.parse.parse_qs(parsed.query)
            mb = int(qs.get("mb", ["32"])[0])
            total = mb * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Length", str(total))
            self.send_header("Connection", "close")
            self.end_headers()
            rem = total
            while rem > 0:
                n = min(rem, len(BLOB_CHUNK))
                self.wfile.write(BLOB_CHUNK[:n] if n < len(BLOB_CHUNK) else BLOB_CHUNK)
                rem -= n
        else:
            body = b"pong-win-smoke"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, *args):
        pass


def wait_port(port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"port 127.0.0.1:{port} did not open within {timeout}s")


def gen_self_signed_cert(workdir: str) -> tuple[str, str]:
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
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert_path.replace("\\", "/"), key_path.replace("\\", "/")


def socks5_connect(proxy_port: int, target_port: int, timeout: float = 20.0) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.settimeout(timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("SOCKS5 greeting failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port))
    rep = s.recv(10)
    if len(rep) < 2 or rep[:2] != b"\x05\x00":
        s.close()
        raise RuntimeError(f"SOCKS5 connect failed: {rep!r}")
    return s


def http_get_via_socks5(proxy_port: int, target_port: int, path: str, timeout: float = 20.0) -> bytes:
    with socks5_connect(proxy_port, target_port, timeout=timeout) as s:
        s.sendall(
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode()
        )
        chunks = []
        while chunk := s.recv(65536):
            chunks.append(chunk)
        _, _, body = b"".join(chunks).partition(b"\r\n\r\n")
        return body


def http_get_via_http_proxy(proxy_port: int, target_port: int, path: str, host: str | None = None) -> bytes:
    host_str = host or f"127.0.0.1:{target_port}"
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=10.0) as s:
        s.settimeout(10.0)
        s.sendall(
            f"GET http://{host_str}{path} HTTP/1.1\r\nHost: {host_str}\r\nConnection: close\r\n\r\n".encode()
        )
        chunks = []
        while chunk := s.recv(65536):
            chunks.append(chunk)
        return b"".join(chunks)


def download_blob_bytes(proxy_port: int, target_port: int, mb: int) -> int:
    with socks5_connect(proxy_port, target_port, timeout=60.0) as s:
        s.sendall(
            f"GET /blob?mb={mb} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode()
        )
        hdr = b""
        while b"\r\n\r\n" not in hdr:
            chunk = s.recv(4096)
            if not chunk:
                raise RuntimeError("EOF before HTTP headers")
            hdr += chunk
        _, _, rest = hdr.partition(b"\r\n\r\n")
        total = len(rest)
        buf = bytearray(256 * 1024)
        mv = memoryview(buf)
        while True:
            n = s.recv_into(mv)
            if n == 0:
                break
            total += n
        expected = mb * 1024 * 1024
        if total != expected:
            raise RuntimeError(f"short read: got {total}, expected {expected}")
        return total


STREAM_RUNS = 5


def serve_target(port_queue) -> None:
    """Target HTTP server in its own process, so it never shares a GIL with the clients."""
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    port_queue.put(srv.server_address[1])
    srv.serve_forever()


def par4_download(proxy_port: int, target_port: int, mb: int) -> tuple[int, float]:
    """One 4-stream download in a pool worker; returns bytes and the worker's CPU ms."""
    cpu0 = time.process_time()
    n = download_blob_bytes(proxy_port, target_port, mb)
    return n, (time.process_time() - cpu0) * 1000.0


def rate_cell(res: dict[str, float], prefix: str) -> str:
    return f"{res[f'{prefix}_mbs']:.1f} MB/s ({res[f'{prefix}_min_mbs']:.0f}–{res[f'{prefix}_max_mbs']:.0f})"


def shorten_cpu_name(cpu: str) -> str:
    s = re.sub(r"\((?:R|TM)\)", "", cpu)
    s = re.sub(r"\b\d+-Core Processor\b|\bProcessor\b|\bCPU\b", "", s)
    s = re.sub(r"\s*@\s*\S+", "", s)
    return " ".join(s.split())


def classify_windows_tier(sb_bench: dict) -> str:
    ss22 = sb_bench.get("ss-2022")
    if isinstance(ss22, dict) and "par4_mbs" in ss22:
        p4 = float(ss22["par4_mbs"])
        if p4 >= 1200.0:
            return "fast"
        if p4 >= 950.0:
            return "mid"
        return "slow"
    return "unknown"


def collect_runner_info(sb_bench: dict) -> dict[str, object]:
    cpu = ""
    if os.name == "nt":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                cpu = " ".join(str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).split())
        except OSError:
            pass
    if not cpu:
        cpu = " ".join((platform.processor() or platform.machine()).split())

    ram_gib = 0.0
    if os.name == "nt":
        class _MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_uint32),
                ("dwMemoryLoad", ctypes.c_uint32),
                ("ullTotalPhys", ctypes.c_uint64),
                ("ullAvailPhys", ctypes.c_uint64),
                ("ullTotalPageFile", ctypes.c_uint64),
                ("ullAvailPageFile", ctypes.c_uint64),
                ("ullTotalVirtual", ctypes.c_uint64),
                ("ullAvailVirtual", ctypes.c_uint64),
                ("ullAvailExtendedVirtual", ctypes.c_uint64),
            ]

        mem = _MemoryStatusEx()
        mem.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
            ram_gib = round(mem.ullTotalPhys / (1024**3), 1)

    cores = os.cpu_count() or 0
    tier = classify_windows_tier(sb_bench)
    info: dict[str, object] = {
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
    ss22 = sb_bench.get("ss-2022")
    if isinstance(ss22, dict) and "par4_mbs" in ss22:
        info["sb_ss2022_4s"] = round(float(ss22["par4_mbs"]), 1)
    vp = sb_bench.get("vless-plain")
    if isinstance(vp, dict) and "single_mbs" in vp:
        info["sb_vless_plain_1s"] = round(float(vp["single_mbs"]), 1)
    return info


def bench_protocol(
    proxy_port: int,
    target_port: int,
    mb: int,
    ping_iters: int = 24,
    cpu_pids: dict[str, int] | None = None,
    pool=None,
) -> dict[str, float]:
    # Warm-up
    _ = http_get_via_socks5(proxy_port, target_port, "/ping")

    # 1-Stream throughput: one download swings several-fold between runs on
    # unchanged code, so report the median and range of several.
    singles: list[float] = []
    for _ in range(STREAM_RUNS):
        t0 = time.perf_counter()
        n1 = download_blob_bytes(proxy_port, target_port, mb)
        t1 = time.perf_counter()
        singles.append((n1 / (1024 * 1024)) / max(t1 - t0, 1e-6))

    # 4-Stream throughput
    def par4_worker(idx: int, totals: list[int], errors: list[BaseException]) -> None:
        try:
            totals[idx] = download_blob_bytes(proxy_port, target_port, mb)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    par4s: list[float] = []
    par4_bytes = 0
    par4_wall_s = 0.0
    downloader_cpu_ms = 0.0
    cpu0 = {role: process_cpu_ms(pid) for role, pid in (cpu_pids or {}).items()}
    for _ in range(STREAM_RUNS):
        if pool is not None:
            # One process per stream, so the clients do not share a GIL.
            t2 = time.perf_counter()
            done = pool.starmap(par4_download, [(proxy_port, target_port, mb)] * 4)
            t3 = time.perf_counter()
            totals = [n for n, _ in done]
            downloader_cpu_ms += sum(cpu for _, cpu in done)
        else:
            errors: list[BaseException] = []
            totals = [0] * 4
            t2 = time.perf_counter()
            threads = [threading.Thread(target=par4_worker, args=(i, totals, errors)) for i in range(4)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            t3 = time.perf_counter()
            if errors:
                raise errors[0]
        par4s.append((sum(totals) / (1024 * 1024)) / max(t3 - t2, 1e-6))
        par4_bytes += sum(totals)
        par4_wall_s += t3 - t2
    par4_mbs = statistics.median(par4s)
    # CPU per MB and average busy cores over every 4-stream run.
    par4_cpu: dict[str, float] = {}
    for role, pid in (cpu_pids or {}).items():
        cpu1 = process_cpu_ms(pid)
        if cpu0[role] is not None and cpu1 is not None and par4_bytes:
            par4_cpu[f"par4_cpu_ms_per_mb_{role}"] = round((cpu1 - cpu0[role]) / (par4_bytes / (1024 * 1024)), 3)
            par4_cpu[f"par4_cores_{role}"] = round((cpu1 - cpu0[role]) / (par4_wall_s * 1000.0), 2)
    if pool is not None and par4_bytes:
        par4_cpu["par4_cpu_ms_per_mb_downloaders"] = round(downloader_cpu_ms / (par4_bytes / (1024 * 1024)), 3)
        par4_cpu["par4_cores_downloaders"] = round(downloader_cpu_ms / (par4_wall_s * 1000.0), 2)

    # p50 latency (ms), split at the SOCKS5 reply: both clients reply after the
    # outbound dial, so `connect` holds the client dial and server accept.
    lats: list[float] = []
    connect_lats: list[float] = []
    for _ in range(ping_iters):
        ts = time.perf_counter()
        with socks5_connect(proxy_port, target_port) as s:
            tc = time.perf_counter()
            s.sendall(
                f"GET /ping HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode()
            )
            chunks = []
            while chunk := s.recv(65536):
                chunks.append(chunk)
        body = b"".join(chunks).partition(b"\r\n\r\n")[2]
        if body != b"pong-win-smoke":
            raise RuntimeError(f"unexpected ping body: {body!r}")
        te = time.perf_counter()
        lats.append((te - ts) * 1000.0)
        connect_lats.append((tc - ts) * 1000.0)

    return {
        "single_mbs": round(statistics.median(singles), 2),
        "single_min_mbs": round(min(singles), 2),
        "single_max_mbs": round(max(singles), 2),
        "par4_mbs": round(par4_mbs, 2),
        "par4_min_mbs": round(min(par4s), 2),
        "par4_max_mbs": round(max(par4s), 2),
        "p50_ms": round(statistics.median(lats), 2),
        "connect_p50_ms": round(statistics.median(connect_lats), 2),
        **par4_cpu,
    }


def tls_accept_p50(port: int, iters: int = 24) -> float:
    """Median TCP connect + TLS handshake against a server port, using Python's
    own TLS client so only the server side differs between implementations."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    lats: list[float] = []
    for _ in range(iters + 1):
        ts = time.perf_counter()
        with socket.create_connection(("127.0.0.1", port), timeout=10.0) as raw:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with ctx.wrap_socket(raw, server_hostname="localhost"):
                lats.append((time.perf_counter() - ts) * 1000.0)
    return round(statistics.median(lats[1:]), 2)


def vless_plain_eager_p50(port: int, target_port: int, iters: int = 24) -> float:
    """Median connect-to-EOF of a raw VLESS plain request sent at connect.

    Unlike the honk client (which defers the header until the first payload),
    this sends at once, so the bytes land before the server registers the
    accepted socket: the same timing a TLS ClientHello has.
    """
    uuid = bytes.fromhex(UUID_STR.replace("-", ""))
    req = (
        b"\x00" + uuid + b"\x00\x01" + struct.pack("!H", target_port) + b"\x01" + socket.inet_aton("127.0.0.1")
        + f"GET /ping HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode()
    )
    lats: list[float] = []
    for _ in range(iters + 1):
        ts = time.perf_counter()
        with socket.create_connection(("127.0.0.1", port), timeout=10.0) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(req)
            data = b""
            while chunk := s.recv(65536):
                data += chunk
        if b"pong-win-smoke" not in data:
            raise RuntimeError(f"vless eager probe got {data[:64]!r}")
        lats.append((time.perf_counter() - ts) * 1000.0)
    return round(statistics.median(lats[1:]), 2)


def tls_accept_timeline(port: int, iters: int = 24) -> str:
    """Split the TLS accept time at the socket: TCP connect, ClientHello sent to
    the server's first byte, and first byte to a complete server flight."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    rows: list[tuple[float, float, float, int, int]] = []
    for _ in range(iters + 1):
        ts = time.perf_counter()
        with socket.create_connection(("127.0.0.1", port), timeout=10.0) as raw:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            tc = time.perf_counter()
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = ctx.wrap_bio(incoming, outgoing, server_hostname="localhost")
            t_sent = t_first = None
            recvs = received = 0
            while True:
                try:
                    tls.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    pending = outgoing.read()
                    if pending:
                        raw.sendall(pending)
                        t_sent = t_sent or time.perf_counter()
                    chunk = raw.recv(65536)
                    if not chunk:
                        raise RuntimeError("EOF during TLS handshake")
                    t_first = t_first or time.perf_counter()
                    recvs += 1
                    received += len(chunk)
                    incoming.write(chunk)
            te = time.perf_counter()
            rows.append(((tc - ts) * 1000.0, (t_first - t_sent) * 1000.0, (te - t_first) * 1000.0, recvs, received))
    rows = rows[1:]
    med = lambda i: statistics.median(r[i] for r in rows)  # noqa: E731
    connects = [r[0] for r in rows]
    return (
        f"connect={med(0):.2f} ms ({min(connects):.2f}-{max(connects):.2f}), ClientHello->first byte={med(1):.2f} ms, "
        f"first byte->flight done={med(2):.2f} ms, recv calls={med(3):.0f}, flight bytes={med(4):.0f}"
    )


def connect_only_p50(port: int, iters: int = 24) -> str:
    """TCP connect time to a port when no TLS handshake runs on it."""
    lats: list[float] = []
    for _ in range(iters + 1):
        ts = time.perf_counter()
        with socket.create_connection(("127.0.0.1", port), timeout=10.0):
            lats.append((time.perf_counter() - ts) * 1000.0)
    lats = lats[1:]
    return f"{statistics.median(lats):.2f} ms ({min(lats):.2f}-{max(lats):.2f})"


def process_cpu_ms(pid: int) -> float | None:
    """User + kernel CPU time of a Windows process, or None elsewhere."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not k32.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
            return None
        ticks = sum((t.dwHighDateTime << 32 | t.dwLowDateTime) for t in times[2:])
        return ticks / 10_000.0  # 100 ns units
    finally:
        k32.CloseHandle(handle)


def print_par4_cpu(impl: str, name: str, res: dict[str, float]) -> None:
    roles = [r for r in ("client", "server", "target", "downloaders", "harness") if f"par4_cpu_ms_per_mb_{r}" in res]
    if roles:
        cells = ", ".join(
            f"{r}={res[f'par4_cpu_ms_per_mb_{r}']:.3f} ms ({res[f'par4_cores_{r}']:.2f} cores)" for r in roles
        )
        print(f"[win-diag][{impl}] {name} 4-stream CPU per MB: {cells}", flush=True)


def print_tls_accept(impl: str, ports: dict[str, int], server_pid: int | None = None) -> dict[str, float]:
    out = {name: tls_accept_p50(port) for name, port in ports.items()}
    for name, ms in out.items():
        print(f"[win-diag][{impl}] {name} server TLS accept p50={ms:.2f} ms", flush=True)
        cpu0 = process_cpu_ms(server_pid) if server_pid else None
        print(f"[win-diag][{impl}] {name} TLS timeline p50: {tls_accept_timeline(ports[name])}", flush=True)
        cpu1 = process_cpu_ms(server_pid) if server_pid else None
        if cpu0 is not None and cpu1 is not None:
            # tls_accept_timeline runs its default 24 timed handshakes plus one warm-up.
            print(f"[win-diag][{impl}] {name} server CPU per TLS connection: {(cpu1 - cpu0) / 25:.2f} ms", flush=True)
        print(f"[win-diag][{impl}] {name} TCP connect without TLS p50: {connect_only_p50(ports[name])}", flush=True)
    return out


def stop_procs(procs: list[subprocess.Popen]) -> None:
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()


def run_singbox_suite(
    singbox_bin: str,
    td: str,
    cert_path: str,
    key_path: str,
    http_port: int,
    mb: int,
    tls_diag: dict[str, dict[str, float]],
    pool,
    harness_pids: dict[str, int],
    selected_protocols: set[str] | None = None,
) -> dict[str, dict[str, float]]:
    sb_srv_cfg = os.path.join(td, "sb_server.json")
    with open(sb_srv_cfg, "w", encoding="utf-8") as f:
        json.dump(
            {
                "log": {"level": "error"},
                "inbounds": [
                    {
                        "type": "shadowsocks",
                        "tag": "ss-aes",
                        "listen": "127.0.0.1",
                        "listen_port": 38002,
                        "method": "aes-256-gcm",
                        "password": SS_PASS,
                    },
                    {
                        "type": "shadowsocks",
                        "tag": "ss-chacha",
                        "listen": "127.0.0.1",
                        "listen_port": 38003,
                        "method": "chacha20-ietf-poly1305",
                        "password": SS_PASS,
                    },
                    {
                        "type": "shadowsocks",
                        "tag": "ss-2022",
                        "listen": "127.0.0.1",
                        "listen_port": 38004,
                        "method": "2022-blake3-aes-128-gcm",
                        "password": SS2022_PSK,
                    },
                    {
                        "type": "vless",
                        "tag": "vless-plain",
                        "listen": "127.0.0.1",
                        "listen_port": 38005,
                        "users": [{"uuid": UUID_STR}],
                    },
                    {
                        "type": "vless",
                        "tag": "vless-vision",
                        "listen": "127.0.0.1",
                        "listen_port": 38006,
                        "users": [{"uuid": UUID_STR, "flow": "xtls-rprx-vision"}],
                        "tls": {
                            "enabled": True,
                            "server_name": "localhost",
                            "certificate_path": cert_path,
                            "key_path": key_path,
                        },
                    },
                    {
                        "type": "trojan",
                        "tag": "trojan",
                        "listen": "127.0.0.1",
                        "listen_port": 38007,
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
                        "tag": "hy2",
                        "listen": "127.0.0.1",
                        "listen_port": 38008,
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
                        "tag": "snell-v6",
                        "listen": "127.0.0.1",
                        "listen_port": 38009,
                        "version": 6,
                        "psk": SNELL_PSK,
                        "mode": "default",
                    },
                ],
                "outbounds": [{"type": "direct", "tag": "direct"}],
            },
            f,
        )

    sb_outbounds = [
        (
            "ss-aes256",
            39002,
            {
                "type": "shadowsocks",
                "tag": "proxy",
                "server": "127.0.0.1",
                "server_port": 38002,
                "method": "aes-256-gcm",
                "password": SS_PASS,
            },
        ),
        (
            "ss-chacha20",
            39003,
            {
                "type": "shadowsocks",
                "tag": "proxy",
                "server": "127.0.0.1",
                "server_port": 38003,
                "method": "chacha20-ietf-poly1305",
                "password": SS_PASS,
            },
        ),
        (
            "ss-2022",
            39004,
            {
                "type": "shadowsocks",
                "tag": "proxy",
                "server": "127.0.0.1",
                "server_port": 38004,
                "method": "2022-blake3-aes-128-gcm",
                "password": SS2022_PSK,
            },
        ),
        (
            "vless-plain",
            39005,
            {
                "type": "vless",
                "tag": "proxy",
                "server": "127.0.0.1",
                "server_port": 38005,
                "uuid": UUID_STR,
            },
        ),
        (
            "vless-tls-vision",
            39006,
            {
                "type": "vless",
                "tag": "proxy",
                "server": "127.0.0.1",
                "server_port": 38006,
                "uuid": UUID_STR,
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": "localhost", "insecure": True},
            },
        ),
        (
            "trojan-tls",
            39007,
            {
                "type": "trojan",
                "tag": "proxy",
                "server": "127.0.0.1",
                "server_port": 38007,
                "password": TROJAN_PASS,
                "tls": {"enabled": True, "server_name": "localhost", "insecure": True},
            },
        ),
        (
            "hysteria2",
            39008,
            {
                "type": "hysteria2",
                "tag": "proxy",
                "server": "127.0.0.1",
                "server_port": 38008,
                "password": HY2_PASS,
                "tls": {"enabled": True, "server_name": "localhost", "insecure": True},
            },
        ),
        (
            "snell-v6",
            39009,
            {
                "type": "snell",
                "tag": "proxy",
                "server": "127.0.0.1",
                "server_port": 38009,
                "version": 6,
                "psk": SNELL_PSK,
                "mode": "default",
            },
        ),
    ]

    results: dict[str, dict[str, float]] = {}
    procs: list[subprocess.Popen] = []
    try:
        procs.append(subprocess.Popen([singbox_bin, "run", "--disable-color", "-c", sb_srv_cfg]))
        for p in [38002, 38003, 38004, 38005, 38006, 38007, 38009]:
            wait_port(p, timeout=15.0)
        time.sleep(0.3)
        sb_tls_ports = {
            k: v
            for k, v in {"vless-tls-vision": 38006, "trojan-tls": 38007}.items()
            if selected_protocols is None or k in selected_protocols
        }
        tls_diag["sing-box"] = print_tls_accept("sing-box", sb_tls_ports, procs[0].pid) if sb_tls_ports else {}
        if selected_protocols is None or "vless-plain" in selected_protocols:
            tls_diag["sing-box"]["vless-plain-eager"] = vless_plain_eager_p50(38005, http_port)
            print(
                f"[win-diag][sing-box] vless-plain eager request p50={tls_diag['sing-box']['vless-plain-eager']:.2f} ms",
                flush=True,
            )

        active_sb_outbounds = [
            item for item in sb_outbounds if selected_protocols is None or item[0] in selected_protocols
        ]
        for name, cport, out_cfg in active_sb_outbounds:
            ccfg = os.path.join(td, f"sb_client_{name}.json")
            with open(ccfg, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "log": {"level": "error"},
                        "inbounds": [
                            {
                                "type": "mixed",
                                "tag": "mixed-in",
                                "listen": "127.0.0.1",
                                "listen_port": cport,
                            }
                        ],
                        "outbounds": [out_cfg],
                        "route": {"final": "proxy"},
                    },
                    f,
                )
            cproc = subprocess.Popen([singbox_bin, "run", "--disable-color", "-c", ccfg])
            try:
                wait_port(cport, timeout=15.0)
                res = bench_protocol(
                    cport, http_port, mb, cpu_pids={"client": cproc.pid, "server": procs[0].pid, **harness_pids},
                    pool=pool,
                )
                results[name] = res
                print_par4_cpu("sing-box", name, res)
                print(
                    f"[win-bench][sing-box] {name}: 1s={res['single_mbs']:.1f} MB/s, 4s={res['par4_mbs']:.1f} MB/s, p50={res['p50_ms']:.2f} ms, connect p50={res['connect_p50_ms']:.2f} ms",
                    flush=True,
                )
            finally:
                stop_procs([cproc])
    finally:
        stop_procs(procs)
    return results


def render_markdown(report: dict) -> str:
    runner = report.get("runner", {})
    runner_line = []
    if isinstance(runner, dict) and runner.get("cpu"):
        tier = runner.get("tier", "unknown")
        tier_suffix = f" | **Tier**: `{tier}`" if tier != "unknown" else ""
        runner_line = [
            f"- **Runner**: `{runner['cpu']}` ({runner.get('cores', 0)} vCPU, {runner.get('ram_gib', 0.0)} GiB RAM, {runner.get('os', '')}/{runner.get('arch', '')}){tier_suffix}",
        ]
    lines = [
        "## Windows `honk.exe` Functional E2E & Speed Comparison",
        "",
        f"- **honk.exe**: `{report['honk_size_mib']:.2f} MiB`"
        + (
            f" | **sing-box.exe**: `{report['singbox_size_mib']:.2f} MiB` (`{report.get('singbox_version', '')}`)"
            if report.get("singbox_size_mib")
            else ""
        ),
        *runner_line,
        "",
        "### 1. Functional E2E Matrix",
        "",
        "| Test Case | Status | Details |",
        "| :--- | :---: | :--- |",
    ]
    for item in report["functional"]:
        lines.append(f"| `{item['case']}` | **{item['status']}** | {item['detail']} |")

    lines += [
        "",
        "### 2. End-to-End Speed Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)",
        "",
        f"1-Stream and 4-Stream are each the median of {STREAM_RUNS} runs, with their min–max in parentheses.",
        "",
        "| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    sb_map = report.get("singbox", {})
    for name, hk in report["honk"].items():
        sb = sb_map.get(name)
        if sb:
            d1 = (hk["single_mbs"] - sb["single_mbs"]) / max(sb["single_mbs"], 1e-6) * 100.0
            d4 = (hk["par4_mbs"] - sb["par4_mbs"]) / max(sb["par4_mbs"], 1e-6) * 100.0
            lines.append(
                f"| `{name}` | **{rate_cell(hk, 'single')}** | {rate_cell(sb, 'single')} | {d1:+.1f}% | "
                f"**{rate_cell(hk, 'par4')}** | {rate_cell(sb, 'par4')} | {d4:+.1f}% | "
                f"{hk['p50_ms']:.2f} / {sb['p50_ms']:.2f} ms |"
            )
        else:
            lines.append(
                f"| `{name}` | **{rate_cell(hk, 'single')}** | - | - | "
                f"**{rate_cell(hk, 'par4')}** | - | - | {hk['p50_ms']:.2f} / - ms |"
            )

    lines += [
        "",
        "### 3. Latency Breakdown (sequential p50)",
        "",
        "`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.",
        "",
        "| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |",
        "| :--- | ---: | ---: | ---: |",
    ]
    diag = report.get("tls_accept_p50_ms", {})
    for name, hk in report["honk"].items():
        sb = sb_map.get(name, {})
        tls_hk = diag.get("honk", {}).get(name)
        tls_sb = diag.get("sing-box", {}).get(name)
        tls_cell = f"{tls_hk:.2f} / {tls_sb:.2f} ms" if tls_hk is not None and tls_sb is not None else "-"
        sb_connect = f"{sb['connect_p50_ms']:.2f}" if sb else "-"
        sb_total = f"{sb['p50_ms']:.2f}" if sb else "-"
        lines.append(
            f"| `{name}` | {hk['connect_p50_ms']:.2f} / {sb_connect} ms | {hk['p50_ms']:.2f} / {sb_total} ms | {tls_cell} |"
        )
    return "\n".join(lines) + "\n"


def parse_protocols(raw: str) -> set[str] | None:
    tokens = [t.strip().lower().replace("_", "-") for t in raw.replace(",", " ").split() if t.strip()]
    if not tokens or tokens == ["all"]:
        return None
    valid = {
        "ss-aes256",
        "ss-chacha20",
        "ss-2022",
        "vless-plain",
        "vless-tls-vision",
        "trojan-tls",
        "hysteria2",
        "snell-v6",
    }
    aliases = {
        "hy2": "hysteria2",
        "vless-vision": "vless-tls-vision",
        "ss-aead": "ss-aes256",
        "snell": "snell-v6",
    }
    # The same dispatch input reaches the Linux job; its Linux-only protocols are skipped here.
    linux_only = {"ss-2022-multi", "vless-reality-vision"}
    selected: set[str] = set()
    unknown: list[str] = []
    for tok in tokens:
        canon = aliases.get(tok, tok)
        if canon in valid:
            selected.add(canon)
        elif canon not in linux_only:
            unknown.append(tok)
    if unknown:
        raise SystemExit(f"error: unknown protocol(s) {unknown}; valid: {', '.join(sorted(valid))}")
    return selected


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("honk_bin", help="Path to honk.exe")
    ap.add_argument("--sing-box", default="", help="Optional path to sing-box.exe control group")
    ap.add_argument("--bytes-mb", type=int, default=32, help="Payload size per stream in MiB")
    ap.add_argument("--md-out", default="", help="Optional Markdown summary output path")
    ap.add_argument("--json-out", default="", help="Optional JSON report output path")
    ap.add_argument("--protocols", default="", help="Comma-separated protocol filter (empty = all)")
    args = ap.parse_args()
    selected_protocols = parse_protocols(args.protocols)
    if selected_protocols == set():
        note = f"No Windows protocols selected by --protocols {args.protocols!r}; skipped.\n"
        print(note, end="", flush=True)
        if args.md_out:
            with open(args.md_out, "w", encoding="utf-8") as f:
                f.write(note)
        return 0

    port_queue = multiprocessing.Queue()
    target_proc = multiprocessing.Process(target=serve_target, args=(port_queue,), daemon=True)
    target_proc.start()
    http_port = port_queue.get(timeout=30)
    harness_pids = {"target": target_proc.pid, "harness": os.getpid()}
    pool = multiprocessing.Pool(4)

    functional: list[dict[str, str]] = []
    honk_bench: dict[str, dict[str, float]] = {}
    tls_diag: dict[str, dict[str, float]] = {}

    with tempfile.TemporaryDirectory(prefix="honk-win-e2e-") as td:
        cert_path, key_path = gen_self_signed_cert(td)
        server_cfg = os.path.join(td, "server.json")
        with open(server_cfg, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "global": {"log_level": "warn"},
                    "inbounds": [
                        {"name": "in_mixed", "type": "mixed", "listen": "127.0.0.1:28001"},
                        {"name": "in_ss", "type": "ss", "listen": "127.0.0.1:28002", "method": "aes-256-gcm", "password": SS_PASS},
                        {"name": "in_ss_chacha", "type": "ss", "listen": "127.0.0.1:28003", "method": "chacha20-ietf-poly1305", "password": SS_PASS},
                        {"name": "in_ss2022", "type": "ss", "listen": "127.0.0.1:28004", "method": "2022-blake3-aes-128-gcm", "password": SS2022_PSK},
                        {"name": "in_vless_plain", "type": "vless", "listen": "127.0.0.1:28005", "uuid": UUID_STR},
                        {"name": "in_vless_vision", "type": "vless", "listen": "127.0.0.1:28006", "uuid": UUID_STR, "flow": "xtls-rprx-vision", "tls_cert": cert_path, "tls_key": key_path},
                        {"name": "in_trojan", "type": "trojan", "listen": "127.0.0.1:28007", "password": TROJAN_PASS, "tls_cert": cert_path, "tls_key": key_path},
                        {"name": "in_hy2", "type": "hysteria2", "listen": "127.0.0.1:28008", "password": HY2_PASS, "tls_cert": cert_path, "tls_key": key_path},
                        {"name": "in_snell_v6", "type": "snell", "listen": "127.0.0.1:28009", "password": SNELL_PSK, "version": 6, "snell_mode": "default"},
                    ],
                    "routing": {"default_outbound": "direct"},
                },
                f,
                indent=2,
            )

        ss_b64 = base64.b64encode(f"aes-256-gcm:{SS_PASS}".encode()).decode()
        ss_chacha_b64 = base64.b64encode(f"chacha20-ietf-poly1305:{SS_PASS}".encode()).decode()
        ss2022_b64 = base64.b64encode(f"2022-blake3-aes-128-gcm:{SS2022_PSK}".encode()).decode()
        protocols = [
            ("ss-aes256", 29002, f"ss://{ss_b64}@127.0.0.1:28002#win-ss"),
            ("ss-chacha20", 29003, f"ss://{ss_chacha_b64}@127.0.0.1:28003#win-ss-chacha"),
            ("ss-2022", 29004, f"ss://{ss2022_b64}@127.0.0.1:28004#win-ss2022"),
            ("vless-plain", 29005, f"vless://{UUID_STR}@127.0.0.1:28005?security=none#win-vless-plain"),
            (
                "vless-tls-vision",
                29006,
                f"vless://{UUID_STR}@127.0.0.1:28006?security=tls&sni=localhost&allowInsecure=1&flow=xtls-rprx-vision#win-vision",
            ),
            (
                "trojan-tls",
                29007,
                f"trojan://{TROJAN_PASS}@127.0.0.1:28007?sni=localhost&allowInsecure=1#win-trojan",
            ),
            (
                "hysteria2",
                29008,
                f"hysteria2://{HY2_PASS}@127.0.0.1:28008?sni=localhost&insecure=1#win-hy2",
            ),
            (
                "snell-v6",
                29009,
                f"snell://{SNELL_PSK}@127.0.0.1:28009?version=6&mode=default#win-snell-v6",
            ),
        ]
        if selected_protocols is not None:
            protocols = [item for item in protocols if item[0] in selected_protocols]
        if not protocols:
            raise RuntimeError("No protocols selected by --protocols")

        srv_procs: list[subprocess.Popen] = []
        try:
            # Logs each server TLS handshake timeline (honk_inbound::tls_trace).
            srv_env = {**os.environ, "RUST_LOG": "info,honk_inbound::tls_trace=debug"}
            srv_procs.append(subprocess.Popen([args.honk_bin, "--config", server_cfg], env=srv_env))
            for p in [28001, 28002, 28003, 28004, 28005, 28006, 28007, 28009]:
                wait_port(p, timeout=15.0)
            time.sleep(0.3)
            honk_tls_ports = {
                k: v
                for k, v in {"vless-tls-vision": 28006, "trojan-tls": 28007}.items()
                if selected_protocols is None or k in selected_protocols
            }
            tls_diag["honk"] = print_tls_accept("honk", honk_tls_ports, srv_procs[0].pid) if honk_tls_ports else {}
            if selected_protocols is None or "vless-plain" in selected_protocols:
                tls_diag["honk"]["vless-plain-eager"] = vless_plain_eager_p50(28005, http_port)
                print(
                    f"[win-diag][honk] vless-plain eager request p50={tls_diag['honk']['vless-plain-eager']:.2f} ms",
                    flush=True,
                )

            # 1. Mixed HTTP + SOCKS5 direct smoke
            raw = http_get_via_http_proxy(28001, http_port, "/ping")
            assert b"pong-win-smoke" in raw, f"mixed-http failed: {raw!r}"
            functional.append({"case": "mixed-http", "status": "PASS", "detail": "HTTP proxy verified"})
            print("[win-e2e] PASS mixed-http", flush=True)

            body = http_get_via_socks5(28001, http_port, "/verify64k")
            assert hashlib.sha256(body).hexdigest() == CHUNK_64K_SHA256
            functional.append({"case": "mixed-socks5", "status": "PASS", "detail": "64 KiB SHA-256 verified"})
            print("[win-e2e] PASS mixed-socks5", flush=True)

            # 2. Multi-protocol Windows client -> server E2E + throughput bench
            def win_node_for_protocol(name: str) -> dict[str, object]:
                if name == "ss-aes256":
                    return {"name": "target_node", "protocol": "ss", "address": "127.0.0.1:28002", "host": "127.0.0.1", "port": 28002, "encryption": "aes-256-gcm", "password": SS_PASS}
                if name == "ss-chacha20":
                    return {"name": "target_node", "protocol": "ss", "address": "127.0.0.1:28003", "host": "127.0.0.1", "port": 28003, "encryption": "chacha20-ietf-poly1305", "password": SS_PASS}
                if name == "ss-2022":
                    return {"name": "target_node", "protocol": "ss", "address": "127.0.0.1:28004", "host": "127.0.0.1", "port": 28004, "encryption": "2022-blake3-aes-128-gcm", "password": SS2022_PSK}
                if name == "vless-plain":
                    return {"name": "target_node", "protocol": "vless", "address": "127.0.0.1:28005", "host": "127.0.0.1", "port": 28005, "password": UUID_STR, "tls": False}
                if name == "vless-tls-vision":
                    return {"name": "target_node", "protocol": "vless", "address": "127.0.0.1:28006", "host": "127.0.0.1", "port": 28006, "password": UUID_STR, "tls": True, "sni": "localhost", "skip_cert_verify": True, "flow": "xtls-rprx-vision"}
                if name == "trojan-tls":
                    return {"name": "target_node", "protocol": "trojan", "address": "127.0.0.1:28007", "host": "127.0.0.1", "port": 28007, "password": TROJAN_PASS, "tls": True, "sni": "localhost", "skip_cert_verify": True}
                if name == "hysteria2":
                    return {"name": "target_node", "protocol": "hysteria2", "address": "127.0.0.1:28008", "host": "127.0.0.1", "port": 28008, "hy2_auth": HY2_PASS, "sni": "localhost", "skip_cert_verify": True}
                if name == "snell-v6":
                    return {"name": "target_node", "protocol": "snell", "address": "127.0.0.1:28009", "host": "127.0.0.1", "port": 28009, "snell_psk": SNELL_PSK, "snell_version": 6, "snell_mode": "default"}
                raise ValueError(name)

            block_checked = False
            for name, cport, uri in protocols:
                ccfg = os.path.join(td, f"client_{name}.json")
                with open(ccfg, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "global": {"log_level": "warn"},
                            "nodes": [win_node_for_protocol(name)],
                            "groups": [
                                {
                                    "name": "proxy",
                                    "policy": "selector",
                                    "filters": ["name('target_node')"],
                                }
                            ],
                            "inbounds": [
                                {
                                    "name": "local_in",
                                    "type": "mixed",
                                    "listen": f"127.0.0.1:{cport}",
                                }
                            ],
                            "routing": {
                                "rules": [
                                    {"domain_suffix": ["blocked.invalid"], "outbound": "block"}
                                ],
                                "default_outbound": "proxy",
                            },
                        },
                        f,
                        indent=2,
                    )
                cproc = subprocess.Popen([args.honk_bin, "--config", ccfg])
                try:
                    wait_port(cport, timeout=15.0)
                    body = http_get_via_socks5(cport, http_port, "/verify64k")
                    assert hashlib.sha256(body).hexdigest() == CHUNK_64K_SHA256, f"{name} SHA-256 mismatch"
                    functional.append({"case": name, "status": "PASS", "detail": "64 KiB SHA-256 verified"})
                    print(f"[win-e2e] PASS {name}", flush=True)

                    if not block_checked:
                        raw = http_get_via_http_proxy(cport, http_port, "/ping", host="sub.blocked.invalid:80")
                        assert b"200 OK" not in raw, f"blocked.invalid was not rejected: {raw!r}"
                        functional.append(
                            {"case": "routing-block", "status": "PASS", "detail": "blocked.invalid rejected"}
                        )
                        print("[win-e2e] PASS routing-block", flush=True)
                        block_checked = True

                    res = bench_protocol(
                        cport,
                        http_port,
                        args.bytes_mb,
                        cpu_pids={"client": cproc.pid, "server": srv_procs[0].pid, **harness_pids},
                        pool=pool,
                    )
                    honk_bench[name] = res
                    print_par4_cpu("honk", name, res)
                    print(
                        f"[win-bench][honk] {name}: 1s={res['single_mbs']:.1f} MB/s, 4s={res['par4_mbs']:.1f} MB/s, p50={res['p50_ms']:.2f} ms, connect p50={res['connect_p50_ms']:.2f} ms",
                        flush=True,
                    )
                finally:
                    stop_procs([cproc])
        finally:
            stop_procs(srv_procs)

        sb_bench: dict[str, dict[str, float]] = {}
        sb_size_mib = 0.0
        sb_version = ""
        if args.sing_box:
            sb_size_mib = round(os.path.getsize(args.sing_box) / (1024 * 1024), 2)
            out = subprocess.run([args.sing_box, "version"], text=True, capture_output=True, check=False)
            sb_version = out.stdout.splitlines()[0].strip() if out.stdout else ""
            sb_bench = run_singbox_suite(
                args.sing_box,
                td,
                cert_path,
                key_path,
                http_port,
                args.bytes_mb,
                tls_diag,
                pool,
                harness_pids,
                selected_protocols,
            )

        pool.close()
        pool.join()
        target_proc.terminate()
        target_proc.join(timeout=5)

    runner_info = collect_runner_info(sb_bench)
    print(
        f"[runner] cpu={runner_info['cpu']} cores={runner_info['cores']} "
        f"ram={runner_info['ram_gib']}GiB tier={runner_info['tier']}",
        flush=True,
    )
    report = {
        "honk_size_mib": round(os.path.getsize(args.honk_bin) / (1024 * 1024), 2),
        "singbox_size_mib": sb_size_mib,
        "singbox_version": sb_version,
        "runner": runner_info,
        "bytes_mb": args.bytes_mb,
        "functional": functional,
        "honk": honk_bench,
        "singbox": sb_bench,
        "tls_accept_p50_ms": tls_diag,
    }
    md = render_markdown(report)
    print("\n" + md, flush=True)

    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
    if args.md_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.md_out)), exist_ok=True)
        with open(args.md_out, "w", encoding="utf-8") as f:
            f.write(md)

    print(f"All {len(functional)} Windows client E2E checks PASSED!", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
