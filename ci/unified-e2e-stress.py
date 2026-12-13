#!/usr/bin/env python3
"""
End-to-end functional interop and stress benchmark for the unified `honk` binary
(client <-> server across Mixed, SS AEAD, SS-2022, VLESS plain/TLS+Vision/REALITY+Vision,
Trojan, Hysteria2, plus REALITY & ShadowTLS v3 fallback verification).
"""

import asyncio
import base64
import hashlib
import http.client
import os
import socket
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


def start_servers(cert_path: str, key_path: str):
    http_srv = ThreadingHTTPServer(("127.0.0.1", TARGET_HTTP_PORT), TargetHandler)
    t_http = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t_http.start()

    tls_srv = ThreadingHTTPServer(("127.0.0.1", FALLBACK_TLS_PORT), TargetHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
    t_tls = threading.Thread(target=tls_srv.serve_forever, daemon=True)
    t_tls.start()
    return http_srv, tls_srv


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
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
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


def bench_protocol(name: str, proxy_port: int, bulk_mb: int = 32, parallel_mb: int = 16):
    # 1. Single-stream throughput
    t0 = time.perf_counter()
    data = http_get_via_socks5(proxy_port, f"/bulk?mb={bulk_mb}")
    dt = time.perf_counter() - t0
    expected_len = bulk_mb * 1024 * 1024
    assert len(data) == expected_len, f"{name}: short read {len(data)} != {expected_len}"
    single_mbs = bulk_mb / dt

    # 2. 4-stream parallel throughput
    errs = []
    def worker():
        try:
            d = http_get_via_socks5(proxy_port, f"/bulk?mb={parallel_mb}")
            if len(d) != parallel_mb * 1024 * 1024:
                errs.append(f"short read {len(d)}")
        except Exception as e:
            errs.append(str(e))

    t0 = time.perf_counter()
    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    dt4 = time.perf_counter() - t0
    assert not errs, f"{name} 4-stream errors: {errs}"
    par_mbs = (parallel_mb * 4) / dt4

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
        "par4_mbs": par_mbs,
        "p50_ms": p50,
        "p95_ms": p95,
        "max_ms": pmax,
        "reqs": len(latencies),
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: unified-e2e-stress.py <path-to-honk-binary>", file=sys.stderr)
        sys.exit(2)
    honk_bin = sys.argv[1]

    with tempfile.TemporaryDirectory(prefix="honk-e2e-") as workdir:
        cert_path, key_path, priv_b64, pub_b64 = gen_tls_and_x25519(workdir)
        http_srv, tls_srv = start_servers(cert_path, key_path)

        server_dae = os.path.join(workdir, "server.dae")
        with open(server_dae, "w") as f:
            f.write(
                f"""
global {{
    log_level: info
}}
inbound {{
    in_mixed {{
        type: 'mixed'
        listen: '127.0.0.1:20001'
    }}
    in_ss_aead {{
        type: 'ss'
        listen: '127.0.0.1:20002'
        cipher: 'aes-256-gcm'
        password: '{SS_PASS}'
    }}
    in_ss_chacha {{
        type: 'ss'
        listen: '127.0.0.1:20003'
        cipher: 'chacha20-ietf-poly1305'
        password: '{SS_PASS}'
    }}
    in_vless_plain {{
        type: 'vless'
        listen: '127.0.0.1:20004'
        uuid: '{UUID_STR}'
    }}
    in_vless_vision {{
        type: 'vless'
        listen: '127.0.0.1:20005'
        uuid: '{UUID_STR}'
        flow: 'xtls-rprx-vision'
        tls_cert: '{cert_path}'
        tls_key: '{key_path}'
    }}
    in_vless_reality {{
        type: 'vless'
        listen: '127.0.0.1:20006'
        uuid: '{UUID_STR}'
        flow: 'xtls-rprx-vision'
        reality_dest: '127.0.0.1:{FALLBACK_TLS_PORT}'
        reality_private_key: '{priv_b64}'
        reality_short_ids: '{SHORT_ID}'
        reality_server_names: 'localhost'
    }}
    in_trojan {{
        type: 'trojan'
        listen: '127.0.0.1:20007'
        password: '{TROJAN_PASS}'
        tls_cert: '{cert_path}'
        tls_key: '{key_path}'
    }}
    in_hy2 {{
        type: 'hysteria2'
        listen: '127.0.0.1:20008'
        password: '{HY2_PASS}'
        tls_cert: '{cert_path}'
        tls_key: '{key_path}'
    }}
    in_snell_v4 {{
        type: 'snell'
        listen: '127.0.0.1:20009'
        password: '{SNELL_PSK}'
        version: 4
    }}
    in_snell_v6 {{
        type: 'snell'
        listen: '127.0.0.1:20010'
        password: '{SNELL_PSK}'
        version: 6
    }}
    in_shadowtls {{
        type: 'shadowtls'
        listen: '127.0.0.1:20011'
        password: '{SHADOWTLS_PASS}'
        handshake_dest: '127.0.0.1:{FALLBACK_TLS_PORT}'
        inner_dest: '127.0.0.1:20002'
    }}
    in_ss2022 {{
        type: 'ss'
        listen: '127.0.0.1:20012'
        cipher: '2022-blake3-aes-128-gcm'
        password: '{SS2022_PSK}'
    }}
    in_ss2022_multi {{
        type: 'ss'
        listen: '127.0.0.1:20013'
        cipher: '2022-blake3-aes-128-gcm'
        password: '{SS2022_IPSK}'
        user: 'alice:{SS2022_UPSK}'
    }}
}}
routing {{
    fallback: direct
}}
"""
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
        ]

        proc_env = os.environ.copy()
        proc_env["RUST_LOG"] = "honk=debug,honk_inbound=debug,honk_outbound=debug,info"
        server_log = open(os.path.join(workdir, "server.log"), "w")
        server_proc = subprocess.Popen(
            [honk_bin, "--config", server_dae],
            stdout=server_log,
            stderr=subprocess.STDOUT,
            env=proc_env,
        )
        client_procs = []
        try:
            for p in [20001, 20002, 20003, 20004, 20005, 20006, 20007, 20009, 20010, 20011, 20012, 20013]:
                wait_port(p, timeout=15.0)

            # Spawn one lightweight client honk per protocol (routing all traffic to its node).
            for name, cport, uri in client_protocols:
                cdae = os.path.join(workdir, f"client_{name}.dae")
                with open(cdae, "w") as f:
                    f.write(
                        f"""
global {{
    log_level: debug
}}
node {{
    target_node: '{uri}'
}}
inbound {{
    local_in {{
        type: 'mixed'
        listen: '127.0.0.1:{cport}'
    }}
}}
routing {{
    domain(suffix: blocked.invalid) -> block
    fallback: target_node
}}
"""
                    )
                clog = open(os.path.join(workdir, f"client_{name}.log"), "w")
                proc = subprocess.Popen(
                    [honk_bin, "--config", cdae],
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

            # 3. Routing block rule check
            try:
                http_get_via_http_proxy(21002, "/ping", host_header="sub.blocked.invalid:80")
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

            # 5. Stress & throughput benchmarks
            bench_results = []
            for name, cport in passing_bench_protocols:
                print(f"[bench] running {name}...", flush=True)
                bench_results.append(bench_protocol(name, cport, bulk_mb=32, parallel_mb=16))

            # Print and write Markdown summary
            lines = [
                "## Unified `honk` Functional E2E & Stress Benchmark",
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
                "### 2. Stress & Throughput Benchmark (Client `honk` -> Server `honk` -> Target)",
                "",
                "| Protocol | 1-Stream (32 MiB) | 4-Stream (64 MiB) | 32-way p50 | 32-way p95 | 32-way Max | Errors |",
                "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
            for b in bench_results:
                lines.append(
                    f"| `{b['name']}` | **{b['single_mbs']:.1f} MB/s** ({b['single_mbs']*8:.0f} Mbps) "
                    f"| **{b['par4_mbs']:.1f} MB/s** ({b['par4_mbs']*8:.0f} Mbps) "
                    f"| {b['p50_ms']:.2f} ms | {b['p95_ms']:.2f} ms | {b['max_ms']:.2f} ms | 0/{b['reqs']} |"
                )

            report = "\n".join(lines) + "\n"
            print("\n" + report, flush=True)
            summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_file:
                with open(summary_file, "a") as sf:
                    sf.write(report)
        except Exception:
            print("=== SERVER LOG ===", file=sys.stderr)
            server_log.flush()
            with open(os.path.join(workdir, "server.log")) as f:
                print(f.read()[-4000:], file=sys.stderr)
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
            http_srv.shutdown()
            tls_srv.shutdown()


if __name__ == "__main__":
    main()
