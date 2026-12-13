#!/usr/bin/env python3
"""Windows honk.exe multi-protocol client <-> server E2E smoke test.

Verifies real Windows `honk.exe` client dialing SS AEAD, SS-2022, VLESS+TLS+Vision,
Trojan+TLS, and Hysteria2 against `honk` server (identical `honk-inbound` wire stack
as Linux `honk` server), plus Mixed HTTP/SOCKS5 and routing block rules.
"""

import base64
import hashlib
import http.server
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

UUID_STR = "11111111-2222-3333-4444-555555555555"
SS_PASS = "honk-win-ss-pass"
SS2022_PSK = base64.b64encode(b"0123456789abcdef").decode("ascii")
TROJAN_PASS = "honk-win-trojan-pass"
HY2_PASS = "honk-win-hy2-pass"
CHUNK_64K = bytes((i * 31 + 17) & 0xFF for i in range(65536))
CHUNK_64K_SHA256 = hashlib.sha256(CHUNK_64K).hexdigest()


class TargetHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/verify64k":
            body = CHUNK_64K
        else:
            body = b"pong-win-smoke"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def wait_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"port 127.0.0.1:{port} did not open within {timeout}s")


def gen_self_signed_cert(workdir: str):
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
    # Use forward slashes so .dae string literals never suffer backslash escapes on Windows.
    return cert_path.replace("\\", "/"), key_path.replace("\\", "/")


def http_get_via_socks5(proxy_port: int, target_port: int, path: str, timeout: float = 10.0) -> bytes:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port))
        rep = s.recv(10)
        assert len(rep) >= 2 and rep[:2] == b"\x05\x00", f"SOCKS5 connect failed: {rep!r}"
        s.sendall(
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode()
        )
        raw = b""
        while chunk := s.recv(65536):
            raw += chunk
        _, _, body = raw.partition(b"\r\n\r\n")
        return body


def http_get_via_http_proxy(proxy_port: int, target_port: int, path: str, host: str | None = None) -> bytes:
    host_str = host or f"127.0.0.1:{target_port}"
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=10.0) as s:
        s.settimeout(10.0)
        s.sendall(
            f"GET http://{host_str}{path} HTTP/1.1\r\nHost: {host_str}\r\nConnection: close\r\n\r\n".encode()
        )
        raw = b""
        while chunk := s.recv(65536):
            raw += chunk
        return raw


def main():
    honk_bin = sys.argv[1]
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    http_port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    with tempfile.TemporaryDirectory(prefix="honk-win-e2e-") as td:
        cert_path, key_path = gen_self_signed_cert(td)
        server_cfg = os.path.join(td, "server.dae")
        with open(server_cfg, "w", encoding="utf-8") as f:
            f.write(
                f"""global {{
    log_level: info
}}
inbound {{
    in_mixed {{
        type: 'mixed'
        listen: '127.0.0.1:28001'
    }}
    in_ss {{
        type: 'ss'
        listen: '127.0.0.1:28002'
        cipher: 'aes-256-gcm'
        password: '{SS_PASS}'
    }}
    in_ss2022 {{
        type: 'ss'
        listen: '127.0.0.1:28003'
        cipher: '2022-blake3-aes-128-gcm'
        password: '{SS2022_PSK}'
    }}
    in_vless_vision {{
        type: 'vless'
        listen: '127.0.0.1:28004'
        uuid: '{UUID_STR}'
        flow: 'xtls-rprx-vision'
        tls_cert: '{cert_path}'
        tls_key: '{key_path}'
    }}
    in_trojan {{
        type: 'trojan'
        listen: '127.0.0.1:28005'
        password: '{TROJAN_PASS}'
        tls_cert: '{cert_path}'
        tls_key: '{key_path}'
    }}
    in_hy2 {{
        type: 'hysteria2'
        listen: '127.0.0.1:28006'
        password: '{HY2_PASS}'
        tls_cert: '{cert_path}'
        tls_key: '{key_path}'
    }}
}}
routing {{
    fallback: direct
}}
"""
            )

        ss_b64 = base64.b64encode(f"aes-256-gcm:{SS_PASS}".encode()).decode()
        ss2022_b64 = base64.b64encode(f"2022-blake3-aes-128-gcm:{SS2022_PSK}".encode()).decode()
        protocols = [
            ("ss-aes256", 29002, f"ss://{ss_b64}@127.0.0.1:28002#win-ss"),
            ("ss-2022", 29003, f"ss://{ss2022_b64}@127.0.0.1:28003#win-ss2022"),
            (
                "vless-tls-vision",
                29004,
                f"vless://{UUID_STR}@127.0.0.1:28004?security=tls&sni=localhost&allowInsecure=1&flow=xtls-rprx-vision#win-vision",
            ),
            (
                "trojan-tls",
                29005,
                f"trojan://{TROJAN_PASS}@127.0.0.1:28005?sni=localhost&allowInsecure=1#win-trojan",
            ),
            (
                "hysteria2",
                29006,
                f"hysteria2://{HY2_PASS}@127.0.0.1:28006?sni=localhost&insecure=1#win-hy2",
            ),
        ]

        procs = []
        try:
            procs.append(subprocess.Popen([honk_bin, "--config", server_cfg]))
            for p in [28001, 28002, 28003, 28004, 28005]:
                wait_port(p, timeout=10.0)

            # 1. Mixed HTTP + SOCKS5 direct smoke
            raw = http_get_via_http_proxy(28001, http_port, "/ping")
            assert b"pong-win-smoke" in raw, f"mixed-http failed: {raw!r}"
            print("[win-e2e] PASS mixed-http", flush=True)

            body = http_get_via_socks5(28001, http_port, "/verify64k")
            assert hashlib.sha256(body).hexdigest() == CHUNK_64K_SHA256
            print("[win-e2e] PASS mixed-socks5", flush=True)

            # 2. Multi-protocol Windows client -> server E2E
            for name, cport, uri in protocols:
                ccfg = os.path.join(td, f"client_{name}.dae")
                with open(ccfg, "w", encoding="utf-8") as f:
                    f.write(
                        f"""global {{
    log_level: warn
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
                procs.append(subprocess.Popen([honk_bin, "--config", ccfg]))
                wait_port(cport, timeout=10.0)
                body = http_get_via_socks5(cport, http_port, "/verify64k")
                assert hashlib.sha256(body).hexdigest() == CHUNK_64K_SHA256, f"{name} SHA-256 mismatch"
                print(f"[win-e2e] PASS {name}", flush=True)

            # 3. Routing block rule check
            raw = http_get_via_http_proxy(29002, http_port, "/ping", host="sub.blocked.invalid:80")
            assert b"200 OK" not in raw, f"blocked.invalid was not rejected: {raw!r}"
            print("[win-e2e] PASS routing-block", flush=True)
            print("All 8 Windows client E2E checks PASSED!", flush=True)
        finally:
            for proc in procs:
                proc.terminate()
            for proc in procs:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            srv.shutdown()


if __name__ == "__main__":
    main()
