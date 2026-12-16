#!/usr/bin/env python3
"""Real Linux /dev/net/tun end-to-end smoke test for `honk-core`.

Exercises the full userspace TUN datapath on an elevated Linux runner without
touching the host default route (`auto_route: false`):
  Linux TCP/IP -> /dev/net/tun -> vendor/tun-rs -> honk-netstack ->
  RouterFlowSink -> honk-outbound (SOCKS5) -> local TCP echo backend.
"""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def start_socks5_echo_server():
    """Minimal no-auth SOCKS5 TCP server that echoes every byte back."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]
    stop = threading.Event()
    handled = {"count": 0}

    def recv_exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError("unexpected EOF")
            buf.extend(chunk)
        return bytes(buf)

    def handle_client(conn):
        try:
            conn.settimeout(15.0)
            hdr = recv_exact(conn, 2)
            if hdr[0] != 5:
                return
            _methods = recv_exact(conn, hdr[1])
            conn.sendall(b"\x05\x00")
            req = recv_exact(conn, 4)
            if req[0] != 5 or req[1] != 1:
                return
            atyp = req[3]
            if atyp == 1:
                _ = recv_exact(conn, 4)
            elif atyp == 3:
                dlen = recv_exact(conn, 1)[0]
                _ = recv_exact(conn, dlen)
            elif atyp == 4:
                _ = recv_exact(conn, 16)
            else:
                return
            _ = recv_exact(conn, 2)  # port
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            handled["count"] += 1
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def accept_loop():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_client, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    return port, stop, srv, handled


def wait_for_interface(iface: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc = subprocess.run(
            ["ip", "link", "show", iface],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and "<" in proc.stdout:
            flags = proc.stdout.split("<", 1)[1].split(">", 1)[0].split(",")
            if "UP" in flags:
                return
        time.sleep(0.3)
    raise RuntimeError(f"Linux TUN interface '{iface}' did not come UP within {timeout_s}s")


def verify_icmp_echo(target_ip: str) -> None:
    proc = subprocess.run(
        ["ping", "-c", "2", "-W", "2", target_ip],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"ICMP ping to {target_ip} failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )
    print(f"[PASS] ICMP echo to {target_ip} succeeded")


def verify_tcp_echo(target_ip: str, target_port: int, payload_bytes: int = 512 * 1024) -> str:
    payload = os.urandom(payload_bytes)
    expected_sha = hashlib.sha256(payload).hexdigest()

    sock = socket.create_connection((target_ip, target_port), timeout=15.0)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(20.0)

        received = bytearray()

        def reader():
            while len(received) < payload_bytes:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                received.extend(chunk)

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        sock.sendall(payload)
        t.join(timeout=20.0)

        if len(received) != payload_bytes:
            raise RuntimeError(
                f"TCP echo short read: got {len(received)} / {payload_bytes} bytes"
            )
        actual_sha = hashlib.sha256(received).hexdigest()
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"TCP echo SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
            )
    finally:
        sock.close()
    print(f"[PASS] TCP echo through Linux TUN ({payload_bytes} bytes, sha256={expected_sha[:12]})")
    return expected_sha[:12]


def write_summary(rows: list[tuple[str, str, str]]) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    lines = [
        "### E2E (Linux / TUN)",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for name, status, detail in rows:
        lines.append(f"| {name} | {status} | {detail} |")
    lines.append("")
    with open(summary_path, "a", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description="Linux real /dev/net/tun E2E smoke test")
    parser.add_argument("honk_core", help="Path to honk-core binary")
    parser.add_argument("--iface", default="honktun0", help="Linux TUN interface name")
    parser.add_argument("--tun-ip", default="198.18.0.1", help="TUN interface IPv4 address")
    parser.add_argument("--peer-ip", default="198.18.0.2", help="In-subnet peer IPv4 target")
    args = parser.parse_args()

    honk_core = Path(args.honk_core).resolve()
    if not honk_core.is_file():
        print(f"ERROR: honk-core not found at {honk_core}", file=sys.stderr)
        return 1

    socks_port, stop_srv, srv_sock, handled = start_socks5_echo_server()
    print(f"[INFO] Local SOCKS5 echo backend listening on 127.0.0.1:{socks_port}")

    rows: list[tuple[str, str, str]] = []
    with tempfile.TemporaryDirectory(prefix="honk-linux-tun-e2e-") as tmpdir:
        cfg_path = Path(tmpdir) / "config.json"
        log_path = Path(tmpdir) / "honk.log"
        cfg = {
            "global": {"connect_timeout_ms": 5000},
            "inbounds": [
                {
                    "tag": "tun-in",
                    "type": "tun",
                    "interface_name": args.iface,
                    "address": [f"{args.tun_ip}/24"],
                    "auto_route": False,
                    "dns_hijack": [f"{args.peer_ip}:53"],
                }
            ],
            "outbounds": [
                {
                    "tag": "socks-echo",
                    "type": "socks",
                    "server": "127.0.0.1",
                    "server_port": socks_port,
                },
                {
                    "tag": "proxy",
                    "type": "selector",
                    "filters": ["name('socks-echo')"],
                },
            ],
            "route": {"final": "proxy"},
        }
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

        log_file = open(log_path, "wb")
        env = os.environ.copy()
        env["RUST_LOG"] = "info,honk_tun=debug"
        proc = subprocess.Popen(
            [str(honk_core), "--mock-ebpf", "--config", str(cfg_path)],
            stdout=log_file,
            stderr=subprocess.STDOUT,
            env=env,
        )

        try:
            wait_for_interface(args.iface, timeout_s=20.0)
            print(f"[PASS] Linux TUN interface '{args.iface}' is UP")
            rows.append(("TUN interface bring-up", "PASS", f"`{args.iface}` (`{args.tun_ip}/24`) UP"))
            time.sleep(0.3)
            verify_icmp_echo(args.peer_ip)
            rows.append(("ICMP echo (virtual DNS IP)", "PASS", f"`ping {args.peer_ip}` replied locally"))
            sha12 = verify_tcp_echo(args.peer_ip, 8080, payload_bytes=512 * 1024)
            if handled["count"] < 1:
                raise RuntimeError("SOCKS5 echo server handled 0 connections")
            rows.append(("TCP 512 KiB echo via SOCKS5", "PASS", f"sha256=`{sha12}`, conns={handled['count']}"))
            print(f"[PASS] All Linux TUN E2E checks passed (socks5_conns={handled['count']})")
            write_summary(rows)
            return 0
        except Exception as exc:
            print(f"[FAIL] Linux TUN E2E failed: {exc}", file=sys.stderr)
            rows.append(("Linux TUN E2E", "FAIL", str(exc)))
            write_summary(rows)
            log_file.flush()
            try:
                print("=== honk-core log ===", file=sys.stderr)
                print(log_path.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
            except Exception:
                pass
            return 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            log_file.close()
            stop_srv.set()
            srv_sock.close()


if __name__ == "__main__":
    sys.exit(main())
