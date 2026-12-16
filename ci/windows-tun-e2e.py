#!/usr/bin/env python3
"""Real Windows Wintun (--tun) end-to-end smoke test for `honk.exe`.

Exercises the full userspace TUN datapath on an elevated Windows runner without
touching the host default route (no `--auto-route`):
  Windows TCP/IP -> Wintun driver -> vendor/tun-rs -> honk-netstack ->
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


def wait_for_adapter(adapter_name: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"$a = Get-NetAdapter -Name '{adapter_name}' -ErrorAction SilentlyContinue; "
                f"if ($a -and $a.Status -eq 'Up') {{ Write-Output 'UP' }}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if "UP" in proc.stdout:
            return
        time.sleep(0.5)
    raise RuntimeError(f"Wintun adapter '{adapter_name}' did not come Up within {timeout_s}s")


def verify_icmp_echo(target_ip: str) -> None:
    proc = subprocess.run(
        ["ping", "-n", "2", "-w", "2000", target_ip],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"ICMP ping to {target_ip} failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )
    print(f"[PASS] ICMP echo to {target_ip} succeeded")


def verify_tcp_echo(target_ip: str, target_port: int, payload_bytes: int = 512 * 1024) -> None:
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
    print(f"[PASS] TCP echo through Wintun ({payload_bytes} bytes, sha256={expected_sha[:12]})")
    return expected_sha[:12]


def write_summary(rows: list[tuple[str, str, str]]) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    lines = [
        "### E2E (Windows / Wintun)",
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
    parser = argparse.ArgumentParser(description="Windows real Wintun (--tun) E2E smoke test")
    parser.add_argument("honk_exe", help="Path to honk.exe binary")
    parser.add_argument("--adapter", default="honk-e2e", help="Wintun adapter name")
    parser.add_argument("--tun-ip", default="198.18.0.1", help="TUN interface IPv4 address")
    parser.add_argument("--peer-ip", default="198.18.0.2", help="In-subnet peer IPv4 target")
    args = parser.parse_args()

    honk_exe = Path(args.honk_exe).resolve()
    if not honk_exe.is_file():
        print(f"ERROR: honk.exe not found at {honk_exe}", file=sys.stderr)
        return 1

    socks_port, stop_srv, srv_sock, handled = start_socks5_echo_server()
    print(f"[INFO] Local SOCKS5 echo backend listening on 127.0.0.1:{socks_port}")

    with tempfile.TemporaryDirectory(prefix="honk-win-tun-e2e-") as tmpdir:
        cfg_path = Path(tmpdir) / "config.json"
        log_path = Path(tmpdir) / "honk.log"
        cfg = {
            "global": {"connect_timeout_ms": 5000},
            "outbounds": [
                {
                    "tag": "socks-echo",
                    "type": "socks",
                    "server": "127.0.0.1",
                    "server_port": socks_port,
                }
            ],
            "route": {"final": "socks-echo"},
        }
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

        log_file = open(log_path, "wb")
        env = os.environ.copy()
        env["RUST_LOG"] = "info,honk_tun=debug"
        proc = subprocess.Popen(
            [
                str(honk_exe),
                "--config",
                str(cfg_path),
                "--tun",
                "--tun-name",
                args.adapter,
                "--tun-ip",
                args.tun_ip,
                "--outbound",
                "socks-echo",
            ],
            stdout=log_file,
            stderr=subprocess.STDOUT,
            env=env,
        )

        rows: list[tuple[str, str, str]] = []
        try:
            wait_for_adapter(args.adapter, timeout_s=20.0)
            print(f"[PASS] Wintun adapter '{args.adapter}' is Up")
            rows.append(("Wintun adapter bring-up", "PASS", f"`{args.adapter}` (`{args.tun_ip}/24`) Up"))
            time.sleep(0.5)
            verify_icmp_echo(args.peer_ip)
            rows.append(("ICMP echo (in-subnet peer)", "PASS", f"`ping {args.peer_ip}` replied"))
            sha12 = verify_tcp_echo(args.peer_ip, 8080, payload_bytes=512 * 1024)
            if handled["count"] < 1:
                raise RuntimeError("SOCKS5 echo server handled 0 connections")
            rows.append(("TCP 512 KiB echo via SOCKS5", "PASS", f"sha256=`{sha12}`, conns={handled['count']}"))
            print(f"[PASS] All Windows Wintun E2E checks passed (socks5_conns={handled['count']})")
            write_summary(rows)
            return 0
        except Exception as exc:
            print(f"[FAIL] Windows Wintun E2E failed: {exc}", file=sys.stderr)
            rows.append(("Windows Wintun E2E", "FAIL", str(exc)))
            write_summary(rows)
            log_file.flush()
            try:
                print("=== honk.exe log ===", file=sys.stderr)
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
