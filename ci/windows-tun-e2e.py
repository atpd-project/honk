#!/usr/bin/env python3
"""Real Windows Wintun (--tun) end-to-end smoke test & TUN benchmark for `honk-box.exe`.

Exercises the full userspace TUN datapath on an elevated Windows runner without
touching the host default route (no `--auto-route`):
  Windows TCP/IP -> Wintun driver -> vendor/tun-rs -> honk-netstack ->
  RouterFlowSink -> honk-outbound (SOCKS5) -> local TCP backend.

When `--bench` (and optionally `--sing-box <path>`) is passed, also benchmarks
1-stream download, 4-stream parallel download, 1-stream upload, RTT p50/p99,
and peak working-set memory against `sing-box.exe` (Go stack, MTU 9000).
"""

import argparse
import hashlib
import json
import os
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

BULK_CHUNK = bytes(range(256)) * 1024  # 256 KiB reusable chunk


def start_socks5_backend():
    """Minimal no-auth SOCKS5 TCP backend supporting echo, bulk download/upload, and RTT ping."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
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
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(30.0)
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
            dst_port = struct.unpack("!H", recv_exact(conn, 2))[0]
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            handled["count"] += 1

            if dst_port == 8081:
                # Bulk download: client sends 8-byte u64 total_bytes, server streams it back.
                (total_bytes,) = struct.unpack("!Q", recv_exact(conn, 8))
                mv = memoryview(BULK_CHUNK)
                rem = total_bytes
                while rem > 0:
                    n = min(rem, len(mv))
                    conn.sendall(mv[:n])
                    rem -= n
            elif dst_port == 8082:
                # Bulk upload: drain until EOF, then reply with 8-byte u64 received byte count.
                total = 0
                buf = bytearray(256 * 1024)
                mv = memoryview(buf)
                while True:
                    n = conn.recv_into(mv)
                    if n == 0:
                        break
                    total += n
                conn.sendall(struct.pack("!Q", total))
            elif dst_port == 8083:
                # 1-byte RTT ping-pong.
                while True:
                    b = conn.recv(1)
                    if not b:
                        break
                    conn.sendall(b)
            else:
                # Default (port 8080): echo every byte back.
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


def wait_for_adapter_gone(adapter_name: str, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"$a = Get-NetAdapter -Name '{adapter_name}' -ErrorAction SilentlyContinue; "
                f"if (-not $a) {{ Write-Output 'GONE' }}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if "GONE" in proc.stdout:
            return
        time.sleep(0.3)


def query_peak_working_set_mib(pid: int) -> float | None:
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; "
                f"if ($p) {{ [Math]::Round($p.PeakWorkingSet64 / 1MB, 2) }}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        val = proc.stdout.strip()
        return float(val) if val else None
    except Exception:
        return None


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
    print(f"[PASS] TCP echo through Wintun ({payload_bytes} bytes, sha256={expected_sha[:12]})")
    return expected_sha[:12]


def run_bulk_download_once(peer_ip: str, total_bytes: int) -> float:
    sock = socket.create_connection((peer_ip, 8081), timeout=15.0)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(30.0)
        buf = bytearray(256 * 1024)
        mv = memoryview(buf)
        t0 = time.perf_counter()
        sock.sendall(struct.pack("!Q", total_bytes))
        got = 0
        while got < total_bytes:
            n = sock.recv_into(mv)
            if n == 0:
                raise RuntimeError(f"download EOF at {got}/{total_bytes}")
            got += n
        dt = time.perf_counter() - t0
        return (total_bytes / (1024 * 1024)) / max(dt, 1e-6)
    finally:
        sock.close()


def run_par4_download_once(peer_ip: str, per_stream_bytes: int) -> float:
    errors: list[Exception] = []

    def worker():
        try:
            run_bulk_download_once(peer_ip, per_stream_bytes)
        except Exception as exc:
            errors.append(exc)

    t0 = time.perf_counter()
    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    dt = time.perf_counter() - t0
    if errors:
        raise errors[0]
    total_mb = (4 * per_stream_bytes) / (1024 * 1024)
    return total_mb / max(dt, 1e-6)


def run_bulk_upload_once(peer_ip: str, total_bytes: int) -> float:
    sock = socket.create_connection((peer_ip, 8082), timeout=15.0)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(30.0)
        mv = memoryview(BULK_CHUNK)
        t0 = time.perf_counter()
        rem = total_bytes
        while rem > 0:
            n = min(rem, len(mv))
            sock.sendall(mv[:n])
            rem -= n
        sock.shutdown(socket.SHUT_WR)
        ack = bytearray()
        while len(ack) < 8:
            c = sock.recv(8 - len(ack))
            if not c:
                raise RuntimeError("upload ack EOF")
            ack.extend(c)
        (got,) = struct.unpack("!Q", ack)
        if got != total_bytes:
            raise RuntimeError(f"upload short count: {got}/{total_bytes}")
        dt = time.perf_counter() - t0
        return (total_bytes / (1024 * 1024)) / max(dt, 1e-6)
    finally:
        sock.close()


def run_rtt_bench(peer_ip: str, iters: int = 150) -> tuple[float, float]:
    sock = socket.create_connection((peer_ip, 8083), timeout=15.0)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(15.0)
        # Warmup
        for _ in range(10):
            sock.sendall(b"x")
            if sock.recv(1) != b"x":
                raise RuntimeError("RTT warmup failed")
        samples_ms: list[float] = []
        for _ in range(iters):
            t0 = time.perf_counter()
            sock.sendall(b"p")
            if sock.recv(1) != b"p":
                raise RuntimeError("RTT pong failed")
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
        samples_ms.sort()
        p50 = samples_ms[len(samples_ms) // 2]
        p99 = samples_ms[min(len(samples_ms) - 1, int(len(samples_ms) * 0.99))]
        return p50, p99
    finally:
        sock.close()


def measure_tun_engine(
    label: str,
    peer_ip: str,
    pid: int,
    bulk_mb: int = 64,
    par4_mb: int = 32,
    rtt_iters: int = 150,
) -> dict:
    # Warmup
    run_bulk_download_once(peer_ip, 4 * 1024 * 1024)

    dl1_runs = [run_bulk_download_once(peer_ip, bulk_mb * 1024 * 1024) for _ in range(3)]
    dl4_runs = [run_par4_download_once(peer_ip, par4_mb * 1024 * 1024) for _ in range(3)]
    ul1_runs = [run_bulk_upload_once(peer_ip, bulk_mb * 1024 * 1024) for _ in range(3)]
    p50_ms, p99_ms = run_rtt_bench(peer_ip, iters=rtt_iters)
    peak_mib = query_peak_working_set_mib(pid)

    res = {
        "engine": label,
        "dl_1s_mbs": round(statistics.median(dl1_runs), 2),
        "dl_4s_mbs": round(statistics.median(dl4_runs), 2),
        "ul_1s_mbs": round(statistics.median(ul1_runs), 2),
        "rtt_p50_ms": round(p50_ms, 3),
        "rtt_p99_ms": round(p99_ms, 3),
        "peak_mem_mib": peak_mib,
        "dl_1s_runs": [round(x, 2) for x in dl1_runs],
        "dl_4s_runs": [round(x, 2) for x in dl4_runs],
        "ul_1s_runs": [round(x, 2) for x in ul1_runs],
    }
    print(
        f"[BENCH] {label}: 1s DL={res['dl_1s_mbs']} MB/s | 4s DL={res['dl_4s_mbs']} MB/s | "
        f"1s UL={res['ul_1s_mbs']} MB/s | RTT p50={res['rtt_p50_ms']}ms p99={res['rtt_p99_ms']}ms | "
        f"PeakMem={res['peak_mem_mib']} MiB",
        flush=True,
    )
    return res


def render_bench_markdown(bench_results: list[dict]) -> str:
    lines = [
        "### Windows Wintun TUN Performance (`honk-box` vs `sing-box` Go stack, MTU 9000)",
        "",
        "| Engine | 1-Stream DL (MB/s) | 4-Stream DL (MB/s) | 1-Stream UL (MB/s) | RTT p50 / p99 (ms) | Peak Working Set (MiB) |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in bench_results:
        mem_s = f"{r['peak_mem_mib']:.2f}" if r.get("peak_mem_mib") is not None else "-"
        lines.append(
            f"| **{r['engine']}** | {r['dl_1s_mbs']:.2f} | {r['dl_4s_mbs']:.2f} | "
            f"{r['ul_1s_mbs']:.2f} | {r['rtt_p50_ms']:.3f} / {r['rtt_p99_ms']:.3f} | {mem_s} |"
        )

    honk_r = next((r for r in bench_results if r["engine"].startswith("honk")), None)
    sb_go = next((r for r in bench_results if r["engine"] == "sing-box (Go stack)"), None)
    if honk_r and sb_go:
        def _pct(a: float, b: float) -> str:
            if not b:
                return "-"
            return f"{((a - b) / b) * 100:+.1f}%"

        mem_delta = (
            _pct(honk_r["peak_mem_mib"], sb_go["peak_mem_mib"])
            if honk_r.get("peak_mem_mib") and sb_go.get("peak_mem_mib")
            else "-"
        )
        lines.extend([
            "",
            f"**Delta (`honk` vs `sing-box` Go stack)**: "
            f"1s DL `{_pct(honk_r['dl_1s_mbs'], sb_go['dl_1s_mbs'])}` | "
            f"4s DL `{_pct(honk_r['dl_4s_mbs'], sb_go['dl_4s_mbs'])}` | "
            f"1s UL `{_pct(honk_r['ul_1s_mbs'], sb_go['ul_1s_mbs'])}` | "
            f"RTT p50 `{_pct(honk_r['rtt_p50_ms'], sb_go['rtt_p50_ms'])}` | "
            f"PeakMem `{mem_delta}`",
        ])
    lines.append("")
    return "\n".join(lines)


def write_summary(rows: list[tuple[str, str, str]], bench_md: str = "") -> None:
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
    if bench_md:
        lines.append(bench_md)
    with open(summary_path, "a", encoding="utf-8") as f:
        f.write("\n".join(lines))


def run_singbox_tun_bench(
    singbox_exe: Path,
    adapter_name: str,
    tun_ip: str,
    peer_ip: str,
    socks_port: int,
    stack: str | None,
    label: str,
    tmpdir: Path,
    bulk_mb: int,
    par4_mb: int,
) -> dict:
    tun_inbound: dict = {
        "type": "tun",
        "tag": "tun-in",
        "interface_name": adapter_name,
        "address": [f"{tun_ip}/24"],
        "mtu": 9000,
        "auto_route": False,
        "strict_route": False,
    }
    if stack is not None:
        tun_inbound["stack"] = stack
    cfg = {
        "log": {"level": "warn"},
        "inbounds": [tun_inbound],
        "outbounds": [
            {
                "type": "socks",
                "tag": "socks-echo",
                "server": "127.0.0.1",
                "server_port": socks_port,
            }
        ],
        "route": {"final": "socks-echo"},
    }
    slug = (stack or "go").replace("-", "_")
    cfg_path = tmpdir / f"singbox_{slug}.json"
    log_path = tmpdir / f"singbox_{slug}.log"
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    log_file = open(log_path, "wb")
    proc = subprocess.Popen(
        [str(singbox_exe), "run", "--disable-color", "-c", str(cfg_path)],
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    try:
        wait_for_adapter(adapter_name, timeout_s=20.0)
        time.sleep(0.5)
        verify_tcp_echo(peer_ip, 8080, payload_bytes=512 * 1024)
        return measure_tun_engine(label, peer_ip, proc.pid, bulk_mb=bulk_mb, par4_mb=par4_mb)
    except Exception:
        log_file.flush()
        try:
            print(f"=== {label} log ===", file=sys.stderr)
            print(log_path.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
        except Exception:
            pass
        raise
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        log_file.close()
        wait_for_adapter_gone(adapter_name, timeout_s=15.0)


def main() -> int:
    parser = argparse.ArgumentParser(description="Windows real Wintun (--tun) E2E smoke & benchmark")
    parser.add_argument("honk_exe", help="Path to honk-box.exe binary")
    parser.add_argument("--adapter", default="honk-e2e", help="Wintun adapter name")
    parser.add_argument("--tun-ip", default="198.18.0.1", help="TUN interface IPv4 address")
    parser.add_argument("--peer-ip", default="198.18.0.2", help="In-subnet peer IPv4 target")
    parser.add_argument("--sing-box", dest="singbox_exe", default=None, help="Optional path to sing-box.exe for TUN Go stack comparison")
    parser.add_argument("--bench", action="store_true", help="Run throughput/latency/memory TUN benchmark")
    parser.add_argument("--bulk-mb", type=int, default=64, help="Per-stream bulk transfer size in MiB")
    parser.add_argument("--par4-mb", type=int, default=32, help="Per-stream parallel-4 transfer size in MiB")
    parser.add_argument("--md-out", default=None, help="Optional Markdown report path")
    parser.add_argument("--json-out", default=None, help="Optional JSON report path")
    args = parser.parse_args()

    honk_exe = Path(args.honk_exe).resolve()
    if not honk_exe.is_file():
        print(f"ERROR: honk-box.exe not found at {honk_exe}", file=sys.stderr)
        return 1

    socks_port, stop_srv, srv_sock, handled = start_socks5_backend()
    print(f"[INFO] Local SOCKS5 backend listening on 127.0.0.1:{socks_port}")

    with tempfile.TemporaryDirectory(prefix="honk-win-tun-e2e-") as tmpdir_s:
        tmpdir = Path(tmpdir_s)
        cfg_path = tmpdir / "config.json"
        log_path = tmpdir / "honk.log"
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
        env["RUST_LOG"] = "warn" if args.bench else "info,honk_tun=debug"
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
        bench_results: list[dict] = []
        try:
            wait_for_adapter(args.adapter, timeout_s=20.0)
            print(f"[PASS] Wintun adapter '{args.adapter}' is Up")
            rows.append(("Wintun adapter bring-up", "PASS", f"`{args.adapter}` (`{args.tun_ip}/24`) Up"))
            time.sleep(0.5)
            verify_icmp_echo(args.peer_ip)
            rows.append(("ICMP echo (in-subnet peer)", "PASS", f"`ping {args.peer_ip}` replied"))
            sha12 = verify_tcp_echo(args.peer_ip, 8080, payload_bytes=512 * 1024)
            if handled["count"] < 1:
                raise RuntimeError("SOCKS5 backend handled 0 connections")
            rows.append(("TCP 512 KiB echo via SOCKS5", "PASS", f"sha256=`{sha12}`, conns={handled['count']}"))

            if args.bench:
                honk_bench = measure_tun_engine(
                    "honk-box (honk-netstack)",
                    args.peer_ip,
                    proc.pid,
                    bulk_mb=args.bulk_mb,
                    par4_mb=args.par4_mb,
                )
                bench_results.append(honk_bench)
        except Exception as exc:
            print(f"[FAIL] Windows Wintun E2E failed: {exc}", file=sys.stderr)
            rows.append(("Windows Wintun E2E", "FAIL", str(exc)))
            write_summary(rows)
            log_file.flush()
            try:
                print("=== honk-box.exe log ===", file=sys.stderr)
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
            wait_for_adapter_gone(args.adapter, timeout_s=15.0)

        if args.bench and args.singbox_exe:
            singbox_exe = Path(args.singbox_exe).resolve()
            if not singbox_exe.is_file():
                print(f"[WARN] sing-box.exe not found at {singbox_exe}, skipping comparison", file=sys.stderr)
            else:
                # Ensure wintun.dll is available beside sing-box.exe.
                src_dll = honk_exe.parent / "wintun.dll"
                dst_dll = singbox_exe.parent / "wintun.dll"
                if src_dll.is_file() and not dst_dll.is_file():
                    shutil.copy2(src_dll, dst_dll)

                sb_go = run_singbox_tun_bench(
                    singbox_exe,
                    "sb-tun-go",
                    args.tun_ip,
                    args.peer_ip,
                    socks_port,
                    stack=None,  # sing-box default Go stack (mixed)
                    label="sing-box (Go stack)",
                    tmpdir=tmpdir,
                    bulk_mb=args.bulk_mb,
                    par4_mb=args.par4_mb,
                )
                bench_results.append(sb_go)
                rows.append(("sing-box TUN Go stack E2E", "PASS", f"1s={sb_go['dl_1s_mbs']} MB/s, 4s={sb_go['dl_4s_mbs']} MB/s"))

                try:
                    sb_gvisor = run_singbox_tun_bench(
                        singbox_exe,
                        "sb-tun-gvisor",
                        args.tun_ip,
                        args.peer_ip,
                        socks_port,
                        stack="gvisor",
                        label="sing-box (gVisor)",
                        tmpdir=tmpdir,
                        bulk_mb=args.bulk_mb,
                        par4_mb=args.par4_mb,
                    )
                    bench_results.append(sb_gvisor)
                except Exception as exc:
                    print(f"[WARN] sing-box (gVisor) skipped: {exc}", file=sys.stderr)

        bench_md = render_bench_markdown(bench_results) if bench_results else ""
        if args.md_out and bench_md:
            Path(args.md_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.md_out).write_text(bench_md, encoding="utf-8")
        if args.json_out and bench_results:
            Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json_out).write_text(json.dumps(bench_results, indent=2), encoding="utf-8")

        print(f"[PASS] All Windows Wintun checks passed (socks5_conns={handled['count']})")
        write_summary(rows, bench_md=bench_md)

    stop_srv.set()
    srv_sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
