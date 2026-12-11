#!/usr/bin/env python3
"""Rooted Android arm64 honk vs sing-box (eBPF) + shoes benchmark. Python 3.9+, adb, openssl."""
import argparse
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path
from results import MODES, LKEY, collect_suite, compare, read_json, require, store_json, write_summary

ROOT = Path(__file__).resolve().parent
HONK_TAG = "v0.1.0-beta.14"
SHOES_TAG = "v0.4.8"
q = shlex.quote

def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()

def verify():
    for line in (ROOT / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        want, rel = line.split("  ", 1)
        require(sha(ROOT / rel) == want, "包内文件校验失败 " + rel)
    print("包内文件 SHA-256 校验通过。")

def fetch_binaries(out_dir, honk_tag=HONK_TAG, shoes_tag=SHOES_TAG):
    dst = Path(out_dir)
    dst.mkdir(parents=True, exist_ok=True)
    honk_dst = dst / "honk-core"
    shoes_dst = dst / "shoes"
    honk_url = f"https://github.com/atpd-project/honk/releases/download/{honk_tag}/honk-android-arm64.tar.gz"
    shoes_ver = shoes_tag.lstrip("v")
    shoes_url = f"https://github.com/atpd-project/shoes/releases/download/{shoes_tag}/shoes_{shoes_ver}_arm64.deb"

    with tempfile.TemporaryDirectory(dir=dst) as tmp:
        t = Path(tmp)
        print(f"Downloading honk-core ({honk_tag}) from {honk_url} ...")
        h_arc = t / "honk.tar.gz"
        with urllib.request.urlopen(honk_url, timeout=90) as src, h_arc.open("wb") as out:
            shutil.copyfileobj(src, out)
        with tarfile.open(h_arc, "r:gz") as tf:
            targets = [m for m in tf.getmembers() if m.isfile() and m.name.split("/")[-1] == "honk-core"]
            require(len(targets) == 1, "honk 归档中未找到唯一的 honk-core")
            with tf.extractfile(targets[0]) as i, (t / "honk-core").open("wb") as o:
                shutil.copyfileobj(i, o)
        os.chmod(t / "honk-core", 0o755)
        (t / "honk-core").replace(honk_dst)

        print(f"Downloading shoes ({shoes_tag} static arm64) from {shoes_url} ...")
        s_deb = t / "shoes.deb"
        with urllib.request.urlopen(shoes_url, timeout=90) as src, s_deb.open("wb") as out:
            shutil.copyfileobj(src, out)
        s_root = t / "shoes-root"
        s_root.mkdir()
        subprocess.run(["dpkg-deb", "-x", str(s_deb), str(s_root)], check=True)
        found = [p for p in s_root.rglob("shoes") if p.is_file() and p.parent.name == "bin"]
        require(len(found) == 1, "shoes .deb 中未找到唯一的 shoes 可执行文件")
        os.chmod(found[0], 0o755)
        found[0].replace(shoes_dst)

    print("已就绪:")
    print(f"  honk-core: {honk_dst} (sha256={sha(honk_dst)[:16]}...)")
    print(f"  shoes:     {shoes_dst} (sha256={sha(shoes_dst)[:16]}...)")
    print("提示: 若同时测试 sing-box eBPF 模式，请将支持 with_ebpf 的 Android arm64 sing-box 放到 inputs/sing-box。")

def generate_tls_cert(cert_path: Path, key_path: Path):
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-keyout", str(key_path), "-out", str(cert_path), "-days", "30", "-nodes",
        "-subj", "/CN=bench.internal", "-addext", "subjectAltName=DNS:bench.internal",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

class Phone:
    def __init__(self, adb, serial):
        self.adb = adb
        output = subprocess.check_output([adb, "devices", "-l"], text=True, encoding="utf-8", errors="replace")
        online = [l.split() for l in output.splitlines() if re.search(r"\sdevice(?:\s|$)", l)]
        eligible = [r[0] for r in online if "model:PKX110" in r]
        if serial:
            require(serial in [r[0] for r in online], "指定的 ADB 设备当前不可用")
            self.serial = serial
        else:
            require(len(eligible) == 1 or len(online) == 1, "请选择一台设备，使用 --serial 指定；adb devices -l 可列出设备")
            self.serial = eligible[0] if len(eligible) == 1 else online[0][0]

    def shell(self, command, root=True, timeout=25):
        args = [self.adb, "-s", self.serial, "shell", "-T"]
        args += ["su", "-c", "sh"] if root else ["sh"]
        p = subprocess.run(args, input=(command + "\n").encode(), capture_output=True, timeout=timeout)
        if p.returncode:
            lines = p.stdout.decode(errors="replace").splitlines() + p.stderr.decode(errors="replace").splitlines()
            reason = next((s for s in reversed(lines) if re.fullmatch(r"(?:FAIL |RECOVERY_)[A-Za-z0-9_]+", s)), None)
            raise RuntimeError(reason or "ADB/root command failed (exit " + str(p.returncode) + ")")
        return p.stdout.decode("utf-8", errors="replace").replace("\r", "")

    def push(self, path, target):
        subprocess.run([self.adb, "-s", self.serial, "push", str(path), target], check=True, stdout=subprocess.DEVNULL)

    def doctor(self):
        return self.shell((ROOT / "device/doctor.sh").read_text(encoding="utf-8"))

def parse_pairs(text):
    return dict(s.split("=", 1) for s in text.splitlines() if "=" in s and re.fullmatch(r"[a-z_][a-z0-9_]*", s.split("=", 1)[0]))

def make_plans(profile, suite, modes):
    chosen = list(LKEY) if suite == "all" else [suite]
    selected = set(modes.split(",")) if modes else set(MODES)
    require(selected <= set(MODES), "未知模式 " + str(sorted(selected - set(MODES))))
    result = {}
    lines = [line.split() for line in (ROOT / "device/formal.plan").read_text().splitlines() if line.strip()]
    for group in chosen:
        plan = [(int(n), m) for n, m in lines if m in selected and (profile != "smoke" or int(n) == 1)]
        if plan:
            result[group] = plan
    require(bool(result), "测试组与模式没有交集")
    return result

def remote_dir(s):
    require(re.fullmatch(r"/data/local/tmp/honkbench\.[A-Za-z0-9]{8}", s) is not None, "无效的设备临时目录")
    return s

def remove_stage(phone, stage):
    stage = remote_dir(stage)
    cmd = f"""set -eu
b={q(stage)}
[ "$(readlink -f "$b")" = "$b" ] && [ ! -L "$b" ]
[ "$(cat /data/local/tmp/honk-shoes-bench.lock/run 2>/dev/null || true)" != "$b" ]
[ ! -e "/sys/fs/cgroup/$(basename "$b")" ]
rm -rf -- "$b" """
    phone.shell(cmd)

def setup(args, phone):
    check = parse_pairs(phone.doctor())
    if check.get("daily_honk") == "running" or check.get("daily_singbox") == "running":
        print("检测到机内日常代理正在运行，测试期间将通过 /data/adb/atp/atpd_service.sh 自动暂停并在结束后还原。", flush=True)
    profile = args.command
    plans = make_plans(profile, args.suite, args.modes)
    all_modes = {m for plan in plans.values() for _, m in plan}
    need_honk = any(m.startswith("honk_") for m in all_modes)
    need_sb = any(m.startswith("sb_") for m in all_modes)

    shoes_path = Path(args.shoes).resolve()
    require(shoes_path.is_file(), f"shoes 文件不存在: {shoes_path}")
    honk_dev = args.honk[7:] if (args.honk and args.honk.startswith("device:")) else None
    sb_dev = args.singbox[7:] if (args.singbox and args.singbox.startswith("device:")) else None
    honk_path = Path(args.honk).resolve() if (args.honk and need_honk and not honk_dev) else None
    sb_path = Path(args.singbox).resolve() if (args.singbox and need_sb and not sb_dev) else None
    if need_honk and not honk_dev:
        require(honk_path is not None and honk_path.is_file(), f"honk-core 文件不存在: {args.honk}")
    if need_sb and not sb_dev:
        require(sb_path is not None and sb_path.is_file(), f"sing-box 文件不存在: {args.singbox}（或用 --modes 排除 sb_*）")

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    require(not any(out.iterdir()), "结果目录已被使用，请另选一个目录或用 collect 接续")

    stage = remote_dir(phone.shell("mktemp -d /data/local/tmp/honkbench.XXXXXXXX", root=False).strip())
    req = {
        "stage": stage, "profile": profile, "plans": plans,
        "expected_shoes": sha(shoes_path),
        "expected_honk": sha(honk_path) if honk_path else None,
        "expected_sb": sha(sb_path) if sb_path else None,
    }
    store_json(out / "run-state.json", req)
    accepted = False
    launching = False
    try:
        needed = {{"main": "measure", "udp": "measure2"}[g] for g in plans}
        files = {n: ROOT / "bin" / n for n in needed}
        files.update({n: ROOT / "device" / n for n in ("doctor.sh", "session.sh", "matrix.sh", "dir.sh")})
        files["shoes"] = shoes_path
        exe = set(needed) | {"shoes"}
        if honk_path:
            files["honk-core"] = honk_path
            exe.add("honk-core")
        if sb_path:
            files["sing-box"] = sb_path
            exe.add("sing-box")
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            generate_tls_cert(t / "bench.crt", t / "bench.key")
            files["bench.crt"] = t / "bench.crt"
            files["bench.key"] = t / "bench.key"
            extra_meta = {"profile": profile, "suites": "\n".join(plans), **{g + ".plan": "\n".join(f"{r} {m}" for r, m in plan) for g, plan in plans.items()}}
            if honk_dev and need_honk: extra_meta["honk-device-path"] = honk_dev
            if sb_dev and need_sb: extra_meta["sb-device-path"] = sb_dev
            for k, v in extra_meta.items():
                (t / k).write_bytes((v + "\n").encode())
                files[k] = t / k
            for n, file in files.items():
                phone.push(file, stage + "/" + n)
            manifest = "".join(sha(file) + "  " + n + "\n" for n, file in files.items())
            (t / "stage.sha256").write_bytes(manifest.encode())
            phone.push(t / "stage.sha256", stage + "/stage.sha256")
        phone.shell("set -eu\ncd " + q(stage) + "\nchown 0:0 . && chmod 700 .\nsha256sum -c stage.sha256 >/dev/null\nchmod 700 " + " ".join(sorted(exe)), timeout=60)
        launching = True
        accepted = "ACCEPTED" in phone.shell("sh " + q(stage + "/session.sh") + " launch")
        require(accepted, "设备未确认启动")
        print("同机压测已在手机启动，断线后可执行 collect --out 结果目录。", flush=True)
        return out
    finally:
        if not accepted and not launching:
            remove_stage(phone, stage)

def collect(phone, out):
    request = read_json(out / "run-state.json")
    stage = remote_dir(request["stage"])
    if (out / "measurements.json").exists():
        if phone.shell("test -d " + q(stage) + " && echo present || true").strip() == "present":
            remove_stage(phone, stage)
        print("校验已完成。", write_summary(out / "measurements.json"))
        return
    previous = None
    while True:
        response = phone.shell(f"""b={q(stage)}
if [ -f "$b/done" ]; then echo "DONE $(cat "$b/done")"; else
  echo "ACTIVE $(tail -n 1 "$b/lifecycle.log" 2>/dev/null | grep -E '^SUITE_(START|DONE) (main|udp)$' || true)"
  for s in main udp; do if [ -f "$b/$s.log" ]; then awk -v s="$s" '/^PHASE /{{r=$2;m=$3}}END{{print s,r,m}}' "$b/$s.log"; fi; done
  if [ ! -f "$b/worker" ] && [ "$(cat /data/local/tmp/honk-shoes-bench.lock/run 2>/dev/null || true)" != "$b" ]; then echo UNSTARTED; fi
fi""").strip()
        if response.startswith("DONE "):
            break
        if "UNSTARTED" in response:
            raise RuntimeError("本次设备工作目录没有活动任务。可用 clean --out 清理后重新运行。")
        if response != previous:
            print(response, flush=True)
            previous = response
        time.sleep(4)
    if response != "DONE 0":
        diag = phone.shell(f"""cd {q(stage)}
for s in lifecycle main udp; do if [ -f "$s.log" ]; then grep -E '^(FAIL [A-Za-z0-9_]+|FAIL_SUITE [a-z]+|FAIL_SHOES_START|GATE_FAILURE [a-z_]+|START_FAILURE [a-z_]+|RESTORE_REVIEW|DAILY_STATE_RESTORED)$' "$s.log" | tail -4; fi; done""")
        raise RuntimeError(response + " " + diag.strip() + "。已保留本地运行索引和设备诊断，可用 recover / clean 处理。")

    def read_opt(name):
        if phone.shell("test -s " + q(stage + "/" + name) + " && echo y || true").strip() == "y":
            return phone.shell("cat " + q(stage + "/" + name)).strip()
        return ""

    metadata = parse_pairs(phone.shell("cat " + q(stage + "/machine")))
    s_sha = read_opt("shoes-sha")
    require(s_sha == request["expected_shoes"], "shoes 二进制指纹发生变化")
    h_sha = read_opt("honk-sha") or None
    sb_sha = read_opt("sb-sha") or None
    if request.get("expected_honk"):
        require(h_sha == request["expected_honk"], "honk-core 二进制指纹发生变化")
    if request.get("expected_sb"):
        require(sb_sha == request["expected_sb"], "sing-box 二进制指纹发生变化")

    smoke = request["profile"] == "smoke"
    meta = {
        "model": metadata["model"],
        "os": "Android " + metadata["android"],
        "kernel": metadata["kernel"],
        "hz": int(metadata["clk_tck"]),
        "profile": request["profile"],
        "honk_version": (read_opt("honk-version").splitlines() or [""])[0],
        "honk_sha256": h_sha,
        "singbox_version": (read_opt("sb-version").splitlines() or [""])[0],
        "singbox_sha256": sb_sha,
        "shoes_version": (read_opt("shoes-version").splitlines() or [""])[0],
        "shoes_sha256": s_sha,
        "core_cores": [2, 3],
        "probe_client_core": 4,
        "probe_server_core": 5,
        "shoes_server_core": 6,
        "suites": list(request["plans"]),
        "rounds_per_experiment": 1 if smoke else 8,
        "main_samples_per_latency_batch": 12 if smoke else 400,
        "upload_duration_ms": 90 if smoke else 650,
        "echo_load_ms": 60 if smoke else 420,
        "oneway_load_ms": 60 if smoke else 360,
        "main_probe_sha256": sha(ROOT / "bin/measure"),
        "directional_probe_sha256": sha(ROOT / "bin/measure2"),
    }
    data = {"metadata": meta}
    for group, rows in request["plans"].items():
        lines = phone.shell("cat " + q(stage + "/" + group + ".log"), timeout=60)
        collect_suite(data, group, lines, [tuple(x) for x in rows], request["profile"])
    store_json(out / "measurements.json", data)
    write_summary(out / "measurements.json")
    remove_stage(phone, stage)
    print("完成。结果已保存:", out / "measurements.json", "和", out / "summary.csv")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--adb", default=os.environ.get("ADB", "adb"), help="adb 可执行文件路径")
    ap.add_argument("--serial", help="多设备时指定 ADB 序列号")
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("verify")
    sub.add_parser("doctor")
    fb = sub.add_parser("fetch-binaries", help="下载 honk-core arm64 与 shoes 静态 arm64 二进制")
    fb.add_argument("--out", default="inputs")
    fb.add_argument("--honk-tag", default=HONK_TAG)
    fb.add_argument("--shoes-tag", default=SHOES_TAG)
    for kind in ("smoke", "full"):
        a = sub.add_parser(kind)
        a.add_argument("--honk", default="inputs/honk-core", help="Android arm64 honk-core 路径")
        a.add_argument("--singbox", default="inputs/sing-box", help="Android arm64 sing-box (with_ebpf) 路径")
        a.add_argument("--shoes", default="inputs/shoes", help="静态 arm64 shoes 路径")
        a.add_argument("--suite", choices=["all", *LKEY], default="all")
        a.add_argument("--modes", help="逗号分隔模式列表 (base,honk_vless_tls,honk_ss_aead,honk_snell_v6,sb_vless_tls,sb_ss_aead,sb_snell_v6)")
        a.add_argument("--out", required=True, help="新建或空的本地结果目录")
    for k in ("collect", "recover", "clean"):
        a = sub.add_parser(k)
        a.add_argument("--out", required=True)
    a = sub.add_parser("summary"); a.add_argument("data")
    a = sub.add_parser("compare"); a.add_argument("a"); a.add_argument("b"); a.add_argument("--out", default="comparison.csv")
    a = ap.parse_args()

    if a.command == "verify":
        verify(); return
    if a.command == "fetch-binaries":
        fetch_binaries(a.out, a.honk_tag, a.shoes_tag); return
    if a.command == "summary":
        print(write_summary(a.data)); return
    if a.command == "compare":
        print(compare(a.a, a.b, a.out)); return

    ph = Phone(a.adb, a.serial)
    if a.command == "doctor":
        print(ph.doctor().strip()); return
    if a.command in ("smoke", "full"):
        verify()
        out = setup(a, ph)
        collect(ph, out)
        return
    out = Path(a.out).resolve()
    if a.command == "collect":
        collect(ph, out); return
    stage = remote_dir(read_json(out / "run-state.json")["stage"])
    if a.command == "recover":
        print(ph.shell("sh " + q(stage + "/session.sh") + " recover").strip())
    else:
        remove_stage(ph, stage)
        print("已清理本次设备临时目录。")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("电脑端已停止等待。设备任务会在结束后恢复，可用 collect --out 原目录继续取回结果。")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
