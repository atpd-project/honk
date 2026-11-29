#!/usr/bin/env python3
"""Ablate Android target selection and package the old preflight separately."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


KERNEL = Path("crates/honk-core/src/ebpf/real/kernel.rs")
PREFLIGHT = Path("crates/honk-core/src/ebpf/real/preflight.rs")
DIST = Path("dist/honk-android-arm64")
TARBALL = Path("dist/honk-android-arm64.tar.gz")
BINARY = Path("target/aarch64-linux-android/release/honk-core")
OBJECT = Path("crates/honk-ebpf/target/bpfel-unknown-none/release/honk-ebpf")
MUTANT = Path("dist/honk-android-arm64-preflight-ablation")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def replace_once(source, before, after):
    assert source.count(before) == 1, f"ambiguous admission ablation: {before}"
    return source.replace(before, after)


def build():
    result = subprocess.run(
        ["bash", "ci/build-android.sh"], capture_output=True, text=True, timeout=1200
    )
    print(result.stdout, end="", flush=True)
    print(result.stderr, end="", flush=True)
    return result


def main():
    kernel_bytes = KERNEL.read_bytes()
    preflight_bytes = PREFLIGHT.read_bytes()
    normal_binary = digest(DIST / "honk-core")
    normal_tar = digest(TARBALL)
    assert digest(BINARY) == normal_binary, "normal package is not the just-built binary"
    assert not MUTANT.exists(), "refusing to overwrite an ablation package"
    assert not Path(str(MUTANT) + ".tar.gz").exists(), "refusing to overwrite an ablation archive"
    try:
        KERNEL.write_text(replace_once(
            kernel_bytes.decode(),
            'platform_floor(cfg!(target_os = "android"))',
            "platform_floor(false)",
        ))
        result = build()
        output = result.stdout + result.stderr
        assert result.returncode == 101, "wrong target selection did not fail compilation"
        assert "E0080" in output and "Android kernel floor must be 6.6" in output
        print("Confirmed Linux-only target selection fails the Android floor assertion", flush=True)
        KERNEL.write_bytes(kernel_bytes)

        PREFLIGHT.write_text(replace_once(
            preflight_bytes.decode(),
            '    super::kernel::require_supported().context("Android kernel admission")?;',
            '''    let version = super::kernel_version()
        .ok_or_else(|| anyhow::anyhow!("cannot determine Android kernel version"))?;
    anyhow::ensure!(
        version >= (6, 12, 0),
        "compiled routing currently requires Linux 6.12 or newer (running {}.{}.{})",
        version.0,
        version.1,
        version.2
    );''',
        ))
        assert build().returncode == 0, "preflight ablation did not build"
        assert digest(BINARY) != normal_binary, "preflight ablation reused the normal binary"
        MUTANT.mkdir()
        shutil.copy2(BINARY, MUTANT / "honk-core")
        provenance = {
            "purpose": "preflight-ablation-only-do-not-distribute-as-normal",
            "source_commit": os.environ["GITHUB_SHA"],
            "normal_binary_sha256": normal_binary,
            "normal_tar_sha256": normal_tar,
            "mutant_binary_sha256": digest(MUTANT / "honk-core"),
            "normal_preflight_sha256": hashlib.sha256(preflight_bytes).hexdigest(),
            "mutant_preflight_sha256": digest(PREFLIGHT),
            "embedded_object_sha256": digest(OBJECT),
            "target": "aarch64-linux-android",
            "ndk": os.environ["ANDROID_NDK_VERSION"],
            "api": os.environ["ANDROID_API_LEVEL"],
            "features": os.environ["HONK_ANDROID_FEATURES"],
        }
        (MUTANT / "PROVENANCE.json").write_text(json.dumps(provenance, indent=2) + "\n")
        (MUTANT / "SHA256SUMS").write_text(f"{provenance['mutant_binary_sha256']}  honk-core\n")
        subprocess.run([
            "tar", "-czf", str(MUTANT) + ".tar.gz", "-C", "dist", MUTANT.name
        ], check=True)
    finally:
        try:
            try:
                KERNEL.write_bytes(kernel_bytes)
            finally:
                PREFLIGHT.write_bytes(preflight_bytes)
        finally:
            try:
                assert KERNEL.read_bytes() == kernel_bytes and PREFLIGHT.read_bytes() == preflight_bytes
                assert build().returncode == 0, "normal source did not rebuild after ablations"
                assert digest(BINARY) == normal_binary, "normal target binary was not restored"
            finally:
                assert digest(DIST / "honk-core") == normal_binary, "normal binary was changed"
                assert digest(TARBALL) == normal_tar, "normal archive was changed"


if __name__ == "__main__":
    main()
