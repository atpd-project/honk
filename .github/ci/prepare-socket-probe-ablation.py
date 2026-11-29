#!/usr/bin/env python3
"""Compile independent Android startup mutants for guest-only checks."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess


SPECS = {
    "probe": (
        Path("crates/honk-core/src/ebpf/real/socket_registration.rs"),
        Path("target/android-socket-probe-ablation"),
        '"127.0.0.1:9"', '"1.1.1.1:53"',
    ),
    "cgroup-links": (
        Path("crates/honk-core/src/ebpf/real/tcp_binding.rs"),
        Path("target/android-cgroup-link-ablation"),
        "program.attach(cgroup, CgroupAttachMode::Single)",
        "program.attach(cgroup, CgroupAttachMode::AllowMultiple)",
    ),
}


def main(kind):
    source_path, output, before, after = SPECS[kind]
    original = source_path.read_bytes()
    assert not output.exists(), "refusing to overwrite the startup ablation"
    source = original.decode()
    assert source.count(before) == 1, "ambiguous startup ablation anchor"
    try:
        source_path.write_text(source.replace(before, after))
        result = subprocess.run([
            "cargo", "test", "--locked", "-p", "honk-core", "--features",
            "ebpf,native-api", "--lib", "--no-run", "--message-format=json",
        ], capture_output=True, text=True, timeout=1200)
        print(result.stderr, end="", flush=True)
        assert result.returncode == 0, "ownership probe ablation did not compile"
        artifacts = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        executables = {
            item["executable"] for item in artifacts
            if item.get("reason") == "compiler-artifact"
            and item.get("target", {}).get("name") == "honk_core"
            and item.get("target", {}).get("kind") == ["lib"]
            and item.get("profile", {}).get("test") is True
            and item.get("executable") is not None
        }
        assert len(executables) == 1, "missing or ambiguous probe test executable"
        executable = Path(executables.pop())
        assert executable.is_absolute() and executable.is_file()
        assert os.access(executable, os.X_OK), "probe test executable is not executable"
        shutil.copy2(executable, output)
        assert output.read_bytes() == executable.read_bytes() and os.access(output, os.X_OK)
    finally:
        source_path.write_bytes(original)
        assert source_path.read_bytes() == original, "startup ablation source was not restored"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=SPECS)
    main(parser.parse_args().kind)
