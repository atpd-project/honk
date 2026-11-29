#!/usr/bin/env python3
"""Compile the old ownership probe for a guest-only regression check."""

import json
import os
from pathlib import Path
import shutil
import subprocess


SOURCE = Path("crates/honk-core/src/ebpf/real/socket_registration.rs")
OUTPUT = Path("target/android-socket-probe-ablation")


def main():
    original = SOURCE.read_bytes()
    assert not OUTPUT.exists(), "refusing to overwrite the probe ablation"
    source = original.decode()
    assert source.count('"127.0.0.1:9"') == 1, "ambiguous ownership probe destination"
    try:
        SOURCE.write_text(source.replace('"127.0.0.1:9"', '"1.1.1.1:53"'))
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
        shutil.copy2(executable, OUTPUT)
        assert OUTPUT.read_bytes() == executable.read_bytes() and os.access(OUTPUT, os.X_OK)
    finally:
        SOURCE.write_bytes(original)
        assert SOURCE.read_bytes() == original, "ownership probe source was not restored"


if __name__ == "__main__":
    main()
