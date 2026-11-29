#!/usr/bin/env python3
"""Check the Android-target NFQUEUE default and its old-default ablation."""

from pathlib import Path
import subprocess


SOURCE = Path("crates/honk-config/src/config.rs")


def main():
    original = SOURCE.read_bytes()
    source = original.decode()
    before = 'const fn default_nfqueue_enable() -> bool {\n    !cfg!(target_os = "android")\n}'
    assert source.count(before) == 1, "ambiguous Android NFQUEUE default"
    try:
        SOURCE.write_text(source.replace(before, "const fn default_nfqueue_enable() -> bool {\n    true\n}"))
        result = subprocess.run(
            ["bash", "ci/build-android.sh"], capture_output=True, text=True, timeout=900
        )
        print(result.stdout, end="", flush=True)
        print(result.stderr, end="", flush=True)
        output = result.stdout + result.stderr
        assert result.returncode == 101, "old Android default did not fail compilation"
        assert "E0080" in output and "Android NFQUEUE must default to disabled" in output
        print("Confirmed old Android NFQUEUE default fails its target assertion", flush=True)
    finally:
        SOURCE.write_bytes(original)
    subprocess.run(["bash", "ci/build-android.sh"], check=True, timeout=900)


if __name__ == "__main__":
    main()
