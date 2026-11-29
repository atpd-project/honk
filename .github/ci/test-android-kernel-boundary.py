#!/usr/bin/env python3
"""Verify platform boundaries and independently remove the Android floor hunk."""

from pathlib import Path
import subprocess


SOURCE = Path("crates/honk-core/src/ebpf/real/kernel.rs")
COMMON = ["cargo", "test", "--locked", "-p", "honk-core", "--lib", "--features", "ebpf,native-api"]
TEST = "ebpf::real::kernel::tests::android_floor_accepts_66_and_rejects_65"
TESTS = {
    TEST,
    "ebpf::real::kernel::tests::linux_floor_keeps_its_inclusive_612_boundary",
    "ebpf::real::kernel::tests::lower_floor_requires_the_exact_android66_guest",
    "ebpf::real::kernel::tests::production_floor_matches_the_target",
}


def run(arguments):
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=900)
    print(result.stdout, end="", flush=True)
    print(result.stderr, end="", flush=True)
    return result


def check_suite():
    listing = run(COMMON + ["ebpf::real::kernel::tests", "--", "--list", "--format", "terse"])
    assert listing.returncode == 0
    names = [line.removesuffix(": test") for line in listing.stdout.splitlines() if line.endswith(": test")]
    assert len(names) == len(TESTS) and set(names) == TESTS, "missing or ambiguous kernel boundary tests"
    result = run(COMMON + ["ebpf::real::kernel::tests", "--", "--test-threads=1"])
    assert result.returncode == 0 and "test result: ok. 4 passed; 0 failed;" in result.stdout


def main():
    original = SOURCE.read_bytes()
    source = original.decode()
    before = "if is_android { (6, 6, 0) }"
    assert source.count(before) == 1, "ambiguous Android kernel floor"
    check_suite()
    try:
        SOURCE.write_text(source.replace(before, "if is_android { (6, 12, 0) }"))
        result = run(COMMON + [TEST, "--", "--exact"])
        output = result.stdout + result.stderr
        assert result.returncode == 101
        assert "test result: FAILED. 0 passed; 1 failed;" in output
        assert "Android must admit 6.6.0" in output
        print("Confirmed the old Android kernel boundary fails the regression", flush=True)
    finally:
        SOURCE.write_bytes(original)
        check_suite()


if __name__ == "__main__":
    main()
