#!/usr/bin/env python3
"""Zero-dependency architecture limits gate for honk-box.

Enforces:
- honk-core production LOC <= 55,000 (soft warning above 50,000)
- honk-core/Cargo.toml contains no forbidden HTTP/UI/eBPF dependencies
- Reports any production .rs file > 1,500 lines (hard fail only with --strict-files)
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CRATES = ROOT / "crates"

HONK_CORE_SOFT = 50_000
HONK_CORE_HARD = 55_000
FILE_LIMIT = 1_500
FORBIDDEN_CORE_DEPS = {
    "axum",
    "tower",
    "tower-http",
    "subtle",
    "hmac",
    "serde_path_to_error",
    "flate2",
    "brotli",
    "zip",
    "jsonschema",
    "aya",
    "aya-obj",
    "aya-log",
}


def prod_lines(text: str) -> int:
    m = re.search(r"(?m)^#\[cfg\(test\)\]", text)
    return len((text[: m.start()] if m else text).splitlines())


def check_core_deps() -> list[str]:
    toml = (CRATES / "honk-core" / "Cargo.toml").read_text(encoding="utf-8")
    in_deps = False
    errors: list[str] = []
    for raw in toml.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("["):
            in_deps = line == "[dependencies]" or line.startswith("[target.") and line.endswith(".dependencies]")
            continue
        if not in_deps or "=" not in line:
            continue
        dep = line.split("=", 1)[0].strip()
        if dep in FORBIDDEN_CORE_DEPS:
            errors.append(f"forbidden dependency in honk-core/Cargo.toml: {dep}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--strict-files", action="store_true", help="Fail if any prod .rs file > 1500 lines")
    args = parser.parse_args()

    core_prod = 0
    big_files: list[tuple[int, str]] = []

    for cargo in sorted(CRATES.rglob("Cargo.toml")):
        cdir = cargo.parent
        src = cdir / "src"
        if not src.is_dir():
            continue
        cname = str(cdir.relative_to(CRATES))
        for f in src.rglob("*.rs"):
            if "tests" in f.parts or f.name.endswith("_tests.rs") or f.name == "tests.rs":
                continue
            n = prod_lines(f.read_text(encoding="utf-8", errors="ignore"))
            if cname == "honk-core":
                core_prod += n
            if n > FILE_LIMIT:
                big_files.append((n, str(f.relative_to(CRATES))))

    errors = check_core_deps()
    print(f"honk-core prod LOC: {core_prod} (soft={HONK_CORE_SOFT}, hard={HONK_CORE_HARD})")
    if core_prod > HONK_CORE_HARD:
        errors.append(f"honk-core prod LOC {core_prod} exceeds hard cap {HONK_CORE_HARD}")
    elif core_prod > HONK_CORE_SOFT:
        print(f"WARN: honk-core prod LOC {core_prod} exceeds soft cap {HONK_CORE_SOFT}")

    if big_files:
        print(f"Files > {FILE_LIMIT} prod LOC ({len(big_files)}):")
        for n, rel in sorted(big_files, reverse=True):
            print(f"  {n:5d}  {rel}")
        if args.strict_files:
            errors.append(f"{len(big_files)} production files exceed {FILE_LIMIT} lines")
    else:
        print(f"OK: 0 production files exceed {FILE_LIMIT} lines")

    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print("OK: architecture limits passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
