#!/usr/bin/env python3
"""Build static Linux/arm64 probes (measure, measure2) from source."""
import os, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
BIN = ROOT / "bin"
BIN.mkdir(exist_ok=True)

env = {**os.environ, "GOOS": "linux", "GOARCH": "arm64", "CGO_ENABLED": "0"}
TARGETS = {
    "measure": ["measure.go", "extended.go"],
    "measure2": ["measure2.go", "extended.go", "directional.go"],
}
for out, files in TARGETS.items():
    subprocess.run(
        ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", str(BIN / out), *files],
        cwd=SRC, env=env, check=True,
    )
    print(f"Built {BIN / out}")
