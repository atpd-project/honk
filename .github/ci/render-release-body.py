#!/usr/bin/env python3
"""Render pure-English GitHub Release body from CHANGELOG.md and .github/ci/pins.env."""
from pathlib import Path
import re
import subprocess
import sys


def git_prev_tag(tag: str) -> str:
    try:
        return subprocess.check_output(
            ["git", "describe", "--tags", "--abbrev=0", "--match", "v*", f"{tag}^"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except subprocess.CalledProcessError:
        return ""


def main() -> None:
    if len(sys.argv) < 2 or len(sys.argv) > 3:
        sys.exit("usage: render-release-body.py <tag> [repo]")

    tag = sys.argv[1]
    repo = sys.argv[2] if len(sys.argv) == 3 else "atpd-project/honk"
    version = tag.removeprefix("v")

    changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")
    match = re.search(
        rf"^## \[{re.escape(version)}\] - ([^\n]+)\n(.*?)(?=^## \[|^\[Unreleased\]:|\Z)",
        changelog,
        re.M | re.S,
    )
    if not match:
        sys.exit(f"error: CHANGELOG.md has no release section for {tag}")

    release_date = match.group(1).strip()
    body = match.group(2).strip()
    if not body:
        sys.exit(f"error: CHANGELOG.md section for {tag} is empty")

    pins = Path(".github/ci/pins.env").read_text(encoding="utf-8")
    doona_match = re.search(r"^DOONA_VERSION=(\S+)$", pins, re.M)
    doona_line = (
        f"- Embedded Web UI: [doona {doona_match.group(1)}](https://github.com/Zakkaus/doona/releases/tag/v{doona_match.group(1)})\n"
        if doona_match
        else ""
    )

    stage = "Pre-release" if "-" in tag else "Release"
    prev = git_prev_tag(tag)
    compare_line = (
        f"**Full Changelog**: https://github.com/{repo}/compare/{prev}...{tag}"
        if prev
        else f"**Tag**: https://github.com/{repo}/releases/tag/{tag}"
    )

    output = f"""# honk {tag} ({stage} — {release_date})

## Release Artifacts

### Standalone Server (Linux, Static musl, `release-perf` LTO)
- **Debian / Ubuntu packages**: `honk-server-linux-x86_64.deb` (`amd64`), `honk-server-linux-aarch64.deb` (`arm64`)
  - Installs `/usr/bin/honk`, `/usr/bin/honk-tool`, `/usr/lib/systemd/system/honk-server.service`, and `/etc/honk/server.dae` (does not conflict with `honk-core`).
  - Quick install:
    ```bash
    sudo dpkg -i honk-server-linux-x86_64.deb
    sudo systemctl enable --now honk-server
    ```
- **Tarballs**: `honk-server-linux-x86_64-musl.tar.gz`, `honk-server-linux-aarch64-musl.tar.gz`

### Client & Gateway Builds
- **Linux eBPF Gateway (Static musl)**: `honk-linux-x86_64-musl.tar.gz`, `honk-linux-aarch64-musl.tar.gz`
- **Windows x86_64 (Embedded Wintun)**: `honk-windows-x86_64.zip`
- **Android ARM64 (eBPF)**: `honk-android-arm64.tar.gz`
{doona_line}- **Checksums**: Verify downloads with `sha256sum -c SHA256SUMS`.

---

{body}

---

{compare_line} | [Documentation](https://github.com/{repo}/blob/{tag}/doc/README.md)
"""
    print(output, end="")


if __name__ == "__main__":
    main()
