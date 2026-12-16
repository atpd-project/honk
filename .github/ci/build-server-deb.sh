#!/usr/bin/env bash
# Package static musl `honk` server + `honk-tool` into a Debian `.deb` archive.
# Usage: build-server-deb.sh <honk-bin> <honk-tool-bin> <arch: x86_64|aarch64> <out-deb> [version]
set -euo pipefail

honk_bin=${1:?usage: build-server-deb.sh <honk-bin> <honk-tool-bin> <x86_64|aarch64> <out-deb> [version]}
tool_bin=${2:?usage: build-server-deb.sh <honk-bin> <honk-tool-bin> <x86_64|aarch64> <out-deb> [version]}
arch=${3:?usage: build-server-deb.sh <honk-bin> <honk-tool-bin> <x86_64|aarch64> <out-deb> [version]}
out_deb=${4:?usage: build-server-deb.sh <honk-bin> <honk-tool-bin> <x86_64|aarch64> <out-deb> [version]}
raw_version=${5:-}

case "$arch" in
  x86_64) deb_arch=amd64 ;;
  aarch64) deb_arch=arm64 ;;
  *)
    echo "error: unsupported arch '$arch' (expected x86_64 or aarch64)" >&2
    exit 2
    ;;
esac

test -f "$honk_bin"
test -f "$tool_bin"

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd -- "$script_dir/../.." && pwd -P)

if [[ -z "$raw_version" ]]; then
  if [[ "${GITHUB_REF:-}" == refs/tags/v* ]]; then
    raw_version=${GITHUB_REF#refs/tags/v}
  elif exact_tag=$(git -C "$repo_root" describe --tags --exact-match --match 'v*' 2>/dev/null); then
    raw_version=${exact_tag#v}
  else
    pkg_ver=$(awk '/^\[workspace\.package\]/{s=1;next} /^\[/{s=0} s && $1=="version"{gsub(/[" ]/,"",$3); print $3; exit}' "$repo_root/Cargo.toml")
    short_sha=$(git -C "$repo_root" rev-parse --short HEAD 2>/dev/null || echo "dev")
    raw_version="${pkg_ver:-0.1.0}+git${short_sha}"
  fi
fi
raw_version=${raw_version#v}
# Debian policy sorts prereleases below final releases using `~`.
deb_version=${raw_version//-/\~}

stage=$(mktemp -d)
chmod 0755 "$stage"
trap 'rm -rf "$stage"' EXIT

mkdir -p \
  "$stage/DEBIAN" \
  "$stage/usr/bin" \
  "$stage/usr/lib/systemd/system" \
  "$stage/etc/honk-box" \
  "$stage/usr/share/doc/honk-box-server"

install -m 0755 "$honk_bin" "$stage/usr/bin/honk-box"
install -m 0755 "$tool_bin" "$stage/usr/bin/honk-tool"
install -m 0644 "$repo_root/install/honk-server.service" "$stage/usr/lib/systemd/system/honk-box-server.service"
install -m 0644 "$repo_root/config.min.json" "$stage/etc/honk-box/server.json"
install -m 0644 "$repo_root/README.md" "$stage/usr/share/doc/honk-box-server/README.md"
install -m 0644 "$repo_root/README.zh.md" "$stage/usr/share/doc/honk-box-server/README.zh.md"

cat > "$stage/usr/share/doc/honk-box-server/copyright" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: honk-box-server
Source: https://github.com/atpd-project/honk-box

Files: *
Copyright: 2026 glassyiris <honk@catmint.cc> and honk-box contributors
License: GPL-3.0-only
 On Debian systems, the full text of the GNU General Public License
 version 3 is in /usr/share/common-licenses/GPL-3.
EOF
chmod 0644 "$stage/usr/share/doc/honk-box-server/copyright"

installed_kb=$(du -sk "$stage" | awk '{print $1}')

cat > "$stage/DEBIAN/control" <<EOF
Package: honk-box-server
Version: ${deb_version}-1
Section: net
Priority: optional
Architecture: ${deb_arch}
Installed-Size: ${installed_kb}
Maintainer: atpd-project <https://github.com/atpd-project/honk-box>
Homepage: https://github.com/atpd-project/honk-box
Description: High-performance standalone honk-box proxy server
 Static musl userspace server binary (honk-box) and diagnostic toolbox (honk-tool)
 built with the release-perf profile for Linux amd64 and arm64 hosts.
EOF
chmod 0644 "$stage/DEBIAN/control"

cat > "$stage/DEBIAN/conffiles" <<'EOF'
/etc/honk-box/server.json
EOF
chmod 0644 "$stage/DEBIAN/conffiles"

cat > "$stage/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl try-restart honk-box-server.service || true
fi
EOF
chmod 0755 "$stage/DEBIAN/postinst"

cat > "$stage/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
case "$1" in
    upgrade|failed-upgrade|deconfigure) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
    systemctl --no-reload disable --now honk-box-server.service || true
fi
EOF
chmod 0755 "$stage/DEBIAN/prerm"

cat > "$stage/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
EOF
chmod 0755 "$stage/DEBIAN/postrm"

mkdir -p "$(dirname "$out_deb")"
dpkg-deb --build --root-owner-group "$stage" "$out_deb"
dpkg-deb --info "$out_deb"
dpkg-deb --contents "$out_deb"
