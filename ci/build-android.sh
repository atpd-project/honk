#!/usr/bin/env bash
# Build honk-core for rooted Android with the Android NDK.
#
# Required environment:
#   ANDROID_NDK_HOME  Android NDK r29 root
# Optional environment:
#   ANDROID_API_LEVEL Android API level (default: 29)
#   HONK_ANDROID_FEATURES exact Cargo feature list
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd -P)
target=aarch64-linux-android
api_level=${ANDROID_API_LEVEL:-29}
features=${HONK_ANDROID_FEATURES:-ebpf,rprx,clash-api,native-api,tailscale}

: "${ANDROID_NDK_HOME:?ANDROID_NDK_HOME must point to Android NDK r29}"
toolchain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
cc="$toolchain/${target}${api_level}-clang"
cxx="$toolchain/${target}${api_level}-clang++"
ar="$toolchain/llvm-ar"
ranlib="$toolchain/llvm-ranlib"
strip="$toolchain/llvm-strip"
readelf="$toolchain/llvm-readelf"
host_readelf=${READELF:-readelf}

for tool in "$cc" "$cxx" "$ar" "$ranlib" "$strip" "$readelf"; do
  [[ -x "$tool" ]] || { echo "error: missing NDK tool $tool" >&2; exit 1; }
done
command -v "$host_readelf" >/dev/null || {
  echo "error: missing host readelf for eBPF verification" >&2
  exit 1
}

ebpf="$repo_root/crates/honk-ebpf/target/bpfel-unknown-none/release/honk-ebpf"
ebpf_toolchain="${ebpf}.toolchain"
expected_ebpf=$(sed -n 's/^channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
  "$repo_root/crates/honk-ebpf/rust-toolchain.toml")
[[ -f "$ebpf" ]] || { echo "error: missing same-revision eBPF object $ebpf" >&2; exit 1; }
[[ -f "$ebpf_toolchain" ]] || { echo "error: missing $ebpf_toolchain" >&2; exit 1; }
if ! "$host_readelf" -S "$ebpf" | grep -q '\.BTF'; then
  echo "error: same-revision eBPF object has no .BTF section" >&2
  exit 1
fi
if ! cmp -s "$ebpf_toolchain" <(printf '%s' "$expected_ebpf"); then
  echo "error: eBPF object toolchain does not match $expected_ebpf" >&2
  exit 1
fi

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$cc"
export CC_aarch64_linux_android="$cc"
export CXX_aarch64_linux_android="$cxx"
export AR_aarch64_linux_android="$ar"
export RANLIB_aarch64_linux_android="$ranlib"
export STRIP_aarch64_linux_android="$strip"
export CMAKE_TOOLCHAIN_FILE_aarch64_linux_android="$repo_root/ci/android-ndk-toolchain.cmake"
# rustc drives clang directly, so name both archives from the NDK's static libc++ linker script.
export BORING_BSSL_RUST_CPPLIB=c++_static
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-lc++abi -C link-arg=-Wl,--icf=all"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}

cd "$repo_root"
if [[ "${HONK_ANDROID_CLIPPY_ONLY:-0}" == "1" ]]; then
  cargo clippy --locked -p honk-core --lib \
    --no-default-features \
    --features "$features" \
    --target "$target" \
    -- -D warnings
  cargo clippy --locked -p honk-box --bin honk-box \
    --no-default-features \
    --features "core,$features" \
    --target "$target" \
    -- -D warnings
  cargo clippy --locked \
    -p honk-platform -p honk-router -p honk-netstack -p honk-tun \
    --lib \
    --target "$target" \
    -- -D warnings
  exit 0
fi

cargo build --locked --release -p honk-box --bin honk-box \
  --no-default-features \
  --features "core,$features" \
  --target "$target"

if [[ "${HONK_ANDROID_SKIP_CLIPPY:-0}" != "1" ]] && { command -v cargo-clippy >/dev/null 2>&1 || cargo clippy --version >/dev/null 2>&1; }; then
  cargo clippy --locked -p honk-box --bin honk-box \
    --no-default-features \
    --features "core,$features" \
    --target "$target" \
    -- -D warnings
fi

binary="$repo_root/target/$target/release/honk-box"
[[ -x "$binary" ]] || { echo "error: missing Android binary $binary" >&2; exit 1; }

header=$("$readelf" -h "$binary")
grep -q 'Machine:.*AArch64' <<<"$header"
program_headers=$("$readelf" -l "$binary")
grep -q '/system/bin/linker64' <<<"$program_headers"
dynamic=$("$readelf" -d "$binary")
if grep -Eq 'ld-linux|GLIBC|libstdc\+\+\.so|libgcc_s\.so|libc\+\+_shared\.so' <<<"$dynamic"; then
  echo "error: Android binary has a host or shared C++ runtime dependency" >&2
  printf '%s\n' "$dynamic" >&2
  exit 1
fi

printf 'built %s with features %s\n' "$binary" "$features"
"$readelf" -d "$binary" | grep NEEDED || true
