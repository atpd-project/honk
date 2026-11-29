#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo"
source .github/ci/pins.env

bash .github/ci/prepare-kernel-test-bins.sh

kernel_dir="${RUNNER_TEMP:?}/kernel-android66-verifier"
log_dir="${GITHUB_WORKSPACE:?}/target/vm-tests/android66-full"
mkdir -p "$kernel_dir" "$log_dir"

if ! test -f "$kernel_dir/$KERNEL_ANDROID66_VERIFIER_IMAGE"; then
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 \
    -o "$kernel_dir/$KERNEL_ANDROID66_VERIFIER_IMAGE" \
    "$KERNEL_ANDROID66_VERIFIER_BASE/$KERNEL_ANDROID66_VERIFIER_IMAGE"
fi
if ! test -f "$kernel_dir/$KERNEL_ANDROID66_VERIFIER_MODULES"; then
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 \
    -o "$kernel_dir/$KERNEL_ANDROID66_VERIFIER_MODULES" \
    "$KERNEL_ANDROID66_VERIFIER_BASE/$KERNEL_ANDROID66_VERIFIER_MODULES"
fi
echo "$KERNEL_ANDROID66_VERIFIER_IMAGE_SHA256  $kernel_dir/$KERNEL_ANDROID66_VERIFIER_IMAGE" | sha256sum -c -
echo "$KERNEL_ANDROID66_VERIFIER_MODULES_SHA256  $kernel_dir/$KERNEL_ANDROID66_VERIFIER_MODULES" | sha256sum -c -
dpkg-deb --extract "$kernel_dir/$KERNEL_ANDROID66_VERIFIER_IMAGE" "$kernel_dir/root"
dpkg-deb --extract "$kernel_dir/$KERNEL_ANDROID66_VERIFIER_MODULES" "$kernel_dir/root"

kvm_args=()
if test "${HONK_CI_VNG_DISABLE_KVM:-0}" = 1; then
  kvm_args+=(--disable-kvm)
fi
: > "$log_dir/summary.md"
status=0
vng -r "$kernel_dir/root/boot/vmlinuz-$KERNEL_ANDROID66_VERIFIER_RELEASE" \
  "${kvm_args[@]}" \
  --force-9p \
  --verbose \
  --user root \
  --rwdir "$GITHUB_WORKSPACE" \
  --cpus 2 \
  --memory 4G \
  -- \
  env \
    GITHUB_WORKSPACE="$GITHUB_WORKSPACE" \
    GITHUB_STEP_SUMMARY="$log_dir/summary.md" \
    CARGO_TARGET_DIR="$GITHUB_WORKSPACE/target" \
    RUST_BACKTRACE=1 \
    HONK_CI_VM_LANE=android66-full \
    HONK_CI_SOCKET_PROBE_ABLATION_BIN="${HONK_CI_SOCKET_PROBE_ABLATION_BIN:-}" \
    HONK_CI_CGROUP_LINK_ABLATION_BIN="${HONK_CI_CGROUP_LINK_ABLATION_BIN:-}" \
    HONK_CI_EXPECTED_KERNEL="$KERNEL_ANDROID66_VERIFIER_RELEASE" \
    HONK_ROUTING_TEST_OBJECT="$GITHUB_WORKSPACE/target/honk-ebpf-routing-test/bpfel-unknown-none/release/honk-ebpf" \
    bash "$GITHUB_WORKSPACE/.github/ci/ebpf-vm-tests.sh" \
    2>&1 | tee "$log_dir/test.log" || status=${PIPESTATUS[0]}
printf 'Android verifier guest uname: %s\n' "$KERNEL_ANDROID66_VERIFIER_RELEASE" \
  >> "${GITHUB_STEP_SUMMARY:?}"
exit "$status"
