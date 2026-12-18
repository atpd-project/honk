#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
source "${CARGO_TARGET_DIR:?}/kernel-test-bins.env"
test -x "$HONK_EBPF_RUNTIME_TEST_BIN"
test "$(id -u)" -eq 0
test "$(uname -r)" = "${HONK_CI_EXPECTED_KERNEL:?}"
test -d "/lib/modules/$(uname -r)"

if ! mountpoint -q /sys/fs/bpf; then
  mount -t bpf bpf /sys/fs/bpf
fi
test "$(stat -f -c %T /sys/fs/bpf)" = bpf_fs

cd "$repo"
test_name=ebpf::real::android61_map_tests::typed_routing_descriptor_preserves_committed_root_on_rejection
test "$($HONK_EBPF_RUNTIME_TEST_BIN "$test_name" --exact --ignored --list --format terse)" = "$test_name: test"
"$HONK_EBPF_RUNTIME_TEST_BIN" "$test_name" --exact --ignored --test-threads=1
