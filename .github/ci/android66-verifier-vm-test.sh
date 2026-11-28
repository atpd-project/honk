#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
source "${CARGO_TARGET_DIR:?}/kernel-test-bins.env"
test -x "$HONK_CORE_TEST_BIN"
test "$(id -u)" -eq 0
test "$(uname -r)" = "${HONK_CI_EXPECTED_KERNEL:?}"
test -d "/lib/modules/$(uname -r)"

if ! mountpoint -q /sys/fs/bpf; then
  mount -t bpf bpf /sys/fs/bpf
fi
test "$(stat -f -c %T /sys/fs/bpf)" = bpf_fs

cd "$repo"
test_name=ebpf::real::tests::mandatory_helpers::mandatory_programs_call_no_probe_read_helper
require_exact_test() {
  local name=$1
  local listing
  listing=$("$HONK_CORE_TEST_BIN" "$name" --exact --ignored --list --format terse)
  test "$listing" = "$name: test"
}
if require_exact_test honk_android66_empty_selection_guard; then
  echo "empty test selection unexpectedly passed" >&2
  exit 1
fi
require_exact_test "$test_name"
"$HONK_CORE_TEST_BIN" "$test_name" --exact --ignored --test-threads=1
