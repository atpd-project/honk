#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo"
mkdir -p "${GITHUB_WORKSPACE:?}/target"

{
  cargo test -p honk-core --features ebpf,native-api --lib --test ebpf_datapath_test --no-run --message-format=json-render-diagnostics || exit $?
  cargo test -p honk-ebpf-runtime --features ebpf,native-api --lib --no-run --message-format=json-render-diagnostics || exit $?
  cargo test -p honk-nfqueue --lib --no-run --message-format=json-render-diagnostics || exit $?
  cargo test -p honk-outbound --lib --no-run --message-format=json-render-diagnostics || exit $?
} | jq -sr '
  def executable($name):
    [.[] | select(.reason == "compiler-artifact" and .target.name == $name and .executable != null) | .executable]
    | unique | if length == 1 then .[0] else error("missing or ambiguous test executable: " + $name) end;
  "HONK_CORE_TEST_BIN=" + (executable("honk_core") | @sh),
  "HONK_DATAPATH_TEST_BIN=" + (executable("ebpf_datapath_test") | @sh),
  "HONK_EBPF_RUNTIME_TEST_BIN=" + (executable("honk_ebpf_runtime") | @sh),
  "HONK_NFQUEUE_TEST_BIN=" + (executable("honk_nfqueue") | @sh),
  "HONK_OUTBOUND_TEST_BIN=" + (executable("honk_outbound") | @sh)
' > "$GITHUB_WORKSPACE/target/kernel-test-bins.env"
