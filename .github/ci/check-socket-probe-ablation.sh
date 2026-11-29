#!/usr/bin/env bash
# Run only inside the already validated disposable 6.6 guest.
set -euo pipefail
binary=${1:?ablation executable required}
test_name=${2:?exact ignored test required}
log=${3:?output log required}
kind=${4:-probe}
[[ "$binary" = /* ]] && test -x "$binary"
listing=$("$binary" "$test_name" --exact --ignored --list --format terse)
test "$listing" = "$test_name: test"
if "$binary" "$test_name" --exact --ignored --test-threads=1 >"$log" 2>&1; then
  status=0
else
  status=$?
fi
cat "$log"
test "$status" -eq 101
grep -Fq 'test result: FAILED. 0 passed; 1 failed;' "$log"
case "$kind" in
  probe)
    grep -Fq 'ownership probe must not require an external route' "$log"
    grep -Fq 'Network is unreachable' "$log"
    grep -Fq 'os error 101' "$log"
    ;;
  cgroup-links)
    grep -Fq 'attaching required TCP child proof' "$log"
    grep -Fq 'bpf_link_create' "$log"
    grep -Fq 'Invalid argument' "$log"
    grep -Fq 'os error 22' "$log"
    ;;
  *) exit 2 ;;
esac
echo "Confirmed the $kind startup ablation fails for its intended cause"
