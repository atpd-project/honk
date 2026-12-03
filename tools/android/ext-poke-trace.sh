#!/system/bin/sh
# Trace which step of bpf_arch_text_poke fails with -EFAULT during an EXT/fentry attach.
# Usage (root): sh tools/android/ext-poke-trace.sh <reproducer command...>
#   e.g. sh ext-poke-trace.sh /data/local/tmp/test_bpf_ext
# Leaves no probes behind; restores kptr_restrict.
set -u
[ "$#" -ge 1 ] || { echo "usage: $0 <command...>"; exit 2; }

T=/sys/kernel/tracing
[ -d "$T/events" ] || T=/sys/kernel/debug/tracing
[ -d "$T/events" ] || { mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null; T=/sys/kernel/tracing; }
[ -w "$T/kprobe_events" ] || { echo "no writable kprobe_events under $T"; exit 2; }

old_kptr=$(cat /proc/sys/kernel/kptr_restrict)
cleanup() {
  echo 0 > "$T/tracing_on"
  echo 0 > "$T/events/honk/enable" 2>/dev/null
  echo > "$T/set_event_pid"
  echo > "$T/kprobe_events" 2>/dev/null
  echo "$old_kptr" > /proc/sys/kernel/kptr_restrict
}
trap cleanup EXIT INT TERM

echo "== symbols"
for s in bpf_arch_text_poke copy_from_kernel_nofault copy_to_kernel_nofault __do_kernel_fault fixup_exception; do
  if grep -q " $s\$" /proc/kallsyms; then echo "  $s present"; else echo "  $s ABSENT (inlined or not built)"; fi
done

echo 0 > "$T/tracing_on"
echo > "$T/trace"
echo > "$T/kprobe_events"
add() { echo "$1" >> "$T/kprobe_events" 2>/dev/null && echo "  ok   $1" || echo "  FAIL $1"; }
echo "== probes"
add 'p:honk/poke bpf_arch_text_poke ip=$arg1:x64 type=$arg2:u32 old=$arg3:x64 new=$arg4:x64'
add 'r:honk/poke_ret bpf_arch_text_poke ret=$retval:s32'
add 'p:honk/rd copy_from_kernel_nofault dst=$arg1:x64 src=$arg2:x64 size=$arg3:u64'
add 'r:honk/rd_ret copy_from_kernel_nofault ret=$retval:s64'
add 'p:honk/wr copy_to_kernel_nofault dst=$arg1:x64 src=$arg2:x64 size=$arg3:u64 insn=+0($arg2):x32'
add 'r:honk/wr_ret copy_to_kernel_nofault ret=$retval:s64'
# arm64 pt_regs: regs[31], sp, pc -> pc at byte 256.
add 'p:honk/fixup fixup_exception pc=+256($arg1):x64'
add 'p:honk/kfault __do_kernel_fault addr=$arg1:x64 esr=$arg2:x64'

echo 0 > /proc/sys/kernel/kptr_restrict
echo 1 > "$T/options/event-fork"
echo $$ > "$T/set_event_pid"
echo 1 > "$T/events/honk/enable"
echo 1 > "$T/tracing_on"

echo "== running: $*"
"$@"
echo "== exit status $?"
echo 0 > "$T/tracing_on"

echo "== trace"
grep -v '^#' "$T/trace"

echo "== JIT/fixmap context"
grep -E ' (bpf_prog_[0-9a-f]+_|__bpf_trampoline|dummy_tramp)' /proc/kallsyms | head -20
grep -E 'Protected KVM|Protected nVHE|pkvm|s2mpu' /proc/cmdline /dev/null 2>/dev/null
dmesg | grep -iE 'pkvm|stage-2|s2mpu|text_poke|Ignoring spurious' | tail -20
