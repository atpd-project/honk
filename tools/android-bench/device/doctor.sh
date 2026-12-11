#!/system/bin/sh
# Read-only Android arm64 preflight for honk vs sing-box (eBPF) + shoes benchmark.
set -eu
m=$(getprop ro.product.model)
printf 'model=%s\n' "$m"
[ "$(id -u)" = 0 ] || { echo 'FAIL root_required'; exit 31; }
printf 'android=%s\nkernel=%s\n' "$(getprop ro.build.version.release)" "$(uname -r)"
printf 'cpu_online=%s\nclk_tck=%s\n' "$(cat /sys/devices/system/cpu/online)" "$(getconf CLK_TCK)"
bb=$(command -v busybox 2>/dev/null || true)
for b in "$bb" /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox; do
    if [ -n "$b" ] && [ -x "$b" ]; then bb=$b; break; fi
done
[ -n "$bb" ] && [ -x "$bb" ] || { echo 'FAIL busybox_missing'; exit 32; }
PATH="$(dirname "$bb"):$PATH"; export PATH
for f in unshare nsenter ip taskset sha256sum; do
    command -v "$f" >/dev/null || { echo "FAIL missing_$f"; exit 33; }
done
[ -d /sys/fs/cgroup ] && [ -r /sys/class/power_supply/battery/temp ]
for mask in 0c 10 20 40; do taskset "$mask" true || { echo "FAIL affinity_$mask"; exit 34; }; done
if [ -n "$(pidof honk-core || true)" ]; then echo 'daily_honk=running'; else echo 'daily_honk=inactive'; fi
if [ -n "$(pidof sing-box || true)" ]; then echo 'daily_singbox=running'; else echo 'daily_singbox=inactive'; fi
printf 'temperature_deci_c=%s\n' "$(cat /sys/class/power_supply/battery/temp)"
echo PREFLIGHT_OK
