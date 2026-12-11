#!/system/bin/sh
# Staged by the host coordinator for honk vs sing-box (eBPF) + shoes benchmark.
set -eu
umask 077
base=$(cd "$(dirname "$0")" && pwd -P)
case "$base" in /data/local/tmp/honkbench.????????) ;; *) exit 45;; esac
test "$(id -u)" = 0
lock=/data/local/tmp/honk-shoes-bench.lock
name=$(basename "$base")
atp_svc=/data/adb/atp/atpd_service.sh
action=$1
die(){ echo "FAIL $1" >&2; exit 1; }

prepare_tools(){
    bb=$(command -v busybox 2>/dev/null || true)
    for f in "$bb" /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox; do
        if [ -n "$f" ] && [ -x "$f" ]; then bb=$f; break; fi
    done
    [ -n "$bb" ] && [ -x "$bb" ] || die BUSYBOX_MISSING
    PATH="$(dirname "$bb"):$PATH"; export PATH
}

release_lock(){
    [ "$(cat "$lock/run" 2>/dev/null || true)" = "$base" ] || return 1
    rm -f "$lock/run" && rmdir "$lock"
}

restore(){
    [ ! -e "/sys/fs/cgroup/$name" ] || rmdir "/sys/fs/cgroup/$name" 2>/dev/null || return 1
    if [ -f "$base/restart-atp" ]; then
        if [ -x "$atp_svc" ]; then
            sh "$atp_svc" start >"$base/restore-atp.log" 2>&1 || return 1
            ok=0
            for _ in $(seq 30); do
                if [ -n "$(pidof honk-core || true)" ] || [ -n "$(pidof sing-box || true)" ]; then ok=1; break; fi
                sleep 0.3
            done
            [ "$ok" = 1 ] || return 1
        fi
        rm -f "$base/restart-atp"
    fi
    echo DAILY_STATE_RESTORED
}

finish(){
    rc=$?
    trap - EXIT HUP INT TERM
    set +e
    if ! restore >> "$base/lifecycle.log" 2>&1; then
        rc=88; echo RESTORE_REVIEW >>"$base/lifecycle.log"
    else
        release_lock || rc=89
    fi
    printf '%s\n' "$rc" >"$base/done.tmp"; mv "$base/done.tmp" "$base/done"
    exit "$rc"
}

pause_daily_atp(){
    if [ -n "$(pidof honk-core || true)" ] || [ -n "$(pidof sing-box || true)" ]; then
        [ -x "$atp_svc" ] || die STOP_DAILY_PROXY_MANUALLY
        : >"$base/restart-atp"
        sh "$atp_svc" stop >"$base/stop-atp.log" 2>&1 || die ATP_STOP_FAILED
        sleep 0.5
        if [ -n "$(pidof honk-core || true)" ] || [ -n "$(pidof sing-box || true)" ]; then
            die DAILY_PROXY_STILL_RUNNING
        fi
    fi
}

start_suite(){
    suite=$1
    case "$suite" in
        main) testscript=matrix.sh; samples=400; bulkms=650; burstms=420;;
        udp)  testscript=dir.sh;    samples=4;   bulkms=60;  burstms=360;;
        *) die BAD_SUITE;;
    esac
    if [ "$(cat "$base/profile")" = smoke ]; then samples=12; bulkms=90; burstms=60; fi
    plan="$base/$suite.plan"
    export honk_bin sb_bin shoes_bin plan samples bulkms burstms
    echo "SUITE_START $suite"
    busybox timeout -k 15 2400 sh "$base/$testscript" >"$base/$suite.log" 2>&1 || { echo "FAIL_SUITE $suite"; return 1; }
    grep -qx RUN_COMPLETE "$base/$suite.log" || return 1
    echo "SUITE_DONE $suite"
}

prepare_tools
case "$action" in
launch)
    [ ! -f "$base/worker" ] && [ ! -f "$base/done" ] || die PREVIOUS_RUN_EXISTS
    mkdir "$lock" 2>/dev/null || die ANOTHER_RUN_OR_RECOVERY_PENDING
    if ! printf '%s\n' "$base" >"$lock/run"; then rmdir "$lock"; exit 1; fi
    busybox nohup sh "$base/session.sh" worker >"$base/lifecycle.log" 2>&1 </dev/null &
    echo ACCEPTED;;
worker)
    [ "$(cat "$lock/run")" = "$base" ] || die WRONG_STAGE
    echo "$$" >"$base/worker"
    trap finish EXIT
    trap 'exit 90' HUP INT TERM
    sh "$base/doctor.sh" >"$base/machine"
    pause_daily_atp
    honk_bin="$base/honk-core"
    sb_bin="$base/sing-box"
    shoes_bin="$base/shoes"
    if [ -f "$base/honk-device-path" ]; then honk_bin=$(cat "$base/honk-device-path"); fi
    if [ -f "$base/sb-device-path" ]; then sb_bin=$(cat "$base/sb-device-path"); fi
    [ -x "$shoes_bin" ] || die MISSING_SHOES
    "$shoes_bin" --version >"$base/shoes-version" 2>&1 || true
    sha256sum "$shoes_bin" | cut -d' ' -f1 >"$base/shoes-sha"
    if [ -x "$honk_bin" ]; then
        "$honk_bin" --version >"$base/honk-version" 2>&1 || true
        sha256sum "$honk_bin" | cut -d' ' -f1 >"$base/honk-sha"
    fi
    if [ -x "$sb_bin" ]; then
        "$sb_bin" version >"$base/sb-version" 2>&1 || true
        sha256sum "$sb_bin" | cut -d' ' -f1 >"$base/sb-sha"
    fi
    while IFS= read -r suite; do
        [ -z "$suite" ] || start_suite "$suite"
    done <"$base/suites"
    restore >>"$base/main.log" 2>/dev/null || true
    restore >>"$base/udp.log" 2>/dev/null || true
    ;;
recover)
    [ "$(cat "$lock/run" 2>/dev/null || true)" = "$base" ] || die NOT_LOCK_OWNER
    pid=$(cat "$base/worker" 2>/dev/null || true)
    if [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ] && tr '\000' '\n' <"/proc/$pid/cmdline" | grep -Fqx "$base/session.sh"; then
        die WORKER_STILL_RUNNING
    fi
    restore >>"$base/lifecycle.log" 2>&1 || die RESTORE_REVIEW
    release_lock || die LOCK_RELEASE_FAILED
    printf '90\n' >"$base/done"; echo RECOVERY_COMPLETE;;
*) die BAD_ACTION;;
esac
