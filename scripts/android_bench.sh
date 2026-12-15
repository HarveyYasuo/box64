#!/bin/sh
# android_bench.sh — memory/time telemetry for Box64 guest loads.
#
# Usage (on device, e.g. via `adb shell` or an AndroidPC terminal, or on
# any Linux host with /proc):
#
#   ./android_bench.sh <path-to-box64> <guest-binary> [guest-args...]
#
# Environment:
#   SAMPLE_INTERVAL   seconds between /proc samples (default: 1)
#   BOX64_EXTRA_ENV   extra env passed to box64, e.g.
#                     BOX64_DYNAREC_BIGBLOCK=0 BOX64_DYNAREC_STRONGMEM=0
#
# The guest is run twice, with BOX64_DYNAREC=1 (ARM64 dynarec) and
# BOX64_DYNAREC=0 (interpreter). For each run it samples VmRSS, RssAnon
# and RssFile from /proc/<pid>/status while the process lives and
# reports the maxima plus wall time and exit code.
#
# Examples:
#   ./android_bench.sh ./box64 /data/local/tmp/stress_mmap
#   ./android_bench.sh /data/data/com.termux/files/usr/bin/box64 ~/game.exe

set -u

BOX64_BIN=${1:?usage: android_bench.sh <box64> <guest> [args...]}
GUEST_BIN=${2:?usage: android_bench.sh <box64> <guest> [args...]}
shift 2
INTERVAL=${SAMPLE_INTERVAL:-1}

sample_field() {
    # $1 = pid, $2 = field name (VmRSS|RssAnon|RssFile) -> value in KiB or 0
    awk -v f="$2" '$1 ~ f":" {print $2; found=1; exit} END {if (!found) print 0}' \
        "/proc/$1/status" 2>/dev/null
}

run_mode() {
    mode=$1
    max_rss=0
    max_anon=0
    max_file=0
    start=$(date +%s)

    # shellcheck disable=SC2086
    env BOX64_DYNAREC="$mode" ${BOX64_EXTRA_ENV:-} "$BOX64_BIN" "$GUEST_BIN" "$@" &
    pid=$!

    while kill -0 "$pid" 2>/dev/null; do
        rss=$(sample_field "$pid" VmRSS)
        anon=$(sample_field "$pid" RssAnon)
        file=$(sample_field "$pid" RssFile)
        case "$rss" in ''|*[!0-9]*) rss=0 ;; esac
        case "$anon" in ''|*[!0-9]*) anon=0 ;; esac
        case "$file" in ''|*[!0-9]*) file=0 ;; esac
        [ "$rss" -gt "$max_rss" ] && max_rss=$rss
        [ "$anon" -gt "$max_anon" ] && max_anon=$anon
        [ "$file" -gt "$max_file" ] && max_file=$file
        sleep "$INTERVAL"
    done
    wait "$pid"
    rc=$?
    end=$(date +%s)
    wall=$((end - start))

    printf 'BOX64_DYNAREC=%s  wall=%ss  rc=%s  VmRSS_max=%s KiB  RssAnon_max=%s KiB  RssFile_max=%s KiB\n' \
        "$mode" "$wall" "$rc" "$max_rss" "$max_anon" "$max_file"
    # Values returned via globals for the summary (last write in subshell-safe way):
    eval "RSS_$mode=$max_rss"
    eval "ANON_$mode=$max_anon"
    eval "FILE_$mode=$max_file"
    eval "WALL_$mode=$wall"
}

printf 'box64=%s guest=%s args=%s sample=%ss\n' "$BOX64_BIN" "$GUEST_BIN" "$*" "$INTERVAL"

run_mode 1 "$@"
run_mode 0 "$@"

printf '\nsummary (dynarec=1 minus dynarec=0):\n'
printf '  VmRSS_max delta:  %+d KiB\n' "$((RSS_1 - RSS_0))"
printf '  RssAnon delta:    %+d KiB\n' "$((ANON_1 - ANON_0))"
printf '  RssFile delta:    %+d KiB\n' "$((FILE_1 - FILE_0))"
printf '  wall delta:       %+d s\n' "$((WALL_1 - WALL_0))"
