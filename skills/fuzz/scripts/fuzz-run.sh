#!/usr/bin/env bash
# Run one time-boxed fuzz campaign with plateau early-stop.
#
# usage: fuzz-run.sh <audit-dir> <surface> [--minutes N]
#
# The command comes from the campaign's meta.json ("harness" field).
#   - libfuzzer/atheris: -max_total_time/-verbosity/-rss_limit_mb are appended
#     automatically; runs from the campaign dir so crash files land there.
#     A non-empty dict.txt adds -dict=dict.txt; a campaign --target adds
#     -focus_function=<target> (libFuzzer only).
#   - afl: put the full `afl-fuzz -i corpus/ -o out/ -m none -- ./bin @@` in meta.
# Early-stop: no new coverage for 300 s (libFuzzer cov: value, AFL++
# fuzzer_stats `last_find`, honggfuzz corpus mtime). Go/hypothesis/fastcheck
# rely on their own time limits in the command.
#
# Output: logs/run-<ts>.log; stats + stop_reason written back to meta.json.
# Crash artifacts are moved into crashes/. Exit: 0 clean, 77 crash, 70 timeout.
set -euo pipefail

minutes=30
pos=()
while (($#)); do
  case "$1" in
    --minutes) minutes="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} == 2)) || { echo "usage: fuzz-run.sh <audit-dir> <surface> [--minutes N]" >&2; exit 2; }
audit="$(cd "${pos[0]%/}" 2>/dev/null && pwd)" || { echo "no such dir: ${pos[0]}" >&2; exit 1; }
surface="${pos[1]}"
cam="$audit/fuzz/$surface"
meta="$cam/meta.json"
[[ -f "$meta" ]] || { echo "no campaign: run campaign.sh first" >&2; exit 1; }
cam="$(cd "$cam" && pwd)"   # absolute: the run subshell cds into $cam
mkdir -p "$cam/logs" "$cam/crashes"

engine=$(jq -r .engine "$meta")
harness=$(jq -r .harness "$meta")
[[ -n "$harness" && "$harness" != "null" ]] || { echo "meta.json has no harness command" >&2; exit 1; }

need llvm-symbolizer   # symbolized sanitizer reports in the log
export ASAN_SYMBOLIZER_PATH="$(command -v llvm-symbolizer)"

ts=$(date -u +%Y%m%dT%H%M%SZ)
log="$cam/logs/run-$ts.log"
budget=$((minutes * 60))

cmd=($harness)   # word-splitting intended: it's a recorded command line
case "$engine" in
  libfuzzer|atheris)
    cmd+=(-max_total_time="$budget" -verbosity=1 -rss_limit_mb=2048 -detect_leaks=0)
    [[ -s "$cam/dict.txt" && "$harness" != *-dict=* ]] && cmd+=(-dict=dict.txt)
    focus=$(jq -r '.target.name // empty' "$meta")
    [[ "$engine" == libfuzzer && -n "$focus" && "$harness" != *-focus_function=* ]] && cmd+=(-focus_function="$focus")
    ;;
esac

echo "[fuzz-run] $surface engine=$engine budget=${minutes}m cmd: ${cmd[*]}" >&2
# setsid: fuzzer becomes its own session/pgid, so we can kill the whole tree.
( cd "$cam" && exec setsid env \
    ASAN_OPTIONS=abort_on_error=1:print_stacktrace=1:detect_leaks=0:halt_on_error=0:symbolize=1 \
    timeout -k 10 $((budget + 120)) "${cmd[@]}" > "$log" 2>&1 ) &
pid=$!

# ── Plateau watchdog: stop after 300 s without new coverage ──
# libFuzzer/atheris: the cov: value of the newest status line stops growing;
# AFL++: fuzzer_stats last_find; honggfuzz: newest corpus file mtime.
stop_reason="budget"
last_cov="" last_change=$(date +%s)
while kill -0 "$pid" 2>/dev/null; do
  sleep 15
  now=$(date +%s)
  case "$engine" in
    libfuzzer|atheris)
      cov=$(grep -Eo 'cov: [0-9]+' "$log" 2>/dev/null | tail -1 | grep -Eo '[0-9]+' || true)
      if [[ -n "$cov" && "$cov" != "$last_cov" ]]; then last_cov="$cov"; last_change=$now; fi
      (( now - last_change > 300 )) && { stop_reason="plateau"; break; } ;;
    afl)
      lf=$(awk -F' *: *' '$1=="last_find"{print $2}' "$cam/out/default/fuzzer_stats" 2>/dev/null || true)
      # last_find is an epoch timestamp (0 until the first find)
      if [[ -n "$lf" && "$lf" -gt 0 ]] && (( now - lf > 300 )); then stop_reason="plateau"; break; fi ;;
    honggfuzz)
      newest=$(find "$cam/out" "$cam/corpus" -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -1 || true)
      if [[ -n "$newest" ]] && (( now - ${newest%.*} > 300 )); then stop_reason="plateau"; break; fi ;;
  esac
done

if [[ "$stop_reason" == "plateau" ]]; then kill -- -"$pid" 2>/dev/null || true; fi
wait "$pid" 2>/dev/null && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then stop_reason="budget"; fi
if [[ $rc -eq 77 || $rc -eq 139 ]]; then stop_reason="crash"; fi
if [[ $rc -eq 124 || $rc -eq 137 ]]; then stop_reason="timeout"; fi

# ── Collect crash artifacts ──
( cd "$cam" && {
    mv crash-* hang-* crashes/ 2>/dev/null || true
    if [[ -d artifacts ]]; then
      mv artifacts/* crashes/ 2>/dev/null || true
      rmdir artifacts 2>/dev/null || true
    fi
  } ) || true
crashes=$(find "$cam/crashes" -type f 2>/dev/null | wc -l)

# ── Stats (engine-specific, from the log / fuzzer_stats) ──
execs="" cov=""
case "$engine" in
  libfuzzer|atheris)
    # libFuzzer emits "#N<TAB>INITED cov: X ft: Y corp: Z exec/s: E rss: RMB"
    line=$(grep -E '^#[0-9]+[ 	]+[A-Za-z]+ .*cov: [0-9]+' "$log" 2>/dev/null | tail -1 || true)
    if [[ -n "$line" ]]; then
      execs=$(grep -Eo '^#[0-9]+' <<<"$line" | tr -d '#')
      cov=$(grep -Eo 'cov: [0-9]+' <<<"$line" | grep -Eo '[0-9]+')
    fi ;;
  afl)
    fs="$cam/out/default/fuzzer_stats"
    [[ -f "$fs" ]] && execs=$(awk -F' *: *' '$1=="execs_done"{print $2}' "$fs") ;;
esac

jq --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg sr "$stop_reason" \
   --argjson crashes "$crashes" \
   --arg execs "${execs:-}" --arg cov "${cov:-}" \
   '.status="done" | .stopped=$ts | .stop_reason=$sr | .crashes=$crashes
    | if $execs != "" then .execs=($execs|tonumber) else . end
    | if $cov   != "" then .cov=($cov|tonumber)     else . end' \
   "$meta" > "$meta.tmp" && mv "$meta.tmp" "$meta"

echo "[fuzz-run] $surface: rc=$rc stop=$stop_reason crashes=$crashes execs=${execs:-?} cov=${cov:-?} log=$log" >&2
if [[ "$stop_reason" == "crash" ]]; then exit 77; fi
[[ "$stop_reason" == "timeout" ]] && exit 70
exit 0
