#!/usr/bin/env bash
# Create a fuzz campaign for one input surface of an audited repo.
#
# usage: campaign.sh <audit-dir> <surface> --engine <eng> --lang <lang> [--harness CMD] [--replay TEMPLATE]
#   <audit-dir>  audits/<org>__<repo>  (created by the audit skill)
#   <surface>    short name, e.g. json-parse, http-parser, yaml-load
#   --engine     libfuzzer | afl | honggfuzz | go | atheris | hypothesis | fastcheck
#   --lang       c | rust | go | python | js
#   --harness    command that runs the fuzzer (recorded in meta.json; see references/campaigns.md)
#   --replay     one-input replay template with {seed} placeholder, e.g. "./harness {seed}"
#   --target FN  a function from fuzz/targets.json (targets.py): recorded in meta.json,
#                its string literals seed dict.txt, libFuzzer runs get -focus_function=FN
#
# Layout created:
#   fuzz/<surface>/{meta.json, harness/, corpus/, dict.txt, out/, crashes/, triage/, logs/}
# Seeds are harvested from the repo's test fixtures (small files only, capped at 200).
set -euo pipefail

eng="" lang="" harness="" replay="" target=""
pos=()
while (($#)); do
  case "$1" in
    --engine) eng="${2:?}"; shift 2 ;;
    --lang) lang="${2:?}"; shift 2 ;;
    --harness) harness="${2:?}"; shift 2 ;;
    --replay) replay="${2:?}"; shift 2 ;;
    --target) target="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} == 2)) || { echo "usage: campaign.sh <audit-dir> <surface> --engine E --lang L [--harness CMD] [--replay T]" >&2; exit 2; }
[[ -n "$eng" && -n "$lang" ]] || { echo "--engine and --lang are required" >&2; exit 2; }
case "$eng" in libfuzzer|afl|honggfuzz|go|atheris|hypothesis|fastcheck) ;; *) echo "bad engine: $eng" >&2; exit 2 ;; esac

audit="$(cd "${pos[0]%/}" 2>/dev/null && pwd)" || { echo "no such dir: ${pos[0]}" >&2; exit 1; }
surface="${pos[1]//[!a-zA-Z0-9_-]/}"
cam="$audit/fuzz/$surface"
if [[ -e "$cam/meta.json" ]]; then echo "campaign exists: $cam" >&2; exit 1; fi
mkdir -p "$cam"/{harness,corpus,out,crashes,triage,logs}

# ── Harvest seeds from the repo's test fixtures ──
src="$audit/src"
n=0
if [[ -d "$src" ]]; then
  while IFS= read -r -d '' f; do
    n=$((n+1))
    [[ $n -gt 200 ]] && break
    cp "$f" "$cam/corpus/" 2>/dev/null || true
  done < <(find "$src" \
      \( -path '*/test*' -o -path '*/fixture*' -o -path '*/sample*' -o -path '*/testdata' -o -path '*/examples/*' \) \
      -type f -size -1048576c ! -name '*.o' ! -name '*.a' ! -name '*.so' ! -name '*.pyc' ! -name '*.png' ! -name '*.jpg' -print0 2>/dev/null)
fi
echo "[campaign] $surface: $n seed(s) harvested -> $cam/corpus" >&2

# ── Graph target: dictionary tokens from the function body (targets.py) ──
tjson="null"
if [[ -n "$target" ]]; then
  tf="$audit/fuzz/targets.json"
  [[ -f "$tf" ]] || { echo "no $tf: run targets.py first" >&2; exit 1; }
  tjson=$(jq -c --arg t "$target" '[.targets[] | select(.name == $t)][0]
      | if . == null then null else {name, file_path, start_line, signature, entry, sinks} end' "$tf")
  [[ "$tjson" != null ]] || { echo "target $target not in $tf" >&2; exit 1; }
  jq -r --arg t "$target" '[.targets[] | select(.name == $t)][0].literals[]' "$tf" \
    | while IFS= read -r lit; do printf '"%s"\n' "$lit"; done >> "$cam/dict.txt"
  echo "[campaign] target $target: $(wc -l < "$cam/dict.txt") dict token(s)" >&2
fi

# ── meta.json (single source of campaign truth) ──
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
jq -n \
  --arg surface "$surface" --arg lang "$lang" --arg engine "$eng" \
  --arg harness "${harness:-}" --arg replay "${replay:-}" --arg now "$now" --argjson target "$tjson" \
  '{surface:$surface, lang:$lang, engine:$engine, harness:$harness, replay:$replay, target:$target,
    budget_s:1800, status:"created", started:$now, stopped:null, stop_reason:null,
    execs:null, crashes:0, cov:null}' > "$cam/meta.json"

# initialize the lead ledger if this is the first campaign of the audit
if [[ ! -f "$audit/CANDIDATES.md" ]]; then
  { echo "# Candidates — ${audit##*/}"
    echo
    echo "| id | source | location | class | status | note |"
    echo "|---|---|---|---|---|---|"
  } > "$audit/CANDIDATES.md"
fi
echo "[campaign] created $cam (engine=$eng lang=$lang)" >&2
echo "[campaign] next: put harness source in $cam/harness/, add dict.txt if the format has tokens," >&2
echo "[campaign]           then fuzz-run.sh $audit $surface" >&2
