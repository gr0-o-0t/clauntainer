#!/usr/bin/env bash
# Run semgrep over the audited repo; JSON to raw/, filtered lead summary to stdout.
#
# usage: semgrep-run.sh <audit-dir> [--config auto] [--exclude-dirs a,b,c]
#
# - JSON (full, untrusted)  -> raw/semgrep.json     (query with jq; never cat)
# - lead summary            -> raw/semgrep-leads.md + stdout (rule | count | sev | CWE | samples)
# - rules that are pure noise (style, missing-docstrings, …) are dropped from the
#   summary via references/static-noise.md (NOISE_RULES below; extend as you learn)
#
# --config auto downloads rule packs from semgrep.dev (allowlisted). Local rule
# files are passed as --config /path/to/rules.yaml.
set -euo pipefail

cfg="auto"
extra=()
pos=()
while (($#)); do
  case "$1" in
    --config) cfg="${2:?}"; shift 2 ;;
    --exclude-dirs) IFS=',' read -ra d <<<"${2:?}"; for x in "${d[@]}"; do extra+=("--exclude" "$x"); done; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} == 1)) || { echo "usage: semgrep-run.sh <audit-dir> [--config auto] [--exclude-dirs a,b]" >&2; exit 2; }
audit="$(cd "${pos[0]%/}" 2>/dev/null && pwd)" || { echo "no such dir: ${pos[0]}" >&2; exit 1; }
[[ -f "$audit/.audit.json" ]] || { echo "not an audit dir: $audit" >&2; exit 1; }
need semgrep

raw="$audit/raw"; mkdir -p "$raw"
json="$raw/semgrep.json"

# noise rules: pattern-true-positive-free for vuln hunting (extend per project)
noise='^(python.|js.)*(logging|print|docstring|fstring|missing|unused|redefined|shadowing|assert|bare-except|too-many|line-too-long|trailing|import|magic|redundant).*'

echo "[semgrep] config=$cfg -> $json" >&2
# --metrics off: no phone-home. EXCEPT with --config auto, which ABORTS with
# metrics off ("Cannot create auto config when metrics are off").
metrics=()
[[ "$cfg" == "auto" ]] || metrics=(--metrics off)
# run from src/ so result paths (and the leads table) are repo-relative
( cd "$audit/src" && SEMGREP_SEND_TELEMETRY=none semgrep scan \
  --config "$cfg" --json --quiet --timeout 120 "${metrics[@]}" \
  --exclude build --exclude node_modules --exclude .git --exclude fuzz \
  "${extra[@]}" \
  . ) > "$json" 2> "$raw/semgrep.err" || {
    rc=$?; echo "[semgrep] exited $rc (0=done, 2=error)" >&2
    if [[ $rc -eq 2 ]]; then echo "stderr tail:" >&2; tail -8 "$raw/semgrep.err" >&2; exit 2; fi
  }

jq -r '
  [ .results[]
    | { rule: .check_id, path: .path, line: .start.line,
        sev: .extra.severity,
        cwe: (.extra.metadata.cwe // [] | map(split("-")[1]) | .[0] // "") } ]
  | map(select(.rule | test("'"$noise"'"; "i") | not))
  | group_by(.rule)
  | map({ rule: .[0].rule, count: length,
          sev: (map(.sev) | max),
          cwe: (map(.cwe) | map(select(. != "")) | unique | join(",")),
          samples: (map("\(.path):\(.line)") | .[0:5] | join("; ")) })
  | sort_by(-.count)
  | .[0:40]
  | .[]
  | "| \(.rule) | \(.count) | \(.sev) | \(.cwe) | \(.samples) |"
' "$json" > "$raw/semgrep-leads.md" 2>/dev/null || true

total=$(jq '[.results[]] | length' "$json")
kept=$(grep -c '^|' "$raw/semgrep-leads.md" 2>/dev/null || true)
kept="${kept:-0}"
echo "[semgrep] $total raw result(s), $kept rule(s) after noise filter -> $raw/semgrep-leads.md" >&2
echo
cat "$raw/semgrep-leads.md"
echo
echo "[semgrep] triage: read the rows, Read the code at file:line, append real LEADs to CANDIDATES.md" >&2
