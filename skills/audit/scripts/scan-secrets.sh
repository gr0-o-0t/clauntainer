#!/usr/bin/env bash
# Secret scan over the repo's git history (leaked keys = instant findings in OSS).
#
# usage: scan-secrets.sh <audit-dir> [--config /path/gitleaks.toml]
#
# gitleaks needs full git history — a blobless partial clone is hydrated first
# (one fetch). Raw JSON (untrusted) -> raw/gitleaks.json;
# prints findings count + top entries (file, rule, secret fingerprint only —
# the secret VALUE goes to raw/ only, never to stdout beyond its fingerprint).
set -euo pipefail

cfg=""; pos=()
while (($#)); do
  case "$1" in
    --config) cfg="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} == 1)) || { echo "usage: scan-secrets.sh <audit-dir> [--config TOML]" >&2; exit 2; }
audit="$(cd "${pos[0]%/}" 2>/dev/null && pwd)" || { echo "no such dir: ${pos[0]}" >&2; exit 1; }
[[ -f "$audit/.audit.json" ]] || { echo "not an audit dir: $audit" >&2; exit 1; }
need gitleaks

raw="$audit/raw"; mkdir -p "$raw"
json="$raw/gitleaks.json"
# gitleaks >= 8.29 CLI: `gitleaks git [repo]` (the old `detect --source` alias
# was removed from the visible CLI; the repo is a positional argument).
args=(git --no-banner --no-color --report-format json --report-path "$json" --exit-code 1 --verbose)
[[ -n "$cfg" ]] && args+=(--config "$cfg")
args+=("$audit/src")

# repo-setup makes a blobless partial clone; gitleaks reads every historical blob,
# which would fetch them one network round-trip at a time. Fetch all once instead.
if [[ "$(git -C "$audit/src" config --get remote.origin.promisor || true)" == true ]]; then
  echo "[secrets] fetching full history once (partial clone)" >&2
  git -C "$audit/src" config --unset remote.origin.partialclonefilter || true
  git -C "$audit/src" fetch --quiet --refetch origin
fi

echo "[secrets] gitleaks over git history of $audit/src" >&2
rc=0
gitleaks "${args[@]}" > "$raw/gitleaks.out" 2>&1 || rc=$?
# gitleaks: 0 = clean, 1 = leaks found
if [[ $rc -gt 1 ]]; then
  echo "[secrets] gitleaks failed rc=$rc — tail of $raw/gitleaks.out:" >&2
  tail -8 "$raw/gitleaks.out" >&2
  exit $rc
fi

n=$(jq 'length' "$json" 2>/dev/null || echo 0)
echo "[secrets] $n finding(s) -> $json" >&2
jq -r '.[] | [.RuleID, .File, .Commit, (.Fingerprint // "" | .[0:12])] | "| " + join(" | ") + " |"' "$json" 2>/dev/null | head -20
if [[ $n -gt 0 ]]; then
  echo "[secrets] verify: read the file at the commit; test the key (fingerprint only in the ledger — full secret stays in raw/)" >&2
fi
