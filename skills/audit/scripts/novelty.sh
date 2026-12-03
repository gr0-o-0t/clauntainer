#!/usr/bin/env bash
# Is this vulnerability already known? Query GitHub's advisory + issue data.
#
# usage: novelty.sh <audit-dir> <finding-id> [--query "function name keywords"] [--package "name@version"]
#                   [--line src/path/file.ext:N]
#
# Reads owner/repo from .audit.json. Saves RAW API responses (the evidence):
#   raw/novelty/adv-<id>.json      repo's public security advisories
#   raw/novelty/global-<id>.json   global advisories affecting the package (if --package)
#   raw/novelty/issues-<id>.json   repo issue search (if --query)
#   raw/novelty/commits-<id>.json  repo commit search for "CVE"
#   raw/novelty/blame-<id>.txt     age of the line (if --line): git blame + log -L
#   raw/novelty/verdict-<id>.txt   verdict + matches + the manual checklist
#
# "No advisory match" is NOT "new". The verdict file ends with a checklist
# (intended behaviour? legitimate equivalent? other entry points?) that the
# verifier answers before anyone writes "genuinely new". Code that is years old
# and unchanged is usually intended behaviour, not a missed bug.
#
# Rate hygiene: with GH_TOKEN (default in clauntainer) the API allows 5000 calls/h
# and 30 searches/min; without it, 60/h and 10/min PER EGRESS IP. The script
# checks /rate_limit first and sleeps between search calls. If the quota is
# exhausted, it says so and exits 3 — wait for the reset (epoch in the message)
# or judge novelty from the HTML advisory page (browser/WebFetch).
#
# "genuinely new" = no advisory/issue on the same code path. "known CVE, new
# instance/path" = same root cause fixed upstream but this path/version is also
# affected — both reportable, worded differently.
set -euo pipefail

pos=(); fid=""; q=""; pkg=""; line=""
while (($#)); do
  case "$1" in
    --query) q="${2:?}"; shift 2 ;;
    --package) pkg="${2:?}"; shift 2 ;;
    --line) line="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} == 2)) || { echo "usage: novelty.sh <audit-dir> <finding-id> [--query K] [--package P]" >&2; exit 2; }
audit="$(cd "${pos[0]%/}" 2>/dev/null && pwd)" || { echo "no such dir: ${pos[0]}" >&2; exit 1; }; fid="${pos[1]//[^A-Za-z0-9_-]/}"
[[ -f "$audit/.audit.json" ]] || { echo "not an audit dir: $audit" >&2; exit 1; }

org=$(jq -r .org "$audit/.audit.json"); repo=$(jq -r .repo "$audit/.audit.json")
[[ "$org" == "local" ]] && { echo "novelty check needs a github repo (org=local)" >&2; exit 1; }
raw="$audit/raw/novelty"; mkdir -p "$raw"
# shellcheck source=lib/github.sh
. "$(dirname "$0")/lib/github.sh"

# ── rate check ──
limit_json=$(ghapi rate_limit || true)
core_left=$(jq -r '.resources.core.remaining // 0' <<<"$limit_json" 2>/dev/null || echo 0)
search_left=$(jq -r '.resources.search.remaining // 0' <<<"$limit_json" 2>/dev/null || echo 0)
reset=$(jq -r '.resources.core.reset // 0' <<<"$limit_json" 2>/dev/null || echo 0)
if [[ $core_left -lt 2 ]]; then
  echo "GitHub API quota exhausted: $core_left core calls left, resets $(date -u -d "@$reset" 2>/dev/null || echo "$reset")" >&2
  exit 3
fi

verdict="$raw/verdict-$fid.txt"
: > "$verdict"

echo "[novelty] $fid: querying repo advisories ($org/$repo)" >&2
ghapi "repos/$org/$repo/security-advisories" per_page=100 > "$raw/adv-$fid.json" || \
  echo "WARN: repo advisories fetch failed" >&2

if [[ -n "$pkg" ]]; then
  echo "[novelty] $fid: querying global advisories affecting $pkg" >&2
  ghapi advisories "affects=$pkg" > "$raw/global-$fid.json" || \
    echo "WARN: global advisories fetch failed" >&2
fi

matches=""
if [[ -n "$q" && $search_left -ge 1 ]]; then
  sleep 2
  echo "[novelty] $fid: searching repo issues for: $q" >&2
  ghapi search/issues "q=repo:$org/$repo $q" > "$raw/issues-$fid.json" || echo "WARN: issue search failed" >&2
  sleep 8   # search bucket is 10/min
fi

echo "[novelty] $fid: searching commits for CVE mentions" >&2
ghapi search/commits "q=repo:$org/$repo CVE" > "$raw/commits-$fid.json" || echo "WARN: commit search failed" >&2

# ── verdict: do advisories/issues mention the query keywords? ──
if [[ -n "$q" ]]; then
  # split keywords; a match needs ANY keyword in an advisory summary/cwe or issue title
  for kw in $q; do
    kwl=$(tr '[:upper:]' '[:lower:]' <<<"$kw")
    hits=$(grep -il -- "$kwl" "$raw/adv-$fid.json" "$raw/global-$fid.json" "$raw/issues-$fid.json" 2>/dev/null || true)
    if [[ -n "$hits" ]]; then
      # pull the matching ids/titles
      # adv is a top-level array (.[]); search/issues wraps results in .items
      # NOTE: jq 1.7 `[]` is an empty-array literal — `.[]` iterates the input
      m=$( { jq -r '.[] | select(((.summary // "") + " " + (.cve_id // "")) | ascii_downcase | contains("'"$kwl"'")) | (.cve_id // .ghsa_id // "?")' "$raw/adv-$fid.json" 2>/dev/null; \
            jq -r '.items[] | select((.title // "") | ascii_downcase | contains("'"$kwl"'")) | (.html_url // .number // "?")' "$raw/issues-$fid.json" 2>/dev/null; } | sort -u | head -10 || true)
      matches+=$'\n'"keyword $kw matched:"$'\n'
      [[ -n "$m" ]] && matches+=$(sed 's/^/  /' <<<"$m")$'\n'
    fi
  done
fi

age=""
if [[ -n "$line" ]]; then
  lf="${line%:*}"; ln="${line##*:}"
  if [[ -f "$audit/src/$lf" && "$ln" =~ ^[0-9]+$ ]]; then
    { echo "## git blame -L $ln,$ln $lf"; git -C "$audit/src" blame -L "$ln,$ln" --date=short -- "$lf" 2>&1
      echo; echo "## history of that line (newest first)"
      git -C "$audit/src" log --date=short --format='%h %ad %s' -L "$ln,$ln:$lf" --no-patch 2>&1 | head -20
    } > "$raw/blame-$fid.txt"
    age=$(git -C "$audit/src" blame -L "$ln,$ln" --date=short -- "$lf" 2>/dev/null | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)
  else
    echo "WARN: --line $line not found under $audit/src" >&2
  fi
fi

if [[ -n "$matches" ]]; then
  echo "$fid: POSSIBLY KNOWN — review matches before claiming anything"$'\n'"$matches" > "$verdict"
else
  echo "$fid: NO ADVISORY MATCH — this is NOT a NEW verdict yet (evidence: raw/novelty/*-$fid.json)" > "$verdict"
fi
[[ -n "$age" ]] && echo "line last changed: $age (raw/novelty/blame-$fid.txt)" >> "$verdict"
cat >> "$verdict" <<'CHECK'

Before writing novelty, answer each (verifier, with evidence):
  [ ] INTENDED? old/unchanged code, documented, or covered by tests -> NOT_A_VULN
  [ ] LEGIT EQUIVALENT? same or lower role reaches the same outcome normally -> NOT_A_VULN
  [ ] OTHER ENTRY? the same primitive is reachable elsewhere (lower role?) -> KNOWN/duplicate
Final novelty: genuinely new | known CVE, new instance/path | intended / equivalent path
CHECK
cat "$verdict" >&2
echo "[novelty] evidence in $raw/ — cite these paths in the finding" >&2
