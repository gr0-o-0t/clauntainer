#!/usr/bin/env bash
# Calibrate the audit pipeline against the repo's own historical CVEs.
#
# A pipeline that can't reproduce a known CVE can't be trusted with "new" bugs.
#
# usage:
#   calibrate.sh <audit-dir> list
#   calibrate.sh <audit-dir> plan <CVE> [--pre REF] [--post REF]
#   calibrate.sh <audit-dir> record <CVE> --pre TRIGGERED|CLEAN|BUILDFAIL|NA \
#                                    --post TRIGGERED|CLEAN|BUILDFAIL|NA [--poc PATH]
#
# list   — table of the repo's public security advisories (candidate CVEs).
# plan   — fetches the advisory (raw JSON saved), resolves pre/post refs:
#           pre  = a tag/SHA inside the vulnerable range (pass --pre if unknown)
#           post = patched_versions from the advisory
#         and greps the GHSA page for the fix commit SHA. Writes
#         raw/calibration/<CVE>/{advisory.json,plan.md}.
# record — appends one row to raw/calibration/calibration.md.
#
# Acceptance (see references/calibration.md): 2-3 CVEs green both ways
# (pre=TRIGGERED, post=CLEAN) → pipeline trusted. A pre-fix that doesn't
# trigger = wrong PoC or wrong range → DEAD sample, pick another CVE.
set -euo pipefail

pos=(); cve=""; pre=""; post=""; poc=""
while (($#)); do
  case "$1" in
    --pre) pre="${2:?}"; shift 2 ;;   # plan: a pre-fix ref hint | record: the pre-fix result
    --post) post="${2:?}"; shift 2 ;; # plan: a post-fix ref hint | record: the post-fix result
    --poc) poc="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} >= 2)) || { echo "usage: calibrate.sh <audit-dir> <list|plan|record> [args]" >&2; exit 2; }
audit="$(cd "${pos[0]%/}" 2>/dev/null && pwd)" || { echo "no such dir: ${pos[0]}" >&2; exit 1; }; sub="${pos[1]}"
[[ -f "$audit/.audit.json" ]] || { echo "not an audit dir: $audit" >&2; exit 1; }
[[ ${#pos[@]} -ge 3 && ( "$sub" == plan || "$sub" == record ) ]] && cve="${pos[2]}"
org=$(jq -r .org "$audit/.audit.json"); repo=$(jq -r .repo "$audit/.audit.json")
[[ "$org" == "local" ]] && { echo "calibration needs a github repo (org=local)" >&2; exit 1; }
raw="$audit/raw/calibration"; mkdir -p "$raw"
# shellcheck source=lib/github.sh
. "$(dirname "$0")/lib/github.sh"

fetch_advisories() {
  ghapi "repos/$org/$repo/security-advisories" per_page=100 > "$raw/advisories.json" && return
  reset=$(ghapi rate_limit 2>/dev/null | jq -r '.resources.core.reset // empty')
  echo "GitHub API request failed (quota exhausted?${reset:+ resets $(date -u -d "@$reset" +%H:%MZ)})" >&2
  exit 3
}

case "$sub" in
  list)
    fetch_advisories
    n=$(jq 'length' "$raw/advisories.json")
    if [[ $n -eq 0 ]]; then
      echo "no public security advisories for $org/$repo."
      echo "(common for C/C++ projects — they publish on their own site; use OSV:"
      echo "  curl -sS -X POST https://api.osv.dev/v1/query -d '{\"package\":{\"name\":\"<pkg>\",\"ecosystem\":\"<eco>\"}}'"
      echo " or the repo's CHANGELOG / commit search for 'CVE'.)"
      exit 0
    fi
    jq -r '.[] | [.cve_id // .ghsa_id, .severity, .state,
        ((.vulnerabilities[0].vulnerable_version_range // "?") + " → " + (.vulnerabilities[0].patched_versions // "?")),
        (.summary | .[0:70])] | "| " + join(" | ") + " |"' "$raw/advisories.json"
    echo
    echo "[$n advisory(ies) — raw: $raw/advisories.json]"
    ;;

  plan)
    [[ -n "$cve" ]] || { echo "plan needs a CVE id" >&2; exit 2; }
    fetch_advisories
    advfile="$raw/$cve/advisory.json"; mkdir -p "$raw/$cve"
    jq --arg c "$cve" '[.[] | select(.cve_id == $c)] | .[0] // empty' "$raw/advisories.json" > "$advfile"
    if [[ ! -s "$advfile" ]]; then
      echo "$cve not in the repo's advisories (try 'list', or OSV for non-GH-published CVEs)" >&2
      exit 1
    fi
    vr=$(jq -r '.vulnerabilities[0].vulnerable_version_range // empty' "$advfile")
    pv=$(jq -r '.vulnerabilities[0].patched_versions // empty' "$advfile")
    url=$(jq -r '.html_url // empty' "$advfile")
    # commit links only: the first bare 40-hex on the page is the GitHub site's
    # own deploy hash (<meta name="release">), not the target's commit
    fixsha=""
    if [[ -n "$url" ]]; then
      fixsha=$(curl -fsSL -m 20 "$url" 2>/dev/null | grep -oE '/commit/[0-9a-f]{40}' | head -1 | cut -d/ -f3 || true)
    fi
    {
      echo "# Calibration plan — $cve"
      echo
      echo "- summary: $(jq -r .summary "$advfile")"
      echo "- severity: $(jq -r .severity "$advfile") · state: $(jq -r .state "$advfile")"
      echo "- vulnerable range: ${vr:-unknown}"
      echo "- patched versions: ${pv:-unknown}"
      echo "- fix commit (from GHSA page): ${fixsha:-none linked — use the patched tag below as post ref}"
      echo "- advisory: $url"
      echo
      echo "## Steps"
      echo
      echo "1. pre-fix source: codeload tarball of a ref inside the range (tag or SHA):"
      echo "   curl -sSLo src.tgz https://codeload.github.com/$org/$repo/tar.gz/${pre:-<PRE-REF>}"
      echo "   post-fix: https://codeload.github.com/$org/$repo/tar.gz/${post:-$pv}"
      echo "2. build it (REPO.md build command, or build.sh --cmd)"
      echo "3. PoC (from the advisory's vulnerable function / linked issue / oss-fuzz test case):"
      echo "   must print POC-TRIGGERED + exit 0 when the bug is present"
      echo "4. expect: pre=TRIGGERED, post=CLEAN"
      echo "5. calibrate.sh $audit record $cve --pre <result> --post <result> --poc poc/C-xx/"
    } > "$raw/$cve/plan.md"
    echo "[calibrate] plan -> $raw/$cve/plan.md"
    cat "$raw/$cve/plan.md"
    ;;

  record)
    [[ -n "$cve" && -n "$pre" && -n "$post" ]] || { echo "record needs CVE --pre <result> --post <result>" >&2; exit 2; }
    md="$raw/calibration.md"
    [[ -f "$md" ]] || printf '# Calibration\n\n| CVE | pre-fix | post-fix | PoC | status | date |\n|---|---|---|---|---|---|\n' > "$md"
    status="PASS"
    [[ "$pre" != TRIGGERED || "$post" != CLEAN ]] && status="CHECK"
    printf '| %s | %s | %s | %s | %s | %s |\n' \
      "$cve" "$pre" "$post" "${poc:-}" "$status" "$(date -u +%F)" >> "$md"
    echo "[calibrate] recorded $cve: pre=$pre post=$post -> $md"
    if [[ "$status" != PASS ]]; then
      echo "[calibrate] not green both ways — PoC or range mapping is wrong for this sample;"
      echo "           pick another CVE rather than debugging the pipeline on a bad sample."
    fi
    ;;
  *)
    echo "unknown subcommand: $sub (list | plan | record)" >&2; exit 2 ;;
esac
