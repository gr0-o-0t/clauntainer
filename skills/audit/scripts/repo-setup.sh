#!/usr/bin/env bash
# Set up the audit workspace for an open-source repo.
#
# usage: repo-setup.sh <github-url-or-local-path> [--branch ref]
#
# - clones to audits/<org>__<repo>/src (partial clone: --filter=blob:none,
#   blobs fetched on demand; plain clone for local paths)
# - detects language(s) from manifests, checks OSS-Fuzz membership
# - writes audits/<org>__<repo>/REPO.md (read it after) + .audit.json (machine state)
#   + CANDIDATES.md (lead ledger)
#
# Prints a short summary. The agent fills in REPO.md's Build/Surfaces sections
# after building (build.sh records the working build command there).
set -euo pipefail

branch=""
pos=()
while (($#)); do
  case "$1" in
    --branch) branch="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
((${#pos[@]} == 1)) || { echo "usage: repo-setup.sh <url-or-path> [--branch ref]" >&2; exit 2; }
src_arg="${pos[0]}"

is_url=0
case "$src_arg" in
  https://github.com/*|git@github.com:*) is_url=1 ;;
  file://*|/*|./*) ;;
  *) echo "expected a github URL or a path: $src_arg" >&2; exit 2 ;;
esac

org="local"; repo=""
if ((is_url)); then
  path="${src_arg#https://github.com/}"
  path="${path#git@github.com:}"
  path="${path%%\?*}"          # strip ?ref=...
  path="${path%.git}"
  IFS='/' read -r org repo _ <<<"$path"
  [[ -n "$org" && -n "$repo" ]] || { echo "cannot parse org/repo from: $src_arg" >&2; exit 2; }
fi
[[ -n "$repo" ]] || repo="$(basename "$src_arg")"

name="${org}__${repo}"
audit="audits/$name"
[[ -e "$audit/src" ]] && { echo "audit exists: $audit" >&2; exit 1; }
mkdir -p "$audit"

if ((is_url)); then
  url="https://github.com/$org/$repo"
  echo "[repo-setup] cloning $url (partial) -> $audit/src" >&2
  git clone --quiet --filter=blob:none "$url" "$audit/src"   # default branch
  [[ -z "$branch" ]] || git -C "$audit/src" checkout -q "$branch"
else
  url="$src_arg"
  echo "[repo-setup] cloning $src_arg -> $audit/src" >&2
  git clone --quiet "$src_arg" "$audit/src" 2>/dev/null || cp -a "$src_arg" "$audit/src"
fi
commit=$(git -C "$audit/src" rev-parse HEAD 2>/dev/null || echo "n/a")

# ── Language detection from manifests ──
langs=()
cd "$audit/src"
[[ -f Cargo.toml ]] && langs+=(rust)
[[ -f go.mod ]] && langs+=(go)
[[ -f package.json ]] && langs+=(js)
# NOTE: no `ls a b c | grep` here — under pipefail, ls's missing-file exit
# (2) kills the pipeline even when one manifest exists.
{ [[ -f pyproject.toml ]] || [[ -f setup.py ]] || [[ -f setup.cfg ]] || [[ -f requirements.txt ]]; } && langs+=(python)
{ [[ -f CMakeLists.txt ]] || [[ -f Makefile ]] || [[ -f configure.ac ]]; } && langs+=(c)
cd - >/dev/null
[[ ${#langs[@]} -eq 0 ]] && langs=(unknown)
langs_joined=$(IFS=', '; echo "${langs[*]}")

# ── OSS-Fuzz membership ──
# sparse index of google/oss-fuzz (projects/ only, a few MB) in the home volume,
# refreshed weekly
idx="$HOME/.cache/oss-fuzz"
if [[ ! -d "$idx/projects" ]]; then
  git clone --quiet --depth 1 --filter=blob:none --sparse https://github.com/google/oss-fuzz "$idx" \
    && git -C "$idx" sparse-checkout set projects || echo "WARN: oss-fuzz index unavailable" >&2
elif [[ -n "$(find "$idx/.git/FETCH_HEAD" "$idx/.git/HEAD" -mtime +7 2>/dev/null | head -1)" ]]; then
  git -C "$idx" pull --quiet --depth 1 || true
fi
of_proj=$(grep -lE "github.com/$org/$repo(\.git)?([\"'/[:space:]]|$)" "$idx"/projects/*/project.yaml 2>/dev/null | head -1 || true)
of_status="no"
[[ -n "$of_proj" ]] && of_status="yes ($(basename "$(dirname "$of_proj")"))"

# ── Machine state ──
jq -n --arg org "$org" --arg repo "$repo" --arg url "$url" --arg commit "$commit" \
      --arg langs "$langs_joined" --arg of "$of_status" \
      '{org:$org, repo:$repo, url:$url, commit:$commit, langs:$langs, oss_fuzz:$of}' \
      > "$audit/.audit.json"

# ── REPO.md ──
{
  echo "# $org/$repo — audit"
  echo
  echo "- url: $url"
  echo "- commit: \`$commit\`"
  echo "- languages: $langs_joined"
  echo "- oss-fuzz: $of_status"
  echo
  echo "## Build"
  echo
  echo "_filled by build.sh once a working build command exists (per mode: asan/plain/race)_."
  echo
  echo "## Input surfaces"
  echo
  echo "_ranked per fuzz skill references/campaigns.md: parsers > deserializers > protocol > config_."
  echo
  echo "## Notes"
  echo
  echo "- SECURITY.md / README pointers, supported platforms, anything the audit depends on."
} > "$audit/REPO.md"

# ── Lead ledger ──
if [[ ! -f "$audit/CANDIDATES.md" ]]; then
  { echo "# Candidates — $name"
    echo
    echo "| id | source | location | class | status | note |"
    echo "|---|---|---|---|---|---|"
  } > "$audit/CANDIDATES.md"
fi

echo "[repo-setup] $audit ready" >&2
echo "  commit:  $commit" >&2
echo "  langs:   $langs_joined" >&2
echo "  oss-fuzz: $of_status" >&2
echo "[repo-setup] next: read REPO.md, then build.sh $audit" >&2
