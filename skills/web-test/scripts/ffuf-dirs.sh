#!/usr/bin/env bash
# Directory/file fuzzing with ffuf; hits only, baseline-excluded.
#   output: <out>/scan/raw/ffuf.json , <out>/scan/ffuf.md
#
# usage: ffuf-dirs.sh -u <url/FUZZ> [-w wordlist] [-e php,asp,jsp] [--out DIR]
#   wordlist default: raft-medium-words.txt from SecLists, fetched once into
#   ~/.local/share/wordlists/ (any SecLists path works: -w Discovery/DNS/...)
set -euo pipefail

url="" wl="" exts="" out="."
while (($#)); do
  case "$1" in
    -u) url="${2:?}"; shift 2 ;;
    -w) wl="${2:?}"; shift 2 ;;
    -e) exts="${2:?}"; shift 2 ;;
    --out) out="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "flag not allowed here: $1" >&2; exit 2 ;;
    *) echo "unexpected arg: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$url" && "$url" == *FUZZ* ]] || { echo "need -u <url with FUZZ placeholder>" >&2; exit 2; }
need ffuf

wl="${wl:-Discovery/Web-Content/raft-medium-words.txt}"
if [[ ! -f "$wl" ]]; then   # a SecLists-relative path: fetch once, keep in the home volume
  cache="$HOME/.local/share/wordlists/$wl"
  if [[ ! -s "$cache" ]]; then
    mkdir -p "$(dirname "$cache")"
    curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/$wl" -o "$cache" \
      || { echo "cannot fetch wordlist $wl from SecLists" >&2; exit 3; }
  fi
  wl="$cache"
fi

raw="$out/scan/raw"; scan="$out/scan"; mkdir -p "$raw"
args=(-w "$wl" -u "$url" -mc 200,204,301,302,307,308,401,403,405,500 -t 25 --timeout 15
      -o "$raw/ffuf.json" -of json)
[[ -n "$exts" ]] && args+=(-e "$exts")

echo "[ffuf] $url (wordlist $(wc -l < "$wl") lines) -> $raw/ffuf.json" >&2
timeout 1800 ffuf "${args[@]}" 2> "$raw/ffuf.err" || \
  echo "[ffuf] exited $? (diagnostics: $raw/ffuf.err)" >&2

{
  echo "# ffuf results — $url"
  echo
  echo 'Raw data: `scan/raw/ffuf.json` (query with jq; never cat).'
  echo
  if [[ -s "$raw/ffuf.json" ]]; then
    hits=$(jq '[.results[] | select(.new_fingerprint == false)] | length' "$raw/ffuf.json" 2>/dev/null || echo 0)
    echo "hits: $hits"
    echo
    echo '| status | length | word |'
    echo '|---|---|---|'
    jq -r '.results[] | select(.new_fingerprint == false) | [.status, .length, .word] | @tsv' \
      "$raw/ffuf.json" 2>/dev/null | sort -n -k1,1 -k2,2 | head -100 | \
      awk -F'\t' '{printf "| %s | %s | %s |\n", $1, $2, $3}'
    if (( hits > 100 )); then
      echo "(truncated at 100 rows — query the JSON for the rest)"
    fi
  else
    echo '_No hits beyond baseline._'
  fi
} > "$scan/ffuf.md"
echo "[ffuf] summary -> $scan/ffuf.md" >&2
