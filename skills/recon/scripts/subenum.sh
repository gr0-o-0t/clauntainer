#!/usr/bin/env bash
# Passive subdomain enumeration (subfinder, optional amass) + httpx live check.
#   output: <out>/recon/subdomains.txt , subdomains-live.txt , subdomains.md
#
# usage: subenum.sh <domain> [--amass] [--out DIR]
set -euo pipefail

domain="" amass=0 out="."
while (($#)); do
  case "$1" in
    --amass) amass=1; shift ;;
    --out) out="${2:?}"; shift 2 ;;
    -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown flag: $1" >&2; exit 2 ;;
    *) domain="$1"; shift ;;
  esac
done
[[ -n "$domain" ]] || { echo "usage: subenum.sh <domain> [--amass] [--out DIR]" >&2; exit 2; }
[[ "$domain" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "domain looks unsafe: $domain" >&2; exit 2; }
need subfinder httpx

raw="$out/recon/raw"; recon="$out/recon"; mkdir -p "$raw"
subs="$raw/subs.txt"

echo "[subenum] $domain (subfinder)" >&2
timeout 900 subfinder -d "$domain" -all -silent -o "$subs" 2> "$raw/subfinder.err" || \
  echo "[subenum] subfinder exited $? (diagnostics: $raw/subfinder.err)" >&2

if (( amass )); then
  if command -v amass >/dev/null; then
    echo "[subenum] $domain (amass passive)" >&2
    timeout 900 amass passive -d "$domain" -o "$raw/amass.txt" 2> "$raw/amass.err" || \
      echo "[subenum] amass exited $? (diagnostics: $raw/amass.err)" >&2
    cat "$raw/amass.txt" >> "$subs" 2>/dev/null || true
  else
    echo "[subenum] --amass requested but amass is not installed" >&2
  fi
fi

sort -u "$subs" 2>/dev/null | grep -v '^[[:space:]]*$' > "$recon/subdomains.txt" || true
echo "[subenum] $(wc -l < "$recon/subdomains.txt") unique subdomains" >&2

live="$recon/subdomains-live.txt"
if command -v httpx >/dev/null && [[ -s "$recon/subdomains.txt" ]]; then
  echo "[subenum] live-checking $(wc -l < "$recon/subdomains.txt") subs (httpx)" >&2
  timeout 900 httpx -l "$recon/subdomains.txt" -silent -status-code -title -tech-detect \
    -timeout 5 -threads 25 -json -o "$raw/subs-live.jsonl" || true
  jq -r 'select(.url != null) | .url' "$raw/subs-live.jsonl" 2>/dev/null | sort -u > "$live" || true
fi

{
  echo "# Subdomains — $domain"
  echo
  echo "- all: \`recon/subdomains.txt\` ($(wc -l < "$recon/subdomains.txt"))"
  echo "- live: \`recon/subdomains-live.txt\` ($(wc -l < "$live" 2>/dev/null || echo 0))"
  echo "- raw: \`recon/raw/subs.txt\`"
} > "$recon/subdomains.md"
echo "[subenum] summary -> $recon/subdomains.md" >&2
