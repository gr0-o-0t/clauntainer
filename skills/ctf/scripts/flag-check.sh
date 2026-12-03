#!/usr/bin/env bash
# Scan a file or stdin for flag-shaped strings; print matches one per line.
# Exit 0 with matches, exit 1 with none.
#
# usage: flag-check.sh [file | -]
set -euo pipefail

case "${1:-}" in
  -h|--help) tail -n +2 "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
esac

f="${1:--}"
{ [[ "$f" == "-" ]] && cat || cat "$f"; } \
  | grep -aoE '[A-Za-z0-9_]{2,16}\{[A-Za-z0-9_ .,:/+=-]{4,120}\}' \
  | sort -u
