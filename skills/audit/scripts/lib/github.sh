# shellcheck shell=bash
# ghapi <path> [key=value ...] — GitHub REST GET, JSON to stdout, non-zero on HTTP error.
# Authenticated `gh api` when GH_TOKEN is set (5000 calls/h); anonymous curl
# otherwise (60 calls/h per egress IP, shared with everything on the host).
ghapi() {
  local path="$1" kv; shift
  if [[ -n "${GH_TOKEN:-}" ]]; then
    local args=()
    for kv in "$@"; do args+=(-f "$kv"); done
    gh api -X GET -H "Accept: application/vnd.github+json" "$path" "${args[@]}"
  else
    local args=()
    for kv in "$@"; do args+=(--data-urlencode "$kv"); done
    curl -fsS -m 30 -G -H "Accept: application/vnd.github+json" -H "User-Agent: clauntainer-audit" \
      "https://api.github.com/$path" "${args[@]}"
  fi
}
