#!/bin/bash
# Container entrypoint.
#   - as root (only when the opt-in firewall is enabled): install a default-deny
#     egress firewall, then drop to `claude` with every capability cleared, so the
#     agent cannot undo the rules.
#   - as `claude` (the default): no firewall, nothing to drop.
# Either way, first-run setup (plugins, LSP servers) runs once as `claude`, then
# the selected harness (CLAUNTAINER_HARNESS: claude or opencode) starts.
set -euo pipefail

firewall() {
  local host ip ips
  ipset create allowed hash:net -exist

  # Resolved once at start; the container is short-lived, so IPs stay fresh enough.
  for host in "$@"; do
    ips=$(getent ahostsv4 "$host" | awk '{print $1}' | sort -u)
    [[ -n "$ips" ]] || { echo "clauntainer: could not resolve $host" >&2; continue; }
    for ip in $ips; do ipset add allowed "$ip" -exist; done
  done

  # GitHub serves git/api/web/codeload from published ranges, not a few stable IPs.
  if [[ "${CLAUNTAINER_ALLOW_GITHUB:-1}" == 1 ]]; then
    curl -fsS --max-time 10 https://api.github.com/meta \
      | jq -r '(.web + .api + .git)[]' | grep -v ':' \
      | while read -r cidr; do ipset add allowed "$cidr" -exist; done \
      || echo "clauntainer: could not fetch GitHub ranges" >&2
  fi

  iptables -F OUTPUT
  iptables -A OUTPUT -o lo -j ACCEPT
  iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  for ns in $(awk '/^nameserver/ {print $2}' /etc/resolv.conf | grep -v ':'); do
    iptables -A OUTPUT -d "$ns" -p udp --dport 53 -j ACCEPT
    iptables -A OUTPUT -d "$ns" -p tcp --dport 53 -j ACCEPT
  done
  iptables -A OUTPUT -m set --match-set allowed dst -j ACCEPT
  # Reject (not drop) so blocked requests fail fast instead of hanging.
  iptables -A OUTPUT -j REJECT --reject-with icmp-admin-prohibited
  iptables -P FORWARD DROP
  ip6tables -P OUTPUT DROP 2>/dev/null || true
  ip6tables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true
}

if [[ $(id -u) == 0 ]]; then
  if [[ "${CLAUNTAINER_FIREWALL:-0}" == 1 ]]; then
    # Host auth (--host-auth) has no endpoint: Anthropic's API.
    api_host=$(sed -E 's#^[a-zA-Z]+://([^/:]+).*#\1#' <<<"${ANTHROPIC_BASE_URL:-https://api.anthropic.com}")
    # The model endpoint, package sources the agent installs tools from, and the
    # audit/fuzz data sources. Add targets with CLAUNTAINER_ALLOW_DOMAINS.
    # shellcheck disable=SC2086
    firewall $api_host \
      cache.nixos.org channels.nixos.org releases.nixos.org \
      registry.npmjs.org pypi.org files.pythonhosted.org \
      index.crates.io static.crates.io crates.io static.rust-lang.org \
      proxy.golang.org sum.golang.org \
      api.osv.dev vuln.go.dev \
      semgrep.dev registry.semgrep.dev metrics.semgrep.dev \
      storage.googleapis.com \
      ${CLAUNTAINER_ALLOW_DOMAINS:-}
    echo "clauntainer: egress firewall on" >&2
  fi
  exec setpriv --reuid=claude --regid=claude --init-groups \
    --inh-caps=-all --bounding-set=-all \
    env HOME=/home/claude USER=claude LOGNAME=claude "$0" "$@"
fi

# Host auth: Claude Code as it runs on the host, without the image's endpoint tweaks.
if [[ "${CLAUNTAINER_HOST_AUTH:-0}" == 1 ]]; then
  unset CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS
fi

# git over https authenticates with the same token as `gh` (higher limits, private repos)
if [[ -n "${GH_TOKEN:-}" ]] && ! git config --global --get-all credential.https://github.com.helper >/dev/null 2>&1; then
  gh auth setup-git >/dev/null 2>&1 || true
fi
if [[ "${1:-}" == --shell ]]; then shift; exec bash "$@"; fi
/usr/local/bin/clauntainer-init
if [[ "${CLAUNTAINER_HARNESS:-claude}" == opencode ]]; then exec opencode "$@"; fi
exec claude "$@"
