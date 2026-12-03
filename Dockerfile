FROM oven/bun:1-debian

# ── Base: only what Claude Code, the skill scripts and plugin hooks need at startup ──
# Everything else (scanners, fuzzers, compilers, LSP servers) is installed on demand
# by the agent into its own Nix profile — see /usr/local/bin/need.
# iptables/ipset are here only for the opt-in egress firewall (CLAUNTAINER_FIREWALL=1).
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git gh jq less procps file unzip xz-utils \
    ripgrep fd-find python3 python3-venv nodejs iptables ipset \
  && rm -rf /var/lib/apt/lists/* \
  && ln -s /usr/bin/fdfind /usr/local/bin/fd

COPY --from=ghcr.io/astral-sh/uv:0.9.5 /uv /uvx /usr/local/bin/

# ── Claude Code and opencode (the two harnesses), in a root-owned prefix the agent can run but not modify ──
ENV BUN_INSTALL=/opt/bun PATH="/opt/bun/bin:$PATH"
ARG CLAUDE_CODE_VERSION=latest
# --trust: the package's postinstall fetches the platform-native binary; bun skips
# untrusted postinstall scripts by default, leaving a `claude` that cannot start.
ARG OPENCODE_VERSION=latest
RUN bun add -g --trust @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION} opencode-ai@${OPENCODE_VERSION} \
  && bun pm cache rm && claude --version && opencode --version

# ── Unprivileged user matching the host uid/gid, so project files stay yours ──
ARG UID=1000
ARG GID=1000
RUN userdel -r bun 2>/dev/null || true \
  && groupadd -o -g ${GID} claude \
  && useradd -m -o -u ${UID} -g ${GID} -s /bin/bash claude \
  && mkdir -p /nix /home/claude/.claude /var/tmp/claude \
  && chown claude:claude /nix /home/claude/.claude /var/tmp/claude

# ── Nix, single-user, owned by `claude`: tools install without root ──
# /nix and /home/claude are named volumes at runtime (seeded from this image on
# first use), so installed tools, the Python venv and caches persist.
COPY nix.conf /etc/nix/nix.conf
USER claude
ENV USER=claude HOME=/home/claude
RUN curl -fsSL https://nixos.org/nix/install -o /tmp/nix-install \
  && sh /tmp/nix-install --no-daemon --no-channel-add --no-modify-profile \
  && rm /tmp/nix-install \
  && /home/claude/.nix-profile/bin/nix --version \
  && python3 -m venv --system-site-packages /home/claude/.venv
USER root

COPY managed-settings.json /etc/claude-code/managed-settings.json
COPY bin/ /usr/local/bin/

ENV LANG=C.UTF-8 \
  PYTHONUNBUFFERED=1 \
  PYTHONDONTWRITEBYTECODE=1 \
  VIRTUAL_ENV=/home/claude/.venv \
  PATH="/home/claude/.venv/bin:/home/claude/.local/bin:/home/claude/.nix-profile/bin:/opt/bun/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  NIX_PATH=nixpkgs=flake:nixpkgs \
  NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
  NPM_CONFIG_PREFIX=/home/claude/.local \
  UV_LINK_MODE=copy \
  SEMGREP_SEND_TELEMETRY=none \
  CLAUDE_CONFIG_DIR=/home/claude/.claude \
  CLAUDE_CODE_TMPDIR=/var/tmp/claude \
  DISABLE_AUTOUPDATER=1 \
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
  CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1 \
  BUN_INSTALL_CACHE_DIR=/home/claude/.cache/bun \
  OPENCODE_CONFIG=/home/claude/.config/opencode/clauntainer.json \
  OPENCODE_DISABLE_AUTOUPDATE=1 \
  OPENCODE_DISABLE_MODELS_FETCH=1 \
  OPENCODE_DISABLE_LSP_DOWNLOAD=1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
