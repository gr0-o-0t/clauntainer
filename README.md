# clauntainer

Claude Code in a Docker sandbox, pointed at your own Anthropic-compatible model
endpoint, with skills for auditing open-source repos (static lanes, code-graph
fuzz targeting, fuzzing, PoCs), network pentests and CTFs.

```bash
cd ~/scans && clauntainer -p "audit https://github.com/org/repo"
```

- [Setup](#setup-once)
- [Which command when](#which-command-when)
- [Scan a repo](#scan-a-repo)
- [Watch progress](#watch-progress)
- [Read the results](#read-the-results)
- [Network pentest and CTF](#network-pentest-and-ctf)
- [Configuration](#configuration)
- [How it works](#how-it-works)
- [Maintenance and troubleshooting](#maintenance-and-troubleshooting)

## Setup (once)

Needs Docker, plus optionally the GitHub CLI (`gh`) logged in on the host.

```bash
git clone <this repo> ~/dev/clauntainer && cd ~/dev/clauntainer
cp .env.example .env            # fill in ANTHROPIC_BASE_URL, RUNPOD_API_KEY, CLAUDE_MODEL
ln -s "$PWD/clauntainer" ~/.local/bin/clauntainer

mkdir -p ~/scans && cd ~/scans
clauntainer -p "Reply with exactly: pong"     # first run: builds the image (~5 min)
```

The first run also does the following:

- Installs the claude-mem plugin and the LSP plugins (Python, TS, Go, Rust, C/C++).
- Registers the **codebase-memory** MCP server, a code graph used for call/data-flow paths
  and fuzz targeting.
- Installs the LSP servers in the background.

Progress for all of this goes to `~/.clauntainer/clauntainer-init.log`.

**GitHub token.** The agent uses `gh` for the GitHub API (5000 calls/h instead of
60), and git over https uses the same token. By default that is your host
`gh auth token`, which usually has write scopes, and the agent runs with
`--dangerously-skip-permissions`. Set `CLAUNTAINER_GH_TOKEN` in `.env` to a
fine-grained token with **public repositories, read-only** access instead.

## Which command when

Always `cd` into a working directory first. It is mounted into the sandbox, and
every result is written there. Your home directory and `/` are refused.

| you want to… | run |
|---|---|
| work interactively, like `claude` | `clauntainer` |
| use opencode instead of Claude Code | `clauntainer --opencode` (or `--harness opencode`, or `CLAUNTAINER_HARNESS=opencode` in `.env`) |
| continue the last session in this dir | `clauntainer -c` (or `clauntainer --resume` to pick one) |
| run a scan unattended | `clauntainer -p "<task>"` (see [Scan a repo](#scan-a-repo)) |
| debug the environment: tools, files, network | `clauntainer --shell` |
| keep the agent off the open internet | `CLAUNTAINER_FIREWALL=1 clauntainer …` |
| add experimental skills (ephyra property-based testing next to fuzzing) | `EXPERIMENTAL=1 clauntainer …` |
| pick up Dockerfile / bin/ changes | `clauntainer --rebuild` |

Anything after the flags goes to the harness: Claude Code (`--model`,
`--output-format`, …) or opencode (`run "<task>"`, `-c`, …).

**opencode** gets the same setup as Claude Code: the same model endpoint, the
skills, `config/CLAUDE.md` (both read from `~/.claude`), the codebase-memory and
claude-mem MCP servers, the claude-mem recorder plugin, the LSP servers,
allow-all permissions and no web search. Its config is regenerated on every
start in `~/.config/opencode/clauntainer.json` (volume `clauntainer-home`).
Claude-Code-only features are absent: the status line and the
checkpoint hint on resume/compact.

## Scan a repo

**Interactive** is the best mode for a first look, because you can steer it:

```bash
cd ~/scans && clauntainer
> audit https://github.com/org/repo, then fuzz its parsers
```

**Unattended**, for long runs (30–90 min). This form survives closing the
terminal and streams progress to a file:

```bash
cd ~/scans
nohup clauntainer -p "Audit https://github.com/org/repo for security vulnerabilities. \
Prove each finding with a PoC and finish with a findings list." \
  --output-format stream-json --verbose > scan.jsonl 2> scan.err < /dev/null &
```

What the agent does (skills `audit → fuzz → verify → exploit → report`):

1. **Set up.** It clones into `audits/<org>__<repo>/src`, checks OSS-Fuzz
   membership, and writes `REPO.md`.
2. **Map input surfaces from the code graph.** `targets.py` ranks the functions
   that reach a sink (memcpy, allocation, decompression, exec, deserialization)
   or take raw bytes, each with its call path from a public entry.
3. **Build** with sanitizers.
4. **Run the static lanes**: semgrep, linters, dependency CVEs, secrets, and
   CodeQL when it is worth it. Leads go to `CANDIDATES.md`.
5. **Fuzz.** It harnesses the deep functions directly as well as the public
   entry. libFuzzer gets `-focus_function` plus a dictionary built from the code
   graph. Crashes are triaged and deduplicated.
6. **Prove each lead** with a re-runnable PoC, run a novelty check against
   GitHub advisories, issues and commits, and mark it CONFIRMED / FP / DEAD.
7. **Calibrate** against 2–3 known CVEs before it trusts a clean result.

For specialist targets the agent loads playbooks from the `domains` skill, a
tree of domain → sub-domain → bug-class checklists that it reads one branch at a
time, so only the branches that apply reach its context. The first branch is
`web3`: EVM (access control, reentrancy, upgradeability, oracles, math and
accounting, signatures, token quirks, MEV, and DeFi types: lending, AMMs,
vaults, staking, governance), Solana, Move, Cosmos, cross-chain bridges and
off-chain keepers/signers. Browse it with
`skills/domains/scripts/tree.py web3 --depth 3`. Add a node with a directory
holding a `NODE.md`, then run `tree.py --check`.

A local checkout works too: `clauntainer -p "audit the repo in ./mylib"`.
For a narrower task, say so ("only fuzz the PNG decoder", "only run semgrep and
deps"). Skills can also be called directly: `/audit`, `/fuzz`, `/report`.

## Watch progress

| what | how |
|---|---|
| interactive session | the status line at the bottom: model │ dir (branch) │ context % │ cost │ firewall |
| unattended: each step as it happens | `tail -f scan.jsonl \| jq -r --unbuffered 'select(.type=="assistant") \| .message.content[] \| select(.type=="tool_use") \| "\(.name): \(.input.command // .input.description // .input.file_path // "")"[0:150]'` |
| unattended: is it still running? | `docker ps --filter name=clauntainer` |
| unattended: did it finish? | `jq -r 'select(.type=="result") \| "\(.subtype) \(.num_turns) turns \(.duration_ms/60000\|floor) min"' scan.jsonl` |
| leads so far | `watch -n 30 'tail -n 15 audits/*/CANDIDATES.md'` |
| fuzz campaigns | `jq -c '{surface,status,stop_reason,execs,cov,crashes}' audits/*/fuzz/*/meta.json` |
| join an unattended run afterwards | `clauntainer --resume` and pick the session |

## Read the results

Everything lands in your working directory, under `audits/<org>__<repo>/`:

| file | what it is |
|---|---|
| final answer | the last `result` event in `scan.jsonl`, or the end of the interactive session: the findings list |
| `FINDINGS.md` | confirmed findings: file:line, class, impact, PoC, novelty verdict |
| `CANDIDATES.md` | the full lead ledger: every lead and its verdict (CONFIRMED / LEAD / FP / DEAD + reason) |
| `poc/C-NN/` | one dir per finding: input builder, harness, `run.sh`, `run.log` |
| `REPO.md` | commit, build command, input surfaces |
| `fuzz/TARGETS.md` | ranked fuzz targets from the code graph |
| `fuzz/<surface>/` | campaign: `meta.json` stats, `crashes/`, `triage/<id>/{seed,report.txt,bt.txt}` |
| `raw/` | raw scanner output (semgrep, gitleaks, deps, codeql) |
| `findings/` | the report, if you asked for one ("write the report"): `README.md` index, one folder per finding, `report.json` |

To re-check a finding yourself:

```bash
clauntainer --shell -c 'bash audits/<org>__<repo>/poc/C-01/run.sh'
```

Treat findings as leads for a human to confirm before anything is reported
upstream. In the end-to-end test the agent's PoCs all reproduced. It still
missed one real bug and reported some low-severity robustness issues.

## Network pentest and CTF

```bash
mkdir -p ~/scans/engagements/lab1 && cd ~/scans
printf '10.10.10.5\n' > engagements/lab1/scope.txt      # one IP/CIDR/domain per line
clauntainer -p "pentest the targets in engagements/lab1/scope.txt"
```

Flow: `recon → scan → verify → web-test / exploit / privesc → report`, with
state in `engagements/<target>/`. Without a `scope.txt` the agent asks before
scanning anything. With the firewall on, add targets with
`CLAUNTAINER_ALLOW_DOMAINS="10.10.10.5"`.

CTF: `clauntainer` then `> solve the challenge in ./chall`. State goes in `challs/<name>/`.

## Configuration

`.env` sits next to the `clauntainer` script; see `.env.example`.

| variable | default | meaning |
|---|---|---|
| `ANTHROPIC_BASE_URL` | required | Anthropic-compatible endpoint (a trailing `/v1` is stripped) |
| `RUNPOD_API_KEY` | required | sent as the bearer token |
| `CLAUDE_MODEL` | required | model name, used for every model tier and for subagents |
| `CLAUNTAINER_CONTEXT_TOKENS` | 512000 | the model's context window |
| `CLAUNTAINER_EFFORT` | unset | `low` / `medium` / `xhigh`; unset sends none |
| `CLAUNTAINER_GH_TOKEN` | host `gh auth token` | GitHub token for `gh` and git |
| `CLAUNTAINER_FIREWALL` | 0 | 1 = default-deny egress |
| `CLAUNTAINER_ALLOW_DOMAINS` | — | extra allowed hosts with the firewall on |
| `CLAUNTAINER_ALLOW_GITHUB` | 1 | 0 = also block GitHub with the firewall on |
| `CLAUNTAINER_CONFIG` | `~/.clauntainer` | Claude config dir on the host |
| `CLAUNTAINER_HOST_AUTH` | 0 | 1 = Claude Code on your host's Claude login instead of the endpoint (same as `--host-auth`; see below) |
| `CLAUNTAINER_HARNESS` | claude | `claude` or `opencode`; `--claude` / `--opencode` override it |
| `EXPERIMENTAL` | 0 | 1 = expose experimental skills: `ephyra` ([property-based testing](https://github.com/datadog-labs/ephyra) for logic bugs, used by the fuzz skill). Otherwise their folders are hidden under an empty mount. |

### Using your Claude subscription (`--host-auth`)

`clauntainer --host-auth` runs Claude Code on the login of the `claude` on your
host instead of the endpoint in `.env` (which then isn't needed). It mounts
your `~/.claude/.credentials.json` into the container and sets none of the
endpoint, model, effort or context variables (nor the image's
`CLAUDE_CODE_DISABLE_*` tweaks), so Claude Code runs with its own defaults
(pick a model with `--model` or `/model`). The file is shared, not copied: if
the container refreshes the token, the host sees the new one. The reverse
doesn't hold: if the host refreshes during a long run, the container keeps the
old file until you restart it. The firewall allows
`api.anthropic.com`, and claude-mem records with Claude Haiku. Claude Code
only (not `--opencode`), and the login must be in that file (not the macOS
keychain).

## How it works

| piece | lives in | persists in |
|---|---|---|
| Claude Code, opencode, git, gh, python3, node, bun, uv, Nix | the image (slim Debian) | rebuild |
| tools the agent installs (`need nmap`, codebase-memory, LSP servers) | `/nix` | volume `clauntainer-nix` |
| venv, caches, wordlists, nuclei templates, code-graph index, claude-mem DB | `/home/claude` | volume `clauntainer-home` |
| Claude config, plugins, MCP servers, sessions | `~/.clauntainer` (= `~/.claude` inside) | host dir |
| skills, and reusable scripts the agent saves to them | `skills/` in this repo (mounted read-write) | host dir |
| agent rules | `config/CLAUDE.md` (mounted read-only) | host dir |
| scan results | your working dir (`audits/`, `engagements/`, `challs/`) | host dir |

- **Tools on demand.** `need <cmd>…` (`bin/need`) installs missing commands from
  nixpkgs into the agent's own profile, with no root and no rebuild. Skill
  scripts call it themselves, and `need --upgrade` updates everything. That
  keeps the image small; each tool downloads once.
- **Privileges.** The agent runs as `claude` (your uid/gid, so files stay
  yours), with every capability dropped, `no-new-privileges`, and no sudo.
  `--dangerously-skip-permissions` is on: the container is the boundary.
- **Firewall (opt-in).** `CLAUNTAINER_FIREWALL=1` starts the container as root
  just long enough to install an iptables allowlist, then drops to `claude`.
  The allowlist covers the model endpoint, the nix/npm/PyPI/crates/Go
  registries, GitHub, OSV and semgrep.
- **Code graph.** The codebase-memory MCP server indexes a repo in seconds.
  The agent queries it for callers, callees, data flow and Cypher.
  `skills/fuzz/scripts/targets.py` uses it to pick deep fuzz targets. In a test
  on a real advisory, harnesses aimed at those targets found 3 bugs in under
  1 s each that whole-file fuzzing missed.

Design notes and background research are in `docs/`.

## Maintenance and troubleshooting

| task | command |
|---|---|
| rebuild after editing `Dockerfile` / `bin/` | `clauntainer --rebuild` |
| update Claude Code and opencode | `docker build --no-cache --build-arg UID=$(id -u) --build-arg GID=$(id -g) -t clauntainer:latest .` |
| update installed tools | `clauntainer --shell -c 'need --upgrade'` |
| redo first-run setup | `rm ~/.clauntainer/.clauntainer-{plugins,lsp,opencode}` |
| reset tools and caches | `docker volume rm clauntainer-nix clauntainer-home` |
| stop a run | `docker stop clauntainer-<pid>` (`docker ps` shows the name) |

- **`X is not set`.** `.env` is missing or incomplete (copy `.env.example`).
- **Every port shows `filtered` with the firewall on.** The target isn't
  allowlisted; set `CLAUNTAINER_ALLOW_DOMAINS`.
- **`codebase-memory` tools are missing.** Check `~/.clauntainer/clauntainer-init.log`,
  then redo first-run setup as above.
- **claude-mem records nothing.** Its recorder uses your model through the
  endpoint's OpenAI-compatible API (`<ANTHROPIC_BASE_URL>/v1/chat/completions`,
  reasoning off), configured on every start by `bin/clauntainer-init` in
  `~/.claude-mem/settings.json` and `.env`. Check the newest log in
  `~/.claude-mem/logs/` inside `clauntainer --shell`. Trivial commands are
  skipped on purpose; real work shows up as observations.
