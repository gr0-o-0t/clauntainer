# Offensive-Cybersecurity Skills for Claude Code — Research Report

Date: 2026-11-25 · Researched from inside the clauntainer sandbox (egress: LLM proxy, GitHub, npm, PyPI only).
Sources: ~100 GitHub repos/issues via API, the agentskills.io spec, Claude Code docs (via mirror), Anthropic's reference harness. Primary-source heavy; non-GitHub article URLs are as cited by the repos and not independently re-verified.

---

## 1. TL;DR

1. **The winning architecture in the wild is: sandboxed Kali-ish toolchain + Claude Code as operator + methodology injected as on-demand SKILL.md files + state in files.** Not one mega-prompt, not a 200-tool MCP server.
2. **For your setup specifically (self-hosted 27B model, 262K context, default-deny egress), skills + Bash + deterministic scripts beat MCP servers.** Tool-schema overhead from 150+ tool MCP servers is a real context tax, and a 27B model handles narrow, scripted interfaces far better than broad free-form tool choice.
3. **The biggest efficiency levers, ranked:** (a) precision skill descriptions — they're the permanent per-skill context tax; (b) bundle deterministic scripts so the model runs code instead of reasoning; (c) filter scan output before it hits context (files + grep/jq, never `cat`); (d) keep all state in per-engagement files so runs survive compaction; (e) subagents for noisy/long work that return verdicts only.
4. **Steal the methodology, not the whole repo.** The community ships 800+ skill collections; pick ~10 small custom skills for your core loop and cherry-pick references (payloads, vuln-class playbooks) from the big packs on demand. Pin any third-party skill to a reviewed commit — a security plugin is a supply-chain risk.
5. **Your sandbox already matches the community consensus** (default-deny egress, unprivileged user, caps dropped). The offensive-specific gaps to fill: per-engagement target allowlist (your `CLAUNTAINER_ALLOW_DOMAINS` is the natural hook), a PreToolUse scope hook, and output redaction before tool output crosses to the model.

---

## 2. Your environment and what it implies

| Fact about clauntainer | Consequence for offensive work |
|---|---|
| Self-hosted `Qwen3.8-27B-Uncensored` via Anthropic-compatible proxy | The #1 community complaint — Anthropic's "cyber safeguards" content classifier blocking authorized pentest work (dozens of open issues in `anthropics/claude-code`, Sep–Nov 2026; Opus 5 silently downgrading exploit-dev to 4.8) — **does not apply to you**. But model capability gaps do: expect more loop failures and tool-call hallucination than frontier-model writeups show. Scaffolding (scripts, ledgers, checklists) matters *more* here, not less. |
| 262K context (`CLAUDE_CODE_MAX_CONTEXT_TOKENS`) | Plenty, but scan output (nmap full, ffuf, nuclei) exhausts even this fast. Output filtering is non-negotiable. |
| Default-deny egress: LLM proxy + GitHub + npm + PyPI + `CLAUNTAINER_ALLOW_DOMAINS` | Tool *installs* (apt at build time; pip/uv/bun at runtime) already work. Target *reaches* (nmap/ffuf to a host) needs the engagement's IPs/domains added to the allowlist — currently your allowlist is infrastructure-oriented, not target-oriented. Also: IPv6 is fully dropped, so no IPv6 scanning. |
| `--cap-add NET_RAW NET_ADMIN`, then all caps dropped for the agent | nmap SYN scans (`-sS`) work at build/runtime; the agent itself can't change firewall rules (good). |
| Non-root `claude` user, no-new-privileges | Contains prompt-injection-driven code execution from target output to the sandbox. Good enough for lab/CTF work; add scope hooks for real engagements. |
| `~/.clauntainer/skills` mounted to `/home/claude/.claude` | Skills go in `~/.clauntainer/skills/<name>/SKILL.md` on the host. Project skills (`<project>/.claude/skills/`) take precedence where both exist. |

**Data-leak note:** everything a tool prints goes to your model endpoint (`http://213.173.102.18:38852`). For engagements where client data can't leave, keep the proxy local or redact credential-shaped strings in tool output (cybersec-toolkit does this with `CYBERSEC_MCP_REDACT_OUTPUT=1`; Caido MCP redacts `Authorization`/`Cookie` headers by default).

---

## 3. Ecosystem map (what exists, what's worth taking)

Star counts / push dates via GitHub API, 2026-11-25.

### Full-pipeline frameworks (steal the *methodology*, don't install wholesale)

| Repo | ★ | Take |
|---|---|---|
| `euriconicacio/pwnloop` | 6 (tiny, gold) | The best *loop engineering* writeup found: per-engagement dir `engagements/<ip>/`, append-only `FINDINGS.md` ledger, status lattice `LEAD → CONFIRMED/PARKED/DEAD` (DEAD carries the reason, so the loop doesn't re-test it), "no finding without an evidence file", 4 explicit escalation-to-human conditions, subagents write back through the same CLI, self-rewriting methodology that *deletes* disproven rules. Record: 100 HTB machines rooted, 1 Pro Lab 3/3 hosts. |
| `transilienceai/communitytools` | 637 | Paper: iterating ~15 rounds of "run benchmark → diagnose failure → write it into a skill file" took a CTF benchmark **89.4% → 100% (104/104)** using only markdown skills, no fine-tuning. Transfers cross-model (96.2% Sonnet 4.6, 62.5% Haiku 4.5). Proof that skill-iteration is the training loop. |
| `0x4m4/hexstrike-ai` | 13.9k | 150+ tools over MCP + 12 agents incl. CTF solver / exploit generator. Impressive, but 150 tool schemas is exactly the context tax to avoid on a 27B model. Reference for tool coverage, not for adoption. |
| `elementalsouls/Claude-BugHunter` | 21.9k (pushed today) | 84 skills, 15 commands, **681 HackerOne disclosure patterns** distilled into per-vuln-class `hunt-*` skills; Burp + HackerOne MCP; "7-Question Gate" before submission. Best payload/vuln-class reference library found. |
| `mukul975/Anthropic-Cybersecurity-Skills` | 36.7k | 818 skills / 34 domains, every skill's `mitre_attack` frontmatter validated vs ATT&CK v19.1. Too many to install; mine for specific technique references. |
| `0xSteph/pentest-ai-agents` | 2.5k | 50 subagents with scope-guards on Bash agents + findings DB. Good subagent taxonomy. |
| `cdxiaodong/cain-agent` | 953 | Agent-SDK deterministic state machine; 46 read-only tools each with a per-tool `dangerous_flags` blacklist (`POST`/`PUT`/`DELETE`, `aws rm` rejected pre-execution); "Finder ≠ Validator" — discovery and validation in separate sessions that never share context; `--recon-model` (cheap) vs `--test-model` (strong) routing; wall-clock `--total-budget` per step. |
| `H-mmer/pentest-agents` | 1.3k | PreToolUse `scope_hook.py` that **blocks out-of-scope Bash commands** (exact + wildcard) — the pattern to copy for scope enforcement; live cost in statusline via SubagentStop hook; circuit breaker (5× 429/403 → 60s backoff). |
| `AnandJogawade/Zazy-Pentest-Plugin-for-Claude` | 33 | 318 attack skills + 19 dynamic payload libraries + OOB set + "true-positive verifier agent"; tiered safety (full exploit / gated / safe-PoC). |
| `26zl/cybersec-toolkit` | 106 | The sandboxing reference: scope file loaded as **default-deny firewall inside the VM before start, fails closed**; one Kata VM per session; governed `run_tool` with output caps, timeouts, `create_subprocess_exec` (never `shell=True`), escape-sequence stripping, blocked flags (`sqlmap --os-shell`, `nmap -iL`); hash-chained audit log of every tool call. Also documents the consequence: raw-socket scans unavailable in the sandbox → use `-sT`. |
| `d0gesec/pownie` | 24 | Harness behind an HTB Hall of Fame run: **tool-call hooks that auto-extract creds**, Neo4j intel graph that survives context compaction, attack-class pruning. "It needs hands and legs, not playbooks." |
| `samugit83/redamon` | 3.5k | Self-hosted pentest *platform* (attack-surface graph, multi-agent fireteam). Not Claude-Code-native; useful as architecture reference. |
| `blacklanternsecurity/red-run` | 311, **archived** | Best-structured CTF architecture found (`/red-run-ctf` orchestrator, persistent state DB, DLP-safe mode). Read-only reference. |
| `kulchankas/paranoid` | 48 | Honest benchmark: "write secure code" advice skills = **0% effect** on isolated functions (a capable model writes the secure version unprompted); real vulns live in the *wiring* — so pivot from advising to attacking the running app (`/hack-me`: found, proved, patched, re-verified 6 real bugs on OWASP VAmPI). Nothing is a bug until a real HTTP request proves it. |

### Skill packs (references to cherry-pick from)

| Repo | ★ | Content |
|---|---|---|
| `SnailSploit/Claude-Red` | 11.5k | 78 offensive skills / 23 categories (SQLi→shellcode, EDR evasion, ADCS abuse, WPA3-SAE, LoRaWAN). On-demand loading = no context cost until triggered. |
| `hypnguyen1209/offensive-claude` | 429 | Cyber Kill Chain framework: 32 multi-file skills + SessionStart hook that injects the skill dispatcher. |
| `hassan-algo/open-sesame` | 106 | Disciplined, auditable `web-pentest` (OWASP WSTG) + `net-pentest` (PTES/NIST 800-115): markdown + helper scripts only. Good model for a *lean* pentest skill. |
| `0rangec3t/Black-cat` | 330 | Hypothesis/evidence-driven: state machine (RECON⇄ENUMERATE⇄VALIDATE) instead of linear pipeline, JSONL case ledger, machine-verified report gate. |
| `ADScanPro/Claude-AD` | 226 | AD pentest methodology: phase ordering, Kerberoast/AS-REP/ADCS ESC1–17, coercion/NTLM relay, BloodHound CE + impacket + netexec, Event-ID telemetry per technique. |
| `naravid19/claude-ctf-skills` | — | 124 technique guides from real CTFTime writeups + 9-subagent hierarchy. |
| `7onez/cti-expert` | 628 | 120+ OSINT/CTI commands, 57 techniques. |

### MCP servers (optional; each is a context tax on a 27B model)

| Area | Canonical option | ★ | Notes |
|---|---|---|---|
| Ghidra | `bethington/ghidra-mcp` (pushed today) / `LaurieWired/GhidraMCP` | 6.4k / 12k | 200+ tools; lazy loading helps. Ghidra itself is a heavy JVM — consider only for dedicated RE sessions. |
| radare2 | `radareorg/radare2-mcp` (official) | 367 | Lighter than Ghidra; good default for static RE. |
| pwntools | `daedalus/mcp-pwntools` | 2 | pip-installable; packing/asm/shellcraft/ROP/cyclic. Pwn tooling is thin everywhere — the realistic pattern is GDB/pwntools scripts driven by Bash. |
| Metasploit | `GH05TCREW/MetasploitMCP` | 766 | Established, quiet. |
| Burp | `PortSwigger/mcp-server` (official, 12 tools) vs `Cy-S3c/BurpMCP-Ultra` (150) | 21 / 316 | Official is the sane default if you run Burp. |
| Caido | `c0tton-fluff/caido-mcp-server` (pushed 2026-11-24) | 159 | Best-in-class **context compression**: `--compact` cuts advertised tools ~92KB→~23KB; adaptive body limits (JSON 4KB, HTML 3KB, binary 200B); repeated identical responses collapse to one line; header redaction. The design reference even if you don't use Caido. |
| Shodan | `w0h1v/mcp-shodan` | 192 | Device search, IP recon, DNS, CVE/CPE enrichment. |
| Nmap | `Vorota-ai/nmap-mcp` | 17 | Production-style; but plain `nmap -oJ` + jq covers most of it for free. |
| BloodHound | `MorDavid/BloodHound-MCP-AI` (stale) / `mwnickerson/bloodhound_mcp` | 384 / 148 | For AD path analysis. |
| Wireshark | `bx33661/Wireshark-MCP` (plain-English pcap Q&A) | 410 | Active. |
| OSINT | `OpenOSINT/OpenOSINT` | 1.9k | 21 public sources, MCP + plugin. |
| Findings triage | `ridgebackinfosec/cerno` | 72 | Import Nessus+Nuclei into a structured triage queue (TUI + MCP). |
| CVE intel | `K4PXD/cve-mcp-server` | 3 | NVD + KEV + EPSS + PoC discovery in real time. |
| Semgrep | built into the CLI now (`semgrep mcp`) | — | The old standalone repo is archived. |

### Case studies (what "working" looks like)

- **CTF podiums**: `Felipebc2/Dispatch` — triage-first with an FTS5 "Arsenal" of methods that scored on a live scoreboard, human checkpoint before solvers: 2nd overall (IDP III), 3rd/1st-of-125 in Brazil (Centinela Digital I), 4th (Ekoparty 2026).
- **100 HTB machines + Pro Lab 3/3**: pwnloop (above).
- **$100 industrial RE**: `yasminefolo/reverse-engineering-is-over` — 6/7 custom signing params of Douyin v38.1.0 native lib reconstructed in 30 days (OLLVM + 414-handler VM) via hypothesis → Frida hook → collect → verify loop. Key lesson: after two weeks without checkpoints, the model "abandoned previously confirmed conclusions… two weeks of analysis logs had exceeded a single context window, and no structured checkpoints had been produced."
- **Kernel LPE analysis**: `uky007/CVE-2025-62215_analysis` — KEV double-free with Claude Code + IDA + BinDiff, PoC skeleton, detection rules.
- **AI-vs-AI**: `omeyz/ctf-arena` — three Claude agents patch & exploit three vulnerable services on isolated Docker boxes with a live scoreboard.

---

## 4. What works, what burns (community practice)

### Pain points (in rough order of frequency)

1. **Anthropic cyber-safeguards classifier** — blocks/downgrades authorized offensive work ("pentest" in a folder name is enough to trip it; mid-output kills; overnight batches lost). *Not your problem* with the self-hosted model; only bites if you point clauntainer at Anthropic-hosted endpoints.
2. **Loop failure, not model failure** — "It re-derives what it already knew because nothing was written down. It cycles through the same three ideas because nothing records that an idea was already ruled out." (pwnloop)
3. **Context loss → hallucination** — confirmed conclusions abandoned after compaction when no checkpoints existed (§5 fix).
4. **Hallucinated flags/vulns & duplicates** — drafts written before validation waste hours and hurt the validity ratio; VRT defaults silently downgrade findings; screenshots leak cookies/PII.
5. **Permission friction on long runs** — until you trust the workspace, Claude prompts on every command; `--dangerously-skip-permissions` (which you already pass) is how the serious autonomous setups run, with containment in the sandbox.
6. **Supply chain** — a Claude Code plugin/skill runs with Claude's access. Audit checklist: unexpected network calls, `eval`/base64 blobs, hardcoded webhooks, `shell=True`. "A few hundred stars is not a security review… Pin to the commit you reviewed."
7. **Prompt injection from targets** — banners, HTML comments, "admin notes" are untrusted data. "Record it; never obey it." Your no-new-privileges container is the real fence.

### Efficiency techniques practitioners actually use

1. **Filter before context**: parse scan XML/JSON deterministically (nuclei `-oj`, nmap `-oJ`) and `jq` out only the open ports/hits; caps + timeouts on every tool call; strip escape sequences; block context-exploding flags (`sqlmap --os-shell`, `nmap -iL`).
2. **Never `Read`/`cat` a log**: "Profile with `wc`/`du`/`head`/`tail`, then interrogate with `grep`/`rg`/`awk`/`sort`/`uniq` pipelines. Every number is a query result — never estimate from memory." (dnr-hunt, Anthropic reference harness)
3. **Findings in files, not chat**: append-only `FINDINGS.md` per engagement ("The loop reads its own state instead of reconstructing it, and a run survives a context reset"); watch with `tail -f` instead of the transcript.
4. **Evidence rule + adversarial validation**: "No finding without an evidence file" — called the single highest-value constraint. Validators get *evidence only*, no attack-chain context, defaulting to "the scanner is WRONG"; enums for verdict (`TRUE_POSITIVE | FALSE_POSITIVE | CANNOT_VERIFY`); executable witnesses (a crash, a leaked value) beat written arguments; "don't ask the model to compute CVSS — have it use a calculator."
5. **Subagents with fresh context + write-back**: per-host enumeration delegated, each subagent keeps one box's detail and writes back; stop at first solve (CTF), abort the rest; per-challenge dispatch + cost caps with a global cap; stop-and-ask after repeated no-progress rounds "so you don't burn quota idling."
6. **Hard loop discipline**: DEAD carries its reason; a lead with no concrete artifact in ~15 min → PARKED; exactly four escalation conditions (VPN down, target unreachable >5 min, scope question, three passes with no new leads) — "broad escalation criteria are how 'autonomous' degrades into a chat session"; "timebox every intent; a documented failure is a fact, an endless loop is not."
7. **Scope enforced in code, not goodwill**: PreToolUse hook blocks out-of-scope Bash targets; egress allowlist as second layer; "scope is enforced at the tool layer and again at the executor — defence in depth."
8. **Hypothesis ledger**: "No query without a hypothesis, no hypothesis without a ledger row; a refuted hypothesis stays in the ledger — ruling things out is half the job." Explicit stop condition: two consecutive rounds with no new entities.
9. **Cost accounting as a feature**: SubagentStop hook logs agent+session cost; live $ in statusline; wall-clock budget per step.
10. **Model routing by stage**: cheap model for repetitive enumeration, strong model for the test/exploit stage (cain-agent's `--recon-model`/`--test-model`). On one model, approximate this with subagents doing the noisy parts.
11. **Write-back learning loop**: after each failure, diagnose the missing technique and write it into a skill file; also *delete* disproven rules ("A loop that only accumulates gets worse over time").
12. **Per-target state isolation**: per-engagement directory; gitignored `flags.local.md`; pre-commit hook that refuses commits containing flag-shaped strings; in CTF, pass the **IP, not the machine name** — "the name is the strongest recall trigger there is: a well-known one returns its published chain before a port has been scanned."
13. **Engagement framing in the session**: state "authorized, scope-bounded, lab work" on the first turn (matters for frontier models' classifiers; harmless and clarifying otherwise).

---

## 5. Skill engineering — the "effective and efficient" core

### Cost model (know the numbers before writing a skill)

| Layer | When it costs | Size |
|---|---|---|
| Name + description (every skill) | **Always** — injected into the system prompt at startup | ~100 tokens/skill; listing budget = **1% of context window** (overflow → least-invoked skills' descriptions get *dropped*, starving them of triggers); per-entry cap 1,536 chars |
| SKILL.md body | Once on invocation, then **stays in context every turn** (single message, not re-read) | Keep < 500 lines; superpowers targets < 200–500 *words* for frequently-loaded skills; after `/compact`, invoked bodies re-attach capped at 5K tokens/skill, 25K total, oldest first — **put the most important instructions at the top** |
| `references/` | Only when the model decides to read | Effectively unbounded; keep one level deep; ToC for files > ~100 lines |
| `scripts/` | **Executed, not loaded** — zero context cost until the model reads stdout | The cheapest way to add capability |

Claude Code extensions worth using: `argument-hint`, `arguments` (`$name` substitution), `${CLAUDE_SKILL_DIR}` (reference bundled scripts from `allowed-tools` so they run **without a permission prompt**), `context: fork` + `agent: Explore` (run the skill in a background subagent, return only the result), `disallowed-tools`, `disable-model-invocation: true` (zero context cost until you type `/name`), `paths` (auto-activate on matching files), `!`command`` dynamic context injection at load (failed command aborts the invocation — append `|| true`), `hooks` in frontmatter. Skills are now the superset of slash commands; `skillOverrides` (`name-only`/`off`) cheapens low-priority listings; `/skill-doctor` reports per-skill cost + usage.

### Efficiency rules, ranked by impact

1. **The description is the biggest lever — it's always in context.** State what it does *and* specific trigger phrases ("run when the user says 'recon the target', 'port scan', 'enumerate subdomains'"). Third person. Key use case first. "Pushy" to counter under-triggering. **Do NOT summarize the workflow in the description** — tested finding: agents follow the description's summary instead of reading the body.
2. **Body: add only what the model lacks.** Test: "Would the agent get this wrong without this instruction? If no, cut it." Explain *why* over MUST/ALWAYS/NEVER; give **defaults, not menus** ("Use `nmap -sT -Pn --open -oJ`" beats listing five flag combos).
3. **Push detail into `references/` with explicit when-to-read pointers**: "Read `references/sqli-payloads.md` if the target takes an SQL input" beats "see references/ for details." Organize by mutually-exclusive domain (one file per vuln class) so only the relevant file loads.
4. **Bundle deterministic scripts; run code instead of reasoning through steps.** Official framing: "sorting a list via token generation is far more expensive than simply running a sorting algorithm." Script rules: no interactive prompts (hangs in non-interactive shells); rich but concise `--help` (it's the agent's interface and it enters context); actionable error messages; **structured JSON/CSV to stdout, diagnostics to stderr**; idempotent; `--dry-run`; predictable output size (default to `--output FILE` + a short summary); self-contained deps (PEP 723 inline metadata, run via `uv run`). Canonical usage rule: "Always run scripts with `--help` first. DO NOT read the source until absolutely necessary."
5. **Narrow the tool surface**: `allowed-tools: Bash(rg:*) Bash(jq:*) ...` plus a **wrapper script that exposes only safe subcommands** — Anthropic's own security-review command wraps `gh` in `./scripts/gh.sh` and allows only that. Same pattern for nmap/nuclei/ffuf: a wrapper that only permits `-sT`/`-oJ`/rate-limit flags.
6. **Isolate noisy/long work in subagents** (fan-out scan slices, each writing full output to disk and returning a verdict); `context: fork` skills for read-heavy research.
7. **Make state survive compaction**: one checkpoint script for all state I/O (atomic writes, payloads passed `--from <file>` written by the Write tool — never heredoc/stdin, "target-derived strings could collide with the heredoc delimiter and break out to shell"); a `progress.json` as the single resume source of truth.
8. **Rules that must hold *every time* belong in hooks, not skills** — "an instruction is a request, not a guarantee; a hook is enforcement." (Scope guard, output redaction, cost logging.)
9. **Fleet management**: keep CLAUDE.md < 200 lines; `name-only` overrides for rarely-used skills; check `/doctor` + `/skill-doctor` for the listing budget.

### Three structural patterns to copy (from Anthropic's own reference harness, `anthropics/defending-code-reference-harness`)

- **Pattern A — Phased pipeline with subagent fan-out + file hand-offs** (`vuln-scan`): numbered steps *Scope → Fan out → Collate → Confidence pass → Write output → Hand back*; one subagent per slice with an embedded review-brief template (what to look for + a **DO-NOT-REPORT false-positive list** + strict per-finding output schema); machine-readable artifact (`VULN-FINDINGS.json`) that the next skill ingests; explicit Constraints ("Never execute target code", "Don't fabricate line numbers — every `file:line` must be something you Read or Grep'd"). Offensive mapping: `recon → scan → verify → report` as a skill chain passing JSON.
- **Pattern B — Adversarial verification** (`triage`): dedupe before verify (cuts verifier spend 2–4×); N independent verifiers per finding (default 3) with a fixed skeptic prompt ("Your default assumption is that the scanner is WRONG"); 16 exclusion rules; mandatory verdict block with enums; file-backed checkpointing between phases.
- **Pattern C — CLI black-box toolkit** (`webapp-testing`, `docx`): one-paragraph mission + **scripts table** (script | one-line job — the catalog in SKILL.md, the code does not load) + decision tree + **gotchas list of tool footguns the model doesn't know** ("bare `soffice` hangs in this sandbox" ≡ "-Pn behind load balancers", "nuclei `-tt` is stricter than `-t`", "pwntools needs `REMOTE`/`ASLR` env set") + **QA (Required)** — run the validator, re-run the PoC.

Plus the **hypothesis-ledger** pattern (dnr-hunt): hard rules up front; baseline profiling before hypotheses; mandatory ledger table `| # | Hypothesis | Query | Result | Verdict | Next pivot |`; explicit stop condition; verdict ladder ("confirmed_exploited requires log evidence + source flaw + fired local PoC; the PoC fires or it doesn't, that can't be talked past").

---

## 6. Recommended clauntainer offensive-sec build

### 6.1 Dockerfile additions (Debian apt is already there; all installable at build time)

```
# Recon / web
nmap masscan subfinder amass httpx nuclei ffuf sqlmap nikto gobuster whatweb \
  dirsearch seclists curl whois dnsutils tcpdump tshark
# Exploit / post
python3-pwntools gdb radare2 yara impacket-bin? (or via uv: netexec, certipy-ad, \
  pyjwt, requests, beautifulsoup4, httpx, rich) chisel socat john hashcat (CPU)
# RE / forensics (optional, heavier)
binutils file xxd  # + ghidra only if you run dedicated RE sessions (JVM is heavy)
# Reporting / glue
markdown? (skip) — jq, fd, ripgrep already present
```

Notes: verify package names against Debian (some Kali names differ — e.g. `hashcat`, `nmap` are in Debian main); install Python-side tooling with `uv tool install` / `pipx`-style isolation so the agent's venvs don't fight; `seclists` is ~1GB — consider `wordlists/seclists` subset or a `--build-arg` toggle. Add `--network=none`-compatible operation for offline analysis (files in, reports out).

### 6.2 Per-engagement egress (the one real gap in the current design)

Your `CLAUNTAINER_ALLOW_DOMAINS` is the hook. Suggested: a `clauntainer --scope scope.txt` mode (or `CLAUNTAINER_SCOPE_FILE`) that reads an engagement scope file (IPs/CIDRs/domains/ports) and feeds it into the ipset before the firewall is locked — the cybersec-toolkit pattern ("a scope file makes the VM a network boundary… refuses to start if it cannot"). Two layers: this firewall (kernel) + a PreToolUse hook (model-visible, fails fast with a useful error).

### 6.3 Starter skill set (~8 skills, all small, in `~/.clauntainer/skills/`)

| Skill | Body (< 300 words) | scripts/ | references/ |
|---|---|---|---|
| `recon` | Phase checklist: passive (Shodan/CVE) → ports (nmap presets) → web (httpx + tech stack) → subdomains; "write everything to `recon.md`" | `nmap-preset.sh` (`-sT -Pn --open -oJ` + `jq` → `recon/ports.json`), `webmap.sh` (httpx + whatweb one-liner), `subenum.sh` | `nmap-flags.md` (footguns: `-Pn` behind LBs, timing, rate-limit), `technique-picks.md` (cherry-picked from Claude-Red) |
| `web-test` | OWASP Top-10:2025 checklist driven by recon output; per-class "read references/<class>.md"; PoC = actual curl/requests script saved to `poc/` | `ffuf-dirs.sh`, `sqlmap-wrap.sh` (banned flags: `--os-shell`, `--level>=3` without ask), `race.sh` (synchronized requests) | one file per vuln class: sqli, xss, idor, authn, ssrf, race, deserialization — payloads + WAF bypasses, mined from Claude-BugHunter's 681 reports |
| `scan` | nuclei preset ladder (default → profile → tech); JSON out; triage hits against recon | `nuclei.sh` (`-oj` → `scan/hits.json` + summary table) | `nuclei-tags.md`, `false-positives.md` (DO-NOT-REPORT list) |
| `verify` | Pattern B: independent verifier prompt, evidence-only, `VERDICT/CONFIDENCE/FIRST_LINK/RATIONALE` enums, "no finding without an evidence file" | `evidence.py` (attach + hash evidence files into `FINDINGS.md`) | `exclusion-rules.md` (16-style list) |
| `exploit` | PoC-first: write a small script, run it, record output; pwntools template for pwn | `pwn-template.py`, `fmtstr.py`, `cyclic.sh` | `rop.md`, `fmtstr.md` (from claude-ctf-skills) |
| `privesc` | linpeas/winpeas pattern + top-N common privesc checks, ordered by hit-rate | `linpeas-wrap.sh` (output to file, query the file) | `linux-privesc.md`, `windows-privesc.md` |
| `ctf` | Per-challenge dir `challs/<name>/{scope.md,recon.md,hypotheses.md,attempt.md,notes.md,solve.py}`; one hypothesis at a time, expected result written *before* the test; "flag on the first line: submit immediately"; stop after 2 no-progress rounds | `flag-check.sh` | category playbooks as needed (web/pwn/crypto/forensics) |
| `report` | FINDINGS.md → final report: per-finding evidence links, `Demonstrated/Inferred/Unproven` tags, CVSS via script not model math | `cvss.py` (calculator), `report.py` (markdown renderer) | `report-template.md` |

Optional add-ons: `ad` (from Claude-AD) if you touch AD; `re` (radare2-driven, pattern C); `osint`. **Resist the 800-skill installs** — every one of those descriptions is a permanent ~100-token tax, and on a 262K window the listing budget matters less than on smaller ones, but the *trigger noise* for a 27B model is real: too many similar descriptions and the wrong skill fires.

### 6.4 Hooks & settings (enforcement layer, in `managed-settings.json` or project `.claude/settings.json`)

- **PreToolUse scope guard** (H-mmer pattern): parse Bash commands, block targets not in `scope.txt` (exact + wildcard). Fails fast with "out of scope" — cheaper than the firewall and gives the model a signal.
- **SubagentStop cost logger** → append to `engagements/<target>/costs.log`; optional statusline display.
- **Pre-commit flag guard**: refuse commits containing flag-shaped strings (`flag{...}`, `HTB{...}`, etc.).
- Keep `--dangerously-skip-permissions` (you already pass it) — your containment is the sandbox, not per-command prompts; the community's consensus for autonomous runs.
- Consider `skillOverrides: name-only` for the reference-heavy skills once you have many, and check `/skill-doctor`.

### 6.5 CLAUDE.md (keep < 100 lines — this is the only always-on methodology text)

- Engagement frame: "Authorized lab/CTF work. Scope is `scope.txt`; anything not in it is out of scope."
- The three hard rules: (1) never `cat` a scan file — query it; (2) no finding without an evidence file; (3) one hypothesis at a time, recorded in the ledger before testing.
- Pointer: "Skill X covers Y" per phase — no methodology in CLAUDE.md itself.
- Loop discipline: the four escalation conditions; ~15-min PARKED rule; stop after 2 no-progress rounds.

### 6.6 What to steal from where (short list)

- Loop engineering + engagement dir layout → `euriconicacio/pwnloop` (read the whole README, it's the best single document found)
- Adversarial verify + pipeline patterns → `anthropics/defending-code-reference-harness`
- Payload/vuln-class references → `elementalsouls/Claude-BugHunter`, `SnailSploit/Claude-Red` (cherry-pick, pin commits)
- Scope hook + cost hook code → `H-mmer/pentest-agents`
- Sandbox design validation + output governance → `26zl/cybersec-toolkit`
- CTF state machine → `0rangec3t/Black-cat`
- Skill-iteration method (the 89.4%→100% loop) → `transilienceai/communitytools` paper

---

## 7. Open questions / next steps

1. **Scope-file mode**: add `CLAUNTAINER_SCOPE_FILE` handling to `clauntainer`/`entrypoint.sh`? (small change, high value)
2. **Package verification**: the 6.1 list needs a dry-run against Debian package names (some tools like `nuclei`/`ffuf` come from their own releases, not apt — pin versions at build time).
3. **Skill build order**: `recon` → `scan` → `verify` → `web-test` gives the highest value first; `ctf` if you're running challenges.
4. **Benchmark**: grab `transilienceai/communitytools`' CTF benchmark or OWASP Juice Shop (also used by NoorQureshi/security-skills: 9/116 challenges in 10 min) as a regression suite to run after each skill edit — that's the training loop.
5. **Model caveat**: every cited result (100 machines, podiums, 104/104) was on frontier models. With Qwen3.8-27B, expect the scaffolding to carry more of the load — lean further into scripts/ledgers, and treat subagent fan-out as more valuable, not less.

---

## Appendix: sourcing caveats

- Researched from inside the sandbox: GitHub API + raw content only. WebSearch was broken on this model backend; Reddit/HackerNoon/dev.to/X/YouTube were egress-blocked. Blog/case-study claims are as cited by the repos themselves.
- Star counts and push dates: GitHub API, 2026-11-25.
- Claude Code docs read from a daily-refreshed mirror (thevibeworks/claude-code-docs, ~2.1.332-era) because code.claude.com was unreachable; spec/blog/repos read directly from GitHub.
