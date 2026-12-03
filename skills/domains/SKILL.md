---
name: domains
description: Load specialist audit playbooks from a tree of security domains, on demand. Use after the audit (or recon) skill has set up the workspace and you need to hunt a specific class of bugs, or the target belongs to a specialist domain, e.g. "audit these smart contracts", "check this DeFi protocol / bridge / Solana program", or when the generic lanes found nothing and you need domain-specific hypotheses. Current roots: web3.
---

# Domains — playbooks loaded one branch at a time

The tree under `tree/` holds one playbook per security domain, nested from
broad to narrow (`web3` → `web3/evm` → `web3/evm/reentrancy`). Only this file
is in your context at startup. Load a node only when the target's code shows
that the node applies. Never read the whole tree.

## Navigate

```bash
S=~/.claude/skills/domains
$S/scripts/tree.py                      # roots, one line each: path + "when" signals
$S/scripts/tree.py web3 --depth 2       # a subtree, still one line per node
```

1. **Pick a root** by matching its `when:` line against REPO.md (languages,
   manifests, entry points). If nothing matches, don't load anything: the
   generic audit lanes are the right tool.
2. **Read the root's `NODE.md`.** An inner node has a triage section: what to
   detect, how to set up the toolchain, the domain's threat model and PoC
   format, and which child to open for which sign in the code. Do its setup steps
   once per workspace.
3. **Go down only where the code shows the child applies.** Check its `when:`
   signs with `rg` on `src/` or with the code graph, not from memory. A child
   whose signs are absent is SKIPPED, with the reason, not read.
4. **Leaves are the hunts.** Each leaf lists the bug patterns, where to look,
   the tool assists, and the usual false positives. Each leaf you take becomes
   one manual lane (audit skill: prompt saved to `lanes/<leaf-slug>.prompt.md`).
   Paste the leaf's path into the lane prompt so the subagent reads it itself.
   Don't summarize the leaf into the prompt.

Budget: at most 5 leaves at a time (lanes count toward the 10-background-op
limit). Take the leaves that touch the most value first: where the assets
are, then the code paths that move them.

## Record coverage (REPO.md, `## Domains` section)

One row per node you considered, including skipped ones:

```
| node | status | why / result |
| web3/evm | LOADED | foundry repo, 14 .sol files |
| web3/evm/reentrancy | DONE | 3 external-call sites, C-04 LEAD, rest guarded |
| web3/evm/upgradeability | SKIPPED | no proxy/delegatecall/initializer in src |
```

The report uses DONE and SKIPPED rows as "what was ruled out". After a
resume, the checkpoint skill reads this table instead of re-triaging.

## Leads

Leads go in CANDIDATES.md like any other lead. The class column is the leaf
path (`web3/evm/oracle`), and every lead then follows the audit skill's
candidate review (gain check, novelty, PoC, a fresh verifier). Where a domain
needs its own PoC format (e.g. a Foundry fork test), the domain's root or inner
node says so.

## Growing the tree

A new node is a directory with `NODE.md`:

```
---
name: <path relative to tree/, e.g. web3/evm/reentrancy>
when: <one line: concrete code/manifest signs that this node applies>
---
```

Never name it SKILL.md: the harnesses would list it at startup. The body of
an inner node is triage plus setup. Children are found from the
subdirectories, so don't list them by hand. A leaf's body is the hunt
checklist, at most about 120 lines. Split a leaf into children when it grows
past that. Run `scripts/tree.py --check` after any edit. When you learn a
reusable pattern on an engagement, add it to the leaf it belongs in. Add a
new root's name to this skill's `description:` "Current roots" list.
