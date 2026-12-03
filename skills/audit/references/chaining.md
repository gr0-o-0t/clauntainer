# Chaining: combining findings and known bugs for more impact

A low bug that hands an attacker the precondition of another bug is worth more
than both alone: an id leak plus an IDOR that needs the id, an SSRF plus an
internal admin API, a member-only bug plus an unauthenticated way to become a
member. Run this once candidate review is done, before the report.

## 1. Inventory the primitives

Write them to `chains/primitives.md`, a working file (the ledgers stay the record):

    | id | source | needs (role, state, knowledge) | gives (role, data, capability) | AC |

Sources, in this order:

- CONFIRMED findings (FINDINGS.md), at the verifier's LOWEST_ROLE. Include the
  low ones: info leaks, id/token disclosure, open redirects, SSRF to a fixed
  host, self-XSS. They are the usual first links.
- Dependency CVEs from the deps lane that are reachable from the app (a CVE
  in an unreachable dependency is not a link).
- The project's own advisories still open in the tested build:
  `scripts/open-advisories.py audits/<repo> --version <tested version>`. Between
  releases (a master commit) the version is approximate: check in the code that
  each fix is really absent before using it as a link.
- Leads that died only for lack of a precondition ("needs the file id", "needs
  member role", "needs an internal URL"). Record what they were missing; the
  ledger reason often says so.

Not links: legitimate capabilities of a role (ROLES.md). They are the
starting point of every chain, not a link in it. Advisories already fixed in
the tested build, and bugs in versions you did not test, are out of scope.

## 2. Match "gives" to "needs"

For each primitive's `needs`, look for another primitive whose `gives` satisfies
it at an equal or lower starting role. A candidate chain is worth testing only
when its end state is beyond every link alone: a lower starting role, a wider
asset, or a new capability (read → write, member → owner, data → code
execution). "Two Mediums" is not a reason.

Add each candidate chain to CANDIDATES.md as a lead, id `CH-01`, class `chain`:

    | CH-01 | chain: C-B1 ← C-07 (id leak) | ... | chain | LEAD | before: anonymous cannot read member CSVs; after: ... |

The gain line is end to end: the starting role before, the end state after.

## 3. Prove it

- One exploit, `poc/CH-01/exploit.sh`, in the exploit skill's contract, that
  runs every link in order as the starting role. Each link takes what it needs
  from the previous link's output. Nothing in the attack phase is supplied by
  setup: if link 2 needs an id, link 1 must produce it in this run.
- A control step per link boundary: show the later link fails without the
  earlier one's output (no id → 404), so the chain is what does the work.
- Known links (advisories, dependency CVEs) are exercised on the same build
  and lab configuration, not assumed from the advisory text.
- Verify with the verify skill's chain prompt, by a fresh subagent.

## 4. Score and report it

- A chain is its own finding in findings.json with `"chain": [<members>]`
  (finding ids, ledger ids, GHSA/CVE ids) and its own vector for the end-to-end
  attack. Members keep their own entries and scores.
- At least one member must be new (a finding in this report). A chain made only
  of known bugs is not a new vulnerability: put it in design_notes.
- The vector is the whole attack: PR from the starting role, AC:H if any link
  is AC:H, the end state's impact. It must score above every member, or it is
  not a chain finding: say "could be combined with …" in the members' impact.
- `fix_diff` fixes the new link; check.py fix shows that breaks the chain.
