---
name: verify
description: Adversarial verification of scan hits and candidate findings: dedupe, independent re-testing with evidence files, verdict ledger. Use before reporting any finding, or when asked to validate, confirm, or triage a vulnerability. Mandatory for every finding — the report renderer refuses findings without a verdict.
argument-hint: "<engagement-dir>"
---

# Verify

Input: rows of `scan/hits.md` and/or leads in CANDIDATES.md / FINDINGS.md,
inside the engagement or audit dir.

**This step is a gate, not a formality.** The agent (or lane) that found a lead
never verifies it. A lead becomes CONFIRMED only through a verdict block in
`verify/verdicts.md` written by a fresh subagent; `report/scripts/render.py`
refuses any finding without one.

## Steps

1. **Dedupe first** (cuts verifier spend 2–4x): group by (vuln class, endpoint /
   function). One verifier per unique class+endpoint — not per scanner row.
2. **PoC lint**: `scripts/evidence.py check-poc <dir> <poc-files…>` must pass
   before a verifier is spent (see "PoC rules").
3. **Fan out** (in batches; ≤10 background operations in total, CLAUDE.md rule 7):
   one subagent per candidate (fresh context), each receiving ONLY
   the candidate row, the evidence/PoC paths, the lab bring-up command, and the
   matching verifier prompt below: paths, not pasted content. Verifiers must
   not see the finder's narrative, severity guess, or novelty claim, and each
   returns only its verdict block; everything else stays in files.
4. **Verdict**: each candidate ends in exactly one of
   `TRUE_POSITIVE | FALSE_POSITIVE | NOT_A_VULN | CANNOT_VERIFY`. CANNOT_VERIFY
   is an acceptable answer — never force a binary. `NOT_A_VULN` = the behaviour
   is real but crosses no privilege boundary (intended, or the same role can do
   it legitimately). Hard rules, also enforced by render.py:
   - LEGIT_EQUIVALENT `yes` or `partial` → not TRUE_POSITIVE unless DELTA names
     a concrete thing the legitimate path cannot do. "The operator believed the
     guard covered it" is not a delta.
   - INTENT `documented: …` → NOT_A_VULN, unless the docs are contradicted
     (`INTENT: contradicted: <cite> — <why>`).
   - REACHABILITY `unreachable: …` (no caller, or the path always throws) → never
     a scored finding; it goes to design_notes or ruled_out.
5. **Record**: append each verdict block to `verify/verdicts.md`. The
   TRUE_POSITIVE rows become CONFIRMED in FINDINGS.md — using the verifier's
   lowest role and impact, not the finder's — with an evidence file attached.

## Verifier prompt — scanner hits (network engagements)

    You are an adversarial verifier. Your default assumption is that the scanner is WRONG.
    Finding: {id}
    Candidate: {host}{path} — {template / vuln class}
    Evidence: {file paths} — read them; query, don't cat.

    1. Re-derive the claim yourself: replay the exact request (curl/python, saved to poc/).
    2. Hunt for the protection the scanner missed (auth check, WAF, parameterization, CSRF).
    3. Check the exclusion list in references/exclusion-rules.md.
    4. Verdict block (required, exact format) — see "Verdict block".

## Verifier prompt — code-audit leads (OSS repos, authz/logic bugs)

    You are an adversarial verifier. Your default assumption is that the finder is WRONG
    and over-stated the impact. Prove or disprove it on a FRESH lab.
    Finding: {id} — {one-line claim: who does what to reach which asset}
    Code: {file:line}   PoC: {poc paths}   Lab: {lab up command}

    1. Fresh lab, no prior state. Re-run the finder's PoC; then rewrite any step that is not
       something the attacker can do from their own session: lab-only helpers
       (nonce minters, debug-auth, fixture scripts), direct DB/file edits, admin
       actions inside the attack phase. Obtain every credential/nonce/token the way
       that role really gets it (the page or endpoint that prints it to them).
    2. Lowest real role: run the attack as the claimed role AND one role below.
       Report the lowest role for which it works end to end.
    3. Legitimate equivalent: can that role (or a lower one, or anonymous) reach the
       SAME outcome through a normal, intended path? If yes → NOT_A_VULN.
    4. Intended / long-standing: `git log -S'<check or call>' -- <file>` and
       `git blame -L` on the line; read nearby docs/tests. Behaviour that is old,
       documented, or tested-for is not a new bug.
       Design-intent sweep (→ INTENT): read the comments/JSDoc around the sink and
       in the module that owns the control (e.g. the SSRF policy builder), the
       package README, SECURITY.md and the config docs. Grep the package for
       `by design|intended|backwards compat|exempt|does not pin|trusted|requires control of`.
       Cite what you found; if the behaviour is documented as intended, the verdict
       is NOT_A_VULN unless you can show the docs are contradicted.
    4b. Boundary and reachability (→ BOUNDARY, REACHABILITY): name the principal and
       the process/host on each side of the boundary crossed, with a citation (how
       the component is deployed: wrapper, sandbox service, container). Trace a
       caller chain from a real entry point to the sink; code with no caller, or
       that always throws first, is unreachable. A PoC that loads the component
       outside its real deployment wrapper proves the mechanism only, never the
       impact: impact then needs a run inside the wrapper, or the verdict is
       CANNOT_VERIFY.
    5. Other paths to the same primitive: grep for other entry points reaching the
       same sink. A lower-privileged existing path makes this a duplicate, not novel.
    5b. Weakness: pick the CWE from the mechanism (what is built wrong), not from
       the bug-class keyword; an unencoded path segment is CWE-116 (OWASP A03:2021
       Injection) even when it ends as a request. List every endpoint your re-run
       hit in DEMONSTRATED_PATHS; impact may name others only with "could".
    6. Attacker gain, as before/after: "before: role R cannot <X>; after: R can <X>".
       "A check is missing" is not a gain. No gain → NOT_A_VULN.
    7. Check references/exclusion-rules.md. Write your re-run as poc/{id}/exploit.sh in
       the exploit skill's contract (references/lab-exploits.md there: own test data,
       control step, one RESULT line, exit 0/1/2) and save its output as verify/{id}.out.
       Read references/evidence-pitfalls.md before trusting any check in it.
    8. Verdict block (required, exact format) — see "Verdict block".

## Verifier prompt — chains (CH-xx)

    You are an adversarial verifier. Your default assumption is that the chain is
    stitched together by setup, not by the attack.
    Chain: {id} — {members in order} — {end-to-end gain}
    PoC: poc/{id}/exploit.sh   Lab: {lab up command}

    1. Run the code-audit prompt's steps 1-7 on the chain as a whole, from the
       starting role.
    2. For each link boundary: is the value the next link needs produced by the
       previous link in this run? A value from fixtures, a lab helper, the DB or a
       hard-coded constant breaks the chain at that point.
    3. Control per boundary: rerun the later link without the earlier link's output;
       it must fail. If it succeeds, the earlier link adds nothing.
    4. Known links (GHSA/CVE): confirm they are present in this build (the fix is
       absent in the code) and work in this lab's configuration.
    5. Gain: the end state must exceed every member alone (lower start role, wider
       asset or new capability). Otherwise NOT_A_VULN as a chain.
    6. Verdict block as below; REACHABILITY lists the whole chain, link by link.

## Verdict block

    FINDING: <id>
    VERDICT: TRUE_POSITIVE | FALSE_POSITIVE | NOT_A_VULN | CANNOT_VERIFY
    CONFIDENCE: <0-10>
    LOWEST_ROLE: <anonymous | role name | n/a>
    GAIN: <before/after sentence, or "none">
    LEGIT_EQUIVALENT: <path that already allows it (yes/partial: …), or "none found (checked: …)">
    DELTA: <required unless LEGIT_EQUIVALENT is "none…": what this path does that the legit one cannot>
    INTENT: <"none found (checked: <files, greps>)" | "documented: <cite>" | "contradicted: <cite> — <why>">
    BOUNDARY: <principal + process/host on each side, e.g. "member user in n8n main → n8n host process"; cite>
    REACHABILITY: <"reachable: <entry> → … → <sink>, file:line each" | "unreachable: <why>">
    DEMONSTRATED_PATHS: <endpoints / handlers / files the re-run actually exercised, space-separated>
    REPRO: <exact command that demonstrates it on a fresh lab, e.g. bash poc/<id>/exploit.sh>
    RATIONALE: <2-5 sentences citing file:line or response fields>

## PoC rules (enforced by `evidence.py check-poc`)

- A PoC has a setup phase (fixtures as admin, allowed) and an attack phase. Mark
  where the attack starts with a line containing `ATTACK` in a comment
  (`# --- ATTACK ---`). After it, only the attacker's own session acts.
- No lab-only helper anywhere in the attack phase. List the lab's helpers
  (nonce minters, auth shortcuts, fixture endpoints) one per line in
  `<dir>/lab-helpers.txt`; the lint also has built-in defaults.
- No direct DB or filesystem edits in the attack phase (SQL, `wp eval`,
  `sqlite3`, `docker exec`, writing into the webroot).
- Each PoC runs against a fresh lab and ends with exactly one result line:
  `RESULT: VULNERABLE` (exit 0), `RESULT: NOT VULNERABLE` (exit 1) or
  `SETUP ERROR` (exit 2). A setup failure must never look like a pass or fail.
- `.sh` PoCs pass `bash -n` and `shellcheck -x -S warning`, and every `source`
  fails hard (`|| { echo "SETUP ERROR: ..."; exit 2; }`); check-poc checks all three.
- Checks that pass by accident, racy fixtures, rate limits:
  `references/evidence-pitfalls.md`. Each one has burned a real audit.

## Rules

- No finding without an evidence file:
  `scripts/evidence.py attach <dir> <finding-id> <files...>` (hashes and appends
  to FINDINGS.md; idempotent).
- An executable witness (a crash, a leaked value, a second account's data) beats
  a written argument. "The docs say it's vulnerable" is CANNOT_VERIFY at best.
- Severity comes from the verifier's LOWEST_ROLE and GAIN, not from the
  vulnerability category. Compute CVSS with the report skill's calculator —
  never by hand.
