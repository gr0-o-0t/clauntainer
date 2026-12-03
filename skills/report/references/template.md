# Report writing guide

render.py handles the layout; this is the bar for the content. The reader is a
busy engineer who was not there: they should be able to triage from the summary
table, reproduce from the steps alone, and check every claim against an
attachment.

## Report level

1. **Scope statement**: what was in scope (from scope.txt), what wasn't,
   dates, the authorization line. This paragraph is what makes the report
   defensible.
2. **Summary table**: rendered, sorted by CVSS score. If a row's title doesn't
   say who can do what, fix the title.
3. **Reproducing the findings** (`reproduce`): the lab, users, tools and the
   shared helpers (login, api) are defined here once. Findings use the helpers
   and never redefine them. Every lab setting that differs from a default
   install is listed with the reason.

## Per finding

| part | the bar |
|---|---|
| **title** | Plain language: who can do what, under ~80 chars. "Authors can find other users' private posts", "Any customer can read all orders through /api/orders", not "SQL Injection Vulnerability Identified". |
| **asset** | The exact thing to point a tool at: full URL + method, host:port, or `org/repo@sha path:line`. Add the version/build if known. |
| **weakness** | The most specific CWE that fits (CWE-89, not CWE-20 or CWE-707), its common name, and the OWASP Top 10 category when one fits (web/API). |
| **severity** | The vector only; the script computes the score and rating. Pick each metric from what the PoC needed (the verifier's LOWEST_ROLE for PR), not from the bug class. |
| **description** | 3–5 short sentences: what is wrong, where (endpoint + parameter), why it is reachable. No background on what SQL injection is. |
| **root_cause** ("Why it happens") | One or two sentences, then the real vulnerable lines as `file` + line range (render.py reads them from the checkout). Pick the few lines that show the missing check, not the whole function. |
| **steps_to_reproduce** | Start from a fresh lab and the shared helpers. One action per step, including a control step showing the data is hidden through the normal path. Every step has a copy-pasteable command and the `expected` output copied from a real run (check.py compares them). Placeholders like `$B` are set in an earlier step. |
| **impact** | 1–3 sentences: who (attacker precondition) gains what, to which data or users, as demonstrated, and what is NOT exposed. Name the data. Say "could" only for the part that was not demonstrated, and label it. |
| **recommendation** | The concrete change in this codebase: the function, the API to use, the config line. "Validate input" or "follow best practices" fails the bar. Code audits: a minimal `fix_diff` that check.py has shown stops the exploit. |
| **attachments** | A short table: the exploit, the fix check output, and any raw request/response, log or sanitizer output a claim relies on. One line each saying what the file shows. |

## Voice

- Past tense, plain statements, no hedging: "The parameter is injectable", not
  "it appears the parameter may potentially be vulnerable".
- No filler: no "It was discovered that", "It is important to note", "This
  vulnerability poses a significant risk", or a closing summary that repeats
  the description. If a sentence can be deleted without losing a fact, delete
  it.
- No invented consequences: "full system compromise", "reputational damage" or
  "regulatory fines" only when shown or quoted from the client.
- Code, paths, parameters, headers and payloads in backticks.
- No internal jargon: lane, tier, gain, nopriv, pass-1, LEAD, verdict labels.
  Say "an anonymous visitor", "the first audit pass", "what the attacker gets".
  render.py refuses the common ones outside backticks.
- Long analysis (history, dead ends, version archaeology) goes in
  `audit_notes`, not the report body.
- Demonstrated vs Inferred is load-bearing: readers act on Demonstrated rows
  and schedule Inferred ones. Tag accordingly.
- No secrets: mask tokens/cookies/keys in every command and quoted response
  (`eyJhbGc...MASKED...`), in attachments too.
- Every number in the report came from a script or a saved output, never an
  estimate.

## Before you render

Read each finding as the client would:

1. Could someone run the steps, in order, without asking a question?
2. Does each claim in description and impact point to a step or an attachment?
3. Would the recommendation, applied as written, make the last step's
   `expected` stop happening?
