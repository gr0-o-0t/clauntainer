# findings.json schema

Paths are relative to the engagement dir. `#` comments are explanations, not
JSON. A bare list of findings (no top level) is accepted for network
engagements with no lab.

    {
      "scope": "In scope: ... Out of scope: ... Dates: ... Authorization: ...",
      "source": "src",                  # code audits: checkout at the tested commit
      "reproduce": {                    # rendered once as "Reproducing the findings"
        "about": "What the lab runs and where, the users and passwords, tools needed.",
        "up": "bash lab/up.sh",         # fresh install each start; diff paths appended = patched build
        "down": "bash lab/down.sh",
        "helpers": "lab/helpers.sh",    # shell functions the manual steps use (login, api, ...)
        "non_default_settings": [       # [] when the lab uses the defaults
          {"setting": "Settings > Discussion > pingbacks off",
           "reason": "wp-cron pings at random times, which made C-09's setup racy"}
        ]
      },
      "findings": [ {
        "id": "F-001",
        "title": "Any user can read other users' notes by id",       # who can do what
        "asset": "notes service: GET /notes/<id> (src/app.py)",      # URL/host/repo@sha + path
        "weakness": {"cwe": "CWE-639", "name": "Authorization bypass through user-controlled key (IDOR)",
                     "owasp": "A01:2021 Broken Access Control"},     # owasp: when a Top 10 category fits
        "cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",        # score + rating are computed
        "status": "Demonstrated",                                    # Demonstrated|Inferred|Unproven
        "description": "3-5 short sentences: what is wrong, where, why it is reachable.",
        "impact": "Who gains what, under which preconditions, and what is NOT exposed.",
        "root_cause": {
          "summary": "One or two sentences on why the code does this.",
          "code": [{"file": "app.py", "lines": "43-49"}]             # under "source"; "10-12,20" ok
        },
        "steps_to_reproduce": [                                      # copied from a real run
          {"action": "As alice, create a note.",
           "command": "A=$(login alice)\napi \"$A\" /notes '{\"text\":\"secret-plan\"}' | jq -c .",
           "expected": "{\"id\":1,\"owner\":\"alice\",\"text\":\"secret-plan\"}"},
          {"action": "As bob, list bob's own notes. Alice's note is not there.",
           "command": "B=$(login bob)\napi \"$B\" /notes | jq -c .", "expected": "[]"},
          {"action": "As bob, fetch note 1 by its id.",
           "command": "api \"$B\" /notes/1 | jq -c .",
           "expected": "{\"id\":1,\"owner\":\"alice\",\"text\":\"secret-plan\"}",
           "ignore": ["\"created\":\"[^\"]*\""]}                     # extra regexes masked before comparing
        ],
        "exploit": "poc/F-001/exploit.sh",                           # exploit skill contract
        "recommendation": "Return 404 unless the note's owner is the caller, in the GET /notes/<id> handler.",
        "fix_diff": "poc/F-001/fix.diff",                            # applies with git apply in "source"
        "fix_marker": "blocked: not the note's owner",               # code audits: the patched run must print it
        "positive_control": "bash poc/F-001/owner-can-read.sh",      # optional: legit use works when patched,
                                                                     # under the attack's non-default settings
        "attachments": [
          {"path": "poc/F-001/exploit.sh", "description": "exploit: prints RESULT: VULNERABLE"},
          {"path": "raw/F-001-exploit-output.txt", "description": "exploit on the unpatched and patched builds"}
        ],
        "audit_notes": "Long analysis, dead ends, history. In report.json only."
      } ],
      "design_notes": "Markdown: hardening notes and design facts that are not findings.",
      "ruled_out": [
        {"id": "C-04", "title": "Sanitizer output changes on a second pass", "reason": "Cosmetic; no role gains anything."}
      ]
    }

Notes:

- `fix_marker`: the exploit prints it (in the `not_vulnerable` message) only
  when the fixed check is what stopped it. check.py fix calls a patched run
  without it an ERROR, so a fix that "works" because the proxy or a lab mock
  got blocked never passes.
- `positive_control` runs under the same non-default settings as the attack
  (guard on, proxy set, ...), not the defaults: it shows the fix leaves
  legitimate use working in the setup the finding needs.
- `weakness.owasp` is `Axx:2021 <exact name>`; render.py knows the ten
  names (A05 is Security Misconfiguration, A10 is SSRF). Pick the CWE from the
  mechanism (what is built wrong: an unencoded path segment is CWE-116 /
  A03, even when the result is a request to the same host), not from the
  bug-class keyword.
- `calibration`: `{"advisory": "GHSA-…", "differences": {"AC": "why ours is L"}}`.
  Required when `novelty` names a related advisory (sibling, variant,
  incomplete fix, GHSA-…). render.py reads that advisory's vector from
  `raw/calibration/advisories.json`, shows it next to ours, and refuses any
  metric (AV AC PR UI C I A; CVSS 4 AT:P counts as AC:H) that differs without
  a reason under `differences`.
- `simulated_preconditions`: list of the state the PoC fakes because an
  attacker cannot create it (e.g. "clears resumeToken to recreate a pre-2.14
  wait"). Required when the exploit mentions simulating; with it, AC:L is
  refused unless `ac_justification` explains why.
- `chain`: list of members, in attack order, for a finding that combines
  others (audit skill's references/chaining.md): finding ids in this file,
  ledger ids, or GHSA-/CVE- ids. render.py refuses a chain with an unknown
  member, with no member that is a finding in this file, that scores no higher
  than every member finding, that is AC:L while a member finding is AC:H
  (without `ac_justification`), or that drops a member's
  `simulated_preconditions`.
- `reachability` starting with `unreachable` or `none` is refused: code with
  no caller, or that always throws, goes in `design_notes` or `ruled_out`.
- Don't write `severity` or a score: render.py derives both from the vector and
  refuses a hand-written `severity` that disagrees.
- `expected` is compared exactly after masking dates, hex tokens of 12+
  characters and the step's `ignore` regexes. Keep output small and stable
  (`jq -c .field`, `grep -c`), and never pipe through something that turns an
  error into a plausible value (see the verify skill's evidence pitfalls). For a
  secret in the output, write it masked in `expected` and add an `ignore` regex
  that matches both.
- findings/report.json (output) is each finding with `severity: {rating, cvss_version,
  cvss_score, cvss_vector}` in place of `cvss_vector`, and `verification` from
  checks.json.

## OSS audit fields (audit/fuzz pipeline)

For repo audits (`audits/<org>__<repo>/`), add to each finding:

    {
      "repo": "org/repo", "version_commit": "<sha from .audit.json>",
      "file_line": "src/parse.c:6", "function": "parse",
      "class": "stack-buffer-overflow",          # sanitizer bug class / vuln type
      "novelty": "genuinely new" | "known CVE, new instance/path",
      "novelty_evidence": ["raw/novelty/verdict-F-xxx.txt"],
      "reachability": "untrusted input via <entrypoint>",
      "tier": "T1" | "T2" | "T3",               # exploit/memory-corruption.md ladder; JSON only
      "poc": { "command": "./bin poc/seed.bin", "seed": "poc/seed.bin",
               "marker": "POC-TRIGGERED" }       # machine use; repeat it as the last
    }                                            # step, marker as its "expected"

Set `asset` to `org/repo@<sha> src/parse.c:6`.

CVSS for libraries: judge `AV` by consumption: a lib reachable through the
consumer's network → `AV:N`; only via local file → `AV:L`; use `S:C` when the
vulnerable component and the impacted component differ (the library vs the app
embedding it). GitHub advisories also publish CVSS 4.0: cite the advisory's
vector when a known-CVE comparison exists, and keep our computed v3.1 as the
primary score.
