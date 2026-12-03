# Exclusion rules (default NO to reporting)

1. Volumetric DoS / "server is slow" — unless a bounded PoC reproduces a
   deterministic resource-exhaustion primitive.
2. Test/dev-only code paths not reachable in production — prove reachability first.
3. Outdated dependency version without a reachable known CVE — a banner is not a vuln.
4. Framework auto-escaping in effect — demonstrate a bypass before reporting XSS/SQLi.
5. User input flowing into an LLM prompt — a prompt-injection vector, not a code
   vuln; report it as such, at the severity the LLM's privileges justify.
6. Missing rate limit, absent headers, verbose errors — the informational bucket.
7. A vuln that requires local admin to trigger, on a remote-service finding.
8. Self-confirmation: "I saw it in the scanner output" without an independent replay.
9. Findings outside scope.txt — park them, don't verify them.
10. Duplicates of an already-CONFIRMED finding (same class + endpoint + root cause).
11. Race conditions that diverge only once and cannot be reproduced 2/2 runs.
12. Subdomains/assets that aren't actually live (stale DNS, parked CNAME).
13. "CVE-20XX-YYYY affects this product" without confirming exact version/config.
14. Default-credential hits on an endpoint you can't authenticate to from scope.
15. Anything the evidence file doesn't show — if it's not in the file, it didn't happen.
16. Findings you cannot re-demonstrate in under 5 minutes with the saved PoC.

## Code-audit rules (OSS repos)

17. Lab shortcuts in the attack: a lab-only helper (nonce minter, auth shortcut,
    fixture endpoint) or a direct DB/file edit between setup and trigger. Redo the
    step the way the attacker really would, or drop the claim it supports.
18. A legitimate equivalent exists: the same role (or a lower one, or anonymous)
    reaches the same outcome through an intended path. Not a vuln.
19. Intended or long-standing behaviour (old, documented, covered by tests) with
    no privilege boundary crossed. Hardening note at most.
20. "A check is missing" with no before/after attacker gain. Missing nonce or
    capability checks are findings only when they let someone do what they
    otherwise cannot.
21. A primitive already reachable by a lower role through another entry point:
    report the lower path (or nothing), not this one as "new".
22. Fuzzer/oracle verdicts whose detector was never validated on known-bad and
    known-good inputs, or whose harness emits warnings/errors.
