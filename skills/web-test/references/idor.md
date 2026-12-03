# IDOR / broken object reference

Needs two accounts (creds/a, creds/b). With only one: test unauth→auth and
record the limitation in the ledger.

## Where to look

Any endpoint with an object reference: numeric ids, UUIDs, base64'd ids,
slugs. From recon/web + ffuf hits: `/api/user/<id>`, `/profile?id=`,
`/download/<token>`, order / invoice / report numbers.

## The test

1. Account A: request the resource, save the response (evidence file).
2. Account B (and unauthenticated): same request with A's id.
3. **A 200 is not the hit — the DATA must be A's.** Different data = IDOR.
   Identical data for everyone = public, not a vuln.
4. Method tamper: GET found it → try POST/PUT/DELETE with the same id.
5. Traversal variants: `../../etc/passwd`, `id-1`, `id%2f..%2f`.

## Severity drivers

- Read vs modify vs delete (delete is highest).
- What data: PII / financial vs public-ish.
- Auth level needed (unauth IDOR >> logged-in IDOR).
- Guessability of the reference (sequential id >> 128-bit UUID).
