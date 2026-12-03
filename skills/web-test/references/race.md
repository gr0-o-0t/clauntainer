# Race conditions

## Where to look

State that must not double-apply: balance/debit, coupon/discount, seat/invite
slots, one-time tokens (reset, verify), counters (upvote, stock), "first N get
X" promotions. From the app surface: any POST that mutates a counter or balance.

## The test

1. Read the current state (evidence: save the response).
2. `scripts/race.py <url> -d '<payload>' -H 'Cookie: ...' -n 32`
3. Re-read the state. Expected single application vs actual:
   - balance debited 32x for one intent → DIVERGENT + state proof
   - same response 32x, state changed once → CONSISTENT (server serializes)
4. Re-run once. A race that fires 1/2 times is CANNOT_VERIFY until it
   reproduces — say so in the verdict.

## Notes

- Some apps serialize per session: race two accounts against a shared resource
  (a shared coupon code, a shared seat).
- HTTP/2 multiplexing changes timing — if results differ between runs, note the
  client behavior in the evidence file.
