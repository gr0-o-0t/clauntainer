# Evidence pitfalls

Each of these made a check pass or fail for the wrong reason in a real audit.
Read before writing a PoC check, an exploit's result test, or a step's
`expected` output.

## Checks that pass by accident

- `jq length` on an error object: `{"code":"rest_forbidden","message":...}`
  has length 2, so "expected 2 results" passes on a 403. Select the field you
  mean (`jq -c '[.[].id]'`, `jq -r .code`) and check the HTTP status too.
- grep on JSON-escaped output: the body has `http:\/\/host\/x`, so
  `grep 'http://host/x'` finds nothing and a leak reads as "not vulnerable".
  Decode first (`jq -r`), then grep.
- A variable overwritten later: `OUT=$(attack)` ... `OUT=$(cleanup)` ...
  `[ -n "$OUT" ]` tests the cleanup. Use one name per value and test it right
  after it is set.
- Exit codes through pipes: `curl ... | jq` returns jq's status; a failed
  request looks like success. Check `$STATUS` or use `set -o pipefail`.
- Empty matches empty: an expected value that is empty or `null` matches a
  request that failed. Compare against a value only a real leak can produce
  (a marker string the setup planted).
- A helper file that failed to load lets the script call same-named system
  commands: with `lib.sh` missing, `step` is "command not found" and `login`
  runs `/bin/login`, and the script carries on to an exit code that reads as a
  result. Every `source` needs `|| { echo "SETUP ERROR: ..."; exit 2; }` (or an
  earlier `set -e`); check-poc and check.py reject one without.
- Testing a copy that doesn't ship: checks ran the workspace exploit, while the
  packaged copy resolved `../../lab` to a path that doesn't exist. The report
  skill's render.py now runs the shipped copies by their documented command.

## Racy fixtures

- Cron and background jobs (wp-cron pings, queue workers, cache warmers)
  change fixtures at random times between setup and attack. Make setup
  deterministic: turn the job off in the lab and record it in
  `reproduce.non_default_settings`, or wait for the job to finish and check
  its effect before attacking.
- Sequential ids and "first item" assumptions break when an earlier run left
  data behind. Every run starts from a fresh lab; still look things up by a
  marker the run created rather than assuming id 1.

## Rate limits and flood windows

- Comment floods, login throttles, 429s: the second run in a row fails for a
  reason unrelated to the bug. Detect it (status code, the app's message),
  wait out the window or retry, and print that you did (`step "rate limited,
  waiting 15s"`), so the log shows why the run took longer.
- A rate-limited request must never fall through to `not_vulnerable`: treat
  it as `die` (setup error) if retrying does not clear it.

## Lab confusion

- A server left from an earlier run still answers on the port, so the
  "patched" run tests the old build. `lab/up.sh` must refuse to start while the
  port answers, and record the real server PID.
- Lab-only helpers that hand out nonces or tokens give the attacker something
  their role cannot get, so the finding's role comes out wrong. Get every
  token the way that role really does.
