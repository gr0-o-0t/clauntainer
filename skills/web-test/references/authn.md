# Authentication playbook

## Sessions & tokens

- JWT: decode (base64). `alg: none`? HS256 with a weak secret (hashcat/john
  against the signing key)? `kid` injection? Expired token still accepted?
- Session cookie: regenerated after login? (session fixation). HttpOnly/Secure/
  SameSite are informational — report the fixation/rotation issues only.
- Tokens echoed in URLs or response bodies where they can leak (logs, referrer,
  a JS global).

## Password reset

- Request the reset link; is the token sequential / predictable? (increment and hit)
- Does GET vs POST matter? Does the token survive a second request?
- Host-header injection: set `Host: attacker.tld` in the reset request → where
  does the link go? (password-substitution chain)

## Login mechanics

- Rate limit: 20 rapid failures — locked? throttled? (test small, record the threshold)
- User enumeration: distinct responses or timing for unknown vs known user.
- Default creds: check the tech from recon (admin/admin on the admin panel,
  pi/raspberry, toor — a short list, one curl each).
- Auth bypass patterns: `Authorization: Bearer null`, trailing dot/slash on the
  auth endpoint, `X-Forwarded-For: 127.0.0.1` to an allowlisted origin.
