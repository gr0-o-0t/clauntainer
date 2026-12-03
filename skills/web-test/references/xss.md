# XSS playbook

Order: reflected (fastest) → stored → DOM sinks.

## Reflected

1. Find the reflection: the param's value appears in the response (curl + grep,
   or a replay loop).
2. Identify the context, then break out of it:
   - HTML body: `<svg/onload=alert(1)>`
   - HTML attr, double-quoted: `" onmouseover="alert(1)`
   - HTML attr, single-quoted: `' onmouseover='alert(1)`
   - JS string: `';alert(1);//`
   - URL / redirect param: usually NOT XSS — check how the value is used first.
3. WAF bypass: HTML entities (`&#60;svg`), double encoding, event substitution
   (`onerror` on img, `onload` on svg, `onanimationstart`), case (`<ScRiPt>`).
4. Proof: the payload must EXECUTE — a title tooltip, a fetch to your OOB host,
   a visible alert. Reflection without execution is not a finding.

## Stored

Same context matrix, but the payload persists (comments, profile, product
names). Verify it fires for a **second user** — that's what makes it high.

## DOM

Grep the app's JS for sinks: `innerHTML`, `document.write`, `eval`,
`location =` assigned from `location.search` / `location.hash`, `postMessage`
without an origin check. A sink fed by attacker-controlled source, with no
sanitizer between, is the vuln — prove it by driving the source (URL fragment /
query) and observing the sink execute.
