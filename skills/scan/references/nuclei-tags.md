# nuclei tags & narrowing

List what's available: `nuclei -tl` (template tags), `nuclei -st` (stats).
Tag names drift between template versions — check `-tl` before relying on one.

## Commonly useful focused passes

| goal | --tags |
|---|---|
| tokens & credentials in responses | `exposures,token` |
| JWT issues | `jwt` |
| misconfigured cloud / object storage | `cloud,exposures` |
| subdomain takeovers (run on the subdomain list, not URLs) | `subdomains,takeover` |
| SSRF-prone endpoints | `ssrf` |
| info-disclosure files (`.git`, `robots.txt`, backups) | `exposures,misconfiguration` |

The severity filter is orthogonal: `--severity high,medium` cuts most low/info
noise on its own and is worth applying to any large target set.

## Custom templates

Drop a `.yaml` into `scan/custom/` and pass `--tags` alongside or copy the
template path into the wrapper's call — useful for engagement-specific checks
(default creds for the target's tech stack, internal hostnames in responses).
The format is documented at the top of any bundled template, e.g.
`~/nuclei-templates/http/technologies/` (templates live in the home volume).
