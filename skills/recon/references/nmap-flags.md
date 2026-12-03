# nmap in this sandbox

The agent runs as a non-root user with **all capabilities dropped** (the
entrypoint drops them right after installing the egress firewall). Consequences:

| scan type | flag | works as the agent? |
|---|---|---|
| Connect (TCP) | `-sT` | yes — the default here |
| SYN (TCP) | `-sS` | no — needs `CAP_NET_RAW` |
| UDP | `-sU` | degraded — open vs open\|filtered often indistinguishable |
| Service version | `-sV` | yes (slower) |
| OS detection | `-O` | unreliable without raw sockets |
| Host discovery | default | ICMP usually blocked → always `-Pn` |

## Defaults (what the preset uses)

- `-sT -Pn -T4 --min-rate 500 --max-retries 2 --open --reason` — fast enough
  for a lab, gentle enough not to trip rate limiters or drop connections.
- Top 1000 TCP ports on the first pass; follow up with service detection on the
  small interesting port list:
  `nmap-preset.sh <ip> --top 60 --services` (or re-scan the exact ports).

## Footguns

- Behind a load balancer / firewall: `-Pn` is mandatory or nmap skips the host.
- `--reason` is on by default here — keep it; it explains filtered ports.
- A whole scan coming back `filtered` usually means this container's default-deny
  egress firewall is blocking the target, not that the target is quiet. Check
  `scope.txt` / the allowlist before concluding.
- Don't run `-p-` (65k ports) on a first pass — ~50x slower for little signal.
- Raw-socket features (`-sS`, good `-sU`, `-O`) are only available in a
  host-level run, not from inside the agent.
