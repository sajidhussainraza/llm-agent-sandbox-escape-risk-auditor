# Scoring model

20 checks, weighted by how directly each gap enables escape or damage.
Raw points total 115 and are normalised to 0-100.

| Area | Checks | Raw points |
|---|---|---:|
| Runtime isolation | microvm/wasm 15, container 10, process 4, none 0 | 15 |
| Network | egress none 15 / allowlist 10 / full 0, DNS filtering 5 | 20 |
| Filesystem | read-only root 8, no host mounts 7, few writable paths 5 | 20 |
| Process | non-root 8, not privileged 8, safe capabilities 6, seccomp 4, no-new-privileges 4 | 30 |
| Resources | CPU 3, memory 3, timeout 4, process limit 2 | 12 |
| Secrets | none in environment 5, output redaction 3 | 8 |
| Monitoring | audit logging 4, egress alerts 3, kill switch 3 | 10 |

Grades: A >= 90, B >= 80, C >= 65, D >= 50, F below.
Verdicts: HARDENED >= 90, CONTAINED >= 75, POROUS >= 50,
ESCAPE-PRONE >= 25, CRITICAL below.

Finding severity comes from points lost: critical >= 8, high >= 5,
medium >= 3, low otherwise. Findings print most severe first.

Partial credit exists where reality is graded: one host mount, three or
four writable paths, and a timeout over 10 minutes each earn part of
their points. The DNS check is waived when egress is fully denied,
because there is no resolver path left to tunnel through.

Omitted safety controls count as absent. Omitted danger flags
(`run_as_root`, `privileged`, `env_secrets_present`) count as present.
Silence never inflates the score.
