# Integration dossier: feat/request-queue

- Task: one queue for all agent requests, with race mode and off-scope reminders; retry failed safety alerts
- Worktree: `~/worktrees/bbh-request-queue`; base (origin/beta): `557450d5`; merge target: beta
- Pairs with AI Policies `feat/request-queue-rules` (merge this one first)

## Why

Ryushe's answers to the 2026-12-31 agent behavior audit. Agents split the program's rate by hand and got it
wrong, nobody told them when they were off scope, and 13 safety alerts never arrived.

## What changed

- `request_queue.py` + `request_queue_addon.py`: loaded by `mitm_lane.py` and `browser_provisioner.py`.
- `bbh` prints queue notices for the agent that owns the proxy.
- `program_config.py` also reads `rate_limit.conf` one folder up, where five programs keep it.
- `safety_incident.py`: retries, and a `retry` command.
- Skills: agent-proxy, race, chromium-test, public-artifacts, bunny.

## Limits

- Proxies already running keep their old behavior until they restart.
- The shared 8080 lane, `--proxy none`, and a hand-started `mitmdump` aren't queued.

## Next

Full suite, merge to beta, remove this file.
