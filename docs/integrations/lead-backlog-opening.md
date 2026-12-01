# Integration dossier: feat/lead-backlog-opening

- Task: goal and campaign runs open with the program's ranked lead backlog, worked by testing it (BBH half: plan carries the backlog, leads rank by status and impact, status counts it)
- Kanban: unavailable on this host (`hermes` CLI not installed); Ryushe directed the build directly on 2026-12-01
- Worktree: `~/worktrees/bbh-lead-backlog`
- Branch: `feat/lead-backlog-opening`
- Base (origin/beta): `acb85e5a16…`
- Implementation commits: `345d889f77`, `28f54936d5`
- Merge target: beta
- Companion change: ai-policies `feat/lead-backlog-opening` (the freshness exception, named at every owner and lint-pinned)
- Spec: conversation 2026-12-01 ("log out-of-lane leads, work the ranked backlog first at goal/campaign start, rank by impact, show the count in /status")

## What changed

`scripts/goal_router.py`: `plan`/`init` carry `leads_backlog` — the program's
open public leads, filtered to `--class` when given and, for a focused `--url`
goal, to leads on that host — `active` before `candidate` before
`needs_recheck` (operator-blocked, last), then impact high, medium, untagged,
low, ten shown. Opening steps (broad, focused, continuation): work the backlog
first by re-observing each surface and sending the recorded next discriminator
(or recording why not), then the `live-map` handoff for each worked lead's
class, then fresh mapping. Reads MapStore only; never contacts a target; still
prints when the store is unavailable.

`agents/leads.py`: `create --impact` stores the `impact-<level>` tag;
`search --rank` lists leads in goal-opening order (honors `--status`);
`summary` counts open leads by status and class for `/status`. No new status.

Skill text: `bug-goals` (plan paragraph, broad/focused/continuation sections,
per-lead disposition), `leads` (goal-start exception, Impact on the card,
mechanical order), `hunter-loop` + `freshness-and-memory.md` (exception stated
as tested-not-read), `bunny-collaborative` (routes to) +
`bunny/references/dispatch.md` (hunter packets carry the ranked class backlog,
scoped to leads touching the hunter's surface), `status`.

## Tests

- `tests/test_lead_backlog_opening.py` (ranking incl. medium and
  active-low-before-candidate-high, class+host filter, continuation step,
  no-store, not-applicable modes, `--rank --status`, class labelling with extra
  tags), `tests/test_lead_backlog_guidance.py` (doctrine pins).
- Focused run over the 17 test files touching these paths: 136 passed,
  25 subtests, via the beta checkout's `.venv` linked into the worktree.
- `tests/skill_size_budget.json` raised deliberately: bug-goals 314,
  bunny-collaborative 258, hunter-loop 431, leads 158, status 14.
- Real-store smoke (read-only): `goal_router.py plan --program trello
  --objective "Find SSRF" --class ssrf` carries 3 SSRF leads (1 candidate,
  2 needs_recheck); `leads.py summary --program trello` → 11 open
  (8 candidate, 3 needs_recheck), by class idor 3, ssrf 3, xss 3.

## Review

Independent review (reviewer agent `ReviewBbhBacklog`, complete diff against
the base): round 1 "changes required" — 8 findings, the P1 being a focused
`--url` goal told to work other classes on other surfaces; all applied in
`28f54936d5` together with the policies reviewer's companion notes (family/lane
parameters, host filter, class labelling, hunter-loop step 4). Re-check:
accepted.

## Policy-alignment preflight

Checked: freshness doctrine (`hunter-loop` step 2 and step 4,
`freshness-and-memory.md`, AI Policies cold start / Recon Source Boundary /
drain rule) — the exception is now named at every owner and is scoped to the
plan-carried backlog, worked by testing; live-first rule (permitted
discriminator sent or reason recorded; stopping free); `leads` lifecycle
(unchanged status set; `needs_recheck` documented as operator-blocked);
`bunny-collaborative` hot-chain rule (never pull a hot chain to work the
backlog; continuation plans work it only after the chain closes or pauses).

## Blockers and deferred work

- None blocking integration.
- Not in scope: the optional scheduled class pass and the "reflex probe"
  trigger table discussed on 2026-12-01; existing leads carry no impact tag
  until re-recorded (they rank untagged, between medium and low).

## Decision record

- 2026-12-01 — built, reviewed, and integrated at Ryushe's explicit direction
  ("kk makes sense can u build it then"); merge target beta.
