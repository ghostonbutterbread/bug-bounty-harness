# Integration dossier: feat/live-first-validation

- Task: live-first validation — a lead with a permitted next discriminator is tested on the target before it is recorded or the run moves on (BBH half: record owners, loop/campaign gates, discovery/class pointers)
- Kanban: unavailable on this host (`hermes` CLI not installed); Ryushe directed the promotion directly on 2026-12-01
- Worktree: `~/worktrees/bbh-live-first-validation`
- Branch: `feat/live-first-validation`
- Base (origin/beta): `1d67c23011e87e8c4365b6a1082027f4e5458509`
- Implementation commits: `d8c49d368a`, `bbdc3cf072`, `492ec55911`
- Merge target: beta
- Companion change: ai-policies `feat/live-first-validation` (owner rule in `general-security-testing-policy/references/testing-posture.md`, *Live-first validation*)
- Spec: `~/Shared/skill_seeds/2026-12-01-live-first-validation.md`

## What changed

Record owners: `leads` (active and candidate leads on a selected surface are
validated before it is left; a lead left open records why; `needs_recheck` only
for operator-only prerequisites after remediation-first), `hypothesis-ledger`
(capture is the fallback; a candidate with a permitted discriminator is tested
at the next checkpoint), `manual-places-to-hunt` (agent-permitted actions run in
the hunting run before the queue), `map-store` (`candidate` keeps its
vocabulary; a source/static vulnerability signal is a `/leads` card or ledger
item, not a gadget or fact).

Loop/campaign gates: `hunter-loop` (+ solo-hunter reference, kanban packet),
`bunny-collaborative`, `bunny-offhand`, `bug-goals`, `hybrid`, `manual-hunter` —
specialists run the smallest in-scope discriminator before recording, warm/hot
chains send the next probe before pivoting, a `candidate` checkpoint is not a
return point, completion gates need an Attempt-recorded result or a recorded
reason (boundary or pause), workers run the smallest discriminator before
returning.

Discovery/class pointers: `recon` (+ `deep-recon-campaign`), `focused-recon`,
`api-surface-mapping`, `parameter-mining`, `rce-surface-mapping`, `error-triage`,
`huge-ingest`, `reflected-xss`, `xss` references (tool-assisted-discovery,
source-acquisition, lifecycle), `cookie-session-analysis`, `idor`,
`ssrf-impact-escalation`, `ai-action-chain`, `ai-tester`, `electron`.
`js-hunt`'s live-validation stage is named the per-lead model. `agent-audit`
gains validation debt (no covering Attempt and no recorded reason) in its
reconciliation chain — the measurement hook for whether the change took.

## Tests

- Focused: every `tests/*.py` that references a changed skill path, the budget
  file, or the new guidance test (37 files, incl. `test_skill_hygiene.py`,
  `test_lead_closure_guidance.py`, `test_gadget_chain_guidance.py`,
  `test_live_first_validation_guidance.py`) — 260 passed, 72 subtests passed,
  via the beta checkout's `.venv` linked into the worktree.
- Reviewer's superset run (55 test files referencing the changed skills) — 1133
  passed, 114 subtests passed.
- `tests/skill_size_budget.json`: raised deliberately for the skills that gained
  mandatory lines (api-surface-mapping 278, bug-goals 295, bunny-collaborative
  253, focused-recon 106, huge-ingest 223, hunter-loop 428, hypothesis-ledger
  141, idor 133, js-hunt 197, leads 147, manual-hunter 142,
  manual-places-to-hunt 129, parameter-mining 154, rce-surface-mapping 92,
  recon 485); no SKILL.md is over budget.
- Not run: the full suite (the dossier for `feat/js-hunt-online-default` records
  29 pre-existing failures on the base; this change touches policy text only).

## Review

Independent review (reviewer agent `ReviewBbhDiff`, complete diff against the
base): round 1 "changes required" — 15 findings, the P1 being a `candidate`
redefinition that contradicted `agents/leads.py`'s default status; applied in
`bbdc3cf072`. Re-check: all 15 accepted; two optional residuals applied in
`492ec55911`.

## Policy-alignment preflight

Checked against the companion AI Policies change and the BBH owners named above:
stop ≠ close and freshness doctrine retained (drain rule scoped to a surface a
current observation selected; "on the current surface" kept in the Memory
Overlay bullet); `blocker-first-analysis` remediation-first is the gate before
`needs_recheck`; `js-hunt` default mode unchanged except the `active`
disposition wording; `leads.py` status vocabulary unchanged.

## Blockers and deferred work

- None blocking integration.
- Not in scope: runtime activation (Hoster/runtime-beta sync) — publication only.

## Decision record

- 2026-12-01 — created, reviewed, and integrated at Ryushe's explicit direction
  ("promo push and merge"); merge target beta.
