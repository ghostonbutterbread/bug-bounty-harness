# Control records integration dossier

- **Status:** review-ready; merge into `beta` approved by Ryushe 2026-12-10
- **Owner:** Claude Code session for Ryushe (direct request, 2026-12-10)
- **Branch:** `feat/control-records`
- **Base commit:** `8747e39b` (origin/beta)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `feat/control-records`
- **Latest immutable recovery checkpoint:** `cd72cc30`
- **Feature implementation commit(s):** `cd72cc30` (initial), review fixes in the next commit
- **Inspiration / canonical references:** Ryushe asked for a way to go back and
  attack blockers (filters, sanitizers, WAF rules) instead of losing them in prose,
  built on the existing stores so one item is not kept in many places. Companion
  policy commits on AI Policies `beta/grant-policies`: `e703937`, `fb083b1`, `b9df4e1`.

## Intent

A defense that stopped a test had no durable home. The obstacle policy keeps a
filter out of the blocker store (correctly: it is not an operator prerequisite),
MapStore's `defended` status is terminal and rarely says what was not tried, and
the rest lived in run summaries and memory notes with appended retractions. On
Pinterest, 102 MapStore entries are `defended` and none can be queued for a
bypass campaign.

This branch makes the control a first-class MapStore record without adding a
store: a control card is an Application Behavior of kind `control`. Unchanged:
observations, Leads, Attempts, Hypothesis Ledger and the blocker store keep their
owners and formats.

## Implemented contract

- `agents/controls.py`:
  - `record` creates a control or updates its classification (layer, mechanism,
    origin, visibility, code ref, consumer, payoff, impact, research card,
    status). A new control needs a layer, consumer, payoff and at least one
    evidencing observation. Evidence paths and anchors accumulate across
    writers. Changing a set field needs `--reason`, and the old value is kept as
    a revision row.
  - `observe` appends one input -> outcome row (Attempt ID, not payload);
    `--supersedes` hides a wrong row without deleting it.
  - `family` appends a bypass-family row: `open` needs `--next`, walked needs
    `--result`; the latest row per family is current.
  - `show` prints the card plus evidence, observations linked with
    `map_store.py write --behavior`, and leads linked with `leads.py --control`.
  - `queue` ranks open controls: impact, code in hand, custom > library >
    vendor, open families.
  - Storage: `_behaviors/<id>/control.json` and append-only
    `control_rows.jsonl`, with a per-control flock. Every change re-renders the
    behavior card through `MapStore.write_behavior`, so `behavior query --kind
    control` and `behavior show` see current state.
- `agents/leads.py create --control <id>` links a lead to a control (refuses a
  plain behavior).
- Skills: `map-store` (required-record rule, short section) plus
  `references/control-records.md` (method); one-line pointers in `leads`,
  `blockers`, `waf`, `bypass/references/enforcer-index.md`;
  `data-store-guidance` gains the **Controls** row.
- `tests/skill_size_budget.json`: deliberate raises for `map-store` (585, which
  absorbs one pre-existing line over budget), `leads` 161, `blockers` 70,
  `data-store-guidance` 40.
- Non-claims: no goal-router integration (a campaign on one control is started
  by naming the control ID); no automatic migration of existing `defended`
  entries.

## Evidence and review

- Tests and commands: `agents/test_controls.py` 11 passed;
  `agents/test_map_store.py`, `tests/test_lead_backlog_opening.py`,
  `tests/test_data_store_guidance.py`, `tests/test_goal_router.py` 140 passed.
  Full `tests/`: 21 failures, identical set on clean `origin/beta` 8747e39b
  (safety_incident, scope_import_safety, skill_triage_routes, run_timeline,
  research_source_routes, methodology_promotion, lead_closure_guidance,
  task_proxy_incident_capture, skill_hygiene size for skills this branch does
  not touch).
- Full `tests/` rerun after trimming (plus `agents/test_controls.py`,
  `agents/test_map_store.py`): same 21 pre-existing failures, plus
  `test_nebula_disconnect_lock` once under load; it passes 3/3 alone on both
  this branch and clean beta (timing flake, untouched area).
- Independent review (fresh subagent, complete diff): 6 important, 6 nits. All
  addressed in the review-fix commit: evidence is validated before any write
  and a failed publish rolls back its rows; control/behavior slug collisions are
  refused both ways, with `record --adopt` to convert a behavior; the control
  definition lives once in map-store (authorization excluded, `authorization`
  layer removed) and the policies defer to it; open families are scoped as
  MapStore's public untested boundary with reasoning left in Hypothesis Ledger;
  observation-vs-card overlap reconciled in map-store; statuses documented,
  `not-bypassed` ranks after `open`; torn row lines skipped; reads never init a
  program; unknown IDs leave no lock dir; one-line text fields, backslash
  escaping, note column; supersede limited to matrix rows. 9 regression tests
  added (20 total). Reviewer re-check: every finding fixed; follow-ups (a new
  open family reopens a `not-bypassed` card, adopt keeps tags and summary,
  `defended` wording) fixed in the next commit. Remaining known nit: the
  plain-behavior collision check runs before the lock, so a direct
  `write_behavior(kinds=[control])` caller could still race it; only
  controls.py makes that call today.
- End-to-end: real CLI against the Pinterest MapStore seeded 7 control cards
  (www script-src intersection, widgets JSONP callback validator, markdown-to-jsx
  URL sanitizer, pidgets text encoder, profile location write sanitizer, www
  request-state cookie scrubber, carousel link scheme validator) from existing
  observations; `queue`, `show` and `map_store.py behavior query --kind control`
  all read them back. After the fixes every card was re-published through the
  new code, and the CSP card's X-Requested-With family now points at the
  existing `pws-document-csp-emitter` behavior instead of restating it. Seed
  script and pre-seed index backup are in the session scratchpad, not the
  repository.
- Merge/ancestry evidence: pending.

## Blockers and deferred work

- **Resolved:** Ryushe had the uncommitted `domtaint.py` change committed on
  `beta` (`77c55421`), which made the beta worktree clean.
- **Reconciled:** `beta` advanced to `b8d53957` (papercuts R2a/R3a,
  bypass-does-it-matter); merged into this branch. One conflict in
  `tests/skill_size_budget.json` kept both sides (`blocker-first-analysis` 159
  from beta, `blockers` 70 from here). Focused tests after the merge: 199 passed;
  the only failure is the pre-existing skill-size budget for untouched skills.
- **Deferred follow-ups (proposed to Ryushe, not in this branch):** a `matters`
  field aligned with waf-live-policy's MATTERS line and MapStore needs/gives
  vocabulary for ranking; a history backfill pass; the reference-vs-skill
  placement question.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/control-records`
- **Latest immutable recovery checkpoint:** none yet
- **Feature implementation commit(s):** none yet
- **Exact resume point:** none; merging into `beta`, then this dossier is removed from `beta`.
