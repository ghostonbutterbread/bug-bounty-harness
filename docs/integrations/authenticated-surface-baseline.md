# Authenticated Surface Baseline (full pass)

Branch: `feat/authenticated-surface-baseline` · worktree
`~/worktrees/bbh-auth-surface-baseline` · base `beta@05b6f54b` · target `beta`.

## Intent

A `full` recon pass collected artifacts but did not map the application. The
authenticated runtime surface — routes, flows, roles, state transitions, and the
API/GraphQL traffic the client builds after login — was reachable only through
normal browser use, and nothing required it: `/live-map` appeared as an
incidental reference inside the JS stage, the initializer's `auth_alias` never
reached the handoff, and recon's completion gate still said "full browser/docs
collection is user-invoked".

## Implemented contract

- `skills/recon/SKILL.md`: `full` now has two required horizons (artifact,
  application); new **Authenticated App Drive** section owns completion
  (principal host ⇒ drive receipt or recorded reason, others ⇒ named queue);
  the lane plan makes `/live-map` the drive; brief and completion gate require an
  app-drive receipt; the "user-invoked" browser clause is gone; the owning-agent
  contract dispatches `live-app-drive` beside `full-recon` and JS acquisition.
- `skills/live-map/references/app-drive.md` (new): procedure — account/auth,
  drive the app (flows, roles, depth), principal-host selection for a large
  scope, the ranked undriven-host queue, receipts, handoff.
- `skills/live-map/SKILL.md`, `prompts/live-map-playbook.md`: point at the
  reference; correct the stale `agent_shared/application-map/` storage path to
  the real `web/recon/maps/_app` root (also fixed in `skills/access-control`,
  `skills/hunter-memory`).
- `scripts/program_init.py`: new `app-drive` handoff stage (`/live-map +
  browser-session-policy`) for full/api/params, `--auth <alias>` → handoff
  `auth_alias` and the drive task; missing alias emits the ask-once step;
  `basic` and blank aliases rejected. `js-url-acquisition` no longer claims
  `/live-map`.
- `agents/recon/full.py`: `runtime-live-collection` is the authenticated drive
  and now requires an account on a full/baseline plan.
- `prompts/recon-playbook.md`: section 2B plus the pipeline diagram.

## Large-scope decision

Scope size does not choose between "drive everything serially" and "drive
nothing": drive principal application hosts (saved exact seeds + the main
authenticated origin per in-scope domain, plus evidence-backed app hosts), queue
the rest with named triggers. `full` stays bounded and still refuses an
unauthenticated-only baseline.

## Evidence

- `tests/test_program_init.py`: stage order/deps for full/api/params, `app-drive`
  task contents, `auth_alias` flow and validation — 45 passed together with
  `tests/test_full_recon.py`.
- `tests/skill_size_budget.json`: deliberate ratchet bumps for `recon` (485 →
  532), `live-map` (125 → 132), `hunter-memory` (92 → 93).
- `tests/test_skill_hygiene.py`: 13 passed; `test_skill_size_does_not_regress`
  still fails only on the pre-existing `chromium-test` 827/823 drift, which
  reproduces on untouched beta.
- `tests/test_skill_triage_routes.py`: the two `recon-ry` exact-host failures
  also reproduce on untouched beta (skill text drift, unrelated).

## Gaps / next

- The `live_map.py` CLI writes routes to `maps/_app`; the app-drive **queue**
  artifact has no writer yet — it lives in the drive receipt described by the
  reference. Add one only if a real run shows the free-form shape is
  insufficient.
- Runtime activation: the live skill tree symlinks still point at
  `projects/bug_bounty_harness-runtime-beta`; run `sync_skills.sh` (or the
  documented activation path) after merging to beta.
