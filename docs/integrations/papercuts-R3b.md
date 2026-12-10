# Papercuts R3b integration dossier (scope safety and recon tooling)

- **Status:** feature
- **Owner:** repair agent R3b (papercut repair pass)
- **Branch:** `fix/papercuts-R3b`
- **Worktree:** `~/worktrees/bbh-papercuts-R3b`
- **Base commit:** `1cc505cd` (origin/beta)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R3b`
- **Latest immutable recovery checkpoint:** see `git log origin/beta..fix/papercuts-R3b`
- **Feature implementation commit(s):** listed per cause below
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` entries in package R3b;
  `~/.claude/skills/papercuts/references/repair.md`

## Intent

Close the R3b papercut package: scope-safety gaps first (secrets_finder network
paths, xss_canary_mapper `--allow-host`, recon-ry ingest copying secrets into
Shared), then recon tooling friction (tool-run silent empty output and hangs,
pullscope exclusion and text extraction, cross-process pacing, Wayback budget,
DNS under VPN, BountyLens docs). No traffic to targets; every test is offline.

## Implemented contract (per cause)

### Scope safety (triage findings, priority 1-3)

1. `agents/secrets_finder.py` (PC-20261029-193742-561d42a0): Wayback and nuclei
   network paths now require the program's saved scope and fail closed. No
   program or an allow-less scope raises `ValueError`; an excluded or unscoped
   domain or nuclei target raises `OutOfScopeError`; CDX rows outside saved
   scope are skipped and counted. `is_in_scope()` returns False with no scope.
   The CLI exits 2 on refusal. Local file scans are unchanged.
2. `skills/xss/scripts/xss_canary_mapper.py` (PC-20261029-193742-11ca259f):
   `allowed_by_live_scope()` checks the saved scope's exclusions before
   `--allow-host`, so an allow-host can only add hosts the saved scope does not
   list. Help text and the scripts README say so.

## Evidence and review

- Tests and commands: `PY=~/projects/bug_bounty_harness-runtime-beta/.venv/bin/python; $PY -m pytest -q <files>`
  - `tests/test_secrets_finder_scope_gate.py`: 6 passed (6 failed before the fix).
  - `skills/xss/scripts/test_xss_canary_mapper.py`: 18 passed (new deny test failed before the fix).
- Known red at base (not ours): 4 `tests/test_scope_import_safety.py` fuzz_runner
  import tests (R2b owns); `tests/test_skill_hygiene.py::test_skill_size_does_not_regress`
  (xss, chromium-test).

## Blockers and deferred work

None yet.

## Interruption / resume handoff

- **Exact resume point:** next unhandled cause in the R3b package.
- **Working-tree state at handoff:** clean after each commit.

## Decision gates

- **Integration gate:** coordinator review and merge into `beta`.
- **Activation / cohort gate:** none beyond merge unless noted per cause.
- **Promotion gate:** normal beta-to-main flow.

## Decision record

- 2026-12-10 — created.
