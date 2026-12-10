# Papercuts R3c integration dossier

- **Status:** feature
- **Owner:** repair agent R3c (papercut maintenance pass)
- **Branch:** `fix/papercuts-R3c`
- **Worktree:** `~/worktrees/bbh-papercuts-R3c`
- **Base commit:** `1cc505cd802eb1115b34b61ee620c6f7c6e48934` (`origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R3c`
- **Latest immutable recovery checkpoint:** see `git log origin/beta..fix/papercuts-R3c`
- **Feature implementation commit(s):** listed per cause below
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` (read-only here),
  `papercuts/references/repair.md`, triage packages `R3c.jsonl` and `R3c-s8.jsonl`

## Intent

Close the present Bunny orchestration and doc-only BBH skill papercuts assigned
to package R3c, at their owning surfaces, without raising any skill size budget.
Boundaries that stay unchanged: no live-target traffic, no edits to existing
data under `~/Shared`, no host configuration, no budget increases.

## Implemented contract

Per-cause summary (papercut IDs; duplicates close with their canonical):

| Area | Papercut IDs | Change |
| --- | --- | --- |
| Repo hygiene | PC-20261119-181253-33361366 | Untrack 8 generated `.pyc` files under ignored `__pycache__/` dirs |

## Evidence and review

- Tests and commands: recorded per commit below.
- Known red at base (not ours, not made worse): `tests/test_skill_hygiene.py::test_skill_size_does_not_regress`
  fails at base for artifact-decomposition-preflight (214/194), bug-goals (364/362), chromium-test (827/823),
  js-hunt, js-pull, map-store and xss. Edits to the over-budget skills here are line-neutral.
- Independent review: none yet.

## Blockers and deferred work

None yet.

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/papercuts-R3c`
- **Exact resume point:** next unhandled ID in the R3c output JSONL.
- **Working-tree state at handoff:** clean after each commit.

## Decision gates

- **Integration gate:** coordinator review and merge into `beta`.
- **Activation / cohort gate:** BBH skills are live through the runtime-beta symlink once merged.
- **Promotion gate:** normal BBH promotion.

## Decision record

- 2026-12-10 — created.
