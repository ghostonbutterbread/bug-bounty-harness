# Papercuts R2b integration dossier

- **Status:** feature
- **Owner:** repair agent R2b (papercut repair pass, 2026-12-10)
- **Branch:** `fix/papercuts-R2b`
- **Worktree:** `~/worktrees/bbh-papercuts-R2b`
- **Base commit:** `1cc505cd802eb1115b34b61ee620c6f7c6e48934` (`origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R2b`
- **Latest immutable recovery checkpoint:** see `git log origin/beta..fix/papercuts-R2b`
- **Feature implementation commit(s):** listed per cause below
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` entries named below;
  `~/.claude/skills/papercuts/references/repair.md`

## Intent

Repair the R2b papercut package: the BBH launcher (`scripts/bbh.py`), root pytest
configuration and test fixtures, `scripts/goal_router.py`, `scripts/scratch_scripts.py`,
the legacy fuzz campaign path, `setup.sh`, and `AGENTS.md`. Each fix stays at the
owning surface; no target traffic, no host configuration change, no package install.

## Per-cause summary

(Updated as each cause lands; commit SHAs are on this branch.)

### Fuzz campaign path

- `bbh:fuzz:legacy-campaign-cli-import-broken` (PC-20261029-202830-46a68014), plus the
  beta regression from c4dc46c2: `agents/fuzz_runner.py` imported `storage_resolver` as a
  top-level module, so `import agents.fuzz_runner` failed and 4 cases in
  `tests/test_scope_import_safety.py` went red. It now imports
  `agents.storage_resolver` (the repo root is already on `sys.path` in both package and
  script mode). `test_catalog.py` imports the external `bac_checks` catalog lazily inside
  `build_test_catalog()` and raises a `ModuleNotFoundError` that names what is missing and
  which commands work without it; `run_campaign.py run --agent initializer` prints that
  message and exits 1. `run_campaign.py --help`, init, status, report, list and fuzz no
  longer need the module. Not done: vendoring the catalog (its source no longer exists in
  BBH history, bounty-tools, or on this host).

## Evidence and review

- Tests and commands: see the per-cause sections and the final run list below.
- Independent review: none yet; the coordinator reviews before integrating.
- Merge/ancestry evidence: branch is based on `origin/beta` 1cc505cd.

## Blockers and deferred work

(Filled in as causes are classified.)

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/papercuts-R2b`
- **Exact resume point:** next unhandled entry in
  `/tmp/claude-1000/s/814929071972/scratchpad/repair/in/R2b.jsonl` not yet present in
  `/tmp/claude-1000/s/814929071972/scratchpad/repair/out/R2b.jsonl`
- **Working-tree state at handoff:** clean after each commit

## Decision gates

- **Integration gate:** coordinator review and merge into `beta`.
- **Activation / cohort gate:** see "Activation notes".
- **Promotion gate:** normal beta to main review.

## Activation notes

(Filled in as causes land.)

## Decision record

- 2026-12-10 — created.
