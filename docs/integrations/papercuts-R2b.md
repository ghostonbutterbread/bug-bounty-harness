# Papercuts R2b integration dossier

- **Status:** review-ready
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
  top-level module, so `import agents.fuzz_runner` failed and 3 cases in
  `tests/test_scope_import_safety.py` went red (the brief said 4; the base run shows 3). It now imports
  `agents.storage_resolver` (the repo root is already on `sys.path` in both package and
  script mode). `test_catalog.py` imports the external `bac_checks` catalog lazily inside
  `build_test_catalog()` and raises a `ModuleNotFoundError` that names what is missing and
  which commands work without it; `run_campaign.py run --agent initializer` prints that
  message and exits 1. `run_campaign.py --help`, init, status, report, list and fuzz no
  longer need the module. Not done: vendoring the catalog (its source no longer exists in
  BBH history, bounty-tools, or on this host).
- `bbh:fuzz:campaign-cli-unredacted-exception` (PC-20261029-204345-6330a705):
  `run_campaign.py run_fuzz` prints only messages that `fuzz_runner.operator_error()`
  marks as BBH-composed, through `safe_text()`; any other exception prints its type and
  an owner-only (0600) traceback file under the campaign directory. Review follow-up
  3997d40a: the file is written with `errors="backslashreplace"`, and any failure while
  writing it falls back to the type-only message. 7641a79f removes the dead
  `_assign_priority` and gives a missing-catalog hint that survives bbh replacing PYTHONPATH.
- `bbh:fuzz:ffuf-transport-retry-accounting` (PC-20261029-214411-c5acb9f2): Request
  Accounting section in `prompts/use-wordlists-playbook.md`; `run_campaign.py` labels its
  figure "candidates submitted". Doc and label only.

### Launcher (`scripts/bbh.py`)

- Dependency drift (PC-20261023-225539-746d33d4, PC-20261105-200016-f2c0665a,
  PC-20261124-105538-39b02ae4): `setup.sh --install-python-deps` writes
  `.venv/.bbh-requirements.sha256`; the launcher compares that hash when present
  (exact) and otherwise falls back to the mtime screen against the site-packages of
  the venv's own Python version from `pyvenv.cfg` (the stale `lib/python3.12` on
  Hoster's runtime-beta venv is ignored). Review follow-up 9530383d (blocking): when
  `.venv` is a symlink, the warning names the shared target and gives the
  unlink-then-install remedy, never the installer command; without a record it compares
  the worktree manifest with the linked checkout's `requirements.txt`. `setup.sh` refuses
  to install through a linked `.venv`, and writes the record via a temp file and `mv`.
- Path hints (PC-20260927-193419-fbad8eed, PC-20260829-011513-e5498af0,
  PC-20261124-065511-b847ce73 + dup PC-20261124-074434-f440aba1): a missing path or
  bare tool name gets "did you mean bbh <path>" from same-named files under `agents/`,
  `scripts/`, `skills/*/scripts/`; the absolute-path error prints the
  `PYTHONPATH=<root> <root>/.venv/bin/python <path>` form.
- Direct invocation (PC-20261124-101208-887df3f4): `agents/storage_resolver.py` turns a
  missing `bounty_core` into a message naming `bbh <repo-relative-path>`. A missing
  `bounty_core.*` submodule instead points to re-syncing the venv (ddfe54d7). Bunny
  `dispatch.md` packets must copy helper commands verbatim in the `bbh` form.
- Linked worktrees: a missing `.venv` error names `ln -s <main>/.venv <worktree>/.venv`;
  `.gitignore` now ignores a `.venv` symlink as well as a directory.

### Installer (`setup.sh`)

- `bbh:setup-sh:uv-not-resolved-outside-path` (PC-20261017-002534-0501c463 + dup
  PC-20261124-225630-1edf8e27): `resolve_uv` tries PATH, then `~/.local/bin/uv` and
  `~/.cargo/bin/uv`, and the error names the probed locations.

### Tests and pytest configuration

- `bbh:tests:root-pytest-config` (PC-20260829-003826-4da4517b, PC-20260827-181216-80feeb1e):
  root `pytest.ini` with `pythonpath = .` and `testpaths = agents tests skills`; bare
  `pytest --collect-only` from the root now collects 7248 with no error (base: 1 error on
  `test_catalog.py`; `pytest tests/` failed on `No module named agents`).

- Host cgroup (PC-20261014-015535-287c98ff): `authorize_provisioner_child` also stubs
  `current_cgroup_text`.
- AF_UNIX path and fixture leak (PC-20261108-003856-3044eb3d + dup
  PC-20261116-232331-fab4a7c7, PC-20261117-000018-1ca836e8): `short_socket_dir` fixture
  in `agents/conftest.py`; `fake_pipe` sets up child and server inside its try.
- Wayback TLS (PC-20261105-032708-384ca3d0): assert a verifying context, not `None`.
- Fenced launcher deps (PC-20261108-023557-0d70b01e): derived from pytest's metadata.
- Bare pytest in skill docs (PC-20261030-223828-05fb097d): converted, plus a hygiene test.

### Goal router (`scripts/goal_router.py`)

- Family validation (PC-20261124-001332-f32109f4 + dup PC-20261202-031917-f7e5cf04,
  PC-20261126-005219-0e7d40d7): `init` normalizes `--family/--lane` through
  `normalize_family`/`normalize_lane` and refuses a class such as `ato` or `xss` with a
  storage-coordinate hint; `checkpoint` compares normalized values and rebinds a run whose
  stored family was never valid (receipt `rebound_from`). Help text and bug-goals name the
  storage coordinates as `--family web_bounty --lane <web|api>` (78809799; no net SKILL.md lines).
- Run dir (PC-20261124-070952-ca81ee07): `init` refuses a relative `--run-dir` and one inside
  the BBH checkout, naming the storage-resolver form; the CLI prints `goal_router: <reason>`
  and exits 2 instead of a traceback.

### Scratch scripts (`scripts/scratch_scripts.py`)

- `.py` suffix (PC-20261124-012147-a408d3b4 + dup PC-20261126-021211-1c7b3675,
  PC-20261124-040417-9706ef70 part): a trailing `.py` on `--name` is dropped for new
  scripts; records made with the suffix stay addressable by it.
- Adopt (PC-20261126-020221-5c6d405c): `create --adopt` indexes a regular, non-symlink
  file already at the expected path without changing it; plain `create` on such a file
  points at `--adopt`.
- Profile (PC-20261124-003847-8fb74ffd, PC-20261124-040417-9706ef70): a non-file
  `--profile` fails with the expected path and the storage-resolver command instead of a
  bare ENOENT; `--profile` is accepted after the subcommand and shown in its help.

### AGENTS.md (protected file: needs the protected-file approval at integration)

- Truncated sentence (PC-20260825-223955-78c60f84) restored.
- Feature-worktree test interpreter (PC-20260825-194731-d8e37b54 + dups
  PC-20261022-213424-1f95b133, PC-20261116-235257-8c55580e; PC-20260825-194854-70b86f5d;
  PC-20261017-bbh-worktree-tests): documents `./setup.sh --install-python-deps` in the
  worktree or a read-only `.venv` link to the runtime checkout, with the import check and
  the no-install and no-`PYTHONPATH` rules. Checked: with the link, the 29 bbh-dispatching
  tests that fail in a bare worktree pass, and a linked worktree stays clean and removable.

## Evidence and review

- Interpreter: the runtime-beta venv (Python 3.11.16, pytest 9.1.1) through a read-only
  `.venv` link in this worktree; `agents` imports from the worktree.
- Focused suites, all green after the change (each new regression test was also run
  against the pre-fix code and failed there, except the legacy-record compatibility
  test): `tests/test_scope_import_safety.py` (173; 3 red at base),
  `tests/test_scope_gate_exclusions.py`, `tests/test_run_campaign_cli.py` (6 new),
  `tests/test_bbh_launcher.py` (27; 13 new), `tests/test_pytest_config.py` (new),
  `agents/test_chromium_test_launcher.py` (52, also under a simulated ssh.service
  cgroup), `agents/test_browser_startup_diagnostics.py` and
  `agents/test_cdp_handoff_receipt.py` (also under a 106-character `--basetemp`),
  `agents/test_js_analyzer_wayback.py`, `tests/test_goal_router.py` (30; 5 new),
  `tests/test_scratch_scripts.py` (18; 4 new), `tests/test_skill_hygiene.py` (1 new),
  `tests/test_upload_surface_skill.py`, `tests/test_script_policy.py`,
  `tests/test_production_path_safety.py`, `tests/test_skill_command_lane_safety.py`.
- Fenced shared-default launcher run with pytest 9.1.1: 125 passed, 1 skipped (base:
  `ModuleNotFoundError: pygments` before collection).
- Bare `pytest --collect-only` from the root: 7248 collected, no errors (7242 at the
  review; the follow-ups added 6 tests).
- Full suite: see "Full-suite comparison" below.
- Independent review: coordinator's reviewer, 2026-12-10, merge after one blocking fix
  (linked-venv installer remedy); that fix and the six other findings are in 9530383d,
  3997d40a, ddfe54d7, 7641a79f, 78809799 and this dossier refresh.
- Merge/ancestry evidence: branch is based on `origin/beta` 1cc505cd; a trial
  `git merge-tree` against the later `origin/beta` 8747e39b is clean (only shared
  file: `scripts/README.md`).

## Blockers and deferred work

- `bbh:capture:no-third-party-identifier-minimization` (PC-20261205-061601-1b54ca08):
  not fixed. It spans R4-owned writers (`append_attempt`, MapStore) and the lane drivers,
  and needs a decision on where the per-program list lives. Proposal: a
  `capture_minimize` list in the lane's `context/target_profile.json`; one helper that
  masks matching JSON string values at the same byte length; called at write time by the
  Attempt and MapStore writers and the body-retention paths; documented in
  attempt-recording-policy and `docs/attempt-recording-contract.md`.
- Pillow (PC-20261125-060409-49e1207e + dup): `requirements.txt` intentionally
  unchanged, because no shipped script imports PIL. Only the upload-surface note landed.
- Pre-existing failures that are not this branch's: see the full-suite comparison.

## Full-suite comparison

Both runs used the same interpreter, with `agents tests skills` explicit at base because
a bare root run there stops on the `test_catalog.py` collection error:

- Base 1cc505cd: 359 failed, 6757 passed, 101 skipped.
- Branch before fb24e030: 358 failed, 6783 passed, 101 skipped. Compared
  with base by node ID, the branch has no new failures except two dispatcher-safety scans,
  which flagged a literal direct-invocation command in the new guard comment and packet rule.
  fb24e030 rewords both, and both tests pass. The branch fixes the 3
  `tests/test_scope_import_safety.py` failures that remain at base.
- The other ~356 failures are pre-existing. 264 `tests/test_recon_ry_start_ports.py` and 15
  `agents/test_scope_inventory.py` failures only appear when `agents/` runs first: alone,
  both files pass (656 passed), and `tests/` alone on the branch has 11 failures, all
  failing at base too. Others include `tests/test_skill_hygiene.py` size budgets,
  `agents/test_raw_history_search.py`, `agents/test_browser_auth_site_contract.py`, and
  `agents/test_cdp_handoff_receipt.py::test_private_bridge_identity_is_passive` (a
  `browser_control` AttributeError).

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

- Run `./setup.sh --install-python-deps` once in each live checkout (runtime-beta on
  Hoster and Ghost, stable) after merge so `.venv/.bbh-requirements.sha256` exists;
  until then the launcher uses the corrected mtime screen. Worktrees that link the
  runtime venv read the stamp through the link but never write it (setup.sh refuses).

## Decision record

- 2026-12-10 — created; 39 of 40 package IDs fixed on the branch,
  PC-20261205-061601-1b54ca08 not fixed (proposal above). Review-ready for the coordinator.
  AGENTS.md (7cccf080) needs the protected-file approval at integration.
- 2026-12-10 — review follow-ups landed as new commits (no amend); 24 commits on the branch
  in total. AGENTS.md unchanged since 7cccf080.
- 2026-12-10 — owner approved AGENTS.md (7cccf080). Merged origin/beta 9aeab271 (R1b, R3c)
  into this branch as 7bc12635: one `fake_pipe` carrying R1b's flatten parameters and R2b's
  `socket_dir` plus try-scoped setup; both new hygiene tests kept; R1b's chromium-handoff
  README verification command converted to the checkout-interpreter form. After the merge,
  the six focused suites give 221 passed and 1 failed (the size-budget test, whose counts
  match beta's); the cdp tests pass under a 106-character `--basetemp` (49 passed),
  including `test_private_bridge_identity_is_passive`, now fixed on beta; bare
  `pytest --collect-only` gives 7542 collected with 0 errors.
