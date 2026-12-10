# Papercuts R2a (coverage tools) integration dossier

- **Status:** review-ready
- **Owner:** repair agent R2a (papercut repair pass, coordinator integrates)
- **Branch:** `fix/papercuts-R2a`
- **Worktree:** `~/worktrees/bbh-papercuts-R2a`
- **Base commit:** `1cc505cd802eb1115b34b61ee620c6f7c6e48934` (`origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R2a`
- **Latest immutable recovery checkpoint:** `1e75bb91`
- **Feature implementation commit(s):** `5ed825ea`, `7bf75460`, `1e75bb91` (review follow-up)
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` entries listed below;
  `skills/coverage/SKILL.md`; `skills/coverage/references/cli-contract.md`

## Intent

Remove the coverage-tool friction reported in the R2a papercut package. The owning
files are `agents/coverage.py`, `agents/surface_coverage.py`, and
`agents/coverage_store.py`, plus their skill docs. Existing SQLite and JSON stores
must stay readable. Reads never migrate. Legacy opaque evidence refs remain
accepted.

## Implemented contract (per cause)

| Papercut (canonical; duplicates) | Change |
|---|---|
| PC-20261015-170351-8d0daff9 | `CoverageStore` moves a hand-seeded `{rows}` `coverage.json` (no `snapshots`) unchanged to `coverage.legacy-rows.json` (`.1.json`, ... if taken), logs a warning, and starts empty static coverage. It no longer merges `snapshots` into that file or reads it as empty. The move fires when `CoverageStore` is constructed, including read-only callers, and only after construction has found the lane's `shared_brain/index.json` (it raises before reading otherwise). |
| PC-20261205-134100-c41d7e92 | `assess --agent` has no `codex` default. It is required unless `ME_AGENT` is set, and must be `role` or `role:worker-id`. |
| PC-20261124-074434-b069f8e5 (+081729-e6624c57, 231235-4d22ae94, 015338-8254ead5, 041517-122789d5) | For unversioned rows, `assess` accepts the current `@mapper-run:<run>` as well as `''`. A mismatch error names the current fingerprint and the brief field to copy. Errors exit 2 and print `{"ok": false, ...}` on stdout. |
| PC-20261126-034205-b3f39426 | `--reviewed-version` is stored in `assessments` and `assessment_history`, apart from the concurrency fingerprint. Older indexes gain the column on their next write, and brief and history read older indexes without migrating them. |
| PC-20261124-040406-d947b619, PC-20261124-061950-9a3dc9f3 | `--family` and `--lane` are required, with no `binaries/apk` default. `brief` prints `family`, `lane`, and `ledger_exists` (`false` when the store is absent). Nothing is printed on stderr on success. |
| PC-20261124-030219-a3acd0a2 (+030001-d3c821f7, 044457-c538ce70, 070027-4e70b45c), PC-20261127-003413-3bf5846d | `brief --surface-id` returns that surface's identity tuple, current `fingerprint`, and class rows. |
| PC-20261124-061800-ad3a9871 | `discover --class-name` is repeatable (`action=append`). |
| PC-20261123-181323-22beb27c | `discover` returns heuristic `near_matches` for likely respellings on the same host and class. This is a warning only, never a merge. Sibling inputs, sub-routes, and keys naming different HTTP methods are never paired (`1e75bb91`). The skill now says to brief the host first and reuse the existing tuple. |
| PC-20261126-055144-7d383d71 | A `ValueError` and argparse errors print the JSON error on stdout as well as stderr (exit 2). The skill/reference say to check the exit status and pass long text through a variable. |
| PC-20261127-024907-4543288a, PC-20261125-020206-3257d768 (+052243-5adba0f8) | `history` and `verify` need only `--event-id`. A surface or class that does not match the event is an error that names the event's real subject. |
| PC-20261125-005844-1648f01d | `verify` returns the event's stored status, fingerprint, reviewed_version, agent, run_id, recorded_at, reason, boundary, axes, and reopen_when. bunny-collaborative read-back now needs one call. |
| PC-20261124-232525-822ce44d, PC-20261126-012508-2d6521e1 | An identifier field may name `Cookie`/`Authorization`/cookie flags without a value. Still refused: a separator followed by a value, `cookie name=value`, a 12+ character token after `bearer`, and a digit-bearing 16+ character credential after `authorization` (the last three were restored in `1e75bb91` after review). The rejection names the matched key, never the value. |
| PC-20261205-150500-9ab42d17 | Typed `attempt:`/`map:` refs are parsed by shape, using a charset per part plus a JWT check, so a run ID or map path containing `accesstoken` writes. |
| PC-20261205-021009-94989ce3 (+230256-6fd8758c) | `assess` rewrites an absolute MapStore path (what `map_store.py write` prints) to `map:<rel>`. A bare `A-` id that resolves in `--run-id`'s stream becomes `attempt:`. Other untyped refs are reported in `unverified_refs` with a JSON `warning` (nothing on stderr). `--help` documents both forms. |

Non-claims:
- The legacy `{rows}` statuses are not imported into `surface_coverage.sqlite`.
  They lack the boundary, axes, and typed evidence that a review needs.
- `near_matches` is a heuristic, not a dedupe.
- The `me_ledger.py` `main()` still prints errors only to stderr for its own
  commands. The `surface-*` aliases share every other change.
- Residual: `me_ledger._load_coverage_payload` (`agents/me_ledger.py`, about line 218)
  reads `coverage.json` directly and still treats a `{rows}` file as empty static
  coverage. It is not changed here (R4 owns `me_ledger.py`). Only the `CoverageStore` path moves the file.

## Evidence and review

- Tests and commands (shared venv `~/projects/bug_bounty_harness-runtime-beta/.venv/bin/python`, `ME_AGENT` unset):
  - `pytest -q agents/test_coverage_cli.py agents/test_surface_coverage.py agents/test_coverage_store.py tests/test_coverage_worker_receipt.py tests/test_goal_router.py`
  - Broader: the above plus `agents/test_me_ledger.py agents/test_zero_day_team.py agents/test_sync_reports.py agents/test_manual_hunter.py agents/test_map_store.py agents/test_shared_skill_adoption.py tests/test_coverage_generic_route.py tests/test_coverage_cap_contracts.py tests/test_data_store_guidance.py tests/test_skill_command_lane_safety.py tests/test_skill_hygiene.py tests/test_script_policy.py tests/test_ledger_skill_visibility.py tests/test_lead_closure_guidance.py tests/test_skill_promotion_routes.py`
  - Results at `1e75bb91`: focused set 96 passed (36 subtests). Broader set (adds `tests/test_program_docs.py`): 530 passed (181 subtests) and 2 failed; both failures exist at base (listed below).
- Regression proof: the new tests (`CoverageCliContractTests`, the three new
  `SurfaceCoverageTests`, and `test_legacy_live_rows_file_is_moved_aside_not_read_as_empty`)
  fail when the three source files are reverted to `origin/beta`, and pass on this branch.
  The review follow-up tests also fail with the `7bf75460` sources: the four restored secret strings,
  `test_discover_does_not_flag_different_http_methods_on_one_path`, and the empty-stderr assertions.
- Pre-existing failures at base, unchanged here:
  - `tests/test_skill_hygiene.py::test_skill_size_does_not_regress`: other skills
    are over budget. Coverage is 184/184 and bunny-collaborative is 258/258.
  - `tests/test_lead_closure_guidance.py::test_closure_owner_route_and_negative_cases[coverage]`:
    it fails at base `1cc505cd` because of the owner-named reference path.
- Scratch only: every run used temporary `--root` directories. No real program
  store was written.

## Blockers and deferred work

- **Legacy rows reconciliation:** one web lane still holds the `{rows}` schema.
  That lane has a `shared_brain/` directory but no `index.json`. `CoverageStore` raises before reading,
  so the file stays where it is until the lane gets an index. The first `CoverageStore`
  construction after that moves it aside, even for a read-only caller. Until then
  `me_ledger`'s direct reader still sees it as empty (see Non-claims).
  Reconciling its live statuses into that lane's `surface_coverage.sqlite` is a
  deliberate manual task, because it needs a boundary and typed evidence for each
  row. Find the lane with a read-only survey of `ledgers/coverage.json` shapes.
- No other blockers.

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/papercuts-R2a`
- **Exact resume point:** complete. Waiting for coordinator review and integration.
- **Working-tree state at handoff:** clean.

## Decision gates

- **Integration gate:** coordinator review, then merge into `beta`.
- **Activation / cohort gate:** none beyond deployment. Note that callers which
  omit `--family`/`--lane`, or omit `--agent` without `ME_AGENT`, now get exit 2
  with a named fix.
- **Promotion gate:** normal beta-to-main flow.

## Decision record

- 2026-12-10: created. `5ed825ea` moves the legacy live-rows coverage.json aside (PC-20261015-170351-8d0daff9).
  `7bf75460` fixes the coverage CLI and surface store contract, with docs, for the remaining 17 canonical causes.
  Review-ready. All 18 canonical causes are fixed on the branch.
- 2026-12-10: independent review said "merge after fixes". `1e75bb91` restores the identifier value checks
  (cookie name=value, bearer, authorization tokens), skips pairs with different HTTP methods in `near_matches`,
  and drops the plain-text stderr warnings. This dossier now records the legacy-rows move timing and
  the residual `me_ledger` reader.
