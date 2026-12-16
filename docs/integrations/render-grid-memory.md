# Render grid memory integration dossier

- **Status:** review-ready
- **Owner:** authorized task agent (BBH script maintenance task)
- **Branch:** `fix/render-grid-memory`
- **Base commit:** `f40d58009de48b0d2d916ae3399be0aac4e17a95`
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-16
- **Owning feature branch/ref:** `fix/render-grid-memory`
- **Latest immutable recovery checkpoint:** the feature commit containing this dossier (`fix(render-grid): stream bounded grid output`) once landed on the branch
- **Feature implementation commit(s):** `fix(render-grid): stream bounded grid output` (with this dossier in the same commit)
- **Inspiration / canonical references:** `docs/attempt-recording-contract.md`, `scripts/README.md`, `SCRIPT_POLICY.md`, and the branch-local integration dossier template

## Intent

Fix the out-of-memory blowup in the read-only Attempts grid renderer. Two real
runs (`1` Vimeo run with 7,520,256 cells and `1` Sumsub run with 6,528,614,400
cells) were OOM-killed because `build_view` materialized the full Cartesian
product, `read_stream` retained every raw event, and rendering built the entire
output in memory. The branch makes input, storage, and output bounded without
capping or dropping valid Attempts or rows, and without changing grid semantics
or filesystem mutation boundaries.

## Implemented contract

- `agents/attempt_grid.py:read_stream` yields validated Attempt rows
  incrementally; missing files raise `UsageError`, blank/damaged/invalid lines
  are skipped, and every valid row is still processed.
- `build_view` keeps compact axis extraction and one small projection per
  matched Attempt, stores only filled cells, and computes the Cartesian cell
  count with `math.prod` before any allocation. Grids above
  `MAX_GRID_CELLS = 1_000_000` raise `UsageError` before rendering; the CLI
  exits 2 with one stderr line naming the cell count, the limit, and narrowing
  options (`--axis`, `--target-contains`, `--payload-family`, `--control-id`,
  `--where`).
- Missing cells are rendered lazily from axis values. Markdown
  (`iter_markdown`) and JSON (`iter_json`) are written incrementally to stdout
  with the existing schema, field order, layout, ordering, filters, counts, and
  projection fields preserved. A closed stdout pipe exits quietly without a
  traceback or error line.
- The renderer remains read-only and writes no files.

## Evidence and review

- **Tests and commands:**
  - `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest tests/test_render_grid.py -q`
    -> `10 passed in 3.78s` (including new inferred- and declared-axis
    oversized-grid refusal regression tests with 2^21 cells).
  - Real-stream overweight refusal, Sumsub
    `bunny-xsschain-h1-cockpit-stored-20261216T2130Z`: exit 2, empty stdout,
    one stderr line `render_grid: grid has 6528614400 cells (limit 1000000);
    narrow with --axis or filters --target-contains, --payload-family,
    --control-id, --where`, ~0.17s elapsed.
  - Real-stream overweight refusal, Vimeo
    `bunny-vimeo-xss-o5-20261216T0316Z-hunter-consumer-sweep`: exit 2, empty
    stdout, one stderr line `render_grid: grid has 7520256 cells (limit
    1000000); narrow with --axis or filters --target-contains,
    --payload-family, --control-id, --where`, ~0.15s elapsed.
  - Real-stream under-limit run, Sumsub
    `bunny-xsschain-h2-websdk-link-20261216T2130Z` (294,912 cells) piped to
    `head -60`: 60 lines emitted promptly, script exit 0, `rss=25452KB`,
    `elapsed=0.17` (`/usr/bin/time`), no stderr.
  - Byte-for-byte Markdown/JSON comparison against pre-change output on local
    fixture streams (declared 1-/3-axis and inferred axes).
- **Independent review:** pending review by the integration owner (no
  self-certified independent review claimed).
- **Replay/cohort/fixture evidence:** `tmp_path` fixture streams in
  `tests/test_render_grid.py`; read-only existing runtime streams named above
  (no target traffic).
- **Merge/ancestry evidence:** branch based on `origin/beta`
  `f40d58009de48b0d2d916ae3399be0aac4e17a95`; not merged.

## Blockers and deferred work

No blockers identified for branch integration. Residual considerations:

- **Missing test or evidence:** independent review receipt on the final commit.
- **Command / fixture / environment needed:** review of `git diff
  f40d58009de48b0d2d916ae3399be0aac4e17a95..HEAD` and rerun of
  `tests/test_render_grid.py -q` on the integration branch.
- **Trigger to run it:** before merging into `beta`.
- **Why it blocks integration, activation, or promotion:** branch lifecycle
  requires independent review before integration; the change itself is otherwise
  ready.
- **Next completion step / successor reference:** reviewer/integrator merges
  the reviewed feature commit into the current local `beta` worktree and removes
  this temporary dossier as part of that integration path.

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/render-grid-memory`
- **Latest immutable recovery checkpoint:** feature commit
  `fix(render-grid): stream bounded grid output` once committed
- **Feature implementation commit(s):** `fix(render-grid): stream bounded grid output`
- **Exact resume point:** review the committed diff of `agents/attempt_grid.py`,
  `scripts/render_grid.py`, and `tests/test_render_grid.py`; no implementation
  work remains in the worktree.
- **Working-tree state at handoff:** clean (implementation, tests, docs, and
  this dossier are committed together on the feature branch)

## Decision gates

- **Integration gate:** independent review plus
  `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest tests/test_render_grid.py -q`
  on the beta integration worktree.
- **Activation / cohort gate:** not applicable (read-only local CLI; no
  runtime activation or cohort rollout).
- **Promotion gate:** not applicable before beta integration; follow the
  repository branch lifecycle for any later promotion.

## Decision record

- 2026-12-16 — created with implementation, bounded streaming/cap contract, and
  offline verification receipts; status review-ready for beta integration.
