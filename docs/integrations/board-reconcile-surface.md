# Board reconciliation surface integration dossier

- **Status:** feature — reviewed; ready for beta integration
- **Owner:** coordinator
- **Branch:** `feat/board-reconcile-surface`
- **Base commit:** `14d56347bdb6ee21e0055ca1a17fbab82559b56b`
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-19
- **Owning feature branch/ref:** `feat/board-reconcile-surface`
- **Latest immutable recovery checkpoint:** `707a7597fe9f42c00d45352f91046c4559b90f5c`
- **Feature implementation commit(s):** `707a7597fe9f42c00d45352f91046c4559b90f5c`
- **Inspiration / canonical references:** `skills/bypass/references/bypass-board.md`, `agents/controls.py reconcile`

## Intent

Make card reconciliation impossible to miss in the tools agents already call:
`board` must surface reconciliation issues for its selected cards in both text
and JSON output, and `family --state walked-positive` must print the immediate
card-update, split-chain, and reconcile command hint. The existing `reconcile`
contract and board ranking behavior remain unchanged for clean cards.

## Implemented contract

- `ControlStore.board()` now includes `"reconcile"`: `{"checked", "clean",
  "issue_count", "cards"}` for the cards matching the board's run/class/host
  filters, including closed cards hidden from the rows when `--include-closed`
  is not passed. Selection uses `_cards()` once for both board and reconcile.
- `board` CLI text output starts with a `**Reconcile before answering:**` header
  naming up to six flagged card IDs with issue codes, plus the reconcile
  command (`--run-id` repeated when supplied); JSON includes the `reconcile`
  object. Clean boards are unchanged.
- `board_markdown(..., run_ids=...)` accepts optional run IDs for the command
  text; direct callers without `run_ids` still work.
- CLI `family --state walked-positive` prints a single `hint:` line after the
  family row ID naming the card, `record --status bypassed ...`, split-chain
  (`add` + `--next-control <card-id>`), and `reconcile --run-id` commands.
  `open` and `walked-negative` families print no hint.
- Script references updated: `skills/bypass/references/bypass-board.md` and
  `skills/map-store/references/control-records.md`; no `SKILL.md` body edits.

## Evidence and review

- Tests and commands (worktree at base `14d56347`):
  - `.venv/bin/python -m pytest -q agents/test_control_reconcile.py
    agents/test_controls.py agents/test_control_gems.py
    tests/test_control_log_block.py` — 133 passed after the reviewer fix.
  - `tests/test_skill_hygiene.py` — 15 passed, 1 pre-existing unrelated failure
    (`test_skill_size_does_not_regress`: untouched `artifact-decomposition-preflight`,
    `js-hunt`, `js-pull` over budget on base).
  - Live read-only exercise with worktree code: `board --program airbnb
    --class xss` surfaced 10 stale cards in the warning header/JSON; campaign
    `board --run-id ...` over the six js-xss runs was clean and started with
    the title. `git diff --check` clean.
  - New tests cover board text/JSON warnings, clean board silence, closed-card
    visibility in the board selection, class-filter scoping, and family hint
    presence/absence including `--reach-evidence` and split-chain `record`.
- Independent review: `ReviewBoardReconcileSurface` found one P2 (missing
  `--reach-evidence` in the hint and unclear split-chain command), the
  coordinator fixed both and added assertions; re-review verdict **accept**.
  Residual non-blocking notes: repeated `--run-id` warning command and
  `--host` filter scoping are untested; hint command omits `--root`/lane flags
  like existing CLI hints; a card name containing double quotes would make
  the printed `--name` example malformed (existing pattern).
- Replay/cohort/fixture evidence: synthetic fixtures under `tmp_path`; no
  network or shared data.
- Merge/ancestry evidence: not merged; base `14d56347`.

## Blockers and deferred work

- **Missing test or evidence:** independent review and coordinator commit.
- **Command / fixture / environment needed:** reviewer checks the changed files
  and runs the four scoped pytest modules.
- **Trigger to run it:** coordinator integration of `feat/board-reconcile-surface`
  into `beta`.
- **Why it blocks integration, activation, or promotion:** review/merge gate
  only; no activation surface.
- **Next completion step / successor reference:** review, commit, integrate to
  `beta`, run focused checks on the integrated tree, remove this dossier.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/board-reconcile-surface`
- **Latest immutable recovery checkpoint:** `707a7597fe9f42c00d45352f91046c4559b90f5c`
- **Feature implementation commit(s):** `707a7597fe9f42c00d45352f91046c4559b90f5c`
- **Exact resume point:** commit this dossier update, merge `feat/board-reconcile-surface`
  to `beta`, run integrated checks, remove dossier, push.
- **Working-tree state at handoff:** dossier update pending commit; code, tests,
  reference docs committed at checkpoint.

## Decision gates

- **Integration gate:** coordinator review, independent reviewer accept, and
  scoped tests passing.
- **Activation / cohort gate:** CLI changes take effect when merged to `beta`.
- **Promotion gate:** none.

## Decision record

- 2026-12-19 — created feature branch dossier; implemented board reconcile
  surface, family hint, tests, and reference docs; scoped tests pass.
- 2026-12-19 — independent reviewer found one P2 (reach-evidence and split-chain
  hint wording); fixed, tests rerun (133 passed), reviewer accepted.
- **Cleanup note:** this dossier is branch-local and must be removed from
  `beta` during integration cleanup.
