# Control reconcile integration dossier

- **Status:** feature — reviewed; ready for beta integration
- **Owner:** BBH script maintenance (ImplementControlReconcile5)
- **Branch:** `feat/control-reconcile`
- **Base commit:** `0804803057ccdca9c7fb23ec3b69394850b5d3b2`
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-18
- **Owning feature branch/ref:** `feat/control-reconcile`
- **Latest immutable recovery checkpoint:** `45206ec2278e762ed58f0cb5eb688f12ece0f5ed`
- **Feature implementation commit(s):** `45206ec2278e762ed58f0cb5eb688f12ece0f5ed`
- **Inspiration / canonical references:** `agents/controls.py` (board, gem gate,
  `chains`, `_cards`, `_context`, `_run_ids`), `skills/bypass/references/bypass-board.md`,
  `skills/map-store/references/control-records.md`, and
  `coding-agent-operations-policy/references/integration-dossier-template.md`.

## Intent

Add a post-bypass audit command to `agents/controls.py` so agents can verify
that bypass evidence recorded in bypass families and Attempts is reflected in
the control card's status, shape axes and next-hop links, and so split chains
enforce that a remaining gate lives on its own linked card instead of only as
prose in `--next`. The command is read-only and adds no network or target
interaction; existing board, queue, record and chain behavior must remain
unchanged.

## Implemented contract

- `ControlStore.reconcile(*, run_ids=None, ids=None) -> dict` returns
  JSON-serializable:
  `{"program", "filters": {"runs": sorted non-empty run ids, "ids": sorted normalized ids}, "checked", "clean", "issue_count", "cards"}`;
  `cards` contains only flagged cards sorted by ID, each with
  `{"id", "name", "status", "issues": [{"code", "message"}]}`.
- Examines control cards from `_cards(include_closed=True)` with `_context()`
  computed once. Skips `retired` cards and challenge cards (`is_challenge`),
  and skips `unsure` cards unless they have a walked-positive family or status
  `bypassed`. `run_ids` mirrors `board()`'s run selection via `_run_ids`;
  `ids` normalizes with `slugify` and raises `ValueError("unknown control:
  <raw>")` for any blank or unknown ID. Both filters intersect. No matches
  returns `checked=0, clean=0, issue_count=0, cards=[]`.
- Current families come from `current_families(self._read_rows(id))`. A record
  map of all control cards (including retired) validates `next_control`.
- Issue codes: `positive-family-unreconciled`, `unsure-walked-positive`,
  `bypassed-without-positive-family`, `bypass-kind-missing`, `gives-unknown`,
  `behind-unknown`, `reach-unproven-after-bypass` (via `effective_reach` and
  `chain_hints`), `reach-evidence-missing`, `delivery-unknown` (only when
  `gives` is known and `not server_side(record)`), `next-control-dangling`,
  `chain-next-missing`, `chain-next-unlinked`,
  `not-bypassed-without-negative-family` (only when no family is logged), and
  `open-family-on-not-bypassed`.
  Unsure cards with a walked-positive family emit only the unsure variant, not
  `positive-family-unreconciled`.
- `reconcile_text(result)` renders the readable summary and per-card issue
  lines, including explicit zero-match and clean outputs.
- CLI: `controls.py reconcile --program <program> [--run-id <run> ...] [--id
  <control-id> ...] [--json]`, read-only (`_store(..., write=False)`), prints
  text or JSON and exits 0; `ValueError` still exits 2. Module docstring names
  the command.
- Docs: `skills/bypass/references/bypass-board.md` adds the command, a
  `## Reconcile after the campaign` section and a step 5 to `## For this run`;
  `skills/map-store/references/control-records.md` adds the command to the
  campaign block and a split-chain/reconcile paragraph.

Explicit non-claims: reconcile only audits stored card/row/Attempt metadata; it
does not verify live exploitability, contact targets, mutate cards, or replace
the board's ranking.

## Evidence and review

- Tests and commands (worktree at feature commit `45206ec227`):
  - `.venv/bin/python -m pytest -q agents/test_control_reconcile.py agents/test_controls.py agents/test_control_gems.py tests/test_control_log_block.py tests/test_skill_hygiene.py` — 145 passed, 1 failed: pre-existing `test_skill_size_does_not_regress` (untouched `artifact-decomposition-preflight`, `js-hunt`, `js-pull` SKILL.md over budget on base).
  - Independent reviewer ran `agents/test_control_reconcile.py` (12 passed) and `agents/test_controls.py`, `tests/test_control_log_block.py`, `agents/test_control_gems.py` (118 passed).
  - Live read-only exercise: `.venv/bin/python agents/controls.py reconcile --program airbnb --run-id bunny-jsxss-payload-20261219-hunter-clobber` flagged 4 of 5 cards / 4 issues (expected stale js-xss cards); text output verified.
- Independent review: `ReviewControlReconcile` verdict **accept** (no findings); residual untested branches: `bypass-kind-missing`, `unsure`+`bypassed`, server-side delivery exemption, sink-gadget-driven `effective_reach`, run filter through linked observation/lead/sighting entries (selection mirrors `board`).
- Replay/cohort/fixture evidence: all fixtures synthetic under `tmp_path` (`resolve_storage` + `MapStore` + `ControlStore`); no network and no shared data.
- Merge/ancestry evidence: implementation commit `45206ec2278e762ed58f0cb5eb688f12ece0f5ed` on base `0804803057ccdca9c7fb23ec3b69394850b5d3b2`; not yet merged into `beta`.

## Blockers and deferred work

- **Missing test or evidence:** none blocking. Reviewer-listed residual
  untested branches are deferred coverage only if those paths are changed
  later.
- **Command / fixture / environment needed:** integrated-tree rerun of
  `agents/test_control_reconcile.py agents/test_controls.py
  agents/test_control_gems.py tests/test_control_log_block.py` after merge to
  `beta`.
- **Trigger to run it:** coordinator integration of `feat/control-reconcile`
  into `beta`.
- **Why it blocks integration, activation, or promotion:** no blocker;
  read-only command, no activation surface.
- **Next completion step / successor reference:** merge into `beta`, run
  focused checks on the integrated tree, remove this dossier in the immediate
  cleanup commit, push `beta`.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/control-reconcile`
- **Latest immutable recovery checkpoint:** `45206ec2278e762ed58f0cb5eb688f12ece0f5ed`
- **Feature implementation commit(s):** `45206ec2278e762ed58f0cb5eb688f12ece0f5ed`
- **Exact resume point:** commit this dossier update, merge `feat/control-reconcile` into clean `beta`, run focused checks on the integrated tree, remove this dossier, push `beta`.
- **Working-tree state at handoff:** dossier update pending commit; code, tests, and reference docs committed at checkpoint.

## Decision gates

- **Integration gate:** coordinator review, independent reviewer accept, and
  focused tests passing on the worktree; rerun focused checks on the integrated
  `beta` tree before push.
- **Activation / cohort gate:** none; read-only audit command, no live target
  traffic or state mutation.
- **Promotion gate:** none beyond `beta` integration; remove this dossier during
  integration cleanup.

## Decision record

- 2026-12-18 — created feature branch dossier and implemented the reconcile
  command, tests, and script-reference documentation; scoped tests pass.
- 2026-12-18 — independent reviewer `ReviewControlReconcile` accepted the diff
  (no findings); coordinator reran scoped tests (145 passed, 1 pre-existing
  unrelated hygiene failure) and a live read-only reconcile; ready to integrate.
- **Cleanup note:** this dossier is branch-local and must be removed from
  `beta` during the integration cleanup.
