# Attempt grid integration dossier

- **Status:** feature
- **Owner:** AttemptGrid worker / BBH harness
- **Branch:** `feat/attempt-grid`
- **Base commit:** `bf1ee680`
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-15
- **Owning feature branch/ref:** `feat/attempt-grid`
- **Latest immutable recovery checkpoint:** none yet
- **Feature implementation commit(s):** pending feature commit on `feat/attempt-grid`
- **Inspiration / canonical references:** `scripts/append_attempt.py`, `agents/attempts.py`, `bounty_core.evidence.validate_event`

## Intent

Provide a read-only, class-agnostic view of a probe ladder over Attempts so
operators can see filled and missing cells across any target, payload family,
or vulnerability class. It must read every valid row (never the bounded
`read_events` default), preserve stream evidence, and avoid mutating storage.

## Implemented contract

- Core: `agents/attempt_grid.py` exposes stream reading/validation, filter
  matching, axis extraction (`axes` dict, `variable_changed`, `payload_family`,
  `unlabeled`), complete grid construction with observed extra values appended
  after declared values, and deterministic Markdown/JSON renderers.
- CLI: `scripts/render_grid.py` supports `--path` or
  `--program --lane --run-id` (with `--family`, `--root`) using
  `resolve_attempts_path(..., create=False)`, repeatable `--where` and `--axis`,
  filters, `--json`, and clean exit-2 input errors without tracebacks.
- Output: JSON includes `stream`, `filters`, `axes`, `values`, full `cells`,
  `filled`, `total`, `scanned`, `matched`, and `unlabeled`. Markdown renders
  one-, two-, and three-plus-axis layouts with missing-cell reporting.
- Non-claims: no target traffic, no writes, no storage scaffolding, no
  attempt or cell caps, no inferred vulnerability claims.

## Evidence and review

- Tests and commands: `.venv/bin/python -m pytest tests/test_render_grid.py -q`
  (7 passed; disposable tmp_path streams only).
- Independent review: pending.
- Replay/cohort/fixture evidence: local synthetic JSONL fixtures covering
  declared/inferred axes, missing cells, filters, >100 rows, damaged lines,
  program/lane/run-id resolution, three-axis Markdown, and usage errors.
- Merge/ancestry evidence: pending.

## Blockers and deferred work

- **Missing test or evidence:** independent review pending.
- **Command / fixture / environment needed:** reviewer inspection of branch
  diff against `beta`.
- **Trigger to run it:** main-agent integration review.
- **Why it blocks integration, activation, or promotion:** review gate not yet
  completed.
- **Next completion step / successor reference:** review and merge to `beta`.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/attempt-grid`
- **Latest immutable recovery checkpoint:** none yet
- **Feature implementation commit(s):** pending feature commit
- **Exact resume point:** commit implemented files on `feat/attempt-grid`.
- **Working-tree state at handoff:** intentionally uncommitted during drafting;
  final branch state should be clean after the feature commit.

## Decision gates

- **Integration gate:** focused tests pass; independent review pending.
- **Activation / cohort gate:** read-only CLI; no live activation required.
- **Promotion gate:** merge to `beta` after review.

## Decision record

- 2026-12-15 — created feature branch and implemented attempt grid CLI/core.
