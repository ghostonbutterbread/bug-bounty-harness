# Closure audit integration dossier

- **Status:** review-ready
- **Owner:** BBH maintainers / closure-audit worker
- **Branch:** feat/closure-audit
- **Base commit:** bf1ee680
- **Intended integration target:** beta
- **Last updated:** 2026-12-15
- **Owning feature branch/ref:** feat/closure-audit
- **Latest immutable recovery checkpoint:** b4b71c68304e97f6b89a8441e791c62d040d6b41
- **Feature implementation commit(s):** b4b71c68304e97f6b89a8441e791c62d040d6b41
- **Inspiration / canonical references:** `agents/surface_coverage.py`,
  `scripts/append_attempt.py`, `agents/coverage.py`, `agents/controls.py`

## Intent

Provide one read-only audit command that scans closed live-coverage
assessments across programs and flags shallow closure candidates for manual
reopening. The heuristic is explicitly non-exhaustive and emits
`exhaustive: false`; the tool must not mutate stores, create a new store, or
send target traffic. Existing coverage contracts, statuses, and storage layout
remain unchanged.

## Implemented contract

- Core `agents/closure_audit.py`; thin argv CLI `scripts/closure_audit.py`.
- CLI: `--family` (default `web_bounty`), `--lane` (default `web`), `--root`
  (default `~/Shared`), repeatable `--program`, `--max-axes` (default `2`),
  comma-separated `--class`, `--json`.
- Scans `<root>/<family>/<program>/<lane>/ledgers/surface_coverage.sqlite`
  read-only (`?mode=ro`), tolerating legacy schemas with missing columns and
  malformed `axes_json` rows (`axes_count = 0`).
- Closed rows are current `assessments` status `bounded_review` or legacy
  `exhausted`; no_assessment/in_progress/blocked are excluded.
- Keyword classification precedence `reasoning -> absence -> enforcer ->
  unclassified` over lowercased `boundary + reason`.
- Outputs `closed`, classification counts, `reopen_total`, `shallow_total`,
  and uncapped `reopen_and_shallow` candidates sorted by `(program, host,
  class_name, surface_key, input_key)` with all read fields plus
  `axes_count`. Markdown default and JSON contract match the README entry.
- Missing/empty family root, missing requested program store, or bad input
  exits 2 with one stderr line and no traceback. No writes; no target traffic.

## Evidence and review

- Tests and commands:
  - `.venv/bin/python -m pytest tests/test_closure_audit.py -q` — 5 passed,
    6 subtests passed (2026-12-15, Offline tmp_path fixtures only).
- Independent review: pending.
- Replay/cohort/fixture evidence: synthetic tmp SQLite stores built with
  `SurfaceCoverageStore` plus a legacy minimal-schema fixture; read-only file
  bytes and row counts checked unchanged.
- Merge/ancestry evidence: pending.

## Blockers and deferred work

- **Missing test or evidence:** Independent review and broader beta integration
  verification.
- **Command / fixture / environment needed:** Reviewer diff pass; optional
  read-only run against an existing shared family root if desired.
- **Trigger to run it:** Before merging `feat/closure-audit` to `beta`.
- **Why it blocks integration, activation, or promotion:** Branch dossier
  records pending review; no functional blocker known.
- **Next completion step / successor reference:** Reviewer sign-off then merge
  to `beta` and remove this branch dossier per template cleanup.

## Interruption / resume handoff

- **Owning feature branch/ref:** feat/closure-audit
- **Latest immutable recovery checkpoint:** b4b71c68304e97f6b89a8441e791c62d040d6b41
- **Feature implementation commit(s):** b4b71c68304e97f6b89a8441e791c62d040d6b41
- **Exact resume point:** none; implementation and focused tests complete
- **Working-tree state at handoff:** clean after commit

## Decision gates

- **Integration gate:** focused tests pass; independent review pending.
- **Activation / cohort gate:** read-only CLI, no activation controls.
- **Promotion gate:** beta merge review; no further promotion claimed.

## Decision record

- 2026-12-15 — created feature branch contract, implementation, README entry,
  focused tests, and initial dossier.
