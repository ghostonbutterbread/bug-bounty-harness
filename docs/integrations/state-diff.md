# State diff integration dossier

- **Status:** feature
- **Owner:** Bug Bounty Harness CLI / owned-world state readback
- **Branch:** `feat/state-diff`
- **Base commit:** `bf1ee680`
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-15
- **Owning feature branch/ref:** `feat/state-diff`
- **Latest immutable recovery checkpoint:** none yet
- **Feature implementation commit(s):** none yet
- **Inspiration / canonical references:** existing BBH thin CLI scripts (`scripts/append_attempt.py`) and core agent modules (`agents/coverage.py`, `agents/controls.py`).

## Intent

Provide a deterministic, offline normalizer/differ for authoritative owned-world
JSON state readback. The feature removes volatile/secret noise before
comparison, supports keyed-array comparison and pointer assertions, and never
performs network or target traffic. Boundaries that must remain unchanged:
local JSON inputs only, no mutation outside explicit `normalize --output`, no
changes to SKILL.md or AI Policies.

## Implemented contract

`agents/state_diff.py` owns normalization, redaction, keyed/index array diff,
pointer assertion evaluation, Markdown/JSON rendering, and clean file loading.
`scripts/state_diff.py` is the thin CLI exposing `normalize` and `diff`, with
exit 0 for passing assertions (or none), 1 for failed assertions, and 2 for
usage/parse/missing-input/pointer errors using one-line stderr and no traceback.
Normalization drops preset volatile keys case-insensitively unless
`--no-default-ignore`, applies `--ignore-field` fnmatch patterns and
`--ignore-path` exact/prefix subtrees, replaces sensitive-key values with
`[REDACTED]` while preserving key presence, and recursively sorts object keys.
Diff compares keyed arrays order-insensitively when both sides share a unique
scalar identity key among `id`, `_id`, `key`, `uuid`, `name`, `slug`, otherwise
index-compares, and outputs Markdown by default or `{ok, assertions, changes,
summary}` JSON with `--json`. Non-claims: it does not fetch snapshots, prove
server enforcement, or establish vulnerability impact.

## Evidence and review

- Tests and commands: `.venv/bin/python -m pytest tests/test_state_diff.py -q`
  (disposable `tmp_path` JSON fixtures; no target traffic).
- Independent review: pending.
- Replay/cohort/fixture evidence: focused offline CLI tests cover normalization,
  redaction, filters, keyed/unkeyed arrays, assertions/exit codes, and input
  error handling.
- Merge/ancestry evidence: pending; branch based on `bf1ee680`.

## Blockers and deferred work

- **Missing test or evidence:** independent review and integration decision on
  `beta`.
- **Command / fixture / environment needed:** reviewer reruns focused pytest
  against this branch.
- **Trigger to run it:** before merge to `beta`.
- **Why it blocks integration, activation, or promotion:** independent review is
  pending and the branch is not yet merged.
- **Next completion step / successor reference:** review the branch diff,
  rerun tests, then merge to `beta` and remove this dossier in the merge cleanup.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/state-diff`
- **Latest immutable recovery checkpoint:** none yet (feature commit recorded in
  branch history)
- **Feature implementation commit(s):** feature commit for `state_diff`
- **Exact resume point:** review and merge; rerun focused tests if needed.
- **Working-tree state at handoff:** clean after feature commit.

## Decision gates

- **Integration gate:** focused tests pass and independent review completed.
- **Activation / cohort gate:** none; local read-only JSON helper with optional
  explicit output file and no target traffic.
- **Promotion gate:** none beyond integration.

## Decision record

- 2026-12-15 — created; implementation, focused offline tests, and README entry
  added; independent review pending.
