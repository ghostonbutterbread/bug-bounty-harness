# Surface packet integration dossier

- **Status:** feature
- **Owner:** SurfacePacket worker (delegated by Main)
- **Branch:** feat/surface-packet
- **Base commit:** bf1ee680
- **Intended integration target:** beta
- **Last updated:** 2026-12-15
- **Owning feature branch/ref:** feat/surface-packet
- **Latest immutable recovery checkpoint:** none yet
- **Feature implementation commit(s):** none yet
- **Inspiration / canonical references:** MapStore behaviors, ControlStore
  match, SurfaceCoverageStore brief, open leads, and the canonical Attempt
  reader/writer.

## Intent

Provide one bounded, read-only decision packet for a selected surface by
joining existing stores without adding a new store or contacting targets. Keep
existing skill, AI Policies, and store ownership unchanged.

## Implemented contract

`scripts/surface_packet.py` (core `agents/surface_packet.py`) accepts
`--program P --family F --lane L [--root R]` plus at least one selector of
`--url`, `--location`, or `--host`; optional `--class`, `--limit` (default 10),
`--run-id`, and `--json`.

It collects:

1. MapStore behaviors via `query_behaviors(url=..., location=...)`, with a
   host filter when a host is selected/derived, full body in JSON and excerpt in
   Markdown.
2. Control matches from `ControlStore.match(...)`, including closed cards.
3. Live coverage from `SurfaceCoverageStore.brief(...)` when a host is
   available, with `ledger_exists` false when absent.
4. Open leads from `open_leads(...)` filtered to the packet URL/host; a
   location-only selector matches no leads.
5. Lane Attempts (or the exact `--run-id` stream) filtered by `target`/`subject`
   URL or host, or by matched control IDs; counts by payload family/outcome and
   up to five latest rows.

Missing stores yield zero counts without tracebacks. Output is deterministic.
Input/usage errors exit 2 with one-line stderr and no traceback.

## Evidence and review

- Tests and commands:
  `.venv/bin/python -m pytest tests/test_surface_packet.py -q`
- Independent review: pending review.
- Replay/cohort/fixture evidence: tmp_path fixtures use real MapStore,
  ControlStore, SurfaceCoverageStore, lead, and Attempt writer APIs; includes a
  no-store case and CLI selector-error case.
- Merge/ancestry evidence: pending integration.

## Blockers and deferred work

- **Missing test or evidence:** independent review and merge verification.
- **Command / fixture / environment needed:** focused pytest in this worktree;
  reviewer read of the diff.
- **Trigger to run it:** review/integration handoff.
- **Why it blocks integration, activation, or promotion:** no independent
  review yet.
- **Next completion step / successor reference:** Main review and merge to
  `beta`.

## Interruption / resume handoff

- **Owning feature branch/ref:** feat/surface-packet
- **Latest immutable recovery checkpoint:** none yet
- **Feature implementation commit(s):** none yet
- **Exact resume point:** commit implemented files on the feature branch.
- **Working-tree state at handoff:** intentionally uncommitted until feature
  commit.

## Decision gates

- **Integration gate:** focused tests green and independent review complete.
- **Activation / cohort gate:** none; CLI helper only.
- **Promotion gate:** merged to beta.

## Decision record

- 2026-12-15 — created feature branch implementation.
