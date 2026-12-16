# Depth tool review fixes — integration dossier

- **Status:** review-ready
- **Owner:** Hermes
- **Branch:** `fix/depth-tool-review`
- **Base commit:** `8630ae7e`
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-15
- **Owning feature branch/ref:** `fix/depth-tool-review`
- **Latest immutable recovery checkpoint:** pending commit
- **Feature implementation commit(s):** pending commit
- **Inspiration / canonical references:** independent review of `feat/attempt-grid`, `feat/surface-packet`, `feat/state-diff`, `feat/closure-audit`.

## Intent

Address non-blocking review findings before publishing beta: remove a dead
dossier link, tighten state redaction without benign-key overmatching, make
packet Attempt matching host-exact and Markdown summaries bounded, handle
heterogeneous inferred grid axes, and normalize closure-audit family/lane.

## Implemented contract

- `state_diff`: word/pair-aware sensitive keys plus credential-shaped scalar
  redaction; benign keys such as `footprint` and `secretary` stay visible.
- `surface_packet`: parsed-host matching excludes lookalike hosts; Markdown
  count labels and latest outcomes are shortened; JSON keeps full values.
- `render_grid`: inferred axes use `(absent)` for missing dimensions and keep
  fallback rows in `unlabeled` instead of emptying the grid.
- `closure_audit`: normalizes family/lane aliases through `storage_resolver`.
- `scripts/README.md`: dead link removed; redaction and inferred-axis wording
  corrected.

## Evidence and review

- Tests and commands: `.venv/bin/python -m pytest tests/test_render_grid.py tests/test_surface_packet.py tests/test_state_diff.py tests/test_closure_audit.py tests/test_script_policy.py -q` → 55 passed, 6 subtests passed.
- Independent review: first review found the issues; corrections re-run tests pending.
- Replay/cohort/fixture evidence: tmp fixtures plus read-only real lane smoke.
- Merge/ancestry evidence: pending merge into `beta`.

## Blockers and deferred work

None blocking.

## Decision gates

- **Integration gate:** focused tests pass on merged `beta`.
- **Activation / cohort gate:** not applicable.
- **Promotion gate:** explicit user direction.
