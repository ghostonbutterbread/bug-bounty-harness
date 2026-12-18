# JS inventory diff, evidence ledger, and profile integration dossier

- **Status:** review-ready
- **Owner:** BBH build-out worker
- **Branch:** feat/js-diff-ledger
- **Base commit:** 00566939
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-18
- **Owning feature branch/ref:** feat/js-diff-ledger
- **Latest immutable recovery checkpoint:** pending commit
- **Feature implementation commit(s):** pending commit
- **Inspiration / canonical references:** `skills/js`, `skills/js-pull`, `agents/js_analyzer.py`

## Intent

Make every JS inventory pull produce three things the JS skill family and future agents can rely on: an all-JavaScript diff against the content-addressed library, a flat offset-indexed evidence ledger for source/sink sites, and a generic persisted JS execution profile that detects chunked builds and prefers live-drive collection in later runs. This is methodology, not domain or program-specific logic.

## Implemented contract

- `inventory` writes `<run-root>/diff.jsonl` with `new`/`changed` rows for scripts, inline scripts, and source maps; unchanged artifacts are counted in the manifest summary. Diff rows are stored in the checkpoint so `--resume` preserves them.
- `inventory` writes `<run-root>/evidence_ledger.jsonl` with one row per `source_sites`/`sink_site` entry for bundles and packetized source-map modules. Rows carry build sha, artifact path/kind, offset basis, character `offset`/`end`, computed 1-based `line`/`column`, signature/family/tier, and provenance.
- `agents/js_profiles.py` detects generic chunked-runtime evidence (webpack/Next/Vite/chunk manifests and hashed chunk URLs) and builds a `chunked`/`standard` profile. `inventory` persists it to `<library-root>/profile.json`, exposes `manifest.js_profile`, preserves a prior profile when a later run has no new evidence, and accepts `--js-profile {auto,chunked,standard}` for explicit correction.
- Manifest gains `diff`, `evidence_ledger`, `js_profile`, and output paths; preflight covers `profile.json`, `diff.jsonl`, and `evidence_ledger.jsonl`.

## Evidence and review

- Tests and commands:
  - `.venv/bin/python -m pytest -q agents/test_js_analyzer.py` (367 passed before new tests; rerun after final edit)
  - `.venv/bin/python -m pytest -q agents/test_js_inventory_diff_ledger.py` (4 passed)
  - Focused suite for wayback/source/sink integration to be run after dossier edit
- Independent review: pending
- Replay/cohort/fixture evidence: tmp-path fixtures in `agents/test_js_inventory_diff_ledger.py` exercise two-build diffs, resume, inline scripts, source-map diff/module offsets, and profile persistence/override.
- Merge/ancestry evidence: pending

## Blockers and deferred work

- **Missing test or evidence:** final full focused suite run.
- **Command / fixture / environment needed:** `.venv/bin/python -m pytest -q agents/test_js_analyzer.py agents/test_js_analyzer_wayback.py agents/test_xss_source_sites.py agents/test_xss_sink_sites.py agents/test_xss_source_integration.py agents/test_js_inventory_diff_ledger.py`
- **Trigger to run it:** after the last edit.
- **Why it blocks integration, activation, or promotion:** required verification evidence.
- **Next completion step / successor reference:** commit branch, report focused results, merge into beta.

## Interruption / resume handoff

- **Owning feature branch/ref:** feat/js-diff-ledger
- **Latest immutable recovery checkpoint:** pending commit
- **Feature implementation commit(s):** pending commit
- **Exact resume point:** run focused tests, commit, integrate.
- **Working-tree state at handoff:** intentionally uncommitted while building

## Decision gates

- **Integration gate:** focused tests pass; independent review before beta integration if required.
- **Activation / cohort gate:** runtime activation is separate; this branch only updates code/tests.
- **Promotion gate:** stable promotion not requested.

## Decision record

- 2026-12-18 — created for the Canva JSON/diff/profile build-out.
