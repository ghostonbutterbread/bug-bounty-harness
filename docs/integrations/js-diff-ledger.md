# JS inventory diff, evidence ledger, and profile integration dossier

- **Status:** reviewed — accepted for beta integration
- **Owner:** BBH build-out worker
- **Branch:** feat/js-diff-ledger
- **Base commit:** 00566939
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-18
- **Owning feature branch/ref:** feat/js-diff-ledger
- **Latest immutable recovery checkpoint:** 6680627e63946771ab7a980aa770555a76a55c73
- **Feature implementation commit(s):** 666e73c8459146471709a3347dffd1a570df9a59, 6680627e63946771ab7a980aa770555a76a55c73
- **Inspiration / canonical references:** `skills/js`, `skills/js-pull`, `agents/js_analyzer.py`

## Intent

Make every JS inventory pull produce three things the JS skill family and future agents can rely on: an all-JavaScript diff against the content-addressed library, a flat offset-indexed evidence ledger for source/sink sites, and a generic persisted JS execution profile that detects chunked builds and prefers live-drive collection in later runs. This is methodology, not domain or program-specific logic.

## Implemented contract

- `inventory` writes `<run-root>/diff.jsonl` with `new`/`changed` rows for scripts, inline scripts, and source maps; unchanged artifacts are counted in the manifest summary. Diff rows and the pre-retry baseline survive `--resume` without reclassifying a first build as unchanged. Inline scripts use `artifact_kind: inline_script`, and malformed profiles are ignored.
- `inventory` writes `<run-root>/evidence_ledger.jsonl` with one row per `source_sites`/`sink_site` entry for bundles, inline scripts, and packetized source-map modules. Rows carry build sha, artifact path/kind, offset basis, character `offset`/`end`, computed 1-based `line`/`column`, signature/family/tier, and provenance.
- `agents/js_profiles.py` detects generic chunked-runtime evidence (webpack/Next/Vite/chunk manifests and hashed chunk URLs), ignores inline-script identities for URL evidence, and builds a `chunked`/`standard` profile. `inventory` persists it to `<library-root>/profile.json`, exposes `manifest.js_profile`, preserves a prior profile when a later run has no new evidence, and accepts `--js-profile {auto,chunked,standard}` for explicit correction.
- Manifest gains `diff`, `evidence_ledger`, `js_profile`, and output paths; preflight covers `profile.json`, `diff.jsonl`, and `evidence_ledger.jsonl`.

## Evidence and review

- Tests and commands:
  - `.venv/bin/python -m pytest -q agents/test_js_analyzer.py agents/test_js_analyzer_wayback.py agents/test_xss_source_sites.py agents/test_xss_sink_sites.py agents/test_xss_source_integration.py agents/test_js_inventory_diff_ledger.py` — 954 passed in 52.13s
- Independent review: BranchReviewer re-check (2026-12-18): all P1 findings resolved; no new blocking issues; minor nonblocking residuals noted.
- Replay/cohort/fixture evidence: tmp-path fixtures exercise two-build diffs, retry/resume baseline, resume, inline scripts/ledger kind, source-map diff/module offsets, malformed profile, and profile persistence/override.
- Merge/ancestry evidence: pending

## Blockers and deferred work

- **Missing test or evidence:** none blocking; historical-map diff and shared source-map unchanged-key edge remain nonblocking follow-ups.
- **Command / fixture / environment needed:** none.
- **Trigger to run it:** n/a.
- **Why it blocks integration, activation, or promotion:** does not block.
- **Next completion step / successor reference:** merge into beta.

## Interruption / resume handoff

- **Owning feature branch/ref:** feat/js-diff-ledger
- **Latest immutable recovery checkpoint:** 6680627e63946771ab7a980aa770555a76a55c73
- **Feature implementation commit(s):** 666e73c8459146471709a3347dffd1a570df9a59, 6680627e63946771ab7a980aa770555a76a55c73
- **Exact resume point:** integrate into beta.
- **Working-tree state at handoff:** clean after dossier update

## Decision gates

- **Integration gate:** focused tests pass; independent review completed and fixes verified.
- **Activation / cohort gate:** runtime activation is separate; this branch only updates code/tests.
- **Promotion gate:** stable promotion not requested.

## Decision record

- 2026-12-18 — created for the Canva JSON/diff/profile build-out; focused tests passed (954 passed) and implementation committed as 666e73c8 + 6680627e. Reviewed and accepted for beta integration.
