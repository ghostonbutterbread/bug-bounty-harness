# Chunked JavaScript skill methodology integration dossier

- **Status:** reviewed — accepted for beta integration
- **Owner:** BBH build-out worker
- **Branch:** feat/js-chunked-profile
- **Base commit:** 00566939
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-18
- **Owning feature branch/ref:** feat/js-chunked-profile
- **Latest immutable recovery checkpoint:** 4d5abaee36cd276d944f1031d0fa3a2558907c7a
- **Feature implementation commit(s):** d0cd8194df25f91167b94773df404718e66dc2b8, 4d5abaee36cd276d944f1031d0fa3a2558907c7a
- **Inspiration / canonical references:** `skills/js/SKILL.md`, `skills/js-pull/SKILL.md`, `skills/js-hunt/SKILL.md`

## Intent

Make the generic chunked-JS methodology and all-JS diff/offset-ledger workflow visible to agents in the JS skill family without hardcoding any program or domain. A program only needs inventory's auto-detected, persisted `js_profile: "chunked"`; agents then read the profile, diff, live-drive lazy/route chunks, and cite build-keyed ledger offsets.

## Implemented contract

- New `skills/js/references/chunked-profile.md` documents profile evidence (webpack/Next/Vite runtime/chunk manifests, hashed chunk fleets), build-graph treatment, live-driving routes/flows to collect lazy/route chunks, route → runtime/manifest → chunk closure → module graph → consumer tracing, cross-chunk callers, build-scoped ids, runtime coverage when source maps are absent, and diff/ledger use.
- `skills/js/SKILL.md` adds a concise `Profiles, diff and evidence` section and links the new reference; restores required offline/routing phrases and stays at 90 lines (existing budget).
- `skills/js-pull/SKILL.md` adds a `Profile, diff and offset ledger` subsection: read `manifest.js_profile` and `diff` first, review changed/new hashes first (all JS, not only chunks), use `evidence_ledger.jsonl` offsets, live-drive for chunked profile, pass `--input` + `--provenance-input`, `--page` limitation, persisted profile and `--js-profile` override.
- `skills/js-hunt/SKILL.md` reads `js_profile`/`diff` first and links `../js/references/chunked-profile.md`; `analysis-lens.md` and `offline-fanout.md` add cross-chunk tracing, offset/build provenance, and chunk-closure grouping.
- No domain names, no target-specific logic, no code changes; ledger/profile wording aligned with the analyzer contract (`diff.jsonl`, `evidence_ledger.jsonl`, `profile.json`, `manifest.js_profile`, `manifest.diff`, `run_id`/`updated_at`).

## Evidence and review

- Tests and commands:
  - `.venv/bin/python -m pytest -q tests/test_live_static_hunt_flow.py tests/test_business_logic_skill.py tests/test_js_hunt_skill.py` — 19 passed
  - `.venv/bin/python -m pytest -q tests/test_skill_hygiene.py` — 15 passed, 1 pre-existing baseline failure (`artifact-decomposition-preflight 214/194`, `js-hunt 222/200`, `js-pull 205/195`; no new skill-size regression beyond baseline)
- Line counts: `skills/js/SKILL.md` 90 (budget 90), `js-pull` 205 (baseline 207, budget 195 pre-existing), `js-hunt` 222 (baseline 222, budget 200 pre-existing).
- Independent review: BranchReviewer re-check (2026-12-18): P1 skill phrase failures resolved; no new blocking issues.
- Merge/ancestry evidence: pending

## Blockers and deferred work

- **Missing test or evidence:** none blocking.
- **Command / fixture / environment needed:** none.
- **Trigger to run it:** n/a.
- **Why it blocks integration, activation, or promotion:** does not block.
- **Next completion step / successor reference:** merge into beta.

## Interruption / resume handoff

- **Owning feature branch/ref:** feat/js-chunked-profile
- **Latest immutable recovery checkpoint:** 4d5abaee36cd276d944f1031d0fa3a2558907c7a
- **Feature implementation commit(s):** d0cd8194df25f91167b94773df404718e66dc2b8, 4d5abaee36cd276d944f1031d0fa3a2558907c7a
- **Exact resume point:** integrate into beta.
- **Working-tree state at handoff:** clean after dossier update

## Decision gates

- **Integration gate:** focused tests pass; independent review completed and fixes verified.
- **Activation / cohort gate:** no runtime activation needed.
- **Promotion gate:** stable promotion not requested.

## Decision record

- 2026-12-18 — created for the generic chunked-JS and diff/ledger skill methodology; tests passed (19 focused; hygiene baseline unchanged), implementation committed as d0cd8194 + 4d5abaee. Reviewed and accepted for beta integration.
