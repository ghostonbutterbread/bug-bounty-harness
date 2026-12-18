# Bypass board tier integration dossier

- **Status:** reviewed — accepted for beta integration
- **Owner:** BBH build-out worker
- **Branch:** feat/bypass-board-tiers
- **Base commit:** 00566939
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-18
- **Owning feature branch/ref:** feat/bypass-board-tiers
- **Latest immutable recovery checkpoint:** 4b1dcb93c5d1f2f35fab436727ce49d90df0274c
- **Feature implementation commit(s):** 9badfba15f2fdfb85d280ff5488e9b48ba69a447, 4b1dcb93c5d1f2f35fab436727ce49d90df0274c
- **Inspiration / canonical references:** `skills/bypass/references/bypass-board.md`, `agents/controls.py`

## Intent

Make "what can we bypass?" surface two explicit groups without a new card type: single-tier entries with one remaining edge and multi-tier entries with multiple remaining edges. Keep every lead, count only remaining edges (closed/bypassed hops are context), and make the suggested pick work the first remaining hop.

## Implemented contract

- `board()` now returns `tiers: {"single": [...], "multi": [...]}` entries for linked chains, standalone open controls, unfed proven sinks, and bypassed controls with an unfiled next hop. A chain with a bypassed CSP hop and one open control is single-tier; a chain with two or more open hops is multi-tier.
- Remaining edges count non-closed hops plus a declared/dangling next hop after the last linked hop, with truncation and dangling `next_control` flags preserved. Chain members are suppressed from standalone tiers so no lead is duplicated; closed/buys-nothing/challenge rows stay out of tiers and in the existing full table rules.
- Sink entries use the shortest missing-input group size (one term single-tier, multiple terms multi-tier) and retain alternative missing groups.
- Ordering: single-tier before multi-tier; within each, payoff tier, proof state, then (multi only) fewer remaining edges, chance, cost, provenance/id. Suggested pick prefers single-tier entries and always returns the row of the first remaining hop, never a bypassed head or later chain hop.
- `board_markdown()` renders `### Single-tier (one edge missing)` and `### Multi-tier (multiple edges missing)` above the full table; `skills/bypass/SKILL.md` and `references/bypass-board.md` document the fields, counts and order.

## Evidence and review

- Tests and commands:
  - `.venv/bin/python -m pytest -q agents/test_controls.py agents/test_control_gems.py` — 107 passed in 25.47s
  - `.venv/bin/python -m pytest -q tests/test_skill_hygiene.py` — 15 passed, 1 pre-existing baseline failure (`artifact-decomposition-preflight 214/194`, `js-hunt 222/200`, `js-pull 207/195`)
- Independent review: BranchReviewer re-check (2026-12-18): all four P1 findings resolved; no new blocking issues; two minor nonblocking residuals recorded in review.
- Replay/cohort/fixture evidence: new tier tests in `agents/test_controls.py` cover single/multi classification, bypassed-hop context, closed tail, open tail, duplicate suppression, ranking, sink counts, and markdown headings.
- Merge/ancestry evidence: pending

## Blockers and deferred work

- **Missing test or evidence:** independent review before beta integration.
- **Command / fixture / environment needed:** review diff against beta `00566939`.
- **Trigger to run it:** before merge.
- **Why it blocks integration, activation, or promotion:** normal-feature review gate.
- **Next completion step / successor reference:** independent review, then merge into beta.

## Interruption / resume handoff

- **Owning feature branch/ref:** feat/bypass-board-tiers
- **Latest immutable recovery checkpoint:** 4b1dcb93c5d1f2f35fab436727ce49d90df0274c
- **Feature implementation commit(s):** 9badfba15f2fdfb85d280ff5488e9b48ba69a447, 4b1dcb93c5d1f2f35fab436727ce49d90df0274c
- **Exact resume point:** independent review, then integrate into beta.
- **Working-tree state at handoff:** clean after dossier update

## Decision gates

- **Integration gate:** focused tests pass; independent review before beta integration if required.
- **Activation / cohort gate:** no runtime activation needed.
- **Promotion gate:** stable promotion not requested.

## Decision record

- 2026-12-18 — created for the tiered bypass board build-out; focused tests passed (107 passed after review fixes) and implementation committed as 9badfba1 + 4b1dcb93. Reviewed and accepted for beta integration.
