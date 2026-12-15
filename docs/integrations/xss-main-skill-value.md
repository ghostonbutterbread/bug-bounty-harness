# XSS main skill value and mindset integration dossier

- **Status:** review-ready
- **Owner:** omp
- **Branch:** feat/xss-main-value
- **Base commit:** 77d2a1103bfe5925802d1648dadce85293bb5d09
- **Intended integration target:** beta
- **Last updated:** 2026-12-15
- **Owning feature branch/ref:** feat/xss-main-value
- **Latest immutable recovery checkpoint:** implementation commit on this branch (see `git log feat/xss-main-value`)
- **Feature implementation commit(s):** implementation commit on this branch
- **Inspiration / canonical references:** Dec 2026 XSS run audit (labs and production sessions: depth references and scripts are rarely read in solo runs); `skills/xss/references/xss-value.md`; Dec 10 situation-delivery experiment.

## Intent

Put the XSS mindset, value/chain thinking, common locations and patterns, and the
immediate moves for mid-hunt triggers inside the always-loaded `xss` core. Lane
skills keep owning what each lane means and how to test it; references keep the
depth. The trigger was evidence that agents load `xss` and often the lane skill
but rarely open `skills/xss/references/*`.

## Implemented contract

- `skills/xss/SKILL.md` adds:
  - `## How to look for XSS`: source → render consumer → context → what script
    buys; value tiers A–D; chain thinking (self-XSS + CSRF, SSRF → self-XSS,
    trust edges); delivery/impact/blocker dry run.
  - `## Where XSS shows up`: common reflected, stored, DOM locations; developer
    mistakes; trust edges that turn script into impact.
  - `## When something happens mid-hunt`: compact first moves for a named
    sanitizer/renderer, escaped/inert payload, CSP block, WAF/block page, and
    executed payload, with depth pointers to the owning reference or skill.
- Description updated to name value, locations, controls, lanes, proof, status.
- `tests/skill_size_budget.json` records the deliberate XSS growth (454 lines).
- Non-claims: no reference files were moved; lane skills still own lane tests
  and proof; the situation hook is not wired into a runtime; `xss-value.md`
  remains the detailed ranking/widen-reach owner.

## Evidence and review

- Tests and commands: XSS-related test files plus `tests/test_skill_hygiene.py`
  passed except the pre-existing `test_skill_size_does_not_regress` failures
  (other skills; XSS budget updated deliberately); `python3
  scripts/policy_lint.py --root .` passed in `~/projects/ai-policies-beta`;
  `git diff --check` passed.
- Independent review: not run (single-purpose skill edit; review before merge).
- Replay/cohort/fixture evidence: none; the change is content placed in the
  always-loaded skill based on the Dec 2026 run audit.
- Merge/ancestry evidence: based on beta `77d2a110`.

## Blockers and deferred work

- **Missing test or evidence:** live A/B of the rewritten core on a harder lab;
  no runtime behavior measurement for this content change yet.
- **Command / fixture / environment needed:** a lab where the trigger appears
  late and references matter (sanitizer library config, CSP, stored recipient).
- **Trigger to run it:** next XSS lab A/B pass.
- **Why it blocks integration, activation, or promotion:** none; the edit is
  additive guidance and keeps existing contract tests green.
- **Next completion step / successor reference:** measure reference/action use
  on a harder lab after merge.

## Interruption / resume handoff

- **Owning feature branch/ref:** feat/xss-main-value
- **Latest immutable recovery checkpoint:** implementation commit on this branch
- **Feature implementation commit(s):** implementation commit on this branch
- **Exact resume point:** merge to beta after checks.
- **Working-tree state at handoff:** clean after commit.

## Decision gates

- **Integration gate:** XSS skill tests green except the pre-existing size
  failure for other skills; policy lint green.
- **Activation / cohort gate:** runtime skill symlink points at the beta
  checkout; verify after merge.
- **Promotion gate:** standard beta → main on Ryushe's direction.

## Decision record

- 2026-12-15 — created for the main-skill value/locations/situations rewrite.
