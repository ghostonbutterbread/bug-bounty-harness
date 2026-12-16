# Quick control cards integration dossier

- **Status:** accepted for beta
- **Owner:** Claude Code session (Ryushe's request, 2026-12-15)
- **Branch:** `feat/quick-control-cards`
- **Base commit:** `2c112d6c` (origin/beta)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-16
- **Owning feature branch/ref:** `feat/quick-control-cards`
- **Latest immutable recovery checkpoint:** the implementation commit below
- **Feature implementation commit(s):** see `git log origin/beta..feat/quick-control-cards`
- **Inspiration / canonical references:** transcript audit 2026-12-15: 592 runs since cards launched,
  254 hit a blocker; 38% filed a card; 52% of `record` calls were refused; workers whose packet named
  cards filed 14/14 versus 19/54 without it.

## Intent

Make logging a control painless and visible, so blockers that could lead to a bug (or start a chain
toward one) get a card. Ryushe's rule: if in doubt, log it and mark it unsure; a CAPTCHA, challenge,
429 or dead session that only stops the agent working is not a control. Cards say what getting past
them gets: `immediate` (the bypass is the bug), `chain` (one hop of a 2-6 hop chain) or `unknown`.

## Implemented contract

- `controls.py add --url --stops --bypass [--name --next --next-control --unsure --layer --class
  --gives]`: joins the card with the same name or ID, or files a stub. Everything is validated before
  any write; the URL keeps only scheme, host and path, and URL and stops go through the Attempt
  redactor. Two agents adding the same new name at once share one card. It writes the evidencing
  MapStore observation itself; layer, consumer and payoff stay `unknown`. Joining fills only empty or
  `unknown` fields and reports kept values. A new card lists same-host cards sharing at least two
  distinctive words as "maybe the same control". Shared words never join cards automatically: an
  end-to-end run on Pinterest's real cards showed word matching merges unrelated controls.
- `record` takes `--bypass`, `--next`, `--next-control` (must exist, no loops, at most 12 hops) and
  `--unsure` / `--sure` (clearing unsure needs `--reason`). A bypassed chain card prints its next hop.
- `observe` and `family` accept `--model-id` (11 refusals in the audit).
- Board: "Immediate:" leads Gets; a chain card adds "chain: then ..." to Needs; a Chains section
  lists linked hops head first with hops past and "Work next"; an Unsure section lists unsure cards
  apart (never ranked or suggested). JSON adds `chains` and `unsure`.
- `scripts/append_attempt.py`: an Attempt may carry `control` (name or card ID), `verdict`, `bypass`,
  `next` and `unsure`; it joins or files the card, stores `control_id`, drops the helper fields, and
  the receipt adds `controls` (filed / matched / maybe_same_as). The blocked hint now carries the
  fields to add instead of a pointer, and shortens to "logged on control card X" when done.
- One canonical "A control stopped you" block in `map-store/references/control-records.md`, copied
  word for word into `xss`, `upload-surface`, `ssrf`, `lfi` (`tests/test_control_log_block.py`
  keeps them equal). Bunny's packet template gains a Controls line. Size budgets for those four
  SKILL.md files were raised deliberately (+20 lines each).
- Non-claims: no automatic gadget write on a chain bypass (gadget chain words need the agent's
  judgment; the chain view and the printed next step carry the continuation instead); no change to
  board ranking.

## Evidence and review

- Tests: `pytest -q agents/test_controls.py agents/test_control_gems.py tests/test_append_attempt_cli.py
  tests/test_control_log_block.py`
  plus skill-text suites; `test_skill_size_does_not_regress` fails on four unrelated skills exactly as
  on origin/beta (artifact-decomposition-preflight, bug-goals, js-hunt, js-pull).
- End to end: real CLI against a scratch copy of Pinterest's MapStore (add, record --next-control,
  append_attempt with control/unsure, record --status bypassed, board).
- Independent review: one reviewer, full diff. Findings fixed in the second commit: token leak into cards
  (redaction), a gems test pinned to the old hint, writes before batch validation, unsure cards in
  `queue` and hiding sinks, `record` refusing to fill `unknown` stub fields, late `gives` validation,
  concurrent same-name adds, repeated controls in a batch, the hint asking to resend, silent joins of
  closed cards, plus doc nits. Same reviewer re-checked 7bbfc2be: all 11 fixed; four minor follow-ups
  (match against path-only stub URLs, hash routes, a race-path orphan observation, helper fields beside
  an empty control) fixed with tests in the third commit.
- Decision: accepted for beta.

## Blockers and deferred work

- AI Policies `attempt-recording-policy` should carry the same block; separate repository, separate
  change.
- Goal plan (`goal_router.py plan`) does not yet show board picks or chains; separate change.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/quick-control-cards`
- **Exact resume point:** independent review, then merge to beta.
