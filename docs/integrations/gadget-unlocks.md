# Gadget unlocks integration dossier

- **Status:** review-ready
- **Owner:** Ryushe + coding agent
- **Worktree:** `~/worktrees/bbh-gadget-unlocks`
- **Branch:** `feat/gadget-unlocks`
- **Base commit:** `679f3ad2` (beta)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-21
- **Latest immutable recovery checkpoint:** implementation commit on `feat/gadget-unlocks`
- **Feature implementation commit(s):** implementation commit on `feat/gadget-unlocks`
- **Inspiration / canonical references:** MapStore `needs`/`gives` chain words (`agents/gadget_chain.py`); existing `chain_hints` and `_sink_rows` in `agents/controls.py`; goal-plan close-gadget ordering (`scripts/goal_router.py`); Bunny worker packet (`skills/bunny/references/dispatch.md`).

## Intent

Make stored gadgets useful in both directions without adding XSS-specific rules:

1. Logging a gadget automatically tells the agent what waiting gadgets it
   completed (and what already supplies its own needs), so a newly found gadget
   can promote a chain instead of sitting unused.
2. A missing capability defaults to querying MapStore (`query --gives ...
   --intent gadget`) before the agent searches the app or parks; only
   `suppliers: none` calls for a bounded subagent to find the gadget.
3. Class views stay focused: show chains that work together (XSS -> ATO) in both
   classes; hide unrelated LFI/XSS combinations.
4. Unlocked chains surface above close-to-bug gadgets and the lead backlog in
   goal plans and Bunny packets, and above missing-input sinks on the bypass
   board.

Boundaries preserved: capability words are candidate matches, not proof; agents
still compare `grants`/`requires` and prove the real chain. No new persistent
status field or automatic status mutation; unlock state is derived from live
entries.

## Implemented contract

- `agents/gadget_chain.py` owns `evaluate_chain`, `chain_states`,
  `unlocked_chains`, `write_chain_summary`, class touch (`entry_classes`,
  `class_filter_value`), host matching (`chain_on_host`), and live-status
  filtering. Preconditions are assumed true and listed apart; `other` never
  completes a group; hostless matches are `possible`, not `host-confirmed`.
- Class relevance is the union of classes touched by supplier and waiter
  (surface, class tags through `agents/vuln_classes.py`, and class-named
  capability words). An XSS gadget that unlocks an ATO gadget appears in both
  `--class xss` and `--class ato`; an unrelated LFI unlock stays out.
- `agents/map_store.py`:
  - `write` and `chain` print a chain summary to stderr when a gadget has chain
    terms (stdout keeps the path/entry line): unlocked by this write/change,
    partial advances, this gadget's needs with suppliers or the next query.
  - `unlocked --class/--host [--limit] [--json]` lists complete chains.
  - `query --gives/--needs` accepts `capability@host`, uses host-aware
    `satisfies`, and accepts `--class`.
- `scripts/goal_router.py` adds `unlocked_gadgets` (class/host filtered,
  host-confirmed first, newest supplier first, limit 10) and places it ahead of
  `close_gadgets` and `leads_backlog` in opening contracts.
- `agents/controls.py` lists gadget-unlocked sink chains as `state: unlocked`
  / `rank_state: unlocked` rows with suppliers, ahead of missing-input sinks,
  and lets the suggested pick choose them. An open control's `--gives` keeps
  the old contract: the sink row disappears and the control row carries the
  chain. The bypass-board reference documents the new state.
- `skills/map-store`, `skills/bug-goals`, `skills/hunter-loop`,
  `skills/bunny`, `skills/bunny-collaborative`, and
  `skills/bunny/references/dispatch.md` document the default query, class rule,
  unlocked-first packet ordering, and coordinator subagent fallback.
- AI Policies `hypothesis-expansion-policy` carries the generic stored-gadget
  query default; no class-specific skill was changed.

## Evidence and review

- New tests: `tests/test_gadget_unlocks.py` (10 tests: class visibility, host/
  precondition/`other`/status/partial matching, CLI write summary + unlocked +
  live-status query, chain-update summary, goal-plan order/filtering, board
  unlocked rows and suggested pick, open-control feed behavior, preconditions
  and class touch, write-summary group progress, malformed/hostless host
  filtering).
- Updated tests for the new work order: `test_close_gadget_guidance.py`,
  `test_lead_backlog_guidance.py`, `test_lead_backlog_opening.py`, and
  `tests/skill_size_budget.json` (deliberate growth for edited skills).
- Agent test files (`agents/test_controls.py`, `test_control_gems.py`,
  `test_control_reconcile.py`, `test_gadget_chain.py`, `test_map_store.py`) +
  `tests/test_gadget_unlocks.py`: **250 passed**.
- Targeted tests tree (goal router, close/lead gadget guidance + opening,
  Bunny, control log, surface packet, append-attempt, program docs, trust map,
  XSS impact routes, bug-goals runner, non-size skill hygiene): **passed**.
- AI Policies: `python3 scripts/policy_lint.py --root .` passed; targeted tests
  **71 passed** (one pre-existing dirty-tree test deselected).
- Read-only E2E against real Playtika MapStore:
  - `map_store.py unlocked --program playtika --class xss --json` returned 15
    complete chains, including the XSS -> ATO chain
    `HoF canvas bridge OneConnect token theft verified through PRAS XSS chain`
    supplied by the verified PRAS XSS origin gadget; `--class ato` returned 11,
    `--class lfi` returned 6.
  - `goal_router.py plan --program playtika --class xss` returned
    `unlocked_gadgets.total = 15` (10 shown in plan), with unlocked ahead of
    close/leads.
  - `controls.py board --program playtika --class xss --json` returned 6
    unlocked chain rows with `sinks=0`, ranked at the top of the board.
  - `map_store.py query --gives xss@hof-dsa.playtika.com --class xss --intent
    gadget --json` returned 4 host-compatible suppliers.
- Pre-existing unrelated issue: `test_skill_size_does_not_regress` still reports
  untouched over-budget skills (`artifact-decomposition-preflight`, `js-hunt`,
  `js-pull`); the edited skills were rebudgeted deliberately.

## Review findings resolved

Independent reviewer findings were fixed on this branch:

- Open-control `--gives` had been treated as a completed gadget supply, making
  a sink row outrank its own open control and breaking existing board tests.
  Restored the control-fed sink contract; only live gadgets create an unlocked
  sink row.
- CLI query error wording changed for unknown words; restored the previous
  `unknown chain word` contract.
- `write_chain_summary` could report a duplicate alternative supplier as
  progress and miss progress in a non-best needs group; it now compares
  per-group missing counts before/after.
- Precondition `role` (an `access-control` alias) leaked into chain classes;
  `entry_classes` now skips preconditions.
- Host filtering matched malformed URLs and ignored URL-less term hosts; it
  now requires a parsed hostname per URL and uses term hosts only for entries
  without a URL. Wildcard needs on a URL-bearing entry no longer match
  unrelated hosts.
- Chain-term queries now default to live statuses (`active`, `candidate`,
  `needs_recheck`); supplier query docs state host/remaining-term qualification
  and the `observations` JSON schema.
- `skills/bypass/references/bypass-board.md` updated for unlocked rows.

Retained deliberately: `controls.py board --class` keeps its documented
alias key specificity (`--class xss` expands aliases; `--class stored-xss`
matches only that alias), pinned by `agents/test_controls.py`.

## Blockers and deferred work

None preventing integration. Residual limits:

- Unlock matching is a capability/host graph, not a semantic proof; agents must
  still confirm `grants`/`requires` in the live consumer.
- Lead objects do not yet carry structured `needs`/`gives`; they remain prose
  `wake_condition` items outside the unlocked graph (gadgets and control-board
  sinks are covered).

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/gadget-unlocks`
- **Latest immutable recovery checkpoint:** implementation commit on this branch
- **Feature implementation commit(s):** implementation commit on this branch
- **Exact resume point:** integrate into `beta`, delete this dossier from the
  integration target in the merge, rebudget already recorded.
- **Working-tree state at handoff:** clean after commit (see git status).

## Decision gates

- **Integration gate:** passed targeted tests + independent reviewer check; merge into beta.
- **Activation / cohort gate:** skills live through the beta checkout symlinks after merge; no service restart required.
- **Promotion gate:** not requested; stable/main promotion is separate.

## Decision record

- 2026-12-21 — created; implementation complete; targeted suite 199 passed; read-only Playtika E2E passed; independent review completed; all review fixes applied; agent + new suite 250 passed; targeted tree passed; review-ready.
