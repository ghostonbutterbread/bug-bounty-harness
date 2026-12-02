# Close-to-bug gadgets in goal plans integration dossier

- **Status:** review-ready
- **Owner:** Claude Code session for Ryushe
- **Branch:** feat/close-to-bug-plan
- **Base commit:** e6de1b81
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-02
- **Owning feature branch/ref:** feat/close-to-bug-plan
- **Latest immutable recovery checkpoint:** 929b99ec
- **Feature implementation commit(s):** 929b99ec
- **Inspiration / canonical references:** Ryushe asked how agents find close-to-bug gadgets, whether they remove the tag, and whether pushing the ideas beats tagging; e6de1b81 added the tag.

## Intent

Make a close-to-bug gadget get tested by the next run instead of waiting on the board, and keep the tag honest.

## Implemented contract

- `goal_router.py plan` carries `close_gadgets` for broad, focused and continuation goals: tagged gadgets, oldest tag first, filtered like `leads_backlog` by class (MapStore surface or a tag) and host. Each row gives the remaining link (tag reason, else the body's `untried:` line), `tagged_at`, `days_tagged` and the gadget path. `not_gadget` lists tagged entries without `gadget`. The opening contract works gadgets before leads.
- MapStore refuses `close-to-bug` on write or `tag --add` when the entry lacks `gadget`; removal on legacy entries still works. Gadget-intent query lines append `[close-to-bug]`.
- Skills: bug-goals, hunter-loop (+ freshness reference), bunny-collaborative and bunny dispatch route tagged gadgets first; map-store defers the run-it-now decision to impact-escalation (ai-policies f7d4910).
- Non-claims: no target traffic; no enforcement that a run dispositions every gadget (guidance plus the rewrite-drops-tag default).

## Evidence and review

- Tests: `tests/test_close_gadget_opening.py`, `tests/test_close_gadget_guidance.py`, two new MapStore tests; lead-opening tests updated for the new step order.
- Live read-only smoke: plans for zooplus (2), canva --class idor (1), pinterest (1, no remaining link), sumsub-mbb-og (3 `not_gadget`).
- Affected-test run: 50 files (every test naming a changed module or skill), 579 passed, 3 skipped. Two pre-existing failures also fail on unmodified beta and are logged in BUGFIXES.md: the TMPDIR proxy test and `agents/test_manual_places_to_hunt_skill.py`. The unscoped full suite runs past 15 minutes and was not completed.

## Blockers and deferred work

None blocking. Deferred: the three sumsub `not_gadget` entries need a hunter or Ryushe to rewrite them as gadgets or drop the tag.

## Interruption / resume handoff

- **Exact resume point:** merge into `beta` with `--no-ff`, retire this dossier in the merge, push, delete the branch.
