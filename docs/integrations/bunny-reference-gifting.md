# Bunny reference gifting

- **Status:** ready to integrate (Ryushe asked for the coordinator update, 2026-12-10)
- **Branch:** `feat/bunny-reference-gifting`, base beta `3e20dd54`, target `beta`
- **Intent:** workers read references their packet names (impact-fit `intent-disproof`, named in the
  verifier role: 21 of 21 runs), but act on a "read X when Y" line in a loaded skill about 3% of the
  time (trigger audit of 484 runs, Dec 3-10). So the coordinator hands references over instead of
  leaving them for the worker to recall.

## Implemented contract

- `bunny` *Named policy loads*: packets also gift references; workers report gifted reads.
- `bunny/references/dispatch.md` *Worker packet*: a **Read first** line (2-4 references or situational
  skills that already fit the surface, each with the signal that earned it, written
  `<skill>/references/<file>.md` so it resolves in BBH and AI Policies skills alike); pointer check and
  skills-loaded comparison cover it; example packet updated.
- `bunny-collaborative`: workers read Read first, checkpoint an `observation` when a watched situation or
  an unmentioned defense, sanitizer, framework, or block appears, and account for gifts in the next
  checkpoint. The coordinator gifts on the checkpoint (`Read now:`, at most two per steer), records
  gifts per worker in the campaign record, and re-steers a gift the next checkpoint ignores.
- `bunny-offhand`: packets carry Read first; a return naming a new situation gets its reference on
  the next packet.
- `agents/class-skills.json` `_about.situational`: an observed obstacle's skill moves to Read first.
- No SKILL.md grew (bunny 75, bunny-collaborative 258, bunny-offhand 18 lines: at budget).

## Evidence

- New tests: `tests/test_bunny_skill.py::test_coordinator_gifts_references_at_dispatch_and_on_checkpoints`
  and `tests/test_run_timeline.py::test_read_first_line_ends_the_load_first_block` (a Read first line
  ends the Load first block, so gifted paths and skills are not counted as Load first).
- `pytest tests/`: 2585 passed, 11 failed; the same 11 fail on clean beta `3e20dd54` (diffed by test ID).
  Three unlogged ones are now in `BUGFIXES.md`.
- Policy alignment: `hunt-orchestration-policy` (AI Policies) owns the general packet contract ("a child
  loads what it is told"); gifting is consistent with it, no conflict. Not changed there: hunter-loop
  sidecar packets could adopt Read first later.

## Blockers and deferred work

- Not yet measured live. Re-run the trigger scanner on Bunny runs after activation and compare gifted
  reads with the 7/231 baseline (memory `reference-read-rates-20261210`).
- Coordinators pick gifts from each class skill's situation rows, which are uneven today; the planned
  `Use when:` headers and generated catalog would make picking mechanical.

## Decision record

- 2026-12-10: built and integrated on Ryushe's request. Dossier removed from beta at merge.
