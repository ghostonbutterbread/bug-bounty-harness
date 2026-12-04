# Bunny load-first packets integration dossier

- **Status:** review-ready
- **Owner:** Claude (Ryushe's request); Ryushe reviews and merges
- **Branch:** `feat/bunny-load-first`
- **Worktree:** `~/projects/bug_bounty_harness-load-first`
- **Base commit:** `588b592d` (origin/beta, "Merge feat/run-timeline")
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-03
- **Owning feature branch/ref:** `feat/bunny-load-first`
- **Latest immutable recovery checkpoint:** the branch tip commit (single commit)
- **Feature implementation commit(s):** the single commit on this branch
- **Inspiration / canonical references:** Ryushe's Dec 3 audit of Bunny runs;
  `skills/bunny/SKILL.md` *Named policy loads*; `skills/agent-audit/scripts/run_timeline.py`.

## Intent

Ryushe's audit of the Dec 3 runs: workers load the skills their handoff names
and little else. One coordinator named no class skills, so its workers loaded
class skills inconsistently; another named class skills and workers loaded 13 of
22 (short lists fully, 15–26 item menus partly). Hunters also chained into a new
class without loading its skills. The `bunny` rule "any specialists that
pertain" was too vague.

This branch makes every Bunny packet carry a short, concrete **Load first** set
from one canonical class table, tells workers to load the new class's set on a
lead switch or chain, and makes compliance checkable in audits. Unchanged:
scope, ownership, authorization, fetcher-family, and evidence-store rules.

## Implemented contract

- **`agents/class-skills.json`** (moved from
  `skills/agent-audit/references/class_skills.json`): per class `aliases`,
  `policy`, `technique`, `lanes` (sub-skill → surface signal), `situational`
  (skill → obstacle; "load when you hit X", never Load first), `escalation`
  (`impact-escalation` plus `xss-escalation` / `ssrf-impact-escalation`).
  Content change: `business-logic` is now its own class (policy
  `business-logic-modeling`, technique `business-logic`) instead of a `payment`
  alias, so a business-logic packet no longer loads payment skills; lane-type
  entries that were `technique` alternatives (dom-xss…, rce-deserialization,
  password-reset, access-control/idor, prompt-injection, bypass) moved to
  `lanes`/`situational` and still count for audits.
- **Packet rule** in `skills/bunny/SKILL.md` *Named policy loads*, detail and
  example in `skills/bunny/references/dispatch.md` *Worker packet*; matching
  lines in `bunny-collaborative` and `bunny-offhand`. Load first = gstp,
  live-testing-policy, mode skill, and per class its policy, technique, and the
  lane the surface shows; plus What we know, Lead switch, Chains, and the
  worker's first-checkpoint list of loaded skills.
- **Role files** `agents/bunny-{hunter,recon,verifier,reporter}.md`: load every
  Load first skill, list them in the first checkpoint, load a new class's set
  from the table (under `bbh --root`) on a lead switch.
- **`run_timeline.py`:** reads the new table; counts technique, lane, or
  situational skills as the technique; a subagent header shows
  `Packet compliance: packet named (…): …; loaded: … @N; not loaded: …`, found
  through `--children` or the parent's spawn call (Claude meta `toolUseId`, omp
  `parentSession`/sibling file). Names come from a Load first block when present,
  else known skill names in backticks plus bare ones in a clause after "load"
  (real Dec 3 packets list skills unbackticked).
- **`run_summary.py`** (new): `--since "YYYY-MM-DD HH:MM"` tables every security
  run (Claude and omp, main and subagent) with times, runtime, project, agent,
  calls, skills, class verdicts, packet compliance, running; totals per period
  split at first-parent `skills/` commits on BBH `beta` and AI Policies
  `beta/grant-policies` (`--markers` overrides). Read-only, redacted with the
  same `clean()`.
- Non-claims: pattern-based detection (`exhaustive: false`); no runtime
  enforcement of loads; AI Policies routes were not edited.

## Evidence and review

- Tests and commands (from the worktree, with the runtime-beta venv):
  - targeted: `tests/test_run_timeline.py tests/test_run_summary.py
    tests/test_skill_hygiene.py tests/test_bunny_skill.py
    tests/test_bunny_runtime_package.py tests/test_bunny_agent_sources.py
    tests/test_agent_audit_skill.py` and the other bunny-prose tests — pass.
  - full: `pytest -q tests/` — 2407 passed, 1 skipped, with the two known
    environment-only failures excluded (`tests/test_safety_incident.py`,
    `test_managed_capture_must_be_private_and_held_for_write`), which still fail
    as on beta.
- Real data (read-only): `run_summary.py --since "2026-12-03 00:00"` over 62
  transcripts in about 4 s; `run_timeline.py` on Dec 3 Bunny subagents shows
  packet compliance for each.
- Independent review: not yet; Ryushe reviews before merge.

## Blockers and deferred work

- None blocking. Activation is a merge into `beta`: skills are live symlinks
  from the runtime checkout and the role files are installed by aiskillsync
  (not run here).
- Deferred, outside this repository: AI Policies routes
  (`general-security-testing-policy`, `class-derivation-policy`) could point to
  `agents/class-skills.json`; not changed here.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/bunny-load-first`
- **Exact resume point:** review, then merge into `beta` and remove this dossier.
- **Working-tree state at handoff:** clean.

## Decision gates

- **Integration gate:** Ryushe's review; the tests above green on the merge.
- **Activation gate:** merge to `beta` (live symlinks); aiskillsync for role files.
- **Promotion gate:** usual beta → main review.

## Decision record

- 2026-12-03 — created; implementation committed, review-ready.
