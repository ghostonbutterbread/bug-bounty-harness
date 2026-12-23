# Earned closure integration dossier

- **Status:** review-ready, not merged, not live
- **Owner:** Ryushe
- **Branch:** `feat/earned-closure`
- **Base commit:** 7611b847
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-22
- **Companion branch:** AI Policies `feat/hunt-depth` (target `beta/grant-policies`)

## Intent

Agents were closing surfaces early and nothing said when to come back. Canva had
CSP closures that held in the browser tested but not in the older engine its
desktop app ships. Depth stays the default; closing now has to leave a way back.

## Implemented contract

- Coverage refuses `bounded_review` without `reopen_when`, and without a browser
  version when the boundary names a browser rule. `in_progress` and `blocked` are
  unchanged, and old rows stay readable.
- MapStore prints a note, and still saves, when `archived` or `defended` doesn't
  say what would reopen it. It isn't a refusal because archiving is also used for
  housekeeping.
- `scripts/closure_audit.py --browser "Chrome 156"` lists closures that rest on a
  browser rule and don't record a test there. Read-only and never run on its own.
- Hunter Loop, Bug Goals, Coverage, CSP Bypass and Bunny Collaborative now match.

It does not judge whether a test was good, and it does not send agents through
old closures as an opening move. Both checks are keyword matches.

## Merge order

Merge the AI Policies branch first or together: Bug Goals points at the section
*Hunt deep, leave on purpose*, which only exists there.

## Blockers and deferred work

- None known. Remove this file when the branch merges.
