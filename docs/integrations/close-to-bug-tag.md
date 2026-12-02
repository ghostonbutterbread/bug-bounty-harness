# close-to-bug marker tag integration dossier

- **Status:** accepted 2026-12-01; merged into `beta` after the escalation audit agents stopped writing. Dossier retired from the target in the merge commit.
- **Branch / base / target:** `feat/close-to-bug-tag` from `origin/beta` `7f218c6f`, target `beta`.
- **Intent:** Ryushe asked for gadgets that are close to being a bug to carry a specific tag so they are easy to spot, and prefers the word "gadget" over "primitive".

## Implemented contract

- `agents/map_store.py`: `MARKER_TAGS = {"close-to-bug"}`, excluded from the supersede identity, so a titled re-write with or without the marker still replaces the current entry. A re-write that drops a marker the superseded entry carried prints a notice. New `tag` subcommand and `MapStore.update_marker_tags`: add or remove marker tags only, in place, with a required reason; body `Tags:` line, lifecycle note and `tag_history` updated; other tags refused ("titled re-write").
- `skills/map-store/SKILL.md`: operator term flipped back to **gadget**; close-to-bug criteria and the `tag` command (budget 556 -> 567). Reference notes marker tags in identity and the command. `skills/manual-hunter/SKILL.md`: "gadgets" wording.

## Evidence

- `agents/test_map_store.py`: 99 passed (4 new: in-place add/remove, identity, refusals, CLI).
- Skill hygiene and guidance suites: 157 passed with the MapStore file.

## Activation and next step

- Merge `--no-ff` into `beta`, push, `aiskillsync sync all --apply`. Then apply `close-to-bug` from the audit results (`~/Shared/web_bounty/_runs/2026-12-01-primitive-escalation-audit/results-g*.json`, `close_to_bug: true`).

## Decision record

- 2026-12-01: accepted and merged. Deferred: none for the code. Tagging the audit's `close_to_bug` gadgets follows activation (group 3 results; groups 1 and 2 ended before writing results).
