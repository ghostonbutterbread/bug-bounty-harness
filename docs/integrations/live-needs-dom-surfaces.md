# Integration dossier: live needs and DOM surfaces

## Intent

Add a durable live-needs request queue and state-scoped DOM surface capture so a
hunting agent that is blocked on missing live evidence can queue the need
without leaving its current surface, and a coordinator-assigned looker can
fulfil it now or in a later run. Returned DOM observations live in `live-map`
and are queryable through Surface Index.

## Base and target

- Base: `beta` at `1f48259a5b1375a1729b66ddc0cfdccec8ccd028`
- Feature branch: `feat/live-needs-dom-surfaces`
- Worktree: `/home/ryushe/worktrees/bbh-live-needs-dom-surfaces`
- Intended integration target: `beta`
- Slice commits merged: `feat/live-needs-queue` (`1e7acd58`), `feat/dom-surface-map`
  (`62d214e8`), `feat/surface-index-surfaces` (`52563dde`).

## Implemented contract

- `agents/live_needs.py`: lane-local transactional SQLite queue CLI
  (`queued` → `claimed` → `fulfilled`/`partial`/`blocked`/`unreachable`;
  `consume`/`reopen`; `cancel`/`stale`; dedupe + requesters; hashed claim tokens
  with TTL, renewal, expired-lease takeover, and redacted list/show output).
- `agents/live_map.py`: v2 runtime-map paths for `surface-nodes.jsonl` and
  `dom-controls.jsonl`; deterministic `SN-`/`DC-` IDs; validation, route
  linking/creation, locked atomic appends, manifest/summary counts.
- `agents/dom_surface.py`: `capture` CLI; CDP/Playwright capture across top
  document, same-origin frames and open shadow roots; native/ARIA/
  contenteditable/canvas/button controls; loaded script URLs; optional snapshot;
  `--payload-file` path; no target payloads.
- `agents/surface_index/`: sources `app.surface_nodes` and `app.dom_controls`;
  schema `surface_index/4`; dedupes append-log rows, emits `surface` and
  `dom_control` locations/fields and parent/route/chunk/containment edges;
  supports xss query and packet seeds by surface/control ID.
- Docs/workflow: `skills/live-map`, `skills/surface-index`,
  `skills/bunny-collaborative` (+ references), `skills/xss`, `agents/index.md`;
  live needs are queued rather than pulling a warm chain, and the coordinator
  can assign a bounded existing `bunny-recon` segment as looker.

## Evidence

- `.venv/bin/python -m pytest -q agents/test_live_needs.py
  agents/test_live_map.py agents/test_dom_surface.py agents/test_blockers.py
  tests/test_surface_index.py tests/test_live_surface_flow.py
  tests/test_inventory_refresh.py tests/test_skill_command_lane_safety.py
  tests/test_migrated_skill_commands.py tests/test_script_policy.py
  `tests/test_bunny_skill.py` — **151 passed, 86 subtests passed** after review fixes.
- Independent review findings fixed with regressions: blind-mode DOM row
  redaction, explicit-port host normalization/indexing, orphan DOM-control
  rejection, reopen dedupe collision, corrupt manifest recovery, read-snapshot
  transactions, map-wide route write locking, and documented CLI/claimable
  examples.
- Local synthetic CDP capture smoke (Chrome 159 headless against a local HTTP
  fixture; no target traffic) captured native input, unnamed checkbox, button,
  open-shadow input/contenteditable/ARIA widget, same-origin srcdoc frame
  controls and `app.js` loaded-chunk URL.
- Pre-existing unrelated failures: `agents/test_xss_skill_clarity.py` (expects
  `skills/js/SKILL.md` phrase) and `tests/test_skill_hygiene.py` size ratchet for
  three untouched skills (`artifact-decomposition-preflight`, `js-hunt`,
  `js-pull`); touched skills are within budget.

## Activation boundary

Source-only until independent review, merge into `beta`, and runtime lane
synchronization. No live target traffic in implementation tests.

## Next action

Independent review completed and fixes verified; merge into `beta`, run the
focused checks on the integration tip, then retire the slice branches/worktrees.
