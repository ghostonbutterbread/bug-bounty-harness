# Integration dossier: live-needs and DOM surface fixes for chunked apps

## Intent

`live_needs.py` and `dom_surface.py` exist so an agent stuck on a sink in a lazy
chunk can find the UI state that loads it, or queue that for a looker. On a real
chunked app they could not: the lazy chunk was never recorded. This branch makes
that loop work end to end.

## Base and target

- Base: `beta` at `cb968bcb`
- Branch and worktree: `fix/live-needs-dom-surfaces`, `~/worktrees/bbh-live-needs-fix`
- Target: `beta`

## What was wrong, and the fix

| Defect, reproduced before the fix | Fix |
| --- | --- |
| Chunk list stopped at 250 and missed every later lazy chunk: Chrome's resource-timing buffer is full and webpack removes its script tags | Also read the script list from V8 (`Debugger.scriptParsed`); a failure is reported in `gaps` |
| Every state was credited with every chunk the page had ever loaded | `new_js_chunks` / `chunk_baseline` on the node; `introduces_js_chunk` edge in Surface Index |
| Attached with stock Playwright, which pages can detect | Attach through `browser_provisioner.attach` (Patchright) |
| One new banner changed every later control's ID, so recaptures duplicated them | Control IDs no longer use page position |
| `/design/<id>/edit` made a new surface per design | Surface IDs and `path_key` use the route pattern |
| Capture and queue honoured `HARNESS_SHARED_BASE`; the index CLIs did not | All resolve through `storage_resolver.resolve` |
| `fulfill` accepted IDs that were never captured | Checked against the live map |
| Two wordings of one chunk question made two needs | Dedupe on the `chunk` or `state_key`; the second question and clues are kept in the event |
| Packets cut at the limit in hash order, dropping controls | Edges ordered; bulk `loads_js_chunk` edges last |
| Buttons and links filled the XSS view | Only controls that take a value appear in `xss` and `injection` |
| Capture printed every control and chunk | Short receipt; `--full` for everything |
| `dom-xss`, `js-hunt` and the chunked profile never mentioned the queue | Linked from the row an agent reads when stuck |

Control IDs and templated surface IDs changed. No lane held a captured row when
this was written, so there is nothing to migrate.

## Verification

- `BBH_LOCAL_BROWSER_SMOKE=1 .venv/bin/python -m pytest -q agents/test_dom_surface_browser.py`
  drives a 300-chunk local app through the real `PipeBrowser` adapter.
- Focused: `agents/test_{live_needs,live_map,dom_surface,storage_resolver_env_contract}.py`
  and `tests/test_{live_surface_flow,surface_index}.py`.
- Whole repo suite on 2026-12-22: 7,996 passed, 107 skipped, 0 failed.

## Not covered

- Cross-origin iframes and closed shadow roots are still not walked; iframes are
  listed in `frame_gaps`.
- Not yet run against a live target.

## Activation boundary

Source only until merged into `beta`. Remove this file in the merge.
