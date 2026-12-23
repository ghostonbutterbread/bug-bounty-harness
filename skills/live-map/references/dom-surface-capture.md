# DOM surfaces and live needs in `live-map`

`recon/maps/_app/surface-nodes.jsonl` records route-view roots and UI
state/subsurfaces (dialogs, panels, editor modes) with `parent_id`, trigger
sequence, auth/role, build and `loaded_js_chunks`.
`recon/maps/_app/dom-controls.jsonl` records native inputs, textareas/selects,
buttons, links, contenteditable regions, ARIA widgets, canvas controls and
summary controls in that state.

Use `bbh agents/dom_surface.py capture` from the task browser after each
meaningful state change. It links or creates the route, writes both JSONL
files, and prints a short receipt: `surface_node_id`, `route_id`, counts, up to 40
controls (inputs first) and `new_js_chunks`. `--full` prints every stored row.
`gaps` lists what it could not read, such as cross-origin frames.
Do not send bug payloads with capture; security testing stays with the chosen
class skill.

**To learn which state loads a chunk, capture before and after the click.** A page
keeps every script it has loaded, so `loaded_js_chunks` always lists the whole
app. `new_js_chunks` is what this state added since the earlier captures in the
same page load (`chunk_baseline: page-load`), or since its `--parent-id` after a
reload (`parent`). `null` means there was nothing to compare with. A `js-chunks`
entry in `gaps` means the list may be missing lazy chunks; capture again.

```bash
bbh agents/dom_surface.py capture --program <program> \
  --cdp-url-file <task-browser-output>/outputs/live/cdp_url.private.txt \
  --url https://target.example/settings/people \
  --name "People settings" --kind route-root --state-key root \
  --auth-state user:blue --role owner --agent-id <agent> --run-id <run-id>

bbh agents/dom_surface.py capture --program <program> \
  --cdp-url-file <task-browser-output>/outputs/live/cdp_url.private.txt \
  --url https://target.example/settings/people \
  --name "Invite dialog" --kind subsurface --parent-id SN-... \
  --state-key invite-dialog --trigger "click Invite people" \
  --auth-state user:blue --role owner --agent-id <agent> --run-id <run-id>
```

`--payload-file <json>` is available for a pre-captured payload;
`--snapshot-out <path>` writes the captured HTML when requested.

## Queue a live need

First check that nobody has captured it already; a chunk URL, page URL or `SN-` ID
all work as the seed, and an `introduces_js_chunk` edge names the state that loads
the chunk:

```bash
bbh scripts/surface_index.py packet --program <program> --lane web --seed <chunk-url>
```

If a path is blocked on a missing live observation (writer/source, DOM
state/control, route trigger or chunk surface) that the current agent cannot
obtain without leaving its work, create or join a durable live need instead of
closing the surface:

```bash
bbh agents/live_needs.py create --program <program> --kind dom-state \
  --title "Capture invite dialog" --question "Which controls are in the invite dialog?" \
  --done-when "Dialog state and controls are captured under the route" \
  --target-json '{"host":"www.canva.com","route":"/settings/people","state_key":"invite-dialog"}' \
  --created-by <agent> --run-id <run-id>
# a sink in a chunk whose route, trigger or writer you don't know
bbh agents/live_needs.py create --program <program> --kind chunk-trigger \
  --title "Reach invite-dialog chunk" --question "Which UI state loads this chunk, and what inputs are in it?" \
  --done-when "The state that adds the chunk is captured with its controls" \
  --target-json '{"host":"www.canva.com","chunk":"https://static.canva.com/web/<chunk>.js"}' \
  --clues-json '["Invite people", "sink at offset 48213"]' --created-by <agent> --run-id <run-id>
bbh agents/live_needs.py list --program <program> --claimable
bbh agents/live_needs.py claim --program <program> --need-id LN-... --agent-id <looker> --run-id <run-id>
bbh agents/live_needs.py fulfill --program <program> --need-id LN-... --claim-token <token> \
  --outcome fulfilled --surface-node SN-... --dom-control DC-... \
  --matched-assertion "dialog and controls captured"
bbh agents/live_needs.py consume --program <program> --need-id LN-... --actor <agent> --run-id <run-id>
```

`fulfill` accepts only `SN-`/`DC-` IDs that are in the live map. Creating a need for
a `chunk` or `state_key` that is already queued joins it (`deduplicated: true`);
read the returned `status` and `receipt`, since it may already be answered.
`--claimable` lists queued needs only. For ones a looker could not finish, use
`list --status partial,blocked,unreachable`, then
`reopen --need-id LN-... --reason "<what changed>" --actor <agent>` once the
missing account, role or trigger is available.

The need and receipt are separate from the runtime map; never write the queue
into `_app`. `/surface-index` ingests `surface-nodes.jsonl` and
`dom-controls.jsonl` as `surface` and `dom_control` locations with route,
parent, loaded-chunk, introduced-chunk and containment edges. `live_needs` does not replace
MapStore facts, Coverage assessments, Attempts or external Blockers.
