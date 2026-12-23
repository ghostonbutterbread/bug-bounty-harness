# DOM surfaces and live needs in `live-map`

`recon/maps/_app/surface-nodes.jsonl` records route-view roots and UI
state/subsurfaces (dialogs, panels, editor modes) with `parent_id`, trigger
sequence, auth/role, build and `loaded_js_chunks`.
`recon/maps/_app/dom-controls.jsonl` records native inputs, textareas/selects,
buttons, links, contenteditable regions, ARIA widgets, canvas controls and
summary controls in that state.

Use `bbh agents/dom_surface.py capture` from the task browser after each
meaningful state change. It links or creates the route, writes both JSONL
files, and returns `surface_node_id`, `dom_control_ids`, `route_id` and counts.
`gaps` lists what it could not read, such as cross-origin frames.
Do not send bug payloads with capture; security testing stays with the chosen
class skill.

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
bbh agents/live_needs.py list --program <program> --claimable
bbh agents/live_needs.py claim --program <program> --need-id LN-... --agent-id <looker> --run-id <run-id>
bbh agents/live_needs.py fulfill --program <program> --need-id LN-... --claim-token <token> \
  --outcome fulfilled --surface-node SN-... --dom-control DC-... \
  --matched-assertion "dialog and controls captured"
bbh agents/live_needs.py consume --program <program> --need-id LN-... --actor <agent> --run-id <run-id>
```

The need and receipt are separate from the runtime map; never write the queue
into `_app`. `/surface-index` ingests `surface-nodes.jsonl` and
`dom-controls.jsonl` as `surface` and `dom_control` locations with route,
parent, loaded-chunk and containment edges. `live_needs` does not replace
MapStore facts, Coverage assessments, Attempts or external Blockers.
