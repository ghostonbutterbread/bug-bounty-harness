# Durable live needs in Bunny

When a worker is blocked on a concrete missing live observation — a
source/writer, DOM state/control, route trigger or chunk surface — that it
cannot obtain without leaving its current work, it records or hands the
coordinator a `live_need`:

```bash
bbh agents/live_needs.py create --program <program> --kind dom-state \
  --title "Capture invite dialog" --question "Which controls are in the invite dialog?" \
  --done-when "Dialog state and controls are captured under the route" \
  --target-json '{"host":"www.canva.com","route":"/settings/people","state_key":"invite-dialog"}' \
  --created-by <agent> --run-id <run-id>
```

For a sink in a chunk nobody has reached, use `--kind chunk-trigger` with a `chunk`
URL in the target; the full command, the check to run first and what to do with
partial or blocked needs are in
[`dom-surface-capture.md`](../../live-map/references/dom-surface-capture.md).

The worker reports the returned `LN-...` ID in its `need_surface` checkpoint
with target, question, `done_when` and evidence pointers. The coordinator keeps
that ID in the campaign record and may assign a bounded looker — an ordinary
`bunny-recon` segment with its own browser/account lease and run — to claim and
service it now; otherwise it stays `queued` for a later run.

```bash
bbh agents/live_needs.py list --program <program> --claimable
bbh agents/live_needs.py claim --program <program> --need-id LN-... --agent-id <looker> --run-id <run-id>
bbh agents/dom_surface.py capture --program <program> --cdp-url-file <cdp-path> \
  --url <url> --name "<state>" --kind subsurface --parent-id SN-... \
  --source-need-id LN-... --agent-id <looker> --run-id <run-id>
bbh agents/live_needs.py fulfill --program <program> --need-id LN-... --claim-token <token> \
  --outcome fulfilled --surface-node SN-... --dom-control DC-... \
  --matched-assertion "<what was confirmed>" --observed-build <build> --auth-state <state>
```

The looker captures the state before and after each click, so `new_js_chunks` names
the state that loads the chunk. A looker writes the surface into `live-map`, does not send bug payloads, and
returns a receipt with `surface-node`/`dom-control` IDs and matched assertions.
The requesting hunter resumes from that receipt or a later run queries open
needs. Workers do not allocate lookers; a queued need is not permission to widen
scope and does not replace an external prerequisite recorded in `blockers`.
