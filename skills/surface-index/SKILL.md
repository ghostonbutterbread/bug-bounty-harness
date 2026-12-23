---
name: surface-index
description: "Use to inspect known surface, candidates, coverage, or gaps in a lane."
---

# Surface Index

- **What:** a derived, read-only, vulnerability-neutral view over the lane's
  known locations, fields, API/RPC operations, flows, objects, observations,
  coverage, hypotheses, and gaps.
- **When:** you want to see the current known surface, choose or inspect a
  candidate location, understand how a route or RPC connects, check prior
  observations or coverage, or find thin spots in the map.
- **How:** resolve the lane with `--program/--lane`, run the compact brief,
  query, or packet command, then validate the selected surface live. `query`
  returns compact cards by default; use `packet` for one chosen location.
- **Policy:** load `data-store-guidance` before treating the index as a store.
  It is a derived view, not a source of truth. Live testing still follows
  `general-security-testing-policy` and the applicable live chain.

## Locate and query it

The index lives under the resolved lane root:

```text
<lane-root>/recon/surface_index/LATEST
```

Use the BBH launcher; it resolves the selected checkout and pinned Python
environment:

```bash
bbh scripts/surface_index.py brief --program <program> --lane <lane> --json
bbh scripts/surface_index.py query --program <program> --lane <lane> \
  --view xss --limit 50 --json
bbh scripts/surface_index.py packet --program <program> --lane <lane> \
  --seed '<url-or-path>' --json
bbh scripts/surface_index.py csp --program <program> --lane <lane> \
  --host '<host>' --class strict --json
```

`query`, `packet`, `brief`, and `csp` auto-run the lane's configured inventory
refreshers (incremental caches; `<lane>/recon/inventory_refresh.json`) before
the staleness check, then rebuild stale `LATEST` when canonical sources changed
or no snapshot exists. Each refresh is local under a lock and sends no target
traffic; agents no longer need to run manual proxy-scan, chunk-merge, or
index-rebuild commands for normal queries. Refresh errors and warnings go to
stderr and never block returning the current/latest snapshot. `--no-refresh`
skips both inventory refresh and index rebuild and reads the current snapshot;
an explicit `--index` is an immutable snapshot that skips refresh. `sources`
only reports freshness and stays read-only.

Configure refreshers in `<lane>/recon/inventory_refresh.json` (version 1,
ordered `steps` list; relative paths resolve against the lane root, absolute
paths are preserved). Built-in step kinds: `proxy_provenance` (incremental
`.mitm` flow scan with a SQLite cache), `js_chunk_locations` (merge route-chunk,
chunk-origin, or provenance inputs into `recon/js/chunk_locations.jsonl` when
input signatures change), and `command` (explicit argv with `{root}`
substitution and cwd at the lane root; bounded diagnostics). Missing config is
a disabled no-op; malformed config or a failed step is reported without
crashing a query. State lives in `<lane>/recon/inventory_refresh_state.json`
and successful unchanged steps are skipped; failures are retried. Inspect or
force a pass explicitly:

```bash
bbh scripts/inventory_refresh.py status --program <program> --lane <lane> --json
bbh scripts/inventory_refresh.py run --program <program> --lane <lane> --json
bbh scripts/inventory_refresh.py run --program <program> --lane <lane> --force --json
```

The lower-level commands below remain explicit/force/debug options for direct
TSV or mapping rebuilds. To rebuild chunk -> route mappings offline from
captured mitmproxy flows (no new live traffic), extract a supplementary proxy
provenance TSV (pass `--cache <sqlite>` for the incremental per-file cache and
`--force` to rescan all files) and pass it as an additional `--route-chunks`
input in any order:

```bash
bbh scripts/js_proxy_provenance.py build --flows <flows-dir-or.mitm> \
  --page-host-suffix <page-domain> --chunk-host-suffix <chunk-domain> \
  --known-chunks <lane>/recon/js/chunk_locations.jsonl \
  --output <proxy-route-chunks.tsv>
bbh scripts/js_chunk_locations.py build --program <program> --lane <lane> \
  --route-chunks <route-chunk-candidates.tsv> \
  --route-chunks <proxy-route-chunks.tsv> \
  --output <lane>/recon/js/chunk_locations.jsonl
```

Proxy provenance evidence kinds rank `proxy_html_script` > `proxy_referer` >
`proxy_sequence`; all sit below closure/inventory rows so they fill missing
route -> chunk mappings without overwriting richer existing metadata. Check the
build summary `status`: `completed_with_failures` lists failed flow files in
`failed_files` and is not an exhaustive rebuild. For a nonstandard lane root,
pass `--root` instead of `--program`.

Useful query filters: `--view general|xss|idor|ssrf|csrf|redirect|injection`,
`--kind`, `--host`, `--text`, `--field`, `--write-capable`, and `--has-fields`.
Add `--details` only when the raw source shape is needed. Start with `brief` if
you need orientation; use a view or packet when you have a concrete question.

Live-map surface captures are canonical JSONL sources, not derived edits:
`recon/maps/_app/surface-nodes.jsonl` and `dom-controls.jsonl`. The index emits
`surface` locations (route roots and UI state/subsurfaces with `parent_of`
relations) and `dom_control` locations (state-scoped controls with `dom` fields
and `contains_control` edges). Use `packet --seed SN-...` or `--seed DC-...` to
expand the route, parent/child surfaces, controls and chunk edges (`introduces_js_chunk` = the state that added it);
old flat `dom_input` locations from `apimap` remain supported. Rebuild or
normal query refresh after new captures.

`csp` queries raw CSP header observations (`--host`, `--url`, `--class`,
`--limit`; `--json` or `--format md`). It reads the canonical JSONL source
`recon/headers/header_observations.jsonl` (required `url`; optional `method`,
`status`, `observed_at`/`captured_at`, `source`, `evidence_path`, `challenge`,
exact raw `csp`/`csp_report_only` or `csp_ro`, `note`). Raw header values are
stored byte-exact in `header_observations.raw_csp` and
 `raw_csp_report_only`; derived `csp_verdict`, `csp_class`, and posture JSON are
 separate columns. Schema version is `surface_index/6`.

A capture producer appends one JSON object per line to
`recon/headers/header_observations.jsonl` (never edit the derived snapshot):
required `url`; optional fields as above; keep `csp`/`csp_report_only` values
byte-exact and store only CSP/security-header values (no cookies or tokens).
To log the exact raw value of a control card, use `/map-store`
(`controls.py record/add --raw-control` or `--raw-control-file`; inspect with
`controls.py show --json`); the value appears as `behaviors.raw_control` and in
packets.

### Capture exact raw controls (required when a control stops you)

When a CSP, WAF, sanitizer, validator, encoder, or auth control stops a probe,
record the control's exact observed value in the same turn — never paraphrase
it, normalize nonces/whitespace, or leave it only in a run note:

```bash
bbh agents/controls.py add --program <program> --lane <lane> \
  --url '<url>' --stops '<what it blocked>' --name '<control>' \
  --raw-control-file <exact-header-or-policy-file>
# existing card: --raw-control-file with record (changing it needs --reason)
bbh agents/controls.py record --program <program> --lane <lane> \
  --name '<control>' --raw-control-file <exact-header-or-policy-file>
bbh agents/controls.py show --program <program> --id <control-id> --json
```

Store the exact bytes captured from the response or runtime. For an HTTP CSP
control include the exact header line (`Content-Security-Policy: ...`); for a
multi-line value use `--raw-control-file` (or `--raw-control "<verbatim>"` for
a short single-line control). `add` files or joins a card and fills
`raw_control` only when it has none; `record` updates an existing card and
requires `--reason` to change the value. The value appears as
`behaviors.raw_control` in `controls.py show --json`, MapStore cards, and
Surface Index packets.

For host/route CSP measurements, also append one JSON object per line to
`recon/headers/header_observations.jsonl` with the exact header **value**
(no `Content-Security-Policy:` prefix) in `csp` / `csp_report_only` (or
`csp_ro`): required `url`; optional `method`, `status`,
`observed_at`/`captured_at`, `source`, `evidence_path`, `challenge`, `note`.
Store only CSP/security-header values, never cookies or tokens. Do not edit the
derived `recon/surface_index/` snapshot. When both apply, keep both: the header
observation feeds host/class `csp` queries, and the control card carries the
control identity, bypass families, and exact raw value on the control board.

## Read the result

- `locations`: routes, RPCs, DOM inputs, stream methods, and other entry points.
- `fields`: named inputs with value shape, attacker-control hints, and source
  evidence. `sources_json` shows multiple merged sources.
- `edges`: relationships such as RPC -> route bridges, flow -> route, and
  object -> route. Follow them to find related URLs, observations, and tests.
- `urls`, `url_observations`, `url_test_runs`: indexed URLs and tested-state
  detail.
- `observations`, `behaviors`, `coverage`: prior facts, controls, and review
  state. Treat them as evidence pointers, not a queue of confirmed findings.
- `header_observations` (and compact `csp_headers` on query location cards,
  full rows in packets): exact raw CSP header values plus derived CSP class and
  posture; `--details` adds per-header `host`, `path`, `path_key`, `location_id`,
  `method`, `note`, and `csp_posture`. Behaviors may carry exact `raw_control`
  from their control card.
  `brief` reports the header count and `csp_class_counts`; exports include
  `header_observations.jsonl`.
- `js_chunk` locations and `loads_js_chunk` edges: bounded JS chunk -> route
  mappings ingested from `recon/js/chunk_locations.jsonl`. Seed `packet` with a
  chunk URL or route URL to follow the edge between a chunk and the page or UI state that
  loads it; `query --kind js_chunk --host <chunk-host>` lists chunks. Offline
  proxy-derived mappings carry `proxy_html_script`, `proxy_referer`, or
  `proxy_sequence` evidence kinds.
- `hypotheses`: leads with route/object references; these are not proof.
- `gaps`: missing or partial sources and index limitations, including rows left
  out by the saved scope, exclusions included (`rows_out_of_scope`), and scope lines nothing could read
  (`scope_lines_unusable`). An empty packet or missing field means unknown, not safe.
- `totals` and `truncated` in a packet: the real size of each section, and which
  ones `--limit` cut. A URL seed only matches its own host; if the index has that
  path on other hosts, the error names them.
- `global_params`: a flat parameter vocabulary from `param_inventory.json`; it
  is not attributed to a route and is not proof that a route accepts a field.

View results are heuristic candidate ordering. `attacker_controlled` and field
hints are low-confidence leads. Verify the current application before treating
any edge as true.

## Write-back ownership

The index is derived and read-only. Write durable facts, controls, observations,
 coverage, and attempts through their normal owners (`map-store`, `url-ingest`,
 `coverage`, Attempts, etc.). Raw CSP header rows are appended to
 `recon/headers/header_observations.jsonl` by the capture producer (schema
 above), raw control values live on MapStore control cards, and JS chunk -> route
 mappings are written to `recon/js/chunk_locations.jsonl` by
 `bbh scripts/js_chunk_locations.py build` (from JS inventory provenance,
 route-chunk closure TSVs, or offline mitmproxy provenance TSVs produced by
 `bbh scripts/js_proxy_provenance.py build`), including when the configured
 inventory refresher runs them automatically. The next query or packet rebuilds
 `LATEST` when those sources change or the schema version differs; never edit
 its SQLite database or JSONL exports as if they were canonical.

If the map is thin or a gap identifies missing evidence, use
`surface-expansion`, `recon`, or `focused-recon` to gather more surface. The
agent decides whether to use the index or expand; there is no mandatory gate.
