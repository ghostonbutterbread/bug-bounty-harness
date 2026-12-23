# Chunked JavaScript profile

Use this profile when `inventory` reports `js_profile.profile: "chunked"`, or
when you directly observe a chunked runtime (webpack/Next/Vite chunk loaders,
chunk manifests, `webpackJsonp`/`__webpack_require__`, hashed lazy chunk URLs).
The profile is generic methodology, not a program or domain rule. Inventory
auto-detects it from content and URL evidence and persists the result at
`<library-root>/profile.json`; later pulls keep that profile when a single run
has no new signals. Update it only when current evidence differs
(`--js-profile standard` or `--js-profile chunked`).

## What changes in a chunked build

Treat the JavaScript as a build graph, not a bag of independent files:

1. **Find the build shape.** Identify the runtime/bootstrap script, chunk URL
   builder, public path, route/build manifests, module ids, and lazy chunk
   names. Chunk ids and module ids are build-scoped: never join ids across
   different `sha256` builds.
2. **Prefer live-driving.** Drive the normal routes and flows with the task
   browser/proxy, observe the scripts the client actually loads (initial,
   preload, lazy and route chunks), then feed those URLs to inventory with
   `--input` plus `--provenance-input`. `inventory --page` fetches only initial
   scripts and preloads; it does not discover lazy or route chunks. A pure URL
   list from a manifest is a starting point, not proof that a chunk ran.
3. **Close the route.** For each selected route/flow, build the closure:
   runtime/manifest → entry chunk(s) → lazy/route chunks → module graph →
   source/sink/consumer. Use `module_graph.py` for define/require links and
   `cdp/coverage_join.py` + `cdp/sink_recorder.js` when runtime execution
   coverage is available. When source maps are absent, use module ids, runtime
   coverage, `string_index.py`, and the route's observed requests to bridge a
   label on screen back to the chunk that rendered it.
4. **Trace across boundaries.** A source in one chunk often reaches a sink or
   request builder in another. Follow callers/callees and lazy imports across
   the closure; do not stop at the chunk boundary or treat a nearby offset as a
   proven flow.
5. **Record the gap.** File-list or manifest-only pulling is not route
   coverage. Name unobserved routes, unmounted chunks, missing source maps, and
   unmeasured runtime coverage as gaps instead of claiming exhaustion. For a
   chunk that matters but has no known route or trigger, capture the state that
   loads it or queue a live need
   ([`dom-surface-capture.md`](../../live-map/references/dom-surface-capture.md)).

## Read diff and the offset evidence ledger first

Every `inventory` pull writes and summarizes:

- `manifest.json` → `js_profile`, `diff`, `evidence_ledger` and `outputs`.
- `<run-root>/diff.jsonl` — every **new** or **changed** JavaScript artifact:
  script bundles, inline scripts (`#inline-script-N`), and source maps, with
  `previous_sha256`, `sha256`, byte counts, provenance, and signal counts.
  Unchanged artifacts are counted in the manifest summary. Diff rows survive
  `--resume`. This is all JavaScript, not only chunks.
- `<run-root>/evidence_ledger.jsonl` — one flat row per `source_sites` or
  `sink_site` hit, emitted with the pulled run. Rows carry `program`,
  `run_id`, `kind`, `artifact_kind`, `url`, `artifact_path`, build `sha256`
  (and bundle/source-map ids for modules), `offset_basis` (`bundle` or
  `source_map_module`), character `offset`/`end`, 1-based `line`/`column`,
  `name`/`signature`, `family`, `tier`, and page/source provenance.
- `<library-root>/profile.json` — persisted profile (profile, basis, signals,
  source, `run_id`, `updated_at`). Read it before pulling or reviewing.

Read `diff.jsonl` before deep review and start with changed/new hashes: because
observations are keyed by `sha256`, changed bytes have no prior observation and
reappear as unobserved, while unchanged bytes retain their recorded depth. A
changed chunk or runtime manifest reopens every route that loads it. Use
`evidence_ledger.jsonl` to cite a build, offset and line/column in review
notes/handoffs; after a rebuild, re-locate or invalidate the old row rather
than reusing a stale offset. Promote durable app behavior to MapStore, not a
second knowledge store, and record review depth through
`bbh agents/js_analyzer.py observe`.

## Commands

```bash
# Pull with provenance for browser/proxy-observed scripts and lazy chunks.
bbh agents/js_analyzer.py inventory <program> \
  --input <observed-js-urls.txt> \
  --provenance-input <provenance.jsonl> \
  --target-host <in-scope-host>

# Read manifest.js_profile / manifest.diff, then:
cat <run-root>/diff.jsonl
head -n 5 <run-root>/evidence_ledger.jsonl

# Correct the persisted profile only when current evidence differs.
bbh agents/js_analyzer.py inventory <program> --js-profile standard ...
```

The profile does not authorize requests or expand scope. Live-driving follows
the normal scope, ownership, rate, and browser-session policies.
