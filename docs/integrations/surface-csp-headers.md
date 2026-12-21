# Integration dossier: feat/surface-csp-headers

- Status: implementation complete; reviewed and tested by parent; merging into beta
- Task: exact raw control logging on control cards and raw CSP header
  ingestion/querying in Surface Index
- Worktree: `/dev/shm/bbh-surface-csp-headers`
- Branch: `feat/surface-csp-headers`
- Base (beta): `d7990711`
- Merge target: beta (leave uncommitted for parent review/integration)

## Contract

### Control cards (`agents/controls.py`)

- Optional exact field `raw_control` on control records. Stored verbatim in
  `control.json` and returned by `show --json` / `detail`: no lowercasing,
  whitespace collapsing, redaction, or `_one_line`; multiline values allowed.
  Empty or whitespace-only values are rejected.
- CLI `--raw-control TEXT` and `--raw-control-file PATH` (mutually exclusive,
  file read as UTF-8 bytes verbatim) on `record` and `add`.
- `record` follows existing revision rules: changing an existing `raw_control`
  needs `--reason` and appends a revision row with exact old/new to
  `control_rows.jsonl`.
- `add` / `_join` fills `raw_control` only when absent; a differing existing
  value is kept and reported under `kept`.
- MapStore behavior card `index.md` renders `Raw control:` in a fenced code
  block whose fence is longer than any backtick run in the value; revision
  markdown does not dump raw values inline.
- Existing tags, kinds, layer and classification are unchanged; legacy cards
  without `raw_control` load/render as before.

### Surface Index (`agents/surface_index/`)

- New canonical source: `headers.observations` at
  `recon/headers/header_observations.jsonl` (`jsonl`). Missing source is
  non-fatal and appears as a source status/gap.
- Row contract: required `url`; optional `method`, `status`, `observed_at`
  (alias `captured_at`), `source`, `evidence_path`, `challenge`, exact raw
  `csp` and `csp_report_only` (alias `csp_ro` when canonical absent), `note`.
  Raw header strings are never normalized.
- Schema version `surface_index/2` (`PRAGMA user_version = 2`) adds
  `header_observations` (raw values plus derived `csp_verdict`, `csp_class`,
  `csp_posture_json`; indexes on host, host/path, location_id, csp_class) and
  nullable `behaviors.raw_control`.
- Build links header rows to an existing route location by
  `route_location_id(host, method, path_key)` only (never creates routes),
  skips invalid/out-of-scope rows with gaps, and attaches `behaviors.raw_control`
  from the sibling `control.json` when the behavior kind includes `control`.
- Shared CSP parser extracted to `agents/csp_headers.py`; `trust_map.py` imports
  and re-exports the same helpers. Wrapper maps trust-map verdict to
  `csp_class` slugs: `strict`, `nonce-hash`, `host-allowlist`, `weak-inline`,
  `weak-attacker-host`, `weak-scheme-wildcard`, `report-only`, `none`.
- Query/API:
  - `query_csp_headers(index, host, url, csp_class, limit)` returns
    `{schema_version, filters, total, returned, results}` with exact raw CSP,
    parsed `csp_posture`, and metadata; supports `*.` host filters, full URL or
    path-only URL seeds, and class filters.
  - `query_locations` attaches compact `csp_headers` (raw CSP, derived class,
    evidence metadata; `csp_posture` with `--details`).
  - `packet` includes full matching `header_observations` and `behaviors`
    rows include `raw_control`; markdown packet renders raw CSP/raw control
    fenced blocks and derived classes.
  - `brief` includes `header_observations` count, `csp_headers` summary and
    `csp_class_counts`; exports include `header_observations.jsonl`.
  - `_stale_reasons` flags `meta.schema_version != SCHEMA_VERSION` and newly
    declared literal sources; `ensure_index` rebuilds `LATEST`, explicit
    `--index` remains immutable.
  - Old `surface_index/1` snapshots (no header table / no `raw_control` column)
    are guarded in query/packet/brief.
- CLI adds `surface_index csp` (`--host`, `--url`, `--class`, `--limit`,
  `--no-refresh`, `--format md|json`/`--json`) with auto-refresh via
  `ensure_index`.

## What changed

- `agents/csp_headers.py` (new shared pure CSP parser/classifier + class slug wrapper)
- `skills/trust-map/scripts/trust_map.py` (imports shared helpers; behavior unchanged)
- `agents/controls.py` (raw_control field, CLI flags, join/fill, safe fenced render)
- `agents/surface_index/sources.py` (header source spec)
- `agents/surface_index/schema.py` (schema v2, header table/indexes, behaviors raw_control)
- `agents/surface_index/build.py` (header ingestion, behavior raw_control, exports/brief/SQLite)
- `agents/surface_index/query.py` (csp query, location/packet/brief surfacing, guards, staleness)
- `agents/surface_index/cli.py` (`csp` command, raw fenced rendering in packet/csp markdown)
- `skills/surface-index/SKILL.md`, `skills/map-store/references/control-records.md`
- `agents/test_controls.py`, `tests/test_surface_index.py`

## Deviations

- None material. Extra beyond the minimum: `brief` JSON also exposes
  `csp_headers` summary and `csp_class_counts`; `_stale_reasons` also flags
  newly declared literal source specs; `query_locations` compact CSP rows
  include `header_observation_id`; behavior `control.json` lookup also tries
  a lane-root-relative `row['path']` fallback after the canonical
  `recon/maps/<path>` base.

## Tests / evidence

Run in `/dev/shm/bbh-surface-csp-headers` with `.venv/bin/python`:

- `.venv/bin/python -m pytest -q tests/test_surface_index.py tests/test_trust_map.py agents/test_controls.py tests/test_surface_packet.py agents/test_map_store.py`
  -> `244 passed in 58.09s`
- `.venv/bin/python -m pytest -q tests/test_append_attempt_cli.py agents/test_control_reconcile.py agents/test_control_gems.py`
  -> `114 passed in 21.40s`

Coverage added: exact raw CSP preservation (quotes/semicolons/case/nonces/
CRLF-newlines), derived classes for strict/report-only/weak-inline/none/
host-allowlist/weak-attacker-host/weak-scheme-wildcard/nonce-hash, host/URL/
class filters, query card `csp_headers`, packet full rows + markdown fences,
`csp` CLI JSON/markdown, brief counts/distribution, export file, missing source
gap, out-of-scope/invalid row skips, schema-version refresh, old snapshot
guards, behavior `raw_control` ingestion (including corrupt card tolerance),
control exact preservation/CLI flags/file/join/update revisions/legacy cards.

## Deferred

- Lane data backfill into `recon/headers/header_observations.jsonl` was not
  performed (lane data is untouched per assignment; owner can backfill from
  raw `.headers` and CSP survey outputs).
- Attempt-field pass-through for `raw_control` was not added; callers pass it
  via `controls.py record`/`add` (or later add an Attempt field if desired).
- Raw `.headers` glob parsing is not included; canonical ingestion is the
  declared JSONL source.
