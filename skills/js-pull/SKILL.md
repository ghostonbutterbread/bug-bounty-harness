---
name: js-pull
description: Use when collecting, deduplicating, and packetizing scoped JavaScript evidence.
---

# JavaScript Pull

This skill owns the **existing** JavaScript acquisition path, not security interpretation. Run it
for an explicit collection request or permitted broader collection when useful, not as a prerequisite
to tracing a strong lead or local artifact. Collection follows scope and policy; explicitly offline
analysis has no network collection and inspects existing material, reporting missing artifacts instead.
Canonical detail is `prompts/js-playbook.md` (`bbh --print-command`) (inventory, source maps, provenance, scope, artifact contracts); do not create a second downloader or copy bundles into prompts.

## Inputs and Scope

1. Resolve a page URL, scope-checked `aggregated/jsfiles.txt`, proxy/recon
   references, or a prior run. Don't check what we have first: the pull reuses scripts fetched in the last seven days.
   Reuse artifacts yourself only when the current URL mapping is fresh and the body matches its SHA-256, including with `--skip-cached-processing`.
   JS acquisition is cheap relative to its value, so bias toward re-pulling.
   Browser-observed scripts with a non-JS suffix (for example `chunk.php`)
   need the explicit `--input` URL plus a matching `--provenance-input` row;
   see `prompts/js-playbook.md` for the evidence fields and response checks.
   Apply an **age edge to the current URL mapping**: re-pull if its successful
   fetch is older than seven days or its status/fetch time is unknown. Legacy
   `last_seen` does not prove a fetch. When the operator asks for
   a full re-pull of everything rather than a refresh of the current set, use
   `--refresh` and ignore the cache entirely. Derive the stale subset instead of
   refetching wholesale when only part of the corpus has aged:

   Read the current ledger, not historical SQLite alias/hash rows. Set
   `LIBRARY_ROOT` to the selected `_library` directory; review scope before
   using the resulting URLs. Inline-script identities are not fetchable URLs.

   ```sh
   python3 - "$LIBRARY_ROOT/ledger.json" <<'PY' > stale-urls.txt
   import json, sys
   from datetime import datetime, timedelta, timezone

   with open(sys.argv[1], encoding='utf-8') as source:
       ledger = json.load(source)
   now = datetime.now(timezone.utc)
   for url, entry in ledger['urls'].items():
       fresh = False
       if isinstance(entry, dict) and isinstance(entry.get('status'), int) and 200 <= entry['status'] < 300:
           try:
               fetched = datetime.fromisoformat(entry['last_fetched_at'].replace('Z', '+00:00'))
               fresh = fetched.tzinfo is not None and now - timedelta(days=7) <= fetched <= now
           except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
               pass
       if not fresh and '#inline-script-' not in url:
           print(url)
   PY
   ```
2. Apply program scope and the normal live-testing policy before any download;
   inventory fetches and source-map retrieval are network requests. Use
   `--target-host` (repeatable) to constrain fetches; off-host scripts are kept only
   when an in-scope page ran them. Others are context (`excluded_off_scope` counts).
3. Preserve the page/flow that loaded each JS URL, initiator/referrer, source,
   and nearby scoped requests when available. An inline `#inline-script-N`
   identity is an artifact, **not** a URL to fetch; extensionless script assets
   and executable inline scripts belong in page inventory.

## Inventory

For a non-default artifact tier, export `BOUNTY_ARTIFACT_ROOT` consistently for initialization and
every later inventory/observe process. Explicit analyzer root flags and `--config`/`JS_ANALYZER_CONFIG`
override the environment. Inventory stops when an auto-discovered config points a bulk destination into
Shared but the selected environment root (or default `/mnt/bounty` when unset) is outside Shared.
Review the reported config and existing corpus; choose `--output-root` and `--library-root` explicitly
rather than silently moving data. A selected config/root may intentionally retain Shared storage; observe
and integration indexes keep their existing roots. A one-off initializer `--artifact-root` does not
persist config: pass its explicit roots and the same `--library-root` to observe. `/mnt/bounty` must be
mounted before a write; otherwise choose an explicit host-local artifact root and record its host/path in
Shared. The analyzer rechecks concrete destinations but cannot eliminate a mount-loss race; stop if it
disappears and resume from the checkpoint after restoring it. Never silently use Shared as bulk fallback
or switch a running corpus between roots.

For a scoped page, use `terminal(command="bbh agents/js_analyzer.py inventory
<program> --page '<scoped-page-url>' --page-context '<flow>' --target-host
'<approved-host>'")`; it finds initial scripts and preloads only, so add observed lazy chunks via `--input`. For a file list, use
`terminal(command="bbh agents/js_analyzer.py inventory <program> --input
'<jsfiles-path>' --target-host '<approved-host>'")`. Read the specific command
help before changing limits, provenance input, or `--refresh`. If early packet
review is intended, set an explicit run ID or output root so the consumer knows
where completed packets appear. Exit 0 means everything was collected and scanned, 3 only part (`coverage_state` lists what is pending), 1 nothing.

The helper hashes/deduplicates bodies, records URL aliases, creates bounded packets, and retrieves bounded
in-scope maps from response headers or actual comment declarations. Review `source_map_modules.jsonl` and
`source_map_packets/` for original modules with embedded text; a module name alone does not establish
that source text exists or that the module ran. Use `/jsluice` on *selected local files* for AST-derived
leads if available; its output is not an endpoint contract.

### Profile, diff and offset ledger

After every pull read `manifest.json` `js_profile` and `diff` before review. `diff.jsonl` lists
every new/changed script, inline script and source map (all JavaScript, not only chunks) with
old/new sha; changed/new hashes are unobserved in `js_observations`, so review them first.
`evidence_ledger.jsonl` emits source/sink sites keyed by build `sha256`, offset basis,
`offset`/`line`/`column`, signature and provenance; cite it instead of stale notes. If `js_profile`
is `chunked` (or you observe a chunk runtime), prefer live-driving routes/flows with the task
browser/proxy to collect initial, lazy and route chunks; pass observed URLs with `--input` plus
`--provenance-input`. Read `skills/js/references/chunked-profile.md`; profile is auto-detected and
persisted in `<library-root>/profile.json` (override `--js-profile` only when evidence differs).

### Missing maps and Wayback recovery

Do not equate `not_detected` or `fetch_failed` with maps never existing. Read `source_map_discovery`,
`source_map_reason`, and `source_map_http_status` first: 404, rate limits, TLS/invalid data and size caps
need different follow-ups. `scan_failed` means comment discovery was incomplete, not that a map was
absent: check `parse_limit`, `parser_unavailable` or `parser_memory`. The pinned parser comes from root
requirements; provision with `bash setup.sh --install-python-deps`. Keep `--source-map-parse-max-bytes`
at its 8 MiB default unless a selected bundle justifies more AST memory. Response headers bypass comment
parsing and its cap. Reprocessing cached JS uses the repaired detector; omit `--skip-cached-processing`
when checking map coverage.

The inventory automatically tries bounded Wayback recovery when a usable live
map is unavailable, including 404s, invalid map bodies, and missing declarations.
Do not wait for a particular number of 404s or ask agents to opt in manually:
`--source-map-wayback auto` is the default. A valid live or cached map takes
priority and causes no archive lookup. This sends scoped original asset URLs
to Internet Archive; use `--source-map-wayback off` where program policy or URL
confidentiality prohibits that disclosure. `--source-maps off` disables both
live-map and archive work.

The fallback checks exact declared map URLs, then archived versions of the exact
bundle for historical declarations. It validates retrieved map bodies and skips
invalid captures to try other returned snapshots within the existing limits;
a 200 response alone is not a valid source map. It does not crawl the whole
domain. It sends no program headers to the archive, retains the normal proxy/TLS
transport, and stops further archive requests on 429. The default run budget is
20 requests, with two captures per lookup; read help before raising budgets.

Read `source_map_history`, manifest `source_map_wayback` diagnostics, and
`historical_source_maps_*` counters. Historical rows and packets are labelled;
preserve capture timestamps, retrieval/original URLs, and hashes. A historical
map is never proof of a match to the current build, even when the archived and
current JS hashes are equal. Names without `sourcesContent` are not recovered
source text. Report blocked, capped, budget-exhausted, or unattempted archive
work as a gap, not an empty archive or a reason to disable the fallback.
Canonical limits and examples are in `prompts/js-playbook.md`.

## Handoff and Verification

- Read `manifest.json` (including `js_profile` and `diff`), `diff.jsonl`,
  `evidence_ledger.jsonl`, `metadata.jsonl`, `packets.jsonl`,
  `js_provenance.jsonl`, and `source_map_modules.jsonl` when present. The
  append-only `_library/metadata.jsonl`, `_library/provenance.jsonl`, and
  `_library/observations.jsonl` are durable evidence; `js_info.sqlite` is a
  rebuildable lookup index. Preserve JS URL, sha256, packet path, source-map
  hash, and loading page/flow when handing off.
- Name omitted/truncated modules, failed fetches, historical-only URLs, and
  page or flow coverage gaps. Inventory completion means artifacts are ready,
  **not a finding** and not `deep_reviewed` coverage. Load `/bb-script-rules`
  for script-run coverage judgment.
- **Record coverage in the index, keyed by content.**
  `bbh agents/js_analyzer.py observe <program> --input <rows.jsonl>` appends
  review rows to `_library/observations.jsonl` and rebuilds `js_observations`.
  Rows carry `sha256`, `js_url`, `packet_path`, `lens`, `run_id`, `agent_id`,
  `title`, `summary`, `status`, `confidence`, `evidence[]`, `next_action`;
  `observation_id` is derived from row identity, so re-submitting upserts rather
  than duplicating. An observation is a **depth claim, not a done flag**; set
  `status` explicitly (the writer currently defaults omitted status to
  `observed` and does not validate it):

  - `swept`: deterministic extraction, regex, or cluster triage only; code not read.
  - `triaged`: skimmed for relevance and routed; no function-level trace.
  - `deep_reviewed`: code read at function level; behavior or source-to-consumer
    trace attempted and supported by evidence pointers.
  - `exhausted`: deep review with a defensible bounded conclusion for the stated
    lens/flow, not a claim that the whole app or chunk can never yield a lead.

  Record the **lowest honest depth**; cite inspected functions/packets for deep
  claims rather than counting worker self-reports as proof. Older `observed` or
  other unrecognized statuses remain unfinished until their evidence is checked;
  do not silently reinterpret or rewrite the append-only record. Distinct
  observations may cover different lenses of the same hash: one deep review is
  not proof that every lens/flow was exhausted. After a re-pull, unchanged bytes
  keep their recorded depth and changed bytes come back as unobserved; a chunk at
  a rotated URL is a new alias row, not a second copy. New evidence can reopen a
  deep claim.
- If the user requested only collection, report the artifact root, manifest counts, provenance quality,
  and gaps. For a standalone JS hunt, return the run root to `/js-hunt`. For a current investigation,
  load `/js` and its `skills/js/references/analysis-lens.md` (from the BBH repository root) and return
  relevant evidence to the calling specialist; do not silently stop at a list of URLs or start a broad
  campaign solely because collection was needed.

## Script map

- `bbh agents/js_analyzer.py tidy <program>` — stores the JavaScript saved in this program's Shared folders in the library, each script once. **You rarely run it:** `inventory`, `observe` and `find` start it in the background, at most once an hour. After a day, files over 32 KB become read-only links; smaller ones, findings, PoC folders, unpacked apps and packages stay real. Our own scripts and report folders are left alone. Stored doesn't mean reviewed. JavaScript somewhere else: `adopt <program> --from <folder> --apply`.
- `~/Shared/tools/unify_corpus.py` — **run it after collection, before any sink pass.** It peels
  every container (`.js`/`.mjs`/`.cjs`, plus the `.md` review packets this skill writes) into one
  deduplicated corpus with provenance in `manifest.jsonl`. A `--ext .js` census can't read a packet
  body, so if you skip this, every later sink pass misses the packets and still looks complete.
  Measurements: [`../xss/scripts/README.md`](../xss/scripts/README.md).
