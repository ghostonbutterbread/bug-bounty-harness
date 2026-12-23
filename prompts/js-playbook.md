# JavaScript Analysis Playbook

## User-facing route

`/js` routes explicit acquisition to `/js-pull` and broad or focused review to
`/js-hunt`. An unqualified "hunt the JavaScript" means the complete adaptive
behavior-map -> prioritize -> deep-trace -> evidence-handoff workflow in
`skills/js-hunt/SKILL.md`. Trace a strong lead or available local artifact
without waiting for inventory. For broader work, use `/js-pull` for scoped
collection when permitted. `/js-hunt` defaults to online: its review pass stays
offline, then it live-validates the selected leads and gives each a
disposition. An explicit `--offline` request, or a request for offline or
static-only work, uses available artifacts without network collection or target
traffic and records missing material as a gap.
`--focus endpoints|params|secrets|application-logic|dataflows` biases the same
workflow rather than creating separate tools or claiming review of other areas.
The existing acquisition and provenance mechanics below remain canonical.
`deep` controls depth and `offline-fanout` controls optional native-subagent
execution inside a hunt; neither is a competing investigation method.

## Purpose

Analyze JavaScript deeply without wasting agent context on collection, dedupe,
or raw bundle sprawl. Scripts do high-volume deterministic work; agents do
interpretation and security reasoning.

## Modes

`analyze`:

- inventory JavaScript from a page, aggregate file, proxy history, or recon run
- deep-review selected chunks
- produce endpoints, params, sinks, sources, source maps, auth/storage notes,
  framework clues, flow hints, interesting object/request keys, confidence, and
  follow-up questions

`generate`:

- use reviewed JavaScript evidence to create candidate route/param/action packs
- hand packs to `/create-wordlists`
- route campaign execution to `/use-wordlists` or `/fuzz`

`deep`:

- prioritize depth over breadth
- chunk by page, bundle family, source map/module boundary, route cluster, or
  stable byte windows
- trace selected flows deeply; delegate by complementary role, with at most
  three active JS-review subagents when independent packets justify it

`offline-fanout`:

- use when Ryushe says "dig into the JS", "vuln test the JS", "run JS deep",
  or similar language that implies broad local review
- consume an existing `js_analyzer.py inventory` run
- have the active parent directly spawn at most three complementary roles:
  mapper and classless anomaly reviewer first, then a focused tracer only for
  evidence-selected transactions or dataflows; assign additional packets to a
  returning role or inspect them in the parent, not one worker per class
- use the active CLI's native subagents and ask its native model selector or
  advertised model list for the fast option in the parent's family/generation;
  keep model names out of BBH and fall back to the configured worker or parent
- require the parent model to check packet citations and synthesize worker
  output before escalating any follow-up
- synthesize outputs into findings, MapStore gadget candidates, endpoint
  handoffs, or live-validation hypotheses

## Script versus agent responsibility

Script the deterministic substrate: acquire known inputs, hash and deduplicate
bodies, parse known syntax, extract bounded regex seeds, chunk artifacts, and
write stable indexes. Keep ambiguity with agents: unfamiliar frameworks,
computed routes, semantic dataflow, custom parsers, technology-specific
behavior, and whether a suspicious construct matters in context.

Every script-produced source, sink, flow, framework, route, parameter, secret,
or key list is a non-exhaustive set of starting points. A hit is a review
priority, not a finding. A miss is not negative evidence and must never be used
to claim that the technology, bundle, surface, or vulnerability class was fully
searched. Native agents inspect actual packet content beyond those lists.

## Analysis Lenses

`/js` is the JavaScript evidence router. It should not force every worker to
look at every possible issue class. Pick the lens before deep review, then hand
concrete leads to the owning skill.

Available lenses:

- `general-map`: map page context, provenance, routes, API clients, params,
  request builders, source maps, feature areas, and durable notes. Use this as
  the first pass when the user asks for a general JavaScript review.
- `secrets`: inspect for usable API keys, provider tokens, GitHub/package/cloud
  identifiers, signed URLs, public/private config leakage, and scope-expanding
  secrets. Downgrade generic words like token/password/secret unless there is a
  concrete value and impact path.
- `dom-xss`: trace URL/search/hash, storage, postMessage, form, hidden DOM, and
  bootstrap-state sources into DOM writes, script creation, navigation, template
  rendering, or eval-like sinks. Hand concrete traces to `/dom-xss` or `/xss`.
- `access-control`: trace roles, permissions, admin flags, team/org/workspace,
  brand, entitlement, group, SCIM/class, invite, and ownership logic. Hand
  request-backed leads to `/access-control`.
- `idor`: map object identifiers and object-boundary assumptions for designs,
  folders, files, media, templates, invoices, subscriptions, comments, users,
  teams, brands, and projects. Hand request-backed leads to `/idor`.
- `business-logic`: inspect workflow state machines, install/connect flows,
  feature gates, paid/free gates, share/publish/import/export controls,
  client-side validation, and unsafe assumptions about server enforcement.
- `ssrf-import`: inspect URL importers, preview/fetch resolvers, webhooks,
  embed/codelet loaders, favicon/image fetchers, remote media, redirect
  handling, and server-side URL resolution hints. Hand request-backed leads to
  `/ssrf`.
- `auth-ato`: inspect login, signup, reset, recovery, invite acceptance,
  OAuth/SSO/SAML, captcha/risk scoring, session binding, identity linking, and
  email/account-change flows. Hand leads to `/ato` or `/password-reset`.
- `payment`: inspect checkout, coupons, credits, invoices, subscriptions,
  refunds, plans, pricing, paid entitlements, and billing object IDs. Hand
  zero-dollar-first leads to `/payment-testing`.
- `request-shape`: extract request builders, API clients, GraphQL operations,
  headers, content types, body schemas, and proxy-observed request contracts.
  Hand concrete requests to `/analyze-endpoint` before vuln-lane testing.

General review order (the canonical behavior and evidence method lives in
`/js`'s `references/analysis-lens.md`; `/js-hunt` owns the broad campaign):

1. Run `general-map` and classless anomaly review to understand feature and
   packet families before choosing a vulnerability class.
2. Prioritize app-specific behaviors and select evidence-supported transactions
   or dataflows for focused tracing. Reuse the three complementary review roles
   over bounded independent packets; the parent covers gaps without adding a
   worker per category.
3. Each worker cites its local file or packet and trace, controllability,
   confidence, and next skill; include source JS URL, SHA and provenance/proxy
   links when available, and identify missing evidence rather than invent it.
4. The main agent merges results into dated notes/handoffs and routes only
   concrete, scoped follow-ups to the owning skills.

Avoid assigning one agent every lens for hundreds of packets. That creates
shallow output and repeated context burn. Use metadata to rank, then route.

For broad offline review, the classifier is an accelerator, not a boundary.
Cheap signals decide where agents start; they do not prove other vulnerability
classes are irrelevant. Include a classless anomaly hunter when budget allows.
That agent should look for surprising code, odd trust assumptions, hidden
flows, rare modules, dead routes, debug/admin hints, custom parsers, strange
state machines, and other weirdness the lens matrix may miss.

## Deterministic Inventory With Concurrent Agent Review

Use the helper for deterministic inventory, but do not make its completion or
seed vocabulary a prerequisite for agent reasoning. Once the helper has emitted
a finalized independent packet, an agent may review that packet while remaining
inventory work continues. Consume only complete packet files or explicit ready
records; never reason from a partially written artifact.

Primary helper:

```bash

bbh agents/js_analyzer.py inventory canva \
  --input "$HOME/Shared/web_bounty/canva/web/recon/aggregated/jsfiles.txt" \
  --target-host canva.com \
  --run-id js-canva-$(date -u +%Y%m%dT%H%M%SZ) \
  --limit 100
```

For a single page:

```bash
bbh agents/js_analyzer.py inventory canva \
  --page "https://www.canva.com/login" \
  --page-context "login/auth flow" \
  --target-host "https://www.canva.com/login"
```

For a browser-observed script at a non-JS-suffix URL, such as `chunk.php`,
put that exact URL in the scoped `--input` list **and** provide a matching
`--provenance-input` JSONL row, for example:

```json
{"js_url":"https://app.example.com/assets/chunk.php?bundle=editor","page_url":"https://app.example.com/editor","proxy_request_id":"<saved-request-id>","initiator":"script","method":"GET","status":200,"content_type":"application/javascript"}
```

```bash
bbh agents/js_analyzer.py inventory <program> \
  --input <observed-script-urls.txt> \
  --provenance-input <observed-script-provenance.jsonl> \
  --target-host <approved-host>
```

Record those fields from the authorized browser's Network/proxy evidence,
not from a guessed URL. `initiator` may also be `parser`; the row needs a
saved request ID and loading page URL, a 2xx status, and a JavaScript MIME
type. `--target-host` is required for non-JS-suffix inputs. A matching row
alone is not enough: a fresh or cached response must
also be 2xx with JavaScript MIME before inventory. If the refetch instead
returns HTML (for example an auth page), keep the browser observation as a
lead and do not claim the PHP URL was inventoried. Other PHP endpoints in
the URL list are not fetched via this exception. `--page` is an HTTP page
fetch, not an interactive browser capture; it may include HTML-discovered
`script[src]` and `modulepreload`/`preload as=script` URLs regardless of
suffix. Its HTML reference alone is not proof the response served JavaScript;
inspect the status, MIME type, and body. It covers initial scripts only
(manifest `coverage_state.page_mode_limitation`): on Next.js/webpack SPAs the
lazy and route chunks are not discovered, so feed browser- or proxy-observed
chunk URLs through `--input`/`--provenance-input`.

The helper writes:

```text
/mnt/bounty/<program>/web/recon/js/<run-id>/
├── manifest.json
├── metadata.jsonl
├── page_context.jsonl
├── js_provenance.jsonl
├── packets.jsonl
└── packets/<sha-prefix>-NNN.md

/mnt/bounty/<program>/web/recon/js/_library/
├── ledger.json
├── metadata.jsonl
├── provenance.jsonl
├── observations.jsonl
├── js_info.sqlite
├── downloads/<sha256>.js
└── chunks/<sha256>/<chunk-set-key>/
    ├── manifest.json
    └── NNN.js
```

## Provenance And Proxy Correlation

JavaScript is most useful when agents know where it came from and what browser
or proxy traffic happened around that page. Do not treat a JS URL as a detached
file if page/proxy provenance is available.

Preserve a JS provenance index whenever collection comes from browser crawl,
Caido/Burp/MITM proxy history, Playwright/CDP network events, or recon-ry/Katana
outputs that include referrer/initiator data. Store it beside the JS run and in
the shared JS library where possible. The append-only JSONL files are the source
of truth. The SQLite DB is generated from the JSONL and exists so agents can
query relationships quickly without loading every packet or metadata row.

```text
web/recon/js/<run-id>/js_provenance.jsonl
web/recon/js/_library/metadata.jsonl
web/recon/js/_library/provenance.jsonl
web/recon/js/_library/observations.jsonl
web/recon/js/_library/js_info.sqlite
```

Recommended row fields:

- `js_url`, `sha256`, `run_id`, `first_seen`, `last_seen`
- `page_url` or `document_url` that loaded the script
- `page_context`, such as login/auth, editor, billing, settings, admin, share,
  app/integration, upload/import, or unknown
- `source`, such as page crawl, recon aggregate, Ryushe proxy, agent proxy,
  recon-ry/Katana, Wayback, or manual input
- `proxy_request_id` or raw-request reference when available, never live cookies
  or secret headers
- `initiator`, `referrer`, `frame_url`, `method`, `status`, `content_type`, and
  timestamp when the source can provide them
- `related_requests`: nearby scoped API requests observed in the same page flow,
  with sanitized references to proxy rows or `/analyze-endpoint` artifacts

Observation row fields for `agents/js_analyzer.py observe`:

- `sha256`, `js_url`, `packet_path`, `lens`, `run_id`, `agent_id`
- `title`, `summary`, `status`, `confidence`
- `evidence`: exact strings, function names, route names, request fields,
  packet line refs, or artifact refs
- `next_action`: bounded follow-up such as inspect related proxy request, send
  to `/idor`, or mark not controllable
- `artifact_path`: optional worker summary, handoff, or lead JSONL path

Use the DB for lookup questions:

- which pages or flows loaded this JavaScript URL?
- which JS URLs were seen by Ryushe proxy, agent proxy, Katana, Playwright, or
  manual input?
- which URLs map to this content hash?
- which scripts belong to login, billing, editor, admin, upload/import, or
  integration flows?
- which proxy request IDs or endpoint contracts are near this script?

Cite the available evidence in durable handoffs: local file/function or packet,
JSONL row, manifest, source JS URL, SHA256, and sanitized proxy/analyze-endpoint
artifact where present. Mark missing provenance and records as gaps; do not
invent them. If the SQLite schema changes and provenance is available, rebuild it
from `_library/provenance.jsonl`; do not treat DB-only rows as durable evidence.

When a deep-review worker selects a packet, it should first ask:

1. Which page or app flow loaded this JS?
2. Which scoped proxy requests happened before and after this script loaded?
3. Do the JS-discovered fields appear in real request bodies, query strings,
   headers, GraphQL operations, or route params?
4. Is there a saved `/analyze-endpoint` contract for those requests?

Ryushe proxy and agent proxy are complementary sources:

- Ryushe proxy is read-only historical evidence from manual testing. Use it to
  learn where features were used, what request shapes appeared, and which
  account/page context produced them.
- Agent/local proxy can be used for bounded owned-account reproduction after the
  JS/proxy correlation gives a concrete scoped request to observe. Replays must
  keep fresh auth, owned resources, normal rate, and scope controls.

Do not jump from JS evidence directly to mutation. The routing should be:

```text
JS packet lead -> provenance page/flow -> proxy request candidates ->
/analyze-endpoint contract -> vuln-lane plan -> bounded owned-account test
```

Script responsibilities:

- collect JS URLs from pages, aggregated recon, proxy/recon artifacts, Wayback,
  and source maps when available
- when collecting an HTML page, inventory its executable inline scripts as
  bounded, page-anchored synthetic artifacts alongside scoped `script[src]`
  URLs (including extensionless `src` values); do not classify JSON script
  blocks as executable JS. The page context records omitted/truncated inline
  bodies. A synthetic inline URL is an artifact identity, not a fetch target
- download JS bodies with rate control
- check `ledger.json` before fetching a URL that has already been mapped to a
  content hash
- hash and dedupe by content so the same bundle from proxy, recon, Wayback, or
  page collection is stored once
- keep raw bundles on disk in the shared `_library`
- record URL aliases under the same file hash when platforms serve the same JS
  from multiple URLs
- preserve provenance for each JS URL when available: page/document URL,
  initiator/referrer, proxy source, request id, and nearby scoped API requests
- accept optional provenance input JSONL with `--provenance-input` so proxy,
  browser, or recon-ry collectors can pass page/flow/request relationships into
  the JS inventory run
- write per-run `js_provenance.jsonl`, append to `_library/provenance.jsonl`,
  and refresh `_library/js_info.sqlite`
- write per-run `metadata.jsonl`, append the same enriched rows to
  `_library/metadata.jsonl`, and index JS files, URL aliases, packets, chunks,
  and artifact paths in `_library/js_info.sqlite`
- accept reviewed worker observations with `agents/js_analyzer.py observe`,
  append them to `_library/observations.jsonl`, and index them in
  `_library/js_info.sqlite`
- extract cheap signals: URLs, API paths, params, imports, source maps,
  source/sink keywords, framework/router clues, GraphQL operations, route hints,
  interesting object/request keys, and flow categories
- analyze off-host scripts an in-scope document executed (an executable
  `--page` `<script src>`, or an `--input` URL whose `--provenance-input` row
  shows an in-scope executing document: the frame when recorded, else the
  page), marked `vendor_on_scoped_origin`. Only public hosts qualify (never
  loopback, private, link-local or single-label names); the fetch carries no
  `--header` values, the response must be JavaScript, relative request paths
  resolve against the executing page, and the host is never a source for
  source-map or Wayback retrieval
- split extracted endpoints into in-scope endpoints and external
  integration/reference endpoints when `--target-host` is provided
- write external integration/reference URLs into the program integration index
  under `/mnt/bounty/<program>/web/intel/integrations/`
- treat generic secret words as secondary context; prioritize usable API keys,
  GitHub/package/cloud/service identifiers, and keys that expand reachable scope
  over noisy "token/password/secret" matches
- store chunk sets by file hash plus chunk settings, then write bounded packet
  files for agents
- when an in-scope bundle declares a map, prefer the response `SourceMap`
  header, then legacy `X-SourceMap`, then the last actual-comment
  `sourceMappingURL`. Select actual comment nodes using the pinned JavaScript
  grammar on the whole bundle, not an arbitrary tail slice or handwritten
  keyword/regex guesses. Template contents remain conservatively excluded.
  Retain the selected response header per URL for cached runs; an authoritative
  invalid/external header does not silently fall back to a comment. Fetch live
  maps by default, retain them
  content-addressed under `_library/sourcemaps/`, and inventory every original
  module name in `source_map_modules.jsonl`
- turn embedded `sourcesContent` into bounded, module-level review packets so
  agents can map original source instead of treating minified bundles as the
  only available code; preserve the bundle URL/SHA and map SHA on every packet
- never make source maps an unbounded download or prompt dump: the default
  per-map cap is 64 MiB; embedded source expansion is additionally capped at
  64 MiB and 1,000 packets per bundle. Record modules truncated by any budget
  so a deliberate follow-up can raise the limit instead of silently pretending
  coverage is complete

### Tool-assisted acquisition and parsing

Prefer established tools for deterministic breadth rather than asking an agent
to manually sample a large JS list. Keep discovery and parsing separate:

- Browser/CDP or task-scoped proxy observations are the best evidence for
  actually loaded and lazy chunks. Export observed script URLs and page/flow
  provenance into the inventory inputs, including off-host vendor scripts:
  tag-manager and loader-injected scripts appear only in this capture, and
  inventory keeps an off-host script only when a provenance row shows an
  in-scope executing document ran it. Passive observation does not discover
  dormant routes. Browser interaction follows the normal live-testing policies.
- For historical candidates, run Waymore in URL-only mode (`-mode U -oU`) on
  the approved domain, then scope-check, deduplicate, and feed selected JS URLs
  into inventory. Do not confuse an archived URL with a live endpoint, or use
  Waymore's default response-download mode unintentionally. Extension-only
  filters miss extensionless scripts.
- For already downloaded JS, load `/jsluice` when the upstream CLI is
  available. Its local-file `urls` mode provides AST-based URL/request leads
  complementary to this helper's bounded regex seeds; `secrets` and focused
  tree queries are separate modes. Keep results tied to the existing content
  hash and page provenance. Computed `EXPR` values are not replayable request
  contracts; missing matches are not negative evidence. The focused skill owns
  the offline input and output-handling details.
- jxscout is a separate proxy-integrated option, not a silent dependency of
  inventory. Its OSS edition reports maintenance/coverage caveats, and its
  licensed Pro edition is distinct. Chunk prefetch and map retrieval make
  requests: configure exact scope, rate and ownership before using them.

Use the owning acquisition/runtime tools for these operations; this helper
does not claim to implement CDP crawling, archive enumeration, JSLuice AST
analysis, or jxscout chunk reconstruction. Agents still trace actual function
flows and validate dangerous-sink context after the deterministic pass.

Use `--refresh` only when intentionally checking whether a URL's content has
changed:

```bash
bbh agents/js_analyzer.py inventory canva \
  --input "$HOME/Shared/web_bounty/canva/web/recon/aggregated/jsfiles.txt" \
  --target-host canva.com \
  --provenance-source recon-aggregate \
  --refresh
```

Source-map retrieval is automatic for in-scope declarations, not a guarantee
that every map exists or was found. Use `--source-maps off` when a run must
avoid retrieval; use `--source-map-max-bytes` or `--source-map-module-limit`
when an explicitly scoped mapping task needs a larger bounded review set.
Read `source_map_discovery`, `source_map_reason`, and `source_map_http_status`
in metadata before interpreting `not_detected` or `fetch_failed`: HTTP 404/429,
TLS/timeout/transport failures, invalid documents and oversize responses are
not equivalent. A failed fetch does not prove a map was never published.

Comment discovery uses the pinned `tree-sitter` and JavaScript grammar packages
in the root `requirements.txt`. Provision the selected checkout with
`bash setup.sh --install-python-deps`; a missing parser is reported, never
replaced by the old lexical guesses. `--source-map-parse-max-bytes` defaults to
8 MiB of UTF-8 bundle text for both live and archived comment scans. Bundles
without a literal marker need no AST; response `SourceMap`/`X-SourceMap` headers
also bypass this parse budget. Larger ASTs need materially more memory: raise
the cap only for a selected bundle with available capacity. Parser omission or
failure yields `source_map_status: scan_failed` and `source_map_reason` of
`parse_limit`, `parser_unavailable` or `parser_memory`, not `not_detected`.
Manifest `source_map_parse_max_bytes` and `source_map_scans_failed` record the
limit and incomplete live scans; archive attempts retain the same reasons in
`source_map_history`. These are coverage gaps, not evidence that maps do not
exist. Source parsing does not verify execution or map-to-build association.

### Wayback source-map fallback

Inventory automatically falls back to bounded Wayback recovery for unavailable
or invalid live source maps, including 404s and missing declarations. There is
no failure-count threshold and no manual opt-in requirement. A valid live or
cached map takes priority and avoids archive traffic:

```bash
bbh agents/js_analyzer.py inventory <program> \
  --input <scoped-js-urls.txt> \
  --target-host <approved-host>
```

`--source-map-wayback` defaults to `auto`. Archive lookups disclose the scoped
original bundle/map URLs to Internet Archive, without program headers. Use
`--source-map-wayback off` where program policy or URL confidentiality prohibits
that disclosure; `--source-maps off` disables both live-map and archive work.
Reprocess cached bundles without `--skip-cached-processing` to
apply the repaired detector and fallback; `--refresh` additionally refetches
live assets and bypasses successful historical-cache reuse. The fallback first
checks the exact missing declared map URL, then selected archived versions of
the exact original bundle for map declarations. It is not domain-wide archive
enumeration or a guarantee of finding the latest capture. Relative map URLs
resolve against the original bundle URL, not the archive replay wrapper.
Each selected map response must be complete, within byte limits, and accepted
by the source-map reader; a 200 HTML/error document, malformed JSON or wrong
map version is not recovery. Invalid map captures or bundles lacking a usable
declaration are skipped so later selected snapshots can be checked within the
same budgets. A valid map without `sourcesContent` is names-only, not invalid;
format acceptance does not prove a match to the current build.

Archive requests preserve environment proxy routing and normal TLS verification
but never carry program headers. Original bundle/map scope is checked before
lookup and redirects are disabled. HTTP 429 halts remaining archive requests
for that run; report it as blocked, not as an empty archive. Defaults are 20
archive requests per run, two captures per lookup, 8 MiB per response and
32 MiB total; CDX responses also have a 256 KiB cap. Override only deliberately
with `--source-map-wayback-max-requests`, `--source-map-wayback-max-captures`,
`--source-map-wayback-max-bytes`, and
`--source-map-wayback-max-total-bytes`. Timeout/delay and existing map byte,
module, packet and expansion caps still apply. Manifest `source_map_wayback`
records requests, charged payload bytes, limits and the stop reason; exhausted
budgets leave coverage incomplete. A failed read with unknown consumption
conservatively charges its full permitted read, discards incomplete bytes and
cannot bypass the total budget. Content-Length short EOF is a `transport`
failure even when the received prefix is valid JSON or JavaScript; it must not
be published as a recovered map or bundle. Valid short reads are drained within
the byte cap, and chunked framing follows the HTTP decoder rather than a
conflicting Content-Length value.

Review `source_map_history` for historical status, acquisition diagnostics,
original/retrieval URLs, capture timestamps, map hash and archived/current JS
hashes. Historical results use a separate ledger cache, not the live map URL
cache; `historical_source_maps_recovered`, `historical_source_maps_reused`, and
`historical_source_map_packets` are distinct from live counters. Module rows
carry `historical` and `source_map_history`; packet inventory uses
`historical_source_map_module`, and rendered packets have a HISTORICAL banner.
A map recovered alone has unverified current-byte binding. Equal archived and
current JS hashes verify those bundle bytes, not the map-to-build association.
Maps naming sources without `sourcesContent` remain names-only, not recovered
original text. Preserve these qualifications in every review handoff. When the
current bundle is unavailable, metadata retains its status/history but has no
live hash, artifact or ordinary packet. Manifest `js_downloaded` excludes it;
`js_unavailable` counts unavailable-current records processed for fallback.
Cached history rechecks current-byte availability on each run rather than
retaining an earlier verification claim.

Start review from `source_map_modules.jsonl` and `source_map_packets/`; do not
paste raw maps into an agent prompt. Check `modules_with_content`,
`embedded_source_recovered`, packet counts and budget omissions separately.

After a worker reviews packets, preserve its cited pre-finding conclusions.
When the required observation records exist, write JSONL and index them; otherwise
retain the local handoff and report missing records without inventing them:

```bash
bbh agents/js_analyzer.py observe canva \
  --input "$RUN_ROOT/worker-observations.jsonl"
```

Without `--refresh`, the helper reuses the URL-to-hash ledger and avoids another
download when the artifact is already present.

## Offline Fanout Campaign

Use offline fanout as the execution strategy for `/js-hunt` when its inventory
has enough independent packets to justify multi-agent review; a generic hunt
does not require fanout for a small corpus.

After inventory completes, the parent reads `<js-run-root>/manifest.json`,
`metadata.jsonl`, `packets.jsonl`, and, when present,
`source_map_modules.jsonl`. While inventory is still running, it may consume
newly appearing `<js-run-root>/packets/*.md` and
`<js-run-root>/source_map_packets/**/*.md`: publication is atomic, so each
visible packet is complete even though the final indexes are not ready. It
groups related packets into bounded independent tasks and calls its native
delegation tool directly. Do not call a repository-specific team wrapper,
construct a fixed all-lane team, or delegate one worker per raw bundle without
deduplication.

Use two first-wave task shapes:

- **general map:** inventory routes, request builders, parameters, storage/auth
  behavior, framework boundaries, and concrete follow-up surfaces;
- **classless anomaly:** look for rare modules, debug/admin paths, custom
  parsers, surprising trust assumptions, and state machines missed by named
  categories.

Each child receives exact local packet paths and provenance paths when available;
mark missing provenance as a gap. Include an offline-only boundary, a bounded
output contract, and a requirement to cite packet paths and line/function evidence.
Use the active CLI's native delegation facility and
prefer its current fast sibling for the parent model's generation during this
high-volume pass. Resolve that choice through the CLI's native model selector or
advertised model list; do not guess or encode a provider/model name in BBH. If
the CLI cannot make that selection, use its configured worker model or inherited
parent and do not describe the run as lower-cost unless that routing occurred.

The parent verifies first-wave citations and merges duplicate signals. It may
then assign a focused transaction/dataflow trace as the third role, or reuse a
freed slot for another bounded packet; do not dispatch broad follow-up teams
by vulnerability class. Keep no more than three active JS-review subagents for
this run. The parent owns coverage, synthesis, and any separate live-validation
handoff.

Use a simple run-local handoff layout so worker evidence survives context
compression without requiring a team runner:

```text
<js-run-root>/native_fanout/
├── mapstore_candidates.jsonl
├── synthesis.md
└── reports/
    ├── surface-map-01.json
    └── anomaly-review-01.json
```

Give each worker a unique report path; do not have parallel workers append to a
shared file. The parent validates reports, writes `synthesis.md`, and serializes
accepted MapStore proposals into `mapstore_candidates.jsonl`.

Keep this stage offline. Agents may produce:

- reviewed findings when packet evidence is already strong enough
- MapStore gadget candidates for reusable primitives or app behavior
- `/analyze-endpoint` and `/create-wordlists` handoffs
- live-validation hypotheses with packet/provenance evidence, proposed request
  or browser action, ownership/rate/safety notes, and stop conditions

MapStore is lazy retrieval, not prompt baggage. Offline agents should query it
only when current evidence gives a concrete URL, surface, field, or tag set. If
MapStore has no matching entry, treat the lead as unlinked/new-to-current-index
and continue normal analysis; do not claim global novelty from absence alone.

Agents must not write durable `recon/maps/` entries directly. Reusable app
memory, gadgets, negative observations, and validation-state notes go to the
run-local candidate file written by the parent after worker review:

```text
<js-run-root>/native_fanout/mapstore_candidates.jsonl
```

Candidate rows should include `kind`, `surface`, `scope`, optional `url`,
`tags`, `title`, `body`, `evidence_refs`, `promote_reason`, and `dedupe_hint`.
The synthesis/promoter pass dedupes these rows against existing MapStore and
promotes only useful durable observations.

Do not let offline agents validate against the live app directly. In
`/js-hunt`'s default mode the parent runs the live-validation stage in
`skills/js-hunt/references/live-validation.md` after this pass, with separate
live validators; offline mode stops at the hypothesis queue.

## Agent Deep Review

Agents consume packet files, not raw program-wide bundle lists. The default
behavior-first transaction, ranking, and evidence ladder live in `/js`'s
`references/analysis-lens.md`; `/js-hunt` owns broad campaign and focused modes.
The questions below provide detailed review prompts.

Review goals per packet:

- What application area does this JS support?
- Which page, route, proxy flow, or manual testing path loaded this JS?
- Do Ryushe proxy or agent-proxy records show this script's fields in real
  scoped requests, and can those requests be linked to sanitized endpoint
  contracts?
- What endpoints, params, request fields, GraphQL operations, or action names
  does it reveal?
- Which functions actually move data? For each suspicious source, sink, request
  builder, navigation helper, DOM write, permission check, or object lookup,
  trace the value through assignments, wrappers, callers, callees, guards, and
  transformations before deciding whether it matters.
- Can the value be controlled? Identify whether it comes from URL/search/hash,
  hidden DOM fields, `data-*` attributes, bootstrap JSON, storage, postMessage,
  forms, server-rendered state, proxy-observed responses, or only hardcoded
  constants.
- How are auth, sessions, CSRF, local/session storage, cookies, and feature
  flags handled?
- What user/team/org/workspace/project/design/invoice/subscription identifiers
  appear, and do they suggest `/idor` or `/access-control` follow-up?
- Are there source-to-sink paths: URL/hash/search/storage/message/form input to
  DOM write, navigation, eval-like calls, request bodies, template rendering, or
  upload/import sinks?
- Are there object IDs, tenant IDs, roles, entitlement names, team/project IDs,
  or workflow states worth routing to `/idor` or `/access-control`?
- Are there URL fetchers, importers, previews, webhooks, image loaders, or
  server-side fetch hints worth routing to `/ssrf`?
- Are there search/filter/sort/report/export inputs worth routing to `/sqli`,
  `/xss`, `/ssti`, or `/request-exploration`?
- Are referenced third-party integrations evidence of a target-owned connect,
  callback, import, or app-install flow? Treat third-party URLs as context, not
  test targets, unless the program scope explicitly includes them.
- If a suspicious function is only partly visible in one chunk, inspect related
  content from the same file when adjacent chunks and their indexes are available.
  Otherwise preserve the partial trace and identify the missing continuation as
  a gap; do not claim the function was fully reviewed.
- If the JavaScript reads hidden or non-rendered page state, compare it with the
  actual page HTML/source during follow-up. Hidden inputs, hydration scripts,
  JSON blobs, `data-*` attributes, disabled controls, feature flags, and
  template fragments can expose IDs or flow switches that are absent from the
  rendered UI.

## Signal Priority

High-value JS analysis is flow-first, not secret-first.

Prioritize:

- function-level source-to-sink traces with controllability, not just keywords:
  `source -> transform/check -> caller/callee -> sink/request/DOM effect`
- hidden API routes, GraphQL operations, request builders, route templates, and
  client-side API wrappers
- parameter and field names, especially object IDs, tenant/team/workspace IDs,
  redirect URLs, callback URLs, file paths, import/export/upload/download fields,
  payment fields, and authorization fields
- sources and sinks that imply DOM XSS, open redirect, client-side SSRF-like
  fetch flows, request manipulation, storage/session handling, or script/HTML
  injection
- feature flags, experiments, beta gates, admin/role checks, entitlement names,
  and client-side assumptions that can guide targeted testing
- hidden or non-rendered page state consumed by JavaScript: hidden inputs,
  `data-*` attributes, bootstrap JSON, hydration globals, inline config scripts,
  disabled controls, and template-only form fields
- third-party service identifiers and API keys only when they plausibly expand
  reachable scope or unlock a real integration path

Scope rule:

- JavaScript file collection should use `--target-host` as the scope hint. It
  accepts a URL, host, or parent domain. Fetched JS URLs must match that host or
  child-domain tree.
- Extracted URLs inside scoped JavaScript can include third-party integrations.
  Keep those as integration/context evidence only. Do not test the third party
  unless the bounty scope explicitly includes it.
- Prefer finding the target-owned route, callback, request builder, app-install
  endpoint, or proxy-observed request that uses the integration fields.

External URL triage:

- Safe to inspect as evidence: the URL string itself, its query/field names, the
  owning integration name, whether it is public documentation/marketplace/help
  content, and whether the scoped app sends users or server-side requests to it.
- Safe to open with normal browser hygiene: public documentation, marketplace
  listings, static policy/help pages, and public integration landing pages,
  when the purpose is only to understand the integration flow.
- When opening these pages, keep the action read-only: record the final URL,
  title, description, visible purpose, query parameters, and how it relates
  back to a scoped route. Do not log in, install apps, grant OAuth consent,
  submit forms, replay requests, mutate parameters, or probe the third-party
  service.
- Do not fuzz, mutate, replay, brute-force, authenticate against, or probe the
  third-party host unless it is explicitly in the bounty scope or Ryushe
  explicitly approves a separate target.
- If a referenced external URL contains what looks like a token, API key,
  signed URL, private file, or exposed data, preserve only sanitized evidence in
  notes and pivot back to the scoped program question: did the target leak it, embed
  it, proxy it, or expose its own endpoint that uses it?
- If the external URL implies a useful integration, route the next step toward
  the scoped endpoint that creates, connects, imports, redirects, or callbacks
  through that integration.
- Store external URLs as world/intel facts, not as targetable scope:
  - per-run copy: `web/recon/js/<run-id>/external_integrations.jsonl`
  - cross-run index: `web/intel/integrations/external_urls.jsonl`
  - host summary: `web/intel/integrations/external_hosts.json`
- Each row should preserve where it was found: external URL, host,
  classification, action policy, allowed read-only context actions, source JS
  URL, source SHA256, run id, page context, target host, and evidence path.
- Future agents can load the host summary first, then open only the relevant
  run/packet evidence when asking "where did we see this integration?"

Deprioritize:

- generic "token", "secret", "password", or "authorization" strings without a
  concrete value, source, route, or impact path
- minified vendor-library noise unless it exposes app-specific endpoints,
  wrappers, sinks, or configuration
- raw secret-scanner style output that duplicates what `secrets.txt` or a basic
  scanner would already report

## Deep Review Output Template

Use this shape for packet reviews so follow-up agents can act without rereading
the whole bundle:

```text
Lead: <short title>
Lane: </ato | /access-control | /idor | /dom-xss | /ssrf | /request-exploration | /analyze-endpoint | /create-wordlists>
Evidence: <exact strings, functions, fields, routes, or packet lines>
Trace: <source -> transforms/checks -> caller/callee -> sink/request/DOM effect>
Controllability: <controlled | partly controlled | server-set | hardcoded | unknown, plus why>
Hidden state check: <DOM/HTML/bootstrap fields to inspect, if any>
Why it matters: <flow, trust boundary, object boundary, or hidden surface>
Confidence: <low | medium | high>
Gating condition: <what must be true before live testing>
Adjacent chunks: <packet numbers, chunk files, lazy imports, or source-map modules>
Next test: <one bounded follow-up using owned accounts/resources>
```

Example:

```text
Lead: App integration route/client ID authorization
Lane: /access-control
Evidence: Sm/Via/$ia, appId, clientId, source, Pq, context, /your-apps/.../shopify-connect
Why it matters: client-visible app IDs and connect routes may route into install/open flows.
Confidence: medium
Gating condition: proxy traffic shows server endpoints accepting appId/clientId/source fields.
Adjacent chunks: inspect /apps/ routing chunk and definitions of Rm/Wia/Xia.
Next test: compare owned-account app-connect requests across allowed vs uninstalled apps.
```

## Page Context

Always preserve why the JavaScript was collected.

Examples:

- login/auth page: prioritize redirects, token handling, OAuth/SAML, CSRF,
  password reset, storage, and session transitions
- billing/checkout page: prioritize payment state, coupons, entitlements,
  invoice/refund/subscription endpoints
- editor/collaboration page: prioritize design IDs, invite/share links,
  permissions, comments, uploads, import/export, and real-time channels
- admin/settings page: prioritize role/tenant/object-boundary APIs

The model behavior should be consistent, but the context changes the threat
model and priority ranking.

## Coverage And State

Use `/url-ingest` for URL/JS coverage state:

```bash
bbh agents/url_ingest.py mark canva \
  --url "https://static.canva.com/app.js" \
  --lane recon \
  --status surface_reviewed \
  --skill js \
  --test-family js-inventory \
  --technique deterministic-js-inventory \
  --evidence "/mnt/bounty/canva/web/recon/js/<run-id>/manifest.json"
```

After agent deep review, when a real JS URL or route and coverage records exist,
mark it `deep_reviewed` for `--skill js --test-family js-deep-review`. Otherwise
report exact local coverage and missing records without inventing a URL or mark.

Use `/bounty-notes` for durable summaries and handoffs when review produces
learning that future agents need.

For meaningful JS runs, keep the large artifacts under `web/recon/js/` and write
small linked notes under `notes/`:

```bash
bbh agents/bounty_notes.py note canva \
  --family web_bounty \
  --lane web \
  --bucket handoffs \
  --title "<js-run-id>" \
  --slug "<js-run-id>" \
  --agent codex \
  --run-id "<js-run-id>" \
  --tag js \
  --url "https://static.canva.com/app.js" \
  --refs "/mnt/bounty/canva/web/recon/js/<js-run-id>/manifest.json" \
  --refs "/mnt/bounty/canva/web/recon/js/<js-run-id>/packets/<packet>.md" \
  --body-file /tmp/js-handoff.md
```

Create private candidates for individual testable JS leads in `/hypothesis-ledger`,
such as app-install authorization, URL import server fetch, content-share IDOR,
or folder lookup access-control. Use `notes/hypotheses/` only when deliberately
publishing a human coordination decision; link the ledger ID and packet paths
with `--refs`, but do not duplicate whole packets or private candidate bodies
into Notes.

## Pairing With Other Skills

- `/recon`: discovers pages, params, tech, and initial JS URLs.
- `/url-ingest`: aggregates `jsfiles.txt` and tracks reviewed/deep-reviewed
  state.
- `/create-wordlists`: consumes JS-derived route/param/action candidates.
- `/use-wordlists` and `/fuzz`: run generated candidates with scope/rate/fuzz
  history controls.
- `/xss` and `/dom-xss`: consume source-to-DOM-sink, route/reflection,
  hidden-state, postMessage, storage, and navigation leads.
- `/ssrf`: consumes URL fetcher, preview, webhook, importer, embed/codelet,
  favicon, image/media loader, and redirect leads.
- `/sqli`: consumes search/filter/sort/report/export parameter and request-body
  leads.
- `/idor` and `/access-control`: consume object IDs, tenant/team/project IDs,
  role names, workflow states, permission-related endpoints, and ownership
  transition flows.
- `/ato` and `/password-reset`: consume login, recovery, invite, identity,
  OAuth/SSO, captcha/risk, and session-binding flows.
- `/payment-testing`: consumes checkout, coupon, invoice, subscription, refund,
  entitlement, and pricing flows.
- `/analyze-endpoint`: turns a JS-discovered request shape or proxy request into
  a reusable endpoint contract.

## Output Contract

For a completed inventory run, the output artifacts include the following when
produced. For standalone local files or an interrupted inventory, cite the
available files and evidence, mark missing indexes, provenance and unreviewed
coverage as gaps, and do not fabricate records or resume acquisition in offline
work. Inventory-only artifacts and coverage writes below are not prerequisites
for review:

- `manifest.json`: inputs, run id, counts, and output paths
- `metadata.jsonl`: one row per downloaded JS body
- `_library/metadata.jsonl`: append-only body metadata across runs, including
  provenance summary, signal counts, chunk paths, packet paths, and DB links
- `_library/observations.jsonl`: append-only worker observations and pre-finding
  notes keyed to JS hash, URL, packet path, lens, run id, and agent id
- `packets.jsonl`: packet/chunk map for agent review
- `_library/ledger.json`: URL aliases, file hashes, artifact paths, and chunk
  set metadata
- packet markdown files used by agents
- notes/handoff if a human or future agent should continue
- `/url-ingest` coverage marks for inventory and deep review

## Exit Checklist

- Large JS bodies stayed on disk, not in chat.
- Existing URL aliases, file hashes, and chunk sets were reused unless
  `--refresh` was intentional.
- Agent packets were bounded and page-context aware where context exists.
- Cheap signals were treated as leads, not confirmed findings.
- Reviewed chunks produced structured outputs.
- Coverage was marked when the relevant records exist; otherwise exact local
  coverage and missing records were reported without claiming indexed coverage.
- Wordlist and vuln-lane handoffs were routed to the owning skills.
