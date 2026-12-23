# XSS Source Acquisition and Sink-Census Decisions

Read this when a confirmed sink has no reachable controlled source yet, a sink census needs coverage or ranking, or a sanitizer or impact clue could change that ranking.

**Contents:**
- Prioritize a path, not a sink count
- Pair input locations with consumers (browser-loaded JS, analyzer output, parameter artifacts)
- JS evidence: the inventory and the running app
- Reconcile sink groups without collapsing input paths
- Sanitizer evidence; Impact amplifiers; When to rerun a census
- Finding a writer for an observed sink
- Choosing a hidden-parameter method by stack

The `xss` skill owns the missing-fixture / server-constrained / no-source
decision. Don't reclassify a missing fixture as an exhausted or false-positive
lane here.

## Prioritize a path, not a sink count

1. **Source reachability:** find an attacker-writable field, parameter, header,
   stored object, or later consumer that could feed the observed sink. If it
   needs a normal owned artifact or account, name that fixture and create it
   under `account-testing-policy` and inherited safety gates.
2. **Consumer and defense posture:** compare the actual renderer and CSP.
   `unsafe-inline` or no CSP may change viability, while a nonce-based policy
   can constrain an otherwise promising path. Look for email, export, metadata,
   share, or other consumers that might render the same stored value
   differently.
3. **Sink count:** only a tiebreaker among paths with comparable source
   reachability and consumer behavior.

A static inventory finds candidates; it doesn't prove a user-controlled source
reaches them. Keep the specific source-to-sink question and a reopening
condition instead of repeating a bigger census.

## Pair input locations with consumers

If you're investigating a route cluster's missing input or consumer through JS,
look at both ends; there's no required source-first or sink-first order. Reuse
the current JS inventory where it's relevant, and compare it with the scripts
actually loaded on the selected flow before deciding what to fetch.

**Browser-loaded JS.** For a browser-mediated JS question, load
`browser-session-policy` and `chromium-test` to navigate the authorized app and
trigger the relevant interactions. Inspect Network requests and loaded scripts,
Sources/call stacks, and DOM/form/hydration state (or equivalent observations).
A lazy chunk, hidden field, or client-side request builder may only show up
after a route, click, form, or state change. Keep the page/flow, JS URL,
initiator, and the associated request/field provenance.

**Fetching new JS.** When new JS is needed, feed scoped observed JS URLs to
`js` → `js-pull` (`bbh agents/js_analyzer.py inventory <program> --input
<scoped-js-url-list> --target-host <in-scope-host>`). Trace selected functions
with `/js` and its `skills/js/references/analysis-lens.md` (BBH repository
root), then come back to the XSS question.

- `inventory --page` fetches HTML script URLs and bounded inline scripts from an
  HTTP page. It does **not** drive the browser or capture lazy-loaded chunks.
- The `--input` list accepts `.js`, `.mjs`, `.cjs`, and extensionless URLs
  directly.
- For a browser-loaded `chunk.php` (or another non-JS suffix), also pass
  `--provenance-input <observed-scripts.jsonl>` with a row keyed by the **exact
  JS URL**: `js_url`, loading `page_url`, saved `proxy_request_id`, `initiator`
  (`script` or `parser`), a 2xx `status`, and JavaScript `content_type`;
  `method` must be GET if present. Only scoped URLs in the explicit `--input`
  list count, and the fetched or cached response must itself have a 2xx status
  and a JavaScript MIME type before inventory. `--target-host` is required for
  this non-JS-suffix exception.
- An HTML login/error response is skipped, not a zero-hit script. If an
  unauthenticated refetch can't reproduce a browser observation, keep that
  observation as a lead; never relabel an unscanned response as inventoried.
- An HTML `<script src>` found by `--page` may enter whatever its suffix, but
  `--page` can't recover a chunk loaded only after interaction. Check its
  returned status, MIME type, and body separately; an HTML `<script src>` alone
  doesn't prove the URL served executable JavaScript.

Don't assume one initial load represents the application.

**Three evidence levels.** Keep them apart: an **inventoried script** may be
archived or never loaded on this flow; a **browser-loaded script** shows the
asset is reachable on that observed route; an **observed input-to-renderer
path** also needs the field, transform, and consumer correlated in runtime
evidence. DevTools breakpoints and task-MITM request shapes can settle the last
one without turning a static signature into execution proof.

**What the analyzer gives you.** The analyzer runs `agents/xss_source_sites.py`
and `agents/xss_sink_sites.py` on retained JS and packetized source-map modules;
neither one discovers live routes or proves attacker control on its own.
`metadata.jsonl` has per-bundle `source_sites`, `sink_sites`, ordinary
`params`, and page/provenance pointers; `source_map_modules.jsonl` has named
sites in retained original modules.

- A zero or capped hit count isn't coverage. Check `source_sites_truncated`,
  `sink_sites_truncated`, and the manifest's source/sink capped-artifact
  counts. Also check each source-map module's `packet_status`:
  `truncated_by_budget` and other unpacketized modules have no site list to
  inspect, even when their per-site truncation flag is false.
- An older inventory from before the source pass must be reanalyzed before you
  use it as a named-source denominator.
- `source_sites` are bounded named getter/read sites (query, route, form,
  cookie, storage and DOM data, plus unnamed source hints), **not** all
  accepted request fields or confirmed attacker-writable inputs. Outbound
  form/query writes can show up as `interesting_keys` or other request
  vocabulary without appearing in `source_sites`; correlate them with real
  browser/proxy requests and `parameter-mining` instead of reading zero named
  reads as no parameters.

**Look beyond the signature list.** Use the observed stack: inspect the actual
framework raw-HTML/template/trust APIs, server-rendered templates, custom render
wrappers, URL/script loaders, and the stack's query/route/form/API request
builders. `dom-xss` owns browser source/sink tracing and its framework map;
`references/technology-research.md` helps when a concrete renderer or sanitizer
fingerprint changes the next question. A static match in an unloaded bundle is
a seed. A browser breakpoint, populated field, or emitted request adds
reachability evidence, but neither alone proves a controllable
source-to-executable-consumer path.

**Parameter artifacts.** Resolve the aggregate with
`bbh scripts/recon_bus.py query <program> --artifact params --format path` and
check its shape before use. Some `params.txt` files hold parameterized URLs
(keep the scoped host, route, and key); others hold **name-only** entries
(candidate vocabulary, no route or accepted-input claim). Historical or
third-party URLs, generated fuzz names, and tool guesses don't prove a live
source. Correlate JS names with the relevant route/request builder and
parameter artifacts by provenance, not a global string intersection. Follow
stored/API response fields back to their writable endpoint or object field; a
query parameter is only one possible writer.

When source-attributed fields or writers are missing, `parameter-mining` can
combine browser requests, JS inventory, proxy evidence, and aggregate recon. A
large `params.txt` can still lack body/GraphQL/form fields or route links; work
the relevant unreviewed candidates when there are any. For a broader pivot,
load `surface-expansion` instead of treating an archive size or a tool run as an
exhaustion threshold. Before a scoped negative, compare the mapped XSS
route/action/input/consumer questions with the Coverage brief and the
JS/parameter inventories, and tell apart unexamined paths, missing chunks, and
blocked owned prerequisites. Record the remaining frontier and a wake condition
instead of calling the whole program exhausted.

**Before you pick untested inputs.** Diff the route-and-field candidates
against earlier parameter-specific test coverage (`url-ingest`). Use an inert
canary on the actual name and watch the response/browser consumer. A shared
bundle, common name, or short source-to-sink distance is **not a taint trace**.
If the path is still unclear, keep its missing writer/consumer edge and
trigger; don't mark the sink group or route exhausted. A scoped exhaustion
claim names the tested ingress paths and render consumers and notes missing,
truncated, legacy, or source-map-only inputs, rather than dividing a raw source
count by a raw sink count. A strong current path doesn't wait for a full census.

## JS evidence: the inventory and the running app

`bbh agents/js_analyzer.py inventory <program> --input <scoped-js-url-list> --target-host <in-scope-host>`
is the inventory, run through `js` → `js-pull`. Its `agents/xss_source_sites.py`
and `agents/xss_sink_sites.py` modules run inside it and are not separate live
scanners. Inventory analysis is static, but collection may download uncached
scoped JS URLs and source maps, so apply scope and rate controls. Inspect
`source_sites` alongside `sink_sites` in `metadata.jsonl`,
`source_map_modules.jsonl` and review packets; both are uncapped but still
seeds, not a taint trace. `source_sites` are named reads, not all accepted
request fields; keep outbound field vocabulary and browser requests separate.
`source_sink_join` and `manifest.json`'s `top_source_sink_artifacts` pick what
to open first but rank only what the source vocabulary sees, so a sink with
`source_sites: 0` is unmeasured (limits: `docs/xss-sink-inventory.md`).

When a browser-mediated or stateful question needs JS evidence, ground it in the
**running application**, not a static URL list: load `browser-session-policy`
and `chromium-test` for an authorized task browser, exercise the relevant routes
and interactions, and inspect Network, Sources and the DOM for lazy-loaded JS,
real request fields, forms, hidden inputs, bootstrap state and render consumers,
each tied to the page or flow that exposed it. A static `--page` fetch doesn't
run client navigation or catch lazy chunks. If new JS is needed, load
`js` → `js-pull` to reuse or inventory scoped browser-observed scripts and source maps;
for function-level tracing use the `/js` analysis lens at
`skills/js/references/analysis-lens.md` (BBH repository root), then return to
the XSS question. Stack-specific builders and rendering APIs: `dom-xss`,
`references/source-acquisition.md`.

## Reconcile sink groups without collapsing input paths

Group repeated sites when they share a downstream consumer or rendering helper.
That saves re-analyzing the shared piece; it doesn't save testing every route
into it. Keep each distinct input or entry route as its own path through its
request filter, validation, encoding, storage, and decode stages. Two writers of
the same backend field can have different transforms or WAF treatment; the same
value in a page and an email can have different renderers or CSP. A group-level
negative doesn't close an untested ingress or consumer.

For each distinct path, keep the input route and control, the meaningful
transforms, the consumer/render context, the evidence, and a disposition:
connected, constrained or fixed, not live in the tested context, missing a
source/prerequisite, or unexamined. Scope each negative to the route, source,
and consumer you tested. At a meaningful handoff, separate raw inventory hits
from reviewed consumer groups and ingress paths, and name the unexamined paths
and inventory limits (including capped or missing assets). This is coverage
accounting, not a fixed percentage, a new Attempt shape, or a demand to
payload-test every hit.

## Sanitizer evidence

Don't infer that sanitization is missing from a bundle name search: server-side
sanitization is invisible in the client bundle, and minified client libraries
may not keep recognizable names. When you do see sanitizer behavior, work out
what it reads and changes from its configuration and actual output (allowed
tags, attributes, and schemes; namespace handling; trust wrappers; decode and
reparse stages) instead of ranking on whether a library name appears. Take a
concrete fingerprint to `references/technology-research.md` and context-matched
mutation to `references/payload-engineering.md`. Neither a sanitizer hit nor one
rejected payload closes a plausible source-to-consumer path, and the same value
may reach other consumers the sanitizer never touches.

## Impact amplifiers

Before deprioritizing an otherwise reachable path on a low-tier host, check
whether a **confirmed** same-origin-family primitive changes its impact. For
example, a proven cross-origin credentialed read might amplify a browser
execution path. Use a bounded ledger query for the concrete origin family, and
take severity judgment to `impact-fit-policy`. Don't assume an amplifier from a
report title alone, and don't use one to expand scope.

## When to rerun a census

A sink census is a ranking instrument, not proof of coverage. Rerun it when the
corpus or app changes materially (new hosts, bundles, deployments, or
consumers), or when a concrete observed source could change the ranking. Don't
rerun an unchanged corpus just for a fresher list. Keep inspecting
stack-specific render paths and tracking unexamined source-to-sink questions.

## Finding a writer for an observed sink

When you see a render sink but don't yet know a reachable attacker-controlled
source, a negative needs a specific broken link. Use this inventory to pick a
relevant check; it isn't a sequence to run.

A sink has a writer unless you can say which link can't exist. Before recording
a no-source negative, ask which of these you've actually looked at for *this*
consumer:

| Where writers hide | What to look for |
| --- | --- |
| Same field, different producer | The API/GraphQL/mobile/partner/import path that writes the field the UI validates client-side. The web form's regex is rarely the server's. |
| Request-shape variants | POST body vs query precedence, duplicate params, array/nested notation, JSON vs form encoding, `PUT`/`PATCH`, method override, GET-shaped mutations. |
| Undeclared parameters | Names present in bundles/specs/sourcemaps but absent from live traffic; see the stack table below. |
| Adjacent object fields | Sibling attributes on the same object that the renderer concatenates (title vs subtitle, name vs description, label vs tooltip, alt vs caption). |
| Server-returned values the client re-renders | Error `message`/`params`, validation echoes, i18n interpolation values, autocomplete/suggestion payloads, feature-flag and bootstrap config. Interpolation libraries often don't escape. |
| Cross-principal writers | A field another account, org member, invited user, or integration can set on an object you render. This is usually what turns self-XSS into a finding. |
| Import and sync paths | CSV/JSON/XML import, webhook ingest, CMS/preview, repo contribution, migration, bulk edit, third-party connector. |
| Metadata and derived text | Filename, EXIF, archive entry name, URL slug, redirect target, OAuth client/app name, SAML attributes. |
| Lifecycle-delayed consumers | The same stored value in email, export, PDF, feed, notification, admin view, or receipt: a different renderer with a different escaping posture. |

When only the running app can answer (which UI state loads this chunk, which
control writes this field) and you can't go there now, queue a live need instead
of recording a no-source negative:
[`dom-surface-capture.md`](../../live-map/references/dom-surface-capture.md) has the commands.

When the writer exists but you lack the account, role, object, invite, or
session to use it, that's an operational blocker. `account-testing-policy` owns
creating the normal owned artifact, and
`general-security-testing-policy/references/testing-posture.md` already says
this isn't closure. Name the exact missing artifact and the wake condition. An
observed sink parked on a missing writer fixture is unfinished work with a
known cost, not a negative; track it where it will actually get picked up, not
only in a map entry.

## Choosing a hidden-parameter method by stack

Differential parameter discovery infers a parameter from a response delta. That
breaks wherever the framework echoes unknown input, so the right tool depends
on the observed stack. A hydration format that serializes arbitrary query keys
and values (such as RSC flight) can saturate the anomaly baseline, so
response-delta tools may report false positives or miss meaningful names.

| Observed stack | Preferred method |
| --- | --- |
| Classic server-rendered app (JSP/PHP/.NET/WCS/Hybris/ServiceStack) | Differential discovery (Arjun/`x8`-style) works; reflection and length deltas are meaningful. |
| SPA that echoes input into a hydration payload (Next.js RSC, Nuxt, `window.__*`) | Don't trust response-delta tooling. Mine `searchParams.get`/`getParameter`/`router.query`/`useSearchParams` and destructured prop names from bundles and sourcemaps. |
| API/GraphQL | Read the schema, spec, or client query set; introspection and operation names beat guessing. Compare field sets across clients (web vs mobile vs partner). |
| Any stack | Sourcemaps and legacy/microfrontend bundles often keep parameter names the current UI no longer sends. |

Confirm every discovered name with a controlled canary before building payloads
on it: a tool's parameter claim is a lead, not evidence of an accepted input.
Send the canary on each discovered name in this run. Only names whose canary a
named boundary blocks go on to `parameter-mining` and the fuzzing lanes, rather
than sitting in one run's notes.
