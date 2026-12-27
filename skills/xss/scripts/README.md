# XSS Scripts

Canonical home for deterministic helper scripts that support the XSS skill.

## Index — read this before reaching for an external tool

| script | stage | the question only it answers | live traffic |
|---|---|---|---|
| `../../../agents/xss_source_sites.py` | static | which named inputs exist in the JS | no |
| `../../../agents/xss_sink_sites.py` | static | which sink call-sites exist in the JS (uncapped since 2026-12-09) | no |
| `../../../agents/xss_source_sink_join.py` | static | **which artifact to open first** — ranks the two passes above by input reach x sink consequence, not hit count | no |
| `~/Shared/tools/jsbundle.py` | static | **what code is even served**, and is my search instrument working | fetch only |
| `~/Shared/tools/webcrack_batch.sh` | static | **what do the writers look like** (minified code hides `.src = x`) | no |
| `~/Shared/tools/unify_corpus.py` | static | **is the census even seeing the corpus** — peels `.md` review packets, which no `--ext .js` tool can read | no |
| `~/Shared/tools/sink_targets.py` | static | **which sink sites are breakpointable**, and `shape` = which rule SETS co-occur | no |
| `~/Shared/tools/string_index.py` | static | **UI label -> body**: the vocabulary minifiers cannot rename (i18n, telemetry, CSS hashes) | no |
| `~/Shared/tools/module_graph.py` | static | who defines/requires a webpack module, and whether it was ever collected | no |
| `~/Shared/tools/cdp/coverage_join.py` | DOM | **which of those sinks actually ran**, on which route | yes |
| `xss_canary_mapper.py` | reflected | did the canary come back **in the response**, in what HTML context | yes |
| `domtaint.py` | DOM | did the canary reach a **JS sink at runtime**, from what call stack | yes |
| `niche_xss.py` | DOM | **where do I begin, and what haven't I thought of**: unset options, clobbered globals, server fields and live messages drawn as HTML, message shapes, storage, paste, pollution, and which halves join into a chain | one page load; none with `--har` or `--flows` |
| `enforcer_harness.py` | offline | does an **extracted custom check** let an executable node through a chosen sink | no: Chromium runs with networking off; requests are blocked and recorded |

Run them in that order; each narrows the input to the next. The join is what turns two
unordered lists into a review order: nothing joined them until 2026-12-09, so the only
inherited ranking was frequency — which is anti-correlated with exploitability.
**It ranks only what the source vocabulary can see.** Of server data that is only jQuery
response callbacks, so a sink fed by `fetch`, axios, HttpClient or a store reads as
`source_sites: 0`. The manifest lists those files as `sinks_without_named_input`: read them by hand.

The two static passes under
`agents/` are per-signature *seeds* — they are not a census, and by their own
coverage note they are "not a taint trace or browser execution proof". `jsbundle.py` and
`domtaint.py` cover those two gaps respectively, and deliberately live outside this
directory or next to it rather than replacing the existing passes.

**The reflected and DOM passes are not substitutes, in either direction:**

- A canary in `location.hash` is **never sent to the server**, so `xss_canary_mapper.py`
  cannot observe it at all. Only `domtaint.py` sees `hash -> innerHTML`.
- A canary reflected into a non-sink context (visible text, a `data-` attribute) is real
  reflected-XSS evidence and invisible to `domtaint.py`, which fires only on sinks.

**Both are string-canary matchers**, as are Burp DOM Invader, Eval Villain and DOMLogger++.
If the app hashes, re-encodes, truncates or reconstructs the value, the canary disappears
and the flow reads as absent.

> A hit is evidence of a flow. A miss is NOT evidence of no flow.

Write misses as "not observed", never "no flow".

Agents should put reusable XSS automation here when the script belongs to the
vulnerability class rather than one target. The maintained canary helper and
the JS inventory's paired source/sink passes are documented below:

- Spec: `docs/xss-canary-reflection-mapper-spec.md`
- Script: `xss_canary_mapper.py`
- Purpose: ingest parameter, proxy, JavaScript, URL, and browser evidence; inject
  unique inert canaries; crawl/search for reflections; classify sink context;
  and write compact XSS-lane packets for agent reasoning.

Expected artifact shape for mapper-style scripts:

- `sources.jsonl` — candidate input vectors such as query params, body fields,
  headers, cookies, storage keys, form fields, and router params.
- `sinks.jsonl` — observed reflection or render locations.
- `edges.jsonl` — source-to-sink relationships with context and encoding notes.
- `agent_packets/*.md` — small handoff packets for `/xss`, `/reflected-xss`,
  `/stored-xss`, or `/dom-xss` workers.

Rules:

- Scripts collect and classify. Agents reason over high-signal edges.
- Prefer existing tools for discovery: Dalfox, kxss, Gxss, Dursgo, Katana,
  Arjun, proxy-store, JS analyzer, URL-ingest, and live-map outputs.
- Never write live cookies, bearer tokens, API keys, CSRF tokens, private
  configs, or other secrets into mapper artifacts.
- Keep live use scope-aware, within the program rate, and tied to owned accounts/resources.

## `agents/xss_source_sites.py` (JS inventory pass)

- **Purpose:** Bounded static named-input review sites in the same JS artifacts
  scanned for sinks; not a standalone live scanner or proof of attacker control.
- **Runner:** `bbh agents/js_analyzer.py inventory <program> --input <js-url-list>
  --target-host <scoped-host>` via `/js`. The analyzer calls
  `scan_source_sites` on retained bundles and packetized source-map modules.
- **Outputs:** `source_sites` plus `source_sites_truncated` in `metadata.jsonl`
  and `source_map_modules.jsonl`; named sites in the matching review packets;
  counts and caps in `manifest.json`. Compare them with the sibling `sink_sites`
  and a route-bound parameter corpus; proximity/name overlap is not a flow.
- **Mutates:** Inventory artifacts only; the JS analyzer can fetch scoped JS and
  source maps under its normal controls. This module itself sends no requests.
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest -q agents/test_xss_source_sites.py
  agents/test_xss_source_integration.py agents/test_js_analyzer.py` from an
  isolated repository worktree.
- **Owner/scope:** JS analyzer runtime; XSS named-read review seeds, not a
  standalone live entry point.
- **Last verified:** 2026-12-22: the variable rule found 343 of 350 parser-confirmed
  query reads in three minified corpora, with no false ones; before it, none.
- **Coverage:** Non-exhaustive static seeds. Some request
  body fields, dynamic keys, and backend writers require `/parameter-mining`
  and manual trace rather than this scanner.

## `agents/xss_sink_sites.py` (JS inventory pass)

- **Purpose:** Bounded static call-site and API/attribute review seeds for
  browser/framework HTML, script, URL and conditional interpreter sinks; not
  a standalone live scanner, taint trace or browser execution proof.
- **Runner:** `bbh agents/js_analyzer.py inventory <program> --input <js-url-list>
  --target-host <scoped-host>` via `/js`. The analyzer calls
  `scan_sink_sites` on retained bundles and packetized source-map modules.
- **Outputs:** `sink_sites` plus `sink_sites_truncated` in `metadata.jsonl`
  and `source_map_modules.jsonl`; matched signatures and offsets in review
  packets; counts and caps in `manifest.json`. Compare with `source_sites`
  and the actual caller, loaded route, and browser consumer.
- **Mutates:** Inventory artifacts only; the analyzer may fetch scoped JS and
  source maps under its normal controls. This module sends no requests.
- **Verification:** `agents/test_xss_sink_sites.py` and
  `agents/test_js_analyzer.py` in an isolated repository worktree.
- **Owner/scope:** JS analyzer runtime; XSS sink-site review seeds, not a
  standalone live entry point.
- **Last verified:** 2026-10-21.
- **Coverage:** Non-exhaustive, per-signature/asset capped static seeds; dynamic
  property names, unpacketized modules, server templates and runtime-only
  consumers require stack-specific and browser review.

## `msglisteners.js`

- **Purpose:** AST census of message listeners, answering whether each one is
  origin-gated. Regex cannot do this: binding `addEventListener("message", X)` to X's
  real definition needs scope resolution, and in minified bundles X is a single letter
  colliding dozens of times per file. It also classifies the **event target**, which is
  what decides whether a missing origin check is even a bug — `window` and
  `iframe.contentWindow` are cross-origin reachable, while `BroadcastChannel`,
  `MessagePort`, `Worker`, `WebSocket` and `EventSource` are same-origin by construction
  and need no gate. On one measured corpus a regex pass reported "124 un-gated" where the
  true answer was zero, and 35 of 37 remaining "un-gated" hits were `BroadcastChannel`.
- **Inputs:** `node msglisteners.js <dir-of-js-files>` — a directory of already-pulled
  `.js` bodies. Requires `@babel/parser`, `traverse` and `generator`; a global
  `npm install -g webcrack` has them. Without them it exits 1 and says so.
- **Outputs:** one row per listener (file, target class, gate verdict, `at=` line and column, `code=` a fingerprint of the handler)
  plus counters `files`, `parse_fail`, `unreadable`, `notjs_css`, `listen_literal`, `listen_var`,
  `onmessage`. CSS batches misnamed `.js` are reported as `notjs_css`, never as parse
  failures. Handlers that are member expressions or wrapper-built resolve as
  `unresolved` and must be read by hand.
- **Mutates:** nothing; reads the directory and writes to stdout. Sends no traffic.
- **Verification:** run it over a directory holding both a known gated and a known
  un-gated listener and confirm each verdict, since `unresolved` and `notjs_css` are
  reported separately and must never be folded into a zero. A hostname allowlist
  (`new URL(e).hostname` then a suffix compare) is a real gate.
- **Owner/scope:** XSS/postMessage review of an already-pulled JS corpus; acquisition
  stays with `js-pull`. Offline only.
- **Last verified:** 2026-12-09

## `xss_canary_mapper.py`

- **Purpose:** Plan inert canaries, scan saved or bounded live responses, and
  publish source-to-sink packets for agent-led XSS review.
- **Inputs:** Parameter, proxy, JavaScript, URL, browser, planned-request, and
  saved-response artifacts selected by the invoked subcommand.
- **Outputs:** `sources.jsonl`, `sinks.jsonl`, `edges.jsonl`, planned/private
  replay records, responses, and atomic agent packets under the declared output
  directory.
- **Mutates:** Local artifacts in every mode; `fetch` and `browser-fetch` also
  send scope-validated, rate-limited canary requests under explicit live-use
  controls.
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest skills/xss/scripts/test_xss_canary_mapper.py -q`
- **Owner/scope:** XSS skill.
- **Last verified:** 2026-09-10.
- **Coverage:** Reflection signatures and sink classifications are
  non-exhaustive seeds; misses remain unknown until agent review.

Plan canaries from URL/tool/source artifacts:

```bash
bbh skills/xss/scripts/xss_canary_mapper.py plan \
  --input urls-or-tool-output.txt \
  --out-dir /tmp/xss-map \
  --run-id target-001
```

Scan saved responses for the generated canaries:

```bash
bbh skills/xss/scripts/xss_canary_mapper.py scan \
  --sources /tmp/xss-map/sources.jsonl \
  --response saved-responses.jsonl \
  --out-dir /tmp/xss-map
```

One-shot fixture/offline use:

```bash
bbh skills/xss/scripts/xss_canary_mapper.py map \
  --input sources.jsonl \
  --response responses.jsonl \
  --out-dir /tmp/xss-map \
  --run-id target-001
```

`planned_requests.jsonl` records public redacted mutated GET URLs and marks
custom body/header/form sources for a future submitter. The paired
`private_replay_requests.jsonl` file is written with `0600` permissions and keeps
the raw replay URL for local live collection when the source URL contained
secret-looking query parameters.

## `niche_xss.py`

- **Purpose:** Find niche XSS and DOM gadgets on one page (prototype pollution, DOM clobbering, postMessage
  shapes and weak origin checks, frames' own handlers, private data told to any window, API fields, feeds and
  WebSocket messages drawn as HTML, unlinked parameters, storage, window.name, paste, template injection,
  client-side path traversal, Trusted Types, text escaped for the wrong place, values handed to the app around a
  web view), with ideas for where to start and what to try next.
- **How it works:** It records the page once, then replays that recording in Chromium with the network off and
  attacks the copy. The target sees one ordinary page load, so it can press every button and try every shape.
  It watches what the page asks for (options nobody set, parameters nobody linked, message fields, storage keys)
  and plants a mark in exactly those places, so nobody has to remember the list.
- **Inputs:** `--program <program> --url <url>`; add `--cdp <endpoint>` to record from a logged-in browser. Or send
  nothing: `--har <file>` or `--flows <file>` with `--url`. `--header` or `--agent-suffix` for the tag a program
  wants; it refuses to load the page when the saved rules ask for one and it's missing. A page on this machine
  needs no `--program`.
- **Runner:** `bbh skills/xss/scripts/niche_xss.py hunt ...`. Then, on a result's id: `explain`, `try` (your own
  payload, offline; for a way to pollute, add `--name <option>`), `page` (prints a page to host, see below),
  `verdict` (what happened live; the next hunt shows it), `gadget --save` (into MapStore).
  `ideas` lists every niche in a line each. `selftest [page ...]` runs the lab.
- **Outputs:** a short summary on stdout, plus `report.md` and `signals.json` in `<lane-root>/xss/niche/<page>/`,
  or in its own run folder when `legwork.py` runs it.
  Exits 0 when the hunt finished, 3 when it finished with gaps (it names them), 1 when nothing was tested, 2 for
  a usage mistake.
- **Mutates:** Nothing on the target beyond the page load. The tag goes on every in-scope request, one redirect
  at a time, and stays off everyone else's. If a worker's WebSocket got out without it, the report says so.
  With `--cdp` it stays in the one tab it opened, and closes it.
- **Private data:** the recording and the full result stay in `~/.local/state/niche_xss/` on this machine and are
  deleted after 14 days. The report has tokens and account data cut out (`REDACTED`, `…`) and says where the full one is.
- **Time:** under a minute on a small page, a few minutes on most apps, about a quarter of an hour on the heaviest one
  so far (1,100 replays). Run it in the background. Stopping it
  early still prints what it has proven so far.
- **When pollution lands and nothing fires:** a polluted name shows up in every `for...in` loop, and one of them
  may crash the page before the sink. The report calls that `CRASHES FIRST` and names the line in the way.
  `report.md` also lists every unset option the page read, with its line.
- **Coverage:** One page in one state: record again after opening the dialog or tab you care about. A route in the
  hash (`#/settings`) counts as its own page. Put `summerdeal` in each parameter
  (`?q=summerdeal`; another word works, but gives the page's leads other ids): that is how it follows a value the server prints into a script. It follows
  marks, so a value that gets hashed or rebuilt disappears. "Quiet" means these sources, on this recording, did
  not reach a sink. `GUESS` lines rest on a server answer it made up; check those against a real response first.
  A result is a lead until it runs on the live page.
- **When a link only picks which address the page asks:** read the `ANSWER` line. It tried answers of its own and
  says which field (or a plain JavaScript answer) would run script, so you know what to look for on that site.
- **When a value arrives escaped:** it checks where in the HTML the value lands before it calls that safe. An
  escaped value still runs in an `href`, an `onclick` or a `srcdoc`, and one that only loses `<` can close its
  attribute. The signal names the place: `lands in href="..." of <a>`.
- **When you spot a function that looks dangerous:** `--sink Renderer.render` (repeat for more) says which of our
  values reach it and in which argument. It waits for functions that are defined late, and says so when the page
  never had one by that name.
- **When the page's CSP stops the page's own code:** the report says so, because then nothing was tested. `--no-csp`
  shows what that code does where the policy is missing, or once you have a bypass.
- **When windows talk over a port:** a page checks who sends it a message and forgets to check who holds the port. It
  takes a port the page gives away with `"*"`, or sends one along, then grows the messages on that line. The `OVER` line
  says how to get the port. `BroadcastChannel` handlers are leads: only pages on that origin can speak there.
- **When no link can do it:** a message, `window.name` or the referrer needs a page of yours. `page <id> --from <dir> >
  attack.html` writes it, with the exact message that worked in the replay. It frames the page where the headers allow
  that, opens it from a button otherwise, and says so when the headers stop both.
- **When a page only trusts its own origin:** `e.origin === window.origin` is true for any site that opens the page from a
  sandboxed frame, because both are then `"null"`. The replay really runs the page that way. Script there gets no cookies or
  storage, but it reads the whole page as the signed-in visitor sees it. It takes `Cross-Origin-Opener-Policy` and a ban on framing together to stop it.
- **When a link picks the server:** in `fetch('https://' + region + '.api...')` a test value makes the address
  impossible, so no request ever leaves. It looks at what the page asks for, tries a server of its own, and says
  whether that answer runs.
- **When work happens in a worker:** it sees `eval`, `importScripts` and string timers in there too. Script in a worker
  has no `alert()` or page, but its requests carry the visitor's cookies.
- **When a button checks for a real click** (`isTrusted`), it is told yes, as a person's click would be.
- **When a page is also shown inside an app:** code for `ReactNativeWebView`, `webkit.messageHandlers`, an Android
  object, WebView2 and the like never runs in a browser. It plays the app, so that code runs, and says which of
  your values the app is given.
- **When code starts late:** once the page is quiet it skips the wait on timers of up to four seconds, so what a tag
  manager or a popup does three seconds after load is tested too.
- **What pollution can supply:** not only missing options. `window.bannerHtml`, `document.URLUnencoded` and
  `element.tipHtml` are looked up on `Object.prototype` too when nobody set them, so those are tried as well.
- **When pollution looks blocked:** `Object.seal` on a prototype stops new names. The report says which line locks
  it, and tries `Array.prototype` when only `Object.prototype` is locked.
- **Will it fire by itself?** The `WHEN` line says "as soon as the page loads" or names the click it needs.
- **One value can hide another** (`disabled` switches off the code that draws `banner`), so what stayed silent in a
  group is tried again in other company. What the page reads is learned the same way, in several cuts.
- **Verification:** `selftest` (161 pages: known bugs, plus safe look-alikes that must stay quiet) and
  `tests/test_niche_xss.py`.
- **Next to other tools (2026-12-25, offline copies of the same pages):** pages where script ran, or the bug was proven.

  | Test pages | niche_xss | DOM Invader 3.5.8 (Burp 2026.12.4) | OWASP ZAP 2.17.1 | Dalfox 2.13.0 | Nuclei 3.11.1 |
  |---|---|---|---|---|---|
  | PortSwigger's own DOM Invader pages (123) | 99, and 11 more reported | 84, and 24 more reported | 25 | 1 | 11, all pollution |
  | Google's Firing Range, DOM part (99) | 68, and 7 more reported | 37, and 26 more reported | 16 | 0 | 0 |

  - **How DOM Invader was run:** through its own command API, with every job it has and again with plainer settings. Its
    proofs got the help a person would give: its markup was planted, its pages hosted and clicked, and the fields and
    options it named were answered or polluted. It didn't get `--sink`-style hints beyond what it found itself.
  - **What it did better, now ours too:** a page that trusts its own origin (the null-origin trick), and pollution that
    supplies a missing property of `document`. Both are in the list above.
  - **What it reports and we don't:** 20 pages. On 16 of them Chrome encodes the characters the bug needs, and we say so
    instead. The other four are another encoded path, an `eval` of an object (does nothing), an escaped value, and a frame's
    own address with nothing private in it.
  - **Where we're ahead:** values already saved in cookies and browser storage (it doesn't plant those by itself, so a person
    using it by hand would find some), JSON messages that need a field name, and gadgets in Vue, Angular, Knockout and
    Bootstrap, which it points at but doesn't prove.
  - **How much that lead depends on the setup:** of the 33 Firing Range pages where we went further, 20 read saved cookies or
    storage. Some of DOM Invader's scans also never finished on 23 pages (mostly ones that call `document.write`), which could
    hide a proof on 12. Give it all of those and it's 99 to 85, and 68 to 59.
  - **What this doesn't show:** these are two public test sets, and one was written by DOM Invader's makers. We fixed our tool on
    these pages, so real sites are the better test. One page's helper file is missing from the copy
    (`augmented-dom-import-scripts`), so don't count it against DOM Invader. We also couldn't get it to report the two custom-sink
    pages with the function named, which may be our settings; ours needs `--sink` there.
  - Each page got five minutes. One of the 99 (`postmessage-performance-eval`, 2,000 evals a load) needs almost all of it,
    so on a busy machine it runs out of time.
  - Every page ZAP found, this tool found too. ZAP ran with both XSS rules at full strength and its own browser, without
    network. It found no pollution, clobbering, `window.name` or path traversal bugs, and 3 of the 30 message bugs.
  - Dalfox also got script running on 40 of the DOM Invader pages by closing the page's `<script>` tag. That is a
    real hole in how the test server prints `x`, but not the DOM bug the page is about. This tool does not test it:
    use a reflected scanner next to it.
  - Nuclei's three DOM templates skipped 3 pages with endless loops. Its 10 "reflected" hits on Firing Range came
    from our local copy, so they are left out.
  - Offline results hold up live: 10 of 10 links it built from saved copies ran script when opened once on the
    public pages (9 PortSwigger, 1 Google) in a plain Chromium, and the same pages without the payload stayed quiet.
  - To run it again: the pages, the results and a runner for each tool are in `~/.local/state/niche_xss/bench/` (see
    `README.md` there).
- **Owner/scope:** XSS DOM lane; code in `agents/niche_xss/`. `domtaint.py` is the quicker check across many routes.
- **Last verified:** 2026-12-25.

## `domtaint.py`

- **Purpose:** Canary source-to-sink tracing in a real browser. Installs sink hooks via
  playwright `add_init_script` (CDP `Page.addScriptToEvaluateOnNewDocument`), so hooks
  precede every page script and there is no race; seeds a canary into each controllable
  source; reports each sink call whose argument carries the canary, with a JS stack trace
  naming the chunk and line. Covers the gap `agents/xss_sink_sites.py` names in its own
  coverage note ("dynamic property names, unpacketized modules and runtime-only consumers
  require ... browser review").
- **Inputs:** `--url <url>` or `--routes <file>` with `--base <origin>`, and `--program
  <program>` for anything not on this machine; optional `--proxy`, `--limit`. No target artifact is read from disk; it drives a live page.
- **Runner:** `python3 -P skills/xss/scripts/domtaint.py selftest` then
  `... domtaint.py scan --program <program> --url <url> [--routes routes.txt --base <origin>]
  [--proxy http://127.0.0.1:8080] [--limit N] --out findings.json`.
- **Hooks:** property setters (`innerHTML`, `outerHTML`, `srcdoc`, `src`, `href`, `action`,
  `formAction`, `srcset`, `text`, `data`), `setAttribute`/`setAttributeNS` **with the
  attribute name plus a danger flag**, `eval`, `Function()`
  and `new Function()` (via Proxy, so both call forms), `insertAdjacentHTML`,
  `document.write`/`writeln`, `DOMParser.parseFromString`,
  `createContextualFragment`, `setHTMLUnsafe`, string-form `setTimeout`/`setInterval`,
  `Worker`/`SharedWorker`, `URL.createObjectURL`, and late-arriving `jQuery.fn.html`.
  `location.href`/`assign`/`replace` can't be patched, so it watches the navigation they
  start: `location navigation`, `location #fragment` or `location javascript: URL`. Hits
  inside iframes, and on a page that then navigates away, are kept.
- **Sources seeded:** URL fragment, fragment path, four query params
  (`q`, `next`, `returnUrl`, `redirect_uri`), `window.name`, `localStorage`,
  `sessionStorage`, and two delayed `postMessage` shapes.
- **Outputs:** JSON with `canary`, `status`, `pages_ok`, `pages_err`, `by_sink`, and `findings[]`
  carrying sink, truncated value, value length, stack, page URL and seeded URL. Exits 0 when
  every navigation was traced, 3 when some weren't (or `--limit` left some out), 1 when none
  were. URLs outside the saved scope are not opened; `status` counts them.
- **Mutates:** Nothing server-side. It loads pages and writes browser-local storage keys in
  its own ephemeral context. Navigations are paced per host, but one page load sends many
  requests. A redirect out of scope loads once, as in any browser, and is not traced. Use `browser-session-policy` / `chromium-test` for an owned-account session.
- **Verification:** `domtaint.py selftest` — requires 8 source-to-sink flows, five
  `location` forms and an iframe, requires decoys (a constant write, a constant navigation,
  `history.replaceState`) NOT be attributed to the canary, and deliberately includes a flow that
  hashes the canary so the known blind spot is demonstrated rather than assumed. **Run it
  before recording any zero.**
- **Owner/scope:** XSS DOM lane. Not a reflected-XSS tool; pair with
  `xss_canary_mapper.py`.
- **Last verified:** 2026-12-22 (selftest pass) and 2026-12-08 (4 public routes of a live target, 16 page
  loads, 1 benign flow: `?q=` -> `setAttribute[id]`, stack in React DOM internals).
- **Coverage:** String-canary matching only, so transformed values are invisible. A miss is
  "not observed", never "no flow". Unauthenticated runs mostly observe login redirects —
  most routes need a session before they count as covered.
- **Known instrument bug, fixed 2026-12-08:** `setAttribute` originally recorded only the
  value, which made a React `id` write indistinguishable from an `href` write. Any
  `setAttribute` result without an attribute name predates the fix and is uninterpretable.

## Static prerequisites that live outside this directory

`jsbundle.py` and `webcrack_batch.sh` (`~/Shared/tools/`) are **not** filed here on purpose:
a decompressed, unminified bundle corpus serves secrets, endpoint and access-control lanes
equally, and filing a general tool under one class hides it from the others. They matter to
XSS because of what they measured on one 1,187-chunk corpus:

- Seven writer needles are **invisible in minified code**: `.src =` 0->366, `.href =`
  0->312, `location =` 0->48, `.innerHTML =` 0->24, `.srcdoc =` 0->6, `= Function(` 0->6.
  None are minified-only. Bare `innerHTML` matches a read or a prop name; `.innerHTML =`
  matches a **write**. Where the writer is the binding constraint, unminifying is required.
- 111 corpus files across 11 earlier run directories sat **compressed on disk**, answering
  0 for every needle including controls. Brotli has no magic bytes, so a sniffing decoder
  calls it "plain" and returns the compressed bytes.
- Enumerating from one source bounds every later claim: loader manifest 800 files, page
  `<script>` tags 471, **overlap only 84, union 1,187**.
- `retire.js` **silently ignores `.mjs`** (identical jQuery 1.6.1 body -> 7 vulnerabilities
  as `.js`, **0** as `.mjs`), its DB is ~80 libraries, and it detects via filename and
  banner-comment regexes, both destroyed by bundling. Near-useless on hash-named chunks.
  Use `jsbundle.py jsview`, which plants a known-vulnerable control so the run proves the
  scanner fired.
- **Rank by writer, not by hit count** — they are anti-correlated. A frequency census put
  React/Next internals on top while the one real sink sat fifth with 2 hits. Dropping
  vendor/framework chunks took 280 exec-capable hits in 142 files down to 222 in 138 app
  chunks, of which 55 gained human-readable component names once unminified.

### The reachability chain added 2026-12-09

`unify_corpus.py`, `sink_targets.py`, `string_index.py`, `module_graph.py` and
`cdp/` join the same `~/Shared/tools/` home for the same reason: a corpus that is
searchable, attributed, and reachability-filtered serves every class, not just XSS.
Each carries a `selftest`. What they measured:

- **A `--ext .js` census cannot see JS inside `/js-pull`'s `.md` review packets.**
  A markdown fence is a wrapper exactly like gzip and produces the same silent
  zero. Across the local Shared tree **22 of 40 programs** are affected — spacex
  **100%** (150 packets, 0 `.js`), linktree 99.3%, anduril 91.2%, canva 85.8%,
  launchdarkly 50.9%. On Canva the two corpora proved **near-disjoint**: 81,650
  bodies reachable as `.js`, 18,230 inside packets, **overlap 1**. A census
  called complete covered 82% of the estate. Run `unify_corpus.py` after
  `/js-pull` and point the census at `unified/bodies`.
- **A sink family's NAME is not a class label.** A `script_revival` family of six
  rules produced 47,413 sites on Canva — more than every other execute-class
  family combined. The one real revival on the estate, found by hand, matches
  **none of those six rules**: in that body `appendChild(` is 0, `cloneNode(` is
  0, `MutationObserver` is 0, `.nonce` is 0. Real revival is spelled
  `createElement("script")` + `querySelector("script")` + `removeChild(` +
  `.src=` + `.append(`, and those rules live in **four different families**. Both
  readings of that family were wrong: the 47,413 were not revival, and a zero
  from it would not have been a negative either.
- **So a behavioural shape is a set of rules that CO-OCCUR, and its members
  routinely sit in different families.** Filtering within one family cannot find
  it. `sink_targets.py shape` takes a rule set, a minimum distinct count and a
  byte window; with the control passing (5/5 rules on the hand-found body) the
  estate holds 60 revival bodies, 3,501 `url_to_script`, 568 `message_to_sink`.
- **Every shape carries the control that proves it fires.** `shape` reports
  `rules_that_never_fired`; that check immediately caught two misspelled rule
  names of its own, and fixing them moved `url_to_script` from 2,484 to 3,501.
  A rule named in a shape but absent from the census is either misspelled or
  genuinely absent, and until those are told apart the shape's zero is
  **unmeasured, not negative**.
- **V8 coverage joins a static census for free, and prunes it.** Both speak byte
  offsets into the same body, so `Debugger.getScriptSource` + sha256 maps an
  anonymous `vendor.9f2a1c.js` onto a body whose sinks are already enumerated.
  V8 emits **nested** ranges — a function range with `count: 5` containing
  branch ranges with `count: 0` — and the innermost wins; getting that wrong
  marks dead branches as executed and destroys the only thing the filter is for.
- **`executed` is not `fired`.** Block coverage proves the containing block ran,
  not that the sink's dangerous argument materialised. Treat `executed.jsonl` as
  a necessary condition and `sinks_fired.jsonl` as the evidence.
- **Measure routes visited, not attribution percentage.** Canva holds 618 HTML
  app documents covering exactly **one** route; the main app resolves chunks at
  runtime, so no static route->chunk table exists to read
  (`__webpack_require__.u`: 0 of 99,879 bodies; control `.p`: 12,892).
  `Debugger.scriptParsed` **is** that table, and only a browser produces it.

See `~/Shared/tools/xss/README.md` for the same chain from the tooling side, and the
`artifact-decomposition-preflight` skill for the instrument-control discipline.

## Live Collection

HTTP collection is live by default for the `fetch` command, but it requires
either saved program scope or an explicit host allowlist:

```bash
bbh skills/xss/scripts/xss_canary_mapper.py fetch \
  --planned /tmp/xss-map/planned_requests.jsonl \
  --out-dir /tmp/xss-map \
  --program target \
  --rate-delay 0.067
```

`fetch` sends every ready planned request; `--rate-delay` is what bounds the
volume, and a 429 or `Retry-After` makes it wait. `--max-requests` is an optional budget
and defaults to `0`, meaning no budget.

Responses are saved as they arrive, so a run you stop keeps what it already has.
Everything the run did not get an answer for goes in `pending_requests.jsonl`
with a `pending_reason`: the budget ran out, the host is out of scope, the
request failed, the URL needs `--allow-sensitive-replay`, or the input isn't a
plain GET query (`needs_custom_submitter`, which you have to send yourself).
Feed that file back in as `--planned` with a new `--out-dir` to finish the plan.
The file is empty only when the whole plan was answered.

The JSON line it prints says `complete`, `incomplete` or `not measured`. Exit 0
means the plan, or the budget you set, was read. Exit 3 means part of it failed
or was refused (403/429). Exit 1 means nothing was read, so it proves nothing
about reflections. `browser-fetch` works the same way; a page it was redirected to
out of scope is not read and stays pending. `scan` and `map` use the same three:
exit 3 when some responses were excluded (blocked, or a canary they can't place),
1 when none could be searched.

Use `--offline` to write an empty `responses.jsonl` without sending requests;
the whole plan is then listed as pending.

Browser collection uses Playwright when installed. This is useful for pages that
need JavaScript rendering or browser storage inspection:

```bash
bbh skills/xss/scripts/xss_canary_mapper.py browser-fetch \
  --planned /tmp/xss-map/planned_requests.jsonl \
  --out-dir /tmp/xss-map \
  --program target \
  --storage-state /path/to/playwright-storage-state.json
```

If a URL contains secret-looking query fields, public artifacts redact those
values. Live replay of that exact URL requires the private replay artifact and an
explicit `--allow-sensitive-replay` flag.

Safety rules enforced by the script:

- Live modes require saved `--program` scope or one or more `--allow-host` values. `--allow-host` only adds hosts the saved scope does not list; a saved exclusion always wins.
- `--program` loads saved scope from `~/Shared/scopes/<program>/` with legacy
  bounty recon fallback; `--rate-delay` defaults to a rate field in the saved
  rules, otherwise `1/15` second (the `bounty-tools` pace ceiling). Saved rules
  mostly state a limit in prose only, so read them and pass the number yourself.
- Secret-looking query parameters are redacted in artifacts.
- Private replay URLs are stored only in `private_replay_requests.jsonl` with
  owner-only file permissions.
- Secret-bearing replay requires explicit `--allow-sensitive-replay`.
- The script does not accept raw cookie or authorization headers on the command
  line.

### `msglisteners.js` — are the postMessage listeners origin-gated?

AST census (Babel scope resolution), **no live traffic**. Answers one question a regex
provably cannot: which `addEventListener("message", …)` handlers lack an origin/source
gate. Also classifies the **event target**, because an un-gated `BroadcastChannel`
listener is same-origin by construction and is not a bug — on one measured build 35 of 37
"un-gated" hits were BroadcastChannel, and a regex pass on the same corpus reported
"124 un-gated" against a true answer of zero.

```
node msglisteners.js <dir-of-js-files>
```

It also matches `.onmessage=` and `addEventListener(<var>,…)` when the variable is the
constant `"message"`. Handlers it can't follow (`this.onMessage`, wrapper registrations)
come out as `unresolved`: read those by hand, never count them as zeros. It reads
every `.js` and `.mjs` file in the folder and the folders in it. Exit 1 and `NOT MEASURED` means it read none;
exit 3 and `INCOMPLETE` means some would not parse.

## `enforcer_harness.py`

- **Purpose:** Fuzz a custom client-side check (sanitizer, escaper, URL validator,
  origin check) extracted from a target bundle, offline, through the sink the app uses.
  Reports candidates that execute (`fired`), leave an executable node in the live DOM
  (`structural`), or keep CSS (`css`). Method and the approved-runner rule:
  `../references/technique-packs/custom-enforcer.md`.
- **Inputs:** `--code <extracted.js>` exposing the check as a global; `--call` (a JS
  expression over `input`, e.g. `'sanitizeQuery(input)'`); `--sink`
  (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `srcdoc`, `href`,
  `none`); optional `--candidates <file>` (one per line or JSON strings; `__HX__` marks
  the execution marker), `--no-generate`, `--max`, `--timeout-ms` (settle wait per batch).
- **Runner:** `bbh skills/xss/scripts/enforcer_harness.py selftest [--no-sandbox]`, then
  `... hints --code <file>` and `... run --code <file> --call '<expr>' --sink innerHTML
  --out <lane-root>/xss/harnesses/<control-id>/runs/<run-id>/ [--no-sandbox]`.
  Check `<lane-root>/xss/harnesses/README.md` first; record the harness/README
  row after runs that change its conclusion.
- **Outputs:** `results.jsonl` (per candidate: payload, output snippet, fired, structural,
  css, error, blocked requests) and `summary.json` (status, counts, top hits, sandbox state,
  blocked-request count, code-load errors, coverage with `exhaustive: false`).
  `INVALID RUN` with exit 1 means every candidate errored (usually a wrong `--call`), so
  nothing was tested. Exit 3 means some candidates errored or `--max` cut them.
- **Mutates:** Local output directory only. The extract is copied into a fresh temp
  directory and runs in a non-persistent Chromium context with `offline=True` and every
  non-`data:`/`about:` request aborted and recorded. No live traffic.
- **Verification:** `selftest`: a naive single-pass sanitizer must fire, a strict escaper
  must give zero fired and zero structural hits, and three network attempts must all be
  aborted. `tests/test_enforcer_harness.py` covers marker substitution, the `href` sink,
  temp-dir copying, coverage, and the non-empty `--out` refusal.
- **Owner/scope:** XSS lane, custom-enforcer technique pack. Client copy only: a server
  sanitizer or another view may differ, and every hit needs one live confirmation.
  Sandbox: on Ubuntu, Chromium's sandbox needs an AppArmor profile granting `userns` to
  `~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell`
  (Playwright's current layout; the older `chrome-linux/headless_shell` path no longer
  matches). Without it the run exits 1 and suggests `--no-sandbox`. Other limits: no
  per-call timeout, so an extract that loops forever hangs the run; interaction-only
  events are structural only; `--sink none` origin checks need target-specific
  `--candidates`.
- **Last verified:** 2026-12-10 (selftest pass with the sandbox on after the AppArmor
  profile fix; 8 tests pass; a sample custom sanitizer gave 134 fired of 1,729 generated
  candidates in about 7 s).
