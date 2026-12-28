---
name: xss
description: "Use for any XSS hunt: map the surface, test controls, prove execution."
---

# XSS: surface and depth

XSS is one data-flow question: a value you control → every transform and control
on the way → the consumer or context that interprets it → what script there
buys. Work two lenses, in either order, switching when evidence points:

- **Surface** — roam the application: routes, JavaScript, parameters, headers,
  cookies, storage, writers, renders, exports and later consumers. Start from
  any end: a source, a sink, a bundle, a writer or a render you saw.
- **Depth** — once a plausible path or a control appears, study that control:
  what it reads and ignores, where it runs, which parser consumes the result,
  and test something it does not read or a path where it does not run.

The lane names (`reflected-xss`, `stored-xss`, `dom-xss`, `blind-xss`) describe
where the data flows or which consumer sees it; they are not an entry gate.
Load the lane whose depth fits the observed flow when it helps, not before you
can describe the flow. This core carries the proof standard: browser or
equivalent execution evidence for the claimed consumer. A loaded lane supplies
detailed checks and report shape; the core's standard still applies without one.

Chase context-matched parser and sanitizer differentials inside the inherited
live-testing boundary for impact, ownership, rate, cleanup and human-visible
effects. A blocked payload is evidence about a boundary, not a verdict.

Read `general-security-testing-policy` and `live-testing-policy` before live
action; authentication defaults and login-failure handoff live in the general
policy. For a new hunt, use
`general-security-testing-policy/references/opening-and-knowledge.md` for scope
and cold start. Observe the current input and render context with an inert
marker, or trace a plausible consumer from its sink. Do not delay investigation
of an existing source-to-sink path for a full inventory.

**Pair:** load `injection-testing-policy` now, before the first payload; it owns
the mutation method and decides when a vector counts as closed.

**First thing on a page: get the scripts going.** On a Bunny team, run the ones
your packet names; `bbh --class xss --program <program> --url <url>` lists the
rest. Hunting alone, start this in the background and keep hunting by hand:

```
bbh scripts/legwork.py run --program <program> --class xss --url <url>
```

It prints what we already have (chains, gadgets, leads, soft
controls), then runs `trust_map.py` and `niche_xss.py`. Behind a login, add
`--har <file>`, which both can read, or `--cdp <endpoint>` for `niche_xss.py`.

Each lead has an id, what we have, what's missing and what to do next. It's a
place to start, not a list to work through: pick what you believe in, bring what
you know about the app, and follow it wherever it goes. `legwork.py leads <id>
--program <program>` shows one lead and how to take it further. End the ones you
tried, so the next hunter sees it:

```
bbh scripts/legwork.py verdict <id> worked|failed|blocked|dropped --program <program> --why "..."
```

**Don't know where to begin, or out of ideas? Read what `niche_xss.py` found.** It records
a page once, then attacks an offline copy for the XSS people forget: prototype
pollution, DOM clobbering, server fields and live messages drawn as HTML,
unlinked parameters, `postMessage`, storage, paste, text escaped for the wrong
place, ports and workers, the app around a web view. You don't have to remember any of them. It tells you which value reached which sink, what's still missing
and what to try next. To run it by itself, with all its options:

```
bbh skills/xss/scripts/niche_xss.py hunt --program <program> --url <url>
```

Put `summerdeal` in each parameter first (`?q=summerdeal`), so it can follow what
the server prints. Add `--cdp <endpoint>` to use your logged-in browser, or
`--har <file>` to send nothing. Found a function in the code that looks dangerous? `--sink Renderer.render`
says what reaches it. It can take a few minutes, so run it in the background and keep hunting
by hand. What it finds is a lead until it runs on the live page, and a quiet page
isn't a clean one: open the dialog, tab or role it hasn't seen and record again.
Pollution landed but nothing fired? Read the console: your name may crash a
`for...in` loop before the sink.
A message or `window.name` lead can't be a link, so it has a `PAGE` line: that prints the page to host.
When you've tried a lead live, tell it with `verdict` so the next run knows.

## Value and chains

At program level, load `trust-map`, then rank domains with
`references/xss-value.md`: what would script there buy, and can another user
reach it? **Tiers size depth; they never gate a probe.**

| Tier | Script here can… |
| --- | --- |
| **A** | take over an account or mint lasting access, directly or through a trust edge |
| **B** | act as the victim or read their protected data |
| **C** | nothing directly, but something trusts the origin (CORS, `postMessage`, OAuth redirect, cookie scope, another origin's CSP) — confirm the edge and it moves up |
| **D** | nothing found: sandboxed user content or a static site with no trust edge |

Rank by tier, then execution difficulty (none / bypassable / strict CSP), then
whether the chain clears the program's bar. A weak CSP never ranks a domain by
itself.

**Then let duplicates set the depth** (`impact-fit-policy`). Where XSS is crowded,
the plain reflected parameter is likely taken, so put the time into the sanitizer,
the CSP, what a second user renders and multi-step flows.

**Think in chains, not lone gadgets.** A self-only input or filtered sink is
often a gadget until a carrier exists. Self-XSS becomes real with a CSRF or
another user's read; SSRF, an open redirect or another primitive may turn a
self-XSS into escalation. When the chain needs extra functionality from a
trusted third-party origin, use it as a gadget source under `live-testing-policy`:
inspect it, don't hunt the provider, bring the gadget back to the in-scope
domain. Record what the gadget needs and gives, the missing link, and what
reopens it. A parameter that only echoes to you is not a campaign, and a bypass
with no delivery or no payoff is a gadget, not a campaign. Still, don't call a
warm path closed while its chain has an untried link. Remember: a missing
delivery path sizes depth but never gates exploring a promising sink: a path can
still be a useful gadget. Keep self-only execution and
source-starved sinks as chain leads, with the missing link and what reopens
them. `references/xss-value.md` holds the widen-reach levers; `xss-escalation`
holds impact ideas.

## Control first

XSS that survives review usually sits where a control covers one path and not
another. Use the feature as intended from every side: author and reader, sender
and recipient, owner and member; shared content can render differently for the
recipient, so open it from a second owned account where the feature allows.

Name each control: what allows, strips, rewrites, encodes or rejects the value
(sanitizer, encoder, validator, CSP, WAF or edge rule, framework escaping)?
What does it read: tags, attributes, schemes, characters, the context it
assumes? Where does it run: client JavaScript, edge, server, a later renderer?
Read the visible code.

Ask what the control prevents, and test it live with a context-fit proof
payload. If script cannot execute even without a bypass, record that observed
boundary and don't grind it. Ask what the developers assumed and what you have
tried, and where else the value goes: API vs UI, import or bulk, edit vs create,
mobile, the recipient's view, email, notifications, staff or admin views,
export and preview. Same control on each path? Staff queues, notifications and
broadcasts follow `public-forums` and the `blind-xss` limits.

**When a sanitizer, encoder, CSP, WAF, validator, allowlist or other control
stops or shapes a test, log it in the same turn on its MapStore control card.**
It is a control (a different input may pass), not a blocker.
`general-security-testing-policy` (*Control capture*) owns the rule,
`attempt-recording-policy` the record, and `map-store` (*Control records*) the
card. Add `"control"`, `"verdict"` (`encoded`, `stripped`, `rejected`, `raw`,
`truncated` or `transformed`), and `"bypass"` (`immediate`, `chain` or
`unknown`) to the Attempt; add `"next"` for a chain hop and `"unsure": true`
when unclear. Without an Attempt, use
`bbh agents/controls.py add --program <program> --url <url> --stops "<what it
blocked>" --class xss --bypass unknown`. A CAPTCHA, challenge page, 429 or
expired session that only stops work is a blocker, not a control: no card.

Load `control-assessment` when deciding whether a control's door, baseline and
observation justify a bypass campaign. Once the boundary on one input is
understood, a sanitizer that holds there sends you to other ways in and other
renders, not back to the same input. Naming the WAF starts the work.

When you go to bypass a control, load `bypass` for selection, stack leases and
the fallback queue. Return here for the XSS carrier representation, render
consumer and browser proof; the proof standard still requires execution in the
claimed consumer.

## Where values and consumers live

**Inputs and sources:** query and path parameters, forms and hidden fields,
request and response headers (`Referer`, `User-Agent`, `X-Forwarded-*`),
cookies, URL fragments and `hash`, `window.name`, `URLSearchParams`, storage,
`postMessage` / `BroadcastChannel`, router and SPA state, API and GraphQL
responses, JSONP callbacks, bootstrap/hydration data, imports, bulk edit,
filenames and upload metadata.

**Writers and consumers:** display names, bios, titles, descriptions, comments,
messages, notifications, emails, exports, support/moderation/admin/CRM views,
shared links, Markdown and rich text, previews and PDFs; browser-rendered
HTML text, attributes, URLs, JavaScript strings and script islands, JSON,
templates, SVG/MathML/XML, CSS and style blocks, `srcdoc`, `innerHTML`,
`outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`/`Function`/string
timers, URL attributes and `javascript:`/`data:`, framework raw-HTML helpers
and template compilation.

**Developer-mistake patterns:** an HTML-text sanitizer whose output lands in an
attribute, JS string, URL or template; sanitize-then-edit; escaping at input
instead of at each output; HTML escaping reused inside JS; raw Markdown
(`html:true`), SVG/MathML/XML reparsing, JSONP, WAF-only filtering, uploads
served as HTML/SVG, and one view sanitized while email, admin or export is not.

**Trust edges that turn script into impact:** readable tokens or cookies,
subdomain cookie scope, OAuth redirects, `postMessage`/CORS trust, same-origin
APIs and upload/export origins. A lower-value origin or another class can be
the step that carries a gadget up a tier (SSRF → self-XSS, self-XSS + CSRF,
subdomain → cookie).

## When a control blocks or shapes a path

A sanitizer hit, CSP violation, or WAF/filter block on an XSS vector is signal,
not an independent failed XSS attempt. When the value has a plausible executable consumer,
locate the first observed blocker on the actual source-to-consumer path and
keep pressure on that same vector, which includes other ways in to that consumer
and other renders of that value (*Control first*). Load
`references/defense-chain.md` for the layer-by-layer route;
selected XSS lane still owns browser proof. The core's `Confirmed` standard still
applies when no lane is loaded. An easy unprotected sink isn't the ceiling of
coverage, and a blocked string with no plausible consumer isn't automatically a
bypass lead.

- Sanitizer behavior: load `references/technology-research.md` and `references/payload-engineering.md` to map the transform and pick sanitizer- and parser-matched candidates; a named library gets `references/technique-packs/sanitizer-library.md` first for its version, config and sink-contract checks.
- CSP behavior: when controlled markup survives under an enforced policy or a delivered policy blocks a plausible execution path, load `csp-bypass` for the effective policy and trust mechanism, then return to the selected XSS lane for end-to-end tracing and browser proof.
- WAF/filter behavior: load `waf-live-policy` to classify the control and bring its evidence back to the XSS candidate queue. With a plausible consumer and a reproducible differential, load `waf` plus `references/waf-evasion.md` for the card → research → candidate → proof loop. A vendor label alone is not a bypass plan: what does the rule read, and which paths skip it?
- Changed or later consumer: load `references/lifecycle.md` and branch the producer into the new render path. The first inert view isn't a negative for every view, and a negative on one tested edge doesn't close sibling feeders, consumers or representations.

If styles survive while script is blocked, load `css-injection`; CSS is its own
exfiltration and click-hijack class, not a failed XSS. For Cloudflare-specific
XSS knowledge, load `cloudflare-xss` even without a block; a block is not a
prerequisite. A controlled source can pick a GTM container ID or load a GTM
script → `xss-gtm`; the selected lane still owns proof. When a sanitizer or
custom enforcer is readable, check the lane harness index in
`references/technique-packs/custom-enforcer.md` before building or reusing an
offline harness.

When different probes meet similar resistance, ask whether the stack, response
differences or prior notes explain the control; otherwise keep probing
non-equivalent, context-matched families. No vendor fingerprint is needed
first, and passing a filter isn't execution. Continue until the defense or
parser boundary is understood or an inherited safety or stop boundary applies;
no fixed bypass count or difficulty order decides when to pivot.

The parent XSS agent owns synthesis, execution choices, and hypothesis closure.

## Entry and lane selection

Lanes describe flows that can overlap: a stored value may become DOM XSS, and a
reflected value may turn dangerous only after client-side parsing. Another lane
adds depth when the observed flow spans it; none is an entrance test. Explore a
strong source or sink right away; `live-map` connects browser, proxy and JS
evidence.

When a path needs another source, writer or consumer, load `surface-expansion`
for ways to find new surface across JS, parameters, routes, flows and hosts; it
is an idea lens, not a preflight or a reason to leave a warm or hot path. When
unresolved XSS leads exist, decide whether this run adds coverage or drains the
warm backlog; `leads` owns cross-run reconciliation and `hypothesis-ledger`
owns stale owner work.

**JS evidence.** When a JS corpus is the chosen XSS discovery lens, review both
named input fields and render sites (`source_sites` and `sink_sites`) and
reconcile parameter artifacts with the selected route or writer. Start from the
stronger end; don't hold up an existing controlled path for a full census, and
probe the real named fields on name-keyed renderers, not random canary names. A
match by name, file or proximity is a review lead until you trace the value
through caller, request, response and transforms; if JS evidence is the chosen
lens, `parameter-mining` can fill a missing route or field. No inventory is a
prerequisite to begin XSS.

The inventory, `bbh agents/js_analyzer.py inventory`, runs through `js` →
`js-pull`; `agents/xss_source_sites.py` and `agents/xss_sink_sites.py` run
inside it and are not separate live scanners, and `source_sites` are named
reads, not a taint trace. Inventory analysis is static, but collection may
download uncached scoped JS URLs and source maps, so apply scope and rate
controls (limits: `docs/xss-sink-inventory.md`). Load `/bb-script-rules` when
running a sink census, with `references/deterministic-surface-pass.md` alongside;
same for a source census. XSS-specific render consumers to check in the observed
stack include raw-HTML helpers, URL navigation, legacy bundles, microfrontends
and bootstrap data. Track unexamined paths; a ranked sink list isn't coverage.

For a browser-mediated or stateful question, load `browser-session-policy` and
`chromium-test` and check Network, Sources and the DOM for lazy-loaded JS, real
request fields, forms and hidden inputs. If new JS is needed, load `js` →
`js-pull`; for function-level tracing use `skills/js/references/analysis-lens.md`.
The command, outputs and limits are in `references/source-acquisition.md`, *JS
evidence: the inventory and the running app*.

**Pressure states** say whether a path is exploitable; the tier in
`references/xss-value.md` says what it's worth and how much depth it earns.

- `cold`: no context-appropriate discovery pass has found a plausible path yet.
- `warm`: controlled input reflects, persists, reaches a relevant DOM sink or
  renderer, or meets a transform with a plausible executable consumer. A filter
  hit with no plausible path isn't `warm`.
- `hot`: controlled bytes influence a dangerous context or executable consumer.
- `pending`: a correlated blind probe is waiting on its external consumer.
- `exhausted`: every consumer, writer and representation your access can reach
  was tested live with a context-fit executable payload, and each boundary that
  held names the control and what it read. A held canary or inert render is
  evidence about one renderer; static inference is not exhaustion.

Pivot from `cold` only after a context-appropriate discovery pass fails, not
after one inert probe. `pending` stays open while the callback is unresolved;
work other hypotheses without retiring it. Keep pressure on `warm` and `hot`
vectors with non-equivalent families until the boundary is understood, another
consumer branches off, or inherited safety or stop rules apply. `exhausted`
needs evidence for the examined path; a missing artifact is not exhaustion. For
the axes still open and how to write an exhaustion claim a reader can falsify,
load `references/continuation-dimensions.md`.

## Next-question overlays

Once a plausible consumer and context exist, send a basic context-fit executable
payload early and read the actual result; an inert marker locates context, not
execution. A canary may go first to find context, but the executable payload
goes on that same path in the same pass — a canary-only test does not close the
surface.

When a simple proof payload doesn't fire, separate input rejected, value stored,
consumer mounted, inert control rendered, candidate rendered and execution
blocked (`references/payload-engineering.md`; `references/technology-research.md`
when a fingerprint could change the next test). A plausible sink whose claimed
consumer does not mount is a reachability question; use
`references/consumer-reach.md` before recording a gated or exhausted path, and
do not infer that a sanitizer held. For a mounted consumer, find the first
changed representation and derive a different mechanism or falsifying control
(`references/payload-engineering/mechanism-ideation.md`). The selected lane
still owns proof, later-consumer checks, cleanup and report shape; the core's
`Confirmed` standard still applies when no lane is loaded.

For a controlled value that persists, transforms or reaches a later consumer,
use `references/lifecycle.md`; when bytes reach a consumer inert as JSON, text,
an image or a download, use `references/content-type-coercion.md` to identify
which component decides the type. A mapped source, sink, surprising transform or
research clue can open another mechanism; `references/payload-engineering/idea-tree.md`
is a recall aid, not a ceiling on ideas, including ones outside the tree, and
not a validated bypass. `references/technology-research.md` is for an exact
missing parser or composition edge, not a generic "mXSS bypass". Keep multiple
hypotheses alive; `references/research-card-integration.md` routes a fingerprint
or research clue into MapStore/ResearchMap.

A confirmed sink with no reachable attacker-controlled source is a routing
question, not an automatic negative:

| Evidence | Next action |
| --- | --- |
| An authorized source exists but needs an owned account, field, object or session | `account-testing-policy`; name the missing artifact and the reopening condition |
| A source exists but the server constrains its value space | `injection-testing-policy` or `waf-live-policy`; characterize the actual server boundary |
| No attacker-controlled source reaches this consumer | Check the writer inventory in `references/source-acquisition.md`, then prove the absent link with a live observation or reproducible artifact; send a permitted live writer test first, and reconsider if evidence changes |

When the missing link is a live-only writer, DOM state/control or route/chunk
trigger that this agent cannot obtain without leaving its current work, queue
or join a [durable live need](../live-map/references/dom-surface-capture.md) with `bbh agents/live_needs.py` (target, question,
`done_when`, clues and evidence pointers) so a looker or later run can capture
it into `live-map`/Surface Index. Do not mark the surface closed while that
concrete observation is queued; a need is not test permission.

The first two are open work, not `exhausted`, and a client-only regex isn't a
server constraint. Load `attempt-recording-policy` for each deliberate probe,
comparison and retest; it owns the writer, fields, redaction and MapStore
promotion (no XSS-specific event shape). `references/source-acquisition.md`
holds ingress-path coverage, writer discovery, stack-matched parameter
discovery, sanitizer posture and impact amplifiers.

## Evidence, status, and scripts

Keep the source, sink/render context, auth and ownership state, meaningful
transforms, browser result, later-consumer question, cleanup state, and
sanitized Attempts/MapStore pointers. `attempt-recording-policy` owns the
per-probe record; the selected lane owns proof and report shape.

**Coverage.** After mapping a selected route, action, input or consumer, load
`/coverage` (it owns the commands) and register it as `no_assessment`; canary
mapper `plan` output goes through `--xss-canary-sources` with a sanitized,
lane-relative `--source-ref`, not the local scratch path, after you check path
components and scope. Planned inventory isn't a reflection or verified
consumer. An inert response stays in progress until browser/consumer review;
`blocked` needs a real prerequisite and reopen condition; no single payload
closes sibling inputs.

**Status.** `Confirmed` needs browser or equivalent execution evidence for the
controlled payload in the claimed consumer. `Likely` is strong
source-to-executable-context evidence without execution proof; name the blocker.
`Potential` is controllable input and a plausible path; exploitability is
unproven. `Pending-OOB` is a correlated blind probe planted and unresolved: a
correlated fire from the planted executable payload with executing-origin/page
evidence is `Confirmed`; a bare collector hit without that proof is not.
`False positive` means the claimed path is evidenced inert or unreachable in the
tested context; don't stretch that negative to untested consumers.

A stored-value negative covers only that source-to-consumer path in its tested
context, not the writable field or its unexamined consumers. Record the tested
paths, remaining consumer frontier and a concrete retest trigger (such as a
newly seen render view). Missing CSP or Trusted Types alone doesn't make XSS,
and don't leave an executing payload planted to wait for a future consumer.
Ownership, status and cleanup belong to the stored and blind lanes; staff
queues, notifications and broadcasts follow `public-forums` and `blind-xss`.

After a validated XSS finding is captured, load `impact-escalation`, which
routes to `xss-escalation` for victim-action and durable-access ideas before
the final report. It doesn't delay the initial finding or replace the selected
lane's execution and delivery proof.

**Record the run the report needs.** The PoC is the path to the most impact, so
once the strongest effect works, record one full run of it on owned accounts: the
account before and after, or the webhook hit when data has to come back (a token,
PII). A report-only writer can't run it for you, so a finding with only an
`alert` recorded ships an `alert`. Blind payloads keep the `blind-xss` rules.

**Scripts.** Read `scripts/README.md` before reaching for an external tool. It
lists every maintained script, the question each answers and whether it sends
live traffic, plus static prerequisites outside the skill. Repo-root paths
resolve with `bbh --print-command <path>`.

- `bbh skills/xss/scripts/xss_canary_mapper.py`: maps inert canaries from
  selected input artifacts to observed reflections (`--offline`/`plan`/`scan`
  for artifact-only work); sink labels are leads, not browser proof. Reflected
  side only: it **cannot see a `location.hash` flow**.
- `python3 -P skills/xss/scripts/domtaint.py`: hooks DOM sinks over CDP before
  page scripts run, seeds hash, query, `window.name`, storage and `postMessage`,
  and reports canary → sink with a stack. `scan` takes `--program`. Run `domtaint.py selftest` before
  recording any zero. Both match string canaries: a hit is evidence of a flow; a
  miss isn't evidence of none.
- `bbh skills/xss/scripts/niche_xss.py`: one page, every odd source at once,
  offline (see the top of this skill). `ideas` lists what it knows; `try` runs
  your own payload through a lead without touching the target.
- `bbh skills/xss/scripts/enforcer_harness.py`: offline fuzzing of an extracted
  custom check in network-off Chromium; `selftest` first
  (`references/technique-packs/custom-enforcer.md`). Outputs go under
  `<lane-root>/xss/harnesses/<control-id>/runs/<run-id>/`; record the harness in
  `<lane-root>/xss/harnesses/README.md`.
- Dalfox (broad screening) and Dursgo (SPA/route mapping) give triage leads, not
  confirmed XSS. Do not delay investigation of an existing source-to-sink path
  for a broad scan. Load `bounty-tools` when running either;
  `references/tool-assisted-discovery.md` has both plus the BBH
  `agents/xss_framework.py` and `agents/xss_hunter.py` examples.

## Reference routes

- **Value and depth:** `references/xss-value.md`, `references/grind.md`,
  `references/continuation-dimensions.md`.
- **Surface and JS:** `references/source-acquisition.md`,
  `references/deterministic-surface-pass.md`, `references/consumer-reach.md`,
  `references/lifecycle.md`, `references/content-type-coercion.md`,
  `references/research-card-integration.md`, `references/tool-assisted-discovery.md`.
- **Payloads and ideas:** `references/payload-selection.md`,
  `references/payload-engineering.md`, `references/payload-engineering/idea-tree.md`,
  `references/payload-engineering/mechanism-ideation.md`,
  `references/payload-engineering/parser-stage-character-variants.md`,
  `references/payload-engineering/client-interpreters.md`,
  `references/payload-engineering/derived-consumers.md`,
  `references/payload-engineering/defense-edges.md`, and the raw corpus at
  `bbh --print-command prompts/xss-payloads.md`.
- **Defenses and research:** `references/defense-chain.md`,
  `references/technology-research.md`, `references/technique-packs/sanitizer-library.md`,
  `references/technique-packs/custom-enforcer.md`, `references/waf-evasion.md`,
  `references/waf-evasion/technique-questions.md`,
  `references/waf-evasion/vendor-and-mechanism-sources.md`.
