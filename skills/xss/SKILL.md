---
name: xss
description: "Use first for any XSS testing; routes to the reflected, stored, DOM, or blind XSS lane."
---

# XSS Router

Classify the observed source or sink and its render consumer, then load the
matching lane as the path becomes clear. Explore context-matched parser and
sanitizer differentials while keeping impact, ownership, rate, cleanup, and
human-visible effects within the inherited live-testing boundary. A blocked
payload is evidence about a boundary, not a verdict on a plausible XSS path.

**Pair:** load `injection-testing-policy` now, before the first payload; it
owns the mutation method and when a vector counts as closed.

## Entry and lane selection

**Start from value.** For a program-level hunt, load `trust-map`, then rank
domains with `references/xss-value.md`: what would script there buy, and can
another user reach it? Tiers size depth; they never gate a probe. Explore a
strong source or sink immediately; `live-map` connects browser, proxy, and JS
evidence. XSS lanes own the vulnerability investigation and proof.

Read `general-security-testing-policy` and `live-testing-policy` before live
action. For a new hunt, use
`general-security-testing-policy/references/opening-and-knowledge.md` for scope and cold-start guidance rather
than repeating that procedure here. Observe the current input and render context
with an inert marker, or trace a plausible consumer from its sink before querying
prior work; then retrieve only memory relevant to that observed surface. A
narrow or already warm vector need not produce a quota of unrelated findings.

**Breadth runs need a consumer.** Surface-first observation keeps a stale lead
from picking the target; it is not a reason to ignore the program's warm
backlog. When warm, unresolved XSS leads exist, decide whether this run adds
coverage or drains the backlog, and say which. `leads` owns cross-run
reconciliation and `lead-followup`; `hypothesis-ledger` owns stale owner work.

When a path needs another source, writer, or consumer, load `surface-expansion`
for ways to find new surface across JS, parameters, routes, flows, and hosts;
it is an idea lens, not a preflight or a reason to leave a warm/hot path.

Load `injection-testing-policy` when an input, parser, sanitizer, or render sink
is plausible. Load `waf-live-policy` when filtering, normalization, challenge,
or an edge/origin difference becomes the next question.

**Depth.** Once any probe produces signal on an owned surface, load
`hypothesis-live-testing` and stay in its mutate-compare-continue loop while
responses still teach. Build each family from a defense thesis and a class
thesis (`injection-testing-policy`). The surface is gated once, not per
payload; do not leave a warm vector to record a blocker.

| Observed path | Lane |
| --- | --- |
| Input lands in the immediate response | `reflected-xss` |
| Stored input reaches a later view, message, email, export, or feed | `stored-xss` |
| Client-side source reaches a DOM sink or renderer | `dom-xss` |
| The likely consumer is an unobservable human/system view | `blind-xss` |

Load all relevant lanes when paths overlap: a stored value may become DOM XSS,
and a reflected value may become dangerous only after client-side parsing.

## Next-question overlays

| Evidence or decision | Load |
| --- | --- |
| Choosing which domain or path deserves depth, or about to spend bypass, takeover, or reliability effort on a path | `references/xss-value.md`: tiers, ranking, and the dry run (delivery first, then impact) |
| A tier-A or tier-B domain passed its dry run | `references/grind.md`: find every path on the domain and work each to a result |
| A custom sanitizer, escaper, URL validator, or origin check with readable source blocks a path | `references/technique-packs/custom-enforcer.md`: offline harness in the approved runner |
| Cloudflare is observed while investigating XSS, with or without a WAF block | `cloudflare-xss` for Cloudflare-specific knowledge and ideas |
| Controlled value persists, transforms, or reaches a later consumer | `references/lifecycle.md` |
| Need to discover named inputs and render sites on a live route or the observed stack | `references/source-acquisition.md`; if JS evidence is the chosen lens, use `js` for paired source/sink review. Use `browser-session-policy` for browser-mediated flows. A known strong path need not wait for a census. |
| A plausible sink/renderer is known but its claimed consumer does not mount, or a vector is about to be parked as gated | `references/consumer-reach.md` to distinguish reachability from defense and policy stops; load `assumption-testing` for a UI/client prerequisite claim |
| Plausible warm/hot vector needs payload selection, mutation, or reduction | `references/payload-engineering.md` |
| Controlled bytes reach a consumer but arrive inert as JSON, text, an image, or a download, or a stored object is served with a non-executable type | `references/content-type-coercion.md`: which component decides the type, and can it be made to decide differently |
| Sanitized/escaped output, inert payload matrices, or a second parser leave an idea-generation question | `references/payload-engineering/mechanism-ideation.md`; select a causal branch rather than a larger payload list |
| A mapped source, sink, surprising transform, or research clue suggests another mechanism | `references/payload-engineering/idea-tree.md`; start with relevant leaves and keep other distinct ideas open, including mechanisms not listed in the tree |
| About to run, or just ran, the JS source/sink census | `references/deterministic-surface-pass.md` — **its ten deterministic steps run alongside the script**; the census lists call sites, that pass maps the surface and gates any zero |
| A sanitizer or HTML/markdown renderer library is named in JS, a bundle, a manifest, or a response | `references/technique-packs/sanitizer-library.md` |
| Observed renderer, parser, sanitizer, framework, or defense may change the next hypothesis | `references/technology-research.md` |
| Filtering, challenge, or edge/origin difference needs characterization | `waf-live-policy` |
| The sanitizer or CSP keeps `<style>` or a `style` attribute while blocking script, or input reaches a `<style>` block | `css-injection`: CSS is its own exfiltration, click-hijack and keylogging class, not a failed XSS |
| A controlled source can select a GTM container ID or load a GTM script | `xss-gtm` for the preconfigured XSS fixture; selected lane still owns proof |

The idea tree is a recall aid, not a ceiling on ideas or a quota. A negative
for one tested edge does not close sibling feeders, consumers, or representations.

### When to investigate a blocker or bypass

A sanitizer hit, CSP violation, or WAF/filter block on an XSS vector is signal,
not an independent failed XSS attempt. When a controllable value has a
plausible executable consumer, locate the first observed blocker on the actual
source-to-consumer path and keep pressure on that same vector. Load
`references/defense-chain.md` for the layer-specific route and chain reasoning;
the selected XSS lane still owns browser proof. An easy unprotected sink is not
the ceiling of XSS coverage, and a blocked string without a plausible consumer
is not automatically a bypass lead. Before an extended bypass campaign, run the
dry run in `references/xss-value.md`: a bypass on a path with no delivery or no
payoff is a gadget, not a campaign.

- Sanitizer behavior: load `references/technology-research.md` and `references/payload-engineering.md` to map the observed transform and choose sanitizer-/parser-matched candidates. When the sanitizer is a named library, load `references/technique-packs/sanitizer-library.md` first for its version, config, and sink-contract checks.
- CSP behavior: when a delivered enforcing policy appears to block a plausible controlled execution path, load `csp-bypass` to resolve the effective policy/browser trust mechanism and derive a mechanism-matched candidate. Then return to the selected XSS lane for end-to-end source-to-consumer tracing and browser proof; use `references/technology-research.md` or `references/payload-engineering.md` for separate stack- or payload-specific questions.
- WAF/filter behavior: load `waf-live-policy` to classify the control, then return its evidence to the XSS candidate queue. Once a plausible consumer and reproducible filter differential exist, load `waf` plus `references/waf-evasion.md` for the adaptive card → research → candidate → proof loop; a vendor label alone is not a bypass plan.
- Changed or later consumer: load `references/lifecycle.md` and branch the original producer into the new render path rather than calling the first inert view a negative for all views.

When distinct probes meet similar resistance, ask whether the observed stack,
response differences, or prior notes explain the control; if so, take that
question to `references/technology-research.md`, otherwise keep probing
non-equivalent, context-matched families. No vendor fingerprint is needed
first, and passing a filter is not execution. Continue until the defense or
parser boundary is understood or an inherited safety or stop boundary applies;
no fixed bypass count or difficulty order decides when to pivot.

The parent XSS agent owns synthesis, execution choices, and hypothesis closure.

## Investigate the path

Start from a controlled input **or** a plausible sink; trace toward the missing
end and switch direction when evidence suggests a better route. Ask how another
user could encounter the value (the dry run in `references/xss-value.md`): a
missing delivery path sizes depth but never gates exploring a promising sink.
Keep self-only execution and source-starved sinks as chain leads with their
missing link and reopening condition.

1. Identify the observed source or sink, its possible feeders and consumers, and
   the render context. Compare raw response and browser behavior when client-side
   processing could change it.
2. Use an inert marker or source/sink trace to distinguish reflection, persistence,
   DOM flow, a later consumer, and a defense transform. Query prior state for
   that concrete path; do not let an old lead choose the target by default.
3. Choose the next distinct context-matched discriminator. Use
   `references/payload-engineering.md` for the payload family and
   `references/technology-research.md` when a fingerprint could change that choice.
   Before interpreting a non-firing family, distinguish input rejected, value
   stored, consumer mounted, inert control rendered, candidate rendered, and
   execution blocked. If the consumer never mounted, use
   `references/consumer-reach.md` before recording a gated or exhausted path;
   a hidden UI or client flag is a reachability question; do not infer that a sanitizer held.
   For a mounted consumer, identify the first changed representation and use
   `skills/xss/references/payload-engineering/mechanism-ideation.md` to derive a
   different mechanism or a falsifying control.
4. Load `attempt-recording-policy` for each deliberate target-directed probe,
   comparison, and retest. It owns the exact canonical writer, fields, redaction,
   and MapStore promotion; do not create an XSS-specific event shape.
5. Use the selected lane for browser proof, later-consumer checks, cleanup, and
   report shape. Preserve the residual question and exact stop boundary.

For a route cluster or `/hybrid`/`/hunter-loop` run, investigate source-to-sink
paths from either end before broad payload sweeps; tracing first does not defer
a ladder against an identified control. An inventory or static sink label is a
lead, not a taint trace or browser proof. Do not mark a route complete from raw
HTTP when browser routing, challenge behavior, or framework rendering matters.

When a JS corpus is the chosen XSS discovery lens, review **both** named input
locations/fields and render sites in that corpus (`source_sites` and
`sink_sites`); reconcile relevant parameter artifacts with the selected route
or writer. Start with the stronger observed end; do not delay an existing
controlled path for a full census. Probe actual named fields on name-keyed
renderers rather than declaring coverage from random canary parameter names. A
source/sink match by name, file, or proximity is a review lead; trace the value
through its caller, request, response, and transforms before claiming an edge.
Load `parameter-mining` when source-attributed candidates would resolve a
missing route/field; load `references/source-acquisition.md` for the paired
inventory's limits and scoped exhaustion judgment. No inventory is a
prerequisite to begin XSS.

When a browser-mediated or stateful question calls for JS evidence, ground the
selected corpus in the **running application**, not just a static URL list:
load `browser-session-policy` and `chromium-test` for an authorized task
browser, exercise relevant UI routes and interactions, and inspect
Network/Sources/DOM (or equivalent observations) for lazy-loaded JS, actual
request fields, forms, hidden inputs, bootstrap state, and render consumers.
Keep each script and input tied to the page/flow that exposed it. If new JS is
needed, load `js` → `js-pull` to reuse or inventory scoped browser-observed
scripts and source maps; for function-level tracing, use the `/js` analysis lens
at `skills/js/references/analysis-lens.md` (BBH repository root) and return to
the XSS question. The static `--page` fetch alone does not execute client navigation
or capture lazy chunks. Match observed stack-specific request builders and
rendering APIs through `dom-xss` or `references/source-acquisition.md` as needed.

**Pressure state:** `cold` means a context-appropriate discovery pass has not
established a plausible XSS path; `warm` means controlled input reflects,
persists, reaches a relevant DOM/renderer, or meets a transform with a plausible
executable consumer; `hot` means controlled bytes influence a dangerous
context or executable consumer; `pending` means a correlated blind probe awaits
its external consumer; `exhausted` means representative families and the
relevant parser/consumer boundary are understood. A filter hit alone, without a
plausible path, is not automatically `warm`. Pressure says whether a path is
exploitable; the tier in `references/xss-value.md` says what it is worth and how
much depth it earns.

Pivot from `cold` only after a context-appropriate discovery pass fails to
establish a plausible path—not after one inert probe. A `pending` lane remains
open while the callback is unresolved; pursue other hypotheses without retiring
it. Keep pressure on `warm`/`hot` vectors with non-equivalent families until the
boundary is understood, another consumer branches, or inherited safety/stop
rules apply. `exhausted` requires evidence for the path examined; do not call a
missing owned fixture or unexplored consumer exhausted. For the non-payload axes
a vector can still be varied along, and for recording an exhaustion claim a
reader can falsify, load `references/continuation-dimensions.md`.

## Missing source and sink census

A confirmed sink without a reachable attacker-controlled source is a routing
question, not an automatic negative. Classify the blocker:

| Evidence | Next action |
| --- | --- |
| An authorized source exists but needs an owned account, field, object, or session | `account-testing-policy`; name the missing artifact and reopening condition. |
| A source exists but the server constrains its value space | `injection-testing-policy` or `waf-live-policy`; characterize the actual server boundary. |
| No attacker-controlled source reaches this consumer | Before recording the negative, check the writer inventory in `references/source-acquisition.md`; state which link cannot exist. Reconsider if source or consumer evidence changes. |

The first two are open work, not `exhausted`. Do not call a client-only regex a
server constraint. For sink-group and distinct ingress-path coverage, finding
writers, stack-matched parameter discovery, prioritization, sanitizer posture,
impact amplifiers, or census refresh decisions, load
`references/source-acquisition.md` when those questions arise.

Load `/bb-script-rules` when running a sink census, and
`references/deterministic-surface-pass.md` with it; same for a source census.
XSS-specific render
consumers to inspect in the observed stack include raw-HTML helpers, URL
navigation, legacy bundles, microfrontends, and bootstrap data. Group common
downstream consumers for review, but keep distinct input routes and their
defenses separate. Track unexamined paths instead of treating the ranked sink
list as coverage.

## Discovery tools, when they answer the next question

For broad parameter/reflection screening, consider Dalfox. For an SPA, route
cluster, or authenticated mapping question, consider Dursgo. Both yield triage
leads, not confirmed XSS. Do not delay investigation of an existing source-to-sink path
for a broad scan. See `references/tool-assisted-discovery.md` and load
`bounty-tools` when running either tool; the former also has the BBH
`agents/xss_framework.py` and `agents/xss_hunter.py` command examples.

**Before reaching for an external tool, read
[`scripts/README.md`](scripts/README.md)** — its Index table lists every maintained script,
the one question each answers, and whether it sends live traffic.

For deterministic canary mapping use `skills/xss/scripts/xss_canary_mapper.py`;
use `--offline`/`plan`/`scan` for artifact-only work. That is the **reflected** side: it
scans responses, so it **cannot observe a `location.hash` flow at all**, because a fragment
is never sent to the server. For the **DOM** side use
`skills/xss/scripts/domtaint.py`, which hooks sinks in a real browser before any page
script runs and reports each sink call carrying the canary, with a stack trace. Run
`domtaint.py selftest` before recording any zero. Both are string-canary matchers: a hit is
evidence of a flow, a miss is not evidence of no flow. For paired named-read
and sink-site seeds, load `js` → `js-pull` and run
`bbh agents/js_analyzer.py inventory <program> --input <scoped-js-url-list> --target-host <in-scope-host>`.
Its `agents/xss_source_sites.py` and `agents/xss_sink_sites.py` modules run
inside that inventory; they are not separate live scanners. Inventory analysis
is static, but collection may download uncached scoped JS URLs and source maps;
apply scope and rate controls. Inspect `source_sites` alongside `sink_sites` in
`metadata.jsonl`, `source_map_modules.jsonl`, and review packets; both are
**uncapped since 2026-12-09**, still non-exhaustive seeds, not a taint trace. Read
`source_sink_join` and `manifest.json`'s `top_source_sink_artifacts` to pick what to
open first; it ranks only what the source vocabulary sees, so sinks with
`source_sites: 0` are unmeasured. `source_sites` are named reads,
not all accepted request fields; keep outbound field vocabulary and browser
requests separate. See `docs/xss-sink-inventory.md` for sink categories and
limits. Select tool detail only when its question arises rather than preloading
every scanner.

For context-specific payload seeds, use
`skills/xss/references/payload-selection.md`; it is not a complete payload
ceiling.

## Evidence and status

Keep the source, sink/render context, auth/ownership state, meaningful
transforms, browser result, later-consumer question, cleanup state, and
sanitized Attempts/MapStore pointers. `attempt-recording-policy` owns the
per-probe record; the selected XSS lane owns its proof and report shape.
After mapping a selected route/action/input/consumer, load `/coverage` and
register that path as `no_assessment` via `agents/coverage.py discover`. For an XSS
canary mapper `plan`, use `--xss-canary-sources <plan-dir>/sources.jsonl` with
`--source-ref recon/xss/<mapper-run>/sources.jsonl`: a sanitized, lane-relative
artifact reference, **not** the local absolute scratch path. Inspect path
components and scope before import. Planned inventory is not a reflection or a
verified consumer. At selection read a bounded `brief --class-name xss`; at
pivot/handoff assess only the exact reviewed path/class with its reviewed
fingerprint, typed `attempt:<run>:<id>` and `map:<maps-relative-path>` pointers,
then `verify`. An inert response remains in progress for browser/consumer
review. `blocked` needs a real prerequisite and reopen condition; no one
payload closes sibling inputs. `ledgers/coverage.json` is static file/snapshot
review, never live URL status.
After a validated XSS finding is captured, load `impact-escalation`, which
explicitly routes to `xss-escalation` for victim-action and durable-access ideas
before final report preparation. This does not delay the initial finding or
replace the XSS lane's execution and delivery proof.

- `Confirmed`: browser or equivalent execution evidence for the controlled
  payload in the claimed consumer.
- `Likely`: strong source-to-executable-context evidence but execution proof is
  unavailable; name the blocker.
- `Potential`: controllable input and a plausible path, but exploitability is
  unproven.
- `Pending-OOB`: correlated blind probe planted, callback unresolved. A
  correlated fire from the planted executable payload with executing origin
  and page evidence is `Confirmed`; a bare collector hit without that proof
  is not.
- `False positive`: the claimed path is evidenced inert or unreachable in the
  tested context. Do not extend that negative to untested consumers.

For a stored value, even when representative probes and the parser/consumer
boundary justify closing a tested path as inert, that negative applies only to
that source-to-consumer path in its tested context—not the writable field or
its unexamined consumers. Record the tested paths, remaining consumer frontier,
and a concrete retest trigger (such as a newly observed render view).
Absence of CSP or Trusted Types alone does not establish XSS; do not leave an
executing payload planted merely to monitor for a future consumer. Follow the
selected stored or blind lane's ownership, status, and cleanup rules.

## Scripts map

- [`scripts/README.md`](scripts/README.md) — **the index: start here.** Lists every
  maintained script, the question each answers, and which send live traffic. Also records
  the two static prerequisites that live outside the skill
  (`~/Shared/tools/jsbundle.py`, `~/Shared/tools/webcrack_batch.sh`) and why skipping them
  hides writers: seven assignment-form needles are invisible in minified code
  (`.src =` 0->366, `.innerHTML =` 0->24, `= Function(` 0->6 on one measured corpus).
- `bbh skills/xss/scripts/xss_canary_mapper.py` — map inert canaries from selected input
  artifacts to observed reflections; its sink classifications are non-exhaustive leads, not
  browser proof. Reflected side only; blind to fragment-borne flows.
- `python3 -P skills/xss/scripts/domtaint.py` — DOM side. Hooks sinks via CDP before page
  scripts, seeds hash/query/`window.name`/storage/`postMessage`, reports canary->sink with
  a stack. `selftest` first; it requires 7 flows, requires a decoy not be attributed, and
  includes a deliberately hashed canary to demonstrate the blind spot.
- `bbh skills/xss/scripts/enforcer_harness.py` — offline: fuzz an extracted custom check in
  network-off Chromium; `selftest` first (`references/technique-packs/custom-enforcer.md`).
- [`references/deterministic-surface-pass.md`](references/deterministic-surface-pass.md) —
  ten deterministic steps run **alongside** the census; its definition-of-done gates a zero.
- `bbh agents/js_analyzer.py inventory` — use through `/js` for a static JS and
  source-map named-source and sink census (`agents/xss_source_sites.py` and
  `agents/xss_sink_sites.py`). The inventory supplies review leads, not verified
  source-to-sink paths; see `docs/xss-sink-inventory.md` for coverage limits.
