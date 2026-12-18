---
name: xss
description: "Use for any XSS hunt: shared core for value, locations, controls, lanes, proof, status."
---

# XSS shared core

The lanes are the entry points, and each loads this core alongside it:
`reflected-xss` when the marker comes back in the immediate response or rendered
page; `stored-xss` when saved input shows up in a later view, message, email,
export or feed; `dom-xss` when a client-side source (URL, hash, storage,
`postMessage`, router state) reaches a DOM sink or renderer; `blind-xss` when
the likely consumer is a view you can't observe.

Chase context-matched parser and sanitizer differentials inside the inherited
live-testing boundary for impact, ownership, rate, cleanup and human-visible
effects. A blocked payload is evidence about a boundary, not a verdict.

**Pair:** load `injection-testing-policy` now, before the first payload; it owns
the mutation method and decides when a vector counts as closed.

## How to look for XSS

The unit is a chain: a source or write you control, the render or consumer that
shows it, the context that interprets it, and what script there buys. Once a
plausible consumer and context exist, send a basic context-fit executable payload
early and read the actual result; an inert marker locates context, not execution.
A canary may go first to find context, but the executable payload goes on that
same path in the same pass — a canary-only test does not close the surface.

**Value first.** Ask the inverse question: if script ran on this origin, what is
the best outcome? The full ranking and widen-reach levers are in
`references/xss-value.md`; the short version is:

| Tier | Script here can… |
| --- | --- |
| **A** | take over an account or mint lasting access, directly or through a trust edge |
| **B** | act as the victim or read their protected data |
| **C** | nothing directly, but something trusts the origin (CORS, `postMessage`, OAuth redirect, cookie scope, another origin's CSP) — confirm the edge and it moves up |
| **D** | nothing found: sandboxed user content or a static site with no trust edge |

Rank by tier, then execution difficulty (none / bypassable / strict CSP), then
whether the chain clears the program's bar. A weak CSP never ranks a domain by
itself. **Tiers size depth; they never gate a probe.**

**Think in chains, not lone gadgets.** A self-only input or filtered sink is often a gadget until a carrier exists. Self-XSS becomes real with a CSRF or another user's read;
SSRF, open redirect or another primitive may turn a self-XSS into escalation. When the chain needs extra functionality from a trusted third-party origin, use it as a gadget
source under `live-testing-policy`: inspect it, don't hunt the provider, bring the gadget back to the in-scope domain. Record what the gadget needs and gives, the missing link,
and what reopens it. A parameter that only echoes to you is not a campaign, and a bypass with no delivery or no payoff is a gadget, not a campaign. Still, don't call
a warm path closed while its chain has an untried link.

**Dry run before depth:**

- **Delivery:** can someone other than the attacker reach this? View it as a
  second owned account, logged out, and from a plain link that carries none of
  your state. Widen reach where the feature allows: visibility, share links,
  invites, membership, notifications, previews, exports. The full lever list is
  in `references/xss-value.md` and `xss-escalation`.
- **Impact:** would script here reach the payoff? Run the would-be body on the
  same origin as an owned user and name the first link that breaks (re-auth,
  HttpOnly, CSRF token, CORS, wrong origin).
- **Blockers:** check memory, MapStore and Attempts, then re-test live. A
  recorded blocker is a hypothesis, not a closure.

Pass both → `references/grind.md`. Break at a link → hunt that link if your own
access can reach it; otherwise record the gadget with its tried, untried and
blocked links and keep untested XSS discriminators open in the next ranked path.

**Test authenticated.** An owned account is the default auth state when the
feature is available to one (`general-security-testing-policy` →
`references/authenticated-coverage.md`). If the login, session or account is
missing, try the approved recovery path (`account-testing-policy`); if it still
needs Ryushe, send `agent-outreach` (`--kind handoff`) naming the host and what
login is needed, park only that auth-dependent lane, and keep productive offline
harnesses, subagents or sibling lanes moving if any are useful; don't force
busywork while you wait. Never substitute an unauthenticated pass for an
authenticated surface unless the unauthenticated state is the security question.

## Where XSS shows up

Start from these patterns; the lanes own the full checklists and tests.

- **Reflected:** search and query boxes, error/404 text, redirect and prefill
  URLs, path segments and slugs, headers (`Referer`, `User-Agent`,
  `X-Forwarded-*`), OAuth/SSO parameters, JSONP callbacks, bootstrap JSON
  echoed into a script.
- **Stored:** display names and usernames, bios, titles, descriptions, comments,
  messages, filenames and upload metadata, notifications, emails, exports,
  support/moderation/admin/CRM views, shared links, Markdown and rich text.
- **DOM:** `location` (query, hash, path, referrer), storage and cookies,
  `postMessage`/`BroadcastChannel`, router/SPA state, API responses rendered by
  the client, bootstrap data. Sinks: `innerHTML`, `outerHTML`,
  `insertAdjacentHTML`, `document.write`, `eval`/`Function`/string timers, URL
  attributes and `javascript:`/`data:`, `srcdoc`, framework raw-HTML helpers,
  template compilation.
- **Developer mistakes that make a path:** an HTML-text sanitizer whose output
  lands in an attribute, JS string, URL or template; sanitize-then-edit;
  escaping at input instead of at each output; HTML-escaping reused inside JS;
  raw markdown (`html:true`), SVG/MathML/XML reparsing, JSONP, WAF-only
  filtering, uploads served as HTML/SVG, and one view sanitized while email,
  admin or export is not.
- **Trust edges that turn script into impact:** readable tokens or cookies,
  subdomain cookie scope, OAuth redirects, `postMessage`/CORS trust,
  same-origin APIs, upload/export origins. A lower-value origin or another
  class can be the step that carries a gadget up a tier (SSRF → self-XSS,
  self-XSS + CSRF, subdomain → cookie).

## Control first

XSS that survives review usually sits where a control covers one path and not
another. Before spending more payloads on an input, ask:

1. **Use it as intended, from every side.** Set up what the feature needs on
   owned accounts (`account-testing-policy`). Have you looked as author and
   reader, sender and recipient, owner and member? Shared content can render
   differently for the recipient; open it from a second owned account.
2. **Name each control.** What allows, strips or rewrites the value: sanitizer,
   encoder, validator, CSP, WAF or edge rule, framework escaping? What does it
   read: tags, attributes, schemes, characters, the context it assumes? Where
   does it run: client JS, edge, server, a later renderer? Visible code? Read
   the check.
3. **What does it prevent?** Test it live with a context-fit proof payload; if script
   can't execute even without a bypass, record that observed boundary and don't grind it.
4. **What did the developers assume, and what have you?** Only the UI writes
   this field? It only renders as text? Only the author sees it?
5. **Where else does the value go?** In: API vs UI, import or bulk, edit vs
   create, mobile. Out: the recipient's view, email, notifications, staff or
   admin views, export, preview. Same control on each path? (Staff queues,
   notifications and broadcasts follow `public-forums` and the `blind-xss` limits.)
6. **Next test:** something the control doesn't read, or a path where it doesn't
   run. Known techniques are the floor; when none fit, try something new and
   record what works.

Once the boundary on one input is understood, a sanitizer that holds there
sends you to other ways in and other renders, not back to the same input.
Naming the WAF starts the work.

## When something happens mid-hunt

These are the first moves; the named reference or skill owns the depth.

- **A sanitizer or renderer library is named** (DOMPurify, `sanitize-html`,
  `filterXSS(`, `sanitizeHtml(`): pin the version; read every call site and its
  options; follow the return value to its sink — a JS string, inline handler,
  `setAttribute`, `innerHTML`, template or rawtext re-wrap; check post-sanitize
  edits; test the live DOM, not the returned string. When the code is the
  blocker, first check `<lane-root>/xss/harnesses/README.md` (lane root from
  `bounty-storage`; the platform lane like `web`/`api`, not the class) for an
  existing harness, then pull the exact shipped sanitizer and framework and run
  or iterate it offline under `<lane-root>/xss/harnesses/<control-id>/`; update
  that harness's README and the lane index, and link the control card. If
  styles survive while script is blocked → `css-injection`.
  Depth: `references/technique-packs/sanitizer-library.md`.
- **A payload came back escaped, encoded or inert:** name the stage that
  changed it and what it read; confirm the consumer mounted; that render is
  evidence about that renderer, not the surface — test another consumer,
  writer or representation; if bytes arrive as JSON, `text/plain`, an image
  or a download, ask what sets the type. Depth:
  `references/payload-engineering/mechanism-ideation.md`.
- **CSP blocked execution:** get every enforced policy on the final document;
  check direct failures first (`unsafe-inline`, wildcard or scheme, data/blob,
  no `script-src`); use what the policy already trusts (JSONP or upload on an
  allowed host, a gadget, a `strict-dynamic` loader, a reused nonce, an
  allowlisted redirect). Styles may still land → `css-injection`. Depth:
  `csp-bypass`.
- **A block page came back:** find the smallest token that flips it; check
  whether the edge and origin disagree (another host or path, body vs query, a
  header, a client-side source the edge never sees); pick a representation the
  control does not inspect but the consumer still decodes; respect rate limits.
  Depth: `waf-live-policy`, then `waf` and `references/waf-evasion.md`; on
  Cloudflare XSS blocks → `cloudflare-xss`.
- **A payload executed:** capture the initial finding now (FID/evidence, origin,
  URL or steps, browser and version) — script execution alone is a primitive,
  not yet impact. Test delivery as a second owned account, logged out, from a
  plain link; run the impact body on the same origin as an owned account and
  name the first link that breaks; chain toward the strongest safe owned effect.
  Load `impact-escalation` → `xss-escalation` and keep working the impact chain
  without waiting to be prompted; reframe the report when impact lands
  (`impact-reframe`). Notify Ryushe when reportable impact is proven or the
  chain needs a human decision, not for the primitive alone.

## You see → read

| You see | Read |
| --- | --- |
| **Where to dig, and how deep** | |
| Picking which domain or path deserves depth, or about to spend bypass, takeover or reliability effort | [`references/xss-value.md`](references/xss-value.md): tiers, ranking, and the dry run (delivery first, then impact) |
| A tier-A or tier-B domain passed its dry run | [`references/grind.md`](references/grind.md): find every path on the domain and work each to a result |
| About to call a vector `exhausted`, or a defense hit is about to end work on a vector that still has a plausible executable consumer | [`references/continuation-dimensions.md`](references/continuation-dimensions.md): non-payload axes still open, and an exhaustion claim a reader can check |
| **Sources, sinks and consumers** | |
| Need the named inputs and render sites on a live route or the observed stack | [`references/source-acquisition.md`](references/source-acquisition.md); if JS evidence is the chosen lens, `js` for paired source/sink review; `browser-session-policy` for browser-mediated flows. A known strong path doesn't wait for a census. |
| About to run, or just ran, the JS source/sink census | [`references/deterministic-surface-pass.md`](references/deterministic-surface-pass.md): its ten steps run **alongside** the script; the census lists call sites, the pass maps the surface and gates any zero |
| Broad parameter or reflection screening, or an SPA, route-cluster or authenticated mapping question | [`references/tool-assisted-discovery.md`](references/tool-assisted-discovery.md): Dalfox, Dursgo, and the BBH `xss_framework.py`/`xss_hunter.py` harnesses |
| A controlled value persists, transforms, or reaches a later consumer | [`references/lifecycle.md`](references/lifecycle.md) |
| A plausible sink is known but its claimed consumer does not mount, or a vector is about to be parked as gated | [`references/consumer-reach.md`](references/consumer-reach.md): reachability vs defense vs policy stop; `assumption-testing` for a UI or client prerequisite claim |
| Controlled bytes reach a consumer but arrive inert as JSON, text, an image or a download, or a stored object is served with a non-executable type | [`references/content-type-coercion.md`](references/content-type-coercion.md): which component decides the type, and can it be made to decide differently |
| **Payloads and mechanisms** | |
| Need payload seeds for the observed context (reflected, stored, DOM, attribute, JavaScript, URL, parser or filter) | [`references/payload-selection.md`](references/payload-selection.md): retrieval seeds, not a complete payload ceiling |
| Need a raw payload corpus to draw candidates from (a corpus, not a plan) | [`prompts/xss-payloads.md`](../../prompts/xss-payloads.md) |
| A plausible consumer needs a proof payload, mutation or the next family after a non-fire | [`references/payload-engineering.md`](references/payload-engineering.md) |
| A mapped source, sink, surprising transform or research clue suggests another mechanism | [`references/payload-engineering/idea-tree.md`](references/payload-engineering/idea-tree.md): a recall aid, not a ceiling on ideas or a quota; start with the relevant leaves and keep other ideas open, including ones the tree doesn't list |
| Sanitized or escaped output, inert payload matrices, or a second parser leave you short of ideas | [`references/payload-engineering/mechanism-ideation.md`](references/payload-engineering/mechanism-ideation.md): pick a causal branch, not a bigger payload list |
| An encoding, case, Unicode, entity, charset or double-decode difference between layers | [`references/payload-engineering/parser-stage-character-variants.md`](references/payload-engineering/parser-stage-character-variants.md): which real decoder or normalizer runs before the final grammar |
| A client template compiler, custom element, SVG/XML, CSS-to-script, import map, worker, WASM, MIME-sniffed document or developer-only view handles the value | [`references/payload-engineering/client-interpreters.md`](references/payload-engineering/client-interpreters.md): which component actually evaluates it, and how a victim gets there |
| The value arrives through `postMessage`, an event stream, a GraphQL error, AI/Markdown output, a prototype-sensitive object, or a later export | [`references/payload-engineering/derived-consumers.md`](references/payload-engineering/derived-consumers.md): trace field → handler → render sink |
| **Defenses** | |
| A filter, sanitizer, CSP or later transform seems to stop a plausible executable path | [`references/defense-chain.md`](references/defense-chain.md) and *When to investigate a blocker or bypass* below; an enforced CSP → `csp-bypass` |
| CSP nonce or cache, Trusted Types, sanitizer configuration, a WAF-changed representation, or a polymorphic candidate is the acting control | [`references/payload-engineering/defense-edges.md`](references/payload-engineering/defense-edges.md) |
| A sanitizer or HTML/markdown renderer library is named in JS, a bundle, a manifest or a response | [`references/technique-packs/sanitizer-library.md`](references/technique-packs/sanitizer-library.md); check the lane harness index, pin its version before testing it |
| A custom sanitizer, escaper, URL validator or origin check with readable source blocks a path | [`references/technique-packs/custom-enforcer.md`](references/technique-packs/custom-enforcer.md): check the lane harness index first, then build or reuse an offline harness in the approved runner |
| Filtering, normalization, a challenge, or an edge/origin difference | `waf-live-policy` to characterize it; with a plausible consumer and a reproducible differential, `waf` plus [`references/waf-evasion.md`](references/waf-evasion.md) |
| A filtered representation passes; which later parser gives it executable meaning? | [`references/waf-evasion/technique-questions.md`](references/waf-evasion/technique-questions.md) |
| A browser-grammar, WAF XSS rule or sanitizer question needs a primary source | [`references/waf-evasion/vendor-and-mechanism-sources.md`](references/waf-evasion/vendor-and-mechanism-sources.md) |
| Cloudflare shows up while you investigate XSS, with or without a WAF block | `cloudflare-xss` for Cloudflare-specific knowledge and ideas |
| The sanitizer or CSP keeps `<style>` or a `style` attribute while blocking script, or input reaches a `<style>` block | `css-injection`: CSS is its own exfiltration, click-hijack and keylogging class, not a failed XSS |
| **Research, fixtures, and after capture** | |
| The observed renderer, parser, sanitizer, framework or defense may change your next hypothesis | [`references/technology-research.md`](references/technology-research.md) |
| A fingerprint should become a MapStore fact or a ResearchMap query, a card looks worth promoting, or XSS work is splitting across parallel workers | [`references/research-card-integration.md`](references/research-card-integration.md) |
| A controlled source can pick a GTM container ID or load a GTM script | `xss-gtm` for the preconfigured fixture; the selected lane still owns proof |
| A validated XSS finding is captured | `impact-escalation`, which routes to `xss-escalation` |

## Entry and lane selection

Load every lane that fits when paths overlap: a stored value can become DOM XSS,
and a reflected value can turn dangerous only after client-side parsing.

**Start from value.** For a program-level hunt, load `trust-map`, then rank
domains with `references/xss-value.md`: what would script there buy, and can
another user reach it? Tiers size depth; they never gate a probe. Explore a
strong source or sink right away; `live-map` connects browser, proxy and JS
evidence. The XSS lanes own the investigation and the proof.

Read `general-security-testing-policy` and `live-testing-policy` before live
action; a new hunt takes scope and cold start from
`general-security-testing-policy/references/opening-and-knowledge.md`. Observe
the current input and render context with an inert marker, or trace a plausible
consumer from its sink, before querying prior work; once a consumer is plausible,
send a context-fit proof payload on that pass, and pull only memory about it.

**Breadth runs need a consumer.** Looking at the surface first keeps a stale
lead from picking the target, but don't ignore a warm backlog: when unresolved
XSS leads exist, say whether this run adds coverage or drains the backlog.
`leads` owns cross-run reconciliation and `lead-followup`, `hypothesis-ledger`
stale owner work.

When a path needs another source, writer or consumer, load `surface-expansion`
for new surface across JS, parameters, routes, flows and hosts; it's an idea
lens, not a preflight or a reason to leave a warm or hot path.

**Depth.** Once a probe gives signal on an owned surface, load
`hypothesis-live-testing` and stay in its mutate-compare loop while responses
still teach. Send a context-fit proof payload early; after a non-fire, build
each next family from a defense thesis and class thesis (`injection-testing-policy`).
The surface is gated once, not per payload; don't leave a warm vector to record a blocker.

## When to investigate a blocker or bypass

A sanitizer hit, CSP violation, or WAF/filter block on an XSS vector is signal,
not an independent failed XSS attempt. When the value has a
plausible executable consumer, locate the first observed blocker on the actual
source-to-consumer path and keep pressure on that same vector, which includes
other ways in to that consumer and other renders of that value (*Control
first*). Load `references/defense-chain.md` for the layer-by-layer route; the
selected XSS lane still owns browser proof. An easy unprotected sink isn't the
ceiling of coverage, and a blocked string with no plausible consumer isn't
automatically a bypass lead. Before a long bypass campaign, run the dry run
(`references/xss-value.md`): a bypass with no delivery or no payoff is a gadget,
not a campaign.

- Sanitizer behavior: load `references/technology-research.md` and `references/payload-engineering.md`
  to map the transform and pick sanitizer- and parser-matched candidates; a
  named library gets `references/technique-packs/sanitizer-library.md` first for
  its version, config and sink-contract checks.
- CSP behavior: when controlled markup survives under an enforced policy or a
  delivered policy blocks a plausible execution path, load `csp-bypass` for the
  effective policy and trust mechanism, then return to the selected XSS lane for
  end-to-end tracing and browser proof.
- WAF/filter behavior: load `waf-live-policy` to classify the control and bring
  its evidence back to the XSS candidate queue. With a plausible consumer and a
  reproducible differential, load `waf` plus `references/waf-evasion.md` for the
  card → research → candidate → proof loop. A vendor label alone is not a bypass
  plan: what does the rule read, and which paths skip it?
- Changed or later consumer: load `references/lifecycle.md` and branch the
  producer into the new render path. The first inert view isn't a negative for
  every view, and a negative on one tested edge doesn't close sibling feeders,
  consumers or representations.

When different probes meet similar resistance, ask whether the stack, response
differences or prior notes explain the control; if so, take it to
`references/technology-research.md`, otherwise keep probing
non-equivalent, context-matched families. No vendor fingerprint is needed first,
and passing a filter isn't execution. Continue until the defense or parser
boundary is understood or an inherited safety or stop boundary applies;
no fixed bypass count or difficulty order decides when to pivot.

The parent XSS agent owns synthesis, execution choices, and hypothesis closure.

## Investigate the path

Start from a controlled input **or** a plausible sink, trace toward the missing
end, and switch direction when evidence points elsewhere. Ask how another user
could meet the value (the dry run): a missing delivery path sizes depth but
never gates exploring a promising sink. Keep self-only execution and
source-starved sinks as chain leads, with the missing link and what reopens
them.

1. Identify the source or sink, its feeders and consumers, and the render
   context; compare raw response and browser when client code could change it.
2. Use an inert marker or a source/sink trace to separate reflection,
   persistence, DOM flow, a later consumer and a defense transform. If a
   plausible executable context exists, send a context-fit proof payload on that
   pass; query prior state for that path and don't let an old lead pick the target.
3. When a simple proof payload doesn't fire, choose the next distinct,
   context-matched discriminator (`references/payload-engineering.md`;
   `references/technology-research.md` when a fingerprint could change it).
   Before reading a family that didn't fire, separate input rejected, value stored,
   consumer mounted, inert control rendered, candidate rendered and execution
   blocked. If the consumer never mounted, use `references/consumer-reach.md`
   before recording a gated or exhausted path: a hidden UI or client flag is a
   reachability question, so do not infer that a sanitizer held. For a mounted
   consumer, find the first changed representation and derive a different
   mechanism or a falsifying control (`references/payload-engineering/mechanism-ideation.md`).
4. Load `attempt-recording-policy` for each deliberate probe, comparison and
   retest; it owns the writer, fields, redaction and MapStore promotion (no
   XSS-specific event shape).
5. The selected lane owns browser proof, later-consumer checks, cleanup and
   report shape. Keep the residual question and the exact stop boundary.

For route clusters and `/hybrid` or `/hunter-loop` runs, trace source-to-sink
from either end before broad payload sweeps; that doesn't postpone a ladder
against an identified control. An inventory or static sink label is a lead, not
a taint trace or browser proof, and raw HTTP doesn't complete a route when
browser routing, challenge behavior or framework rendering matters.

**JS evidence.** When a JS corpus is the chosen XSS discovery lens, review
**both** named input fields and render sites (`source_sites` and `sink_sites`)
and reconcile parameter artifacts with the selected route or writer. Start from
the stronger end; don't hold up an existing controlled path for a full census,
and probe the real named fields on name-keyed renderers, not random canary
names. A match by name, file or proximity is a review lead until you trace the
value through caller, request, response and transforms. Load `parameter-mining`
when source-attributed candidates would fill a missing route or field. No
inventory is a prerequisite to begin XSS.

The inventory, `bbh agents/js_analyzer.py inventory`, runs through
`js` → `js-pull`; `agents/xss_source_sites.py` and `agents/xss_sink_sites.py`
run inside it and are not separate live scanners, and `source_sites` are named
reads, not a taint trace. Inventory analysis is static, but collection may
download uncached scoped JS URLs and source maps, so apply scope and rate
controls (limits: `docs/xss-sink-inventory.md`). For a browser-mediated or
stateful question, load
`browser-session-policy` and `chromium-test` and check Network, Sources and the
DOM for lazy-loaded JS, real request fields, forms and hidden inputs. If new JS
is needed, load `js` → `js-pull`; for function-level tracing use
`skills/js/references/analysis-lens.md`. The command, outputs and limits are in
`references/source-acquisition.md`, *JS evidence: the inventory and the running
app*.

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
needs evidence for the examined path; a missing owned fixture or an unexplored
consumer isn't exhausted. For the axes still open and how to write an exhaustion
claim a reader can falsify, load `references/continuation-dimensions.md`.

## Missing source and sink census

A confirmed sink with no reachable attacker-controlled source is a routing
question, not an automatic negative:

| Evidence | Next action |
| --- | --- |
| An authorized source exists but needs an owned account, field, object or session | `account-testing-policy`; name the missing artifact and the reopening condition |
| A source exists but the server constrains its value space | `injection-testing-policy` or `waf-live-policy`; characterize the actual server boundary |
| No attacker-controlled source reaches this consumer | Check the writer inventory in `references/source-acquisition.md`, then prove the absent link with a live observation or reproducible artifact; send a permitted live writer test first, and reconsider if evidence changes |

The first two are open work, not `exhausted`, and a client-only regex isn't a
server constraint. Ingress-path coverage, finding writers, stack-matched
parameter discovery, prioritization, sanitizer posture, impact amplifiers and
census refresh are in `references/source-acquisition.md`.

Load `/bb-script-rules` when running a sink census, with
`references/deterministic-surface-pass.md` alongside; same for a source census.
XSS-specific render consumers to check in the observed stack include raw-HTML
helpers, URL navigation, legacy bundles, microfrontends and bootstrap data.
Group common downstream consumers for review but keep distinct input routes and
their defenses separate. Track unexamined paths; a ranked sink list isn't
coverage.

## Evidence and status

Keep the source, sink/render context, auth and ownership state, meaningful
transforms, browser result, later-consumer question, cleanup state, and
sanitized Attempts/MapStore pointers. `attempt-recording-policy` owns the
per-probe record; the selected lane owns proof and report shape.

**Coverage.** After mapping a selected route, action, input or consumer, load
`/coverage` (it owns the commands) and register it as `no_assessment`;
canary-mapper `plan` output goes through `--xss-canary-sources` with a
sanitized, lane-relative `--source-ref`, not the local scratch path, after you
check path components and scope. Planned inventory isn't a reflection or a
verified consumer. Read a bounded `brief --class-name xss` at selection; at
pivot or handoff assess only the exact reviewed path and class with its reviewed
fingerprint and typed `attempt:` and `map:` pointers, then `verify`. An inert
response stays in progress until browser/consumer review; `blocked` needs a real
prerequisite and reopen condition; no single payload closes sibling inputs.
`ledgers/coverage.json` is static file review, not live URL status.

After a validated XSS finding is captured, load `impact-escalation`, which
routes to `xss-escalation` for victim-action and durable-access ideas before the
final report. It doesn't delay the initial finding or replace the lane's
execution and delivery proof.

- `Confirmed`: browser or equivalent execution evidence for the controlled
  payload in the claimed consumer.
- `Likely`: strong source-to-executable-context evidence, no execution proof;
  name the blocker.
- `Potential`: controllable input and a plausible path; exploitability unproven.
- `Pending-OOB`: correlated blind probe planted, callback unresolved. A
  correlated fire from the planted executable payload, with executing origin and
  page evidence, is `Confirmed`; a bare collector hit without that proof is not.
- `False positive`: the claimed path is evidenced inert or unreachable in the
  tested context. Don't stretch that negative to untested consumers.

A stored-value negative, even a well-justified one, covers only that
source-to-consumer path in its tested context, not the writable field or its
unexamined consumers. Record the tested paths, the remaining consumer frontier
and a concrete retest trigger (such as a newly seen render view). Missing CSP or
Trusted Types alone doesn't make XSS, and don't leave an executing payload
planted to wait for a future consumer. Ownership, status and cleanup belong to
the stored and blind lanes.

## Scripts

**Read [`scripts/README.md`](scripts/README.md) before reaching for an external
tool.** It lists every maintained script, the question each answers and whether
it sends live traffic, plus two static prerequisites outside the skill
(`~/Shared/tools/jsbundle.py`, `~/Shared/tools/webcrack_batch.sh`) without which
minified code hides writers. Repo-root paths here resolve with
`bbh --print-command <path>`. Pick up tool detail when its question comes up
rather than preloading every scanner.

- `bbh skills/xss/scripts/xss_canary_mapper.py`: maps inert canaries from
  selected input artifacts to observed reflections (`--offline`/`plan`/`scan`
  for artifact-only work); its sink labels are leads, not browser proof.
  Reflected side only: it **cannot see a `location.hash` flow**, because the
  fragment never reaches the server.
- `python3 -P skills/xss/scripts/domtaint.py`: the DOM side. Hooks sinks over
  CDP before page scripts run, seeds hash, query, `window.name`, storage and
  `postMessage`, and reports canary → sink with a stack. Run
  `domtaint.py selftest` before recording any zero.
- Both match string canaries: a hit is evidence of a flow; a miss isn't evidence
  of none.
- `bbh skills/xss/scripts/enforcer_harness.py`: offline fuzzing of an extracted
  custom check in network-off Chromium; `selftest` first
  (`references/technique-packs/custom-enforcer.md`). Outputs go under
  `<lane-root>/xss/harnesses/<control-id>/runs/<run-id>/`; record the harness
  in `<lane-root>/xss/harnesses/README.md`.
- Dalfox (broad parameter or reflection screening) and Dursgo (SPA,
  route-cluster or authenticated mapping) give triage leads, not confirmed XSS.
  Do not delay investigation of an existing source-to-sink path for a broad
  scan. Load `bounty-tools` when running either;
  `references/tool-assisted-discovery.md` has both plus the BBH
  `agents/xss_framework.py` and `agents/xss_hunter.py` examples.
