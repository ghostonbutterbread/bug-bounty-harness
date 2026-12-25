---
name: dom-xss
description: "Use when XSS depends on browser-side sources and sinks: URL/hash, storage, postMessage, DOM, router."
---

# DOM XSS

Use this lane when the server response alone isn't the whole story: browser-side
code carries the value to the sink, so you need source-to-sink reasoning and
execution proof in the browser.

**Load with:** `xss`. Load it now, before your first payload; it's the shared
core (control questions, value tiers, dry run, blocker routing, pressure states,
status rules, scripts). Also load `live-testing-policy`, `waf-live-policy` for
browser vs raw-client, sanitizer and parser differences, and `chromium-test`
when local browser verification is possible.

## DOM XSS here

**Sources** an attacker may control: `location`, `location.href`,
`location.search`, `location.hash`; `document.URL`, `document.referrer`; router
params and SPA state; `localStorage`, `sessionStorage`; cookies; `postMessage`
event data; `BroadcastChannel`, `MessageChannel`; `URLSearchParams` and custom
query parsers; API responses the frontend renders later.

**Sinks** with the most signal: `innerHTML`, `outerHTML`, `insertAdjacentHTML`;
`document.write`, `document.writeln`; `eval`, `Function`, string timers;
`setAttribute` on URL- or event-sensitive attributes; `srcdoc`; dynamic script
creation; framework raw-HTML helpers; sanitizer trust-bypass helpers.

- React: `dangerouslySetInnerHTML`, raw markdown/HTML renderers, unsafe URL
  props, hydration mismatch paths
- Vue: `v-html`, dynamic template compilation, components forwarding raw HTML
- Angular: `[innerHTML]`, `bypassSecurityTrustHtml`, `bypassSecurityTrustUrl`,
  `bypassSecurityTrustScript`
- jQuery: HTML-producing APIs such as `.html()`, `.append()`, `.after()`,
  `.before()`, `.replaceWith()`, `.wrap*()`, and `parseHTML()`

**Control questions** (`xss` *Control first*, applied here):

- Which client-side code reads the value, and where does it write it? Follow it
  in the running page.
- What is the client-side check, and what does it read: a sanitizer and its
  config, a URL or scheme check, a `postMessage` origin check, framework
  escaping? Does it run before the value is decoded, concatenated or edited on
  its way to the sink?
- Does the same value reach another sink (another component, route or later
  render)? Can another source (hash instead of query, storage, a message, an API
  response) reach this sink without passing the check?

When an origin check trusts another origin—a `postMessage` sender, CORS
allowlist, OAuth redirect, or CSP source—that trusted origin is a permitted
gadget source under `live-testing-policy`: inspect it for the controlled path,
without hunting the provider.

## You see → read

| You see | Read |
| --- | --- |
| A JS corpus to census for sources and sinks, or a canary to trace at runtime | [`deterministic-surface-pass.md`](../xss/references/deterministic-surface-pass.md), run alongside the `js` → `js-pull` inventory; `domtaint.py` in [`scripts/README.md`](../xss/scripts/README.md) |
| A sink in a bundle, but no source you control reaches it | [`source-acquisition.md`](../xss/references/source-acquisition.md); if you don't know which page or click loads the chunk, drive it and capture, or [queue a live need](../live-map/references/dom-surface-capture.md) |
| The sink's view never mounts: flag off, hidden route, not configured | [`consumer-reach.md`](../xss/references/consumer-reach.md); [queue a live need](../live-map/references/dom-surface-capture.md) if you can't drive it now |
| You know the sink's write context and want shapes for it | [`payload-selection.md`](../xss/references/payload-selection.md) and the context table in `reflected-xss` |
| The value goes through decoding or normalization on its way to the sink | [`payload-engineering/parser-stage-character-variants.md`](../xss/references/payload-engineering/parser-stage-character-variants.md) |
| A sanitizer or HTML/markdown renderer library (DOMPurify and the like) is named in JS, a bundle, a manifest or a response | [`technique-packs/sanitizer-library.md`](../xss/references/technique-packs/sanitizer-library.md); pin its version before testing it |
| Sanitizer output gets concatenated, edited, or reparsed before the sink | [`payload-engineering/mechanism-ideation.md`](../xss/references/payload-engineering/mechanism-ideation.md) |
| A template compiler, custom element, SVG/XML, import map, service worker, or WASM handles the value | [`payload-engineering/client-interpreters.md`](../xss/references/payload-engineering/client-interpreters.md) |
| You have half of a chain: a gadget with no way to pollute or clobber it, or the reverse | `bbh skills/xss/scripts/niche_xss.py hunt` on the page: it looks for both halves and joins them |
| A `postMessage` handler, SSE/WebSocket event, or prototype-pollution gadget feeds the sink | [`payload-engineering/derived-consumers.md`](../xss/references/payload-engineering/derived-consumers.md) |
| Trusted Types or a CSP nonce or hash is the acting control | [`payload-engineering/defense-edges.md`](../xss/references/payload-engineering/defense-edges.md); `csp-bypass` for the effective policy |
| A home-grown sanitizer, URL validator, or `postMessage` origin check with readable source | [`technique-packs/custom-enforcer.md`](../xss/references/technique-packs/custom-enforcer.md) |
| A framework, renderer, sanitizer, source or sink fingerprint could change your next check | [`technology-research.md`](../xss/references/technology-research.md); [`research-card-integration.md`](../xss/references/research-card-integration.md) for the MapStore and ResearchMap step |

## Next

**Lane changed?** The marker is already in the raw HTTP response, before any
script runs → `reflected-xss`; the value was saved and comes back on a later
page → `stored-xss`; it renders in a staff or system view you can't see →
`blind-xss`. The shared core stays in `xss`. Once a finding is captured →
`impact-escalation`.

## Research and trace live

Once the source/sink map names a concrete technology or trust boundary, write
that fact to MapStore. If it doesn't give you a next discriminating check, query
ResearchMap with the framework plus the observed renderer, source, sink,
sanitizer or parser clue ("React markdown renderer with a raw-HTML helper", not
"React XSS"). A worker packet gets at most a compact, cited briefing. Cards can
suggest a recognition question and a safe next check, but never prove the target
vulnerable or replace browser verification. Untested new paths go in the
Hypothesis Ledger; reusable external knowledge is promoted only through reviewed
ResearchMap-card promotion.

When static review leaves the path unclear, use the normal UI with an inert
canary and trace it at runtime: DevTools breakpoints on suspected sinks or DOM
mutations, call stacks, and optional tracers (DOM Invader, Untrusted Types) show
the real source, the decodes and sanitizers in between, and the final context.
Instrument before triggering the source again, since SPA navigation, event
handlers and async renders may not run on first load. Tie a hit to the relevant
JS and observed transforms, comparing raw and browser responses when that helps.
A breakpoint hit is reachability evidence, not XSS proof; no hit isn't evidence
of safety when trigger or sink coverage is uncertain. Browser execution proof
stays the confirmation boundary.

## Testing loop

1. Identify the source and sink.
2. Confirm the source controls bytes that reach the sink.
3. Work out whether the browser decodes, normalizes, strips or preserves the
   payload bytes.
4. Build payloads for the browser parser context, not just the HTTP response.
5. Verify execution in a browser or a target-owned checker.
6. Without browser tooling, save enough source/sink evidence for the next
   browser-capable agent and mark it `Likely` or `Potential`.

**Deep runs.** For `/hybrid`, `/hunter-loop`, URL-batch or route-cluster
handoffs, don't stop at "marker reflected" or "framework detected". Produce a
compact source-to-sink map:

- sources: query, hash, router state, storage, `postMessage`, bootstrap data,
  API response, and framework state candidates
- sinks: DOM insertion APIs, raw HTML helpers, URL attributes,
  iframe/srcdoc/embed strings, JSON/XML data islands, and sanitizer trust
  boundaries
- framework evidence: React/Vue/Angular/router/state-library clues, bundle
  names, CSP, and browser vs raw response differences
- payload accounting: one row per deliberate source/sink probe, written with
  `append_attempt(...)` to the resolved canonical Attempts stream
  `<lane>/attempts/_runs/<run-id>/attempts.jsonl`; payload family,
  transformation result, browser result and stop reason stay redacted event
  metadata

Resolve the stream with `resolve_attempts_path(...)`. See what was already tried, across runs, with
`bbh scripts/read_attempts.py --program <program> --lane <lane> --host <host> --class <class>`;
`--run-id <run> --json` gives one run's full records. If the
route is browser-only because of a challenge or client rendering, raw HTTP isn't
enough evidence to close the DOM lane.

## Payload thinking

Take the escape from the context table in `reflected-xss`, but classify at the
sink: the context belongs to what the client writes into, not to the HTTP
response.

DOM payloads often work because two components disagree:

- the server encodes the query, but the fragment stays raw in
  `location.toString()`
- a hidden input stores encoded HTML, but `.value` decodes it before `innerHTML`
- the sanitizer runs before a later string concatenation
- the router decodes once and the component decodes again
- the client blocks characters but the server or checker accepts a direct signed
  URL
- the browser parser recovers malformed markup differently than expected

Mutation is normal for hard labs and real apps. Try fragments, duplicate params,
encoded delimiters, parser recovery, alternate source locations, storage writes,
message bodies, route state and browser-only behavior, when they're scoped and
rate-limited.

## Proof and report

Verify with the `chromium-test` launcher, Playwright when it's already installed
or safely installable in a local temp workspace, or a target-owned checker
endpoint when the lab or app has one. Record it if verification is blocked by
missing Chromium or Playwright, a CAPTCHA, a challenge, rate pressure or scope.

For `postMessage`: confirm allowed origins and target windows, send messages
only to scoped pages, keep secrets out of message bodies, test object shape
confusion, nested fields and prototype-sensitive parsing, and verify the sink
after the message is handled.

Report the source, sink, transformation chain, where the payload came from
(query, hash, storage, message, API response), the browser or tool used,
execution proof or the exact verification blocker, framework and sanitizer
behavior, and the stop reason.

## Scripts

`bbh skills/xss/scripts/niche_xss.py hunt --program <program> --url <url>` is the
one to start with on a JavaScript-heavy page. It records the page once and tries
the odd sources on an offline copy: options nobody set, clobbered globals, message
shapes, server fields, storage, paste. Then it names the sink each one reached and
what's missing. Run it in the background; it can take a few minutes.

`python3 -P skills/xss/scripts/domtaint.py` reports canary → sink with a stack
from a real browser; run its `selftest` before recording any zero
([`scripts/README.md`](../xss/scripts/README.md)). A miss isn't evidence of no
flow.
