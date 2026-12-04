---
name: dom-xss
description: "Use when XSS depends on browser-side sources and sinks: URL/hash, storage, postMessage, DOM, router."
---

# DOM XSS

Use this lane when the server response alone is not the whole story. DOM XSS
requires browser-side source-to-sink reasoning and execution proof.

## Load First

- `xss`
- `live-testing-policy`
- `waf-live-policy` for browser/raw-client, sanitizer, and parser differences
- `chromium-test` when local browser verification is possible
- `skills/xss/references/payload-selection.md`
- `skills/xss/references/technique-packs/sanitizer-library.md` when a sanitizer
  or HTML/markdown renderer library is named in JS, a bundle, a manifest, or a
  response -- pin its version before testing it (resolve with `bbh --print-command`)
- `skills/xss/references/research-card-integration.md` when a framework,
  renderer, sanitizer, source, or sink fingerprint needs a next discriminating
  check

## Source Map

Look for attacker-controlled sources:

- `location`, `location.href`, `location.search`, `location.hash`
- `document.URL`, `document.referrer`
- router params and SPA state
- `localStorage`, `sessionStorage`
- cookies
- `postMessage` event data
- `BroadcastChannel`, `MessageChannel`
- URLSearchParams and custom query parsers
- API responses later rendered by the frontend

## Sink Map

High-signal sinks:

- `innerHTML`, `outerHTML`
- `insertAdjacentHTML`
- `document.write`, `document.writeln`
- `eval`, `Function`, string timers
- `setAttribute` on URL/event-sensitive attributes
- `srcdoc`
- dynamic script creation
- framework raw HTML helpers
- sanitizer trust-bypass helpers

Framework-specific review:

- React: `dangerouslySetInnerHTML`, raw markdown/HTML renderers, unsafe URL
  props, hydration mismatch paths
- Vue: `v-html`, dynamic template compilation, custom components forwarding raw
  HTML
- Angular: `[innerHTML]`, `bypassSecurityTrustHtml`,
  `bypassSecurityTrustUrl`, `bypassSecurityTrustScript`
- jQuery: HTML-producing APIs such as `.html()`, `.append()`, `.after()`,
  `.before()`, `.replaceWith()`, `.wrap*()`, and `parseHTML()`

## Technology-Guided Research

After the source/sink map identifies a concrete technology or trust boundary,
write that observed target fact to MapStore. If it does not already yield a next
discriminating check, query ResearchMap using the framework plus the observed
renderer, source, sink, sanitizer, or parser clue. For example, a React
markdown renderer with a raw-HTML helper is a valid narrow query; "React XSS"
is not.

Use at most a compact, cited briefing in a worker packet. Research cards can
suggest a recognition question and a safe next check, but never prove the target
is vulnerable or replace browser source-to-sink verification. Keep any newly
noticed but untested path in the Hypothesis Ledger; promote reusable external
knowledge only through reviewed ResearchMap-card promotion.

## Live Source-to-Sink Analysis

When static JS review leaves a controlled value's path unclear, exercise the
normal UI with an inert canary and trace it at runtime. DevTools breakpoints on
suspected sinks or DOM mutations, call stacks, and optional sink tracers (such
as DOM Invader or Untrusted Types) can reveal the actual source, intermediate
decodes/sanitizers, and final browser context. Instrument before triggering the
source again; SPA navigation, event handlers, and asynchronous renders may not
run on initial load. Correlate a runtime hit with the relevant JS and observed
transformations; compare raw and browser responses when that distinction helps.
A breakpoint hit is reachability evidence, not XSS proof; absence of a hit is
not evidence of safety when the trigger or sink coverage is uncertain. Preserve
browser execution proof as the confirmation boundary.

## Testing Loop

1. Identify the source and sink.
2. Confirm the source controls bytes reaching the sink.
3. Determine whether the browser decodes, normalizes, strips, or preserves
   payload bytes.
4. Build payloads for the browser parser context, not just the HTTP response.
5. Verify execution in a browser or target-owned checker.
6. If browser tooling is unavailable, save enough source/sink evidence for the
   next browser-capable agent and mark as `Likely` or `Potential`.

## Deep-Run Requirements

For `/hybrid`, `/hunter-loop`, URL-batch, or route-cluster handoffs, do not stop
at "marker reflected" or "framework detected." Produce a compact source-to-sink
map:

- source inventory: query, hash, router state, storage, `postMessage`,
  bootstrap data, API response, and framework state candidates
- sink inventory: DOM insertion APIs, raw HTML helpers, URL attributes,
  iframe/srcdoc/embed strings, JSON/XML data islands, and sanitizer trust
  boundaries
- framework evidence: React/Vue/Angular/router/state-library clues, bundle
  names, CSP, and browser-vs-raw response differences
- payload accounting: one row per deliberate source/sink probe in the resolved
  canonical Attempts stream, `<lane>/attempts/_runs/<run-id>/attempts.jsonl`,
  written with `append_attempt(...)`; payload family, transformation result,
  browser result, and stop reason remain redacted event metadata

Resolve the stream with `resolve_attempts_path(...)`. For bounded discovery
across runs use `read_attempt_bucket(program, where=..., limit=...)`; use
`read_attempts(exact_path, ...)` only for forensic review of a known run.

If the route is browser-only due to challenge or client rendering, raw HTTP is
not sufficient evidence to close the DOM lane.

## DOM-Specific Payload Thinking

Take the escape required for the final write context from the table in
`reflected-xss`; what is specific here is that the context belongs to the sink
the client writes into, not to the HTTP response, so classify at the sink.

DOM payloads often succeed because two components disagree:

- server encodes query, but fragment remains raw in `location.toString()`
- hidden input stores encoded HTML, but `.value` decodes before `innerHTML`
- sanitizer runs before later string concatenation
- router decodes once and component decodes again
- client blocks characters but server/checker accepts a direct signed URL
- browser parser recovers malformed markup differently than expected

For hard labs and real apps, mutation is normal. Try fragments, duplicate
params, encoded delimiters, parser recovery, alternate source locations,
storage writes, message bodies, route state, and browser-only behavior when
they are scoped and rate-limited.

## Browser Verification

Prefer:

- `chromium-test` launcher
- Playwright when already installed or safely installable in a local temp
  workspace
- target-owned checker endpoint when the lab/application provides one

Record if browser verification is blocked by missing Chromium, missing
Playwright, CAPTCHA, challenge, rate pressure, or scope.

## postMessage Checks

For `postMessage`:

- confirm allowed origins and target windows
- send messages only to scoped pages
- avoid secrets in message bodies
- test object shape confusion, nested fields, and prototype-sensitive parsing
- verify the sink after message handling

## Report

Include:

- source
- sink
- transformation chain
- payload source location: query, hash, storage, message, API response
- browser/tool used
- execution proof or exact verification blocker
- framework/sanitizer behavior
- stop reason
