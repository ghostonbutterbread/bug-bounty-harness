# XSS Mechanism Ideation at Parser and Sanitizer Boundaries

Read this when sanitized or escaped output, an inert payload matrix, a URL check, or a second parser leaves you unsure which mechanism to try next.

**Contents:**
- Mechanism exploration worksheet
- Branch on the observed boundary
- Terms that must not be conflated
- Walkthrough (hypothetical, not a target result)
- Research and provenance

Use it once you've observed a concrete source, render context, transform, or
plausible sink. It's a **reasoning aid**, not a payload menu or a new proof
standard; `xss` and its selected lane keep scope, browser proof, ownership, and
closure. Representation specifics are in `parser-stage-character-variants.md`;
for an observed library or configuration, see
`references/technology-research.md` and ResearchMap.

## Mechanism exploration worksheet

Write this in a few lines, not a new ledger:

```text
Controlled source(s) / ownership:
First observed blocker and exact input/output:
What the blocker reads (raw/decoded, which field), and where else the value goes:
Final consumer / grammar / delivered CSP:
Intervening stages: decode → validate → sanitize → concatenate → serialize → reparse
Which stages were observed vs inferred; does the consumer actually mount?
Surviving primitives and unavailable primitives:
Candidate mechanisms and alternatives; observations that might distinguish them:
```

Work **backward** from the browser-interpreted consumer. Before reading a
non-firing candidate as a sanitizer negative, establish the positive
reachability chain: source accepted → value stored or reflected → relevant
consumer mounts → inert marker appears there. Sink-first reasoning can go ahead
while you're still finding a source; label the missing link instead of
inventing its execution. Then compare the candidate representation before and
after the *acting* layer, the resulting DOM or navigation, and browser execution
under delivered CSP. A missing consumer or owned fixture is not a sanitizer
negative. A blocked input is not a browser negative. When there's no feasible
final interpreter or attacker-controlled source, record the missing edge
instead of manufacturing variants.

## Branch on the observed boundary

| Signal | Mechanism question and minimal distinction | Falsifier or next branch |
| --- | --- | --- |
| HTML sanitizer removes hazardous elements/attributes | Does the **same sanitized markup**, without application edits or concatenation, change its DOM structure when serialized and reparsed by the actual consumer? Compare the sanitizer's output tree, serialized string, reparsed tree, and a safe one-pass control. Inspect parser namespace, raw-text/comment context and exact sanitizer config. | Same safe tree after all real parses, or no reparse in this consumer → do **not** call it mXSS. If application code changes the output, take the separate composition branch below. |
| Separate fields or sanitized output are modified after checks | Are controlled values joined, wrapped, or rewritten **after** validation/sanitization and then interpreted as HTML, URL, template, or code? Compare isolated A/B controls, the actual modified result, and safe text-only assembly or sanitize-after-joining. | Composition happens before an appropriate final check, or output uses `textContent` → no demonstrated post-check composition bypass. A WAF seeing separate request fields is not proof the browser assembles them. |
| URL attribute keeps a web link but rejects `javascript:` | Identify the exact writer, validator and parser at each stage. Compare inert schemes/whitespace, protocol-relative and URL-component controls against the final browser-resolved `href`/navigation on the *same* route. Explore a different writer or downstream URL construction only if observed. | Backend rejects the variant before storage, or browser resolves it to a benign URL; a timeout/no popup is not click/execution proof. A percent-encoded scheme isn't magic: name the decoder that runs **after** validation. |
| HTML is escaped in one view | Is that escaping specific to one serializer/consumer? Trace the same controlled value to a separately observed preview, notification, export, or client renderer, and classify its context afresh. | Same escaped text in the only reachable owned view → record the exact negative, not a general XSS clearance. |
| Trusted Types or CSP blocks execution | Which precise sink/policy created TrustedHTML, and what does the *delivered* CSP permit? Look for a caller-controlled argument to an existing trusted policy or an actually allowed execution route. | No attacker control over the trusted caller/output, or enforced CSP blocks the claimed path. Never infer a bypass from a Report-Only violation, a permissive default policy, or raw markup alone. |
| Sanitized markup can influence DOM structure | Does allowed `id`/`name`, form, or other structural markup collide with an **observed** global/property lookup, or select a URL/config that a trusted script later consumes? Compare a named versus renamed control and the actual JavaScript call site. | No attacker-controlled markup at that lookup, or typed/config access prevents the collision. DOM clobbering is not the same as executing markup. |
| Asynchronous or derived content appears | Track provenance through Markdown/AI output, GraphQL error, `postMessage`, SSE or WebSocket event to the exact render function. Compare the event body and a safe `textContent` renderer with any HTML insertion. | Merely reaching an API, stream, or model is not XSS; no controlled event-to-sink path means a source or consumer is missing. Prompt injection and WebSocket auth bugs are separate classes. |

These are **questions**, not instructions to run every family or a limit on
other explanations. If a configuration or source trace disproves a presumed
reparse stage, retire that *tested link* and keep the observation and sibling
ideas; don't answer with just a bigger mXSS list. At an unexplained boundary,
keep materially distinct mechanisms open and use a comparison when it clarifies
the active causal claim; this is not a control prerequisite or idea quota. After
an inert matrix, consider a new stage, writer, consumer, or a genuinely
different mechanism, not only syntax permutations of the same failed stage.
When the value changes consumers see `references/lifecycle.md`, and when the
first blocker is at the edge use `waf-live-policy`. Don't probe non-owned
staff/public consumers just to complete a chain.

## Terms that must not be conflated

**Mutation XSS (mXSS):** the **same sanitized markup**, without application
rewrites or joins, gets a different and unsafe structure when the browser
serializes and reparses it. Show both trees and the actual parser transition;
two stripped tags or an application concatenating sanitized pieces is not mXSS.
HTML namespaces and comment or raw-text boundaries can matter, but a known
historical vector is not evidence that a current sanitizer version is
vulnerable.

**Post-check composition / fragmentation:** independently controlled parts or
sanitized output are joined, wrapped, or rewritten by application code *after*
a check, then interpreted in a different context. This can be an application
design error without any browser parser mutation. Show what code changes the
string, when it runs relative to the security check, and which final grammar
parses the result.

**Double decode / entity / Unicode:** a representation changes only if an
actual stage decodes or normalizes it before the interpreter. An HTML character
reference in text doesn't retroactively become HTML syntax without a later
reparse; fullwidth punctuation isn't an HTML delimiter without a separate
normalization.

**Sanitizer output vs safe use:** a sanitizer may correctly clean its input for
one HTML insertion yet be followed by application code that modifies or
reinterprets the output. That's a composition failure, not automatically a
library vulnerability. Pin library version, options, parser, and browser when a
library-specific claim is relevant.

## Walkthrough (hypothetical, not a target result)

Suppose fields `prefix` and `suffix` are accepted individually, then the UI
builds `preview.innerHTML = clean(prefix) + clean(suffix)`. First confirm both
markers appear in that exact preview, and record each `clean(...)` output.
Compare (1) A alone, (2) B alone, (3) the joined value, and (4) the same joined
value assigned via `textContent` or sanitized *after* joining. If the pieces
are individually inert but the joined markup creates an executable consumer,
**post-sanitization composition** is the mechanism. If no join happens, the
preview is gated, or the final tree stays inert, don't label it a bypass. This
is fragmentation; mXSS would instead need a demonstrated tree mutation across
parser stages. A local fixture can teach that contrast but never proves an
unrelated app is affected.

## Research and provenance

The Advanced-XSS collection inspired these prompts, not a universal payload
catalog. Cross-check concrete claims against the implementation or a primary
browser/sanitizer research source. For a matching app fingerprint, query
bounded ResearchMap with `library/config + exact transition + sink` and review
the card's prerequisites and status before adapting it. Keep portable cards in
ResearchMap, target facts in MapStore, untested run hypotheses in the
Hypothesis Ledger, and exact controlled probes in canonical Attempts. A card's
local reproduction is not target proof.

Sources for the narrow parser/composition principles:
- For a named sanitizer library, `references/technique-packs/sanitizer-library.md`
  has the detection keywords, the config/sink/post-edit order, and the
  upstream attack-class catalogue.
- DOMPurify README, “Is there any foot-gun potential?” (post-sanitize
  modification): https://github.com/cure53/DOMPurify
- Gareth Heyes, “Bypassing DOMPurify again with mutation XSS” (historical,
  browser-/version-specific example; the Chrome bypass vector was patched in
  DOMPurify 2.1, while the article describes later Firefox observations):
  https://portswigger.net/research/bypassing-dompurify-again-with-mutation-xss
- WHATWG HTML parsing and character-reference rules:
  https://html.spec.whatwg.org/multipage/parsing.html
- WHATWG URL parsing and input preprocessing:
  https://url.spec.whatwg.org/
- User-submitted inspiration, Advanced-XSS README, reviewed for mechanisms and
  not copied as tested payloads: https://github.com/Karthikdude/Advanced-XSS
