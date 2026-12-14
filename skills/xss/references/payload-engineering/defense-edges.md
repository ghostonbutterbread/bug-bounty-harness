# Defense Edges and Representation Ideas

Read this when CSP nonces or caching, Trusted Types, a sanitizer configuration, a WAF-changed representation, or a polymorphic candidate is the control acting on your path.

Open it only once an observed control (or a concrete stack/browser signal)
changes the candidate queue. It's a question map, not a WAF-bypass recipe.
`waf-live-policy`, `waf`, and `references/waf-evasion.md` own filter
classification and controlled probing; `references/technology-research.md` owns
version-specific research; the selected XSS lane owns browser proof. Keep
source-reported claims apart from a target's delivered policies.

For each row, start from the control: what it reads, what it actually
prevents on this path, and whether the same value reaches a sink by a route the
control doesn't cover.

| Observed edge | Evidence and controlled discriminator | What would falsify or reroute it |
| --- | --- | --- |
| **Sanitizer / browser parser disagreement** | Compare exact library/version/config, sanitized DOM or string, serialization, later parser, and final DOM. `mechanism-ideation.md` separates mXSS from application rewrites. For the native Sanitizer API or a framework trust helper, identify which mode/options and sink actually run, and research only that implementation. | No reparse, no controlled input, or no change to the same sanitized markup → not mXSS. Post-sanitize app modification is composition, not a library bypass. Historical DOMPurify vectors aren't evidence of a flaw in the current version. |
| **Trusted Types policy and caller** | Inspect the enforced `require-trusted-types-for` directive, the policy definition, caller-controlled input, and the exact `TrustedHTML`/script URL output. Compare controlled versus fixed caller input at the same sink. | A permissive policy can make unsafe use possible, but its existence isn't an exploit. No controllable policy call, or a blocked sink with no allowed alternative, closes that path; a Report-Only header is not enforcement. |
| **CSP nonces, hashes, allowlisted callers and cache** | Record the *delivered* policy, the actual executing script element, nonce/hash lifetime, trusted script loader, and attacker-controlled selector/argument. For a cache-related hypothesis, compare a safely owned response's nonce/policy and cache key across repeat requests, without trying to harvest another user's secret. | A CSS selector seeing `script[nonce]` is **not** assumed to expose nonce bytes. The HTML nonce attribute-emptying step only applies under a **header-delivered CSP** when the element becomes browsing-context connected; check the actual policy/browser state instead of assuming the step runs under a meta-only policy, or that its absence proves exploitability. A stale/static nonce claim needs proof of reuse plus an executable injection point; a CSP violation, CSS URL request, or source HTML alone is not XSS. Research (`references/technology-research.md`) only for a matching implementation. |
| **WAF / app filter with changed representation** | Keep the same owned route and final consumer. Compare one differing input representation against the edge decision, origin value, final DOM, and browser result; use the four-gate proof in `references/waf-evasion.md`. | A 200 response, string reflection, or vendor label proves neither browser execution nor victim reachability. No plausible executable consumer → keep a filter observation, not an XSS bypass. |
| **Encoding, Unicode, charset and mixed grammars** | See `parser-stage-character-variants.md`; name the exact decoder, normalizer, browser parser, or charset that changes meaning. Compare raw vs transformed bytes at that stage and a text-only control. | Percent-encoded syntax, fullwidth punctuation, nested entities, or a polyglot string are inert without the matching real stage. A generative/polymorphic payload is a *candidate generator*, not automatically a distinct mechanism. |
| **CSS-only influence or style exfiltration** | If controlled CSS is later read as a JS/URL/template input, branch to `client-interpreters.md`. If only network requests leak data or styles shift the UI, classify that impact separately under scope. | A stylesheet request is not script execution; no CSS-to-executable-consumer edge means no XSS finding. Nonce extraction via CSS alone depends heavily on configuration and browser. |

When a version-specific source suggests a technique, return a compact research
packet: observed fingerprint, source claim, prerequisites, candidate mechanisms,
and observations that could tell them apart. No single comparison is an
admission gate or idea quota; use contrasts when they help you read a specific
probe. Don't clone upstream snippets or run a payload matrix in place of
finding the acting control. `mechanism-ideation.md` and the selected lane keep
the positive-reachability and proof requirements.

**Sources:** pinned Advanced-XSS README commit
`7d529fe86fe8bdef73b393db9274e427cf637182` (inspiration; examples not
validated); WHATWG nonce hiding
https://html.spec.whatwg.org/multipage/urls-and-fetching.html#nonce-attributes;
W3C Content Security Policy Level 3 https://www.w3.org/TR/CSP3/;
Trusted Types https://www.w3.org/TR/trusted-types/;
DOMPurify README https://github.com/cure53/DOMPurify. For a named sanitizer
library, `references/technique-packs/sanitizer-library.md` has its attack
classes, per-class fix versions, and the sink-contract check.
