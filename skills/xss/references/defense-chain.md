# Defense-chain continuation for a plausible XSS path

Read this when controlled input has a plausible executable consumer and a filter, sanitizer, CSP, or later transform seems to stop execution.

This continues the same source-to-consumer hypothesis. It isn't a new bug
class, and it doesn't mean you have to try bypasses on every blocked string.
The selected reflected/stored/DOM/blind lane still owns proof.

## Find the first blocker you actually observed

Follow the value through its real delivery path: request or DOM source → edge or
application validation → stored representation → server or client rendering
and sanitizing → final DOM or other consumer → delivered CSP and browser
execution. Compare a control that survives with the candidate that got blocked
or rewritten. Write down what you saw at each stage and which stages are still
unknown.

Don't infer an edge rule from a 403, a sanitizer from a missing reflection, or
CSP protection from a string that never reached an executable context. A
DOM-only source may never cross the WAF. More than one blocker may be active;
once one boundary changes, trace the value again to find the next.

For each layer you find, ask:

- **What does it read?** Which input and which property (tag, attribute,
  scheme, raw bytes or the decoded value), and where does it run (client JS,
  edge, server, a later renderer)? If the code is visible, read the check.
- **What does it prevent?** If it weren't there, what would you get? If no
  executable consumer sits behind it, even past the later layers, note it and move
  on; don't grind a control that guards nothing.
- **Where else does the same value go?** Another way in (API vs UI, import,
  edit vs create, mobile) or another place it renders (recipient view, email,
  notification, admin view, export, preview) may never pass through this layer.

A missing link the chain names — an executable endpoint on a CSP-allowed host,
a JSONP/upload/redirect or script gadget, a CSPT target endpoint, a writer, a
later consumer, a delivery path — is the next task, not a stop. Search for it
now or dispatch a bounded sidecar for that exact artifact
(`hunt-orchestration-policy`) while you keep the same vector moving; record the
search before calling the path blocked.

The working question is: **what does this layer see, what does the next parser
or consumer see, and where could they disagree?** Spend research and testing on
a transition you have evidence for, not on a fixed CSP → sanitizer → WAF
difficulty ranking or a generic payload rotation. A plausible path deserves deep
work, but no defense fingerprint or bypass candidate guarantees XSS.

## Route by the layer you observed

- **Sanitizer / rendering transform:** when shipped JavaScript or source maps
  expose the *actual* client-side path, read the implementation and
  configuration. Compare raw input, sanitizer output, insertion context, and the
  DOM after insertion; ask whether a later decoder, renderer, mutation, or
  consumer reparses it differently. When markup survives sanitization, treat it
  as an HTML-injection primitive and inspect the page's loaded trusted code for
  DOM-to-capability edges (attribute/selector reads, delegated handlers,
  script/URL loaders, request helpers) that consume it before calling the path
  inert. Client bundle code doesn't prove the server-side policy, or another
  view, uses the same sanitizer. For a matching mechanism see
  `references/technology-research.md`; for context-directed and exploratory
  candidates see `references/payload-engineering.md`.
- **CSP / browser execution:** first show that the value reaches a context the
  browser executes. Read the delivered enforcing policy (not just a Report-Only
  header or static config), its directives, nonce/hash/source relationships,
  and any Trusted Types behavior. Load `csp-bypass` to map the effective policy
  and browser trust mechanism, then build a candidate from the path the policy
  actually allows or from a weakness in a trusted script or its data flow. Go
  back to the selected XSS lane for source-to-consumer tracing and browser
  execution proof; a console violation or injected markup alone isn't proof.
- **WAF / request filter:** use `waf-live-policy` to classify block, challenge,
  rate, and edge-versus-origin effects, then `waf` and
  `references/waf-evasion.md` for the measured representation/control loop.
  Getting past the filter only moves the input on to downstream validation,
  sanitizing, CSP, and browser proof. Don't apply a WAF playbook to a DOM-only
  source that never crosses it.
- **Missing or changed consumer:** follow the same value through storage,
  preview, feed, export, notification, embedded view, or framework re-render
  (`references/lifecycle.md`). A safe first render doesn't settle a different
  later renderer. Keep the original producer and the ownership/cleanup state
  when you branch to a later consumer.

## How deep, and what to keep

Keep working a warm or hot path while a genuinely different mechanism,
representation, producer, or owned consumer could tell the next hypothesis
apart, within inherited scope, rate, ownership, and harm rules. How much depth a
layer earns depends on the path's tier and dry run (`references/xss-value.md`):
a bypass on a chain with no delivery or payoff gets recorded as a gadget, not
run as a campaign. There's no universal payload count or fixed time cap, but
effort isn't progress either. When repeated probes give the same observation,
update your model of the layer, do focused research, or test another causal
transition instead of endlessly varying syntax.

For each meaningful branch, keep: the source; the claimed consumer and victim
path; a layer-specific baseline and negative control; the exact representation
before and after the acting layer; the browser result under delivered CSP; and
the first failed link. Target probes go through the canonical
`attempt-recording-policy` writer; non-payload exhaustion axes are in
`references/continuation-dimensions.md`.

Mark a path confirmed only under the selected XSS lane's execution standard. If
proof stays blocked, keep the chain lead and its missing link explicit. Close
only the *examined path*, and only when evidence rules out the remaining source,
consumer, or parser transition, or a concrete policy stop applies.
