# XSS consumer reachability

Read this when you know a plausible sink or renderer but its consumer doesn't mount, or you're about to park a vector as gated.

It sorts out what actually stopped you. It isn't a payload menu, and it doesn't
let you cross scope, ownership, rate, CAPTCHA, or human-visible impact
boundaries. The selected XSS lane still owns browser proof, cleanup, and closing
the path.

## What actually stopped you?

| Observation | Working class | Next question |
| --- | --- | --- |
| The value reaches the claimed consumer but changes at validation, rendering, or execution | Defense | Find the first boundary that changed it (see `references/defense-chain.md`). A filter response alone doesn't prove the consumer mounted. |
| The value reaches the browser intact, but the response arrives as JSON, text, an image, or a download | Reachability | No document parser ever ran, so no payload family can fire and no sanitizer is involved. Find which component chose the type (route negotiator, storage metadata, or browser sniffer) and whether it can be made to choose another (see `references/content-type-coercion.md`). |
| Source or bundle names a sink, but the view is hidden, empty, redirected, flag-off, or not configured | Reachability | Which owned route, writer, role, or ordinary setup could mount it? A sink in static code is not a proven source-to-sink path. |
| The consumer is out of published scope, staff testing is prohibited, or the artifact would have disallowed human-visible or public effects | Policy | Stop that action. Keep a scoped alternative, or a precise wake condition for a scope decision. A permitted, inert, correlated staff-facing blind canary is governed by `blind-xss`; it isn't automatically excluded here. |
| Another route seems to use the same downstream helper | Distinct ingress question | Reuse the helper analysis, but check that route's writer, validation, filter, storage, and decode stages before carrying a negative over. A different parser or sink is a separate consumer branch. |

An HTML route's client-side 404 isn't the same thing as a 404 from a writer or
configuration API. Neither status alone shows server enforcement or a missing
consumer; check the owned effect or denial itself under `assumption-testing`.

## Reachability: find a legal way to mount it

Pick what the evidence supports; this isn't a sequence. Skip paths you've
disproven, and stay inside published rules with owned, rate-safe fixtures.

- **Normal self-service setup:** product settings, integrations, plugins,
  project flags, or permitted free enrollment. Load `account-testing-policy`
  before changing an owned account, role, object, or configuration. A paid plan
  or an internal-only cohort is not a default test fixture.
- **Writer API behind a UI claim:** client code may name a write operation the
  navigation hides. Load `assumption-testing`: set an owned baseline, call the
  exact in-scope operation only when authorized, and check the server-side write
  or denial. A response code or client flag alone is inconclusive. Don't patch
  a vendor's client flags to pose as staff or an internal cohort instead of
  using normal customer enablement.
- **Another owned session or producer:** an authorized role, import, SDK, or
  form may reach the same sink. Keep its ingress and transforms separate.
  Writers are covered in `references/source-acquisition.md` and later consumers
  in `references/lifecycle.md` (both linked from the `xss` skill). A reachable
  sibling path may merit its own context-matched probes even when the original
  view stays absent.
- **Human challenge:** follow `captcha-policy` for an authorized browser flow;
  do not bypass a challenge to sustain unrelated testing. When CAPTCHA bypass is
  itself the security question, that policy and the program rules own it.

If the view may mount in a UI state nobody has driven yet, capture that state or
queue it as a live need
([`dom-surface-capture.md`](../../live-map/references/dom-surface-capture.md)).
If the ordinary authorized remedies fail and what's left is external, record it
with `blockers`, including remediation evidence and a wake condition. Otherwise
keep the exact missing source-to-consumer link open; don't call the path
`exhausted` or the sanitizer a negative. A link confirmed impossible by a live
check or reproducible artifact closes only the tested source, route, and
consumer, not sibling routes or parsers.

## Once it mounts, go back to the XSS lane

When the value reaches a consumer, find the first changed representation
(`references/defense-chain.md`). Use `references/payload-engineering.md` and its
mechanism-ideation and idea-tree notes for genuinely different parser
mechanisms, not as a way around a missing mount. A safe render through one
helper doesn't settle another renderer. Record the producer, consumer,
transform, owned fixture, observed boundary, and next discriminator through
`attempt-recording-policy`; the selected lane decides proof and disposition.
