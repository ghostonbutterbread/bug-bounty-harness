# XSS Continuation Dimensions

Read this before you call a vector `exhausted`, or when a defense hit is about to end work on a vector that still has a plausible executable consumer.

The `xss` skill owns pressure state, and `references/payload-engineering.md`
owns payload families and character/parser variants. This file covers only the
**non-payload axes** a vector can still be varied along, so an exhaustion claim
is something a reader can check instead of taking on trust.

A first attempt stopped by a *soft* boundary (output encoding, a character
filter, a sanitizer, a WAF, an inert render, or no reflection) doesn't show
exhaustion by itself. The difference that matters is "I varied the open axes and
the boundary held" versus "I tried one thing."

## The axes

A soft boundary seen on one axis says nothing about the others. When the next
axis is cheap and in scope, varying it is ordinary work.

| Axis | Vary |
| --- | --- |
| Input location | Query, body, path segment, header, cookie, fragment, stored object field, filename, uploaded content. |
| Request shape | Method, duplicate/array/nested parameter notation, content type, parameter precedence, GET-shaped mutation, method override. |
| Representation | Encoding and decode stages; the specifics are in `references/payload-engineering.md`. |
| Auth state | Unauthenticated, owned authenticated, second owned account, elevated role, cross-principal writer. The same field often has a different escaping path per role. |
| Consumer | The same stored value in a different renderer: list vs detail, email, export, PDF, notification, admin view, feed, mobile, embed, print. |
| Producer | A different write path to the same field (see `references/source-acquisition.md`). |
| Delivery context | Raw HTTP vs real browser, SSR vs hydrated, cold vs warm cache, edge vs origin, direct vs SPA-routed navigation. |
| Defense boundary | Edge filter vs application filter vs renderer escaping vs CSP. Work out *which* layer blocked before concluding the vector is defended. |

The common mistake is blaming the wrong layer: a payload-dependent edge 403
says nothing about the application's escaping, and an inert render says nothing
about a sibling consumer. `waf-live-policy` and `http-status-live-policy` own
that attribution.

Once you know which control held, ask what it reads and which axes it never
sees. An edge filter reads the request, not the stored value a later renderer
picks up; one view's escaping doesn't cover the email, export, or admin view.
The axes the control doesn't read are the next tests.

## Recording an exhaustion claim

`exhausted` is a claim about a path, so make it one a reader can falsify. Name
the axes you varied, the boundary that held, and the layer that enforced it.
Also name the axes you didn't vary and why, so what's left is explicit instead
of silently dropped.

An axis left unvaried because you lack an owned account, role, object, session,
or fixture is an operational blocker, not exhaustion.
`general-security-testing-policy/references/testing-posture.md` governs that
distinction, and `account-testing-policy` owns getting the artifact. An axis
left unvaried is untested unless a live result on that axis or a reproducible
app fact shows it cannot apply. "The layer makes it irrelevant" from its name or
source is speculation, not closure; record the live evidence or list the axis as
untested with the lead open.
