---
name: headers
description: "Use for HTTP header trust testing: origin, host routing, proxy context, overrides, auth headers."
---

# Headers

Use when the security question depends on how the server interprets request headers.

This is a RAG-style mechanism skill. Classify the header lane first, load every reference pack that fits the observed behavior, then test the applicable mutation families.

## Load Order

1. Read program scope, owned-account context, and active live-testing policy.
2. If dispatcher diagnosis is needed, run `bbh --root`; do not select a checkout manually.
3. Read `prompts/headers-context-pack.md` — resolve with `bbh --print-command`.
4. Classify the lane:
   - `Origin` or `Referer` behavior -> `skills/headers/references/technique-packs/origin.md`
   - client IP or proxy trust -> `skills/headers/references/technique-packs/proxy-trust.md`
   - internal route rewrite or forbidden path access -> `skills/headers/references/technique-packs/route-override.md`
   - HTTP method tunneling -> `skills/headers/references/technique-packs/method-override.md`
   - tenant, virtual host, or upstream routing -> `skills/headers/references/technique-packs/host-routing.md`
   - `Accept`, `Content-Type`, charset, compression, or API version behavior -> `skills/headers/references/technique-packs/content-negotiation.md`
   - auth header/session precedence -> `skills/headers/references/technique-packs/auth-context.md`
5. Read `prompts/headers-playbook.md` for deep review, stuck analysis, or report writing.
6. Route instead of duplicating:
   - concrete `403` endpoint -> `/403`
   - broad bypass or parser mutation -> `/bypass`
   - CORS policy impact -> `/csrf` or future `/cors`
   - direct object ownership -> `/access-control` or `/idor`
   - browser-generated or one-shot request shape -> `/single-request-grabber`

## Workflow

1. Capture a baseline request and response with full URL, method, auth state, cookies, and relevant headers.
2. Load every lane reference pack that fits the observed behavior.
3. Mutate one header family at a time.
4. Compare response status, redirects, body length, cache headers, downstream route, account boundary, and side effects.
5. Follow a material delta to what it grants; close a lane only after its applicable families are walked.

## Proof Standard

Promote only when header behavior changes authorization, routing, origin trust, object/account boundary, parser behavior, or security policy in a reproducible way.

Do not promote cosmetic error changes, cache artifacts, same-content redirects, public data, or caller-owned access.

## Stop Conditions

Stop before touching real-user data, bypassing explicit target policy, escalating outside approved accounts, performing destructive state changes, or continuing after rate-limit/WAF enforcement. Route those cases to `/waf`, `/403`, `/access-control`, or Ryushe for approval.

## Evidence

Record deliberate tests in the lane's Attempts stream (`attempt-recording-policy`), reusable behavior in `/map-store`, the handoff in `/bounty-notes`, and findings through `/ledger`.

Record full URLs, baseline headers, mutated headers, auth state, owned account/resource used, response delta, loaded reference pack, proof/no-proof result, and next safe test.
