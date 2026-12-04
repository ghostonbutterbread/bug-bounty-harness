---
name: "403"
description: "Use when an in-scope route or host returns 403: classify it, then try each applicable bypass family."
---

# 403 Forbidden Bypass

- **What/when:** any in-scope route or host returning `403`, including admin,
  internal, staging, hook, and gateway surfaces. `http-status-live-policy`
  routes here automatically.
- **How:** classify with one comparison, then walk every applicable family at
  the program rate. A closure lists what was walked and what was not.
- **Limits:** the harm boundaries in `live-testing-policy`; never aim this at a
  specific other user's object (use an owned equivalent).

**Pair:** load `http-status-live-policy` now; it decides whether to continue,
pivot, ask, or stop on this status before you try bypass families.

For dispatcher diagnosis run `bbh --root`. Branch map:
`prompts/403-context-pack.md` (`bbh --print-command`); harness and report fields: `prompts/403-playbook.md`.

## 1. Classify

Capture method, full URL, auth state, redirects, body length, headers, and the
denial page. Then ask: does the same edge or host answer other paths, methods,
or hosts for us?

| Shape | Meaning | Next |
|---|---|---|
| Everything on that edge refused, bare `GET /` included | egress / IP block | `captcha-policy` egress refresh; not a bypass target |
| Inert baseline passes, payload refused | payload filter | `waf-live-policy` |
| This route or host refused while neighbors answer | access boundary | the full ladder below |

An edge-branded denial on one host or path (Akamai "Access Denied", CloudFront
"Request blocked", a Cloudflare 403) is an access rule at the edge, not WAF
enforcement; edge-versus-origin parsing differences are a primary bypass class.

## 2. Walk every applicable family

Rank by what the gate guards (`impact-fit-policy`, *Surface value*): admin,
internal, staging, hook, gateway, debug, and management gates get every family
plus technology research before the surface is left. Load every pack that fits;
do not stop at one.

- path normalization → `references/technique-packs/path-normalization.md`
- trusted and route headers → `references/technique-packs/trusted-headers.md`
- method: each plausible verb, override headers, `_method`-style parameters
- auth state → `references/technique-packs/auth-state.md`
- host routing: the same path on sibling hostnames for the same backend
- stack-specific guards → `references/technique-packs/technology-specific.md`

When these leave the behavior unexplained, read `references/public-resources.md`.
Scope, rate, and the harm boundaries bound the work, not a request count.

## 3. Proof

Promote only a reproducible change in authorization, route reachability, or
protected behavior. A `200` alone is not a bypass: confirm the body is the
protected resource, not a login page, shell, or error. Prove it with read-only
views, then ask before escalating; where views would show other users' records,
stop at the landing page or one view (`live-testing-policy` boundary 6). State changes on verified owned
resources are allowed; load `skills/access-control/references/idor-postconditions.md` first.

## 4. Close or stop

Close only with the classification, families walked (Attempt pointers), and
applicable families not walked with the reason; unwalked families leave a
paused lead, not `unreachable`. Stop the affected action on another user's
resource, an out-of-scope path, a 429 or lockout (back off), or exposed private
third-party data (keep restricted proof, stop expanding). Write artifacts under
`$HARNESS_SHARED_BASE/{program}/agent_shared/findings/bypass/` with full URLs,
the exact mutation, auth state, response delta, and families walked.

## Related skills

- If a JWT, cookie, or bearer token decides access, load `/jwt-auth`.
- If broader header behavior is in play, load `/headers`.
- If the refusal is payload-dependent, load `/waf`.
- If object ownership or a role boundary decides access, load `/access-control` or `/idor`.
- If broader mutation families are needed, load `/bypass`.
