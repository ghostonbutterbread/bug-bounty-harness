# 403 Context Pack

Use this as the compact branch map for `/403`.

## Rules

- Use after a concrete `403` on any in-scope route or host, including admin, internal, staging, hook, and gateway surfaces.
- Do not aim 403 bypasses at a specific other user's account, tenant, file, order, profile, workspace, or other non-owned object; use an owned equivalent.
- Classify first (`/403` step 1): an egress/IP block goes to `captcha-policy`, a payload filter to `waf-live-policy`; an edge rule refusing one route or host is an access boundary and stays here.
- Back off on rate limiting; follow explicit target policy.
- Walk every branch below that fits the observed behavior, not just one.

## Branch Map

### Path Normalization

Load when the protected route may be inconsistently normalized by proxy, CDN, framework, or application router.

Reference:
- `skills/403/references/technique-packs/path-normalization.md`

### Trusted Headers

Load when reverse-proxy, route rewrite, method override, or client-IP headers may affect route authorization.

Reference:
- `skills/403/references/technique-packs/trusted-headers.md`

Related skill:
- `/headers`

### Auth State

Load when the same endpoint behaves differently across unauthenticated, intended-role, and approved alternate test-account sessions.

Reference:
- `skills/403/references/technique-packs/auth-state.md`

Related skills:
- `/access-control`
- `/idor`

### JWT Auth

Load when the `403` depends on a JWT in an Authorization header, cookie, query, body, browser storage, websocket message, or historical app auth notes.

Related skill:
- `/jwt-auth`

Look for:
- Bearer tokens with three JWT segments
- JWT-shaped cookies such as `session`, `jwt`, `access_token`, or `id_token`
- decoded headers containing `alg`, `kid`, `jku`, `x5u`, `x5c`, `x5t`, or `jwk`
- decoded claims containing `iss`, `aud`, `jti`, `role`, `scope`, `tenant`, `org_id`, `user_id`, `exp`, or `nbf`
