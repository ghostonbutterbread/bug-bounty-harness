# Trusted Headers

Use when reverse-proxy or framework headers may alter the route, method, host, or client context for a `403` endpoint.

## Checks

- Route rewrite headers such as `X-Original-URL` and `X-Rewrite-URL` (request `/` with the header naming the protected path).
- Proxy/client context headers such as `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Custom-IP-Authorization`, and `Forwarded`, with loopback and internal addresses.
- Method override headers such as `X-HTTP-Method-Override`, `X-HTTP-Method`, and `X-Method-Override`.
- Host routing headers such as `X-Forwarded-Host`, `X-Host`, and `X-Forwarded-Server`.
- Framework-internal headers for the observed stack, such as Next.js `x-middleware-subrequest`.

## Route

Load `/headers` for deeper lane-specific guidance:

- route override -> `/headers` route-override
- proxy trust -> `/headers` proxy-trust
- method override -> `/headers` method-override
- host routing -> `/headers` host-routing

## Evidence Required

- Direct `403` baseline.
- Header-mutated request.
- Reason the route/resource is safe to probe.
- Security-relevant response delta.

## Stop

After a bypass, prove it with read-only views, then ask Ryushe before escalating; where views would show other users' records, stop at the landing page or one view (`live-testing-policy` boundary 6). State changes on approved test-account resources are allowed.
