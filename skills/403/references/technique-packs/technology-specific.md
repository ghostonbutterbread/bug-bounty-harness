# Technology-Specific Route Guards

Use when the stack behind a `403` is known or guessable. Generic path and header
rows test common splits; each stack also has its own guard implementation with
known gaps. Fingerprint the stack (headers, error pages, asset paths, cookies,
build markers), then research its route-guard bypasses with
`technology-research` before leaving the gate.

## Starting points

| Stack | Shapes to try | Why it can split |
|---|---|---|
| Next.js middleware | `x-middleware-subrequest` with the middleware path; `/_next/data/<build>/<route>.json`; locale or `basePath` prefixes (`/en/admin`); trailing slash and case | middleware matchers and the page router resolve routes differently; some versions trust an internal header |
| Spring / Java | `/admin;x`, `/admin;jsessionid=x`, `/admin.json`, `/admin/` | suffix and path-parameter matching differ between security filter and dispatcher |
| Tomcat behind a proxy | `/..;/admin`, `/.;/admin`, `/x/..;/admin` | the proxy treats `..;` literally; Tomcat resolves it |
| IIS / ASP.NET | `\admin`, `/admin::$DATA`, `/admin%20`, case changes | Windows path handling and short-name rules |
| nginx | alias off-by-slash (`/static../`), `/admin%2f`, merged slashes | location matching versus alias or upstream path handling |
| CDN or edge path rule (Akamai, CloudFront, Cloudflare) | case, `%2e`, trailing dot or slash, encoded separators, alternate hostnames for the same origin | the edge rule matches a literal pattern; the origin normalizes before routing |
| API gateway | version prefixes (`/v1/`, `/v2/`, none), alternate stage names, the same route on the direct service hostname | the gateway enforces per-route policy that sibling routes or direct hosts skip |

Treat the table as a seed, not the full list: when research names a newer bypass
for the observed version, test it.

## Evidence Required

- The stack fingerprint and how it was observed.
- Direct `403` baseline and the stack-specific mutation.
- A response delta showing protected behavior, not just a different error page.

## Stop

Stop if the route targets real-user data, destructive actions on non-owned
resources, real-money actions, or out-of-scope paths.
