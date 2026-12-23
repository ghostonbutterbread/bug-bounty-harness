---
name: trust-map
description: "Use before ranking XSS targets: map each domain's CSP, cookie scope, sensitive actions, trust edges."
---

# Trust Map

- **What:** a per-domain record of what attacker script would be worth there
  and what stands between an injection and execution.
- **When:** at the start of a program-level XSS hunt, before choosing where to
  dig; again when a host, CSP, or auth flow changes; and whenever an XSS
  candidate's payoff is unknown.
- **How:** run `scripts/trust_map.py` for the mechanical headers, map sensitive
  actions and trust edges in the browser as an owned account, and write the
  results to MapStore as gadgets. Then rank domains with the XSS skill's
  `references/xss-value.md`.

**Policy:** load `live-testing-policy` (through `general-security-testing-policy`)
before the live `measure` command; it sends scoped, rate-limited GETs.

## Rules and scope come first

Read the program rules before measuring: the scope list, the payout floor, and
excluded classes such as self-XSS or low severities. These change which chains
count, so carry them into the map. **The scope list decides scope.** A domain
run by a third party (a hosted shop, help desk, or white-label checkout) is in
scope when the program lists it; record the operator only because it changes
impact and report wording. Test what the application exposes there, not the
provider's own infrastructure or other customers. An allowlisted or otherwise trusted third-party origin is a gadget source under `live-testing-policy`, not a hunting target: inspect it for a gadget and bring the chain back to the in-scope domain.

## Measured, not remembered

Every row carries when and how it was measured. A CSP, cookie-scope, or CORS
claim from memory, MapStore, or an old report is a hypothesis until it is
re-measured in this run: remembered CSPs have been wrong, and cookie scope has
flipped between sessions. When a measurement contradicts a record, update the
record.

## Build the map

1. **Domains.** Take in-scope hosts with real application traffic from recon,
   `live-map`, and proxy history: login and identity hosts, API hosts,
   user-content hosts, marketing, help and docs sites, staging.
2. **Headers (script).** For each domain, measure the enforced, report-only,
   and meta CSP with its effective script sources and classified allowlisted
   hosts; cookie `Domain`, `HttpOnly`, and `SameSite`; framing; and CORS
   answers to a sibling, an unrelated, and a `null` origin:

   ```bash
   bbh skills/trust-map/scripts/trust_map.py measure --program <program> \
     --origin https://app.example.com --origin https://help.example.com \
     --cors-target https://api.example.com/<authenticated-GET> \
     --cookie-file <owned-session-cookie-file> --cookie-scope '*.example.com' \
     --out <lane>/recon/trust-map/<run-id>/
   bbh skills/trust-map/scripts/trust_map.py from-har --program <program> \
     --har <owned-capture.har> --out <lane>/recon/trust-map/<run-id>/
   ```

   Resolve `<lane>` through the launcher guidance in `agents/index.md`. Pick the
   owned account through `account-management`; the cookie goes only to hosts
   matching `--cookie-scope`, and no cookie value is ever written out. Pass
   several URLs per origin to measure routes separately (a CMS route can lack the app's
   CSP); the summary reports the weakest over 2xx pages and lists error pages apart.
   Read the `status:` line: exit 1 means nothing was measured, 3 means only part was.
   `measure` needs a saved scope. Host classes are seed lists: verify a candidate first. Record each exact raw CSP header value verbatim on its `/map-store` control card with `--raw-control-file` and append host-census raw values to `recon/headers/header_observations.jsonl` for `/surface-index` `csp` queries.
3. **By hand, in the task browser as an owned account** (`browser-session-policy`):
   - **Where auth lives:** which session cookie and its scope, bearer tokens in
     storage, token or refresh endpoints.
   - **Sensitive actions reachable from each domain:** email, phone or password
     change; MFA, passkey and recovery settings; API keys and tokens; OAuth
     consent; payout and billing; roles and membership. Note whether each is
     same-origin, or reachable from elsewhere through CORS with credentials or
     a same-site request with no CSRF token.
   - **Who trusts this domain:** CORS allowlists (script); postMessage
     listeners and the quality of their origin checks
     (`skills/xss/scripts/msglisteners.js`; weak shapes include `endsWith`
     without a leading dot, `indexOf`, and unanchored regex); OAuth
     `redirect_uri` patterns seen in authorize URLs; other domains' CSPs that
     allowlist this host; and cookie scope. A parent-domain cookie is sent to
     every sibling, is readable there without `HttpOnly`, and can be
     overwritten by any sibling. `SameSite` works per site, so siblings count
     as same-site.
4. **Gadgets.** Write what you learned to MapStore through `map-store`, using
   its needs/gives words with a host:
   - **Payoff:** `needs xss@<host> | victim-session@<host>` `gives ato` (or
     `token-theft`, `cross-account-read`, `payment`) for each sensitive action
     script on that host can drive.
   - **Trust edge:** `needs xss@*.example.com` `gives cross-account-read@api.example.com`.
   - **CSP leverage:** `needs html-injection@<host>` `gives xss@<host>` when the
     enforced CSP allows a host where anyone can publish, your own GTM
     container (`xss-gtm`), or effective `unsafe-inline`.

   The script's `gadget_candidates.jsonl` proposes the mechanical ones; it never
   writes MapStore. Using your own account on such a host (a GTM container, an
   npm package served by a CDN, a cloud bucket) uses that service's normal
   features; it does not test the provider.

## Output

`trust_map.md` plus the gadgets. Hand them to the XSS skill's
`references/xss-value.md`, which turns them into tiers, a ranking, and a dry run.
The script's "not measured" and script-host review sections list what still needs a hand check.

## Related skills

- If you are ranking XSS targets or deciding how deep to go, load `xss` and read
  its `references/xss-value.md`.
- If script hosts are allowlisted or wildcard, or an enforced CSP blocks a plausible path, load `csp-bypass`.
- If the CSP allowlists Google Tag Manager, load `xss-gtm`.

## Scripts

- `scripts/trust_map.py`: `measure` (live, scope-checked), `from-har` (offline),
  `selftest`. Writes `trust_map.json`, `trust_map.md`, `gadget_candidates.jsonl`.
