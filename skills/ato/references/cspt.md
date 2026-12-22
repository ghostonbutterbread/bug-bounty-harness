# CSPT — client-side path traversal as an ATO delivery

**Status:** active ATO expansion. **Owner:** `/ato`. **Canonical path:** `skills/ato/references/cspt.md`. **Supersedes:** none. Load when client-side code builds a request or loader URL from attacker-influenced input, or when a session-bound security-state write exists and you need a browser-side way to make the app send it. The delivery class is `cspt`; the ATO verdict comes only from the account state it changes.

## What the primitive is

Client-side path traversal (CSPT) means attacker-influenced input becomes part of a URL that the app's own client-side JavaScript requests, navigates to, or loads. The input is a browser-side source — URL path/query/hash, router state, `postMessage` data, `window.name`, `history.state`, storage, or a stored value — and the sink is a URL builder feeding `fetch`/XHR, a navigation, a form action, or a script/iframe loader. The app's fixed path is bent so the request lands on a different same-origin endpoint, or on the endpoint the app trusts with attacker-chosen parameters.

The property that matters for ATO is **who sends the request**. The app's own code fetches from the app's own origin: the victim's cookies ride along, `Sec-Fetch-Site: same-origin` holds, and the app's JSON content type, custom action headers, and per-service CSRF token are applied by its helper. A cross-site page cannot produce that; a CSPT request deputy can, with no script execution and no attacker origin.

The second form is a **script path**: a trusted loader (`script.src`, dynamic import, iframe, a `loadScript` helper) resolves an attacker-influenced same-origin URL whose response is executable or reflects the input. A resource loaded by an already trusted script satisfies a nonce + `strict-dynamic` policy, so CSPT can be the way through a CSP wall that blocks injected script; load `/csp-bypass` for the policy side.

## What it chains into

Any session-authenticated action reachable by one same-origin request is a candidate. The strongest ATO targets:

- login email or phone change, password set or change, recovery-address change — the raw or legacy request shape matters more than the visible dialog;
- MFA or passkey enrollment, replacement, or removal; trusted-device registration;
- OAuth/SSO link or unlink, account switch, invite or role grant, API-key or token creation;
- same-origin reads of profile, CSRF tokens, sessions, or shared documents that unlock another edge.

A traversal that reaches only a GET, a static asset, or a non-executable JSON response is a bounded primitive, not ATO. Keep it with the endpoint it reached and the missing method, body, or execution edge; do not promote it.

## Check method and body, not only the path

A path shift alone rarely mutates state. Handlers also check the method, JSON content type, action headers, and field-level authorization.

- **Request deputy:** does the attacker input control the method (POST/PUT/PATCH/DELETE), the path, **and** the body fields the handler needs? The useful sink is a generic request or RPC forwarder that takes destination and payload from the same attacker-influenced object — a `postMessage` handler, editor/app bridge, URL-seeded save action, or shared fetch wrapper. A builder that only concatenates an ID into a fixed path with a fixed body cannot set the hidden field the ATO edge needs.
- **Step-up parity:** compare the raw endpoint with the visible UI flow. If the UI adds server-issued proof (`riskContext`, current password, OTP, or a per-action token the client cannot mint), the gadget must reproduce it or use an endpoint path that does not require it. A hidden legacy field the server accepts without step-up is the classic ATO edge; a gadget that reproduces the visible flow does not reach it.
- **Arming versus mutation:** an "open the edit form" request or navigation to a settings page is not the write; the write is the later POST. Find the caller that builds the state-changing request.
- **Destination origin:** the request must reach the origin holding the session or write endpoint. A traversal on a different subdomain is a different origin; check whether it can reach the target through that origin's CORS allowances or a helper instead of assuming same-site equals same-origin.

## Where to look

Walk from source to URL builder to request.

- **Sources:** `location.pathname/search/hash/href`, `URLSearchParams` and custom query parsers, router params, `document.referrer`, `window.name`, `history.state`, `postMessage`/`MessageChannel`/`BroadcastChannel` data, local/session storage, stored server values.
- **Builders and sinks:** template literals or concatenation into a path, `new URL(input, location.origin)`, `.replace()` normalization, `fetch`/XHR/`sendBeacon` wrappers, form `action` builders, `location.assign`, `window.open`, `iframe.src`, `script.src`, `import()`, `loadScript` helpers.
- **Escapes that survive:** the browser URL parser collapses literal `../` before the request; encoded or unusual segments (`%2e`, `..;`, matrix parameters, encoded slashes, `?`/`#` cut-offs, absolute or protocol-relative URLs) and server-side decoding are what make a traversal land. Capture the wire path in the browser, not only the string the code builds.
- Use `/js-hunt` for URL builders and their callers in collected JS, `/dom-xss` for browser source→sink reasoning, and `/csp-bypass` when a trusted loader or CSP question is the blocker.

## Proof and classification

- Prove on owned accounts and sessions: the attacker input, the resulting request (exact URL, method, headers, body), and the server-side state before and after (scope state diff). For the script path, show script execution on the target origin and the authority it reaches, then use `/xss-escalation`.
- Record the delivery primitive as **`cspt`** in MapStore, coverage, and control cards, with the gadget, source, reached endpoint, and the method/body it can carry. State the consequence separately: unauthorized account control is `ato` impact, and script execution is `xss` and follows `/xss-escalation`. A CSPT is not `ato` by itself; if the CSPT is the finding, keep `cspt` as its mechanism and state the ATO impact.
- Working backward from an ATO target ("what can deliver this write?"): find client callers that build the write request, then check whether any URL, body, or message source reaches them.
