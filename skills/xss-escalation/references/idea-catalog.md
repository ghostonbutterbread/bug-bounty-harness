# XSS impact idea catalog

Brainstorming material for two moments: the dry run before depth (`xss`'s
`references/xss-value.md`), and escalation after an XSS is confirmed. It is not
a checklist and not a ceiling. Start from what this application actually offers
and invent paths no entry names. Each entry ends with the MapStore `gives` word
the chain produces, so it joins the gadget board (`map-store`). Every check runs
on owned accounts under `xss-escalation`'s stop rules: nothing sent to outside
collectors, no non-owned accounts, no secrets copied into evidence.

Read each entry as: **idea** — what to check — what proves it.

## Take over the account

- **Change the login email** (primary or secondary) — is there a re-auth or
  confirmation step, and does the server enforce it on every route (UI, API,
  mobile API)? — the attacker-owned inbox receives the reset or login link.
  `gives ato`
- **Change the password without the old one** — is the old-password field
  checked server-side? Route the prompt to `assumption-testing`. — log in with
  the new password from a clean session. `gives ato`
- **Add a recovery phone or email** — does adding one need re-auth? — recovery
  completes to the added factor. `gives ato`
- **Add a passkey or WebAuthn credential** — can script start registration on
  this origin without a fresh login? — sign in with the new credential. `gives ato`
- **Enroll or reset MFA** — does the enrollment page expose the TOTP secret or
  QR data to script? Are backup codes readable? — complete a login with the
  captured factor. `gives 2fa-control`
- **Link an attacker identity** (Google, Apple, SSO) — does account linking
  need re-auth or a confirmation email? — sign in through the linked
  identity. `gives ato`
- **Trusted devices and sessions** — can script add a trusted device, or read
  the session list for a long-lived session? — a session usable from a second
  owned browser. `gives ato`
- **Change the login username or handle** — is it a login identifier? — log in
  with the new identifier. `gives ato`

- **Delete or deactivate the account** — does deletion ask for the password or a
  code, and does the older API? Run it last, on an account that can be burned. —
  the victim loses the account. `gives cross-account-write`
- **Same change through an older API** — a `/v1`, mobile or legacy endpoint for any
  of the above often skips the re-auth the new one has. — whatever that change gives.

## Mint lasting access

- **API keys and personal tokens** — can script create one and read it back,
  even once? Is there an unmasked "show" or "regenerate" endpoint behind a
  masked UI? — call the API with the key from a clean client. `gives token-theft`
- **OAuth consent** — does an authorize URL for an attacker-registered client
  auto-approve, or can script click through consent? — the client receives a
  usable token. `gives token-theft`
- **App passwords, SCIM or service tokens, SSH and deploy keys** — which
  credential types does the product issue? — use the credential from outside.
  `gives token-theft`
- **Webhooks and integrations** — can script point a webhook or export target
  at an owned receiver for an ongoing data feed? — the owned receiver gets the
  victim's events. `gives cross-account-read`
- **Invite and auto-accept** — invite an owned account as admin, then accept
  from the victim side if acceptance is needed. — the owned account holds the
  role. `gives privilege`
- **Device pairing** — mobile or TV login codes, QR login approvals. — the
  owned device holds a session. `gives ato`

## Steal tokens

- **Readable cookies** — any session-relevant cookie without `HttpOnly`? — the
  value works from a clean browser (owned accounts only). `gives token-theft`
- **Browser storage** — bearer or refresh tokens in localStorage,
  sessionStorage, IndexedDB, or the service worker cache. `gives token-theft`
- **Tokens in memory** — wrap `fetch` and `XMLHttpRequest` to see
  `Authorization` headers on the app's next request. `gives token-theft`
- **OAuth `prompt=none`** — start the provider's authorize flow silently in a
  hidden frame or popup; if the `redirect_uri` lands on this origin, or a page
  script here can read, the code or token arrives there. `gives token-theft`
- **postMessage handoffs** — tokens sent with `targetOrigin "*"`, or to a
  listener this origin can impersonate. `gives token-theft`
- **Fragments and `window.name`** — tokens left in URL fragments, history
  entries, or `window.name` across navigations. `gives token-theft`

## Read protected data

- **Same-origin API and GraphQL as the victim** — profile, billing, private
  documents, messages; for GraphQL, the queries the app itself sends. `gives cross-account-read`
- **Exports and downloads** — CSV, PDF, or data-portability endpoints. `gives cross-account-read`
- **Admin and staff panels** — when the victim is an admin or support agent,
  what can script reach in their console? `gives privilege`
- **Secrets pages** — backup codes, recovery keys, unmasked API keys,
  connected-account tokens. `gives token-theft`

## Act as the victim

- **Money** — change the payout bank, move credits, place orders shipped to an
  attacker address, redeem gift cards. `gives payment`
- **Roles and org settings** — grant roles, change SSO or domain settings,
  approve pending requests. `gives privilege`
- **Content** — post or message as the victim; a stored payload that reposts
  itself spreads without further attacker action (wormable; owned accounts
  only). `gives cross-account-write`

## Widen reach (delivery)

The dry run's delivery check draws from this section. Test each with owned
accounts.

- **Visibility:** a public-profile toggle, publishing, search or directory
  listing, a public gallery or marketplace page.
- **Sharing:** share links, collaborator invites, ownership transfer, "send a
  copy".
- **Membership:** team, org, workspace, or business-account spaces; same-org
  views of a member's content.
- **Someone else's object:** comments, mentions, replies, reviews, DMs, chat or
  conversation shares, tickets.
- **Copies:** duplicate, template, import, export, email, print, PDF.
- **Staff:** "report this" flows into a support or moderation view (under
  `blind-xss` rules).
- **Previews:** link unfurls, embeds on other pages, notification and email
  text, mobile push previews.
- **Other clients:** the mobile app's WebView, a desktop client, a browser
  extension rendering the same field.

## Pivot from a subdomain

- **Cookie tossing** — set a cookie for the parent domain to overwrite the
  session or CSRF cookie: login CSRF or session fixation on the main app.
  `gives cookie-write`
- **Same-site requests** — siblings are same-site, so `SameSite=Lax` cookies
  ride along on requests to the main app; a sensitive action with no CSRF token
  is reachable. `gives csrf`
- **CORS allowlists** — the API answers `*.example.com` with credentials:
  script here reads the main app's data. `gives cross-account-read`
- **postMessage trust** — a main-app listener that accepts `*.example.com`, or
  a weak check (`endsWith` without a dot, `indexOf`). `gives xss`
- **OAuth wildcards** — `redirect_uri` accepts any subdomain path: the code
  lands where script can read it. `gives token-theft`
- **The main app's CSP allowlists this host** — script you can serve here runs
  on the main app. `gives csp-bypass`
- **Service worker scope and shared caches** — a worker or cached response on a
  path the main app also uses. `gives cache-poison`

## Upgrade a self-only XSS

- **Login CSRF** — log the victim into the attacker account where the payload
  fires, then reach the victim's other same-origin tabs or re-login flow.
  `gives xss`
- **Shared spaces** — move or invite the content into a space the victim sees.
- **Import from URL, paste, drag-and-drop** — does the victim's own action pull
  attacker content in?
- **Cache poisoning** — get the payload-bearing response cached for others.
  `gives cache-poison`

## Persist

- **Service worker** — register a worker from a same-origin script URL you
  control (an upload, a JSONP endpoint); it survives the fix of the original
  bug. `gives xss`
- **Poisoned storage** — localStorage or IndexedDB values the app reads back
  into a sink on every load (stored DOM XSS). `gives xss`
- **Client feature flags or config in storage** — flip a debug or legacy mode
  that loads an unsafe renderer.

## Use the browser's trust in this origin

- **Granted permissions** — camera, microphone, location, clipboard, or
  notifications the victim already granted to this origin.
- **Saved-password autofill** — inject a login form and see whether the browser
  fills it; browser-dependent, and Chromium withholds the value from script
  until the user interacts.
- **Trusted-origin prompts** — WebAuthn, payment, or download prompts shown on
  the real domain.

## Beyond the browser

- **Mobile WebView bridges** — a JavaScript interface exposed to this origin
  (device actions, file access, deep links); see `desktop-mobile-amplifier-policy`.
- **Electron and desktop clients** — the same field rendered in a desktop app
  with Node integration or a permissive preload can reach code execution.
  `gives rce`
