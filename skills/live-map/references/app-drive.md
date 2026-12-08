# Authenticated App Drive

The runtime mapping procedure for an authenticated `full` pass. `/recon` owns
when a drive is required and how completion is judged; this file owns how the
drive is performed and recorded.

**Policy:** load `browser-session-policy` before touching an app; it owns the
task browser, exact authenticated profile, live-action boundary, and cleanup.
Load `account-testing-policy` and `account-management` before selecting or
logging into an account.

## Why a crawl is not a map

An unauthenticated crawl reaches the marketing shell. The application — the
authenticated routes, conditional navigation, role-dependent consumers, state
transitions, lazy chunks, and API/GraphQL calls the client builds after login —
is reachable only by driving it as a user. A host is "mapped" when an agent can
replay its flows, not when a URL list exists.

## Account and auth

- Start unauthenticated. That work is never blocked by a missing login.
- When the program has no usable owned authenticated state, finish everything
  reachable unauthenticated, then ask Ryushe **once** for the login or account
  step. Do not stall the whole pass, and do not substitute the anonymous crawl
  for the authenticated drive.
- Create an account only where program rules allow it, then record it in the
  program account inventory and write `auth-contract.md`. That contract is the
  single owner of refresh, keep-alive, burn, and operator-handoff facts — do not
  restate them here or invent a second write-up.
- Select the least-privileged existing owned account that reaches the surface.
  A second role, tenant, or owner-equivalent account is justified only when a
  visible boundary or access-control question makes the comparison material;
  `account-testing-policy` owns the ownership and blast-radius limits.

## Drive the app

For each host in scope, use the authorized browser to exercise the
application's own navigation and normal stateful flows:

- signup, login, logout, session expiry, password recovery, MFA
- profile, settings, preferences, notifications
- search, listing, filters, pagination
- cart, checkout, billing surface (payment testing stays with
  `payment-testing-policy`)
- upload, import, export, download
- invite, share, collaborate, and any visible role/member management
- admin/owner areas reachable to the selected account
- every menu, tab, and conditional surface the account can see

Let the client build its own requests, lazy chunks, and API/GraphQL calls.
`browser-session-policy` owns the browser-first mapping requirement.

Two things this is not:

- **Not blind mutation.** Drive flows as a user would. Do not fire
  state-changing operations to "see what happens"; a state change that the
  account can naturally trigger is fine, a speculative destructive call is not.
- **Not vulnerability testing.** The drive maps. A concrete lead found during it
  is handled by the normal live-first path; class testing stays with its
  specialist skill and policy chain.

## Principal hosts, and a large scope

Do not let a large scope mean either "drive hundreds of hosts serially" or
"drive nothing". Classify explicitly and record the classification:

1. **Principal hosts — drive now.** Saved exact URL/page seeds; the main
   application origin that serves authenticated user functionality for each
   in-scope domain or subdomain family (or the account/API surface behind it);
   plus any host that recon, JS, or API evidence shows carrying real
   application routes, authenticated state, or user-specific data.
2. **Queue — drive on a trigger.** Every other app-looking host goes into a
   ranked per-host delta-drive queue with a named trigger: recon discovery of
   app routes, a JS/API lead pointing at that host, or an authenticated-user
   observation naming it.
3. **No role drive needed.** Marketing, docs, blog, status, careers, and static
   asset hosts still get normal recon; they are not app-drive targets unless
   they expose an authenticated surface.

The drive queue lives in the program's recon artifacts and is validated by
`/focused-recon`; it is not a private note. A queued host is an explicit,
reopenable gap — never a silent omission.

## Receipts

Record through `/live-map` (`bbh agents/live_map.py ingest` / `add-route`),
which owns the artifacts: routes, flows, objects, auth boundaries, state
actions. Per principal host, the receipt needs:

- host, account alias, role, and auth state(s) driven
- the flows mapped, each with its request sequence and state transitions
- observed API/GraphQL shapes and the JS chunks that built them
- visible auth boundaries (logged-out vs authenticated vs other role) when
  observed
- named blockers with reasons: blocked login, disabled account, program
  prohibition, no owned account, host dead, CAPTCHA/step-up stop
- the remaining queue for that host, if it has one

A dashboard load is not a receipt. Neither is a route list with no flows, nor a
hostname turned into a queue item without evidence that it is an application.

## Handoff

Principal-host flows become bounded packets, not a raw dump: `/focused-recon`
clusters them, and each packet names one next owning skill. Specialist packets
carry only the routes, objects, and auth states they need, plus the account
boundary and stop condition.
