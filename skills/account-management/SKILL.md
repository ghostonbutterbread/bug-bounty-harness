---
name: account-management
description: "Record and look up non-secret bug bounty test account, PwnFox lane, and owned resource identifiers."
---

# Account Management

Use when a hunt needs reusable owned-account context: account aliases, user IDs,
roles, PwnFox colors, workspace IDs, document/design IDs, upload IDs, order IDs,
or other object handles tied to Ryushe/Ghost-controlled accounts.

**Policy:** load `account-testing-policy` now, before creating or changing an
account; it owns account selection, owned mutation, and cleanup rules.

This skill stores identifiers only. Never store passwords, cookies, bearer
tokens, reset links, API keys, recovery codes, private request bodies, or other
secret material.

## Load Order

1. If dispatcher diagnosis is needed, run `bbh --root`; do not select a checkout manually.
2. Resolve `$HARNESS_SHARED_BASE`; default is `~/Shared/web_bounty`. Retired registry tombstones must be treated as errors, not empty inventories.
3. Open the registry for the selected program (not a generic inventory or a
   browser-lane subdirectory):
   - `$HARNESS_SHARED_BASE/{normalized-program}/credentials/account_inventory.json`
   - normalization lowercases the program label and turns separators into `-`;
     for example, `Acme Platform` becomes `acme-platform`.
4. If the file is missing, initialize it before testing:
   - `bbh skills/account-management/scripts/account_inventory.py init {program}`
5. Read `prompts/account-management-playbook.md` for required fields and handoff format — resolve with `bbh --print-command`.

## What To Record

- account alias, global principal tier (`admin` = owner-equivalent, `user`; anonymous has no account record), email/username if approved to store, user ID, role, tenant/workspace, lifecycle, non-secret program-specific capability/resource labels and organization tier/plan access, browser-lease eligibility, credential reference, auth seed reference. Any account can be burned unless it's `ryushe@`, `+1` or `+2` (fine to use, not to lose) or `--destructible no --destructible-reason "..."` says why it's hard to replace (`account-testing-policy`)
- an ordered program-level `primary_idor_accounts` list of existing owned aliases. These are ordinary accounts, prioritized only when an IDOR/BOLA comparison needs a second identity.
- linked login identities (Google SSO, social login, etc.): provider, approved non-secret handle/ID, link status, and evidence source; never OAuth codes/tokens, cookies, or provider credentials
- connected integrations: provider, non-secret installation/workspace/connection ID, approved linked social/account handle or ID, connection status, visible non-secret capability labels, and evidence source
- one optional per-program `integration-profile`: an existing owned account
  designated as the central account for explicitly requested integrations. It
  is a non-secret alias/status/source record, not a new email, credential, or
  permission to select a different account silently.
- PwnFox color to account alias mapping: a color has one owner, so giving it to an account takes it from the old one; `add-account --pwnfox-color ''` clears it
- owned resource type, resource ID, display name, owner account, full source URL, run/session ID, cleanup/destructible status
- evidence source: browser, Caido, manual note, API response, signup flow, or child-agent output

## First-contact Auth Contract projection

When this run needs to log in, load `program-testing-policy` and read
`auth-contract.md` in that program's scope directory. Write it if missing;
update it when a login path or burn/expiry fact is new. Outline each path.
It is the one document for refresh, keep-alive, burn rules, and Ryushe handoff.

In the same pass, set inventory `auth_session_mode`, `auth_refresh_source`,
`auth_refresh_hint`, `auth_check_url`, and `auth_host_filter` from that
contract. Do not invent a second write-up. If inventory and the contract
disagree, update the contract and re-project; do not pick.

Put the compact contract, or a pointer plus `session_mode`, in every child
packet that will use that account. Children inherit; they do not rediscover
auth. `unknown` stays fail-closed to the exact-profile Tailscale handoff.

## Authentication Resolution

For named accounts or colors, resolve auth in this order:

1. Read the account inventory for the selected alias/color and use the current
   non-secret references: `auth_seed_ref`, `credential_ref`,
   `auth_refresh_source`, `auth_refresh_hint`, `auth_session_mode`,
   `auth_check_url`, and `auth_host_filter`.
2. Honor `auth_session_mode` before inspecting or refreshing session material:
   `browser-bound` means do not copy a seed, cookie, bearer, or proxy-derived
   session. Lease the exact persistent browser profile and start the private
   Tailscale/SSH manual-login handoff. `unknown` also fails closed into that
   handoff, except that if Nebula goes offline its saved login moves to the home
   browser (`nebula-browser-lane`); only `proxy-replayable` permits the explicitly recorded approved
   refresh source, while `hybrid` retains the existing safe fallback.
3. Try the stored seed or secret-store reference in the agent lane when the session
   mode permits; check `auth_seed_usability` first (`references/auth-seed-health.md`).
4. When no usable seed exists and the program record permits it, automatically
   refresh only the selected account from Ryushe's proxy (offline by default; `--auth-check` verifies the
   capture with one target request first). Never reset an existing seed simply because the resolver runs.
5. Use the resolver script instead of hand-rolling host/proxy decisions:
   ```bash
   bbh skills/account-management/scripts/auth_resolver.py resolve \
     --program {program} --account blue [--no-auth-check]
   ```
   Output is always JSON; `account-not-active` means the record says inactive, suspended or deleted. Without `--no-auth-check` it sends one live request to
   the declared auth-check URL, outside the task MITM. It reads the proxy route
   table to decide whether this runtime can query Ryushe's proxy directly, must
   use one-shot Hoster SSH, or must fail closed.
6. If Ryushe's proxy cannot be reached, has no matching account evidence, or
   cannot refresh the selected account, try that exact account browser profile's
   existing session or browser-native recorded login.
7. If it still cannot authenticate, retain its exact browser lease as
   `awaiting-input`, give Ryushe the private Tailscale Serve handoff plus its
   SSH-loopback fallback, and pause automation. Do not substitute another
   account.

### Required failed-login handoff receipt

After an agent has actually attempted the selected account's permitted login or
safe auth check and it still fails, it must not send a vague login blocker. Keep
the exact lease as `awaiting-input`, create the private handoff, query fresh
non-secret availability, then give Ryushe one compact receipt containing:

```text
Login needs input
- program / engagement: <program> / <run-purpose>
- session account used: <resolved inventory alias> (<color, if mapped>)
- attempted: <safe auth check or browser-native login step>; result: failed
- Tailscale Serve URL: <actual task-specific tailnet HTTPS URL>
- SSH loopback fallback: <actual scoped command or route>
- current lease: awaiting-input (<lease id/expiry if available>)
- available accounts for lease: <fresh aliases/colors/statuses>
```

For an IDOR/BOLA comparison, obtain the final line from
`browser_profile_lease.py status {program} --idor` so primary IDOR accounts and
eligible fallbacks are visible. For another engagement, query the relevant
program/account status and list only the fresh safe alternatives returned by the
lease helper. Never invent a Tailnet URL, claim a login was attempted when it
was not, expose credentials/CDP/session data, or substitute an available account
without Ryushe selecting it.

After a proxy-derived refresh, active testing must use the agent MITM lane unless the agent is executing locally on Abommie. Do not test through Ryushe's proxy just because the account evidence came from there.

## IDOR second-account and lease handoff

For any cross-account test, first list the current non-secret color/lease state;
do not assume a remembered lane is still free:

```bash
bbh skills/chromium-test/scripts/browser_profile_lease.py \
  status {program} --idor [--auth-domain <auth-host>]
```

The structured result lists primary IDOR accounts first with every mapped
`color_availability` row (`available`, `locked`, or `unavailable`), then eligible
normal-account fallbacks. Pick an available primary first; if none is available,
select a listed fallback explicitly, then acquire its profile. The helper never
auto-switches accounts. Never sign a captured session out (web or mobile app) to
get a second identity: sign-out can revoke it server-side; use another profile/emulator user. When login needs Ryushe, retain the lease as
`awaiting-input`, start the exact profile's private `chromium-handoff`, and give
Ryushe its Tailnet/Tailscale Serve URL plus scoped SSH-loopback fallback. Never
expose CDP or publish a public route. On terminal completion, release the same
lease with an honest profile-health disposition so the account is unlocked
for other agents immediately after terminal IDOR work; a lockout/step-up requires
`needs-refresh` rather than calling the account available.

An account released as `needs-refresh`/`needs-cleanup` is intentionally not
available to ordinary test work. To repair its exact owned profile, an agent may
make an explicit profile-host lease with `--recover-profile`, complete only the
repair/login verification, then release it as `healthy`. That recovery lease is
not permission to substitute the account or continue the original test.

## PwnFox Proxy Config

Use the registry's `proxy_identity.pwnfox` block instead of guessing header names.
Observed in Ryushe's Caido traffic:

```text
Header name: X-PwnFox-Color
Value format: lowercase color string, for example blue
Caido presence filter: req.raw.cont:"X-PwnFox-Color"
Caido color filter template: req.raw.cont:"X-PwnFox-Color: {color}"
```

## Lifecycle migration

When an agent observes the recognized legacy lifecycle value `live` in the selected program inventory, it should run `migrate-lifecycle {program}` before continuing account work. The command rewrites only `live` to canonical `active`, is idempotent, and reports aliases changed without exposing credentials. Use `--dry-run` when the agent needs to report the intended change before writing. Unknown lifecycle values remain unchanged and must be handled explicitly rather than guessed.
Removing an account from a shared design, team, folder, or resource is not
account deletion: keep lifecycle `active` unless the account itself is deleted.

## CLI

```bash
bbh skills/account-management/scripts/account_inventory.py show {program}   # accounts, which ones a test may burn, the platform and its signup email domain
bbh skills/account-management/scripts/account_inventory.py migrate-lifecycle {program} --dry-run
bbh skills/account-management/scripts/account_inventory.py migrate-lifecycle {program}
bbh skills/account-management/scripts/account_inventory.py add-account {program} --alias primary --email ryushe+ai@example.com --user-id USER_ID --tier admin --credential-ref "bitwarden:item-name" --auth-seed-ref "auth-seed:/secure/path/primary.json" --auth-check-url "https://target.example/account" --auth-host-filter "target.example" --pwnfox-color blue --lifecycle active --browser-lease-enabled yes --organization-access owned-team:admin:enterprise --capability billing:invoices --capability shared-org:owned-team
bbh skills/account-management/scripts/account_inventory.py set-primary-idor-accounts {program} --account pink --account purple
bbh skills/account-management/scripts/auth_resolver.py resolve --program {program} --account blue
bbh skills/account-management/scripts/auth_resolver.py refresh-from-ryushe-proxy --program {program} --account blue --host-filter target.example
bbh skills/account-management/scripts/account_inventory.py add-resource {program} --type design --id DESIGN_ID --name "profile test design" --owner primary --url https://target.example/design/DESIGN_ID --cleanup-needed yes
bbh skills/account-management/scripts/account_inventory.py link-pwnfox {program} --color blue --account primary
bbh skills/account-management/scripts/account_inventory.py link-login {program} --account primary --provider google --identity owned@example.com --source browser
bbh skills/account-management/scripts/account_inventory.py add-integration {program} --account primary --provider github --integration-id installation-123 --external-account owned-test-org --capability repo:read --source browser
bbh skills/account-management/scripts/account_inventory.py set-integration-profile {program} --account primary --source browser
```

## Routing

- Before `/idor`, `/access-control`, `/jwt-auth`, `/payment-testing`, `/pfp`,
  `/single-request-grabber`, or `/pwnfox` comparisons, load this skill if owned
  account/resource identity is unclear.
- After `/create-account`, browser setup, proxy mapping, linked-login/social
  account changes, integration connect/disconnect/reauthorization or visible
  capability changes, document creation, upload creation, order/checkout setup,
  or workspace creation, update the registry before handing work to child
  agents. A child that observes one of these changes must return the exact
  non-secret registry command or JSON patch in its handoff.
- When Ryushe says “integration profile” or asks to integrate onto a profile,
  use the active designated `integration-profile` account for that program.
  If none is active, first designate an existing owned account with
  `set-integration-profile`; never create, rename, or substitute a real email
  account without an explicit approved account record.
- Before any integration connect/create/reconnect/reauthorization, first read
  the inventory's existing provider records, then load `/bitwarden` and verify
  the selected account has an approved ready provider-specific `bitwarden:<item>`
  reference. Existing active owned provider-available accounts are preferred;
  the pool is limited to valid owned Bitwarden entries for that service type.
  An unknown or connected provider record is occupied, not silently reusable.
  If availability is not clear, stop before signup/connection creation, follow
  account-creation policy, and ask Ryushe for a new non-disposable email or
  credential decision. After a successful connection, immediately run
  `add-integration` for the exact account used. Its `external_account` must
  match the Bitwarden login identity—email when that login uses an email,
  otherwise its username—so the ledger identifies the exact provider account.
  Child handoffs must include that update command or patch.

## Stop Conditions

Stop and ask Ryushe before recording real secrets, non-owned private data,
personal account details outside the approved test identity, or destructive
cleanup assumptions that are not explicit.
