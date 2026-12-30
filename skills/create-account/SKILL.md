---
name: create-account
description: "Use when a test needs an owned account: reuse one that fits, else sign one up and record it."
---

# Create Account

**Reuse first.** Look in `/account-management` for an account we already have that fits the test (role, tenant, plan) and use that one.

**None fits? Any agent may sign one up**, no need to ask first, unless the program's own rules say otherwise. Make only the accounts this test needs, usually one, or two for a cross-account check. Never create them in bulk. For a disposable inbox, use `/temporary-email`.

## Workflow

1. Confirm the program and signup target are in scope and account creation is allowed.
2. Check for a site-specific auth flow note under `references/site-flows/` before opening the browser.
3. Sign up the way the program tells you: its `testing-policy.md` and `program-policy.md` usually say which email to use and how to register. If they don't name an email, go by platform. `account_inventory.py show {program}` (or `init`, for a new program) prints which platform the program is on and its email domain; load `email-access-policy` for the approved addresses. Never use one platform's email on another platform's program unless that program asks for it, invitees and second accounts included.
4. Do not invent forwarded aliases beyond what `email-access-policy` allows. If the right platform has no free address left, ask Ryushe for one instead of borrowing from another platform. Whenever you had to ask, log the answer in the program's `testing-policy.md`.
5. Sign up in a run-scoped `browser_provisioner.py request --task-owned` (or anon) browser, because a named-account profile lease needs the account recorded first (step 10). If the signup's bot check blocks stock Chromium, release that browser and request again with `--browser-engine cloak` (`chromium-test`, *CloakBrowser engine*).
6. CAPTCHA and Cloudflare prompt solving are allowed for approved setup/testing. Do not use solving for bulk account creation, spam, scraping, rate-limit evasion, denial of service, or disruptive traffic.
7. Read verification, login, and reset mail through `mail`, inside `email-access-policy`'s limits.
8. Give the mail up to five minutes, searching narrowly, then ask Ryushe if the code still is not available.
9. Store credentials in Bitwarden. Record only account aliases and Bitwarden item references in local notes.
10. Load `/account-management` and record the non-secret account identity: alias, approved email/username, user ID if known, Bitwarden item reference, PwnFox color if mapped, role/tenant, and destructible status. For a browser profile, add `--lifecycle active --browser-lease-enabled yes` (the lease refuses other lifecycles) and export its auth seed before requesting the named profile.

## Forwarded Login Codes

Mail for the approved platform addresses (Bugcrowd, HackerOne, Intigriti, YesWeHack) is forwarded to the approved mailbox. When creating an account or logging in with those aliases, get the one-time code or verification email there and use only the short-lived code in the active login step.

Only read mail needed for the active verification/login/reset flow. Never expose full message bodies, reset links, mailbox metadata beyond the needed code, or any unrelated email content. Do not pass Gmail access, mailbox sessions, credentials, cookies, or reusable secrets to child agents.

## Account Selection

When an existing account may be available, search Bitwarden by program/site name and approved alias. Use item names and usernames to identify the account, but never expose passwords, tokens, cookies, recovery codes, or private notes.

Destructible status:

- `ryushe+demo@...` accounts are destructible by naming convention.
- `isyphinbots@gmail.com` is an approved destructible account.
- `ryushe+ai`, `ryushe+ai1`, `ryushe+ai2`, and `ryushe+ai3` style accounts are reusable/general test accounts and are not destructible unless stored metadata explicitly says `destructible: yes`.
- Any account without a clear alias or stored destructible metadata defaults to `destructible: no`.

If the test may delete, burn, rate-limit, suspend, or permanently alter an account, use only an account marked destructible. Otherwise stop and ask Ryushe.

## Site Flow Notes

Load only the matching site note:

- Canva: `references/site-flows/canva.md`

If no matching note exists, use the generic workflow and record any unusual auth steps after the run.

## Notes

- Keep personal Ryushe accounts separate from agent accounts.
- General agent accounts are for normal reusable testing.
- If a test will permanently delete or burn an account, create a disposable account instead with `/temporary-email`.
- Treat `ryushe+demo@...` as the reusable destructible-account naming pattern for owned test flows.
- Treat `isyphinbots@gmail.com` as destructible when selected from Bitwarden for owned test flows.
- Never write passwords, cookies, bearer tokens, reset links, recovery codes, mailbox credentials, or private message bodies into chat, prompts, reports, or local notes.
- Use `/account-management` for reusable non-secret user IDs, PwnFox colors, and owned resource IDs created during setup.
