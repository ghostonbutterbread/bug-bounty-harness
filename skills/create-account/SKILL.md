---
name: create-account
description: "Use when a test needs an owned account: reuse one that fits, else sign one up and record it."
---

# Create Account

**Reuse first.** Look in `/account-management` for an account we already have that fits the test (role, tenant, plan) and use that one.

**None fits, or the test needs one it can lose? Any agent may sign one up**, no need to ask first, unless the program's own rules say otherwise. Missing an account is never a reason to skip a test. Make only the accounts this test needs, usually one, or two for a cross-account check. Never create them in bulk.

**Our approved addresses come first** (`email-access-policy` has the list). The usual three: `ryushe@` and `ryushe+1` are the pair we keep, for IDOR and other two-account tests, and `ryushe+2` is the one to burn. Nothing on it free or right for the test? Use a `/temporary-email` inbox if the program allows disposable email, else ask Ryushe.

## Workflow

1. Confirm the program and signup target are in scope and account creation is allowed.
2. Check for a site-specific auth flow note under `references/site-flows/` before opening the browser.
3. Sign up the way the program tells you: its `testing-policy.md` and `program-policy.md` usually say which email to use and how to register. If they don't name an email, go by platform. `account_inventory.py show {program}` (or `init`, for a new program) prints which platform the program is on and its email domain; load `email-access-policy` for the approved addresses. Never use one platform's email on another platform's program unless that program asks for it, invitees and second accounts included.
4. Do not invent forwarded aliases beyond what `email-access-policy` allows. If the right platform has no free address left, don't borrow from another platform: use a temporary inbox if the program allows it, else ask Ryushe. Whenever you had to ask, log the answer in the program's `testing-policy.md`.
5. Sign up in a run-scoped `browser_provisioner.py request --task-owned` (or anon) browser, because a named-account profile lease needs the account recorded first (step 10). If the signup's bot check blocks stock Chromium, release that browser and request again with `--browser-engine cloak` (`chromium-test`, *CloakBrowser engine*).
6. CAPTCHA and Cloudflare prompt solving are allowed for approved setup/testing. Do not use solving for bulk account creation, spam, scraping, rate-limit evasion, denial of service, or disruptive traffic.
7. Read verification, login, and reset mail through `mail`, inside `email-access-policy`'s limits.
8. Give the mail up to five minutes, searching narrowly, then ask Ryushe if the code still is not available. If the signup can't be finished, log it with `blockers`, naming the test that's waiting, tell Ryushe with `agent-outreach`, and keep testing the rest.
9. Store credentials in Bitwarden. Record only account aliases and Bitwarden item references in local notes.
10. Load `/account-management` and record the non-secret account identity: alias, approved email/username, user ID if known, Bitwarden item reference, PwnFox color if mapped, and role/tenant. For a browser profile, add `--lifecycle active --browser-lease-enabled yes` (the lease refuses other lifecycles) and export its auth seed before requesting the named profile.

## Forwarded Login Codes

Mail for the approved platform addresses (Bugcrowd, HackerOne, Intigriti, YesWeHack) is forwarded to the approved mailbox. When creating an account or logging in with those aliases, get the one-time code or verification email there and use only the short-lived code in the active login step.

Only read mail needed for the active verification/login/reset flow. Never expose full message bodies, reset links, mailbox metadata beyond the needed code, or any unrelated email content. Do not pass Gmail access, mailbox sessions, credentials, cookies, or reusable secrets to child agents.

## Account Selection

When an existing account may be available, search Bitwarden by program/site name and approved alias. Use item names and usernames to identify the account, but never expose passwords, tokens, cookies, recovery codes, or private notes.

**Which ones can be burned:** nearly all of them. `account_inventory.py show {program}` lists them, and `account-testing-policy` has the rule. `ryushe@` and `ryushe+1` are for testing with, not losing.

## Site Flow Notes

Load only the matching site note:

- Canva: `references/site-flows/canva.md`

If no matching note exists, use the generic workflow and record any unusual auth steps after the run.

## Notes

- Keep personal Ryushe accounts separate from agent accounts.
- General agent accounts are for normal reusable testing.
- Never write passwords, cookies, bearer tokens, reset links, recovery codes, mailbox credentials, or private message bodies into chat, prompts, reports, or local notes.
- Use `/account-management` for reusable non-secret user IDs, PwnFox colors, and owned resource IDs created during setup.
