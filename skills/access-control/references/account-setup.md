# Access Control Account Setup

Access-control testing needs owned accounts/resources with clear role and tenant.

## Before Testing

- Confirm the program allows authenticated testing.
- Use owned accounts only.
- Prefer at least two same-role accounts for horizontal IDOR/BOLA. `ryushe@` and `ryushe+1` are the usual pair, with `ryushe+2` for anything that could lose the account.
- Prefer one low-privileged and one owned higher-privileged baseline for vertical checks.
- Prefer two owned orgs/workspaces/projects for tenant isolation checks.
- Create reversible, low-impact resources for testing: drafts, test files, private projects, test orders where allowed, private profile/media objects.
- Nearly every account we own can be burned: `account_inventory.py show {program}` lists them, and `account-testing-policy` has the rule.
- No account fits a destructive flow? Sign one up with `/create-account` instead of skipping the test.

## Stored Context

Look for account/session notes under:

```text
$HARNESS_SHARED_BASE/{program}/credentials/
```

Known shared convention:

```text
~/Shared/bounty_recon/{program}/credentials/
```

Never print, persist to findings, or paste raw cookies, passwords, bearer tokens, auth headers, or session values into chat.

## If Accounts Are Missing

Use existing owned accounts when available, else sign one up with `/create-account`. Load `/temporary-email` only when a disposable inbox is needed. Do not improvise signup, credential handling, CAPTCHA handling, or password-manager writes inside `/access-control`.

If scope, ownership or policy is unclear, ask Ryushe about that account and keep testing with the others.

Capture what is needed:

- program
- target domain/app
- required account count
- role mix needed
- tenant/workspace/project count needed
- resource types needed
- whether the test may delete or lock an account
- whether email/phone/payment verification is required
- exact safe test resources to create

Expected `/temporary-email` return data when a disposable account is created:

- account aliases, not raw credentials
- email reference
- role, tenant, workspace, org, project, and resource relationships
- inbox reference
- Bitwarden or credential-store item reference
- cleanup notes
- blockers and manual steps
