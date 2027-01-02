---
name: temporary-email
description: "Create and read disposable Mail.tm inboxes for owned test account setup."
---

# Temporary Email

Use when Codex or Claude needs a disposable inbox for an owned target account.

**Policy:** load `email-access-policy` before creating an inbox; it owns which
email identity a test account uses. Our approved addresses come first: make an inbox
only when none of them is free or right for the test.

This skill only manages temporary inboxes and verification mail. It does not manage Ghost's Gmail and it does not create durable researcher accounts.

Accounts made with a temporary inbox can be burned, like nearly every account we own (`account-testing-policy`).

## Commands

`agent-email` (npm `@zaddy6/agentemail`) is not on agent PATH. Run it through
the BBH wrapper, which finds it or prints the install and direct Mail.tm API
fallback:

```bash
bbh skills/temporary-email/scripts/agent_email.py create
bbh skills/temporary-email/scripts/agent_email.py read <email|active> --limit 10
bbh skills/temporary-email/scripts/agent_email.py read <email|active> --wait 60 --interval 3
bbh skills/temporary-email/scripts/agent_email.py show <email|active> <messageId>
bbh skills/temporary-email/scripts/agent_email.py accounts list
```

Use the wrapper's `show` (a read-only GET with 429 backoff): raw
`agent-email show` fails with HTTP 415 on unseen mail because it marks the
message seen with a content type Mail.tm rejects.

## Rules

1. Confirm disposable email is not explicitly prohibited for the target workflow.
2. Use temporary inboxes when Ryushe asks for a temporary account or when a workflow needs an account that may be burned.
3. If the target blocks or rejects the temporary email domain, stop and tell Ryushe the domain was blocked. Wait for Ryushe to provide an email address; do not try alternate disposable providers or bypass the block.
4. Read only owned temporary inboxes created for testing.
5. Store resulting target-account credentials in Bitwarden when an account is created.
6. Record only the account alias, email reference, target, purpose, and Bitwarden item reference in notes.
7. Do not paste mailbox passwords, target passwords, tokens, cookies, reset links, verification links, codes, or private message bodies into chat, prompts, findings, or reports.

## Account Note Format

When creating or recording an inbox/account, include:

```text
Account alias:
Email reference:
Target/program:
Purpose:
Credential store item:
Cleanup notes:
```

## Stop Conditions

Stop and ask Ryushe if the target blocks the generated temporary email domain, requires phone/KYC, payment, SSO, a pre-approved account, or explicitly bans disposable email. Log what's waiting and keep testing the rest. Needing an account you can lose is not a reason to stop: sign one up (`create-account`).

Scripts: [`scripts/README.md`](scripts/README.md).
