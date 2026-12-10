# Temporary Email Scripts

## `agent_email.py`

- **Purpose:** Run the third-party `agent-email` CLI (npm `@zaddy6/agentemail`)
  from agent shells, where `~/.npm-global/bin` is not on PATH, and read one
  message without the CLI's failing mark-as-seen PATCH.
- **Inputs:** Any `agent-email` command line; `show <inbox> <messageId>
  [--config PATH]` is handled locally.
- **Outputs:** The CLI's own output; `show` prints `{"ok": ..., "data":
  {"email", "message", "markedSeen": false}}`.
- **Mutates:** Pass-through commands mutate what `agent-email` mutates
  (mailboxes, its config). `show` sends only GET requests (plus `POST /token`
  when the stored inbox token expired) and never rewrites the config.
- **Network:** Mail.tm API only (`apiBaseUrl` from the agent-email config).
- **Missing CLI:** exits 127 naming the install command (an operator host
  change) and the direct Mail.tm API fallback.
- **Example:** `bbh skills/temporary-email/scripts/agent_email.py show active <messageId>`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_temporary_email_wrapper.py -q`
- **Owner/scope:** Temporary Email skill. The npm package is third-party and is
  not patched.
- **Last verified:** 2026-12-10.
