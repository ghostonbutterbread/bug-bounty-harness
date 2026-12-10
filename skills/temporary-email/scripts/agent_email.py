#!/usr/bin/env python3
"""Run the third-party ``agent-email`` CLI from agent shells, with a read-only ``show``.

``agent-email`` (npm ``@zaddy6/agentemail``) is installed under
``~/.npm-global/bin``, which agent shells do not have on PATH. This wrapper
finds it and passes every command through unchanged, except ``show``:
``agent-email show`` PATCHes unseen messages as seen with
``Content-Type: application/json``, which Mail.tm rejects (HTTP 415), so it
fails on exactly the unseen verification mail it exists to read. Here ``show``
reads the message with one GET using the inbox token from the agent-email
config, refreshes an expired token in memory only, and backs off on 429.
The npm package itself is not modified.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

FALLBACK_BIN = Path.home() / ".npm-global" / "bin" / "agent-email"
DEFAULT_API = "https://api.mail.tm"
MISSING_CLI = (
    "agent-email is not installed or not found (checked PATH and ~/.npm-global/bin). "
    "Ask Ryushe to install it (npm install -g @zaddy6/agentemail), or use the Mail.tm API "
    "directly: POST /accounts, POST /token, GET /messages, GET /messages/{id} (read-only)."
)


def find_cli() -> str | None:
    found = shutil.which("agent-email")
    if found:
        return found
    return str(FALLBACK_BIN) if FALLBACK_BIN.is_file() and os.access(FALLBACK_BIN, os.X_OK) else None


def config_path(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    if os.environ.get("AGENT_EMAIL_CONFIG"):
        return Path(os.environ["AGENT_EMAIL_CONFIG"]).expanduser()
    return Path.home() / ".config" / "agent-email" / "config.json"


def load_account(path: Path, identifier: str) -> tuple[str, dict[str, Any]]:
    """Resolve an inbox the same way agent-email does (email, or default/active/me)."""
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SystemExit(f"agent-email config not found: {path}; run `agent_email.py create` first") from None
    except json.JSONDecodeError:
        raise SystemExit(f"agent-email config is not valid JSON: {path}") from None
    accounts = config.get("accounts") if isinstance(config, dict) else None
    if not isinstance(accounts, dict):
        raise SystemExit(f"agent-email config has no accounts map: {path}")
    email = identifier
    if identifier.strip().lower() in {"default", "active", "me"}:
        email = config.get("activeEmail") or ""
    account = accounts.get(email)
    if not isinstance(account, dict) or not account.get("token"):
        raise SystemExit(f"inbox {identifier!r} is not configured; run `agent_email.py accounts list`")
    return str(config.get("apiBaseUrl") or DEFAULT_API).rstrip("/"), account


def request_json(url: str, *, token: str | None = None, body: dict[str, Any] | None = None, retries: int = 4) -> Any:
    headers = {"Accept": "application/ld+json, application/json;q=0.9"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    for attempt in range(retries + 1):
        request = urllib.request.Request(url, data=data, headers=headers, method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < retries:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                time.sleep(float(retry_after) if retry_after and retry_after.isdigit() else 2 ** attempt)
                continue
            raise


def show(identifier: str, message_id: str, explicit_config: str | None) -> dict[str, Any]:
    api, account = load_account(config_path(explicit_config), identifier)
    url = f"{api}/messages/{urllib.parse.quote(message_id, safe='')}"
    try:
        try:
            message = request_json(url, token=str(account["token"]))
        except urllib.error.HTTPError as exc:
            if exc.code != 401 or not account.get("password"):
                raise
            # Expired inbox token: get a fresh one for this read; the config is left unchanged.
            fresh = request_json(f"{api}/token", body={"address": account.get("email"), "password": account["password"]})
            message = request_json(url, token=str(fresh.get("token") or ""))
    except urllib.error.HTTPError as exc:
        return {"ok": False, "error": {"status": exc.code, "message": "Mail.tm refused the request"}}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": {"message": f"Mail.tm request failed: {exc.__class__.__name__}"}}
    return {"ok": True, "data": {"email": account.get("email"), "message": message, "markedSeen": False}}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["show"]:
        parser = argparse.ArgumentParser(prog="agent_email.py show", description="Read one message without marking it seen.")
        parser.add_argument("inbox", help="Inbox email address, or default/active/me")
        parser.add_argument("message_id")
        parser.add_argument("--config", help="agent-email config path (default: AGENT_EMAIL_CONFIG or ~/.config/agent-email/config.json)")
        args = parser.parse_args(argv[1:])
        result = show(args.inbox, args.message_id, args.config)
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 1
    cli = find_cli()
    if cli is None:
        print(MISSING_CLI, file=sys.stderr)
        return 127
    return subprocess.run([cli, *argv], check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
