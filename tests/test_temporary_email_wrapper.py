"""temporary-email agent_email.py wrapper (synthetic config and fake HTTP only)."""

from __future__ import annotations

import importlib.util
import io
import json
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "temporary-email" / "scripts" / "agent_email.py"


def load():
    spec = importlib.util.spec_from_file_location("agent_email_wrapper", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def write_config(tmp_path: Path) -> Path:
    path = tmp_path / "config.json"
    path.write_text(json.dumps({
        "version": 1, "apiBaseUrl": "https://mail.example.test", "activeEmail": "inbox@example.test",
        "accounts": {"inbox@example.test": {"email": "inbox@example.test", "password": "synthetic-pass",
                                             "token": "synthetic-old-token"}},
    }))
    return path


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


def test_missing_cli_names_install_and_direct_api_fallback(tmp_path, monkeypatch, capsys):
    # PC-20260914-225804-5c47ae1b: agent-email lives outside agent PATH.
    module = load()
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(module, "FALLBACK_BIN", tmp_path / "missing" / "agent-email")
    assert module.main(["create"]) == 127
    err = capsys.readouterr().err
    assert "npm install -g @zaddy6/agentemail" in err and "GET /messages/{id}" in err


def test_commands_other_than_show_pass_through_to_the_fallback_binary(tmp_path, monkeypatch):
    module = load()
    fake = tmp_path / "bin" / "agent-email"
    fake.parent.mkdir()
    fake.write_text(f"#!/bin/sh\necho \"$@\" > {tmp_path / 'argv'}\nexit 3\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.setattr(module, "FALLBACK_BIN", fake)
    assert module.main(["read", "inbox@example.test", "--limit", "5"]) == 3
    assert (tmp_path / "argv").read_text().strip() == "read inbox@example.test --limit 5"


def test_show_reads_without_patching_refreshes_token_in_memory_and_backs_off(tmp_path, monkeypatch, capsys):
    # PC-20261126-181857-ae1c0543: agent-email show PATCHes with the wrong content type (415).
    module = load()
    config = write_config(tmp_path)
    before = config.read_text()
    calls = []
    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)

    def fake_urlopen(request, timeout=0):
        calls.append((request.get_method(), request.full_url, request.headers.get("Authorization")))
        if request.full_url.endswith("/token"):
            return Response(json.dumps({"token": "synthetic-new-token"}).encode())
        if request.headers.get("Authorization") == "Bearer synthetic-old-token":
            raise urllib.error.HTTPError(request.full_url, 401, "expired", {}, None)
        if len([c for c in calls if c[0] == "GET"]) == 2:
            raise urllib.error.HTTPError(request.full_url, 429, "slow down", {}, None)
        return Response(json.dumps({"id": "m1", "seen": False, "text": "fixture body"}).encode())

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    assert module.main(["show", "active", "m1", "--config", str(config)]) == 0

    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True and result["data"]["message"]["text"] == "fixture body"
    assert result["data"]["markedSeen"] is False
    assert {method for method, _, _ in calls} == {"GET", "POST"}  # never PATCH
    assert calls[-1] == ("GET", "https://mail.example.test/messages/m1", "Bearer synthetic-new-token")
    assert config.read_text() == before
