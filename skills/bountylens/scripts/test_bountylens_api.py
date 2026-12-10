"""Offline tests for bountylens_api --check; urlopen is faked, no API traffic."""
from __future__ import annotations

import importlib.util
import io
import sys
import urllib.error
from pathlib import Path

import pytest

SCRIPT = Path(__file__).with_name("bountylens_api.py")
FAKE_KEY = "synthetic-key-not-real"


def load():
    spec = importlib.util.spec_from_file_location("bountylens_api_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.delenv("BOUNTYLENS_API_KEY", raising=False)
    monkeypatch.delenv("BOUNTYLENS_URL", raising=False)
    env = tmp_path / ".env"
    env.write_text(f"BOUNTYLENS_API_KEY={FAKE_KEY}\nBOUNTYLENS_URL=https://bountylens.invalid\n")
    module = load()
    return module, env


class _Resp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_check_reports_auth_ok_with_one_authenticated_get(api, monkeypatch, capsys):
    module, env = api
    seen = []

    def fake_urlopen(req, timeout=None):
        seen.append((req.get_method(), req.full_url, req.get_header("Authorization")))
        return _Resp(b"{}")

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    assert module.main(["--check", "--env-file", str(env)]) == 0
    assert seen == [("GET", "https://bountylens.invalid/api/v1/stats", f"Bearer {FAKE_KEY}")]
    out = capsys.readouterr()
    assert "auth OK" in out.out
    assert FAKE_KEY not in out.out + out.err


@pytest.mark.parametrize("code", [401, 403])
def test_check_unauthorized_exits_2_with_recovery(api, monkeypatch, capsys, code):
    module, env = api

    def fake_urlopen(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, code, "Unauthorized", {}, io.BytesIO(b""))

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    assert module.main(["--check", "--env-file", str(env)]) == module.AUTH_FAILED_EXIT
    err = capsys.readouterr().err
    assert "auth FAILED" in err and "/pullscope" in err and "rotate BOUNTYLENS_API_KEY" in err
    assert FAKE_KEY not in err


def test_check_network_failure_is_not_reported_as_ok(api, monkeypatch, capsys):
    module, env = api

    def fake_urlopen(req, timeout=None):
        raise urllib.error.URLError("synthetic offline")

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    assert module.main(["--check", "--env-file", str(env)]) == 1
    captured = capsys.readouterr()
    assert "not verified" in captured.err and "auth OK" not in captured.out
