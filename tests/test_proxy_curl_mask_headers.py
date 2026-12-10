"""Header dumps saved as evidence must not carry live session values."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "proxy-curl" / "scripts" / "mask_headers.py"

DUMP = (
    "HTTP/2 302\r\n"
    "content-type: text/html\r\n"
    "set-cookie: cloud.session.token=eyJsecretvalue; Path=/; Secure; HttpOnly; SameSite=Lax\r\n"
    "Set-Cookie: dsc=abc123secret; Domain=.app.example; Max-Age=3600\r\n"
    "location: https://app.example/cb?code=oauthcodesecret&state=statesecret#access_token=fragsecret\r\n"
    "x-csrf-token: csrfsecret\r\n"
    "www-authenticate: Bearer realm=\"api\"\r\n"
    "\r\n"
    "< Cookie: a=cookiesecret1; b=cookiesecret2\n"
    "< Authorization: Bearer bearersecret\n"
)
SECRETS = ("eyJsecretvalue", "abc123secret", "oauthcodesecret", "statesecret", "fragsecret",
           "csrfsecret", "cookiesecret1", "cookiesecret2", "bearersecret")


def _module():
    spec = importlib.util.spec_from_file_location("mask_headers", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_secret_values_are_masked_and_evidence_shape_is_kept():
    masked = _module().mask_text(DUMP)
    for secret in SECRETS:
        assert secret not in masked, secret
    assert "set-cookie: cloud.session.token=REDACTED; Path=/; Secure; HttpOnly; SameSite=Lax\r\n" in masked
    assert "Set-Cookie: dsc=REDACTED; Domain=.app.example; Max-Age=3600\r\n" in masked
    assert "location: https://app.example/cb?code=REDACTED&state=REDACTED#access_token=REDACTED\r\n" in masked
    assert "x-csrf-token: REDACTED\r\n" in masked
    assert "< Cookie: a=REDACTED; b=REDACTED\n" in masked
    assert "< Authorization: Bearer REDACTED\n" in masked
    # status line, ordinary headers and auth challenges pass through
    assert masked.startswith("HTTP/2 302\r\ncontent-type: text/html\r\n")
    assert 'www-authenticate: Bearer realm="api"\r\n' in masked


def test_cli_reads_stdin_and_writes_an_output_file(tmp_path):
    out = tmp_path / "tag.hdr"
    subprocess.run([sys.executable, str(SCRIPT), "-o", str(out)], input=DUMP, text=True, check=True)
    text = out.read_text(encoding="utf-8")
    assert "dsc=REDACTED" in text
    assert not any(secret in text for secret in SECRETS)
