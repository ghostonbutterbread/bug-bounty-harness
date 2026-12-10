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
)
# curl -v: request side is "> ", response side "< ", HTTP/2 request headers are "* [HTTP/2] [n] [...]"
VERBOSE = (
    "* [HTTP/2] [1] [:method: GET]\n"
    "* [HTTP/2] [1] [:path: /cb?code=h2codesecret&x=1]\n"
    "* [HTTP/2] [1] [authorization: Bearer h2bearersecret]\n"
    "* [HTTP/2] [1] [cookie: sid=h2cookiesecret]\n"
    "> GET /cb?code=reqlinesecret HTTP/2\n"
    "> Host: app.example\n"
    "> Cookie: a=cookiesecret1; b=cookiesecret2\n"
    "> Authorization: Bearer bearersecret\n"
    ">\n"
    "< HTTP/2 302\n"
    "< set-cookie: sid=respsecret; Path=/\n"
    "< location: /next?token=locsecret\n"
)
SECRETS = ("eyJsecretvalue", "abc123secret", "oauthcodesecret", "statesecret", "fragsecret", "csrfsecret")
VERBOSE_SECRETS = ("h2codesecret", "h2bearersecret", "h2cookiesecret", "reqlinesecret", "cookiesecret1",
                   "cookiesecret2", "bearersecret", "respsecret", "locsecret")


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
    # status line, ordinary headers and auth challenges pass through
    assert masked.startswith("HTTP/2 302\r\ncontent-type: text/html\r\n")
    assert 'www-authenticate: Bearer realm="api"\r\n' in masked


def test_cli_reads_stdin_and_writes_an_output_file(tmp_path):
    out = tmp_path / "tag.hdr"
    subprocess.run([sys.executable, str(SCRIPT), "-o", str(out)], input=DUMP, text=True, check=True)
    text = out.read_text(encoding="utf-8")
    assert "dsc=REDACTED" in text
    assert not any(secret in text for secret in SECRETS)


def test_verbose_request_side_and_http2_info_lines_are_masked():
    masked = _module().mask_text(VERBOSE)
    for secret in VERBOSE_SECRETS:
        assert secret not in masked, secret
    assert "* [HTTP/2] [1] [:path: /cb?code=REDACTED&x=REDACTED]\n" in masked
    assert "* [HTTP/2] [1] [authorization: Bearer REDACTED]\n" in masked
    assert "* [HTTP/2] [1] [cookie: sid=REDACTED]\n" in masked
    assert "* [HTTP/2] [1] [:method: GET]\n" in masked
    assert "> GET /cb?code=REDACTED HTTP/2\n" in masked
    assert "> Cookie: a=REDACTED; b=REDACTED\n" in masked
    assert "> Authorization: Bearer REDACTED\n" in masked
    assert "> Host: app.example\n" in masked
    assert "< set-cookie: sid=REDACTED; Path=/\n" in masked
    assert "< location: /next?token=REDACTED\n" in masked


def test_folded_lines_joined_cookies_and_empty_values():
    module = _module()
    folded = "X-Api-Key: firstsecret\r\n\tfoldedsecret\r\nX-Other: kept\r\n continued-kept\r\n"
    masked = module.mask_text(folded)
    assert "firstsecret" not in masked and "foldedsecret" not in masked
    assert masked == "X-Api-Key: REDACTED\r\n\tREDACTED\r\nX-Other: kept\r\n continued-kept\r\n"
    joined = "Set-Cookie: a=onesecret; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, b=twosecret; HttpOnly\r\n"
    assert module.mask_text(joined) == (
        "Set-Cookie: a=REDACTED; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, b=REDACTED; HttpOnly\r\n")
    empty = "X-Empty:\r\nCookie: sid=nextsecret\r\n"
    assert module.mask_text(empty) == "X-Empty:\r\nCookie: sid=REDACTED\r\n"
