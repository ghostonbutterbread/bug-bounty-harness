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


# curl -v "* " informational lines captured from curl 8.5.0 (and older curl's h2h3 form)
INFO = (
    '* Added cookie sid="infocookiesecret" for domain app.example, path /, expire 0\n'
    '* Added cookie sid=""quotedcookiesecret"" for domain 127.0.0.1, path /, expire 0\n'
    "* [HTTP/2] [1] OPENED stream for https://app.example/path?token=openedsecret\n"
    "* Issue another request to this URL: 'https://app.example/next?code=issuesecret'\n"
    "* h2h3 [authorization: Bearer h2h3bearersecret]\n"
    "* h2h3 [cookie: sid=h2h3cookiesecret]\n"
    "* h2h3 [:path: /cb?code=h2h3pathsecret]\n"
    "* unclassified ?=emptynamesecret\n"
    "* Connected to app.example (127.0.0.1) port 443\n"
)
INFO_SECRETS = ("infocookiesecret", "quotedcookiesecret", "openedsecret", "issuesecret", "h2h3bearersecret",
                "h2h3cookiesecret", "h2h3pathsecret", "emptynamesecret")


def test_curl_verbose_info_lines_are_masked():
    masked = _module().mask_text(INFO)
    for secret in INFO_SECRETS:
        assert secret not in masked, secret
    assert '* Added cookie sid="REDACTED" for domain app.example, path /, expire 0\n' in masked
    assert '* Added cookie sid="REDACTED" for domain 127.0.0.1, path /, expire 0\n' in masked
    assert "* [HTTP/2] [1] OPENED stream for https://app.example/path?token=REDACTED\n" in masked
    assert "* Issue another request to this URL: 'https://app.example/next?code=REDACTED'\n" in masked
    assert "* h2h3 [authorization: Bearer REDACTED]\n" in masked
    assert "* h2h3 [cookie: sid=REDACTED]\n" in masked
    assert "* h2h3 [:path: /cb?code=REDACTED]\n" in masked
    assert "* unclassified ?REDACTED\n" in masked
    assert "* Connected to app.example (127.0.0.1) port 443\n" in masked


def test_indented_lines_are_masked_only_after_a_sensitive_header():
    text = "Cookie: sid=a1secret\r\n folded-secret\r\nAccept: */*\r\n indented-kept\r\n"
    assert _module().mask_text(text) == "Cookie: sid=REDACTED\r\n REDACTED\r\nAccept: */*\r\n indented-kept\r\n"


def test_url_passwords_on_verbose_info_lines_are_masked():
    module = _module()
    redirect = "* Issue another request to this URL: 'http://carol:pw-S3CRET@127.0.0.1:8099/next?code=abc'\n"
    stream = "* [HTTP/2] [1] OPENED stream for http://bob:pw-S3CRET@127.0.0.1:8099/h2?x=1\n"
    for line in (redirect, stream):
        masked = module.mask_text(line)
        assert "pw-S3CRET" not in masked
        assert ":REDACTED@127.0.0.1" in masked
    assert module._mask_url("https://u:pw-S3CRET@host.test/p?q=1") == "https://u:REDACTED@host.test/p?q=REDACTED"
