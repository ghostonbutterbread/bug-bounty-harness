#!/usr/bin/env python3
"""Mask secret values in a curl header dump before it is saved as evidence.

Supported input: curl ``-D``/``--dump-header`` and ``-i``/``--include`` header
blocks, and ``-v`` output (``> `` request lines, ``< `` response lines, and
``* `` informational lines). Other
formats (``--trace-ascii``, HAR, proxy exports) are not parsed; do not rely on
this script for them. Secret values become ``REDACTED``:

- ``Set-Cookie``: each cookie's value is masked (comma-joined cookies are split
  first); names and attributes (Path, Domain, Expires, Secure, HttpOnly,
  SameSite, ...) are kept as evidence.
- ``Cookie``: every value is masked; names are kept.
- ``Authorization`` / ``Proxy-Authorization``: the scheme is kept, the
  credential masked.
- URLs in request lines, ``:path``, ``Location``, ``Content-Location`` and
  ``Refresh``: query- and fragment-parameter values are masked; names are kept.
- Any header whose name looks secret-bearing (token, secret, session, csrf,
  xsrf, api-key, auth, signature, password): the whole value is masked.
- A folded (indented) continuation line after any of those headers is masked
  whole; other indented lines pass through unchanged.
- ``* `` informational lines (curl ``-v``): bracketed header pairs
  (``[HTTP/2] [n] [name: value]``, older ``h2h3 [name: value]``) follow the rules
  above, cookie-engine notes (``Added cookie sid="..."``) are masked, URL query
  and fragment values are masked, and any remaining ``=value`` after a ``?`` that
  cannot be classified masks the whole query.

Status lines and other headers pass through unchanged. Response bodies and
secrets under unrecognized header names are not detected. Use it so raw session
values never land in a shared run directory::

    curl -sS -D - -o "$SCRATCH/body" ... | bbh skills/proxy-curl/scripts/mask_headers.py > "$EVIDENCE/tag.hdr"
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MASK = "REDACTED"
_TOKEN = r":?[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_SECRET_NAME = re.compile(r"token|secret|session|csrf|xsrf|api[-_]?key|auth|signature|password", re.I)
_HEADER = re.compile(rf"^(?P<lead>[<>] )?(?P<name>{_TOKEN})(?P<sep>[ \t]*:[ \t]*)(?P<value>[^\r\n]*)(?P<eol>\r?\n?)$")
# curl -v informational lines ("* ...") carry header pairs in brackets
# ("* [HTTP/2] [1] [authorization: ...]", older "* h2h3 [cookie: ...]"), cookie-engine
# notes ('* Added cookie sid="..."'), and URLs ("OPENED stream for https://...?token=",
# "Issue another request to this URL: '...?code='").
_INFO_LINE = re.compile(r"^\*[ \t]")
_BRACKET_PAIR = re.compile(rf"\[(?P<name>{_TOKEN})(?P<sep>[ \t]*:[ \t]*)(?P<value>[^\r\n]*)\]")
# curl prints 'Added cookie name="VALUE" for domain ...'; VALUE may itself contain quotes.
_INFO_COOKIE = re.compile(
    r"(?i)(\bcookie[ \t]+[^\s=;\"']+=)(.*?(?=[ \t]+for[ \t]+domain\b)|\"[^\"]*\"|[^\s;,]*)")
_INFO_QUERY_VALUE = re.compile(r"([?&;#][^=&#\s'\"\]]+=)[^&#\s'\"\]]*")
_QUERY_TOKEN = re.compile(r"\?[^\s'\"\]]*")
_UNMASKED_VALUE = re.compile(r"=(?!REDACTED)[^&#]")
_REQUEST_LINE = re.compile(r"^(?P<lead>[<>] )?(?P<method>[A-Z]+) (?P<target>\S+) (?P<rest>HTTP/[^\r\n]*)(?P<eol>\r?\n?)$")
_CONTINUATION = re.compile(r"^(?P<lead>[<>] )?(?P<ws>[ \t]+)(?P<value>\S[^\r\n]*)(?P<eol>\r?\n?)$")
_QUERY_VALUE = re.compile(r"([?&;#][^=&#\s]+=)[^&#\s]*")
# user:password@ in a URL (curl -v "* " lines repeat it on redirects and HTTP/2 streams).
_URL_USERINFO = re.compile(r"(//[^/@\s:'\"]*:)[^@\s/'\"]*@")
_COOKIE_SPLIT = re.compile(r", (?=[^;=]+=)")
_URL_HEADERS = {":path", "location", "content-location", "refresh"}
_PASS_THROUGH = {"www-authenticate", "proxy-authenticate"}


def _mask_one_set_cookie(value: str) -> str:
    first, sep, attributes = value.partition(";")
    name, eq, _ = first.partition("=")
    masked = f"{name}={MASK}" if eq else MASK
    return masked + sep + attributes


def _mask_set_cookie(value: str) -> str:
    return ", ".join(_mask_one_set_cookie(part) for part in _COOKIE_SPLIT.split(value))


def _mask_cookie(value: str) -> str:
    parts = []
    for pair in value.split(";"):
        name, eq, _ = pair.partition("=")
        parts.append(f"{name}={MASK}" if eq else (pair if not pair.strip() else MASK))
    return ";".join(parts)


def _mask_authorization(value: str) -> str:
    scheme, space, credential = value.strip().partition(" ")
    return f"{scheme} {MASK}" if space and credential else MASK


def _mask_url(value: str) -> str:
    value = _URL_USERINFO.sub(lambda m: m.group(1) + MASK + "@", value)
    return _QUERY_VALUE.sub(lambda m: m.group(1) + MASK, value)


def mask_value(name: str, value: str) -> str | None:
    """Return the masked value, or None when this header is not sensitive."""
    name = name.lower()
    if name in _PASS_THROUGH:
        return None
    if name == "set-cookie":
        return _mask_set_cookie(value)
    if name == "cookie":
        return _mask_cookie(value)
    if name in {"authorization", "proxy-authorization"}:
        return _mask_authorization(value)
    if name in _URL_HEADERS:
        return _mask_url(value)
    if _SECRET_NAME.search(name):
        return MASK
    return None


def _mask_bracket_pair(match: re.Match[str]) -> str:
    masked = mask_value(match["name"], match["value"])
    if masked is None:
        return match.group(0)
    return f"[{match['name']}{match['sep']}{masked}]"


def _fail_closed_query(match: re.Match[str]) -> str:
    token = match.group(0)
    return "?" + MASK if _UNMASKED_VALUE.search(token) else token


def mask_info_line(line: str) -> str:
    """Mask a curl -v "* " line: bracketed header pairs, cookie notes, URL values."""
    line = _BRACKET_PAIR.sub(_mask_bracket_pair, line)
    line = _URL_USERINFO.sub(lambda m: m.group(1) + MASK + "@", line)
    line = _INFO_COOKIE.sub(lambda m: m.group(1) + (f'"{MASK}"' if m.group(2).startswith('"') else MASK), line)
    line = _INFO_QUERY_VALUE.sub(lambda m: m.group(1) + MASK, line)
    # Anything after a "?" that still carries an unmasked "=value" is masked whole.
    return _QUERY_TOKEN.sub(_fail_closed_query, line)


def mask_text(text: str) -> str:
    out: list[str] = []
    after_sensitive = False
    for line in text.splitlines(keepends=True):
        if _INFO_LINE.match(line):
            after_sensitive = False
            out.append(mask_info_line(line))
            continue
        continuation = _CONTINUATION.match(line)
        if continuation:
            if after_sensitive:
                line = f"{continuation['lead'] or ''}{continuation['ws']}{MASK}{continuation['eol']}"
            out.append(line)
            continue
        after_sensitive = False
        if line.lstrip("<> ").upper().startswith("HTTP/"):
            out.append(line)
            continue
        request = _REQUEST_LINE.match(line)
        if request:
            out.append(f"{request['lead'] or ''}{request['method']} {_mask_url(request['target'])} "
                       f"{request['rest']}{request['eol']}")
            continue
        header = _HEADER.match(line)
        if header:
            masked = mask_value(header["name"], header["value"])
            if masked is not None:
                after_sensitive = True
                line = f"{header['lead'] or ''}{header['name']}{header['sep']}{masked}{header['eol']}"
        out.append(line)
    return "".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("input", nargs="?", help="header dump file; stdin when omitted or '-'")
    parser.add_argument("-o", "--output", help="write the masked dump here instead of stdout")
    args = parser.parse_args(argv)
    if args.input and args.input != "-":
        text = Path(args.input).read_text(encoding="utf-8", errors="replace")
    else:
        text = sys.stdin.read()
    masked = mask_text(text)
    if args.output:
        Path(args.output).write_text(masked, encoding="utf-8")
    else:
        sys.stdout.write(masked)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
