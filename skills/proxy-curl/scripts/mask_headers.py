#!/usr/bin/env python3
"""Mask secret values in an HTTP header dump before it is saved as evidence.

Reads a curl ``-D``/``--include`` header block (or any raw header text) from a
file or stdin and writes it with secret values replaced by ``REDACTED``:

- ``Set-Cookie``: the cookie value is masked; its name and attributes (Path,
  Domain, Expires, Secure, HttpOnly, SameSite, ...) are kept as evidence.
- ``Cookie``: every value is masked; names are kept.
- ``Authorization`` / ``Proxy-Authorization``: the scheme is kept, the
  credential masked.
- ``Location`` / ``Content-Location`` / ``Refresh``: query- and
  fragment-parameter values are masked; names are kept.
- Any header whose name looks secret-bearing (token, secret, session, csrf,
  xsrf, api-key, auth, signature): the whole value is masked.

Status lines and all other headers pass through unchanged. Use it so raw
session values never land in a shared run directory::

    curl -sS -D - -o "$SCRATCH/body" ... | bbh skills/proxy-curl/scripts/mask_headers.py > "$EVIDENCE/tag.hdr"
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MASK = "REDACTED"
_SECRET_NAME = re.compile(r"token|secret|session|csrf|xsrf|api[-_]?key|auth|signature|password", re.I)
_HEADER = re.compile(r"^(?P<lead>\s*<?\s*)(?P<name>[!#$%&'*+.^_`|~0-9A-Za-z-]+)(?P<sep>\s*:\s*)(?P<value>.*?)(?P<eol>\r?\n?)$")
_QUERY_VALUE = re.compile(r"([?&;#][^=&#\s]+=)[^&#\s]*")
_PASS_THROUGH = {"www-authenticate", "proxy-authenticate"}


def _mask_set_cookie(value: str) -> str:
    first, sep, attributes = value.partition(";")
    name, eq, _ = first.partition("=")
    masked = f"{name}={MASK}" if eq else MASK
    return masked + sep + attributes


def _mask_cookie(value: str) -> str:
    parts = []
    for pair in value.split(";"):
        name, eq, _ = pair.partition("=")
        parts.append(f"{name}={MASK}" if eq else (pair if not pair.strip() else MASK))
    return ";".join(parts)


def _mask_authorization(value: str) -> str:
    scheme, space, credential = value.strip().partition(" ")
    return f"{scheme} {MASK}" if space and credential else MASK


def mask_line(line: str) -> str:
    match = _HEADER.match(line)
    if not match or line.lstrip().upper().startswith("HTTP/"):
        return line
    name = match["name"].lower()
    if name in _PASS_THROUGH:
        return line
    value = match["value"]
    if name == "set-cookie":
        value = _mask_set_cookie(value)
    elif name == "cookie":
        value = _mask_cookie(value)
    elif name in {"authorization", "proxy-authorization"}:
        value = _mask_authorization(value)
    elif name in {"location", "content-location", "refresh"}:
        value = _QUERY_VALUE.sub(lambda m: m.group(1) + MASK, value)
    elif _SECRET_NAME.search(name):
        value = MASK
    else:
        return line
    return f"{match['lead']}{match['name']}{match['sep']}{value}{match['eol']}"


def mask_text(text: str) -> str:
    return "".join(mask_line(line) for line in text.splitlines(keepends=True))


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
