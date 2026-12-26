"""Checks that only need the recorded responses. A finding here is a lead, never proof."""
from __future__ import annotations

import re
from typing import Iterator
from urllib.parse import parse_qsl, urlsplit

from .capture import Entry, Recording, is_html

CALLBACK = re.compile(r"^\s*(?:/\*.*?\*/)?\s*(?:typeof\s+)?([\w$.]{2,80})\s*(?:===|&&|\()", re.S)
NONCE = re.compile(r"'nonce-([^']+)'")


def directives(csp: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in re.split(r"[;,]", csp):
        words = part.split()
        if words:
            out.setdefault(words[0].lower(), words[1:])
    return out


def policy(page: Entry) -> dict[str, list[str]]:
    """The page's whole CSP, from the header and from a meta tag."""
    meta = re.search(r"<meta[^>]+content-security-policy[^>]+content=(\"|')(.*?)\1", page.text, re.I | re.S)
    return directives(page.headers.get("content-security-policy", "") + (";" + meta.group(2) if meta else ""))


def same_site(a: str, b: str) -> bool:
    return a.split(".")[-2:] == b.split(".")[-2:]


def frameable(page: Entry) -> bool:
    """Could another site put this page in a frame?"""
    allowed = directives(page.headers.get("content-security-policy", "")).get("frame-ancestors")
    if allowed is not None:         # when both are sent, browsers follow this one
        return bool({"*", "https:", "http:"} & set(allowed))
    return page.headers.get("x-frame-options", "").strip().lower() not in ("deny", "sameorigin")


def openable(page: Entry) -> bool:
    """Does another site that opens this page keep hold of its window? Browsers ignore this header on plain http."""
    at = urlsplit(page.url)
    if at.scheme != "https" and at.hostname not in ("localhost", "127.0.0.1"):
        return True
    return page.headers.get("cross-origin-opener-policy", "").partition(";")[0].strip().lower() in ("", "unsafe-none")


def check(rec: Recording) -> Iterator[tuple[str, str, str, dict]]:
    """Yield (card, what was seen, where, evidence)."""
    page = rec.document
    host = urlsplit(rec.url).hostname or ""
    html = page.text
    csp = page.headers.get("content-security-policy", "")
    rules = policy(page)

    for e in rec.entries:
        where = urlsplit(e.url)
        if not same_site(where.hostname or "", host) or e.status >= 400:
            continue
        head = e.body[:4096].lstrip()
        download = "attachment" in e.headers.get("content-disposition", "").lower()
        if head[:1] in (b"{", b"[") and e.json() is not None and not download:
            sniffed = not e.mime and "nosniff" not in e.headers.get("x-content-type-options", "").lower()
            if e.mime in ("text/html", "application/xhtml+xml", "image/svg+xml", "text/xml", "application/xml") or sniffed:
                yield ("json-as-html", f"{e.method} answers JSON as {e.mime or 'no content type at all'}", e.url,
                       {"method": e.method, "content_type": e.headers.get("content-type", "none")})
        if is_html(e) and head[:1] == b"<" and "charset" not in e.headers.get("content-type", "").lower() \
                and not re.search(rb"<meta[^>]+charset", e.body[:1024], re.I) and not e.body.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
            yield ("no-charset", "HTML page with no charset in the header, a meta tag or a BOM", e.url, {})

    for e in rec.entries:
        name = CALLBACK.match(e.text[:300]) if ("javascript" in e.mime or "json" in e.mime) else None
        if name:
            for key, value in parse_qsl(urlsplit(e.url).query):
                if value == name.group(1):
                    yield ("jsonp", f"?{key}= names the function the script calls", e.url, {"parameter": key})

    sources = rules.get("script-src", rules.get("default-src", []))
    if "base-uri" not in rules:
        base = re.search(r"<base\b", html, re.I)
        relative = [s for s in re.findall(r"<script\b[^>]*\bsrc=[\"']?([^\"'\s>]+)", html, re.I)
                    if not re.match(r"(?:[a-z]+:)?//", s, re.I) and not s.startswith("data:")]
        # Host lists would block the moved script; a nonce, no policy or a wildcard would not.
        moves = not sources or any(s.startswith("'nonce-") for s in sources) or "*" in sources or "https:" in sources
        if relative and not base and moves:
            yield ("base-tag", f"{len(relative)} scripts load by relative path and CSP doesn't limit <base>", rec.url,
                   {"first_script": relative[0][:160]})
    nonce = NONCE.search(csp)
    age = page.headers.get("age", "0").strip()
    hit = [f"{k}: {page.headers[k]}" for k in ("x-cache", "cf-cache-status", "x-cache-status", "x-vercel-cache")
           if "hit" in page.headers.get(k, "").lower()]
    if nonce and (hit or (age.isdigit() and int(age) > 0)):
        yield ("cached-nonce", "a page with a CSP nonce was served from a cache", rec.url,
               {"cache": hit or [f"age: {age}"]})
