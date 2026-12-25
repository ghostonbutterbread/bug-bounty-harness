"""Take account data out of what a hunt writes to shared folders. The full version stays in the private one."""
from __future__ import annotations

import re
from urllib.parse import unquote

MARK = re.compile(r"zq[a-z]\d+x")
OURS = re.compile(r"zq[a-z]\d+x|__nxexec|zq-attacker|alert\(|zqform|\bNAME\b")
NAMES = re.compile(r"(?:^|[_.\[-])(?:access|id|auth|api|csrf|xsrf|refresh|reset|session|user)?_?(?:token|key|secret|sig|signature|auth|authorization|session|sess|sid|sessionid|jwt|code|otp|"
                   r"pass|passwd|password|pwd|csrf|xsrf|ticket|credentials?|nonce|e?mail|phone|invite|magic|assertion|samlresponse)\]?$", re.I)
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}(?:@|%40)[\w-]+(?:\.[\w-]+)+")
JWT = re.compile(r"\beyJ[\w-]{6,}\.[\w-]{6,}(?:\.[\w-]*)?")
BEARER = re.compile(r"\b(bearer|basic)\s+[\w.~+/=-]{8,}", re.I)
URL = re.compile(r"(?:https?|wss?)://[^\s\"'<>`]+")
PAIR = re.compile(r"([?&#])([^=&#?\s\"'<>]{1,80})=([^&#\s\"'<>]*)")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
GONE = "REDACTED"


def random_looking(value: str) -> bool:
    """A long run of mixed letters and digits: a token more often than a name. UUIDs and hashed file names are just addresses."""
    return len(value) >= 22 and bool(re.fullmatch(r"[\w.~+/=-]+", value)) and len(re.findall(r"\d", value)) >= 4 and bool(re.search(r"[a-z]", value, re.I)) \
        and not UUID.fullmatch(value) and not re.search(r"\.\w{2,5}$", value)


def link(url: str) -> str:
    """The address with other people's values cut out of it. What we planted stays, so the link still shows the bug."""
    def value(m):
        name, said = m.group(2), unquote(m.group(3))
        hide = said and not OURS.search(said) and (NAMES.search(unquote(name)) or random_looking(said) or EMAIL.search(said))
        return f"{m.group(1)}{name}={GONE if hide else m.group(3)}"
    head, mark, rest = url.partition("?") if "?" in url.split("#")[0] else url.partition("#")
    head = "/".join(GONE if i > 2 and random_looking(part) and not OURS.search(part) else part for i, part in enumerate(head.split("/")))
    return head + (PAIR.sub(value, mark + rest) if mark else "")


def text(value: str) -> str:
    value = URL.sub(lambda m: link(m.group(0)), value)
    value = BEARER.sub(lambda m: f"{m.group(1)} {GONE}", JWT.sub(GONE, value))
    return EMAIL.sub(lambda m: m.group(0) if OURS.search(m.group(0)) else GONE, value)


def around(near: str) -> str:
    """Only our own text and the tag or expression it sits in. What was next to it belongs to the account."""
    marks = list(MARK.finditer(near))
    if not marks:
        return text(near)
    first = marks[0].start()
    before, after = near[:first], near[first:]
    opening = before.rfind("<")
    tag = before[opening:] if opening >= 0 else ""
    if tag and ">" in tag:          # we are the text after a tag
        kept = tag[:tag.index(">") + 1] + ("" if tag.endswith(">") else "…")
    elif tag:                       # we are inside one
        kept = tag
    else:                           # code: the name we are assigned to, if our text comes right after it
        found = re.search(r"[\w$.]{0,30}[\"']?\s*[=:(,+\[{\"'`]{1,4}\s*$", before)
        kept = found.group(0) if found else ""
    kept = re.sub(r"(?<![\w-])(?!(?:class|type|rel|role|style|target)=)([\w:-]+)=(\"[^\"]*\"|'[^']*')", lambda m: f'{m.group(1)}="…"', kept)
    ours = re.match(r"zq[a-z]\d+x(?:1337)?(?:\{\{[^}]*\}\})?(?:(?:<|&lt;|&#60;|%3[cC])zqi[^<>&%]{0,40}(?:>|&gt;|&#62;|%3[eE])?)?(?:\"'>)?(?:<img src=x onerror=[^>]{0,80}>)?", after)
    end = after[ours.end():] if ours else ""
    closing = re.match(r"[\"'`)\];}]{0,4}(?:</?[a-z][\w-]*>)?", end, re.I).group(0)
    return ("…" if before and kept != before else "") + text(kept + (ours.group(0) if ours else marks[0].group(0)) + closing) + ("…" if end[len(closing):] else "")


def clean(value, key: str = ""):
    """The same data with nothing private in it. Running it twice changes nothing more."""
    if isinstance(value, dict):
        return {text(str(k)): clean(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v, key) for v in value]
    if isinstance(value, str):
        return around(value) if key == "near" else text(value)
    return value
