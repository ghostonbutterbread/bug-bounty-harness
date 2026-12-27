"""Take account data out of what a hunt writes to shared folders. The full version stays in the private one."""
from __future__ import annotations

import json
import re
from urllib.parse import unquote

MARK = re.compile(r"zq[a-z]\d+x")
OURS = re.compile(r"zq[a-z]\d+x|__nxexec|zq-attacker|alert\(|zqform|\bNAME\b")
NAMES = re.compile(r"(?:^|[_.\[-])(?:access|id|auth|api|csrf|xsrf|refresh|reset|session|user)?_?(?:token|key|secret|sig|signature|auth|authorization|session|sess|sid|sessionid|jwt|code|otp|"
                   r"pass|passwd|password|pwd|csrf|xsrf|ticket|credentials?|nonce|e?mail|phone|invite|magic|assertion|samlresponse)\]?$", re.I)
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}(?:@|%40)[\w-]+(?:\.[\w-]+)*\.(?!\d)[\w-]+")    # `glide@3.5.2` is a package
JWT = re.compile(r"\beyJ[\w-]{6,}\.[\w-]{6,}(?:\.[\w-]*)?")
BEARER = re.compile(r"\b(bearer|basic)\s+[\w.~+/=-]{8,}", re.I)
URL = re.compile(r"(?:https?|wss?)://[^\s\"'<>`]+")
PAIR = re.compile(r"([?&#])([^=&#?\s\"'<>]{1,80})=([^&#\s\"'<>]*)")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
GONE = "REDACTED"
GIVES_ACCESS = re.compile(r"reset|verif|confirm|invit|activat|magic|recover|token", re.I)     # /reset/<code>


def random_looking(value: str) -> bool:
    """A long run of mixed letters and digits: a token more often than a name. UUIDs and hashed file names are just addresses."""
    return len(value) >= 22 and bool(re.fullmatch(r"[\w.~+/=-]+", value)) and len(re.findall(r"\d", value)) >= 4 and bool(re.search(r"[a-z]", value, re.I)) \
        and not UUID.fullmatch(value) and not re.search(r"\.\w{2,5}$", value)


def access_code(before: str, part: str) -> bool:
    return bool(GIVES_ACCESS.search(before) and re.fullmatch(r"(?=.*\d)[\w.~-]{8,}", part))


def link(url: str) -> str:
    """The address with other people's values cut out of it. What we planted stays, so the link still shows the bug."""
    def value(m):
        name, said = m.group(2), unquote(m.group(3))
        hide = said and not OURS.search(said) and (NAMES.search(unquote(name)) or random_looking(said) or EMAIL.search(said))
        return f"{m.group(1)}{name}={GONE if hide else m.group(3)}"
    head, mark, rest = url.partition("?") if "?" in url.split("#")[0] else url.partition("#")
    parts = head.split("/")
    head = "/".join(GONE if i > 2 and (random_looking(part) or access_code(parts[i - 1] if i > 3 else "", part)) and not OURS.search(part) else part
                    for i, part in enumerate(parts))
    return head + (PAIR.sub(value, mark + rest) if mark else "")


def text(value: str) -> str:
    value = URL.sub(lambda m: link(m.group(0)), value)
    value = BEARER.sub(lambda m: f"{m.group(1)} {GONE}", JWT.sub(GONE, value))
    return EMAIL.sub(lambda m: m.group(0) if OURS.search(m.group(0)) else GONE, value)


def steady(value: str) -> str:
    """The same text after the next deploy: Next.js puts the build in the address of every answer it saves."""
    return re.sub(r"(/_next/data/)[^/\s]+(?=/)", r"\1BUILD", value)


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


SECRET = re.compile(r"token|secret|passw|pwd|api_?key|jwt|credential", re.I)
PLAIN = re.compile(r"[A-Za-z][A-Za-z_:./-]{0,30}")       # the words a program sends: "open", "widget:render"


def pairs(data) -> list[tuple[str, str]]:
    """Every (name, text) in some JSON."""
    if isinstance(data, dict):
        return [p for k, v in data.items() for p in ([(str(k), v)] if isinstance(v, str) else pairs(v))]
    return [p for v in data for p in pairs(v)] if isinstance(data, list) else []


def names_in(message: str) -> list[str]:
    """The names of private-looking values in a message: tokens, codes, e-mail addresses."""
    try:
        data = json.loads(message)
    except ValueError:
        data = message
    found = [k for k, v in pairs(data) if v and not OURS.search(v) and (
        JWT.search(v) or random_looking(v) or EMAIL.fullmatch(v) or NAMES.search(k) and (not PLAIN.fullmatch(v) or len(v) > 5 and SECRET.search(k)))]
    linked = [name for url in URL.findall(message) for _, name, said in PAIR.findall(url) if said and not OURS.search(said) and NAMES.search(unquote(name))]
    whole = [] if pairs(data) else ["a token"] if JWT.search(message) or random_looking(message) else ["an e-mail address"] if EMAIL.fullmatch(message) else []
    return list(dict.fromkeys(found + linked + whole))


def copied(value, key: str = ""):
    """A message the page really got. What we put in it and the plain words that steer the code stay."""
    if isinstance(value, dict):
        return {k: copied(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [copied(v, key) for v in value]
    if not isinstance(value, str) or not value:
        return value
    try:
        data = json.loads(value)
        if isinstance(data, (dict, list)):
            return json.dumps(copied(data))
    except ValueError:
        pass
    ours = OURS.search(value)
    return value[ours.start():] if ours and MARK.search(value) else value if PLAIN.fullmatch(value) and not NAMES.search(key) else GONE


def clean(value, key: str = ""):
    """The same data with nothing private in it. Running it twice changes nothing more."""
    if isinstance(value, dict):
        if value.get("copied"):
            value = {**value, **{k: copied(value[k]) for k in ("shape", "said", "spec") if k in value}}
        return {text(str(k)): clean(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v, key) for v in value]
    if isinstance(value, str):
        return around(value) if key == "near" else text(value)
    return value
