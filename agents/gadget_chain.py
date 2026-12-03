"""Needs and gives for gadget entries: a small fixed word list and its parser.

A gadget's ``needs`` says what must already be true to use it and its ``gives``
says what it hands over, each in words from one shared list, so a board or an
agent can ask "what gets me XSS here?" (gives) and "what does XSS unlock here?"
(needs) and link gadgets into chains. The prose stays in the Capability block
(``grants``, ``requires``); these terms only index it.

Grammar:
    term   = word | word@host        host: www.example.com or *.example.com
    gives  = term [+ term ...]       everything listed is handed over
    needs  = group [| group ...]     any one group is enough
    group  = term [+ term ...]       every term in a group is needed

Preconditions (``anonymous``, ``one-click`` ...) appear only in needs and take
no host. A capability may name the host it exists on; leave the host off when
it does not matter or is unknown.
"""
from __future__ import annotations

import re

# Capabilities: a gadget can need or give these.
CAPABILITIES: dict[str, str] = {
    "xss": "attacker script runs in a target origin",
    "html-injection": "attacker markup renders, but no script runs yet",
    "csp-bypass": "script injected into a page would not be stopped by CSP (missing, report-only, bypassable)",
    "redirect": "send the victim's browser to an attacker URL",
    "csrf": "make the victim's browser send a forged request",
    "victim-session": "act inside the victim's logged-in session",
    "token-theft": "capture a session token, bearer, OAuth code or reset link",
    "ato": "log in as, or fully control, the victim's account",
    "2fa-control": "add, replace or remove the victim's second factor",
    "cross-account-read": "read another user's or tenant's data",
    "cross-account-write": "change another user's or tenant's data",
    "privilege": "gain a role or permission beyond the one granted",
    "ssrf": "make the server request an attacker-chosen URL",
    "internal-read": "read an internal service, metadata or network response",
    "rce": "run code on a server",
    "file-read": "read files on the server",
    "file-write": "write or upload files the server stores or serves",
    "oracle": "infer hidden data or existence (enumeration, blind counts, timing)",
    "data-leak": "directly disclose sensitive data (PII, secrets, source)",
    "paywall": "use paid features or content without paying",
    "cache-poison": "make a shared cache serve attacker content to others",
    "known-id": "a target identifier (UUID, email, object ID) the attacker must know, or learns",
    "cookie-write": "set or overwrite a cookie the target origin reads (cookie tossing)",
    "bot-bypass": "get past a CAPTCHA, rate limit or bot check",
    "payment": "move, divert or create money, credits or orders",
    "host-control": "serve attacker content from a host under the target's domain (subdomain takeover, allowlisted host)",
    "prototype-pollution": "set properties on shared JavaScript prototypes in a target page",
    "other": "none of the above; the Capability block explains it",
}

# Preconditions: only in needs, never with a host.
PRECONDITIONS: dict[str, str] = {
    "anonymous": "nothing beyond reaching the site",
    "own-account": "the attacker's own ordinary account or tenant",
    "role": "a role, plan or tier the attacker must hold",
    "one-click": "the victim opens one attacker link or page",
    "victim-action": "the victim does more than one click (uploads, approves, installs)",
    "device": "local or physical access, or a co-installed app",
}

WORDS = {**CAPABILITIES, **PRECONDITIONS}

# What one capability also provides on the same host, for chain matching:
# script in an origin acts in that origin's session, a session can forge its
# own requests, and a controlled host runs script and writes cookies for its
# domain.
IMPLIES: dict[str, tuple[str, ...]] = {
    "xss": ("victim-session", "csrf", "html-injection"),
    "victim-session": ("csrf",),
    "token-theft": ("victim-session", "csrf"),
    "ato": ("victim-session", "csrf"),
    "host-control": ("xss", "cookie-write"),
}

MAX_TERMS = 6
MAX_GROUPS = 4
_HOST = re.compile(r"(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)+")


def _vocabulary_hint() -> str:
    return (f"capabilities: {', '.join(CAPABILITIES)}; "
            f"preconditions (needs only, no host): {', '.join(PRECONDITIONS)}")


def parse_term(text: str, *, allow_preconditions: bool) -> str:
    """One ``word`` or ``word@host`` term, lowercased; ValueError names the problem."""
    raw = text.strip().lower()
    word, _, host = raw.partition("@")
    word, host = word.strip(), host.strip()
    if not word:
        raise ValueError("an empty term (check for a doubled + or |)")
    if word in PRECONDITIONS:
        if not allow_preconditions:
            raise ValueError(f"{word!r} is a precondition: it belongs in needs, not gives")
        if host:
            raise ValueError(f"{word!r} is a precondition and takes no @host")
        return word
    if word not in CAPABILITIES:
        raise ValueError(f"unknown word {word!r}; use one of the {_vocabulary_hint()}")
    if "@" in raw:
        host = re.sub(r"^https?://", "", host).split("/", 1)[0]
        if not _HOST.fullmatch(host):
            raise ValueError(f"{raw!r}: the part after @ must be a host such as www.example.com or *.example.com")
        return f"{word}@{host}"
    return word


def parse_gives(text: str) -> list[str]:
    """``a + b@host`` into ``['a', 'b@host']``: everything the gadget hands over."""
    if "|" in str(text or ""):
        raise ValueError("gives lists everything handed over, joined with +; | (either) belongs in needs")
    terms = [parse_term(part, allow_preconditions=False) for part in str(text or "").split("+")]
    if len(terms) > MAX_TERMS:
        raise ValueError(f"gives takes 1 to {MAX_TERMS} terms")
    return list(dict.fromkeys(terms))


def parse_needs(text: str) -> list[list[str]]:
    """``a + b | c`` into ``[['a', 'b'], ['c']]``: any one group is enough."""
    groups = []
    for chunk in str(text or "").split("|"):
        terms = [parse_term(part, allow_preconditions=True) for part in chunk.split("+")]
        if len(terms) > MAX_TERMS:
            raise ValueError(f"a needs group takes at most {MAX_TERMS} terms")
        groups.append(list(dict.fromkeys(terms)))
    if not groups or len(groups) > MAX_GROUPS:
        raise ValueError(f"needs takes 1 to {MAX_GROUPS} alternatives joined with |")
    return groups


def format_gives(gives: list[str]) -> str:
    return " + ".join(gives)


def format_needs(needs: list[list[str]]) -> str:
    return " | ".join(" + ".join(group) for group in needs)


def term_word(term: str) -> str:
    return term.partition("@")[0]


def term_host(term: str) -> str:
    return term.partition("@")[2]


def hosts_compatible(have: str, want: str) -> bool:
    """A missing host on either side matches; ``*.d`` covers d and its subdomains."""
    if not have or not want or have == want:
        return True
    def covers(pattern: str, host: str) -> bool:
        return pattern.startswith("*.") and (host == pattern[2:] or host.endswith(pattern[1:]))
    return covers(have, want) or covers(want, have)


def satisfies(have: str, want: str) -> bool:
    """Whether a given term meets a needed term, counting IMPLIES on a compatible host."""
    have_word, want_word = term_word(have), term_word(want)
    if want_word in PRECONDITIONS or not hosts_compatible(term_host(have), term_host(want)):
        return False
    return want_word == have_word or want_word in IMPLIES.get(have_word, ())


def needs_words(needs: list[list[str]] | None) -> set[str]:
    return {term_word(term) for group in needs or [] for term in group}


def gives_words(gives: list[str] | None) -> set[str]:
    return {term_word(term) for term in gives or []}
