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
from urllib.parse import urlsplit

from agents.vuln_classes import _class_key, class_labels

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

# Entries with these lifecycle statuses can supply or wait for a chain. Failed,
# defended, stale and archived entries do not.
LIVE_STATUSES = ("active", "candidate", "needs_recheck")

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


def entry_live(entry: dict) -> bool:
    if not entry or "gadget" not in {str(tag).strip().lower() for tag in entry.get("tags") or []}:
        return False
    status = str(entry.get("status") or "active").strip().lower()
    return status in LIVE_STATUSES


def class_filter_value(value: str | None) -> str | None:
    """Canonical class for a class or alias, or the normalized value when unknown."""
    if not value or not str(value).strip():
        return None
    key = _class_key(str(value))
    return class_labels().get(key, key)


def entry_classes(entry: dict) -> set[str]:
    """Classes an entry touches: surface, class tags and class-named chain words.

    Aliases resolve through agents/class-skills.json (``dom-xss`` -> ``xss``).
    A chain's classes are the union of its supplier's and waiter's classes, so
    an XSS gadget that unlocks an ATO gadget belongs to both views and an
    unrelated LFI unlock stays out of an XSS view.
    """
    labels = class_labels()
    out: set[str] = set()
    surface = _class_key(str(entry.get("surface") or ""))
    if surface:
        out.add(labels.get(surface, surface))
    for tag in entry.get("tags") or []:
        key = _class_key(str(tag))
        if key in labels:
            out.add(labels[key])
    for group in entry.get("needs") or []:
        for term in group:
            word = term_word(term)
            if word in PRECONDITIONS:
                continue
            key = _class_key(word)
            if key in labels:
                out.add(labels[key])
    for term in entry.get("gives") or []:
        word = term_word(term)
        if word in PRECONDITIONS:
            continue
        key = _class_key(word)
        if key in labels:
            out.add(labels[key])
    return out


def _host_matched(have: str, want: str) -> bool:
    """Both terms name a host and the hosts agree; a hostless side is only possible."""
    return bool(term_host(have)) and bool(term_host(want)) and hosts_compatible(term_host(have), term_host(want))


def _url_host(url: str) -> str:
    if not url:
        return ""
    parsed = urlsplit(url if "//" in url else f"//{url}")
    return (parsed.hostname or "").lower()


def _terms_match_host(terms: list[str], host: str) -> bool:
    return any(term_host(term) and hosts_compatible(host, term_host(term)) for term in terms)


def chain_on_host(chain: dict, host: str) -> bool:
    """Whether the waiter/supplier URL (or a URL-less entry's term host) matches.

    A blank host matches all. A malformed URL with no parsed hostname never
    matches; an app/surface-scoped entry with no URL falls back to the hosts
    named in its own chain terms. Wildcard need terms alone do not make an
    unrelated host match when the entry has a concrete URL.
    """
    if not host:
        return True
    waiter_host = _url_host(str(chain.get("url") or ""))
    if waiter_host:
        if hosts_compatible(host, waiter_host):
            return True
    else:
        waiter_terms = list(chain.get("gives") or [])
        for group in chain.get("needs") or []:
            waiter_terms.extend(group)
        if _terms_match_host(waiter_terms, host):
            return True
    for supplier in chain.get("suppliers") or []:
        supplier_host = _url_host(str(supplier.get("url") or ""))
        if supplier_host:
            if hosts_compatible(host, supplier_host):
                return True
            continue
        supplier_terms = list(supplier.get("gives") or [])
        for match in supplier.get("matched") or []:
            supplier_terms.extend([str(match.get("have") or ""), str(match.get("want") or "")])
        if _terms_match_host(supplier_terms, host):
            return True
    return False


def evaluate_chain(waiter: dict, suppliers: list[dict]) -> dict:
    """Evaluate one gadget's needs against live suppliers and describe the closest group.

    Preconditions are assumed true and listed apart; ``other`` never counts as a
    supplied capability. A group is complete only when it contains at least one
    real capability term and all its capability terms are satisfied. ``state`` is
    ``unlocked`` (some group complete), ``partial`` (some terms supplied), or
    ``waiting`` (no supply yet).
    """
    supplier_pool = [entry for entry in suppliers
                     if entry is not waiter and str(entry.get("path") or "") != str(waiter.get("path") or "")
                     and entry.get("gives")
                     and str(entry.get("status") or "active").strip().lower() in LIVE_STATUSES]
    waiter_path = str(waiter.get("path") or "")
    groups: list[dict] = []
    for index, group in enumerate(waiter.get("needs") or []):
        matched: list[dict] = []
        missing: list[str] = []
        preconditions: list[str] = []
        has_capability = False
        for want in group:
            word = term_word(want)
            if word in PRECONDITIONS:
                preconditions.append(want)
                continue
            if word == "other":
                missing.append(want)
                continue
            has_capability = True
            candidates = []
            for supplier in supplier_pool:
                for have in supplier.get("gives") or []:
                    if term_word(have) == "other":
                        continue
                    if satisfies(have, want):
                        candidates.append((not _host_matched(have, want), str(supplier.get("path") or ""), have, supplier))
            if not candidates:
                missing.append(want)
                continue
            _, _, have, supplier = min(candidates, key=lambda item: (item[0], item[1], item[2]))
            matched.append({
                "have": have,
                "want": want,
                "supplier": str(supplier.get("path") or ""),
                "supplier_title": str(supplier.get("title") or supplier.get("headline") or supplier.get("path") or ""),
                "supplier_surface": str(supplier.get("surface") or ""),
                "supplier_url": str(supplier.get("url") or ""),
                "supplier_gives": list(supplier.get("gives") or []),
                "host_confirmed": _host_matched(have, want),
            })
        complete = bool(has_capability and not missing)
        host_confirmed = bool(matched) and all(item["host_confirmed"] for item in matched)
        groups.append({
            "index": index,
            "terms": list(group),
            "has_capability": has_capability,
            "matched": matched,
            "missing": missing,
            "preconditions": preconditions,
            "complete": complete,
            "host_confirmed": host_confirmed,
        })

    valid_groups = [group for group in groups if group["has_capability"] or group["missing"]]
    complete_groups = [group for group in groups if group["complete"]]
    partial_groups = [group for group in groups if group.get("matched") and not group["complete"]]
    if complete_groups:
        state = "unlocked"
        best = min(complete_groups, key=lambda g: (not g["host_confirmed"], len(g["terms"]), g["index"]))
    elif partial_groups:
        state = "partial"
        best = min(partial_groups, key=lambda g: (len(g["missing"]), not g["host_confirmed"], g["index"]))
    else:
        state = "waiting"
        best = min(valid_groups, key=lambda g: (len(g["missing"]), g["index"])) if valid_groups else None

    suppliers_by_path: dict[str, dict] = {}
    if best:
        for item in best["matched"]:
            path = item["supplier"]
            if not path:
                continue
            out = suppliers_by_path.setdefault(path, {
                "path": path,
                "title": item["supplier_title"],
                "surface": item["supplier_surface"],
                "url": item["supplier_url"],
                "gives": item["supplier_gives"],
                "matched": [],
                "host_confirmed": True,
            })
            out["matched"].append({"have": item["have"], "want": item["want"],
                                   "host_confirmed": item["host_confirmed"]})
            out["host_confirmed"] = out["host_confirmed"] and item["host_confirmed"]
    supplier_lookup = {str(entry.get("path") or ""): entry for entry in supplier_pool}
    supplier_classes: set[str] = set()
    latest_timestamp = ""
    for path in suppliers_by_path:
        supplier = supplier_lookup.get(path, {})
        supplier_classes |= entry_classes(supplier)
        latest_timestamp = max(latest_timestamp, str(supplier.get("timestamp") or ""))
    chain_classes = entry_classes(waiter) | supplier_classes

    return {
        "path": waiter_path,
        "title": str(waiter.get("title") or waiter.get("headline") or waiter_path),
        "headline": str(waiter.get("headline") or ""),
        "surface": str(waiter.get("surface") or ""),
        "url": str(waiter.get("url") or ""),
        "status": str(waiter.get("status") or "active"),
        "needs": list(waiter.get("needs") or []),
        "gives": list(waiter.get("gives") or []),
        "classes": sorted(chain_classes),
        "groups": groups,
        "state": state,
        "best_group": best,
        "suppliers": list(suppliers_by_path.values()),
        "host_confirmed": bool(best["host_confirmed"]) if best else False,
        "latest_supplier_timestamp": latest_timestamp,
    }


def chain_states(entries: list[dict]) -> list[dict]:
    """Evaluate every live gadget with needs against all live gadget supplies."""
    suppliers = [entry for entry in entries if entry_live(entry) and entry.get("gives")]
    waiters = [entry for entry in entries if entry_live(entry) and entry.get("needs")]
    return [evaluate_chain(waiter, suppliers) for waiter in waiters]


def unlocked_chains(entries: list[dict], *, vulnerability_class: str | None = None,
                    host: str | None = None) -> list[dict]:
    """Complete chains, optionally touching the requested class and/or host.

    Host-confirmed chains first, then newest supplier first, then waiter path.
    """
    wanted = class_filter_value(vulnerability_class)
    complete = [row for row in chain_states(entries) if row["state"] == "unlocked"]
    if wanted:
        complete = [row for row in complete if wanted in row["classes"]]
    if host:
        complete = [row for row in complete if chain_on_host(row, host)]
    complete.sort(key=lambda row: row["path"])
    complete.sort(key=lambda row: row.get("latest_supplier_timestamp") or "", reverse=True)
    complete.sort(key=lambda row: not row["host_confirmed"])
    return complete


def _group_missing_counts(row: dict) -> list[int]:
    return [len(group.get("missing") or []) for group in row.get("groups") or []
            if group.get("has_capability")]


def write_chain_summary(entries: list[dict], path: str, *,
                        vulnerability_class: str | None = None) -> dict:
    """What one written/modified gadget unlocks and what already supplies its own needs."""
    by_path = {str(entry.get("path") or ""): entry for entry in entries}
    written_entry = by_path.get(path)
    if written_entry is None:
        return {"written": None, "newly_unlocked": [], "advanced": [], "class": class_filter_value(vulnerability_class)}
    suppliers = [entry for entry in entries if entry_live(entry) and entry.get("gives")]
    written_state = evaluate_chain(written_entry, suppliers)
    states = chain_states(entries)
    wanted = class_filter_value(vulnerability_class)
    other_suppliers = [entry for entry in suppliers if str(entry.get("path") or "") != path]
    newly: list[dict] = []
    advanced: list[dict] = []
    for row in states:
        waiter = by_path.get(row["path"])
        if waiter is None:
            continue
        without = evaluate_chain(waiter, other_suppliers)
        if row["state"] == "unlocked":
            if without["state"] == "unlocked":
                continue
            target = newly
        elif row["state"] == "partial":
            current_counts = _group_missing_counts(row)
            previous_counts = _group_missing_counts(without)
            if not any(current < previous for current, previous in zip(current_counts, previous_counts)):
                continue
            target = advanced
        else:
            continue
        if wanted and wanted not in row["classes"]:
            continue
        target.append(row)
    newly.sort(key=lambda row: row["path"])
    newly.sort(key=lambda row: row.get("latest_supplier_timestamp") or "", reverse=True)
    newly.sort(key=lambda row: not row["host_confirmed"])
    advanced.sort(key=lambda row: row["path"])
    return {"written": written_state, "newly_unlocked": newly, "advanced": advanced, "class": wanted}
