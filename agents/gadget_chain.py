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
from datetime import datetime, timezone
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

# Chain words that are a payout on their own, most valuable first.
PAYOUT_WORDS = ("rce", "ato", "token-theft", "2fa-control", "cross-account-write", "cross-account-read",
                "privilege", "internal-read", "file-write", "file-read", "data-leak", "payment")
PAYOUT_RANK = {word: index for index, word in enumerate(PAYOUT_WORDS)}
# Query-only: any of the above. "What impact do we already have from an XSS here?"
ANY_PAYOUT = "payout"

# In a chain result, the supplier meaning "nothing we have today feeds this gadget".
ANY_SUPPLIER = "any"
CHAIN_RESULTS = ("proven", "dead", "open")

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


def _split_needs(entry: dict) -> tuple[list[list[str]], list[list[str]]]:
    """Needs groups that are only preconditions, and groups that ask for a capability."""
    alone = [group for group in entry.get("needs") or [] if all(term_word(term) in PRECONDITIONS for term in group)]
    return alone, [group for group in entry.get("needs") or [] if group not in alone]


def _hard(group: list[str]) -> bool:
    return any(term_word(term) in ("role", "device") for term in group)


def unclear_needs(entry: dict) -> bool:
    """``xss | anonymous``: it names a capability it needs, or else nothing much, which contradicts itself.

    Nobody needs an XSS when an anonymous request is enough, and on real cards
    this nearly always meant ``xss + anonymous``. ``xss | device`` is a real choice.
    """
    alone, wanting = _split_needs(entry)
    return bool(wanting) and any(not _hard(group) for group in alone)


def stands_alone(entry: dict) -> bool:
    """Usable as it is: it needs nothing, or one needs group asks only for preconditions.

    A gadget that still needs a capability is a converter: it turns that input
    into its ``gives``, but until something feeds it we do not have what it gives.
    A card whose needs are unclear counts as a converter until it is corrected.
    """
    alone, wanting = _split_needs(entry)
    return bool(alone or not wanting) and not unclear_needs(entry)


def payoff_rank(terms: list[str]) -> int:
    """Rank of the best payout in the terms, most valuable first; ``other`` sorts last."""
    ranks = [PAYOUT_RANK.get(term_word(term), len(PAYOUT_RANK) + (term_word(term) == "other")) for term in terms]
    return min(ranks, default=len(PAYOUT_RANK) + 2)


def gives_payout(entry: dict, host: str = "") -> bool:
    """Whether a gadget ends in real impact, on ``host`` when one is named."""
    return any(term_word(have) in PAYOUT_WORDS and (not host or satisfies(have, f"{term_word(have)}@{host}"))
               for have in entry.get("gives") or [])


def impact_clue_class(word: str) -> str:
    """The class whose plain notes hold the next impact ideas for someone holding ``word``.

    Whatever acts in the victim's session is after their account, so its leads sit
    in the account notes (settings, recovery, linking), not under its own class.
    Role and cross-account facts are filed under access-control.
    """
    if word in ("privilege", "role", "cross-account-read", "cross-account-write"):
        return "access-control"
    reach = {word, *IMPLIES.get(word, ())}
    return "ato" if reach & {"xss", "victim-session", "csrf", "html-injection"} else word


def supplier_proof(entry: dict) -> str:
    """How sure we are of a supplier, in words the output can print."""
    status = str(entry.get("status") or "active").strip().lower()
    source = entry.get("source") or "gadget"
    if source == "finding":
        return "confirmed finding" if entry.get("confirmed") else "finding, not yet confirmed"
    if source == "control":
        return "bypassed control"
    return {"candidate": "candidate gadget", "needs_recheck": "gadget, needs recheck"}.get(status, "gadget")


_PROOF_RANK = {"confirmed finding": 0, "candidate gadget": 2, "gadget, needs recheck": 3}
_DELIVERY_COST = {"one-click": 1, "victim-action": 2, "role": 3, "device": 4}


def _delivery_cost(entry: dict) -> int:
    """The easiest way to use it, by its hardest precondition; an entry that lists no needs sits mid-way."""
    groups = entry.get("needs") or []
    if not groups:
        return 1
    alone = _split_needs(entry)[0] if stands_alone(entry) else []
    return min(max((_DELIVERY_COST.get(term_word(term), 0) for term in group), default=0) for group in alone or groups)


def _wants_easier_way(entry: dict) -> bool:
    """Usable alone, but only with a device or a role, and it names an easier input.

    ``xss | device`` stands alone, yet an XSS is a real door to it.
    """
    return stands_alone(entry) and bool(_split_needs(entry)[1])


def _when(value: object) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _changed_at(entry: dict) -> datetime:
    """When the entry was written, or when its needs or gives were last corrected."""
    history = entry.get("chain_history") or []
    return max([_when(entry.get("timestamp")), *(_when(item.get("timestamp")) for item in history)])


class ChainResults:
    """What testing a supplier -> waiter pair showed; the newest verdict that still fits the cards wins.

    A ``dead`` pair stops matching until either side's terms change. Supplier
    ``any`` ("nothing we have today feeds this") closes exactly the suppliers we
    had then (``had``), so anything we come to have later opens the gadget again.
    Verdicts follow a card through a re-write: ``entries`` gives ``superseded_by``.
    """

    def __init__(self, rows: list[dict] | None = None, entries: list[dict] | None = None) -> None:
        successor = {str(entry.get("path") or ""): str(entry["superseded_by"])
                     for entry in entries or [] if entry.get("superseded_by")}

        def current_path(path: object) -> str:
            path, seen = str(path or ""), set()
            while path in successor and path not in seen:
                seen.add(path)
                path = successor[path]
            return path

        self._last: dict[tuple[str, str], dict] = {}
        for order, row in enumerate(rows or []):
            had = row.get("had") if isinstance(row.get("had"), dict) else {}
            row = {**row, "supplier": current_path(row.get("supplier")), "waiter": current_path(row.get("waiter")),
                   "order": order, "had": {current_path(path): gives for path, gives in had.items()}}
            self._last[(row["supplier"], row["waiter"])] = row

    def _verdicts(self, supplier: dict, waiter: dict) -> list[dict]:
        waiter_path = str(waiter.get("path") or "")
        rows = [self._last.get((str(supplier.get("path") or ""), waiter_path)),
                self._last.get((ANY_SUPPLIER, waiter_path))]
        return sorted((row for row in rows if row), key=lambda row: -row["order"])

    @staticmethod
    def _fits(row: dict, supplier: dict, waiter: dict) -> bool:
        gives = (row["had"].get(str(supplier.get("path") or "")) if row["supplier"] == ANY_SUPPLIER
                 else row.get("supplier_gives"))
        return row.get("waiter_needs") == waiter.get("needs") and gives == supplier.get("gives")

    def _current(self, supplier: dict, waiter: dict) -> dict | None:
        return next((row for row in self._verdicts(supplier, waiter) if self._fits(row, supplier, waiter)), None)

    def dead(self, supplier: dict, waiter: dict) -> bool:
        row = self._current(supplier, waiter)
        return bool(row and row.get("result") == "dead")

    def proven(self, supplier: dict, waiter: dict) -> bool:
        row = self._current(supplier, waiter)
        return bool(row and row.get("result") == "proven")

    def reopened(self, supplier: dict, waiter: dict) -> dict | None:
        """The dead verdict this pair had before something changed, so the retest starts from the old reason."""
        row = next(iter(self._verdicts(supplier, waiter)), None)
        if row is None or row.get("result") != "dead" or self._fits(row, supplier, waiter):
            return None
        return {name: row.get(name, "") for name in ("timestamp", "reason", "wake")}

    def ruled_out(self, waiter: dict) -> dict[str, list[str]]:
        """The suppliers an ``any`` verdict in force already closed for this gadget: path -> gives."""
        row = self._last.get((ANY_SUPPLIER, str(waiter.get("path") or "")))
        in_force = row and row.get("result") == "dead" and row.get("waiter_needs") == waiter.get("needs")
        return dict(row["had"]) if in_force else {}

    def closed(self, entries: list[dict]) -> list[dict]:
        """The proven and dead verdicts in force against today's cards."""
        by_path = {str(entry.get("path") or ""): entry for entry in entries}
        rows = []
        for (supplier, waiter), row in self._last.items():
            target = by_path.get(waiter)
            if row.get("result") not in ("proven", "dead") or target is None:
                continue
            tested = row["had"] if supplier == ANY_SUPPLIER else [supplier]
            if not any(path in by_path and self._current(by_path[path], target) is row for path in tested):
                continue
            rows.append({**{key: value for key, value in row.items() if key != "order"},
                         "waiter_title": str(target.get("title") or waiter),
                         "supplier_title": str(by_path.get(supplier, {}).get("title") or supplier)})
        return rows


def _placed(supplier: dict, waiter: dict, group: list[str]) -> list[str]:
    """What the supplier gives here, its hostless terms read as being where this needs group wants them.

    That is the host the group names, else the waiting gadget's own page.
    """
    own = (urlsplit(str(waiter.get("url") or "")).hostname or "").lower()
    hosts: list[str] = []
    for want in group:
        if not any(satisfies(give, want) for give in supplier.get("gives") or []):
            continue
        host = term_host(want)
        if not host or host.startswith("*."):
            host = own if own and hosts_compatible(own, host) else ""
        if host and host not in hosts:
            hosts.append(host)
    out: list[str] = []
    for give in supplier.get("gives") or []:
        out += [give] if term_host(give) or not hosts else [f"{term_word(give)}@{host}" for host in hosts]
    return out


def _held(have: str, term: str) -> bool:
    """We already have this term. One with no host never covers a named host: that would hide a real door."""
    return satisfies(have, term) and bool(term_host(have) or not term_host(term))


def evaluate_chain(waiter: dict, suppliers: list[dict], *, results: ChainResults | None = None,
                   resolved: dict[str, dict] | None = None, confirmed_only: bool = False,
                   prefer: set[str] | None = None, useful_only: bool = False) -> dict:
    """Evaluate one gadget's needs against the given suppliers and describe the closest group.

    The caller decides what counts as a supplier: ``resolve_chains`` passes only
    entries we really have. Preconditions are assumed true and listed apart;
    ``other`` never counts as a supplied capability. A group is complete only when
    it contains at least one real capability term and all its capability terms are
    satisfied. ``state`` is ``unlocked`` (some group complete), ``partial`` (some
    terms supplied), or ``waiting`` (no supply yet).

    Of several suppliers for a term, the best is the host match, then the one
    with the shortest path behind it, the strongest proof, the easiest delivery
    and the newest. ``prefer`` puts those paths first (what one gadget opens).
    A pair already proven comes before both, and its host counts as confirmed.
    ``useful_only`` drops a supplier that already gives all this gadget gives:
    XSS feeding an HTML-injection-to-XSS gadget is true and pointless.
    """
    results = results or ChainResults()
    resolved = resolved or {}
    prefer = prefer or set()
    waiter_path = str(waiter.get("path") or "")
    adds = [term for term in waiter.get("gives") or [] if term_word(term) != "other"]

    def usable(entry: dict) -> bool:
        path = str(entry.get("path") or "")
        if (entry is waiter or path == waiter_path or not entry.get("gives")
                or str(entry.get("status") or "active").strip().lower() not in LIVE_STATUSES
                or results.dead(entry, waiter)):
            return False
        # A chain that rests on this very gadget cannot feed it.
        return all(step["path"] != waiter_path for step in (resolved.get(path) or {}).get("steps", []))

    def useful(entry: dict, group: list[str]) -> bool:
        if not useful_only or len(adds) != len(waiter.get("gives") or []):
            return True
        steps = (resolved.get(str(entry.get("path") or "")) or {}).get("steps", [])
        held = [*_placed(entry, waiter, group), *(term for step in steps for term in step["held"])]
        return any(not any(_held(have, term) for have in held) for term in adds)

    supplier_pool = [entry for entry in suppliers if usable(entry)]

    def rank(supplier: dict, matched_host: bool) -> tuple:
        path = str(supplier.get("path") or "")
        behind = resolved.get(path) or {}
        return (path not in prefer, not results.proven(supplier, waiter), not matched_host, not behind.get("host_confirmed", True), behind.get("depth", 0),
                _PROOF_RANK.get(supplier_proof(supplier), 1), _delivery_cost(supplier),
                -_changed_at(supplier).timestamp() if _changed_at(supplier).year > 1 else 0.0, path)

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
                if not any(satisfies(have, want) for have in supplier["gives"]) or not useful(supplier, group):
                    continue
                for have in supplier.get("gives") or []:
                    if term_word(have) == "other" or not satisfies(have, want):
                        continue
                    matched_host = _host_matched(have, want) or results.proven(supplier, waiter)
                    if confirmed_only and not matched_host:
                        continue
                    candidates.append((rank(supplier, matched_host), have, supplier))
            if not candidates:
                missing.append(want)
                continue
            _, have, supplier = min(candidates, key=lambda item: (item[0], item[1]))
            proven = results.proven(supplier, waiter)
            matched.append({
                "have": have,
                "want": want,
                "supplier": str(supplier.get("path") or ""),
                "supplier_title": str(supplier.get("title") or supplier.get("headline") or supplier.get("path") or ""),
                "host_confirmed": _host_matched(have, want) or proven,
                "proven": proven,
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
            "preferred": any(item["supplier"] in prefer for item in matched),
            "proven": bool(matched) and all(item["proven"] for item in matched),
        })

    valid_groups = [group for group in groups if group["has_capability"] or group["missing"]]
    complete_groups = [group for group in groups if group["complete"]]
    partial_groups = [group for group in groups if group.get("matched") and not group["complete"]]
    if complete_groups:
        state = "unlocked"
        best = min(complete_groups, key=lambda g: (not g["preferred"], not g["proven"], not g["host_confirmed"],
                                                   len(g["terms"]), g["index"]))
    elif partial_groups:
        state = "partial"
        best = min(partial_groups, key=lambda g: (len(g["missing"]), not g["host_confirmed"], g["index"]))
    else:
        state = "waiting"
        best = min(valid_groups, key=lambda g: (len(g["missing"]), g["index"])) if valid_groups else None

    pool_by_path = {str(entry.get("path") or ""): entry for entry in supplier_pool}
    suppliers_by_path: dict[str, dict] = {}
    for item in best["matched"] if best else []:
        path = item["supplier"]
        if not path:
            continue
        out = suppliers_by_path.setdefault(path, {**_card(pool_by_path[path]), "matched": [], "host_confirmed": True})
        out["matched"].append({"have": item["have"], "want": item["want"], "host_confirmed": item["host_confirmed"]})
        out["host_confirmed"] = out["host_confirmed"] and item["host_confirmed"]
    chain_classes = entry_classes(waiter)
    latest_timestamp = ""
    for path in suppliers_by_path:
        chain_classes |= entry_classes(pool_by_path[path])
        latest_timestamp = max(latest_timestamp, str(pool_by_path[path].get("timestamp") or ""))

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
        "proven": bool(best and best["proven"]),
        "latest_supplier_timestamp": latest_timestamp,
    }


def _card(entry: dict) -> dict:
    """The part of a supplier a reader needs to judge it, its own needs included."""
    path = str(entry.get("path") or "")
    return {
        "path": path,
        "title": str(entry.get("title") or entry.get("headline") or path),
        "surface": str(entry.get("surface") or ""),
        "url": str(entry.get("url") or ""),
        "needs": list(entry.get("needs") or []),
        "gives": list(entry.get("gives") or []),
        "source": str(entry.get("source") or "gadget"),
        "proof": supplier_proof(entry),
    }


def _land(row: dict, resolved: dict[str, dict], by_path: dict[str, dict], results: ChainResults) -> dict:
    """Join a completed waiter to the paths behind its suppliers: hops from the start, depth and gain."""
    steps: list[dict] = []
    classes = set(row["classes"])
    depth, confirmed = 0, row["host_confirmed"]
    for supplier in row["suppliers"]:
        behind = resolved.get(supplier["path"]) or {}
        depth = max(depth, behind.get("depth", 0))
        confirmed = confirmed and behind.get("host_confirmed", True)
        last = {**_card(by_path[supplier["path"]]),
                "held": _placed(by_path[supplier["path"]], by_path[row["path"]], row["best_group"]["terms"])}
        for step in [*behind.get("steps", []), last]:
            if all(step["path"] != seen["path"] for seen in steps):
                steps.append(step)
                classes |= entry_classes(by_path[step["path"]])
    held = [term for step in steps for term in step["held"]]
    gain = [term for term in row["gives"]
            if term_word(term) == "other" or not any(_held(have, term) for have in held)]
    guesses = {(card["path"], card["term"]): card for supplier in row["suppliers"]
               for card in (resolved.get(supplier["path"]) or {}).get("guesses", [])}
    for item in row["best_group"]["matched"]:
        if not item["host_confirmed"]:
            blame, side = (row, "needs") if term_host(item["have"]) else (_card(by_path[item["supplier"]]), "gives")
            term = item["want"] if side == "needs" else item["have"]
            guesses[(blame["path"], term)] = {"path": blame["path"], "title": blame["title"], "side": side, "term": term}
    before = next((old for supplier in row["suppliers"]
                   if (old := results.reopened(by_path[supplier["path"]], by_path[row["path"]]))), None)
    return {**row, "steps": steps, "depth": depth + 1, "host_confirmed": confirmed, "gain": gain,
            "guesses": list(guesses.values()), "classes": sorted(classes), **({"ruled_out_before": before} if before else {})}


def _landings(waiting: list[dict], pool: dict[str, dict], resolved: dict[str, dict], *,
              results: ChainResults, prefer: bool = False) -> dict[str, dict]:
    """Complete waiters from what is already in ``pool``, round by round, until nothing more lands.

    Host-confirmed chains land first and hostless ones only after them, so a
    chain that can be confirmed never rests on a guess. Each round uses only
    entries that landed before it, so no chain can feed itself. With ``prefer``
    the pool starts from one gadget and a waiter counts only when the chain runs
    through it.
    """
    waiting = list(waiting)
    by_path = {**pool, **{str(entry.get("path") or ""): entry for entry in waiting}}
    through = {path for path in resolved if resolved[path].get("through")} if prefer else set()
    landed: dict[str, dict] = {}
    for confirmed_only in (True, False):
        while waiting:
            rows = []
            for entry in waiting:
                row = evaluate_chain(entry, list(pool.values()), results=results, resolved=resolved,
                                     confirmed_only=confirmed_only, prefer=through, useful_only=True)
                if row["state"] == "unlocked" and (not prefer or row["best_group"]["preferred"]):
                    rows.append(_land(row, resolved, by_path, results))
            if not rows:
                break
            for row in rows:
                landed[row["path"]] = resolved[row["path"]] = {**row, "through": prefer}
                pool[row["path"]] = by_path[row["path"]]
                through |= {row["path"]} if prefer else set()
            waiting = [entry for entry in waiting if str(entry.get("path") or "") not in landed]
    return landed


def _start(entry: dict, **extra: object) -> dict:
    return {"path": str(entry.get("path") or ""), "depth": 0, "steps": [], "host_confirmed": True, **extra}


def resolve_chains(entries: list[dict], results: ChainResults | None = None) -> dict[str, dict]:
    """Everything we have, worked up from what stands alone: path -> how we got it.

    A live entry is in the result when it stands alone (depth 0), or when every
    capability one of its needs groups asks for comes from entries already in the
    result. A converter nothing feeds is not in it, however good its ``gives``.
    """
    live = [entry for entry in entries if entry_live(entry)]
    pool = {str(entry.get("path") or ""): entry for entry in live if stands_alone(entry)}
    resolved = {path: _start(entry) for path, entry in pool.items()}
    _landings([entry for entry in live if not stands_alone(entry)], pool, resolved, results=results or ChainResults())
    return resolved


def _easier_way(entry: dict, have: list[dict], resolved: dict[str, dict], by_path: dict[str, dict],
                results: ChainResults) -> dict | None:
    """The chain that reaches a gadget usable alone only the hard way, or None when nothing feeds it."""
    for confirmed_only in (True, False):
        row = evaluate_chain(entry, have, results=results, resolved=resolved, confirmed_only=confirmed_only,
                             useful_only=True)
        if row["state"] == "unlocked":
            return _land(row, resolved, by_path, results)
    return None


def chain_states(entries: list[dict], results: ChainResults | None = None) -> list[dict]:
    """Every live gadget that needs a capability, with what we have that feeds it.

    ``state`` is ``unlocked`` (fed, and it adds something), ``redundant`` (all that
    feeds it already gives what it gives), ``partial`` or ``waiting``.
    ``converters`` names gadgets that would supply a missing term once fed. A
    gadget that stands alone the hard way is here too, for the easier way in.
    """
    results = results or ChainResults()
    resolved = resolve_chains(entries, results)
    live = [entry for entry in entries if entry_live(entry)]
    by_path = {str(entry.get("path") or ""): entry for entry in live}
    have = [entry for path, entry in by_path.items() if path in resolved]
    rows = []
    for path, entry in by_path.items():
        if stands_alone(entry) and not _wants_easier_way(entry):
            continue
        row = _easier_way(entry, have, resolved, by_path, results) if stands_alone(entry) else resolved.get(path)
        if row is None:
            row = {**evaluate_chain(entry, have, results=results, resolved=resolved),
                   "steps": [], "depth": 0, "gain": []}
            row["state"] = "redundant" if row["state"] == "unlocked" else row["state"]
            missing = {term for group in row["groups"] for term in group["missing"]}
            row["converters"] = [_card(other) for other in live
                                 if other is not entry and str(other.get("path") or "") not in resolved
                                 and not results.dead(other, entry)
                                 and any(satisfies(give, want) for give in other.get("gives") or [] for want in missing)]
        elif not row["gain"]:
            row = {**row, "state": "redundant"}
        rows.append(row)
    return rows


def _payoff_key(row: dict) -> tuple:
    """Host-confirmed first, then the best payout the chain adds, then the shorter chain.

    On equal payout, a gadget that also gives back something the chain already had
    goes last: with XSS in hand, "HTML injection to XSS, then ATO" is the long way round.
    """
    gives_back = any(term not in row["gain"] for term in row.get("gives") or [])
    return (not row["host_confirmed"], payoff_rank(row["gain"]), gives_back, row["depth"])


def _by_payoff(rows: list[dict]) -> list[dict]:
    rows = sorted(rows, key=lambda row: row["path"])
    rows.sort(key=lambda row: row.get("latest_supplier_timestamp") or "", reverse=True)
    rows.sort(key=_payoff_key)
    return rows


def unlocked_chains(entries: list[dict], *, vulnerability_class: str | None = None, host: str | None = None,
                    results: ChainResults | None = None, include_proven: bool = False) -> list[dict]:
    """Complete chains still to prove, optionally touching the requested class and/or host.

    Host-confirmed first, then best payoff, shortest chain and newest supplier. A
    chain already proven end to end is finished work and stays out unless asked for.
    """
    wanted = class_filter_value(vulnerability_class)
    complete = [row for row in chain_states(entries, results) if row["state"] == "unlocked"
                and (include_proven or not row["proven"])]
    if wanted:
        complete = [row for row in complete if wanted in row["classes"]]
    if host:
        complete = [row for row in complete if chain_on_host(row, host)]
    return _by_payoff(complete)


def missing_hosts(rows: list[dict]) -> list[dict]:
    """Cards whose missing host is what keeps chains a guess, the one behind most chains first.

    One supplier logged as plain ``html-injection`` can match every host in the
    program, and everything it feeds is a guess too. Putting the real host on that
    one card settles all of them.
    """
    cards: dict[str, dict] = {}
    for row in rows:
        for guess in row.get("guesses") or []:
            card = cards.setdefault(guess["path"], {"path": guess["path"], "title": guess["title"],
                                                    "terms": {}, "chains": []})
            card["terms"].setdefault(guess["side"], [])
            for values, value in ((card["terms"][guess["side"]], guess["term"]), (card["chains"], row["path"])):
                if value not in values:
                    values.append(value)
    return sorted(cards.values(), key=lambda card: (-len(card["chains"]), card["path"]))


FOLD_AT = 3


def fold_guesses(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    """``(rows worth reading one by one, folded)``: guesses that share one cause become one entry.

    Host-confirmed chains are never folded. ``why`` is ``no-host`` when the card
    itself names no host, or ``wanted-anywhere`` when the gadgets it feeds don't
    say which host they need it on. Every folded chain is still named in ``chains``.
    """
    guesses = [row for row in rows if not row["host_confirmed"]]
    folded = [{**card, "why": "no-host"} for card in missing_hosts(guesses) if len(card["chains"]) >= FOLD_AT]
    hidden = {path for card in folded for path in card["chains"]}
    fed: dict[str, dict] = {}
    for row in guesses:
        for supplier in row["suppliers"] if row["path"] not in hidden else []:
            fed.setdefault(supplier["path"], {"path": supplier["path"], "title": supplier["title"],
                                              "terms": {"gives": supplier["gives"]}, "chains": [],
                                              "why": "wanted-anywhere"})["chains"].append(row["path"])
    folded += [card for card in fed.values() if len(card["chains"]) >= FOLD_AT]
    hidden |= {path for card in folded for path in card["chains"]}
    folded.sort(key=lambda card: (-len(card["chains"]), card["path"]))
    return [row for row in rows if row["path"] not in hidden], folded


def suppliers_for(entries: list[dict], want: str, results: ChainResults | None = None) -> dict[str, list[dict]]:
    """Who gives this term: ``have`` it now, or ``converters`` that would once something feeds them."""
    resolved = resolve_chains(entries, results)
    out: dict[str, list[dict]] = {"have": [], "converters": []}
    for entry in entries:
        matches = [give for give in entry.get("gives") or [] if satisfies(give, want)] if entry_live(entry) else []
        if not matches:
            continue
        behind = resolved.get(str(entry.get("path") or ""))
        confirmed = any(_host_matched(give, want) for give in matches) and bool(behind and behind["host_confirmed"])
        out["have" if behind else "converters"].append({
            **_card(entry), "host_confirmed": confirmed, "steps": behind["steps"] if behind else [],
            "depth": behind["depth"] if behind else 0})
    for rows in out.values():
        rows.sort(key=lambda row: (not row["host_confirmed"], row["depth"], _PROOF_RANK.get(row["proof"], 1),
                                   _delivery_cost(row), row["path"]))
    return out


def opened_by(entries: list[dict], path: str, results: ChainResults | None = None) -> list[dict]:
    """Every door this one gadget opens, straight or through others, best payoff first.

    Each row's chain starts at the gadget. ``new`` is true when nothing else
    already opened that door; an old door is still listed, because a better way
    in is worth knowing. A converter that nothing feeds yet is followed as if fed.
    """
    results = results or ChainResults()
    entry = next((row for row in entries if str(row.get("path") or "") == path), None)
    if entry is None or not entry_live(entry) or not entry.get("gives"):
        return []
    others = [row for row in entries if entry_live(row) and str(row.get("path") or "") != path]
    base = resolve_chains(others, results)
    start = {**(resolve_chains(entries, results).get(path) or _start(entry)), "through": True}
    pool = {key: row for row in others if (key := str(row.get("path") or "")) in base}
    doors = _landings([row for row in others if not stands_alone(row) or _wants_easier_way(row)],
                      {**pool, path: entry}, {**base, path: start}, results=results, prefer=True)
    already = {row["path"] for row in chain_states(others, results) if row["state"] == "unlocked"}
    return _by_payoff([{**row, "new": key not in already} for key, row in doors.items() if row["gain"]])


def feeding(entries: list[dict], waiter: dict, results: ChainResults | None = None) -> dict[str, list[str]]:
    """Everything we have now that gives something this gadget needs: path -> gives."""
    resolved = resolve_chains(entries, results)
    wants = [want for group in waiter.get("needs") or [] for want in group]
    return {path: list(entry["gives"]) for entry in entries
            if (path := str(entry.get("path") or "")) in resolved and entry is not waiter
            and any(satisfies(have, want) for have in entry.get("gives") or [] for want in wants)}


def _group_missing_counts(row: dict) -> list[int]:
    return [len(group.get("missing") or []) for group in row.get("groups") or []
            if group.get("has_capability")]


def write_chain_summary(entries: list[dict], path: str, *, vulnerability_class: str | None = None,
                        results: ChainResults | None = None) -> dict:
    """What one written or changed gadget opens, and what already supplies its own needs.

    ``opens`` lists every door, ``newly_unlocked`` the ones nothing else opened,
    and ``advanced`` the waiters it brought closer without completing.
    """
    wanted = class_filter_value(vulnerability_class)
    empty = {"written": None, "ready": False, "opens": [], "newly_unlocked": [], "advanced": [], "class": wanted}
    entry = next((row for row in entries if str(row.get("path") or "") == path), None)
    if entry is None:
        return empty
    results = results or ChainResults()
    resolved = resolve_chains(entries, results)
    states = {row["path"]: row for row in chain_states(entries, results)}
    written = states.get(path)
    if written is None:  # it stands alone, or it is not live: show its needs against what we have
        have = [row for row in entries if str(row.get("path") or "") in resolved]
        written = evaluate_chain(entry, have, results=results, resolved=resolved)

    def in_class(row: dict) -> bool:
        return not wanted or wanted in row["classes"]

    opens = [row for row in opened_by(entries, path, results) if in_class(row)]
    advanced: list[dict] = []
    if path in resolved:
        before = {row["path"]: row for row in chain_states([row for row in entries if row is not entry], results)}
        for row in states.values():
            old = before.get(row["path"])
            if row["state"] != "partial" or old is None or not in_class(row):
                continue
            if any(now < then for now, then in zip(_group_missing_counts(row), _group_missing_counts(old))):
                advanced.append(row)
    return {"written": written, "ready": path in resolved, "opens": opens,
            "newly_unlocked": [row for row in opens if row["new"]], "advanced": advanced, "class": wanted}
