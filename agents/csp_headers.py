#!/usr/bin/env python3
"""Pure CSP header parsing and posture classification shared across BBH tools.

The trust-map script and the Surface Index both need the same policy parser and
host classifier. Raw header values are never mutated here: analysis produces a
derived posture next to the exact input string.
"""
from __future__ import annotations

import re
from collections import OrderedDict

META_SCAN_BYTES = 200_000

# Seed lists. Patterns: exact host or "*.base" (any subdomain of base).
HOST_CLASSES: list[tuple[str, list[str]]] = [
    ("gtm", ["www.googletagmanager.com", "googletagmanager.com"]),
    ("attacker_hostable", [
        "*.s3.amazonaws.com", "s3.amazonaws.com", "*.cloudfront.net", "*.azurewebsites.net",
        "*.blob.core.windows.net", "storage.googleapis.com", "*.appspot.com", "*.firebaseapp.com",
        "*.web.app", "*.herokuapp.com", "*.vercel.app", "*.netlify.app", "*.pages.dev",
        "*.workers.dev", "*.github.io", "raw.githubusercontent.com", "gist.githubusercontent.com",
        "cdn.jsdelivr.net", "unpkg.com",
    ]),
    ("gadget_library_cdn", ["cdnjs.cloudflare.com", "ajax.googleapis.com", "code.jquery.com"]),
    ("jsonp_candidate", ["*.google.com", "www.google.com", "accounts.google.com", "*.googleapis.com"]),
]
CLASS_NOTES = {
    "gtm": "own-container fixture: see the xss-gtm skill",
    "attacker_hostable": "anyone can publish content here with their own account",
    "gadget_library_cdn": "candidate, verify: old AngularJS/jQuery reachable here?",
    "jsonp_candidate": "candidate, verify: a callback endpoint on this host?",
}
# Weakest first; the origin summary reports the weakest verdict across its pages.
VERDICT_ORDER = ["none", "report-only", "weak: inline allowed", "weak: attacker-hostable host allowed",
                 "weak: scheme or wildcard allowed", "host-allowlist", "nonce/hash", "strict"]
_META_RE = re.compile(rb"<meta\b[^>]*>", re.I)
_ATTR_RE = re.compile(rb"""([a-zA-Z-]+)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))""")

CSP_CLASS_BY_VERDICT = {
    "strict": "strict",
    "nonce/hash": "nonce-hash",
    "host-allowlist": "host-allowlist",
    "weak: inline allowed": "weak-inline",
    "weak: attacker-hostable host allowed": "weak-attacker-host",
    "weak: scheme or wildcard allowed": "weak-scheme-wildcard",
    "report-only": "report-only",
    "none": "none",
}


# ── CSP ──────────────────────────────────────────────────────────────────────

def split_policies(values: list[str]) -> list[str]:
    """Header values (one per header) into individual policies; a comma separates policies."""
    out = []
    for value in values or []:
        out.extend(p.strip() for p in str(value).split(",") if p.strip())
    return out


def parse_csp(policy: str) -> "OrderedDict[str, list[str]]":
    """Directive -> source list. Names are case-insensitive; a repeated directive is ignored (spec)."""
    directives: OrderedDict[str, list[str]] = OrderedDict()
    for part in policy.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:
            directives[name] = tokens[1:]
    return directives


def effective_script_sources(directives) -> tuple[str | None, list[str] | None]:
    for name in ("script-src-elem", "script-src", "default-src"):
        if name in directives:
            return name, directives[name]
    return None, None


def _host_of_source(src: str) -> tuple[str, str] | None:
    """A host-source expression into (host pattern, path); None for keywords and schemes."""
    s = src.strip()
    if not s or s.startswith("'") or s == "*" or re.fullmatch(r"[a-z][a-z0-9+.-]*:", s, re.I):
        return None
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s, flags=re.I)
    host, _, path = s.partition("/")
    host = host.rsplit(":", 1)[0] if re.search(r":(\d+|\*)$", host) else host
    return host.lower(), ("/" + path) if path else ""


def _split_pattern(p: str) -> tuple[str, bool]:
    return (p[2:], True) if p.startswith("*.") else (p, False)


def patterns_intersect(a: str, b: str) -> bool:
    """Do two host patterns ("x.com" or "*.x.com") match at least one host in common?"""
    abase, awild = _split_pattern(a)
    bbase, bwild = _split_pattern(b)
    if not awild and not bwild:
        return abase == bbase
    if awild and not bwild:
        return bbase.endswith("." + abase)
    if bwild and not awild:
        return abase.endswith("." + bbase)
    return abase == bbase or abase.endswith("." + bbase) or bbase.endswith("." + abase)


def classify_host(pattern: str, validator=None) -> list[str]:
    classes = [name for name, pats in HOST_CLASSES if any(patterns_intersect(pattern, p) for p in pats)]
    if validator is not None and not validator.is_empty():
        base, wild = _split_pattern(pattern)
        probe = f"https://trustmap-probe.{base}/" if wild else f"https://{base}/"
        try:
            if validator.is_in_scope(probe):
                classes.append("program_scope")
        except Exception:  # an unparseable pattern is simply not labelled
            pass
    return classes or ["other"]


def analyze_policy(policy: str, origin: str = "", delivery: str = "header",
                   validator=None) -> dict:
    d = parse_csp(policy)
    used, sources = effective_script_sources(d)
    lowered = [s.lower() for s in (sources or [])]
    nonce = any(s.startswith("'nonce-") for s in lowered)
    hashed = any(re.match(r"'sha(256|384|512)-", s) for s in lowered)
    strict_dynamic = "'strict-dynamic'" in lowered
    restricted = sources is not None
    hosts = []
    for src in sources or []:
        parsed = _host_of_source(src)
        if parsed:
            pattern, path = parsed
            hosts.append({"source": src, "host": pattern, "path": path,
                          "classes": classify_host(pattern, validator),
                          "wildcard": pattern.startswith("*."),
                          "ignored_by_strict_dynamic": strict_dynamic})
    flags = {
        "unsafe_inline_effective": (not restricted) or ("'unsafe-inline'" in lowered and not (nonce or hashed or strict_dynamic)),
        "unsafe_eval": (not restricted) or "'unsafe-eval'" in lowered,
        "strict_dynamic": strict_dynamic,
        "nonce": nonce,
        "hash": hashed,
        "wildcard_or_scheme": restricted and not strict_dynamic and any(s in ("*", "https:", "http:") for s in lowered),
        "data_or_blob": restricted and any(s in ("data:", "blob:") for s in lowered),
        "missing_object_src": "object-src" not in d and "default-src" not in d,
        "missing_base_uri": "base-uri" not in d,
    }
    return {"delivery": delivery, "policy": policy, "script_directive": used,
            "script_sources": sources, "script_src_attr": d.get("script-src-attr"),
            "frame_ancestors": d.get("frame-ancestors"), "flags": flags, "hosts": hosts,
            "self_origin": origin}


def _host_allowed(policy: dict, host_pattern: str) -> bool:
    """Would this policy let a script load from host matching host_pattern (ignoring nonces)?"""
    if policy["script_sources"] is None:
        return True
    if policy["flags"]["strict_dynamic"]:
        return False
    if policy["flags"]["wildcard_or_scheme"]:
        return True
    return any(patterns_intersect(h["host"], host_pattern) for h in policy["hosts"])


def analyze_csp(enforced: list[str], report_only: list[str], meta: list[str],
                origin: str = "", validator=None) -> dict:
    """Every enforced policy (header and meta) must allow a load: verdicts are combined that way."""
    policies = ([analyze_policy(p, origin, "header", validator) for p in split_policies(enforced)]
                + [analyze_policy(p, origin, "meta", validator) for p in meta])
    ro = [analyze_policy(p, origin, "report-only", validator) for p in split_policies(report_only)]
    hosts: dict[str, dict] = {}
    for pol in policies:
        for h in pol["hosts"]:
            hosts.setdefault(h["host"], {"host": h["host"], "classes": h["classes"], "paths": set(),
                                         "wildcard": h["host"].startswith("*.")})
            if h["path"]:
                hosts[h["host"]]["paths"].add(h["path"])
    for h in hosts.values():
        h["allowed_by_all_enforced"] = all(_host_allowed(p, h["host"]) for p in policies)
        h["paths"] = sorted(h["paths"])
        h["notes"] = [CLASS_NOTES[c] for c in h["classes"] if c in CLASS_NOTES]
        reasons = []
        if h["wildcard"]:
            reasons.append("wildcard host-source: enumerate subdomains and inspect endpoints for "
                           "JS hosting (see csp-bypass)")
        if not any(c in CLASS_NOTES for c in h["classes"]):
            reasons.append("unclassified host: verify whether it can serve attacker-influenced "
                           "JavaScript (see csp-bypass)")
        h["needs_review"] = bool(reasons)
        h["review_reasons"] = reasons
    inline = bool(policies) and all(p["flags"]["unsafe_inline_effective"] for p in policies)
    leverage = [h for h in hosts.values() if h["allowed_by_all_enforced"]
                and {"attacker_hostable", "gtm"} & set(h["classes"])]
    if not policies:
        verdict = "report-only" if ro else "none"
    elif inline:
        verdict = "weak: inline allowed"
    elif leverage:
        verdict = "weak: attacker-hostable host allowed"
    elif all(p["flags"]["wildcard_or_scheme"] or p["script_sources"] is None for p in policies):
        verdict = "weak: scheme or wildcard allowed"
    elif any(p["flags"]["strict_dynamic"] and (p["flags"]["nonce"] or p["flags"]["hash"]) for p in policies):
        verdict = "strict"
    elif any(p["flags"]["nonce"] or p["flags"]["hash"] for p in policies):
        verdict = "nonce/hash"
    else:
        verdict = "host-allowlist"
    return {"verdict": verdict, "none_enforced": not policies, "report_only_only": not policies and bool(ro),
            "inline_allowed": inline,
            "eval_allowed": bool(policies) and all(p["flags"]["unsafe_eval"] for p in policies),
            "enforced": policies, "report_only": ro, "script_hosts": sorted(hosts.values(), key=lambda h: h["host"])}


def meta_csp_from_html(body: bytes) -> list[str]:
    out = []
    for tag in _META_RE.findall(body[:META_SCAN_BYTES] or b""):
        attrs = {m.group(1).lower(): (m.group(3) or m.group(4) or m.group(5) or b"") for m in _ATTR_RE.finditer(tag)}
        if attrs.get(b"http-equiv", b"").lower() == b"content-security-policy" and attrs.get(b"content"):
            out.append(attrs[b"content"].decode("utf-8", "replace"))
    return out


def csp_class(verdict: str | None) -> str:
    """Normalize a trust-map verdict into a queryable slug; unknown reads as none."""
    return CSP_CLASS_BY_VERDICT.get(str(verdict or "none"), "none")


def analyze_csp_headers(raw_csp: str | None, raw_csp_report_only: str | None = None) -> dict:
    """Derive posture from exact raw header values without altering them."""
    enforced = [raw_csp] if isinstance(raw_csp, str) else []
    report_only = [raw_csp_report_only] if isinstance(raw_csp_report_only, str) else []
    posture = analyze_csp(enforced, report_only, [])
    posture["csp_class"] = csp_class(posture.get("verdict"))
    return posture
