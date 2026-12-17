#!/usr/bin/env python3
"""trust_map.py - per-origin trust facts for ranking where XSS would be worth something.

For each origin it records the mechanical half of a trust map: the CSP the browser
actually enforces (per route), the session cookies' scope and flags, framing rules, and
which other origins a CORS endpoint trusts. It also classifies the hosts a CSP allowlists
(somewhere anyone can host script? a GTM container you can own?) and proposes MapStore
gadget lines. Wildcard and unclassified script hosts are flagged for review; this script
never probes them. It never writes MapStore and never decides impact: sensitive actions,
postMessage trust, OAuth redirect patterns and token storage stay agent work.

    A classification is a seed for review, not a verdict. The host lists are short and
    non-exhaustive; "other" means "not in a list", never "safe".

Subcommands:
  measure   live GETs, every URL scope-checked first, per-host rate limited
  from-har  the same analysis over a HAR capture, no network
  selftest  assert the parsers against built-in fixtures

Usage:
  bbh skills/trust-map/scripts/trust_map.py measure --program P --origin URL [...] --out DIR
  bbh skills/trust-map/scripts/trust_map.py from-har --program P --har FILE --out DIR
  bbh skills/trust-map/scripts/trust_map.py selftest
"""
from __future__ import annotations

import argparse
import datetime as _dt
import ipaddress
import json
import os
import re
import shlex
import sys
import tempfile
from collections import OrderedDict
from pathlib import Path
from urllib.parse import urljoin, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents import gadget_chain  # noqa: E402
from agents.scope_validator import OutOfScopeError, ScopeValidator  # noqa: E402

PROG = "bbh skills/trust-map/scripts/trust_map.py"
VERSION = 1
META_SCAN_BYTES = 200_000
MAX_REDIRECTS = 3
TIMEOUT = 20

COVERAGE = {
    "method": "deterministic_header_parse_plus_seed_host_lists",
    "exhaustive": False,
    "interpretation": "starting_points_for_agent_review",
    "notes": [
        "Host classes come from short seed lists; 'other' means not listed, not safe.",
        "jsonp_candidate and gadget_library_cdn are candidates: verify an endpoint or library version.",
        "Wildcard host-sources and unclassified ('other') script hosts are flagged for review; "
        "the script does not enumerate or probe them.",
        "CSP is measured per fetched URL only; other routes may send a different policy.",
        "CORS is measured only on the targets given; an untested API is unknown, not closed.",
        "Not measured: sensitive actions per origin, postMessage listeners, OAuth redirect_uri "
        "patterns, other origins' CSP allowlisting this host, auth token storage.",
    ],
}

NOT_MEASURED = [
    "Wildcard and unclassified script hosts: enumerate subdomains and inspect endpoints/JS for "
    "attacker-influenced JavaScript (csp-bypass).",
    "Sensitive actions reachable from each origin (email/password change, MFA, API keys, OAuth "
    "authorize, payout): browse as an owned account and note same-origin vs credentialed CORS.",
    "postMessage listeners and their origin checks: skills/xss/scripts/msglisteners.js.",
    "OAuth/SSO redirect_uri patterns: which origins can receive a code or token.",
    "Other origins whose CSP allowlists this host (a host-control gadget there = script there).",
    "Where auth tokens live (HttpOnly cookie, localStorage, in-memory bearer).",
]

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
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}
_META_RE = re.compile(rb"<meta\b[^>]*>", re.I)
_ATTR_RE = re.compile(rb"""([a-zA-Z-]+)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))""")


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


def classify_host(pattern: str, validator: ScopeValidator | None = None) -> list[str]:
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
                   validator: ScopeValidator | None = None) -> dict:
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
    """Would this policy let a script load from a host matching host_pattern (ignoring nonces)?"""
    if policy["script_sources"] is None:
        return True
    if policy["flags"]["strict_dynamic"]:
        return False
    if policy["flags"]["wildcard_or_scheme"]:
        return True
    return any(patterns_intersect(h["host"], host_pattern) for h in policy["hosts"])


def analyze_csp(enforced: list[str], report_only: list[str], meta: list[str],
                origin: str = "", validator: ScopeValidator | None = None) -> dict:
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


# ── Cookies, framing, CORS ───────────────────────────────────────────────────

def parse_set_cookie(line: str) -> dict:
    """Name and attributes only: the value is never kept."""
    parts = [p.strip() for p in str(line).split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    domain = attrs.get("domain", "").lstrip(".").lower()
    samesite = attrs.get("samesite") or "unset (browser default Lax in Chromium)"
    return {"name": name, "domain": domain or "host-only", "path": attrs.get("path", ""),
            "secure": "secure" in attrs, "httponly": "httponly" in attrs, "samesite": samesite,
            "script_readable": "httponly" not in attrs,
            "shared_with": f"{domain} and all subdomains" if domain else "this host only"}


def framing(headers: dict, csp: dict) -> dict:
    fa = [p["frame_ancestors"] for p in csp["enforced"] if p["delivery"] == "header" and p["frame_ancestors"]]
    return {"x_frame_options": headers.get("x-frame-options"), "frame_ancestors": fa or None}


def registrable(host: str) -> str | None:
    """Heuristic registrable domain (no public-suffix list); None for IPs and single labels."""
    host = host.strip(".").lower()
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2:
        return None
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def classify_cors(rows: dict) -> list[str]:
    """rows: variant -> {"origin_sent", "acao", "acac"}; variants: sibling, unrelated, null."""
    def got(variant):
        r = rows.get(variant) or {}
        return r.get("acao"), str(r.get("acac") or "").lower() == "true", r.get("origin_sent")
    classes = []
    acao, cred, sent = got("unrelated")
    if sent and acao == sent:
        classes.append("reflects_any_with_credentials" if cred else "reflects_any")
    acao, cred, sent = got("sibling")
    if sent and acao == sent:
        classes.append("allows_sibling_with_credentials" if cred else "allows_sibling")
    if got("null")[0] == "null":
        classes.append("allows_null")
    if any((rows.get(v) or {}).get("acao") == "*" for v in rows):
        classes.append("wildcard")
    return classes or ["none"]


# ── Gadget proposals ─────────────────────────────────────────────────────────

def _gadget(program: str, title: str, needs: str, gives: str, host: str, evidence: str, notes: list) -> dict | None:
    try:
        n = gadget_chain.format_needs(gadget_chain.parse_needs(needs))
        g = gadget_chain.format_gives(gadget_chain.parse_gives(gives))
    except ValueError as exc:
        notes.append(f"skipped gadget {title!r}: {exc}")
        return None
    cmd = " ".join(["bbh agents/map_store.py write", "--program", shlex.quote(program), "--surface xss",
                    "--title", shlex.quote(title), "--needs", shlex.quote(n), "--gives", shlex.quote(g),
                    "--tags trust-map --body-stdin"])
    return {"title": title, "surface": "xss", "needs": n, "gives": g, "host": host,
            "evidence": evidence, "command": cmd}


def gadget_candidates(program: str, origins: list[dict], cors: list[dict], notes: list) -> list[dict]:
    out, seen = [], set()
    for o in origins:
        host = urlsplit(o["origin"]).hostname or ""
        for page in o["pages"]:
            csp = page.get("csp")
            if not csp or csp["none_enforced"]:
                continue
            lever = [h["host"] for h in csp["script_hosts"] if h["allowed_by_all_enforced"]
                     and {"attacker_hostable", "gtm"} & set(h["classes"])]
            why = (f"enforced CSP on {page['url']} allows script from {', '.join(lever)}" if lever
                   else f"enforced CSP on {page['url']} allows inline script" if csp["inline_allowed"] else "")
            if why and host not in seen:
                seen.add(host)
                g = _gadget(program, f"CSP on {host} lets injected markup run script", f"html-injection@{host}",
                            f"xss@{host}", host, why, notes)
                out.append(g) if g else None
    for row in cors:
        thost = urlsplit(row["target"]).hostname or ""
        if "allows_sibling_with_credentials" in row["classes"] and row.get("sibling_registrable"):
            g = _gadget(program, f"{thost} CORS trusts *.{row['sibling_registrable']} with credentials",
                        f"xss@*.{row['sibling_registrable']}", f"cross-account-read@{thost}", thost,
                        f"{row['target']} answered Origin {row['variants']['sibling']['origin_sent']} with "
                        "ACAO echo and ACAC true; verify a sensitive credentialed read", notes)
            out.append(g) if g else None
        if "reflects_any_with_credentials" in row["classes"]:
            g = _gadget(program, f"{thost} CORS reflects any origin with credentials", "one-click",
                        f"cross-account-read@{thost}", thost,
                        f"{row['target']} echoed an unrelated Origin with ACAC true; standalone CORS lead, "
                        "verify a sensitive credentialed read", notes)
            out.append(g) if g else None
    return out


# ── Records ──────────────────────────────────────────────────────────────────

def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def origin_of(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower()


def page_record(url: str, final_url: str, status, redirects, headers: dict, set_cookies: list[str],
                body_head: bytes, source: str, validator=None, measured_at: str | None = None) -> dict:
    csp = analyze_csp(headers.get("content-security-policy-list", []),
                      headers.get("content-security-policy-report-only-list", []),
                      meta_csp_from_html(body_head), origin_of(final_url), validator)
    return {"url": url, "final_url": final_url, "status": status, "redirects": redirects,
            "measured_at": measured_at or _now(), "source": source, "csp": csp,
            "cookies": [parse_set_cookie(c) for c in set_cookies], "framing": framing(headers, csp)}


def summarize(origin: str, pages: list[dict], in_scope) -> dict:
    measured = [p for p in pages if p.get("csp")]
    verdicts = {p["url"]: p["csp"]["verdict"] for p in measured}
    weakest = min(verdicts.values(), key=VERDICT_ORDER.index) if verdicts else None
    cookies = {}
    for p in measured:
        for c in p["cookies"]:
            cookies[(c["name"], c["domain"])] = c
    hosts = {}
    for p in measured:
        for h in p["csp"]["script_hosts"]:
            prev = hosts.get(h["host"])
            if prev is None:
                hosts[h["host"]] = dict(h)
            else:
                prev["allowed_by_all_enforced"] = (
                    bool(prev.get("allowed_by_all_enforced"))
                    or bool(h.get("allowed_by_all_enforced"))
                )
    review_hosts = sorted(h["host"] for h in hosts.values()
                          if h.get("needs_review") and h.get("allowed_by_all_enforced", True))
    return {"origin": origin, "in_scope": in_scope, "pages": pages,
            "summary": {"weakest_csp_verdict": weakest, "csp_verdict_by_url": verdicts,
                        "cookies": list(cookies.values()), "script_hosts": list(hosts.values()),
                        "script_hosts_needing_review": review_hosts,
                        "framing": measured[0]["framing"] if measured else None}}


def _header_dict(pairs) -> dict:
    """Lowercased single-value dict plus *-list entries for CSP and Set-Cookie."""
    out: dict = {"content-security-policy-list": [], "content-security-policy-report-only-list": [], "set-cookie-list": []}
    for name, value in pairs:
        k = name.lower()
        if k in ("content-security-policy", "content-security-policy-report-only", "set-cookie"):
            out[k + "-list"].append(value)
        else:
            out.setdefault(k, value)
    return out


# ── Output ───────────────────────────────────────────────────────────────────

def _md_escape(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def render_md(doc: dict) -> str:
    lines = [f"# Trust map: {doc['program']}", "", f"Generated {doc['generated_at']}. Seeds for review, "
             "not verdicts (`coverage.exhaustive: false`).", "",
             "| origin | enforced CSP (weakest route) | notable script hosts | cookies (scope, HttpOnly, SameSite) | framing |",
             "|---|---|---|---|---|"]
    for o in doc["origins"]:
        s = o["summary"]
        hosts = []
        for h in s["script_hosts"]:
            if not h.get("allowed_by_all_enforced", True):
                continue
            labels = list(h["classes"])
            if h.get("wildcard"):
                labels.append("wildcard")
            if h.get("needs_review"):
                labels.append("needs review")
            hosts.append(f"{h['host']} ({'/'.join(labels)})")
        cookies = [f"{c['name']}: {c['domain']}, {'HttpOnly' if c['httponly'] else 'script-readable'}, "
                   f"{c['samesite'].split(' ')[0]}" for c in s["cookies"][:10]]
        fr = s["framing"] or {}
        frame = fr.get("frame_ancestors") or fr.get("x_frame_options") or "none"
        scope = "" if o["in_scope"] in (True, None) else f" ({o['in_scope']})"
        lines.append("| " + " | ".join(_md_escape(x) for x in [
            o["origin"] + scope, s["weakest_csp_verdict"] or "not measured", "; ".join(hosts) or "-",
            "; ".join(cookies) or "-", frame]) + " |")
    review_lines = []
    for o in doc["origins"]:
        for h in o["summary"]["script_hosts"]:
            if h.get("allowed_by_all_enforced", True) and h.get("needs_review"):
                review_lines.append(f"- {o['origin']} -> {h['host']}: {'; '.join(h.get('review_reasons') or [])}")
    if review_lines:
        lines += ["", "## Script hosts needing review", ""] + review_lines
    if doc["cors"]:
        lines += ["", "## CORS", "", "| target | classes | evidence |", "|---|---|---|"]
        for r in doc["cors"]:
            ev = "; ".join(f"{k}: sent {v.get('origin_sent')} -> ACAO {v.get('acao')}, ACAC {v.get('acac')}"
                           for k, v in r["variants"].items())
            lines.append(f"| {_md_escape(r['target'])} | {', '.join(r['classes'])} | {_md_escape(ev)} |")
    if doc["skipped"]:
        lines += ["", "## Skipped", ""] + [f"- {_md_escape(s['url'])}: {_md_escape(s['reason'])}" for s in doc["skipped"]]
    lines += ["", "## Not measured by this script (map by hand)", ""] + [f"- {x}" for x in NOT_MEASURED]
    if doc.get("gadget_notes"):
        lines += ["", "## Gadget notes", ""] + [f"- {x}" for x in doc["gadget_notes"]]
    return "\n".join(lines) + "\n"


def _atomic_write(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


def write_outputs(out_dir: Path, doc: dict, gadgets: list[dict], force: bool) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    if any(out_dir.iterdir()) and not force:
        raise SystemExit(f"{PROG}: {out_dir} is not empty; choose a new run directory or pass --force")
    _atomic_write(out_dir / "trust_map.json", json.dumps(doc, indent=2, default=list) + "\n")
    _atomic_write(out_dir / "trust_map.md", render_md(doc))
    _atomic_write(out_dir / "gadget_candidates.jsonl", "".join(json.dumps(g) + "\n" for g in gadgets))


def build_doc(program: str, origins: list[dict], cors: list[dict], skipped: list[dict]) -> tuple[dict, list[dict]]:
    notes: list[str] = []
    gadgets = gadget_candidates(program, origins, cors, notes)
    doc = {"version": VERSION, "program": program, "generated_at": _now(), "coverage": COVERAGE,
           "origins": origins, "cors": cors, "skipped": skipped, "gadget_notes": notes}
    return doc, gadgets


# ── measure (live) ───────────────────────────────────────────────────────────

def _cookie_applies(host: str, scope: str) -> bool:
    scope = scope.lower()
    if scope.startswith("*."):
        return host == scope[2:] or host.endswith(scope[1:])
    return host == scope


class Fetcher:
    def __init__(self, program: str, validator: ScopeValidator, args):
        import requests
        from agents.rate_limiter import create_http_limiter
        self.requests = requests
        self.validator = validator
        self.limiter = create_http_limiter(program)
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) trust-map/1"
        for h in args.header or []:
            k, _, v = h.partition(":")
            self.session.headers[k.strip()] = v.strip()
        if args.proxy:
            self.session.proxies = {"http": args.proxy, "https": args.proxy}
        self.session.verify = args.ca_bundle or True
        self.cookie = Path(args.cookie_file).read_text(encoding="utf-8").strip() if args.cookie_file else None
        self.cookie_scope = args.cookie_scope
        self.skipped: list[dict] = []

    def allowed(self, url: str, why: str) -> bool:
        try:
            self.validator.validate_or_fail(url)
            return True
        except OutOfScopeError:
            self.skipped.append({"url": url, "reason": f"out of scope ({why}); not requested"})
            return False

    def get(self, url: str, extra_headers: dict | None = None):
        host = (urlsplit(url).hostname or "").lower()
        headers = dict(extra_headers or {})
        if self.cookie and _cookie_applies(host, self.cookie_scope):
            headers["Cookie"] = self.cookie
        self.limiter.wait_for_host(host)
        resp = self.session.get(url, headers=headers, allow_redirects=False, stream=True, timeout=TIMEOUT)
        self.limiter.adapt_to_response(resp)
        return resp

    def page(self, url: str) -> dict | None:
        chain, current = [], url
        for _ in range(MAX_REDIRECTS + 1):
            if not self.allowed(current, "redirect hop" if chain else "origin"):
                if not chain:
                    return None
                return {"url": url, "final_url": chain[-1]["url"], "status": chain[-1]["status"],
                        "redirects": chain, "measured_at": _now(), "source": "live", "csp": None,
                        "cookies": [], "framing": None, "error": "redirect leaves scope"}
            try:
                resp = self.get(current)
            except self.requests.RequestException as exc:
                return {"url": url, "final_url": current, "status": None, "redirects": chain,
                        "measured_at": _now(), "source": "live", "csp": None, "cookies": [],
                        "framing": None, "error": type(exc).__name__}
            with resp:
                loc = resp.headers.get("location")
                if 300 <= resp.status_code < 400 and loc and len(chain) < MAX_REDIRECTS:
                    chain.append({"url": current, "status": resp.status_code})
                    current = urljoin(current, loc)
                    continue
                pairs = list(resp.raw.headers.items())
                head = b""
                if "html" in (resp.headers.get("content-type") or "").lower():
                    head = resp.raw.read(META_SCAN_BYTES, decode_content=True) or b""
                headers = _header_dict(pairs)
                return page_record(url, current, resp.status_code, chain, headers,
                                   headers["set-cookie-list"], head, "live", self.validator)
        return None

    def cors(self, target: str, sibling_override: str | None) -> dict | None:
        if not self.allowed(target, "cors target"):
            return None
        host = (urlsplit(target).hostname or "").lower()
        sib_reg = registrable(urlsplit(sibling_override).hostname or "") if sibling_override else registrable(host)
        variants = {"unrelated": "https://trustmap-probe.invalid", "null": "null"}
        if sibling_override:
            variants["sibling"] = sibling_override.rstrip("/")
        elif sib_reg:
            variants["sibling"] = f"https://trustmap-probe.{sib_reg}"
        rows = {}
        for name, origin in variants.items():
            try:
                resp = self.get(target, {"Origin": origin})
            except self.requests.RequestException as exc:
                rows[name] = {"origin_sent": origin, "error": type(exc).__name__}
                continue
            with resp:
                rows[name] = {"origin_sent": origin, "status": resp.status_code,
                              "acao": resp.headers.get("access-control-allow-origin"),
                              "acac": resp.headers.get("access-control-allow-credentials"),
                              "vary": resp.headers.get("vary")}
        return {"target": target, "measured_at": _now(), "source": "live", "variants": rows,
                "classes": classify_cors(rows), "sibling_registrable": sib_reg,
                "sibling_note": None if sibling_override else
                "sibling chosen by a heuristic registrable domain (no public-suffix list)" if sib_reg else
                "no registrable domain (IP or single label): sibling variant not sent"}


def _collect_urls(args) -> list[str]:
    urls = list(args.origin or [])
    if args.origins_file:
        for line in Path(args.origins_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return list(dict.fromkeys(urls))


def cmd_measure(args) -> int:
    validator = ScopeValidator(args.program, strict=True)
    if validator.is_empty():
        print(f"{PROG}: no saved scope for program {args.program!r}. Load the pullscope skill and save "
              "the program scope first; from-har works without it.", file=sys.stderr)
        return 2
    if args.cookie_file and not args.cookie_scope:
        print(f"{PROG}: --cookie-file needs --cookie-scope HOST or *.DOMAIN (where a browser would send it)",
              file=sys.stderr)
        return 2
    urls = _collect_urls(args)
    if not urls:
        print(f"{PROG}: give at least one --origin or --origins-file", file=sys.stderr)
        return 2
    fetcher = Fetcher(args.program, validator, args)
    grouped: OrderedDict[str, list[str]] = OrderedDict()
    for u in urls:
        grouped.setdefault(origin_of(u), [])
        if len(grouped[origin_of(u)]) < args.max_pages_per_origin:
            grouped[origin_of(u)].append(u)
    origins = []
    for origin, page_urls in grouped.items():
        pages = [p for p in (fetcher.page(u) for u in page_urls) if p]
        if pages:
            origins.append(summarize(origin, pages, True))
    targets = list(args.cors_target or []) + ([o + "/" for o in grouped] if args.cors_self else [])
    cors = [r for r in (fetcher.cors(t, args.sibling_origin) for t in dict.fromkeys(targets)) if r]
    doc, gadgets = build_doc(args.program, origins, cors, fetcher.skipped)
    write_outputs(Path(args.out), doc, gadgets, args.force)
    print(f"{len(origins)} origin(s), {len(cors)} CORS target(s), {len(fetcher.skipped)} skipped, "
          f"{len(gadgets)} gadget candidate(s) -> {args.out}")
    return 0


# ── from-har ─────────────────────────────────────────────────────────────────

def _har_pairs(headers) -> list[tuple[str, str]]:
    return [(h.get("name", ""), h.get("value", "")) for h in headers or []]


def cmd_from_har(args) -> int:
    har = json.loads(Path(args.har).read_text(encoding="utf-8"))
    validator = ScopeValidator(args.program, strict=False)
    scoped = not validator.is_empty()
    wanted = {origin_of(u) for u in args.origin or []}
    cap = args.max_pages_per_origin
    source = f"har:{Path(args.har).name}"
    pages: OrderedDict[str, OrderedDict] = OrderedDict()
    cors: list[dict] = []
    for e in har.get("log", {}).get("entries", []):
        req, resp = e.get("request", {}), e.get("response", {})
        url = req.get("url", "")
        if not url.startswith(("http://", "https://")) or (wanted and origin_of(url) not in wanted):
            continue
        rh = _header_dict(_har_pairs(resp.get("headers")))
        mime = (resp.get("content", {}).get("mimeType") or rh.get("content-type") or "").lower()
        sent_origin = next((v for k, v in _har_pairs(req.get("headers")) if k.lower() == "origin"), None)
        if sent_origin and "access-control-allow-origin" in rh:
            host = (urlsplit(url).hostname or "").lower()
            sent_host = (urlsplit(sent_origin).hostname or "").lower()
            same_reg = registrable(host) and registrable(sent_host) == registrable(host)
            variant = "null" if sent_origin == "null" else "sibling" if same_reg else "unrelated"
            row = {variant: {"origin_sent": sent_origin, "status": resp.get("status"),
                             "acao": rh.get("access-control-allow-origin"),
                             "acac": rh.get("access-control-allow-credentials")}}
            cors.append({"target": url, "measured_at": e.get("startedDateTime"), "source": source,
                         "variants": row, "classes": classify_cors(row),
                         "sibling_registrable": registrable(host) if variant == "sibling" else None,
                         "sibling_note": "observed in capture only; one Origin per row"})
        if e.get("_resourceType") == "document" or "text/html" in mime:
            text = resp.get("content", {}).get("text") or ""
            body = text.encode("utf-8", "replace")[:META_SCAN_BYTES] if resp.get("content", {}).get("encoding") != "base64" else b""
            rec = page_record(url, url, resp.get("status"), [], rh, rh["set-cookie-list"], body, source,
                              validator if scoped else None, e.get("startedDateTime"))
            bucket = pages.setdefault(origin_of(url), OrderedDict())
            if url in bucket or len(bucket) < cap:
                bucket[url] = rec
    origins = []
    for origin, bucket in pages.items():
        in_scope = (validator.is_in_scope(origin + "/") or "out of scope") if scoped else "unchecked"
        origins.append(summarize(origin, list(bucket.values()), in_scope))
    doc, gadgets = build_doc(args.program, origins, cors, [])
    write_outputs(Path(args.out), doc, gadgets, args.force)
    print(f"{len(origins)} origin(s), {len(cors)} CORS row(s), {len(gadgets)} gadget candidate(s) -> {args.out}")
    return 0


# ── selftest ─────────────────────────────────────────────────────────────────

def selftest() -> int:
    checks = []
    def check(name, cond):
        checks.append((name, bool(cond)))
    strict = analyze_csp(["script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'"], [], [])
    check("strict nonce + strict-dynamic -> strict", strict["verdict"] == "strict")
    check("unsafe-inline ignored beside a nonce", not strict["inline_allowed"])
    allow = analyze_csp(["script-src 'self' www.googletagmanager.com cdn.jsdelivr.net/npm/ *.example.com"], [], [])
    classes = {h["host"]: h["classes"] for h in allow["script_hosts"]}
    check("GTM classified gtm", classes.get("www.googletagmanager.com") == ["gtm"])
    check("jsdelivr classified attacker_hostable", "attacker_hostable" in classes.get("cdn.jsdelivr.net", []))
    check("host allowlist with hostable host -> weak", allow["verdict"] == "weak: attacker-hostable host allowed")
    wild = analyze_csp(["script-src 'self' *.example.com plain.example.net"], [], [])
    wild_hosts = {h["host"]: h for h in wild["script_hosts"]}
    check("wildcard and unclassified script hosts flagged for review",
          wild_hosts["*.example.com"]["wildcard"] and wild_hosts["*.example.com"]["needs_review"]
          and wild_hosts["plain.example.net"]["needs_review"])
    ro = analyze_csp([], ["script-src 'none'"], [])
    check("report-only only -> report-only", ro["verdict"] == "report-only" and ro["report_only_only"])
    both = analyze_csp(["script-src 'unsafe-inline' cdn.jsdelivr.net", "script-src 'self'"], [], [])
    check("policies are cumulative", not both["inline_allowed"] and both["verdict"] == "host-allowlist")
    c1 = parse_set_cookie("sid=SECRET; Domain=.example.com; Path=/; Secure; HttpOnly; SameSite=Lax")
    c2 = parse_set_cookie("pref=VALUE; Path=/")
    check("domain cookie shared with subdomains", c1["shared_with"] == "example.com and all subdomains" and c1["httponly"])
    check("host-only script-readable cookie, SameSite unset", c2["domain"] == "host-only" and c2["script_readable"]
          and c2["samesite"].startswith("unset"))
    check("cookie values never kept", "SECRET" not in json.dumps(c1) and "VALUE" not in json.dumps(c2))
    rows = {"unrelated": {"origin_sent": "https://x.invalid", "acao": "https://x.invalid", "acac": "true"},
            "sibling": {"origin_sent": "https://p.example.com", "acao": "https://p.example.com", "acac": "true"}}
    check("CORS reflection classified", classify_cors(rows) == ["reflects_any_with_credentials", "allows_sibling_with_credentials"])
    check("registrable heuristic", registrable("a.b.example.co.uk") == "example.co.uk" and registrable("10.0.0.1") is None)
    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    failed = [n for n, ok in checks if not ok]
    print(f"{len(checks) - len(failed)}/{len(checks)} passed")
    return 1 if failed else 0


# ── CLI ──────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=PROG, description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure", help="live GETs; every URL scope-checked first")
    m.add_argument("--program", required=True)
    m.add_argument("--origin", action="append", help="URL to measure (paths allowed: several per origin = several routes)")
    m.add_argument("--origins-file", help="file of URLs, one per line (# comments)")
    m.add_argument("--max-pages-per-origin", type=int, default=1)
    m.add_argument("--cors-target", action="append", help="API URL to probe with sibling/unrelated/null Origin")
    m.add_argument("--cors-self", action="store_true", help="also probe each origin root for CORS")
    m.add_argument("--sibling-origin", help="override the heuristic sibling origin, e.g. https://x.example.co.uk")
    m.add_argument("--cookie-file", help="file holding an owned session's Cookie header value (never printed)")
    m.add_argument("--cookie-scope", help="HOST or *.DOMAIN the cookie is sent to, like a browser would")
    m.add_argument("--header", action="append", help="extra request header 'Name: value' (program-required headers)")
    m.add_argument("--proxy", help="task proxy URL")
    m.add_argument("--ca-bundle", help="CA bundle for a MITM proxy (verification stays on)")
    m.add_argument("--out", required=True)
    m.add_argument("--force", action="store_true", help="allow writing into a non-empty --out")
    h = sub.add_parser("from-har", help="analyze a HAR capture; no network")
    h.add_argument("--program", required=True)
    h.add_argument("--har", required=True)
    h.add_argument("--origin", action="append", help="only these origins (optional filter)")
    h.add_argument("--max-pages-per-origin", type=int, default=10)
    h.add_argument("--out", required=True)
    h.add_argument("--force", action="store_true")
    sub.add_parser("selftest", help="assert the parsers against built-in fixtures")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "selftest":
        return selftest()
    if args.cmd == "measure":
        return cmd_measure(args)
    return cmd_from_har(args)


if __name__ == "__main__":
    sys.exit(main())
