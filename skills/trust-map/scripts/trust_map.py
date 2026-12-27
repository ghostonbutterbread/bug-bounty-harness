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
  bbh skills/trust-map/scripts/trust_map.py from-har --program P --har FILE [--page URL] --out DIR
  bbh skills/trust-map/scripts/trust_map.py selftest

The last line and `status` in trust_map.json say how much was measured. Exit 0: all of
it, 3: some URLs or CORS probes got no usable answer, 1: nothing was measured.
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
from agents.csp_headers import (  # noqa: E402
    CLASS_NOTES,
    HOST_CLASSES,
    META_SCAN_BYTES,
    VERDICT_ORDER,
    _host_allowed,
    _host_of_source,
    _split_pattern,
    analyze_csp,
    analyze_policy,
    classify_host,
    effective_script_sources,
    meta_csp_from_html,
    parse_csp,
    patterns_intersect,
    split_policies,
)
from agents.scope_validator import OutOfScopeError, ScopeValidator  # noqa: E402

PROG = "bbh skills/trust-map/scripts/trust_map.py"
VERSION = 1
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

SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}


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
    failed = [v for v in rows if (rows[v] or {}).get("error")]
    if failed and len(failed) == len(rows):
        return ["not measured"]
    return (classes or ["none"]) + [f"{v} not measured" for v in failed]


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
            where = page["url"] if _answered_ok(page) else f"{page['url']} (an HTTP {page['status']} page)"
            why = (f"enforced CSP on {where} allows script from {', '.join(lever)}" if lever
                   else f"enforced CSP on {where} allows inline script" if csp["inline_allowed"] else "")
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


def _answered_ok(page: dict) -> bool:
    return bool(page.get("csp")) and 200 <= int(page.get("status") or 0) < 300


def summarize(origin: str, pages: list[dict], in_scope) -> dict:
    # A 403, 404 or challenge page often drops the app's CSP, so it must not
    # decide what the app's policy is. It is still listed: a same-origin page
    # with a weaker policy can be useful.
    measured = [p for p in pages if _answered_ok(p)]
    error_pages = {p["url"]: f"HTTP {p.get('status')}: {p['csp']['verdict']}" for p in pages
                   if p.get("csp") and not _answered_ok(p)}
    verdicts = {p["url"]: p["csp"]["verdict"] for p in measured}
    weakest = min(verdicts.values(), key=VERDICT_ORDER.index) if verdicts else None
    cookies = {}
    for p in pages:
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
                        "csp_verdict_on_error_pages": error_pages,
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


def _elsewhere(asked: str, landed: str) -> bool:
    """Another page, not just the same one over https or with a slash."""
    first, last = urlsplit(asked), urlsplit(landed)
    return (first.hostname, first.path.rstrip("/")) != (last.hostname, last.path.rstrip("/"))


def render_md(doc: dict) -> str:
    lines = [f"# Trust map: {doc['program']}", "", f"Generated {doc['generated_at']}. Seeds for review, "
             "not verdicts (`coverage.exhaustive: false`).", "", f"Status: {doc['status'] or 'not recorded'}", "",
             "| origin | enforced CSP (weakest route) | notable script hosts | cookies (scope, HttpOnly, SameSite) | framing |",
             "|---|---|---|---|---|"]
    moved = [f"- {p['url']} sent us to {p['final_url']}" for o in doc["origins"] for p in o["pages"]
             if p.get("csp") and p.get("redirects") and _elsewhere(p["url"], p["final_url"])]
    if moved:
        lines[5:5] = ["**Redirected.** What's below is about the page we landed on, which may be a login page:", "", *moved, ""]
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
    error_lines = [f"- {url}: {verdict}" for o in doc["origins"]
                   for url, verdict in o["summary"]["csp_verdict_on_error_pages"].items()]
    error_lines += [f"- {p['url']}: no answer ({p['error']})" for o in doc["origins"]
                    for p in o["pages"] if p.get("error")]
    if error_lines:
        lines += ["", "## Pages that did not answer 2xx (left out of the weakest-CSP column)", ""] + error_lines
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
            ev = "; ".join(f"{k}: sent {v.get('origin_sent')} -> " + (
                f"no answer ({v['error']})" if v.get("error") else
                f"HTTP {v.get('status')}, ACAO {v.get('acao')}, ACAC {v.get('acac')}")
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


def run_status(origins: list[dict], cors: list[dict], over_cap: int, *, live: bool) -> tuple[str, int]:
    """What the run measured, and its exit code: 0 all of it, 3 part of it, 1 nothing."""
    pages = [p for o in origins for p in o["pages"]]
    ok = sum(_answered_ok(p) for p in pages)
    answered = sum(r["classes"] != ["not measured"] for r in cors)
    counts = f"{ok} of {len(pages)} page(s) answered 2xx, {answered} of {len(cors)} CORS target(s) answered"
    if over_cap:
        counts += f", {over_cap} page(s) over --max-pages-per-origin left out"
    if not ok and not answered:
        return f"NOT MEASURED - {counts}", 1
    # In a capture an error page is just part of the capture; live, it is a URL
    # the caller asked about and did not get. A scope refusal is neither.
    failed = live and (any(not _answered_ok(p) and p.get("error") != "redirect leaves scope" for p in pages)
                       or any(c.endswith("not measured") for r in cors for c in r["classes"]))
    return (f"INCOMPLETE - {counts}", 3) if failed or over_cap else (f"complete - {counts}", 0)


def build_doc(program: str, origins: list[dict], cors: list[dict], skipped: list[dict],
              status: str = "") -> tuple[dict, list[dict]]:
    notes: list[str] = []
    gadgets = gadget_candidates(program, origins, cors, notes)
    doc = {"version": VERSION, "program": program, "generated_at": _now(), "status": status, "coverage": COVERAGE,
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
    cap, over_cap = args.max_pages_per_origin, 0
    for u in urls:
        bucket = grouped.setdefault(origin_of(u), [])
        if cap is None or len(bucket) < cap:
            bucket.append(u)
        else:
            over_cap += 1
            fetcher.skipped.append({"url": u, "reason": f"over --max-pages-per-origin {cap}; not requested"})
    origins = []
    for origin, page_urls in grouped.items():
        pages = [p for p in (fetcher.page(u) for u in page_urls) if p]
        if pages:
            origins.append(summarize(origin, pages, True))
    targets = list(args.cors_target or []) + ([o + "/" for o in grouped] if args.cors_self else [])
    cors = [r for r in (fetcher.cors(t, args.sibling_origin) for t in dict.fromkeys(targets)) if r]
    status, rc = run_status(origins, cors, over_cap, live=True)
    doc, gadgets = build_doc(args.program, origins, cors, fetcher.skipped, status)
    write_outputs(Path(args.out), doc, gadgets, args.force)
    print(f"{len(origins)} origin(s), {len(cors)} CORS target(s), {len(fetcher.skipped)} skipped, "
          f"{len(gadgets)} gadget candidate(s) -> {args.out}\nstatus: {status}")
    return rc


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
    skipped: OrderedDict[str, dict] = OrderedDict()
    others: OrderedDict[str, None] = OrderedDict()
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
            moved = 300 <= (resp.get("status") or 0) < 400
            if args.page and (moved or _elsewhere(args.page, url)):
                others[url.partition("?")[0] + (" (a redirect)" if moved else "")] = None
                continue
            text = resp.get("content", {}).get("text") or ""
            body = text.encode("utf-8", "replace")[:META_SCAN_BYTES] if resp.get("content", {}).get("encoding") != "base64" else b""
            rec = page_record(url, url, resp.get("status"), [], rh, rh["set-cookie-list"], body, source,
                              validator if scoped else None, e.get("startedDateTime"))
            bucket = pages.setdefault(origin_of(url), OrderedDict())
            if url in bucket or cap is None or len(bucket) < cap:
                bucket[url] = rec
            else:
                skipped[url] = {"url": url, "reason": f"over --max-pages-per-origin {cap}; not analysed"}
    if args.page and not pages:
        print(f"NOT MEASURED: this recording has no load of {args.page.partition('?')[0]}. It has: "
              f"{', '.join(others) or 'no pages'}", file=sys.stderr)
        return 1
    origins = []
    for origin, bucket in pages.items():
        in_scope = (validator.is_in_scope(origin + "/") or "out of scope") if scoped else "unchecked"
        origins.append(summarize(origin, list(bucket.values()), in_scope))
    status, rc = run_status(origins, cors, len(skipped), live=False)
    doc, gadgets = build_doc(args.program, origins, cors, list(skipped.values()), status)
    write_outputs(Path(args.out), doc, gadgets, args.force)
    print(f"{len(origins)} origin(s), {len(cors)} CORS row(s), {len(gadgets)} gadget candidate(s) -> {args.out}\n"
          f"status: {status}")
    return rc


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
    m.add_argument("--max-pages-per-origin", type=int, help="stop after N URLs per origin (default: all given)")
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
    h.add_argument("--page", help="only this page, and fail when the recording doesn't have it")
    h.add_argument("--max-pages-per-origin", type=int, help="keep the first N pages per origin (default: all)")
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
