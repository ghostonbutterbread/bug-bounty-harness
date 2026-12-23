#!/usr/bin/env python3
"""
domtaint.py - canary source->sink tracer for DOM XSS, driven headlessly over a route list.

Does locally what DOM Invader / Eval Villain / DOMLogger++ do interactively: install sink
hooks BEFORE any page script runs (CDP Page.addScriptToEvaluateOnNewDocument, exposed by
playwright as add_init_script, so there is no race), seed a canary into every source we
control, and report every sink call whose argument contains the canary, with a stack.

WHY BUILD RATHER THAN INSTALL: the extensions are interactive, one page at a time. The
question this answers is 572 opaque writer sites (`a.src = e`) across a 369-route map,
where reading cannot resolve what `e` holds. That needs automation.

WHAT THIS IS NOT: real taint tracking. It is string matching on a canary, exactly as the
extensions do. If the app hashes, re-encodes or reconstructs the value, the canary
disappears and the flow reads as ABSENT. So:

    A HIT IS EVIDENCE OF A FLOW. A MISS IS NOT EVIDENCE OF NO FLOW.

A SECOND WAY TO GET A FALSE CLEAN, fixed 2026-12-08 after it bit a real run: the context is
created with ignore_https_errors=True, so a transport failure does NOT raise. page.goto()
resolves on an error document, and the original code discarded goto()'s return value and
counted the page as loaded. Pointing --proxy at a MITM whose CA the browser does not trust
therefore produced "pages loaded ok: 24, errors: 0" and "ZERO observations" while not one
target page had loaded - the mitm log showed only "Client TLS handshake failed. The client
does not trust the proxy's certificate". Every navigation is now verified (response present,
not about:/chrome-error:) and recorded per page in the output's traced[] with its status and
script count; unverified pages are counted as errors and loudly flagged, never traced.
So: CHECK pages_unverified AND traced[] BEFORE BELIEVING A ZERO.

A proxied run needs a browser that trusts the MITM's CA: attach to the provisioner's with
--cdp rather than reaching for --ignore-certificate-errors to paper over it.

Exit status: 0 every navigation was traced, 1 none was (so there is no result), 3 some were
not (a failed page, a page that left the scope, or URLs over --limit), 2 usage. URLs outside
the program's saved scope are never opened; the status line counts them.

Record misses as "not observed", never as "no flow". Use --selftest to prove the
instrument fires before believing any zero (see the artifact-decomposition-preflight
skill: an absence claim is a claim about your instrument until a control fires).

Usage:
  domtaint.py selftest
  domtaint.py scan --program acme --url https://example.com/path [--url ...] [--out findings.json]
  domtaint.py scan --program acme --routes routes.txt --base https://example.com --out findings.json
  domtaint.py scan --url http://127.0.0.1:8000/      # this machine and file: URLs need no --program
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.rate_limiter import create_http_limiter  # noqa: E402
from agents.scope_validator import ScopeValidator  # noqa: E402

CANARY = "zqxj9canary"

# Installed before page scripts. Self-contained; no page dependencies.
HOOK_JS = r"""
(() => {
  const CANARY = "__CANARY__";
  window.__domtaint = { canary: CANARY };

  const seen = new Set();
  function record(sink, value, extra) {
    let s;
    try { s = String(value); } catch (e) { s = "<unstringifiable>"; }
    if (s.indexOf(CANARY) === -1) return;          // only canary-bearing calls
    let stack = "";
    try { stack = (new Error()).stack || ""; } catch (e) {}
    // drop our own frames so the top frame is the real caller
    stack = stack.split("\n").filter(l => l.indexOf("__domtaint") === -1).slice(1, 6).join("\n");
    const key = sink + "|" + s.slice(0, 120) + "|" + stack.split("\n")[0];
    if (seen.has(key)) return;                      // dedup identical call sites
    seen.add(key);
    // Sent out as it happens: the page may navigate away, or be an iframe.
    window.__domtaintReport({
      sink, value: s.slice(0, 400), value_len: s.length,
      stack, url: location.href, extra: extra || null, t: Date.now()
    });
  }

  // ---- property setters (innerHTML, src, href, srcdoc, action, ...) -------------
  // Walk the prototype chain owners so we patch where the accessor actually lives.
  const PROPS = [
    [Element.prototype, "innerHTML"], [Element.prototype, "outerHTML"],
    [Element.prototype, "insertAdjacentHTML"],   // method, handled below too
    [HTMLIFrameElement.prototype, "srcdoc"], [HTMLIFrameElement.prototype, "src"],
    [HTMLScriptElement.prototype, "src"], [HTMLScriptElement.prototype, "text"],
    [HTMLImageElement.prototype, "src"], [HTMLMediaElement.prototype, "src"],
    [HTMLEmbedElement.prototype, "src"], [HTMLObjectElement.prototype, "data"],
    [HTMLAnchorElement.prototype, "href"], [HTMLAreaElement.prototype, "href"],
    [HTMLLinkElement.prototype, "href"], [HTMLFormElement.prototype, "action"],
    [HTMLButtonElement.prototype, "formAction"],
    [HTMLSourceElement.prototype, "src"], [HTMLSourceElement.prototype, "srcset"],
  ];
  for (const [obj, prop] of PROPS) {
    try {
      const d = Object.getOwnPropertyDescriptor(obj, prop);
      if (!d || !d.set) continue;
      const orig = d.set, origGet = d.get;
      Object.defineProperty(obj, prop, {
        configurable: true, enumerable: d.enumerable,
        get: origGet,
        set(v) { record(obj.constructor.name + "." + prop, v); return orig.call(this, v); }
      });
    } catch (e) {}
  }

  // location.href= / location= / assign / replace. These live on the location object
  // itself and cannot be patched, so watch the navigation they start. The full URL
  // still carries the seeded query, so a fragment change counts only its new fragment,
  // and history.pushState/replaceState (same document, no hash change) does not count.
  // javascript: URLs never reach this event; Tracer picks those up over CDP.
  if (window.navigation) navigation.addEventListener("navigate", (e) => {
    if (e.navigationType !== "push" && e.navigationType !== "replace") return;
    const to = e.destination.url;
    if (e.hashChange) record("location #fragment", to.slice(to.indexOf("#")));
    else if (!e.destination.sameDocument) record("location navigation", to);
  });

  // ---- function sinks ----------------------------------------------------------
  function wrapFn(owner, name, label, argIdx) {
    try {
      const orig = owner[name];
      if (typeof orig !== "function") return;
      owner[name] = function (...a) {
        record(label || name, a[argIdx === undefined ? 0 : argIdx]);
        return orig.apply(this, a);
      };
      try { owner[name].toString = () => orig.toString(); } catch (e) {}
    } catch (e) {}
  }

  wrapFn(window, "eval", "eval");
  wrapFn(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", 1);
  // setAttribute needs the ATTRIBUTE NAME, not just the value: `data-foo` is noise while
  // href/src/srcdoc/action/formaction/on* /style are sinks. Recording only the value made
  // a React data-attribute write indistinguishable from an href write on the first run.
  try {
    const DANGER = /^(href|xlink:href|src|srcdoc|srcset|data|action|formaction|style|background|poster|codebase|profile|usemap|longdesc|ping|manifest)$/i;
    const origSA = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (name, value) {
      const n = String(name || "");
      const danger = DANGER.test(n) || /^on/i.test(n);
      record("setAttribute[" + n + "]" + (danger ? " DANGEROUS" : ""), value, { attr: n, dangerous: danger });
      return origSA.apply(this, arguments);
    };
    const origSANS = Element.prototype.setAttributeNS;
    Element.prototype.setAttributeNS = function (ns, name, value) {
      const n = String(name || "");
      record("setAttributeNS[" + n + "]", value, { attr: n, ns: String(ns || "") });
      return origSANS.apply(this, arguments);
    };
  } catch (e) {}
  wrapFn(document, "write", "document.write");
  wrapFn(document, "writeln", "document.writeln");
  wrapFn(DOMParser.prototype, "parseFromString", "DOMParser.parseFromString");
  wrapFn(Range.prototype, "createContextualFragment", "createContextualFragment");
  if (window.Element && Element.prototype.setHTMLUnsafe)
    wrapFn(Element.prototype, "setHTMLUnsafe", "setHTMLUnsafe");

  // timers: only the STRING form compiles code
  for (const t of ["setTimeout", "setInterval"]) {
    try {
      const orig = window[t];
      window[t] = function (f, ...rest) {
        if (typeof f === "string") record(t + "(string)", f);
        return orig.call(this, f, ...rest);
      };
    } catch (e) {}
  }

  // Function constructor: both `new Function(...)` and `Function(...)`
  try {
    const OrigFunction = window.Function;
    const FunctionProxy = new Proxy(OrigFunction, {
      apply(target, thisArg, args) { record("Function()", args.join(",")); return Reflect.apply(target, thisArg, args); },
      construct(target, args)      { record("new Function()", args.join(",")); return Reflect.construct(target, args); }
    });
    window.Function = FunctionProxy;
  } catch (e) {}

  // workers / blobs
  for (const [c, label] of [["Worker", "new Worker()"], ["SharedWorker", "new SharedWorker()"]]) {
    try {
      const Orig = window[c];
      if (!Orig) continue;
      window[c] = new Proxy(Orig, { construct(t, a) { record(label, a[0]); return Reflect.construct(t, a); } });
    } catch (e) {}
  }
  // A blob's text can't be read back in time, so remember what each one was made from.
  try {
    const made = new WeakMap(), coU = URL.createObjectURL;
    window.Blob = new Proxy(window.Blob, { construct(t, a, n) {
      const b = Reflect.construct(t, a, n);
      try { made.set(b, Array.from(a[0] || []).filter(p => typeof p === "string").join("")); } catch (e) {}
      return b;
    } });
    URL.createObjectURL = function (b) { record("createObjectURL", made.get(b) || ""); return coU.call(this, b); };
  } catch (e) {}

  // jQuery-style .html() if a library shows up later
  const iv = setInterval(() => {
    try {
      const $ = window.jQuery || window.$;
      if ($ && $.fn && $.fn.html && !$.fn.html.__dt) {
        const o = $.fn.html;
        $.fn.html = function (v) { if (v !== undefined) record("jQuery.html", v); return o.apply(this, arguments); };
        $.fn.html.__dt = true;
        clearInterval(iv);
      }
    } catch (e) {}
  }, 250);
  setTimeout(() => clearInterval(iv), 8000);

  // ---- seed sources we can control from inside the page -----------------------
  try { if (!window.name) window.name = CANARY + "_wname"; } catch (e) {}
  try { localStorage.setItem("domtaint", CANARY + "_ls"); } catch (e) {}
  try { sessionStorage.setItem("domtaint", CANARY + "_ss"); } catch (e) {}

  // postMessage: deliver a canary to the page's own listeners shortly after load
  setTimeout(() => {
    try { window.postMessage(CANARY + "_pm", "*"); } catch (e) {}
    try { window.postMessage({ data: CANARY + "_pmobj", type: "message" }, "*"); } catch (e) {}
  }, 1200);
})();
""".replace("__CANARY__", CANARY)


# Parameter names to seed, set from --params. The four generic names below are
# a GUESS: an app only reads the names its own code asks for, so a zero over
# generic names can mean "this app never read them" rather than "not
# vulnerable". Harvest the real names from the build (e.g. every
# searchParams.get("...")) and pass them with --params.
PARAMS: list[str] = []
PARAM_BATCH = 6


def on_this_machine(url: str) -> bool:
    """A file or a loopback address, which no program's scope or rate limit covers."""
    parts = urlsplit(url)
    if parts.scheme == "file" or parts.hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(parts.hostname or "").is_loopback
    except ValueError:
        return False


def seeded_urls(url: str) -> list[str]:
    """Variants that place the canary in each URL-borne source."""
    sep = "&" if "?" in url else "?"
    base = url.split("#", 1)[0]
    out = [
        f"{base}#{CANARY}_hash",
        f"{base}{sep}q={CANARY}_query&next={CANARY}_q2&returnUrl={CANARY}_q3",
        f"{base}#/{CANARY}_hashpath",
        f"{base}{sep}redirect_uri={CANARY}_q4#{CANARY}_both",
    ]
    for i in range(0, len(PARAMS), PARAM_BATCH):
        batch = PARAMS[i:i + PARAM_BATCH]
        qs = "&".join(f"{n}={CANARY}_p{n.replace('-', '_')}" for n in batch)
        out.append(f"{base}{sep}{qs}")
    return out


class Tracer:
    """Hooks one page and collects its hits, including from iframes and pages it leaves."""

    def __init__(self, page) -> None:
        self.hits: list[dict] = []
        self._page = page
        page.expose_binding("__domtaintReport", lambda _source, hit: self.hits.append(hit))
        page.add_init_script(HOOK_JS)          # == Page.addScriptToEvaluateOnNewDocument
        self._cdp = page.context.new_cdp_session(page)
        self._cdp.on("Page.frameScheduledNavigation", self._scheduled)
        self._cdp.send("Page.enable")

    def _scheduled(self, event: dict) -> None:
        url = event.get("url", "")
        if url.lower().startswith("javascript:") and CANARY in url:
            self.hits.append({"sink": "location javascript: URL", "value": url[:400],
                              "value_len": len(url), "stack": "", "url": self._page.url,
                              "extra": {"reason": event.get("reason")}})

    def take(self) -> list[dict]:
        """Hits since the last call."""
        taken, self.hits = self.hits, []
        return taken


def run(urls: list[str], out: str | None, headless: bool, wait: float,
        proxy: str | None, cdp: str | None = None, over_limit: int = 0,
        validator: ScopeValidator | None = None, refused: list[str] | None = None) -> int:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        sys.exit("playwright not importable; run with the venv that has it")

    limiter = create_http_limiter(validator.program if validator else "default")
    findings: list[dict] = []
    pages_ok = pages_err = 0
    # Per-page audit trail. A zero is only meaningful if the intended documents
    # actually loaded, so record what each navigation really got.
    traced: list[dict] = []
    unverified = 0
    blocked = 0
    with sync_playwright() as p:
        attached = False
        if cdp:
            # Attach to a browser someone else owns - normally the task-browser
            # provisioner's, whose profile already trusts the task-MITM CA and whose
            # traffic is already captured on that lane. Preferred over --proxy: it
            # avoids the untrusted-CA false clean entirely, and does not require
            # weakening TLS verification. The hooks still land before page scripts, and
            # only in our own page: the other tabs belong to someone else.
            if proxy:
                sys.exit("--cdp and --proxy are mutually exclusive: the attached "
                         "browser already has its own routing")
            browser = p.chromium.connect_over_cdp(cdp)
            attached = True
            ctx = browser.contexts[0] if browser.contexts else browser.new_context()
        else:
            launch: dict = {"headless": headless,
                            "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
            if proxy:
                launch["proxy"] = {"server": proxy}
            browser = p.chromium.launch(**launch)
            ctx = browser.new_context(ignore_https_errors=True)
        page = ctx.new_page()
        tracer = Tracer(page)
        console: list[str] = []
        page.on("console", lambda m: console.append(m.text[:200]))
        page.on("pageerror", lambda e: console.append("PAGEERROR " + str(e)[:200]))

        for u in urls:
            for seeded in seeded_urls(u):
                hits: list[dict] = []
                tracer.take()
                limiter.wait_for_host(urlsplit(seeded).hostname or "")
                try:
                    resp = page.goto(seeded, wait_until="domcontentloaded", timeout=25000)
                    arrived = page.url or ""   # before the page can send itself elsewhere
                    page.wait_for_timeout(int(wait * 1000))
                    # ignore_https_errors=True means a proxy/MITM TLS failure does NOT
                    # raise here: goto resolves on an error document and the old code
                    # counted that as a loaded page, turning any transport failure into
                    # a silent clean zero. Verify we actually got the document.
                    status = resp.status if resp is not None else None
                    landed = page.url or ""
                    nscripts = len(page.query_selector_all("script"))
                    bad = (resp is None
                           or arrived.startswith(("about:", "chrome-error://", "data:"))
                           or (status is None))
                    # A challenge/error DOCUMENT is not a transport failure: goto
                    # resolves normally with a real status and a real URL, so the
                    # `bad` test above passes it straight through and the page is
                    # counted as loaded. That is how a Cloudflare 403 interstitial
                    # became "none observed" - a false clean. Classify it apart,
                    # and never let it reach the tracing path.
                    try:
                        hdrs = {k.lower(): v for k, v in (resp.headers or {}).items()} if resp is not None else {}
                    except Exception:
                        hdrs = {}
                    limiter.adapt_to_response(SimpleNamespace(status_code=status, headers=hdrs))
                    try:
                        ttl = page.title() or ""
                    except Exception:
                        ttl = ""
                    blocked_reason = None
                    if not bad:
                        if isinstance(status, int) and status >= 400:
                            blocked_reason = "http-%s" % status
                        elif "cf-mitigated" in hdrs:
                            blocked_reason = "cf-mitigated:%s" % str(hdrs.get("cf-mitigated"))[:24]
                        elif ttl.strip().lower() in ("just a moment...", "just a moment\u2026",
                                                     "attention required! | cloudflare"):
                            blocked_reason = "challenge-title"
                        elif not on_this_machine(arrived) and not (validator and validator.is_in_scope(arrived)):
                            blocked_reason = "left-scope:%s" % (urlsplit(arrived).hostname or "?")
                    rec = {"url": seeded, "status": status, "landed": landed[:200],
                           "n_scripts": nscripts, "title": ttl[:80],
                           "verified": (not bad) and blocked_reason is None,
                           "blocked": blocked_reason}
                    traced.append(rec)
                    if blocked_reason and not bad:
                        blocked += 1
                        pages_err += 1
                        findings.append({"url": seeded,
                                         "error": "NAVIGATION BLOCKED (%s, status=%s, scripts=%d, "
                                                  "title=%r) - challenge, error or out-of-scope document, NOT the "
                                                  "application; this page was NOT traced"
                                                  % (blocked_reason, status, nscripts, ttl[:60])})
                        print("  [X] BLOCKED (%s) %s" % (blocked_reason, seeded), file=sys.stderr)
                        continue
                    if bad:
                        unverified += 1
                        pages_err += 1
                        findings.append({"url": seeded,
                                         "error": "NAVIGATION NOT VERIFIED "
                                                  f"(status={status}, landed={arrived[:120]!r}) "
                                                  "- transport/TLS/proxy failure; this page was NOT traced"})
                        print(f"  [X] NOT VERIFIED (status={status}) {seeded}", file=sys.stderr)
                        continue
                    hits = tracer.take()
                    pages_ok += 1
                except Exception as exc:
                    pages_err += 1
                    traced.append({"url": seeded, "error": str(exc)[:160], "verified": False})
                    findings.append({"url": seeded, "error": str(exc)[:200]})
                    hits = tracer.take()       # a flow seen before the failure still counts
                    if not hits:
                        continue
                for h in hits:
                    h["seeded_url"] = seeded
                    findings.append(h)
                if hits:
                    print(f"  [!] {len(hits):>3} canary->sink on {seeded}", file=sys.stderr)
                else:
                    print(f"      .   none observed on {seeded}", file=sys.stderr)
        page.close()
        if attached:
            # Someone else owns this browser and its lifecycle. Closing it would
            # evict their session; only drop our own page.
            print("[*] attached browser left running (not ours to close)", file=sys.stderr)
        else:
            browser.close()

    real = [f for f in findings if "sink" in f]
    bysink: dict[str, int] = {}
    for f in real:
        bysink[f["sink"]] = bysink.get(f["sink"], 0) + 1

    total = pages_ok + pages_err
    state = ("NOT MEASURED - no page was traced" if not pages_ok else
             f"INCOMPLETE - {pages_err} of {total} navigations were not traced" if pages_err else
             "complete")
    if over_limit:
        state = state.replace("complete", "INCOMPLETE", 1) if state == "complete" else state
        state += f"; --limit left out {over_limit} URLs"
    if refused:
        state += f"; {len(refused)} URLs out of scope, not opened"
    print(f"\n[*] {state}", file=sys.stderr)
    print(f"[*] pages loaded ok: {pages_ok}, errors: {pages_err}", file=sys.stderr)
    print(f"[*] canary->sink observations: {len(real)}", file=sys.stderr)
    for k, v in sorted(bysink.items(), key=lambda kv: -kv[1]):
        print(f"      {k:<34} {v}", file=sys.stderr)
    if blocked:
        print(f"[!!] {blocked} of {blocked + unverified + pages_ok} navigations were BLOCKED "
              "(challenge, HTTP>=400 or out-of-scope document). Those pages were NEVER traced and a zero "
              "says NOTHING about them - they are statements about an interstitial, not the "
              "app. Check traced[].blocked. Use a browser/egress that reaches the route, or "
              "record the coverage gap instead of a negative.", file=sys.stderr)
    if unverified:
        print(f"[!!] {unverified} of {unverified + pages_ok} navigations were NOT VERIFIED "
              "(no response, or landed on about:/chrome-error:). Those pages were never traced. "
              "A zero below says NOTHING about them. Common cause: --proxy pointing at a MITM "
              "whose CA the browser does not trust - the TLS failure is swallowed by "
              "ignore_https_errors. Fix the transport, or drop --proxy, and re-run.",
              file=sys.stderr)
    if not real:
        print("[!] ZERO observations. That is a statement about this instrument until a "
              "control fires: run `domtaint.py selftest`.", file=sys.stderr)
        if unverified or blocked:
            print("[!] This zero is INVALID for the unverified/blocked pages above - do not "
                  "record it as 'not observed'.", file=sys.stderr)

    if out:
        with open(out, "w") as fh:
            json.dump({"canary": CANARY, "status": state, "pages_ok": pages_ok, "pages_err": pages_err,
                       "pages_unverified": unverified, "pages_blocked": blocked,
                       "traced": traced, "out_of_scope": refused or [],
                       "by_sink": bysink, "findings": findings}, fh, indent=1)
        print(f"[*] written: {out}", file=sys.stderr)
    return 1 if not pages_ok else 3 if pages_err or over_limit else 0


SELFTEST_PAGE = """<!doctype html><html><body>
<div id=a></div><iframe id=f></iframe><a id=l>x</a><form id=fm></form>
<script>
// 1 hash -> innerHTML  (MUST be caught)
document.getElementById('a').innerHTML = '<b>' + location.hash.slice(1) + '</b>';
// 2 query -> eval      (MUST be caught)
var q = new URLSearchParams(location.search).get('q');
if (q) { try { eval('var _x="' + q + '"'); } catch(e){} }
// 3 query -> iframe.srcdoc (MUST be caught)
if (q) document.getElementById('f').srcdoc = '<p>' + q + '</p>';
// 4 query -> anchor href   (MUST be caught)
if (q) document.getElementById('l').href = '/go?u=' + q;
// 5 query -> Function()    (MUST be caught)
if (q) { try { Function('a', 'return "' + q + '"'); } catch(e){} }
// 6 query -> setTimeout string (MUST be caught)
if (q) { try { setTimeout('var _y="' + q + '"', 5000); } catch(e){} }
// 7 window.name -> form action (MUST be caught; name seeded by the hook)
try { document.getElementById('fm').action = '/post?n=' + window.name; } catch(e){}
// 8 DECOY: constant into innerHTML (must NOT be attributed to the canary)
document.getElementById('a').insertAdjacentHTML('beforeend', '<i>static-decoy</i>');
URL.createObjectURL(new Blob(['static-decoy']));
// 10 query -> blob: URL        (MUST be caught)
if (q) URL.createObjectURL(new Blob(['var _z="' + q + '"'], {type: 'text/javascript'}));
// 9 DECOY: hashed source (canary transformed away) - documents the known blind spot
if (q) { var h=0; for (var i=0;i<q.length;i++) h=(h*31+q.charCodeAt(i))|0;
         document.getElementById('a').setAttribute('data-h', String(h)); }
</script></body></html>"""

# Pages that leave, or run in an iframe. Each needs its own load, since a navigation ends
# the page. name -> (script given the query value as `q`, sink that must be reported).
SELFTEST_ORIGIN = "https://domtaint.test"      # answered by route(); nothing is sent
SELFTEST_NAVIGATIONS = {
    "location.href": ("location.href = '/go?u=' + q", "location navigation"),
    "location.assign": ("location.assign('/go?u=' + q)", "location navigation"),
    "location.replace": ("location.replace('/go?u=' + q)", "location navigation"),
    "location.assign(javascript:)": ("location.assign('javascript:void(\"' + q + '\")')",
                                     "location javascript: URL"),
    "location.replace(#fragment)": ("location.replace('#' + q)", "location #fragment"),
    "same-origin iframe innerHTML": (
        "var f = document.createElement('iframe'); f.src = '/inner?q=' + q;"
        " document.body.appendChild(f)", "Element.innerHTML"),
    # Decoys: the canary is only in the address already, so nothing may be reported.
    "decoy: constant navigation": ("location.href = '/static'", None),
    "decoy: history.replaceState": ("history.replaceState(null, '', location.href + '&tab=1')", None),
    "decoy: constant fragment": ("location.hash = 'top'", None),
}


def _selftest_route(route) -> None:
    path, _, _query = route.request.url[len(SELFTEST_ORIGIN) + 1:].partition("?")
    names = list(SELFTEST_NAVIGATIONS)
    script = ("document.body.innerHTML = q" if path == "inner"
              else SELFTEST_NAVIGATIONS[names[int(path)]][0] if path.isdigit() else "")
    route.fulfill(status=200, content_type="text/html", body=(
        "<!doctype html><html><body><script>"
        "var q = new URLSearchParams(location.search).get('q');"
        f"if (q) {{ {script} }}</script></body></html>"))


def selftest() -> int:
    d = tempfile.mkdtemp(prefix="domtaint-selftest-")
    pth = os.path.join(d, "page.html")
    with open(pth, "w") as fh:
        fh.write(SELFTEST_PAGE)
    url = "file://" + pth
    print(f"[*] selftest page: {url}", file=sys.stderr)

    from playwright.sync_api import sync_playwright
    observed: dict[str, int] = {}
    decoy = 0
    navigation_hits: dict[str, list[str]] = {}
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
        c = b.new_context()
        pg = c.new_page()
        tracer = Tracer(pg)
        for seeded in seeded_urls(url):
            try:
                pg.goto(seeded, wait_until="domcontentloaded", timeout=20000)
                pg.wait_for_timeout(2200)
                for h in tracer.take():
                    observed[h["sink"]] = observed.get(h["sink"], 0) + 1
                    decoy += "static-decoy" in h["value"]
            except Exception as exc:
                print(f"  goto failed: {exc}", file=sys.stderr)
        pg.route("**/*", _selftest_route)
        for number, name in enumerate(SELFTEST_NAVIGATIONS):
            tracer.take()
            try:
                pg.goto(f"{SELFTEST_ORIGIN}/{number}?q={CANARY}", wait_until="domcontentloaded",
                        timeout=20000)
                pg.wait_for_timeout(500)
            except Exception as exc:
                print(f"  {name}: goto failed: {exc}", file=sys.stderr)
            navigation_hits[name] = [h["sink"] for h in tracer.take()]
        b.close()

    must = ["Element.innerHTML", "eval", "HTMLIFrameElement.srcdoc",
            "HTMLAnchorElement.href", "Function()", "setTimeout(string)",
            "HTMLFormElement.action", "createObjectURL"]
    print("\n--- observed sinks ---", file=sys.stderr)
    for k, v in sorted(observed.items(), key=lambda kv: -kv[1]):
        print(f"  {k:<34} {v}", file=sys.stderr)

    print("\n--- required flows ---", file=sys.stderr)
    bad = 0
    for m in must:
        ok = m in observed
        print(f"  {'OK ' if ok else 'BAD'} {m}", file=sys.stderr)
        if not ok:
            bad += 1

    for name, (_script, sink) in SELFTEST_NAVIGATIONS.items():
        got = navigation_hits.get(name, [])
        ok = sink in got if sink else not got
        print(f"  {'OK ' if ok else 'BAD'} {name}: {', '.join(got) or 'nothing reported'}", file=sys.stderr)
        bad += not ok

    # the decoy must never be attributed to the canary
    print(f"  {'OK ' if not decoy else 'BAD'} decoy not attributed to canary", file=sys.stderr)
    bad += bool(decoy)

    print("\n[*] KNOWN BLIND SPOT, by design: flow 9 hashes the canary before the sink, so "
          "it is invisible here. String-canary tracing finds flows; it cannot prove "
          "their absence.", file=sys.stderr)
    print("\nSELFTEST " + ("PASS" if bad == 0 else f"FAIL ({bad} problem(s))"), file=sys.stderr)
    return 0 if bad == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("selftest", help="prove the hooks fire before trusting any zero")
    s.set_defaults(func=lambda a: selftest())

    s = sub.add_parser("scan", help="trace canary source->sink over URLs")
    s.add_argument("--program", help="program whose saved scope and pace apply; needed for any URL "
                                     "that isn't on this machine")
    s.add_argument("--url", action="append", default=[])
    s.add_argument("--routes", help="file of route paths, one per line (used with --base)")
    s.add_argument("--base", help="origin to join routes onto")
    s.add_argument("--out")
    s.add_argument("--wait", type=float, default=2.5, help="seconds to settle per page")
    s.add_argument("--headed", action="store_true")
    s.add_argument("--proxy", help="e.g. http://127.0.0.1:8080")
    s.add_argument("--cdp", help="attach to an existing browser over CDP "
                                 "(e.g. the provisioner's, which already trusts the "
                                 "task-MITM CA); mutually exclusive with --proxy")
    s.add_argument("--limit", type=int, help="cap number of routes")
    s.add_argument("--params", default="",
                   help="comma-separated REAL query-param names to seed, harvested from the "
                        "build; the four built-in names are a guess and a zero over them may "
                        "only mean the app never read them")
    s.add_argument("--param-batch", type=int, default=6,
                   help="how many --params names per navigation (default 6)")

    def _scan(a):
        global PARAMS, PARAM_BATCH
        PARAMS = [n.strip() for n in a.params.split(",") if n.strip()]
        PARAM_BATCH = max(1, a.param_batch)
        if PARAMS:
            print(f"[*] seeding {len(PARAMS)} real param names, {PARAM_BATCH} per navigation",
                  file=sys.stderr)
        urls = list(a.url)
        if a.routes:
            if not a.base:
                sys.exit("--routes needs --base")
            with open(a.routes) as fh:
                for line in fh:
                    r = line.strip()
                    if r and not r.startswith("#"):
                        urls.append(a.base.rstrip("/") + "/" + r.lstrip("/"))
        if not urls:
            sys.exit("no URLs")
        validator = ScopeValidator(a.program, strict=True) if a.program else None
        refused = [u for u in urls if not on_this_machine(u) and not (validator and validator.is_in_scope(u))]
        if refused and (validator is None or validator.is_empty()):
            print(f"[!] {refused[0]} is not on this machine: " + (
                f"no saved scope for program {a.program!r}, load the pullscope skill and save it first"
                if a.program else "give --program, so its scope and pace apply"), file=sys.stderr)
            return 2
        urls = [u for u in urls if u not in refused]
        if not urls:
            print(f"[*] NOT MEASURED - all {len(refused)} URLs are out of scope, none was opened", file=sys.stderr)
            return 1
        chosen = urls[:a.limit] if a.limit else urls
        return run(chosen, a.out, not a.headed, a.wait, a.proxy, a.cdp,
                   over_limit=len(urls) - len(chosen), validator=validator, refused=refused)

    s.set_defaults(func=_scan)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
