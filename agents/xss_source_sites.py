"""Bounded, non-exhaustive named user-input source seeds in JavaScript text.

Source-side twin of :mod:`agents.xss_sink_sites`. These signatures name *places
where attacker-influenceable input enters* (URL params, hash, cookies, storage,
dataset attributes, route params, postMessage, form fields, jQuery response
callbacks), not attacker control, a reachable sink, or browser proof. Consumers join source hits against
``scan_sink_sites`` output per artifact to prioritize review.

Captured ``name`` groups are the review payload: reflection testing is
name-keyed on legacy/JSP renderers, so a census that probes random parameter
names is structurally blind there.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import sys

# UNCAPPED BY DEFAULT, matching agents.xss_sink_sites (2026-12-09). These were
# max_hits=300 / per_rule=64. Same reasoning as the sink twin: selection happens
# after collection, so a cap buys no CPU, and a silently truncated source list
# breaks the source-to-sink join this module's docstring asks consumers to build.
# Pass explicit limits only where the output is rendered into a prompt-budgeted
# review packet.
DEFAULT_SOURCE_MAX_HITS = sys.maxsize
DEFAULT_SOURCE_PER_RULE = sys.maxsize
# Anchor occurrences examined per rule: a guard against a pathological input,
# not an output budget. Was 10_000.
_MAX_ANCHOR_WINDOWS = 2_000_000

if __package__:
    from .js_literal_forms import QUOTE
else:
    from js_literal_forms import QUOTE


@dataclass(frozen=True, slots=True)
class SiteRule:
    signature: str
    family: str
    tier: str  # url, cookie, storage, dom-data, form, route, postmessage, response
    pattern: re.Pattern[str]
    needles: tuple[str, ...]
    name_group: int  # which regex group carries the captured name (0 = whole match)


def rule(signature: str, family: str, tier: str, pattern: str, *needles: str,
         name_group: int = 1, flags: int = 0) -> SiteRule:
    return SiteRule(signature, family, tier, re.compile(pattern, flags), needles, name_group)


_NAME = r"[A-Za-z0-9_.\-\[\]]{1,64}"
# A function that takes at least one argument: `function(e`, `(e,t)=>`, `e=>`.
_TAKES_VALUE = (r"(?:async\s*)?(?:function\s*[\w$]*\s*\(\s*[A-Za-z_$]"
                r"|\(\s*[A-Za-z_$][\w$,\s]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)")
# Receivers that plausibly hold a URLSearchParams-like object.
_QS_RECV = r"(?:searchParams|queryParams|urlParams|urlSearchParams|params|usp|qs|sp|query)"

SOURCE_RULES: tuple[SiteRule, ...] = tuple([
    # -- URL query parameters -------------------------------------------------
    rule("URLSearchParams-receiver.get(NAME)", "url_param", "url",
         rf"(?<![A-Za-z0-9_$]){ _QS_RECV }\s*\.\s*(?:get|getAll|has)\(\s*{QUOTE}({_NAME}){QUOTE}\s*\)",
         ".get(", name_group=1),
    # Minifiers rename the receiver to one letter, so follow the variable instead:
    # see _variable_reads. The pattern is the assignment that introduces it.
    rule("URLSearchParams-variable.get(NAME)", "url_param", "url",
         r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*\(?\s*new\s+(?:"
         r"URLSearchParams\s*\(\s*(?![){\[])"        # empty or literal arguments build a query
         r"|URL\s*\([^;{}]{1,200}?\)\s*\)?\s*\.\s*searchParams\b)",
         "new URL", name_group=0),
    rule("new URLSearchParams(...).get(NAME)", "url_param", "url",
         rf"new\s+URLSearchParams\s*\([^)]{{0,160}}\)\s*\.\s*(?:get|getAll|has)\(\s*{QUOTE}({_NAME}){QUOTE}\s*\)",
         "new URLSearchParams", name_group=1),
    rule("legacy-getQueryString(NAME)", "url_param", "url",
         rf"\b(?:getQueryString|getQueryParam|getParameter|getUrlParam|getParam)\(\s*{QUOTE}({_NAME}){QUOTE}\s*\)",
         "get", name_group=1, flags=re.IGNORECASE),
    rule("router-query.NAME", "url_param", "url",
         rf"\b(?:route|router|req)\s*\.\s*query\s*(?:\.\s*|\[\s*{QUOTE})({_NAME})(?:{QUOTE}\s*\])?",
         "query", name_group=1),
    rule("useSearchParams().get(NAME)", "url_param", "url",
         rf"\buseSearchParams\s*\(\s*\)\s*\.\s*(?:get|getAll|has)\(\s*{QUOTE}({_NAME}){QUOTE}\s*\)",
         "useSearchParams", name_group=1),

    # -- URL fragment ----------------------------------------------------------
    rule("location.hash-read", "url_fragment", "url",
         r"location\s*\.\s*hash\b(?!\s*(?:(?:&&|\|\||\?\?|[+\-*/%&|^?])?=(?!=|>)|\+\+|--))",
         "location", "hash", name_group=0),

    # -- cookies ----------------------------------------------------------------
    rule("Cookies.get(NAME)", "cookie", "cookie",
         rf"\b(?:Cookies|cookies|jsCookie|cookieStore)\s*\.\s*(?:get|read)\(\s*{QUOTE}({_NAME}){QUOTE}\s*\)",
         "ookie", name_group=1),
    rule("getCookie(NAME)", "cookie", "cookie",
         rf"\b(?:getCookie|readCookie|get_cookie)\(\s*{QUOTE}({_NAME}){QUOTE}\s*\)",
         "ookie", name_group=1, flags=re.IGNORECASE),

    # -- web storage --------------------------------------------------------------
    rule("sessionStorage.getItem(KEY)", "web_storage", "storage",
         rf"sessionStorage\s*\.\s*getItem\s*\(\s*{QUOTE}([A-Za-z0-9_.\-]{{2,80}}){QUOTE}\s*\)",
         "sessionStorage", name_group=1),
    rule("localStorage.getItem(KEY)", "web_storage", "storage",
         rf"localStorage\s*\.\s*getItem\s*\(\s*{QUOTE}([A-Za-z0-9_.\-]{{2,80}}){QUOTE}\s*\)",
         "localStorage", name_group=1),

    # -- DOM data attributes -------------------------------------------------------
    rule("dataset.NAME-read", "dom_data", "dom-data",
         r"\.\s*dataset\s*\.\s*([A-Za-z][A-Za-z0-9_]{2,48})\b(?!\s*=)",
         "dataset", name_group=1),
    rule("getAttribute(data-NAME)", "dom_data", "dom-data",
         rf"\.\s*getAttribute\s*\(\s*{QUOTE}data-([a-z0-9\-]{{2,48}}){QUOTE}\s*\)",
         "data-", name_group=1),
    # Single-argument .data(NAME) reads occur on jQuery objects and other
    # receivers; keep the seed receiver-agnostic and treat hits as review leads.
    rule("receiver.data(NAME)", "dom_data", "dom-data",
         rf"\.\s*data\s*\(\s*{QUOTE}({_NAME}){QUOTE}\s*\)",
         "data", name_group=1),
    rule("receiver.attr(data-NAME)", "dom_data", "dom-data",
         rf"\.\s*attr\s*\(\s*{QUOTE}data-([a-z0-9\-]{{2,48}}){QUOTE}\s*\)",
         "attr", "data-", name_group=1),

    # -- router / route params --------------------------------------------------------
    rule("route-params.NAME", "route_param", "route",
         rf"\b(?:params|match\.params)\s*\.\s*(?!get\b|getAll\b|has\b|set\b|keys\b|values\b|entries\b|forEach\b|length\b)([A-Za-z][A-Za-z0-9_]{{2,48}})\b(?!\s*=)",
         "params", name_group=1),

    # -- form data -----------------------------------------------------------------
    rule("FormData.get(NAME)", "form_field", "form",
         rf"(?:\b(?:formData|fd)|new\s+FormData\s*\([^)]{{0,120}}\))\s*\.\s*(?:get|getAll|has)\(\s*{QUOTE}({_NAME}){QUOTE}\s*\)",
         "FormData", name_group=1),

    # -- postMessage ------------------------------------------------------------------
    rule("message-listener", "postmessage", "postmessage",
         rf"addEventListener\s*\(\s*{QUOTE}message{QUOTE}",
         "addEventListener", "message", name_group=0),

    # -- window.name --------------------------------------------------------------
    rule("window.name-read", "dom_data", "dom-data",
         r"(?<![\w.])window\s*\.\s*name\b(?!\s*=)", "window", "name", name_group=0),

    # -- server responses ---------------------------------------------------------
    # Only the jQuery callbacks. Two thirds of `success:` ones have a raw-HTML write within 1,500
    # characters on a 1,621-bundle storefront. `.json()`, `.responseText`, HttpClient,
    # stores and hydration JSON were measured and left out: 1,158 `.json()` reads in
    # 500 bundles of one site had 2 near such a write. SERVER_DATA_NOT_COVERED says so.
    rule("ajax-success(response)", "server_response", "response",
         rf"\bsuccess(?:{QUOTE})?\s*(?::\s*{_TAKES_VALUE}|\(\s*[A-Za-z_$][\w$,\s]*\)\s*\{{)",
         "success", name_group=0),
    rule("ajax-done(response)", "server_response", "response",
         rf"\.\s*done\s*\(\s*{_TAKES_VALUE}", ".done(", name_group=0),
    *(rule(f"jQuery.{verb}(callback)", "server_response", "response",
           rf"(?:\bjQuery|(?<![\w$])\$j?)\s*\.\s*{verb}\s*\([^;]{{1,200}}?,\s*{_TAKES_VALUE}",
           f".{verb}(", name_group=0) for verb in ("get", "post", "getJSON")),
    rule("jqXHR.responseJSON-read", "server_response", "response",
         r"\.\s*responseJSON\b(?!\s*=(?![=>]))", "responseJSON", name_group=0),
])
SERVER_DATA_NOT_COVERED = (
    "values from fetch .json(), axios, XHR responseText, Angular HttpClient, stores and "
    "hydration JSON are not in the source vocabulary; of server data only jQuery response "
    "callbacks are")

_NEEDLE_FREE = frozenset(r.signature for r in SOURCE_RULES if not r.needles)
# Receivers can appear under several names; search each as its own anchor.
_QS_ANCHORS = ("searchParams", "queryParams", "urlParams", "urlSearchParams", "params", "usp", "qs", "sp", "query")
_QS_RULE = "URLSearchParams-receiver.get(NAME)"
_QS_SUFFIX_RE = re.compile(r"\s*\.\s*(?:get|getAll|has)\s*\(")


_VARIABLE_RULE = "URLSearchParams-variable.get(NAME)"
_VARIABLE_WINDOW = 200_000  # characters followed per variable


def _variable_reads(text: str, item: SiteRule) -> tuple[list[tuple[int, int, str]], bool]:
    """Named reads on variables assigned from the URL's query, within their block.

    Braces bound the block, so a one-letter name reused by another function does
    not count; a second assignment to the name ends it too.
    """
    reads: dict[tuple[int, int], str] = {}
    cut = False
    for assigned in item.pattern.finditer(text):
        name = re.escape(assigned.group(1))
        token = re.compile(
            rf"[{{}}]|(?<![\w$.]){name}(?:\s*\??\.\s*(?:get|getAll|has)\(\s*{QUOTE}({_NAME}){QUOTE}\s*\)"
            rf"|(\s*=(?![=>])))")
        depth = 0
        end = min(len(text), assigned.end() + _VARIABLE_WINDOW)
        for match in token.finditer(text, assigned.end(), end):
            if match.group() == "{":
                depth += 1
            elif match.group() == "}":
                depth -= 1
                if depth < 0:
                    break
            elif match.group(2):
                break
            else:
                reads[match.span()] = match.group(1)
        else:
            cut = cut or end < len(text)
    return [(start, stop, name) for (start, stop), name in sorted(reads.items())], cut


def scan_source_sites(text: str, *, max_hits: int = DEFAULT_SOURCE_MAX_HITS,
                      per_rule: int = DEFAULT_SOURCE_PER_RULE) -> dict:
    """Find bounded named-source offsets in one artifact. Offsets are Unicode
    character indices. Mirrors :func:`agents.xss_sink_sites.scan_sink_sites`."""
    if max_hits < 1 or per_rule < 1:
        raise ValueError("source-site limits must be positive")
    hits: list[dict] = []
    truncated = False
    for item in SOURCE_RULES:
        if item.signature == _VARIABLE_RULE:
            if item.needles[0] in text:
                reads, cut = _variable_reads(text, item)
                truncated = truncated or cut or len(reads) > per_rule
                hits.extend({"signature": item.signature, "family": item.family, "tier": item.tier,
                             "name": name, "start": start, "end": end}
                            for start, end, name in reads[:per_rule])
            continue
        if item.signature == _QS_RULE:
            if not any(anchor in text for anchor in _QS_ANCHORS):
                continue
            anchors: tuple[str, ...] = _QS_ANCHORS
        elif item.signature == "FormData.get(NAME)":
            anchors = ("FormData", "formData", "fd")
        elif item.signature == "legacy-getQueryString(NAME)":
            anchors = ("get", "Get")
        elif item.signature not in _NEEDLE_FREE and not all(needle in text for needle in item.needles):
            continue
        elif item.signature == "location.hash-read":
            anchors = ("hash",)
        else:
            anchors = (max(item.needles, key=len),)
        seen: set[tuple[int, int]] = set()
        windows = 0
        for anchor in anchors:
            position = 0
            while (position := text.find(anchor, position)) != -1:
                if item.signature == _QS_RULE and not _QS_SUFFIX_RE.match(text, position + len(anchor)):
                    position += len(anchor)
                    continue
                windows += 1
                if windows > _MAX_ANCHOR_WINDOWS:
                    truncated = True
                    break
                begin = max(0, position - 600)
                fragment = text[begin:min(len(text), position + 400)]
                for match in item.pattern.finditer(fragment):
                    start, end = begin + match.start(), begin + match.end()
                    if not (start <= position < end) or (start, end) in seen:
                        continue
                    seen.add((start, end))
                    raw_name = match.group(item.name_group) if item.name_group else item.signature
                    hits.append({"signature": item.signature, "family": item.family,
                                 "tier": item.tier, "name": raw_name,
                                 "start": start, "end": end})
                if len(seen) > per_rule:
                    truncated = True
                    break
                position += len(anchor)
            if windows > _MAX_ANCHOR_WINDOWS or len(seen) > per_rule:
                break
        if len(seen) > per_rule:
            del hits[-(len(seen) - per_rule):]
    hits.sort(key=lambda h: (h["start"], h["signature"]))
    if len(hits) > max_hits:
        truncated = True
        del hits[max_hits:]
    return {"hits": hits, "truncated": truncated}
