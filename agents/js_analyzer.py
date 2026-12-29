#!/usr/bin/env python3
"""Download a page's JavaScript bundles and source maps, extract endpoints, sources and sinks, and cut review packets. Find saved JavaScript again, or move it into the library.

This helper handles deterministic high-volume work for the /js skill:
collecting JS URLs from pages or files, downloading bodies, hashing/deduping,
extracting cheap signals, and writing bounded agent packets for deep review.
"""

from __future__ import annotations

import argparse
import bisect
import fcntl
from collections import Counter
from contextvars import ContextVar
import hashlib
import html.parser
import ipaddress
import http.client
import json
import multiprocessing
import os
import re
import resource
import shutil
import secrets
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Iterable, Iterator

if __package__:
    from . import js_adopt
    from .artifact_root import preflight_artifact_paths, resolve_artifact_root
    from .js_literal_forms import NOT_QUOTE, QUOTE, object_key
    from .js_profiles import build_profile, detect_chunked_signals, merge_signals, read_profile
    from .rate_limiter import RateLimiter, create_http_limiter
    from .xss_sink_sites import (
        DEFAULT_SINK_MAX_HITS, DEFAULT_SINK_PER_RULE, DEFAULT_SINK_REGION, scan_sink_sites)
    from .xss_source_sites import SERVER_DATA_NOT_COVERED, scan_source_sites
    from .xss_source_sink_join import SINK_WEIGHTS, join_source_sink_sites, top_pair_lines
else:
    import js_adopt
    from artifact_root import preflight_artifact_paths, resolve_artifact_root
    from js_literal_forms import NOT_QUOTE, QUOTE, object_key
    from js_profiles import build_profile, detect_chunked_signals, merge_signals, read_profile
    from rate_limiter import RateLimiter, create_http_limiter
    from xss_sink_sites import (
        DEFAULT_SINK_MAX_HITS, DEFAULT_SINK_PER_RULE, DEFAULT_SINK_REGION, scan_sink_sites)
    from xss_source_sites import SERVER_DATA_NOT_COVERED, scan_source_sites
    from xss_source_sink_join import SINK_WEIGHTS, join_source_sink_sites, top_pair_lines
REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG_PATHS = (
    REPO_ROOT / "config" / "js_analyzer.json",
    Path.home() / ".config" / "bug_bounty_harness" / "js_analyzer.json",
)

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
PATH_RE = re.compile(rf"{QUOTE}(?P<path>/(?:api|v\d|graphql|gql|rest|backend|auth|oauth|login|admin|user|account|billing|checkout)[^'\"`<>\s]{{0,180}}){QUOTE}", re.IGNORECASE)
PARAM_RE = re.compile(r"[?&]([A-Za-z0-9_.:-]{2,80})=")
SOURCE_MAP_RE = re.compile(r"[@#]\s*sourceMappingURL=(?P<url>\S+)")
IMPORT_RE = re.compile(rf"\bimport\s*(?:\(|[^;\n]+from\s*){QUOTE}({NOT_QUOTE}+){QUOTE}")
SECRET_HINT_RE = re.compile(r"\b(api[_-]?key|secret|token|bearer|authorization|password|client[_-]?secret|private[_-]?key)\b", re.IGNORECASE)
PARAM_NAME_RE = re.compile(
    # Anchor at a token boundary. The greedy prefix class also matches base64, so an
    # unanchored start backtracks catastrophically inside inline data: source maps
    # (one 157KB run turned a 0.15s scan into 26+ minutes of CPU).
    r"(?<![A-Za-z0-9_.:-])"
    rf"{QUOTE}?([A-Za-z0-9_.:-]*(?:"
    r"id|uuid|slug|token|csrf|state|nonce|redirect|return|next|url|uri|callback|"
    r"role|admin|permission|scope|tenant|team|org|workspace|project|design|owner|"
    r"invoice|coupon|plan|subscription|entitlement|price|billing|checkout|"
    r"file|path|template|webhook|import|export|upload|download|preview"
    rf")[A-Za-z0-9_.:-]*){QUOTE}?\s*[:=]",
    re.IGNORECASE,
)
OUTBOUND_FIELD_RE = re.compile(
    r"\b(?:formData|fd|searchParams|queryParams|urlParams|urlSearchParams|usp|qs|sp)"
    rf"\s*\.\s*(?:append|set)\s*\(\s*{QUOTE}([A-Za-z0-9_.\-\[\]]{{1,64}}){QUOTE}\s*,"
)
GRAPHQL_RE = re.compile(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)")
ROUTE_RE = re.compile(rf"\b(?:path|route|url|href|to)\s*[:=]\s*{QUOTE}({NOT_QUOTE}{{2,180}}){QUOTE}", re.IGNORECASE)
PATH_PARAM_RE = re.compile(r":([A-Za-z_][A-Za-z0-9_]*)")
HIDDEN_STATE_RE = re.compile(
    r"(?:\b(?:"
    rf"hidden|type\s*[:=]\s*{QUOTE}hidden|data-[A-Za-z0-9_-]+|dataset|"
    r"__NEXT_DATA__|__APOLLO_STATE__|__INITIAL_STATE__|__PRELOADED_STATE__|"
    r"bootstrap|hydration|hydrate|initialData|initialState|"
    r"document\.getElementById"
    r")\b|(?:getAttribute|querySelector)\s*\()",
    re.IGNORECASE,
)

SOURCE_KEYWORDS = {
    "location": re.compile(r"\b(?:location|document\.URL|document\.documentURI|URLSearchParams|hash|search)\b"),
    "storage": re.compile(r"\b(?:localStorage|sessionStorage|indexedDB|cookie)\b"),
    "message": re.compile(r"\b(?:postMessage|message)\b"),
    "form": re.compile(r"\b(?:FormData|HTMLInputElement|querySelector)\b"),
}

# Non-exhaustive static review seeds, not proof of a tainted source or browser execution.
# Keep the original bucket names for consumers of inventory JSONL. HTML parsing,
# framework bypasses and URL navigation are review leads with different semantics.
# Known browser event-handler names; unusual custom on* assignments remain
# separate low-confidence leads rather than claiming any on-prefixed field is JS.
_DOM_EVENT_NAME = (
    r"(?:abort|animation(?:start|end|iteration|cancel)|auxclick|"
    r"before(?:input|unload)|blur|canplay(?:through)?|change|click|"
    r"contextmenu|dblclick|drag(?:start|end|enter|leave|over)?|drop|"
    r"ended|error|focus(?:in|out)?|hashchange|input|invalid|"
    r"key(?:down|press|up)|load|message|mouse(?:down|enter|leave|move|out|over|up)|"
    r"pause|play|pointer(?:down|enter|leave|move|out|over|up|cancel)|"
    r"popstate|reset|resize|scroll|submit|touch(?:start|end|move|cancel)|"
    r"transition(?:end|start|cancel|run)|toggle|unload|wheel)"
)
_VUE_DYNAMIC_TEMPLATE_VALUE = (
    r"(?:(?!null\b|undefined\b|true\b|false\b)[A-Za-z_$][\w$]*|"
    r"['\"`][^'\"`]{0,160}['\"`]\s*\+\s*[A-Za-z_$][\w$]*|"
    r"`[^`]{0,160}\$\{[^}]{1,160}\}[^`]{0,160}`)"
)
_VUE_TEMPLATE_PREFIX = r"(?:/\*[\s\S]{0,120}?\*/\s*){0,2}"
_JQUERY_CHAIN = (
    r"(?:\$|\bjQuery|\bangular\.element)\s*\([^)]{0,120}\)"
    r"(?:\s*\.\s*[\w$]+\s*\([^)]{0,120}\)){0,2}\s*\.\s*"
)
SINK_KEYWORDS = {
    "dom_write": re.compile(
        r"(?:\.\s*(?:innerHTML|outerHTML)\s*(?:\+=|=(?!=|>))|"
        rf"\[\s*{QUOTE}(?:innerHTML|outerHTML){QUOTE}\s*\]\s*(?:\+=|=(?!=|>))|"
        r"\.\s*insertAdjacentHTML\s*\(|"
        rf"\[\s*{QUOTE}insertAdjacentHTML{QUOTE}\s*\]\s*\(|"
        r"\bdocument\s*\.\s*(?:write|writeln)\s*\(|"
        rf"\bdocument\s*\[\s*{QUOTE}(?:write|writeln){QUOTE}\s*\]\s*\()"
    ),
    "html_parse": re.compile(
        r"\b(?:DOMParser\s*\(\s*\)\s*\.|[\w$]+\s*\.)parseFromString\s*\(|"
        r"\b(?:document|Document)\.parseHTMLUnsafe\s*\(|"
        r"\.\s*(?:createContextualFragment|setHTMLUnsafe)\s*\(|"
        rf"\.\s*execCommand\s*\(\s*{QUOTE}insertHTML{QUOTE}|"
        r"\bcreateNodesFromMarkup\s*\(\s*(?=[^\s'\"`)])"
    ),
    "iframe_srcdoc": re.compile(
        rf"\.\s*srcdoc\s*=(?!=|>)|\[\s*{QUOTE}srcdoc{QUOTE}\s*\]\s*=(?!=|>)|"
        rf"\.\s*setAttribute\s*\(\s*{QUOTE}srcdoc{QUOTE}|"
        # Build-compiled vnode props carry srcdoc as an object key, never an assignment.
        rf"{object_key('srcdoc')}|"
        rf"\b(?:iframe|frame)\s*\.\s*attributes\s*(?:\.\s*srcdoc|\[\s*{QUOTE}srcdoc{QUOTE}\s*\])"
        r"\s*\.\s*(?:nodeValue|value|textContent)\s*=(?!=|>)"
    ),
    "event_handler": re.compile(
        rf"\.\s*on{_DOM_EVENT_NAME}\s*=(?!=|>)|"
        rf"\.\s*setAttribute\s*\(\s*{QUOTE}on{_DOM_EVENT_NAME}{QUOTE}|"
        rf"\.\s*setAttributeNS\s*\(\s*[^,]{{0,120}},\s*{QUOTE}on{_DOM_EVENT_NAME}{QUOTE}",
        re.I,
    ),
    "event_handler_candidate": re.compile(
        rf"\.\s*on(?!{_DOM_EVENT_NAME}\s*=|(?:e|ce|ly)\s*=)[a-z]{{2,}}\s*=(?!=|>)",
        re.I,
    ),
    "jquery_html": re.compile(
        r"(?:\$|jQuery)\s*\(\s*['\"`]\s*<|"
        + _JQUERY_CHAIN
        + r"(?:html|append|prepend|after|before|replaceWith|replaceAll|"
        r"insertAfter|insertBefore|appendTo|prependTo|wrap|wrapAll|wrapInner|add)\s*\(\s*(?=[^\s)])"
    ),
    "jquery_html_property": re.compile(
        _JQUERY_CHAIN + rf"prop\s*\(\s*{QUOTE}(?:innerHTML|outerHTML){QUOTE}\s*,",
        re.I,
    ),
    "jquery_parse": re.compile(r"(?:\bjQuery|\$)\.parseHTML\s*\("),
    "jquery_selector_candidate": re.compile(
        r"(?:\bjQuery|(?<![\w$])\$)\s*\(\s*(?:window\.)?location\s*\.\s*(?:hash|search|href)\b|"
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:window\.)?location\."
        r"(?:hash|search|href)\b[^;]{0,120};[\s\S]{0,200}?(?:\bjQuery|(?<![\w$])\$)\s*\(\s*\1\s*\)"
    ),
    "jquery_alias_candidate": re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:\$|\bjQuery)\s*\([^)]{0,120}\)\s*;"
        r"[\s\S]{0,300}?(?<![\w$])\1(?![\w$])\s*\.\s*(?:html|append|prepend|after|before|replaceWith|wrap|wrapAll|wrapInner)\s*\(\s*(?=[^\s)])"
    ),
    # PortSwigger lists these jQuery calls, but a call without a jQuery receiver
    # or controlled argument is only a low-confidence review candidate.
    "jquery_legacy_candidate": re.compile(r"(?:\$|\bjQuery)\s*\([^)]{0,120}\)\s*\.\s*(?:animate|has|constructor|init|index)\s*\("),
    "jquery_attribute": re.compile(
        _JQUERY_CHAIN
        + rf"(?:attr|prop)\s*\(\s*{QUOTE}(?:href|src|action|formaction|on[a-z]+){QUOTE}\s*,",
        re.I,
    ),
    "framework_raw_html": re.compile(
        r"\bdangerouslySetInnerHTML\b|\b(?:v-html|ng-bind-html|x-html|set:html)\s*=|"
        r"\[innerHTML\]\s*=|\binnerHTML\s*=\s*\{|\{@html\s+|\bunsafe(?:HTML|SVG)\s*\(|"
        rf"\b(?:renderer|renderer2)\s*\.\s*setProperty\s*\(\s*[^,()]{{1,100}},\s*{QUOTE}(?:innerHTML|outerHTML){QUOTE}\s*,|"
        # Build-compiled Vue/JSX emit the raw-HTML property as a vnode prop key.
        + object_key("innerHTML|outerHTML")
    ),
    "framework_template_candidate": re.compile(
        r"\b(?:Vue\s*\.\s*(?:createApp|component)|new\s+Vue)\s*\(\s*"
        + rf"(?:{QUOTE}{NOT_QUOTE}{{1,80}}{QUOTE}\s*,\s*)?\{{[^}}]{{0,300}}\btemplate\s*:\s*"
        + _VUE_TEMPLATE_PREFIX + _VUE_DYNAMIC_TEMPLATE_VALUE + r"|"
        + r"\bVue\s*\.\s*compile\s*\(\s*"
        + _VUE_TEMPLATE_PREFIX + _VUE_DYNAMIC_TEMPLATE_VALUE
    ),
    "framework_trust_bypass": re.compile(
        r"\.\s*bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)\s*\(|"
        r"\$sce\s*\.\s*trustAs(?:Html|Js)\s*\(|"
        r"\$sceProvider\s*\.\s*enabled\s*\(\s*false\s*\)|"
        r"\b(?:new\s+)?Handlebars\.SafeString\s*\("
    ),
    "trusted_types_policy_candidate": re.compile(r"\btrustedTypes\.createPolicy\s*\(|\.\s*createHTML\s*\("),
    "script_create": re.compile(rf"\.\s*createElement\s*\(\s*{QUOTE}script{QUOTE}"),
    "script_content": re.compile(
        r"\b(?:script|scriptElement|scriptTag)\s*(?:\.\s*(?:text|textContent|innerText|innerHTML|src)|"
        rf"\[\s*{QUOTE}(?:text|textContent|innerText|innerHTML|src){QUOTE}\s*\])\s*=(?!=|>)"
    ),
    "script_import": re.compile(
        r"\bimportScripts\s*\(|\bimport\s*\(\s*(?!['\"`])|"
        r"(?:\bjQuery|(?<![\w$])\$)\s*\.\s*getScript\s*\("
    ),
    "script_import_candidate": re.compile(
        r"(?:\bjQuery|(?<![\w$])\$)\s*\.\s*ajax\s*\(\s*\{[^}]{0,300}\bdataType\s*:\s*" + QUOTE + "script" + QUOTE
    ),
    "script_alias_candidate": re.compile(
        rf"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*document\s*\.\s*createElement\s*\(\s*{QUOTE}script{QUOTE}\s*\)\s*;"
        r"[\s\S]{0,300}?(?<![\w$])\1(?![\w$])\s*\.\s*(?:(?:text|textContent|innerText|innerHTML)\s*=(?!=|>)|(?:append|appendChild)\s*\()"
    ),
    "url_attribute": re.compile(
        r"\.\s*(?:href|src|action|formAction)\s*=(?!=|>)|"
        r"\b(?:object|objectElement)\s*\.\s*(?:data|codeBase)\s*=(?!=|>)|"
        rf"\.\s*setAttribute\s*\(\s*{QUOTE}(?:href|src|action|formaction|xlink:href|data){QUOTE}|"
        rf"\.\s*setAttributeNS\s*\(\s*[^,]{{0,120}},\s*{QUOTE}(?:href|src|action|formaction|xlink:href|data){QUOTE}",
        re.I,
    ),
    "navigation": re.compile(
        r"\b(?:(?:window|document)\.)?location\s*(?:\.\s*(?:href\s*=(?!=|>)|(?:assign|replace)\s*\()|=(?!=|>))|"
        rf"\b(?:(?:window|document)\.)?location\s*\[\s*{QUOTE}href{QUOTE}\s*\]\s*=(?!=|>)|"
        rf"\b(?:window|document)\s*\[\s*{QUOTE}location{QUOTE}\s*\]"
        rf"\s*(?:\[\s*{QUOTE}href{QUOTE}\s*\]\s*)?=(?!=|>)|"
        r"\b(?:window\.open|navigation\.navigate)\s*\("
    ),
    "unqualified_open_candidate": re.compile(r"(?<![\w$.])open\s*\("),
    "eval": re.compile(
        r"(?<![\w$.])(?:eval|Function|execScript)\s*\(|"
        r"\b(?:window|globalThis|self)\s*\.\s*eval\s*\(|"
        r"\b(?:jQuery|\$)\.globalEval\s*\(|\bnew\s+Function\s*\("
    ),
    "string_timer_candidate": re.compile(
        r"\b(?:setTimeout|setInterval)\s*\(\s*(?!function\b|async\b|\(|[\w$]+\s*=>)[^)]{1,120}"
    ),
    "request": re.compile(r"\b(?:fetch|XMLHttpRequest|axios|sendBeacon)\b"),
    "storage_write": re.compile(r"\b(?:localStorage|sessionStorage)\.setItem\b"),
}

FLOW_HINTS = {
    "auth": re.compile(r"\b(?:login|logout|oauth|saml|sso|mfa|password|reset|session|csrf|jwt|token)\b", re.IGNORECASE),
    "access_control": re.compile(r"\b(?:role|permission|admin|owner|tenant|organization|workspace|team|entitlement|scope)(?:\b|[_-])", re.IGNORECASE),
    "object_ids": re.compile(r"\b(?:design|project|folder|user|account|team|org|workspace|tenant|invoice|subscription)[_-]?id\b", re.IGNORECASE),
    "payment": re.compile(r"\b(?:billing|checkout|payment|invoice|coupon|subscription|plan|price|refund|tax)\b", re.IGNORECASE),
    "upload_import_export": re.compile(r"\b(?:upload|import|export|download|attachment|file|blob|media|asset)\b", re.IGNORECASE),
    "server_fetch": re.compile(r"\b(?:webhook|preview|fetchUrl|fetch_url|remoteUrl|remote_url|imageUrl|image_url|callbackUrl|callback_url)\b", re.IGNORECASE),
    "redirect": re.compile(r"\b(?:redirect|returnTo|return_to|next|continue|callback|deeplink|deep_link)\b", re.IGNORECASE),
    "feature_flag": re.compile(r"\b(?:featureFlag|feature_flag|experiment|variant|treatment|rollout|beta)\b", re.IGNORECASE),
    "graphql": re.compile(r"\b(?:graphql|gql|query|mutation|subscription)\b", re.IGNORECASE),
    "realtime": re.compile(r"\b(?:websocket|socket|channel|presence|collab|comment|share|invite)\b", re.IGNORECASE),
}


def deterministic_signal_coverage() -> dict[str, object]:
    """Describe regex extraction as bounded seed discovery, not coverage proof."""
    return {
        "method": "deterministic_seed_patterns",
        "exhaustive": False,
        "interpretation": "starting_points_for_agent_review",
    }


# What a zero from the two site scans does not rule out. Printed in every packet and manifest.
XSS_CENSUS_BLIND_SPOTS = (
    "sinks: v-html, x-html, set:html and {@html exist only in source, never in a built bundle; "
    "Svelte 5's compiled $.html() loses its name when minified; a write through a computed name "
    "(e[key] = value) is not seen",
    f"sources: {SERVER_DATA_NOT_COVERED}, so a sink fed any other way reports source_sites: 0 and is not ranked",
    "an offset is not code: it cannot separate .innerHTML = \"literal\" from .innerHTML = untrusted, nor "
    "show an extra argument such as $.parseHTML(x, document, !0) enabling keepScripts",
)
EXECUTABLE_SCRIPT_TYPES = frozenset((
    "", "module", "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript",
))
NON_PUBLIC_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan")


class ScriptSrcParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[str] = []
        self.non_executable_srcs: set[str] = set()
        self.inline_scripts: list[tuple[int, str]] = []
        self.inline_truncated = 0
        self.script_ordinal = 0
        self._inline_ordinal: int | None = None
        self._inline_parts: list[str] = []
        self._inline_size = 0

    def _handle_link(self, attrs: list[tuple[str, str | None]]) -> None:
        """Preloaded module/script chunks are page JS that no <script src> names yet."""
        attrs_by_name = {name.lower(): value for name, value in attrs}
        rels = (attrs_by_name.get("rel") or "").lower().split()
        href = attrs_by_name.get("href")
        if not href:
            return
        if "modulepreload" in rels or ("preload" in rels and (attrs_by_name.get("as") or "").lower() == "script"):
            self.scripts.append(href)
            # Preloaded, not executed by this tag: never admits an off-scope vendor host.
            self.non_executable_srcs.add(href)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "link":
            self._handle_link(attrs)
            return
        if tag.lower() != "script":
            return
        self.script_ordinal += 1
        attrs_by_name = {name.lower(): value for name, value in attrs}
        src = attrs_by_name.get("src")
        script_type = (attrs_by_name.get("type") or "").split(";", 1)[0].strip().lower()
        if src:
            self.scripts.append(src)
            if script_type not in EXECUTABLE_SCRIPT_TYPES and script_type != "text/plain":
                self.non_executable_srcs.add(src)
        elif script_type in EXECUTABLE_SCRIPT_TYPES:
            self._inline_ordinal = self.script_ordinal
            self._inline_parts = []
            self._inline_size = 0

    def handle_data(self, data: str) -> None:
        if self._inline_ordinal is not None:
            remaining = 2 * 1024 * 1024 - self._inline_size
            if remaining > 0:
                self._inline_parts.append(data[:remaining])
                self._inline_size += min(len(data), remaining)
            if len(data) > remaining:
                self.inline_truncated += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._inline_ordinal is not None:
            content = "".join(self._inline_parts)
            if content.strip() and len(self.inline_scripts) < 100:
                self.inline_scripts.append((self._inline_ordinal, content))
            elif content.strip():
                self.inline_truncated += 1
            self._inline_ordinal = None
            self._inline_parts = []


@dataclass(slots=True)
class JsRecord:
    url: str
    status: int | None
    content_type: str
    byte_count: int
    sha256: str
    artifact_path: str
    last_fetched_at: str | None = None
    reused_download: bool = False
    reused_chunks: bool = False
    page_context: str = ""
    source: str = ""
    # Off-host script executed by an in-scope document: analyze, never test its host.
    vendor_on_scoped_origin: bool = False
    source_map: str = ""
    source_map_status: str = "not_detected"
    source_map_discovery: str = ""
    source_map_reason: str = ""
    source_map_http_status: int | None = None
    source_map_sha256: str = ""
    source_map_artifact_path: str = ""
    source_map_module_count: int = 0
    source_map_modules_with_content: int = 0
    source_map_packet_count: int = 0
    source_map_history: dict = field(default_factory=dict)
    endpoints: list[str] = field(default_factory=list)
    in_scope_endpoints: list[str] = field(default_factory=list)
    external_endpoints: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    secret_hints: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    sinks: list[str] = field(default_factory=list)
    sink_sites: list[dict] = field(default_factory=list)
    sink_sites_truncated: bool = False
    source_sites: list[dict] = field(default_factory=list)
    source_sites_truncated: bool = False
    flow_hints: list[str] = field(default_factory=list)
    interesting_keys: list[str] = field(default_factory=list)
    graphql_operations: list[str] = field(default_factory=list)
    route_hints: list[str] = field(default_factory=list)
    hidden_state_hints: list[str] = field(default_factory=list)
    signal_coverage: dict[str, object] = field(default_factory=deterministic_signal_coverage)
    chunk_count: int = 0
    js_profile_signals: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ExternalIntegration:
    external_url: str
    host: str
    classification: str
    action_policy: str
    allowed_context_actions: list[str]
    found_in_js_url: str
    found_in_sha256: str
    found_in_source: str
    page_context: str
    run_id: str
    evidence_path: str
    in_scope_target_host: str
    first_seen: str
    last_seen: str


@dataclass(slots=True)
class JsProvenance:
    js_url: str
    sha256: str
    run_id: str
    source: str
    page_url: str = ""
    document_url: str = ""
    page_context: str = ""
    proxy_request_id: str = ""
    initiator: str = ""
    referrer: str = ""
    frame_url: str = ""
    method: str = ""
    status: int | None = None
    content_type: str = ""
    timestamp: str = ""
    related_requests: list[str] = field(default_factory=list)


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def read_lines(path: Path) -> list[str]:
    if not path.is_file():
        raise SystemExit(f"--input file not found: {path}")
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def dedupe(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def read_json_file(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"invalid JSON config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SystemExit(f"invalid JSON config {path}: expected object")
    return data


def load_config(explicit_path: str | None = None) -> dict:
    paths: list[tuple[Path, bool]] = []
    if explicit_path:
        paths.append((Path(explicit_path).expanduser(), True))
    env_path = os.environ.get("JS_ANALYZER_CONFIG")
    if env_path:
        paths.append((Path(env_path).expanduser(), True))
    paths.extend((path, False) for path in DEFAULT_CONFIG_PATHS)

    for path, explicit in paths:
        if path.exists():
            config = read_json_file(path)
            config["_config_path"] = str(path)
            config["_config_explicit"] = explicit
            return config
    return {}


def program_config(config: dict, program: str) -> dict:
    merged: dict = {}
    defaults = config.get("defaults")
    if isinstance(defaults, dict):
        merged.update(defaults)
    programs = config.get("programs")
    if isinstance(programs, dict):
        specific = programs.get(program)
        if isinstance(specific, dict):
            merged.update(specific)
    return merged


def configured_path(value: object) -> Path | None:
    if not value:
        return None
    if not isinstance(value, str):
        raise SystemExit(f"invalid path config value: expected string, got {type(value).__name__}")
    return Path(value).expanduser()


def resolve_inventory_paths(args: argparse.Namespace, run_id: str) -> tuple[Path, Path, Path, dict]:
    config = load_config(getattr(args, "config", None))
    program_settings = program_config(config, args.program)
    shared_base = configured_path(program_settings.get("shared_web_base") or config.get("shared_web_base"))
    program_root = configured_path(program_settings.get("program_root"))
    js_root = configured_path(program_settings.get("js_root"))
    output_base = configured_path(program_settings.get("output_base"))
    configured_library = configured_path(program_settings.get("library_root")) if not args.library_root else None
    configured_integration = configured_path(program_settings.get("integration_index_root")) if not args.integration_index_root else None
    needs_js_root = not (args.output_root or output_base) or not (args.library_root or configured_library)
    needs_program_root = (needs_js_root and not js_root) or not (args.integration_index_root or configured_integration)
    needs_shared_base = needs_program_root and not program_root
    artifact_env = os.environ.get("BOUNTY_ARTIFACT_ROOT")
    if shared_base is None and (needs_shared_base or artifact_env is None or artifact_env.strip()):
        shared_base = resolve_artifact_root()
    program_root = program_root or (shared_base / args.program if shared_base else None)
    js_root = js_root or (program_root / "web" / "recon" / "js" if program_root else None)
    if args.output_root:
        root = Path(args.output_root).expanduser()
    else:
        selected_output_base = output_base or js_root
        assert selected_output_base
        root = selected_output_base / run_id
    if args.library_root:
        library_root = Path(args.library_root).expanduser()
    elif configured_library:
        library_root = configured_library
    else:
        assert js_root
        library_root = js_root / "_library"
    if args.integration_index_root:
        integration_index_root = Path(args.integration_index_root).expanduser()
    elif configured_integration:
        integration_index_root = configured_integration
    else:
        assert program_root
        integration_index_root = program_root / "web" / "intel" / "integrations"
    # Auto-discovered legacy config is not an explicit bulk-storage opt-in.
    # Preserve a config selected by --config / JS_ANALYZER_CONFIG, and each
    # explicit destination flag, without moving an existing corpus.
    if not config.get("_config_explicit") and (artifact_env is None or artifact_env.strip()):
        selected = resolve_artifact_root()
        shared = Path.home() / "Shared"

        def in_shared(path: Path) -> bool:
            lexical = Path(os.path.abspath(path))
            shared_lexical = Path(os.path.abspath(shared))
            return lexical.is_relative_to(shared_lexical) or path.resolve().is_relative_to(shared.resolve())

        if not in_shared(selected):
            for flag, path, explicit in (("--output-root", root, args.output_root),
                                         ("--library-root", library_root, args.library_root)):
                if not explicit and in_shared(path):
                    raise SystemExit(
                        f"artifact root {selected} conflicts with configured Shared bulk destination {path} "
                        f"(config: {config.get('_config_path', 'unknown')}); review the existing corpus and "
                        f"config, or explicitly select {flag}. No files were moved."
                    )
    config_summary = {
        "config_path": config.get("_config_path", ""),
        "shared_web_base": str(shared_base) if shared_base else "",
        "program_root": str(program_root) if program_root else "",
        "js_root": str(js_root) if js_root else "",
    }
    return root, library_root, integration_index_root, config_summary


def resolve_library_root(args: argparse.Namespace) -> tuple[Path, dict]:
    config = load_config(getattr(args, "config", None))
    program_settings = program_config(config, args.program)
    shared_base = configured_path(program_settings.get("shared_web_base") or config.get("shared_web_base"))
    program_root = configured_path(program_settings.get("program_root"))
    js_root = configured_path(program_settings.get("js_root"))
    library_root = Path(args.library_root).expanduser() if args.library_root else configured_path(program_settings.get("library_root"))
    needs_shared_base = not (library_root or js_root or program_root)
    artifact_env = os.environ.get("BOUNTY_ARTIFACT_ROOT")
    if shared_base is None and (needs_shared_base or artifact_env is None or artifact_env.strip()):
        shared_base = resolve_artifact_root()
    program_root = program_root or (shared_base / args.program if shared_base else None)
    js_root = js_root or (program_root / "web" / "recon" / "js" if program_root else None)
    if not library_root:
        assert js_root
        library_root = js_root / "_library"
    return library_root, {
        "config_path": config.get("_config_path", ""),
        "shared_web_base": str(shared_base) if shared_base else "",
        "program_root": str(program_root) if program_root else "",
        "js_root": str(js_root) if js_root else "",
    }


# Attribution/identification headers required by some programs on every
# request. Set once from --header so both fetch helpers carry it; empty means
# send nothing extra.
EXTRA_HTTP_HEADERS: dict[str, str] = {}


def set_extra_http_headers(values: list[str] | None) -> None:
    """Parse repeatable "Name: value" CLI headers into EXTRA_HTTP_HEADERS."""
    EXTRA_HTTP_HEADERS.clear()
    for raw in values or []:
        name, separator, value = str(raw).partition(":")
        name, value = name.strip(), value.strip()
        if not separator or not name or not value:
            raise ValueError(f"expected 'Name: value' header, got {raw!r}")
        if any(c in name + value for c in "\r\n"):
            raise ValueError(f"header must not contain CR/LF: {raw!r}")
        EXTRA_HTTP_HEADERS[name] = value


def _request_headers(accept: str, include_program_headers: bool = True) -> dict[str, str]:
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
        "Accept": accept,
    }
    if include_program_headers:
        headers.update(EXTRA_HTTP_HEADERS)
    return headers


class HttpResult(tuple):
    """Keep public fetch tuple unpacking/equality while exposing safe metadata."""

    map_header: tuple[str, str]
    reason: str
    bytes_read: int | None
    headers: dict

    def __new__(cls, values: tuple, *, map_header: tuple[str, str] = ("", ""), reason: str = "", bytes_read: int | None = None,
                headers=None):
        result = super().__new__(cls, values)
        result.map_header = map_header
        result.reason = reason
        result.bytes_read = bytes_read
        result.headers = dict(headers or {})
        return result


def source_map_header(headers) -> tuple[str, str]:
    lowered = {name.lower(): value for name, value in headers.items()}
    for name in ("SourceMap", "X-SourceMap"):
        if name.lower() in lowered:
            return str(lowered[name.lower()]).strip(), name
    return "", ""


def http_get(url: str, timeout: int = 20, *, include_program_headers: bool = True) -> tuple[bytes, int | None, str]:
    req = urllib.request.Request(
        url,
        headers=_request_headers("*/*", include_program_headers),
    )
    try:
        with urllib.request.build_opener(NoRedirectHandler()).open(req, timeout=timeout) as resp:
            body = bytearray()
            limit = BUNDLE_MEMORY_LIMIT.get()
            while True:
                chunk = resp.read(min(64 * 1024, limit + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > limit:
                    return HttpResult((b"", int(getattr(resp, "status", 0) or 0), resp.headers.get("content-type", "")), reason="bundle_memory")
            return HttpResult((bytes(body), int(getattr(resp, "status", 0) or 0), resp.headers.get("content-type", "")), map_header=source_map_header(resp.headers), headers=resp.headers)
    except urllib.error.HTTPError as exc:
        exc.close()
        return HttpResult((b"", exc.code, exc.headers.get("content-type", "") if exc.headers else ""), headers=exc.headers)
    except Exception:
        return b"", None, ""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Keep a scoped artifact request from silently crossing to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def http_get_limited(url: str, *, timeout: int, max_bytes: int, include_program_headers: bool = True) -> HttpResult:
    """Fetch one artifact without allowing an unbounded source-map download."""
    req = urllib.request.Request(
        url,
        headers=_request_headers("application/json, */*") if include_program_headers else {
            "User-Agent": "BBH-source-map-recovery", "Accept": "application/json, */*",
        },
    )
    read_started = False
    try:
        opener = urllib.request.build_opener(NoRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:
            content_type = resp.headers.get("content-type", "")
            content_length = resp.headers.get("content-length")
            expected_length = getattr(resp, "length", None)
            if (expected_length is None and not getattr(resp, "chunked", False)
                    and content_length and content_length.isdigit()):
                expected_length = int(content_length)
            if expected_length is not None and expected_length > max_bytes:
                return HttpResult((b"", int(getattr(resp, "status", 0) or 0), content_type, True), reason="oversize", bytes_read=0)
            read_started = True
            body = bytearray()
            while len(body) <= max_bytes:
                if expected_length is not None and len(body) == expected_length:
                    break
                amount = max_bytes + 1 - len(body)
                if expected_length is not None:
                    amount = min(amount, expected_length - len(body))
                chunk = resp.read(amount)
                if not chunk:
                    if expected_length is not None and len(body) < expected_length:
                        # Explicit-amount HTTPResponse.read() may return a short
                        # Content-Length body without raising IncompleteRead.
                        return HttpResult((b"", int(getattr(resp, "status", 0) or 0), content_type, False),
                                          reason="transport", bytes_read=len(body))
                    break
                body.extend(chunk)
            data = bytes(body)
            del body
            return HttpResult((data[:max_bytes], int(getattr(resp, "status", 0) or 0), content_type, len(data) > max_bytes), map_header=source_map_header(resp.headers), bytes_read=len(data))
    except urllib.error.HTTPError as exc:
        exc.close()
        return HttpResult((b"", exc.code, "", False), reason=f"http_{exc.code}", bytes_read=0, headers=exc.headers)
    except (OSError, urllib.error.URLError, http.client.HTTPException) as exc:
        cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        reason = "tls" if isinstance(cause, ssl.SSLError) else "timeout" if isinstance(cause, TimeoutError) else "transport"
        # Incomplete payloads are not artifacts, but consumed transfer bytes
        # still count. Reserve the whole permitted read if consumption is unknown.
        consumed = max_bytes + 1 if read_started else 0
        return HttpResult((b"", None, "", False), reason=reason, bytes_read=consumed)


def fetch_reason(response: tuple) -> str:
    """Stable diagnostic categories; never expose raw transport exceptions."""
    body, status, _content_type, oversized = response
    if status is not None and not 200 <= status < 300:
        return f"http_{status}"
    if oversized:
        return "oversize"
    return getattr(response, "reason", "") or ("ok" if status and 200 <= status < 300 and body else "transport")


def normalize_url(value: str, base: str | None = None) -> str | None:
    value = value.strip()
    if not value or value.startswith(("data:", "javascript:", "mailto:")):
        return None
    try:
        if base:
            value = urllib.parse.urljoin(base, value)
        parsed = urllib.parse.urlparse(value)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return urllib.parse.urlunparse(parsed._replace(fragment=""))


def same_host_or_child(url: str, host_or_domain: str | None) -> bool:
    if not host_or_domain:
        return True
    host = urllib.parse.urlparse(url).hostname or ""
    return host == host_or_domain or host.endswith(f".{host_or_domain}")


def normalize_host_value(value: str) -> str | None:
    value = value.strip()
    if not value or value.startswith("#"):
        return None
    if "://" in value:
        host = urllib.parse.urlparse(value).hostname or ""
    else:
        host = value.split("/", 1)[0]
    host = host.strip().lower().rstrip(".")
    return host or None


def build_scope_hosts(*, target_host: str | list[str] | None, page: str | None) -> list[str]:
    hosts: list[str] = []
    for value in [target_host] if isinstance(target_host, str) else (target_host or []):
        normalized = normalize_host_value(value)
        if normalized:
            hosts.append(normalized)
    if not hosts and page:
        page_host = urllib.parse.urlparse(page).hostname
        if page_host:
            hosts.append(page_host.lower().rstrip("."))
    return dedupe(hosts)


def in_scope_url(url: str, scope_hosts: list[str]) -> bool:
    if not scope_hosts:
        return True
    return any(same_host_or_child(url, scope_host) for scope_host in scope_hosts)


def public_vendor_host(url: str) -> bool:
    """Off-host scripts are fetched from this machine: never loopback, private or local names."""
    host = (urllib.parse.urlparse(url).hostname or "").lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(NON_PUBLIC_HOST_SUFFIXES):
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return "." in host  # single-label names are intranet hosts


def url_host(url: str) -> str:
    try:
        return urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        return ""


def classify_external_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    haystack = f"{host} {path} {query}"
    if any(token in haystack for token in ("docs", "help", "support", "knowledgebase", "tutorial", "guide", "policy", "terms", "privacy")):
        return "public_reference"
    if any(token in haystack for token in ("marketplace", "appxlisting", "/apps/", "integration", "integrations", "plugin", "connect")):
        return "integration_reference"
    if any(token in haystack for token in ("callback", "redirect", "return", "oauth", "saml", "provider_id", "client_id", "clientid")):
        return "auth_or_callback_reference"
    if any(token in haystack for token in ("token", "key", "secret", "signature", "signed", "expires", "credential")):
        return "possible_sensitive_reference"
    return "external_reference"


def external_action_policy(classification: str) -> str:
    if classification == "possible_sensitive_reference":
        return "sanitize-and-pivot-to-scoped-leak-question"
    if classification in {"integration_reference", "auth_or_callback_reference"}:
        return "context-only-find-scoped-integration-flow"
    return "context-only-do-not-test-host"


def allowed_context_actions(classification: str) -> list[str]:
    """Read-only actions allowed for out-of-scope URLs discovered in scoped JS."""
    base = ["record_url", "classify_purpose", "preserve_found_location"]
    if classification in {"integration_reference", "auth_or_callback_reference", "public_reference"}:
        return base + ["open_public_page_read_only", "capture_title_and_description"]
    if classification == "possible_sensitive_reference":
        return base + ["sanitize_url_before_notes", "do_not_open_without_approval"]
    return base


def collect_from_page(page_url: str, page_context: str, scope_hosts: list[str]) -> tuple[list[str], list[dict], dict[str, bytes]]:
    response = http_get(page_url)
    body, status, content_type = response
    if getattr(response, "reason", "") == "bundle_memory":
        return [], [{"page_url": page_url, "page_context": page_context,
                     "status": status, "page_scan_reason": "bundle_memory"}], {}
    if not body or status is None or not 200 <= status < 300:
        reason = "transport" if status is None else f"http_{status}" if not 200 <= status < 300 else "empty_body"
        return [], [{"page_url": page_url, "page_context": page_context,
                     "status": status, "page_scan_reason": reason}], {}
    text = body.decode("utf-8", errors="ignore")
    parser = ScriptSrcParser()
    parser.feed(text)
    inline_bodies = {
        f"{page_url}#inline-script-{ordinal}": content.encode("utf-8")
        for ordinal, content in parser.inline_scripts
    }
    js_urls = []
    vendor_urls = []
    for script in parser.scripts:
        normalized = normalize_url(script, page_url)
        if not normalized:
            continue
        if in_scope_url(normalized, scope_hosts):
            js_urls.append(normalized)
        elif script not in parser.non_executable_srcs and public_vendor_host(normalized):
            # An executable (or consent-gated) <script src> runs in this in-scope
            # document whatever public host serves it.
            vendor_urls.append(normalized)
    page_records = [{
        "page_url": page_url,
        "status": status,
        "content_type": content_type,
        "page_context": page_context,
        "script_count": len(js_urls),
        "vendor_script_count": len(dedupe(vendor_urls)),
        "inline_script_count": len(inline_bodies),
        "inline_scripts_truncated": parser.inline_truncated,
    }]
    return dedupe(js_urls + vendor_urls), page_records, inline_bodies


# Dispatch threshold, not a coverage cutoff: every byte is parsed or reported.
SOURCE_MAP_ISOLATE_BYTES = 8 * 1024 * 1024
SOURCE_MAP_PARSE_MAX_BYTES = 0  # 0 disables the optional operator byte cap.
SOURCE_MAP_WORKER_MEMORY = 1024 * 1024 * 1024

OUTPUT_FLOOR: ContextVar[int] = ContextVar("js_output_floor", default=0)
BUNDLE_MEMORY_LIMIT: ContextVar[int] = ContextVar("js_bundle_memory_limit", default=64 * 1024 * 1024)


class DiskFloorPause(RuntimeError):
    """The next output would violate the reserved free-space floor."""


def check_output_space(path: Path, size: int, *, floor: int | None = None) -> None:
    required = OUTPUT_FLOOR.get() if floor is None else floor
    if required <= 0:
        return
    parent = path.parent
    while not parent.exists():
        parent = parent.parent
    if shutil.disk_usage(parent).free - size < required:
        raise DiskFloorPause(f"disk floor at {path}; free space required before continuing")


def write_bytes_checked(path: Path, body: bytes, *, floor: int | None = None) -> None:
    preflight_artifact_paths(path)
    check_output_space(path, len(body), floor=floor)
    preflight_artifact_paths(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    preflight_artifact_paths(path)
    path.write_bytes(body)


class SourceMapScanError(RuntimeError):
    """A comment scan could not complete; never report this as no declaration."""

    def __init__(self, reason: str):
        self.reason = reason
        action = {
            "parser_unavailable": "install this checkout's requirements with bash setup.sh --install-python-deps",
            "parse_limit": "raise --source-map-parse-max-bytes or omit it to scan the full bundle",
            "parser_memory": "review the oversized bundle locally; per-parse memory fence was reached",
        }.get(reason, "review parser diagnostics")
        super().__init__(f"source-map comment scan incomplete ({reason}); {action}")


def _parse_source_map_comments(data: bytes) -> str:
    """Use the full JS grammar so regexes, templates and division cannot spoof comments."""
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_javascript
    except ImportError as exc:
        raise SourceMapScanError("parser_unavailable") from exc
    try:
        tree = Parser(Language(tree_sitter_javascript.language())).parse(data)
        cursor = tree.walk()
        found = ""
        while True:
            node = cursor.node
            if node.type == "comment":
                prefix = data[node.start_byte:node.start_byte + 2]
                if prefix in (b"//", b"/*"):
                    content = data[node.start_byte + 2:node.end_byte]
                    if prefix == b"/*" and content.endswith(b"*/"):
                        content = content[:-2]
                    directive = SOURCE_MAP_RE.match(content.decode("utf-8").lstrip())
                    if directive:
                        found = directive.group("url")
            if node.type != "template_string" and cursor.goto_first_child():
                continue
            while not cursor.goto_next_sibling():
                if not cursor.goto_parent():
                    return found
    except MemoryError as exc:
        raise SourceMapScanError("parser_memory") from exc


def _source_map_worker(data: bytes, connection) -> None:
    """Fence one large AST; never let a malformed bundle exhaust the inventory."""
    try:
        os.nice(10)  # Keep the caller responsive during expensive grammar scans.
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        cap = min(SOURCE_MAP_WORKER_MEMORY, hard) if hard != resource.RLIM_INFINITY else SOURCE_MAP_WORKER_MEMORY
        resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
        connection.send(("ok", _parse_source_map_comments(data)))
    except SourceMapScanError as exc:
        connection.send(("error", exc.reason))
    except (MemoryError, OSError):
        connection.send(("error", "parser_memory"))
    finally:
        connection.close()


def last_source_map_directive(text: str, *, max_bytes: int = SOURCE_MAP_PARSE_MAX_BYTES) -> str:
    """Scan the complete bundle; large ASTs are memory/CPU fenced per attempt.

    An operator-supplied max_bytes may intentionally limit coverage; the default
    has no byte cutoff. All unsuccessful scans have an explicit reason.
    """
    if "sourceMappingURL" not in text:
        return ""
    if max_bytes and len(text) > max_bytes:
        raise SourceMapScanError("parse_limit")
    data = text.encode("utf-8")
    if max_bytes and len(data) > max_bytes:
        raise SourceMapScanError("parse_limit")
    # Isolate even small ASTs: size alone cannot predict parser complexity.
    parent, child = multiprocessing.get_context("fork").Pipe(duplex=False)
    worker = multiprocessing.get_context("fork").Process(target=_source_map_worker, args=(data, child))
    try:
        worker.start()
        child.close()
        # No semantic deadline. A caller may cancel the process (Ctrl-C), while
        # RLIMIT_AS fences the AST; a slow but progressing scan is not omitted.
        while not parent.poll(1):
            if not worker.is_alive():
                raise SourceMapScanError("parser_memory")
        try:
            status, result = parent.recv()
        except EOFError as exc:
            raise SourceMapScanError("parser_memory") from exc
        if status == "error":
            raise SourceMapScanError(result)
        return result
    finally:
        if worker.pid and worker.is_alive():
            worker.terminate()
        if worker.pid:
            worker.join()
        parent.close()
        child.close()


def extract_signals(
    text: str, base_url: str, scope_hosts: list[str] | None = None, *,
    source_map_header: tuple[str, str] = ("", ""),
    source_map_parse_max_bytes: int = SOURCE_MAP_PARSE_MAX_BYTES,
    endpoint_base: str | None = None,
    sink_max_hits: int = DEFAULT_SINK_MAX_HITS,
    sink_per_rule: int = DEFAULT_SINK_PER_RULE,
    sink_region_size: int = DEFAULT_SINK_REGION,
) -> dict:
    # Request paths resolve against the executing document (endpoint_base for a
    # vendor script); source-map references still resolve against the script URL.
    request_base = endpoint_base or base_url
    endpoints = set()
    for match in URL_RE.findall(text):
        normalized = normalize_url(match.rstrip(".,;)"), request_base)
        if normalized:
            endpoints.add(normalized)
    for match in PATH_RE.finditer(text):
        endpoints.add(urllib.parse.urljoin(request_base, match.group("path")))

    params = set(PARAM_RE.findall(text))
    for endpoint in endpoints:
        try:
            parsed = urllib.parse.urlparse(endpoint)
        except ValueError:
            continue
        params.update(name for name, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

    source_map = ""
    source_map_discovery = source_map_header[1]
    source_map_scan_reason = ""
    if source_map_discovery:
        # Authoritative response headers need no syntax tree, even for a bundle
        # larger than the comment parser budget or an unavailable parser.
        source_map = normalize_url(source_map_header[0], base_url) or ""
    else:
        try:
            directive = last_source_map_directive(text, max_bytes=source_map_parse_max_bytes)
            if directive:
                source_map = normalize_url(directive, base_url) or ""
                source_map_discovery = "comment"
        except SourceMapScanError as exc:
            source_map_scan_reason = exc.reason

    secret_hints = sorted(set(m.group(1).lower() for m in SECRET_HINT_RE.finditer(text)))
    sources = sorted(name for name, pattern in SOURCE_KEYWORDS.items() if pattern.search(text))
    site_scan = scan_sink_sites(text, max_hits=sink_max_hits, per_rule=sink_per_rule,
                                region_size=sink_region_size)
    source_site_scan = scan_source_sites(text)
    sinks = sorted({name for name, pattern in SINK_KEYWORDS.items() if pattern.search(text)} |
                   {site["family"] for site in site_scan["hits"] if site["signature"] == "Handlebars.compiledRawInterpolation(candidate)"})
    flow_hints = sorted(name for name, pattern in FLOW_HINTS.items() if pattern.search(text))
    interesting_keys = set(PARAM_NAME_RE.findall(text))
    # Outbound request/form writers provide candidate field vocabulary, not
    # evidence that the client reads a controlled value from that field.
    interesting_keys.update(OUTBOUND_FIELD_RE.findall(text))
    interesting_keys.update(site["name"] for site in source_site_scan["hits"]
                            if site["family"] in {"url_param", "route_param", "form_field", "cookie", "web_storage", "dom_data"})
    graphql_operations = sorted(set(GRAPHQL_RE.findall(text)))
    route_hints = sorted(
        hint for hint in set(ROUTE_RE.findall(text))
        if hint.startswith(("/", "http", "api", "v1", "v2", "graphql", "gql"))
    )
    hidden_state_hints = sorted(set(match.group(0) for match in HIDDEN_STATE_RE.finditer(text)))
    for route in route_hints:
        interesting_keys.update(PATH_PARAM_RE.findall(route))
    imports = sorted(set(IMPORT_RE.findall(text)))

    sorted_endpoints = sorted(endpoints)
    if scope_hosts:
        in_scope_endpoints = [endpoint for endpoint in sorted_endpoints if in_scope_url(endpoint, scope_hosts)]
        external_endpoints = [endpoint for endpoint in sorted_endpoints if not in_scope_url(endpoint, scope_hosts)]
    else:
        in_scope_endpoints = sorted_endpoints
        external_endpoints = []

    return {
        "endpoints": sorted_endpoints,
        "in_scope_endpoints": in_scope_endpoints,
        "external_endpoints": external_endpoints,
        "params": sorted(params),
        "source_map": source_map,
        "source_map_discovery": source_map_discovery,
        "source_map_scan_reason": source_map_scan_reason,
        "imports": imports,
        "secret_hints": secret_hints,
        "sources": sources,
        "sinks": sinks,
        "sink_sites": site_scan["hits"],
        "sink_sites_truncated": site_scan["truncated"],
        "source_sites": source_site_scan["hits"],
        "source_sites_truncated": source_site_scan["truncated"],
        # Ranked co-occurrence of the two scans above, NOT a data-flow edge.
        # Without this the only inherited ranking was frequency, which puts
        # framework internals first. See agents/xss_source_sink_join.py.
        "source_sink_join": join_source_sink_sites(
            source_site_scan["hits"], site_scan["hits"],
            source_truncated=source_site_scan["truncated"],
            sink_truncated=site_scan["truncated"]),
        "flow_hints": flow_hints,
        "interesting_keys": sorted(interesting_keys),
        "graphql_operations": graphql_operations,
        "route_hints": route_hints,
        "hidden_state_hints": hidden_state_hints,
        "signal_coverage": deterministic_signal_coverage(),
    }


def is_source_map_body(body: bytes) -> bool:
    """Accept only a versioned map document, including maps with no sources."""
    try:
        document = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(document, dict) and document.get("version") == 3 and isinstance(document.get("sources"), list)


class WaybackRecovery:
    """Bounded exact-asset recovery; default TLS/proxy transport, no program headers."""

    def __init__(self, args: argparse.Namespace, scope_hosts: list[str], ledger: dict, source_maps_dir: Path):
        self.args = args
        self.scope_hosts = scope_hosts
        self.ledger = ledger
        self.source_maps_dir = source_maps_dir
        self.index_cache: dict[str, tuple[list[str], dict]] = {}
        self.failed_fetches: dict[str, dict] = {}
        self.requests = 0
        self.bytes_read = 0
        self.stopped = ""

    def allowed(self, original: str) -> bool:
        return bool(self.scope_hosts and normalize_url(original) == original
                    and in_scope_url(original, self.scope_hosts)
                    and urllib.parse.urlsplit(original).username is None
                    and not any(c.isspace() or c == "*" for c in original))

    def fetch(self, retrieval_url: str, operation: str, attempts: list[dict], max_bytes: int) -> tuple | None:
        if self.stopped:
            attempts.append({"operation": operation, "reason": self.stopped})
            return None
        if retrieval_url in self.failed_fetches:
            attempts.append(dict(self.failed_fetches[retrieval_url], reused_failure=True))
            return None
        remaining = self.args.source_map_wayback_max_total_bytes - self.bytes_read
        if self.requests >= self.args.source_map_wayback_max_requests or remaining <= 1:
            self.stopped = "budget_exhausted"
            attempts.append({"operation": operation, "reason": self.stopped})
            return None
        # Reserve the one-byte oversize probe inside the total transfer budget.
        limit = min(max_bytes, self.args.source_map_wayback_max_bytes, remaining - 1)
        if self.args.delay:
            time.sleep(self.args.delay)
        self.requests += 1
        response = http_get_limited(retrieval_url, timeout=self.args.timeout, max_bytes=limit, include_program_headers=False)
        consumed = getattr(response, "bytes_read", None)
        self.bytes_read += consumed if consumed is not None else len(response[0]) + int(response[3])
        reason = fetch_reason(response)
        attempts.append({"operation": operation, "retrieval_url": retrieval_url, "reason": reason, "http_status": response[1]})
        if response[1] == 429:
            self.stopped = "http_429"
        if reason != "ok":
            self.failed_fetches[retrieval_url] = dict(attempts[-1])
        return response if reason == "ok" else None

    def captures(self, original: str, attempts: list[dict]) -> list[str]:
        if not self.allowed(original):
            attempts.append({"operation": "index", "reason": "out_of_scope_or_invalid_original"})
            return []
        if original in self.index_cache:
            stamps, diagnostic = self.index_cache[original]
            attempts.append(dict(diagnostic, reused_index=True))
            return stamps
        query = urllib.parse.urlencode({"url": original, "matchType": "exact", "output": "json",
                                       "fl": "timestamp,original,statuscode,digest", "filter": "statuscode:200",
                                       "limit": self.args.source_map_wayback_max_captures})
        response = self.fetch(f"https://web.archive.org/cdx/search/cdx?{query}", "index", attempts, 256 * 1024)
        if response is None:
            self.index_cache[original] = ([], dict(attempts[-1]))
            return []
        try:
            rows = json.loads(response[0].decode("utf-8"))
            if rows == []:
                # CDX may omit its header row when no captures match.
                rows = [["timestamp", "original", "statuscode", "digest"]]
            if (not isinstance(rows, list) or not rows or rows[0] != ["timestamp", "original", "statuscode", "digest"]
                    or len(rows) > self.args.source_map_wayback_max_captures + 1):
                raise ValueError("invalid index")
            stamps = []
            for row in rows[1:]:
                if (not isinstance(row, list) or len(row) != 4 or not all(isinstance(v, str) for v in row)
                        or row[1] != original or row[2] != "200" or not re.fullmatch(r"[0-9]{14}", row[0])
                        or not re.fullmatch(r"[A-Z2-7]{32}|-", row[3])):
                    raise ValueError("invalid capture")
                datetime.strptime(row[0], "%Y%m%d%H%M%S")
                stamps.append(row[0])
        except (UnicodeDecodeError, ValueError, TypeError):
            attempts[-1]["reason"] = "invalid_index"
            self.index_cache[original] = ([], dict(attempts[-1]))
            return []
        if not stamps:
            attempts[-1]["reason"] = "empty_index"
        stamps = sorted(set(stamps), reverse=True)
        self.index_cache[original] = (stamps, dict(attempts[-1]))
        return stamps

    @staticmethod
    def retrieval_url(original: str, stamp: str) -> str:
        # Call only with a scoped original and a fully validated CDX timestamp.
        return f"https://web.archive.org/web/{stamp}id_/{original}"

    def recover_map(self, original: str, history: dict) -> bytes | None:
        for stamp in self.captures(original, history["attempts"]):
            retrieval = self.retrieval_url(original, stamp)
            response = self.fetch(retrieval, "map", history["attempts"], self.args.source_map_max_bytes)
            if response is None:
                continue
            if not is_source_map_body(response[0]):
                history["attempts"][-1]["reason"] = "invalid"
                continue
            history.update(status="recovered", reason="ok", original_map_url=original,
                           map_archive_timestamp=stamp, map_retrieval_url=retrieval,
                           map_sha256=hashlib.sha256(response[0]).hexdigest())
            return response[0]
        return None

    @staticmethod
    def cache_key(record: JsRecord) -> str:
        return hashlib.sha256(json.dumps([record.url, record.sha256, record.source_map]).encode()).hexdigest()

    def recover(self, record: JsRecord) -> tuple[dict, bytes | None]:
        attempts: list[dict] = []
        current_sha = record.sha256 if isinstance(record.status, int) and 200 <= record.status < 300 and record.byte_count else ""
        history: dict = {"status": "not_recovered", "reason": "not_found", "historical": True,
                   "original_bundle_url": record.url,
                   "current_bundle_sha256": current_sha,
                   "archived_bundle_sha256": "", "current_bundle_match_verified": False, "attempts": attempts}
        if self.args.source_map_wayback == "off" or self.args.source_maps == "off":
            history.update(status="disabled", reason="disabled")
            return history, None
        if record.source_map_status in {"downloaded", "cached"}:
            history.update(status="not_needed", reason="live_map_available")
            return history, None
        if not self.allowed(record.url):
            history["reason"] = "out_of_scope_or_invalid_original"
            return history, None
        previous = None if self.args.refresh else self.ledger.get("historical_source_maps", {}).get(self.cache_key(record))
        if isinstance(previous, dict) and self.allowed(previous.get("original_map_url", "")):
            cached = load_source_map_from_ledger(
                {"source_maps": {"historical": {"sha256": previous.get("map_sha256"), "status": 200}}},
                url="historical", source_maps_dir=self.source_maps_dir,
                max_bytes=min(self.args.source_map_max_bytes, self.args.source_map_wayback_max_bytes))
            if cached:
                history = dict(previous, attempts=[], status="cached", reason="ok",
                               current_bundle_sha256=current_sha,
                               current_bundle_match_verified=bool(current_sha and previous.get("archived_bundle_sha256") == current_sha))
                if cached[0] is None:
                    history.update(status="not_recovered", reason="oversize", packet_count=0,
                                   module_count=0, modules_with_content=0, embedded_source_recovered=False)
                return history, cached[0]
        if record.source_map:
            map_body = self.recover_map(record.source_map, history)
            if map_body is not None:
                return history, map_body
        for stamp in self.captures(record.url, attempts):
            bundle_retrieval = self.retrieval_url(record.url, stamp)
            archived = self.fetch(bundle_retrieval, "bundle", attempts, self.args.source_map_wayback_max_bytes)
            if archived is None:
                continue
            declaration, header_name = getattr(archived, "map_header", ("", ""))
            if not header_name:
                try:
                    declaration = last_source_map_directive(
                        archived[0].decode("utf-8", errors="ignore"),
                        max_bytes=self.args.source_map_parse_max_bytes,
                    )
                except SourceMapScanError as exc:
                    attempts.append({"operation": "declaration", "reason": exc.reason})
                    continue
            original_map = normalize_url(declaration, record.url) if declaration else None
            if not original_map or not self.allowed(original_map):
                attempts.append({"operation": "declaration", "reason": "missing_or_out_of_scope"})
                continue
            map_body = self.recover_map(original_map, history)
            if map_body is not None:
                archived_sha = hashlib.sha256(archived[0]).hexdigest()
                bundle_path = self.source_maps_dir / "historical_bundles" / f"{archived_sha}.js"
                write_bytes_checked(bundle_path, archived[0])
                history.update(bundle_artifact_path=str(bundle_path),
                               bundle_archive_timestamp=stamp, bundle_retrieval_url=bundle_retrieval,
                               archived_bundle_sha256=archived_sha,
                               current_bundle_match_verified=archived_sha == record.sha256 and isinstance(record.status, int) and 200 <= record.status < 300)
                return history, map_body
        if attempts:
            history["reason"] = self.stopped or next(
                (a["reason"] for a in attempts if a["reason"] not in {"ok", "empty_index", "missing_or_out_of_scope"}),
                attempts[-1]["reason"])
        return history, None


def parse_source_map(body: bytes) -> tuple[list[dict], int]:
    """Return source-map module rows while keeping malformed maps non-fatal."""
    try:
        document = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return [], 0
    if not isinstance(document, dict) or not isinstance(document.get("sources"), list):
        return [], 0
    sources = document["sources"]
    contents = document.get("sourcesContent")
    source_root = document.get("sourceRoot") if isinstance(document.get("sourceRoot"), str) else ""
    rows: list[dict] = []
    content_count = 0
    for index, source in enumerate(sources):
        source_name = str(source) if source is not None else ""
        content = contents[index] if isinstance(contents, list) and index < len(contents) else None
        has_content = isinstance(content, str)
        if has_content:
            content_count += 1
        rows.append({
            "source_index": index,
            "source": source_name,
            "source_root": source_root,
            "source_label": f"{source_root}{source_name}",
            "content": content if has_content else "",
            "has_content": has_content,
        })
    return rows, content_count


def build_source_map_packet(*, record: JsRecord, source_map_sha256: str, module: dict, sink_sites: list[dict], source_sites: list[dict], source_sites_truncated: bool, chunk_index: int, chunk_count: int, start: int, end: int, chunk: str) -> str:
    nearby_sites = [site for site in sink_sites if start <= site["start"] < end]
    nearby_sources = [site for site in source_sites if start <= site["start"] < end]
    lines = [
        f"# Source-Map Module Review Packet {chunk_index + 1}/{chunk_count}",
        "",
        f"- Bundle URL: {record.url}",
        "- Deterministic seed coverage: non-exhaustive starting points for agent review",
        "- Coverage limit: Zero hits do not mean the bundle or technology was fully searched",
        "- This census lists call sites; it does not map the surface, and running it again will "
        "not. Blind spots:",
        *(f"  - {spot}" for spot in XSS_CENSUS_BLIND_SPOTS),
        "- Run the ten deterministic steps alongside this census, and use their "
        "definition-of-done before recording any zero: skills/xss/references/deterministic-surface-pass.md",
        f"- Bundle SHA256: {record.sha256}",
        f"- Source map: {record.source_map}",
        f"- Source map SHA256: {source_map_sha256}",
        f"- Original module: {module['source_label'] or module['source_index']}",
        f"- Source-map module index: {module['source_index']}",
        f"- Named input sites truncated: {source_sites_truncated}",
        f"- Module byte range: {start}-{end}",
        f"- Page context: {record.page_context or 'unknown'}",
        "",
        "## Review Goals",
        "",
        "- Use this original source module to map routes, request builders, parameters, auth/storage behavior, and source-to-sink flows hidden by the bundled output.",
        "- Trace concrete values through functions, callers, callees, guards, and final request or DOM effects; source-map text is evidence, not a finding by itself.",
        "- Correlate leads to the bundle URL/SHA and page or proxy provenance before any live-validation handoff.",
        "",
    ]
    if nearby_sources:
        lines.extend(["## Named Input Review Sites", "",
                      "These are candidate inputs, not proven controllable values or source-to-sink flows."])
        lines.extend(f"- {site['name']} [{site['family']}] at char {site['start']}" for site in nearby_sources)
        lines.append("")
    if nearby_sites:
        lines.extend(["## Individual XSS Sink Review Sites", "",
                      "Character offsets refer to the complete embedded source module; these are static review seeds."])
        lines.extend(f"- {site['signature']} [{site['tier']}] at char {site['start']}" for site in nearby_sites)
        lines.append("")
    if nearby_sources and nearby_sites:
        chunk_join = join_source_sink_sites(
            nearby_sources, nearby_sites, source_truncated=source_sites_truncated)
        if chunk_join["pairs"]:
            lines.extend([
                "## Ranked Source-to-Sink Pairs In This Chunk", "",
                "Ranked by attacker reach of the input times consequence of the sink, "
                "NOT by hit count: frequency is anti-correlated with exploitability, "
                "so a frequency order puts library internals first.",
                f"Basis: {chunk_join['basis']}. A shared chunk or a small distance is a "
                "reason to read the code, not a proven edge. Read the highest-weight "
                "pairs first, then confirm at runtime.", "",
            ])
            lines.extend(top_pair_lines(chunk_join))
            lines.append("")
    lines.extend([
        "## Original Source Module",
        "",
        "```javascript",
        chunk,
        "```",
        "",
    ])
    if record.source_map_history:
        history = record.source_map_history
        lines[0:0] = ["# HISTORICAL archived source-map material", "",
                      "Archived bundle matches current bytes (SHA256 verified)." if history["current_bundle_match_verified"] else "Binding to current bundle bytes is not verified; do not treat this as current source.",
                      "Map-to-bundle association is a historical declaration, not a verified build binding.",
                      f"- Capture: {history['map_archive_timestamp']}",
                      f"- Retrieval: {history['map_retrieval_url']}",
                      f"- Archived bundle SHA256: {history['archived_bundle_sha256'] or 'unavailable (map-only recovery)'}", ""]
    return "\n".join(lines)


def write_source_map_modules(
    *,
    root: Path,
    source_maps_dir: Path,
    record: JsRecord,
    source_map_sha256: str,
    modules: list[dict],
    chunk_size: int,
    chunk_overlap: int,
    module_limit: int,
    max_packets: int,
    max_expanded_bytes: int,
    sink_max_hits: int = DEFAULT_SINK_MAX_HITS,
    sink_per_rule: int = DEFAULT_SINK_PER_RULE,
) -> tuple[list[dict], list[dict], dict]:
    """Persist module names and bounded embedded-source packets."""
    rows: list[dict] = []
    packets: list[dict] = []
    module_dir = source_maps_dir / source_map_sha256 / "modules"
    packet_dir = root / "source_map_packets" / record.sha256[:16] / source_map_sha256 / hashlib.sha256(record.url.encode("utf-8")).hexdigest()
    if record.source_map_history:
        packet_dir = packet_dir / "historical"
    packeted_modules = 0
    expanded_bytes = 0
    truncated_modules = 0
    for module in modules:
        row = {"bundle_url": record.url, "bundle_sha256": record.sha256, "source_map": record.source_map, "source_map_sha256": source_map_sha256, "source_index": module["source_index"], "source": module["source"], "source_root": module["source_root"], "source_label": module["source_label"], "has_content": module["has_content"], "module_path": "", "packet_paths": [], "packet_status": "no_content", "sink_sites": [], "sink_sites_truncated": False, "source_sites": [], "source_sites_truncated": False, "source_sink_join": join_source_sink_sites([], [])}
        row.update(historical=bool(record.source_map_history), source_map_history=record.source_map_history)
        if module["has_content"]:
            content = module["content"]
            content_bytes = len(content.encode("utf-8"))
            step = max(1, chunk_size - chunk_overlap)
            chunk_count = 1 if chunk_size <= 0 else 1 + (max(0, len(content) - chunk_size) + step - 1) // step
            allowed = packeted_modules < module_limit and len(packets) + chunk_count <= max_packets and expanded_bytes + content_bytes <= max_expanded_bytes
            if allowed:
                chunks = chunk_text(content, chunk_size, chunk_overlap)
                preflight_artifact_paths(module_dir)
                module_dir.mkdir(parents=True, exist_ok=True)
                module_path = module_dir / f"{module['source_index']:05d}.js"
                write_text_atomic(module_path, module["content"])
                row["module_path"] = str(module_path)
                row["packet_status"] = "packetized"
                module_site_scan = scan_sink_sites(
                    module["content"], max_hits=sink_max_hits, per_rule=sink_per_rule,
                    region_size=chunk_size)
                row["sink_sites"] = module_site_scan["hits"]
                row["sink_sites_truncated"] = module_site_scan["truncated"]
                module_source_scan = scan_source_sites(module["content"])
                row["source_sites"] = module_source_scan["hits"]
                row["source_sites_truncated"] = module_source_scan["truncated"]
                row["source_sink_join"] = join_source_sink_sites(
                    module_source_scan["hits"], module_site_scan["hits"],
                    source_truncated=module_source_scan["truncated"],
                    sink_truncated=module_site_scan["truncated"])
                preflight_artifact_paths(packet_dir)
                packet_dir.mkdir(parents=True, exist_ok=True)
                for chunk_index, (start, end, chunk) in enumerate(chunks):
                    packet_path = packet_dir / f"{module['source_index']:05d}-{chunk_index + 1:03d}.md"
                    write_text_atomic(packet_path, build_source_map_packet(record=record, source_map_sha256=source_map_sha256, module=module, sink_sites=row["sink_sites"], source_sites=row["source_sites"], source_sites_truncated=row["source_sites_truncated"], chunk_index=chunk_index, chunk_count=len(chunks), start=start, end=end, chunk=chunk))
                    row["packet_paths"].append(str(packet_path))
                    packets.append({"url": record.url, "sha256": record.sha256, "artifact_kind": "source_map_module", "source_map_sha256": source_map_sha256, "source_index": module["source_index"], "source_label": module["source_label"], "chunk_index": chunk_index, "chunk_count": len(chunks), "chunk_path": str(module_path), "packet_path": str(packet_path), "byte_start": start, "byte_end": end})
                packeted_modules += 1
                expanded_bytes += content_bytes
            else:
                row["packet_status"] = "truncated_by_budget"
                truncated_modules += 1
        rows.append(row)
    return rows, packets, {"module_limit": module_limit, "packet_limit": max_packets, "expanded_byte_limit": max_expanded_bytes, "expanded_bytes": expanded_bytes, "truncated_modules": truncated_modules}


def chunk_text(text: str, size: int, overlap: int) -> list[tuple[int, int, str]]:
    if size <= 0 or len(text) <= size:
        return [(0, len(text), text)]
    chunks: list[tuple[int, int, str]] = []
    start = 0
    while start < len(text):
        end = min(len(text), start + size)
        chunks.append((start, end, text[start:end]))
        if end >= len(text):
            break
        start = max(end - overlap, start + 1)
    return chunks


# An open descriptor remains attached to its original filesystem after unmount.
# Recheck periodically to stop long streams, not for every descriptor write.
JSONL_PREFLIGHT_INTERVAL = 256


def write_jsonl(path: Path, rows: Iterable[dict]) -> None:
    # Stream into a sibling file; readers must never see a partial projection.
    preflight_artifact_paths(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    try:
        preflight_artifact_paths(temporary, path)
        with temporary.open("x", encoding="utf-8") as handle:
            for index, row in enumerate(rows, 1):
                line = json.dumps(row, sort_keys=True) + "\n"
                check_output_space(temporary, len(line.encode("utf-8")))
                if index % JSONL_PREFLIGHT_INTERVAL == 0:
                    preflight_artifact_paths(temporary)
                handle.write(line)
            preflight_artifact_paths(temporary)
            handle.flush()
            os.fsync(handle.fileno())
        preflight_artifact_paths(temporary, path)
        temporary.replace(path)
    finally:
        preflight_artifact_paths(temporary)
        temporary.unlink(missing_ok=True)


def write_text_atomic(path: Path, text: str) -> None:
    """Publish one complete text artifact for concurrent readers."""
    preflight_artifact_paths(path)
    if isinstance(text, str):
        check_output_space(path, len(text.encode("utf-8")))
    preflight_artifact_paths(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        for _ in range(100):
            temporary_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
            try:
                preflight_artifact_paths(temporary_path, path)
                handle = temporary_path.open("x", encoding="utf-8")
            except FileExistsError:
                continue
            break
        else:
            raise FileExistsError(f"could not allocate temporary file for {path}")

        with handle:
            created_mode = os.fstat(handle.fileno()).st_mode & 0o777
            preflight_artifact_paths(temporary_path)
            os.fchmod(handle.fileno(), created_mode & 0o644)
            preflight_artifact_paths(temporary_path)
            handle.write(text)
            preflight_artifact_paths(temporary_path)
            handle.flush()
            os.fsync(handle.fileno())
        preflight_artifact_paths(temporary_path, path)
        temporary_path.replace(path)
    finally:
        if temporary_path is not None:
            if temporary_path.exists():
                preflight_artifact_paths(temporary_path)
                temporary_path.unlink()


def append_jsonl(path: Path, rows: Iterable[dict]) -> None:
    preflight_artifact_paths(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.stat().st_size:
        preflight_artifact_paths(path)
        with path.open("rb+") as repair:
            repair.seek(-1, os.SEEK_END)
            if repair.read(1) != b"\n":
                # A crash may leave half a JSON row. Replay it from the last
                # committed URL rather than joining two rows into invalid JSON.
                position = repair.tell() - 1
                while position >= 0:
                    repair.seek(position)
                    if repair.read(1) == b"\n":
                        break
                    position -= 1
                preflight_artifact_paths(path)
                repair.truncate(position + 1)
    preflight_artifact_paths(path)
    with path.open("a", encoding="utf-8") as handle:
        for index, row in enumerate(rows, 1):
            line = json.dumps(row, sort_keys=True) + "\n"
            check_output_space(path, len(line.encode("utf-8")))
            if index % JSONL_PREFLIGHT_INTERVAL == 0:
                preflight_artifact_paths(path)
            handle.write(line)
        preflight_artifact_paths(path)
        handle.flush()


def metadata_identity(row: dict) -> tuple[str, ...]:
    return tuple(str(row.get(key) or "") for key in ("url", "sha256", "source_map_status", "source_map_packet_count"))


def published_metadata_rows(path: Path, run_id: str) -> set[tuple[str, ...]]:
    # An append may have succeeded before a checkpoint crash. The sink is
    # authoritative; the checkpoint's published_urls hint is not transactional.
    return {metadata_identity(row) for row in iter_jsonl(path)
            if row.get("run_id") == run_id} if path.exists() else set()


def provenance_identity(row: dict) -> tuple[str, ...]:
    """Match the durable SQLite uniqueness contract per provenance hint."""
    return tuple(str(row.get(key) or "") for key in
                 ("js_url", "sha256", "run_id", "source", "page_url", "proxy_request_id", "timestamp"))


def published_provenance_rows(path: Path, run_id: str) -> set[tuple[str, ...]]:
    return {provenance_identity(row) for row in iter_jsonl(path)
            if row.get("run_id") == run_id} if path.exists() else set()


# A supplied JS list can contain extensionless scripts. Non-JS suffixes need
# browser script provenance and a successful JS response; page script[src]
# references are direct script evidence regardless of suffix.
JS_URL_SUFFIXES = {"", ".js", ".mjs", ".cjs"}
JS_CONTENT_TYPES = {
    "application/javascript", "text/javascript", "application/x-javascript",
    "text/x-javascript", "application/ecmascript", "text/ecmascript",
}


def is_js_content_type(value: object) -> bool:
    return str(value or "").split(";", 1)[0].strip().lower() in JS_CONTENT_TYPES


def scoped_execution_document(hints: list[dict], scope_hosts: list[str]) -> str:
    """The in-scope document a browser row shows executing this script, or "".

    A script loaded inside an off-scope frame runs on that frame's origin, so the
    frame URL, when recorded, decides the executing document. Each row must pass
    the browser-provenance checks on its own.
    """
    if not scope_hosts:
        return ""
    for hint in hints:
        document = normalize_url(str(hint.get("frame_url") or hint.get("document_url") or hint.get("page_url") or ""))
        if document and in_scope_url(document, scope_hosts) and has_browser_script_provenance([hint]):
            return document
    return ""


def has_browser_script_provenance(hints: list[dict]) -> bool:
    return any(
        str(hint.get("initiator") or "").lower() in {"script", "parser"}
        and bool(hint.get("proxy_request_id") or hint.get("request_id"))
        and bool(normalize_url(str(hint.get("page_url") or hint.get("document_url") or "")))
        and str(hint.get("method") or "GET").upper() == "GET"
        and (status := hint_int(hint.get("status"))) is not None
        and 200 <= status < 300
        and is_js_content_type(hint.get("content_type"))
        for hint in hints
    )


def iter_jsonl(path: Path) -> Iterator[dict]:
    """Stream JSONL rows without holding the whole file in memory.

    The shared JS library metadata file grows without bound across runs, so any
    caller that only needs to traverse it once must use this instead of
    ``read_jsonl``; loading a multi-gigabyte file at once gets the process
    OOM-killed with no traceback.
    """
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                yield row


def read_jsonl(path: Path) -> list[dict]:
    """Materialise JSONL rows. Prefer :func:`iter_jsonl` for large files."""
    return list(iter_jsonl(path))


def load_ledger(path: Path) -> dict:
    if not path.exists():
        return {"schema_version": 1, "urls": {}, "files": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        data = exc
    if not isinstance(data, dict):
        # Starting over here would save an empty ledger on top of every earlier download.
        raise SystemExit(f"cannot read the download ledger {path} ({data if isinstance(data, Exception) else 'not an object'}); "
                         "restore it, or move it away to start a new one")
    data.setdefault("schema_version", 1)
    data.setdefault("urls", {})
    data.setdefault("files", {})
    return data


def save_ledger(path: Path, ledger: dict) -> None:
    preflight_artifact_paths(path, path.with_suffix(path.suffix + ".tmp"))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    text = json.dumps(ledger, indent=2, sort_keys=True) + "\n"
    check_output_space(tmp, len(text.encode("utf-8")))
    preflight_artifact_paths(tmp, path)
    tmp.write_text(text, encoding="utf-8")
    preflight_artifact_paths(tmp, path)
    tmp.replace(path)


def _line_column(newlines: list[int], offset: int) -> tuple[int, int]:
    """1-based line/column for a character offset; minified bundles still need a position."""
    line = bisect.bisect_left(newlines, offset) + 1
    line_start = newlines[line - 2] + 1 if line > 1 else 0
    return line, offset - line_start + 1


def _artifact_newlines(path_text: str) -> list[int] | None:
    if not path_text:
        return None
    path = Path(path_text)
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    return [match.start() for match in re.finditer("\n", text)]


def build_evidence_ledger_rows(
    *,
    program: str,
    run_id: str,
    records: Iterable[JsRecord],
    source_map_module_rows: Iterable[dict],
) -> list[dict]:
    """Flatten source/sink site scans into build-keyed, offset-indexed ledger rows.

    ``offset`` and ``end`` are character offsets in the artifact named by
    ``artifact_path`` (bundle text for ``offset_basis=bundle``; module text for
    ``offset_basis=source_map_module``).  Lines and columns are 1-based.
    """
    rows: list[dict] = []
    record_list = list(records)
    record_by_url = {record.url: record for record in record_list}

    def append_sites(
        *,
        base: dict,
        newlines: list[int] | None,
        sites: Iterable[dict],
        site_kind: str,
    ) -> None:
        for site in sites:
            start = site.get("start")
            end = site.get("end")
            if not isinstance(start, int):
                continue
            line = column = None
            if newlines is not None:
                line, column = _line_column(newlines, start)
            rows.append({
                **base,
                "kind": site_kind,
                "name": site.get("name") or site.get("signature", ""),
                "signature": site.get("signature", ""),
                "family": site.get("family", ""),
                "tier": site.get("tier", ""),
                "offset": start,
                "end": end if isinstance(end, int) else None,
                "line": line,
                "column": column,
            })

    for record in record_list:
        newlines = _artifact_newlines(record.artifact_path)
        base = {
            "program": program,
            "run_id": run_id,
            "artifact_kind": "inline_script" if "#inline-script-" in record.url else "script",
            "offset_basis": "bundle",
            "url": record.url,
            "artifact_path": record.artifact_path,
            "sha256": record.sha256,
            "bundle_sha256": record.sha256,
            "page_context": record.page_context,
            "source": record.source,
        }
        append_sites(base=base, newlines=newlines,
                     sites=record.source_sites, site_kind="source_site")
        append_sites(base=base, newlines=newlines,
                     sites=record.sink_sites, site_kind="sink_site")

    for module in source_map_module_rows:
        sites_source = module.get("source_sites") or []
        sites_sink = module.get("sink_sites") or []
        if not sites_source and not sites_sink:
            continue
        newlines = _artifact_newlines(str(module.get("module_path") or ""))
        record = record_by_url.get(str(module.get("bundle_url") or ""))
        base = {
            "program": program,
            "run_id": run_id,
            "artifact_kind": "source_map_module",
            "offset_basis": "source_map_module",
            "url": module.get("bundle_url", ""),
            "artifact_path": module.get("module_path", ""),
            "sha256": module.get("bundle_sha256", ""),
            "bundle_sha256": module.get("bundle_sha256", ""),
            "source_map_sha256": module.get("source_map_sha256", ""),
            "source_index": module.get("source_index"),
            "source_label": module.get("source_label", ""),
            "module_source": module.get("source", ""),
            "historical": bool(module.get("historical")),
            "page_context": record.page_context if record else "",
            "source": record.source if record else "",
        }
        append_sites(base=base, newlines=newlines,
                     sites=sites_source, site_kind="source_site")
        append_sites(base=base, newlines=newlines,
                     sites=sites_sink, site_kind="sink_site")
    return rows


def summarize_diff(diff_rows: list[dict], unchanged_keys: set[str]) -> dict:
    counts = Counter((row.get("artifact_kind", ""), row.get("kind", "")) for row in diff_rows)
    unchanged = Counter(key.split(":", 1)[0] for key in unchanged_keys)
    artifact_kinds = sorted({kind for kind, _ in counts} | set(unchanged))
    return {
        "new": sum(count for (_kind, state), count in counts.items() if state == "new"),
        "changed": sum(count for (_kind, state), count in counts.items() if state == "changed"),
        "unchanged": len(unchanged_keys),
        "by_artifact_kind": {
            kind: {
                "new": counts.get((kind, "new"), 0),
                "changed": counts.get((kind, "changed"), 0),
                "unchanged": unchanged.get(kind, 0),
            }
            for kind in artifact_kinds
        },
    }


def write_external_integration_index(index_root: Path, rows: list[ExternalIntegration]) -> dict[str, str]:
    """Append scoped-run external URL evidence to the program integration index."""
    if not rows:
        return {}
    raw_path = index_root / "external_urls.jsonl"
    raw_rows: list[dict] = []
    if raw_path.exists():
        for line in raw_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                raw_rows.append(row)
    raw_rows.extend(asdict(row) for row in rows)
    deduped_reversed: list[dict] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for row in reversed(raw_rows):
        key = (
            str(row.get("external_url") or ""),
            str(row.get("found_in_sha256") or ""),
            str(row.get("run_id") or ""),
        )
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped_reversed.append(row)
    deduped_rows = list(reversed(deduped_reversed))
    write_jsonl(raw_path, deduped_rows)

    by_host: dict[str, dict] = {}
    for row in deduped_rows:
        host = row.get("host")
        if not host:
            continue
        entry = by_host.setdefault(host, {
            "host": host,
            "classifications": [],
            "first_seen": row.get("first_seen"),
            "last_seen": row.get("last_seen"),
            "examples": [],
        })
        classification = row.get("classification")
        if classification and classification not in entry["classifications"]:
            entry["classifications"].append(classification)
        if row.get("last_seen") and str(row["last_seen"]) > str(entry.get("last_seen") or ""):
            entry["last_seen"] = row["last_seen"]
        if row.get("first_seen") and str(row["first_seen"]) < str(entry.get("first_seen") or row["first_seen"]):
            entry["first_seen"] = row["first_seen"]
        if len(entry["examples"]) < 8:
            entry["examples"].append({
                "external_url": row.get("external_url"),
                "found_in_js_url": row.get("found_in_js_url"),
                "run_id": row.get("run_id"),
                "classification": classification,
                "action_policy": row.get("action_policy"),
                "evidence_path": row.get("evidence_path"),
            })

    host_index_path = index_root / "external_hosts.json"
    write_text_atomic(host_index_path,
        json.dumps({
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "hosts": sorted(by_host.values(), key=lambda item: item["host"]),
        }, indent=2, sort_keys=True) + "\n")
    return {
        "external_urls": str(raw_path),
        "external_hosts": str(host_index_path),
    }


def load_provenance_hints(path: Path | None) -> dict[str, list[dict]]:
    if not path:
        return {}
    hints: dict[str, list[dict]] = {}
    for row in read_jsonl(path):
        raw_url = str(row.get("js_url") or row.get("url") or "")
        normalized = normalize_url(raw_url)
        if not normalized:
            continue
        fragment = urllib.parse.urlparse(raw_url).fragment
        if re.fullmatch(r"inline-script-\d+", fragment):
            normalized += f"#{fragment}"
        hints.setdefault(normalized, []).append(row)
    return hints


def merge_related_requests(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    if isinstance(value, str) and value:
        return [value]
    return []


def hint_int(value: object, fallback: int | None = None) -> int | None:
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return fallback


def build_provenance_rows(
    *,
    record: JsRecord,
    run_id: str,
    source: str,
    page_url: str,
    target_host: str,
    hints: list[dict],
    observed_at: str = "",
) -> list[JsProvenance]:
    now = observed_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    if not hints:
        return [JsProvenance(
            js_url=record.url,
            sha256=record.sha256,
            run_id=run_id,
            source=source,
            page_url=page_url,
            document_url=page_url,
            page_context=record.page_context,
            status=record.status,
            content_type=record.content_type,
            timestamp=now,
        )]

    rows: list[JsProvenance] = []
    for hint in hints:
        hint_page = str(hint.get("page_url") or hint.get("document_url") or page_url or "")
        rows.append(JsProvenance(
            js_url=record.url,
            sha256=record.sha256,
            run_id=run_id,
            source=str(hint.get("source") or source),
            page_url=hint_page,
            document_url=str(hint.get("document_url") or hint_page),
            page_context=str(hint.get("page_context") or record.page_context),
            proxy_request_id=str(hint.get("proxy_request_id") or hint.get("request_id") or ""),
            initiator=str(hint.get("initiator") or ""),
            referrer=str(hint.get("referrer") or ""),
            frame_url=str(hint.get("frame_url") or ""),
            method=str(hint.get("method") or ""),
            status=hint_int(hint.get("status"), record.status),
            content_type=str(hint.get("content_type") or record.content_type),
            timestamp=str(hint.get("timestamp") or now),
            related_requests=merge_related_requests(hint.get("related_requests")),
        ))
    return rows


def summarize_provenance(rows: list[dict]) -> dict:
    page_urls = dedupe(str(row.get("page_url") or "") for row in rows if row.get("page_url"))
    document_urls = dedupe(str(row.get("document_url") or "") for row in rows if row.get("document_url"))
    page_contexts = dedupe(str(row.get("page_context") or "") for row in rows if row.get("page_context"))
    sources = dedupe(str(row.get("source") or "") for row in rows if row.get("source"))
    proxy_request_ids = dedupe(str(row.get("proxy_request_id") or "") for row in rows if row.get("proxy_request_id"))
    related_requests: list[str] = []
    for row in rows:
        related_requests.extend(str(item) for item in row.get("related_requests") or [] if str(item))
    # Provenance is evidence: every deduplicated pointer is kept so a later
    # agent can trace any row back to the request that produced it.
    return {
        "row_count": len(rows),
        "page_urls": page_urls,
        "document_urls": document_urls,
        "page_contexts": page_contexts,
        "sources": sources,
        "proxy_request_ids": proxy_request_ids,
        "related_requests": dedupe(related_requests),
    }


def build_metadata_row(
    *,
    record: JsRecord,
    run_id: str,
    target_host: str | None,
    packet_rows: list[dict],
    provenance_rows: list[dict],
    library_root: Path,
    generated_at: str,
) -> dict:
    chunk_paths = [str(row.get("chunk_path") or "") for row in packet_rows if row.get("chunk_path")]
    packet_paths = [str(row.get("packet_path") or "") for row in packet_rows if row.get("packet_path")]
    chunk_set_keys = dedupe(str(row.get("chunk_set_key") or "") for row in packet_rows if row.get("chunk_set_key"))
    row = asdict(record)
    row.update({
        "metadata_schema_version": 2,
        "run_id": run_id,
        "generated_at": generated_at,
        "target_host": target_host or "",
        "signal_counts": {
            "endpoints": len(record.endpoints),
            "in_scope_endpoints": len(record.in_scope_endpoints),
            "external_endpoints": len(record.external_endpoints),
            "params": len(record.params),
            "imports": len(record.imports),
            "secret_hints": len(record.secret_hints),
            "sources": len(record.sources),
            "sinks": len(record.sinks),
            "sink_sites": len(record.sink_sites),
            "source_sites": len(record.source_sites),
            "flow_hints": len(record.flow_hints),
            "interesting_keys": len(record.interesting_keys),
            "graphql_operations": len(record.graphql_operations),
            "route_hints": len(record.route_hints),
            "hidden_state_hints": len(record.hidden_state_hints),
        },
        "chunk_set_keys": chunk_set_keys,
        "chunk_paths": chunk_paths,
        "packet_paths": packet_paths,
        "provenance": summarize_provenance(provenance_rows),
        "artifact_links": {
            "download": record.artifact_path,
            "source_map": record.source_map_artifact_path,
            "library_root": str(library_root),
            "library_metadata": str(library_root / "metadata.jsonl"),
            "library_provenance": str(library_root / "provenance.jsonl"),
            "js_info_db": str(library_root / "js_info.sqlite"),
            "chunks": chunk_paths,
            "packets": packet_paths,
        },
    })
    return row


def write_provenance_table(path: Path, rows: Iterable[dict]) -> None:
    preflight_artifact_paths(path, *(Path(str(path) + suffix) for suffix in ("-journal", "-wal", "-shm")))
    path.parent.mkdir(parents=True, exist_ok=True)
    preflight_artifact_paths(path, *(Path(str(path) + suffix) for suffix in ("-journal", "-wal", "-shm")))
    with sqlite3.connect(path, timeout=js_adopt.WAIT) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS js_provenance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                js_url TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                run_id TEXT NOT NULL,
                source TEXT,
                page_url TEXT,
                document_url TEXT,
                page_context TEXT,
                proxy_request_id TEXT,
                initiator TEXT,
                referrer TEXT,
                frame_url TEXT,
                method TEXT,
                status INTEGER,
                content_type TEXT,
                timestamp TEXT,
                related_requests_json TEXT,
                UNIQUE(js_url, sha256, run_id, source, page_url, proxy_request_id, timestamp)
            )
        """)
        db.executemany(
            """
            INSERT OR IGNORE INTO js_provenance (
                js_url, sha256, run_id, source, page_url, document_url,
                page_context, proxy_request_id, initiator, referrer, frame_url,
                method, status, content_type, timestamp, related_requests_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    str(row.get("js_url") or ""),
                    str(row.get("sha256") or ""),
                    str(row.get("run_id") or ""),
                    str(row.get("source") or ""),
                    str(row.get("page_url") or ""),
                    str(row.get("document_url") or ""),
                    str(row.get("page_context") or ""),
                    str(row.get("proxy_request_id") or ""),
                    str(row.get("initiator") or ""),
                    str(row.get("referrer") or ""),
                    str(row.get("frame_url") or ""),
                    str(row.get("method") or ""),
                    row.get("status") if isinstance(row.get("status"), int) else None,
                    str(row.get("content_type") or ""),
                    str(row.get("timestamp") or ""),
                    json.dumps(row.get("related_requests") or []),
                )
                for row in rows
            ],
        )
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_provenance_js_url ON js_provenance(js_url)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_provenance_sha256 ON js_provenance(sha256)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_provenance_page_url ON js_provenance(page_url)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_provenance_source ON js_provenance(source)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_provenance_context ON js_provenance(page_context)")
        db.commit()


def _latest_fetch_time(first: object, second: object) -> str | None:
    """Compare timezone-aware fetch instants without guessing legacy times."""
    def parse(value: object) -> datetime | None:
        if not isinstance(value, str):
            return None
        try:
            result = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return result if result.tzinfo is not None and result.utcoffset() is not None else None
        except (ValueError, OverflowError):
            return None
    first_date, second_date = parse(first), parse(second)
    if second_date is None:
        return first if first_date is not None else None
    if first_date is None or second_date > first_date:
        return second
    return first


def write_metadata_db(path: Path, metadata_rows: Iterable[dict], packet_rows: list[dict]) -> None:
    preflight_artifact_paths(path, *(Path(str(path) + suffix) for suffix in ("-journal", "-wal", "-shm")))
    path.parent.mkdir(parents=True, exist_ok=True)
    preflight_artifact_paths(path, *(Path(str(path) + suffix) for suffix in ("-journal", "-wal", "-shm")))
    with sqlite3.connect(path, timeout=js_adopt.WAIT) as db:
        # SQLite DDL is otherwise autocommitted before the first DML statement.
        db.execute("BEGIN")
        db.create_function("latest_fetch_time", 2, _latest_fetch_time)
        db.execute("""
            CREATE TABLE IF NOT EXISTS js_files (
                sha256 TEXT PRIMARY KEY,
                artifact_path TEXT NOT NULL,
                byte_count INTEGER NOT NULL,
                content_type TEXT,
                first_seen TEXT,
                last_seen TEXT,
                last_fetched_at TEXT,
                latest_run_id TEXT,
                target_host TEXT,
                source_map TEXT,
                chunk_count INTEGER,
                signal_counts_json TEXT,
                metadata_json TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS js_url_aliases (
                js_url TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                first_seen TEXT,
                last_seen TEXT,
                last_fetched_at TEXT,
                latest_run_id TEXT,
                status INTEGER,
                content_type TEXT,
                source TEXT,
                page_context TEXT,
                PRIMARY KEY (js_url, sha256)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS js_artifacts (
                sha256 TEXT NOT NULL,
                artifact_type TEXT NOT NULL,
                artifact_path TEXT NOT NULL,
                run_id TEXT,
                chunk_set_key TEXT,
                chunk_index INTEGER,
                PRIMARY KEY (sha256, artifact_type, artifact_path)
            )
        """)
        # Existing last_seen values can be ambiguous; rebuild from metadata.
        for table in ("js_files", "js_url_aliases"):
            if "last_fetched_at" not in {row[1] for row in db.execute(f"PRAGMA table_info({table})")}:
                db.execute(f"ALTER TABLE {table} ADD COLUMN last_fetched_at TEXT")
                db.execute(f"UPDATE {table} SET first_seen = NULL, last_seen = NULL")
        js_files_sql = """
            INSERT INTO js_files (
                sha256, artifact_path, byte_count, content_type, first_seen,
                last_seen, last_fetched_at, latest_run_id, target_host, source_map, chunk_count,
                signal_counts_json, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sha256) DO UPDATE SET
                artifact_path = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_files.last_seen, '') THEN excluded.artifact_path ELSE js_files.artifact_path END,
                byte_count = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_files.last_seen, '') THEN excluded.byte_count ELSE js_files.byte_count END,
                content_type = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_files.last_seen, '') THEN excluded.content_type ELSE js_files.content_type END,
                first_seen = CASE WHEN COALESCE(js_files.first_seen, '') = '' THEN excluded.first_seen WHEN COALESCE(excluded.first_seen, '') = '' THEN js_files.first_seen ELSE min(js_files.first_seen, excluded.first_seen) END,
                last_seen = NULLIF(max(COALESCE(js_files.last_seen, ''), COALESCE(excluded.last_seen, '')), ''),
                last_fetched_at = latest_fetch_time(js_files.last_fetched_at, excluded.last_fetched_at),
                latest_run_id = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_files.last_seen, '') THEN excluded.latest_run_id ELSE js_files.latest_run_id END,
                target_host = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_files.last_seen, '') THEN excluded.target_host ELSE js_files.target_host END,
                source_map = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_files.last_seen, '') THEN excluded.source_map ELSE js_files.source_map END,
                chunk_count = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_files.last_seen, '') THEN excluded.chunk_count ELSE js_files.chunk_count END,
                signal_counts_json = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_files.last_seen, '') THEN excluded.signal_counts_json ELSE js_files.signal_counts_json END,
                metadata_json = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_files.last_seen, '') THEN excluded.metadata_json ELSE js_files.metadata_json END
        """
        alias_sql = """
            INSERT INTO js_url_aliases (
                js_url, sha256, first_seen, last_seen, last_fetched_at, latest_run_id,
                status, content_type, source, page_context
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(js_url, sha256) DO UPDATE SET
                first_seen = CASE WHEN COALESCE(js_url_aliases.first_seen, '') = '' THEN excluded.first_seen WHEN COALESCE(excluded.first_seen, '') = '' THEN js_url_aliases.first_seen ELSE min(js_url_aliases.first_seen, excluded.first_seen) END,
                last_seen = NULLIF(max(COALESCE(js_url_aliases.last_seen, ''), COALESCE(excluded.last_seen, '')), ''),
                last_fetched_at = latest_fetch_time(js_url_aliases.last_fetched_at, excluded.last_fetched_at),
                latest_run_id = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_url_aliases.last_seen, '') THEN excluded.latest_run_id ELSE js_url_aliases.latest_run_id END,
                status = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_url_aliases.last_seen, '') THEN excluded.status ELSE js_url_aliases.status END,
                content_type = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_url_aliases.last_seen, '') THEN excluded.content_type ELSE js_url_aliases.content_type END,
                source = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_url_aliases.last_seen, '') THEN excluded.source ELSE js_url_aliases.source END,
                page_context = CASE WHEN COALESCE(excluded.last_seen, '') >= COALESCE(js_url_aliases.last_seen, '') THEN excluded.page_context ELSE js_url_aliases.page_context END
        """
        artifact_sql = """
            INSERT OR IGNORE INTO js_artifacts (
                sha256, artifact_type, artifact_path, run_id, chunk_set_key, chunk_index
            ) VALUES (?, ?, ?, ?, ?, ?)
        """
        def keep_existing(sql: str) -> str:
            return re.sub(r"\) DO UPDATE SET.*", ") DO NOTHING", sql, flags=re.S)

        # Single streaming pass: metadata_rows may be a generator over a very
        # large library metadata.jsonl, so it must not be materialised or
        # traversed more than once.
        for row in metadata_rows:
            if not row.get("sha256"):
                # Unavailable-current/archive-only metadata has no live file or alias.
                continue
            fetched_at = _latest_fetch_time(None, row.get("last_fetched_at"))
            # Adopting a script we already analyzed adds its old paths; it never replaces what the analysis found.
            adopted = row.get("origin") == "adopted"
            db.execute(keep_existing(js_files_sql) if adopted else js_files_sql, (
                str(row.get("sha256") or ""),
                str(row.get("artifact_path") or ""),
                int(row.get("byte_count") or 0),
                str(row.get("content_type") or ""),
                str(row.get("generated_at") or ""),
                str(row.get("generated_at") or ""),
                fetched_at,
                str(row.get("run_id") or ""),
                str(row.get("target_host") or ""),
                str(row.get("source_map") or ""),
                int(row.get("chunk_count") or 0),
                json.dumps(row.get("signal_counts") or {}, sort_keys=True),
                json.dumps(row, sort_keys=True),
            ))
            alias = (
                str(row.get("url") or ""),
                str(row.get("sha256") or ""),
                str(row.get("generated_at") or ""),
                str(row.get("generated_at") or ""),
                fetched_at,
                str(row.get("run_id") or ""),
                row.get("status") if isinstance(row.get("status"), int) else None,
                str(row.get("content_type") or ""),
                str(row.get("source") or ""),
                str(row.get("page_context") or ""),
            )
            if not adopted:
                db.execute(alias_sql, alias)
            elif alias[0]:      # an adopted script may have no known address, and an empty one isn't an address
                db.execute(keep_existing(alias_sql), alias)
            sha = str(row.get("sha256") or "")
            run_id = str(row.get("run_id") or "")
            row_artifacts: list[tuple] = []
            if row.get("artifact_path"):
                row_artifacts.append((sha, "download", str(row["artifact_path"]), run_id, "", None))
            if row.get("source_map_artifact_path"):
                row_artifacts.append((sha, "source_map", str(row["source_map_artifact_path"]), run_id, "", None))
            for packet_path in row.get("packet_paths") or []:
                row_artifacts.append((sha, "packet", str(packet_path), run_id, "", None))
            for chunk_path in row.get("chunk_paths") or []:
                row_artifacts.append((sha, "chunk", str(chunk_path), run_id, "", None))
            if row_artifacts:
                db.executemany(artifact_sql, [r for r in row_artifacts if r[0] and r[2]])
        packet_artifacts: list[tuple] = []
        for packet in packet_rows:
            sha = str(packet.get("sha256") or "")
            packet_artifacts.append((
                sha,
                "packet",
                str(packet.get("packet_path") or ""),
                "",
                str(packet.get("chunk_set_key") or ""),
                packet.get("chunk_index") if isinstance(packet.get("chunk_index"), int) else None,
            ))
            packet_artifacts.append((
                sha,
                "chunk",
                str(packet.get("chunk_path") or ""),
                "",
                str(packet.get("chunk_set_key") or ""),
                packet.get("chunk_index") if isinstance(packet.get("chunk_index"), int) else None,
            ))
        if packet_artifacts:
            db.executemany(artifact_sql, [r for r in packet_artifacts if r[0] and r[2]])
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_files_run ON js_files(latest_run_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_alias_sha ON js_url_aliases(sha256)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_alias_url ON js_url_aliases(js_url)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_artifacts_sha ON js_artifacts(sha256)")
        db.commit()


def normalize_observation_row(row: dict) -> dict:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    normalized = dict(row)
    normalized.setdefault("created_at", now)
    normalized.setdefault("updated_at", normalized["created_at"])
    normalized.setdefault("status", "observed")
    normalized.setdefault("confidence", "")
    normalized.setdefault("lens", "")
    normalized.setdefault("run_id", "")
    normalized.setdefault("agent_id", "")
    normalized.setdefault("sha256", "")
    normalized.setdefault("js_url", "")
    normalized.setdefault("packet_path", "")
    normalized.setdefault("title", "")
    normalized.setdefault("summary", "")
    normalized.setdefault("evidence", [])
    normalized.setdefault("next_action", "")
    normalized.setdefault("artifact_path", "")
    if not normalized.get("observation_id"):
        identity = json.dumps({
            "sha256": normalized.get("sha256"),
            "js_url": normalized.get("js_url"),
            "packet_path": normalized.get("packet_path"),
            "lens": normalized.get("lens"),
            "run_id": normalized.get("run_id"),
            "title": normalized.get("title"),
            "summary": normalized.get("summary"),
        }, sort_keys=True)
        normalized["observation_id"] = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    return normalized


def write_observations_table(path: Path, rows: Iterable[dict]) -> None:
    preflight_artifact_paths(path, *(Path(str(path) + suffix) for suffix in ("-journal", "-wal", "-shm")))
    path.parent.mkdir(parents=True, exist_ok=True)
    preflight_artifact_paths(path, *(Path(str(path) + suffix) for suffix in ("-journal", "-wal", "-shm")))
    with sqlite3.connect(path, timeout=js_adopt.WAIT) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS js_observations (
                observation_id TEXT PRIMARY KEY,
                sha256 TEXT,
                js_url TEXT,
                packet_path TEXT,
                lens TEXT,
                run_id TEXT,
                agent_id TEXT,
                title TEXT,
                summary TEXT,
                status TEXT,
                confidence TEXT,
                evidence_json TEXT,
                next_action TEXT,
                artifact_path TEXT,
                created_at TEXT,
                updated_at TEXT,
                observation_json TEXT NOT NULL
            )
        """)
        db.executemany(
            """
            INSERT INTO js_observations (
                observation_id, sha256, js_url, packet_path, lens, run_id,
                agent_id, title, summary, status, confidence, evidence_json,
                next_action, artifact_path, created_at, updated_at,
                observation_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(observation_id) DO UPDATE SET
                sha256 = excluded.sha256,
                js_url = excluded.js_url,
                packet_path = excluded.packet_path,
                lens = excluded.lens,
                run_id = excluded.run_id,
                agent_id = excluded.agent_id,
                title = excluded.title,
                summary = excluded.summary,
                status = excluded.status,
                confidence = excluded.confidence,
                evidence_json = excluded.evidence_json,
                next_action = excluded.next_action,
                artifact_path = excluded.artifact_path,
                updated_at = excluded.updated_at,
                observation_json = excluded.observation_json
            """,
            [
                (
                    str(row.get("observation_id") or ""),
                    str(row.get("sha256") or ""),
                    str(row.get("js_url") or ""),
                    str(row.get("packet_path") or ""),
                    str(row.get("lens") or ""),
                    str(row.get("run_id") or ""),
                    str(row.get("agent_id") or ""),
                    str(row.get("title") or ""),
                    str(row.get("summary") or ""),
                    str(row.get("status") or ""),
                    str(row.get("confidence") or ""),
                    json.dumps(row.get("evidence") or [], sort_keys=True),
                    str(row.get("next_action") or ""),
                    str(row.get("artifact_path") or ""),
                    str(row.get("created_at") or ""),
                    str(row.get("updated_at") or ""),
                    json.dumps(row, sort_keys=True),
                )
                for row in rows
            ],
        )
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_observations_sha ON js_observations(sha256)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_observations_url ON js_observations(js_url)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_observations_packet ON js_observations(packet_path)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_observations_lens ON js_observations(lens)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_js_observations_run ON js_observations(run_id)")
        db.commit()


def append_observations(*, observations_path: Path, db_path: Path, rows: list[dict]) -> list[dict]:
    normalized_rows = [normalize_observation_row(row) for row in rows]
    append_jsonl(observations_path, normalized_rows)
    write_observations_table(db_path, iter_jsonl(observations_path))
    return normalized_rows


def ledger_lookup_url(ledger: dict, url: str) -> str | None:
    entry = ledger.get("urls", {}).get(url)
    if isinstance(entry, dict):
        sha = entry.get("sha256")
        return sha if isinstance(sha, str) and sha else None
    if isinstance(entry, str):
        return entry
    return None


def cache_is_fresh(ledger: dict, url: str) -> bool:
    # Old last_seen values may have been advanced by cache replay, so only the
    # new fetch-only marker can establish freshness; legacy rows are unknown.
    entry = ledger.get("urls", {}).get(url)
    if not isinstance(entry, dict) or not isinstance(entry.get("status"), int) or not 200 <= entry["status"] < 300:
        return False
    try:
        fetched = datetime.fromisoformat(entry["last_fetched_at"].replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        return fetched.tzinfo is not None and now - timedelta(days=7) <= fetched <= now
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return False


def update_ledger_for_file(
    ledger: dict,
    *,
    url: str,
    sha256: str,
    artifact_path: Path,
    byte_count: int,
    status: int | None,
    content_type: str,
    chunk_set_key: str,
    chunk_count: int,
    chunk_manifest_path: Path,
    last_fetched_at: str | None,
    fetched: bool,
) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    urls = ledger.setdefault("urls", {})
    files = ledger.setdefault("files", {})
    urls[url] = {
        "sha256": sha256,
        "last_seen": last_fetched_at,
        "last_fetched_at": last_fetched_at,
        "status": status,
        "content_type": content_type,
    }
    file_entry = files.setdefault(sha256, {})
    first_seen = file_entry.get("first_seen") or now
    known_urls = file_entry.get("urls") if isinstance(file_entry.get("urls"), list) else []
    if url not in known_urls:
        known_urls.append(url)
    chunk_sets = file_entry.get("chunk_sets") if isinstance(file_entry.get("chunk_sets"), dict) else {}
    chunk_sets[chunk_set_key] = {
        "chunk_count": chunk_count,
        "manifest_path": str(chunk_manifest_path),
        "last_seen": now,
    }
    files[sha256] = {
        "first_seen": first_seen,
        "last_seen": last_fetched_at if fetched else file_entry.get("last_seen"),
        "artifact_path": str(artifact_path),
        "byte_count": byte_count,
        "urls": known_urls,
        "chunk_sets": chunk_sets,
    }


def load_body_from_ledger(
    ledger: dict,
    *,
    url: str,
    downloads_dir: Path,
) -> tuple[bytes, str, Path] | None:
    sha = ledger_lookup_url(ledger, url)
    if not sha:
        return None
    artifact_path = downloads_dir / f"{sha}.js"
    if not artifact_path.exists():
        file_entry = ledger.get("files", {}).get(sha, {})
        candidate = file_entry.get("artifact_path") if isinstance(file_entry, dict) else None
        if candidate:
            artifact_path = Path(candidate)
    if not artifact_path.exists():
        return None
    body = artifact_path.read_bytes()
    actual_sha = hashlib.sha256(body).hexdigest()
    if actual_sha != sha:
        return None
    return body, sha, artifact_path


def load_source_map_from_ledger(
    ledger: dict, *, url: str, source_maps_dir: Path, max_bytes: int,
) -> tuple[bytes | None, str, Path] | None:
    entry = ledger.get("source_maps", {}).get(url)
    if not isinstance(entry, dict):
        return None
    sha = entry.get("sha256")
    if not isinstance(sha, str) or not sha:
        return None
    artifact_path = source_maps_dir / f"{sha}.map"
    if not artifact_path.exists():
        return None
    with artifact_path.open("rb") as file:
        body = file.read(max_bytes + 1)
    if len(body) > max_bytes:
        return None, sha, artifact_path  # Present but oversized: do not parse or refetch.
    status = entry.get("status")
    if (hashlib.sha256(body).hexdigest() != sha or not isinstance(status, int)
            or not 200 <= status < 300 or not is_source_map_body(body)):
        return None
    return body, sha, artifact_path


def update_ledger_source_map(
    ledger: dict,
    *,
    url: str,
    sha256: str,
    artifact_path: Path,
    byte_count: int,
    status: int | None,
    content_type: str,
    bundle_sha256: str,
) -> None:
    source_maps = ledger.setdefault("source_maps", {})
    source_maps[url] = {
        "sha256": sha256,
        "bundle_sha256": bundle_sha256,
        "artifact_path": str(artifact_path),
        "byte_count": byte_count,
        "status": status,
        "content_type": content_type,
        "last_seen": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }


def _artifact_matches_sha(path: Path, sha: str) -> bool:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest() == sha


def cached_artifact_from_ledger(
    ledger: dict,
    *,
    url: str,
    downloads_dir: Path,
) -> tuple[str, Path] | None:
    sha = ledger_lookup_url(ledger, url)
    if not sha:
        return None
    artifact_path = downloads_dir / f"{sha}.js"
    if not artifact_path.exists():
        file_entry = ledger.get("files", {}).get(sha, {})
        candidate = file_entry.get("artifact_path") if isinstance(file_entry, dict) else None
        if candidate:
            artifact_path = Path(candidate)
    if not artifact_path.exists():
        return None
    if not _artifact_matches_sha(artifact_path, sha):
        return None
    return sha, artifact_path


def write_chunk_set(
    *,
    chunks_root: Path,
    sha256: str,
    chunks: list[tuple[int, int, str]],
    chunk_size: int,
    chunk_overlap: int,
) -> tuple[str, Path, list[dict], bool]:
    chunk_set_key = f"size-{chunk_size}_overlap-{chunk_overlap}"
    chunk_dir = chunks_root / sha256 / chunk_set_key
    manifest_path = chunk_dir / "manifest.json"
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            rows = manifest.get("chunks", [])
            if isinstance(rows, list) and len(rows) == len(chunks) and all(Path(row.get("chunk_path", "")).exists() for row in rows if isinstance(row, dict)):
                return chunk_set_key, manifest_path, rows, True
        except (OSError, json.JSONDecodeError):
            pass

    preflight_artifact_paths(chunk_dir)
    chunk_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    for chunk_index, (start, end, chunk) in enumerate(chunks):
        chunk_path = chunk_dir / f"{chunk_index + 1:03d}.js"
        write_text_atomic(chunk_path, chunk)
        rows.append({
            "sha256": sha256,
            "chunk_index": chunk_index,
            "chunk_count": len(chunks),
            "chunk_path": str(chunk_path),
            "byte_start": start,
            "byte_end": end,
        })
    manifest = {
        "sha256": sha256,
        "chunk_set_key": chunk_set_key,
        "chunk_size": chunk_size,
        "chunk_overlap": chunk_overlap,
        "chunk_count": len(chunks),
        "chunks": rows,
    }
    write_text_atomic(manifest_path, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return chunk_set_key, manifest_path, rows, False


def rank_source_sink_artifacts(records: list[JsRecord], limit: int = 25) -> list[dict]:
    """Name the artifacts worth opening first, by source reach x sink consequence.

    The manifest previously offered only totals (`sink_site_hits`,
    `source_site_hits`), so choosing what to review meant opening packets or
    sorting by count - and count is anti-correlated with exploitability. This
    ranks the same two scans the analyzer already ran. Co-occurrence in one
    artifact is NOT a data-flow edge; see agents/xss_source_sink_join.py.
    """
    ranked: list[dict] = []
    for record in records:
        if not record.source_sites or not record.sink_sites:
            continue
        join = join_source_sink_sites(
            record.source_sites, record.sink_sites,
            source_truncated=record.source_sites_truncated,
            sink_truncated=record.sink_sites_truncated)
        if not join["pairs"]:
            continue
        strongest = join["pairs"][0]
        ranked.append({
            "url": record.url,
            "sha256": record.sha256,
            "rank": join["rank"],
            "near_pairs": join["near_pairs"],
            "distinct_family_pairs": join["distinct_family_pairs"],
            "complete_over_both_scans": join["exhaustive"],
            "strongest_pair": (f"{strongest['source_signature']} -> "
                               f"{strongest['sink_signature']}"),
            "strongest_pair_weight": strongest["weight"],
            "strongest_pair_min_distance": strongest["min_distance"],
            "basis": join["basis"],
        })
    ranked.sort(key=lambda row: (-row["rank"], -row["strongest_pair_weight"], row["url"]))
    return ranked[:limit]


def sinks_without_named_input(records: list[JsRecord]) -> list[dict]:
    """The artifacts the ranking above has no place for, most dangerous sinks first."""
    rows = []
    for record in records:
        if record.source_sites or not record.sink_sites:
            continue
        weights = Counter()
        for site in record.sink_sites:
            weights[site["signature"]] = SINK_WEIGHTS.get(site["family"], 1)
        strongest, weight = weights.most_common(1)[0]
        if weight:
            rows.append({"url": record.url, "sha256": record.sha256, "strongest_sink": strongest,
                         "strongest_sink_weight": weight, "sink_sites": len(record.sink_sites)})
    rows.sort(key=lambda row: (-row["strongest_sink_weight"], -row["sink_sites"], row["url"]))
    return rows


def sample_line(values: list[str], limit: int) -> str:
    """A comma-separated sample that says how much of the list it shows."""
    shown = ", ".join(values[:limit]) or "none detected"
    return f"{shown} (showing {limit} of {len(values)}; all in metadata.jsonl)" if len(values) > limit else shown


def sample_bullets(values: list[str], limit: int) -> list[str]:
    lines = [f"- {value}" for value in values[:limit]]
    return lines + [f"- showing {limit} of {len(values)}; all in metadata.jsonl"] if len(values) > limit else lines


def build_packet(record: JsRecord, chunk_index: int, start: int, end: int, chunk: str) -> str:
    nearby_sites = [site for site in record.sink_sites if start <= site["start"] < end]
    nearby_sources = [site for site in record.source_sites if start <= site["start"] < end]
    lines = [
        f"# JS Deep Review Packet {chunk_index + 1}/{record.chunk_count}",
        "",
        f"- URL: {record.url}",
        f"- SHA256: {record.sha256}",
        f"- Bytes: {record.byte_count}",
        f"- Chunk byte range: {start}-{end}",
        "- Deterministic seed coverage: non-exhaustive starting points for agent review",
        "- Coverage limit: Zero hits do not mean the bundle or technology was fully searched",
        "- This census lists call sites; it does not map the surface, and running it again will "
        "not. Blind spots:",
        *(f"  - {spot}" for spot in XSS_CENSUS_BLIND_SPOTS),
        "- Run the ten deterministic steps alongside this census, and use their "
        "definition-of-done before recording any zero: skills/xss/references/deterministic-surface-pass.md",
        f"- Page context: {record.page_context or 'unknown'}",
        *([f"- Script host: outside the scope hosts ({url_host(record.url)}), executed by an in-scope page. Its "
           "behavior on that page's origin is in scope; test it only through the page, never this host. "
           "Relative request paths below are resolved against the page."]
          if record.vendor_on_scoped_origin else []),
        f"- Source map: {record.source_map or 'none detected'}",
        f"- In-scope extracted endpoints: {len(record.in_scope_endpoints)}",
        f"- External integration/reference endpoints: {len(record.external_endpoints)}",
        f"- Sources: {', '.join(record.sources) or 'none detected'}",
        f"- Sinks: {', '.join(record.sinks) or 'none detected'}",
        f"- Named input sites in this chunk: {len(nearby_sources)} (capped bundle scan: {record.source_sites_truncated})",
        f"- Individual sink sites in this chunk: {len(nearby_sites)} (capped bundle scan: {record.sink_sites_truncated})",
        f"- Flow hints: {', '.join(record.flow_hints) or 'none detected'}",
        f"- Interesting keys: {sample_line(record.interesting_keys, 40)}",
        f"- GraphQL operations: {sample_line(record.graphql_operations, 20)}",
        f"- Hidden/bootstrap state hints: {sample_line(record.hidden_state_hints, 30)}",
        f"- Params: {sample_line(record.params, 40)}",
        "",
        "## Review Goals",
        "",
        "- Identify flows, endpoints, params, auth/session/storage behavior, source-to-sink paths, object or tenant assumptions, and vuln-lane handoffs.",
        "- Prefer exploitable surface over generic secret scanning: hidden routes, request fields, object IDs, redirect/fetch/import/export/upload/payment/auth behavior, API clients, and dataflow.",
        "- Do function-level tracing: name the source value, intermediate variables/functions, caller/callee path, final sink or request field, and whether the value appears attacker-controlled.",
        "- Backtrace suspicious sinks or bad practices to the nearest source. If controllability is unclear, say exactly which caller, event handler, DOM node, bootstrap JSON field, or proxy request must be inspected next.",
        "- Check hidden page state: hidden inputs, data-* attributes, non-rendered JSON/script blobs, hydration/bootstrap globals, feature flags, and DOM nodes read by this chunk but not visible in the page UI.",
        "- If a function looks important, inspect nearby callers/callees in adjacent chunks from the same chunk set before deciding confidence.",
        "- Treat regex hits as hints, not findings. Verify impact before promotion.",
        "- Keep scope boundaries explicit: endpoints on this program's in-scope hosts can become test targets; external integration/reference endpoints are read-only context/evidence only unless program scope explicitly includes them.",
        "- Produce structured notes: endpoints, params, interesting keys, flows, sources, sinks, high-value key signals, confidence, and next tests.",
        "",
        "## Expected Review Output",
        "",
        "- Leads: concise title plus owning lane, for example `/ato`, `/access-control`, `/idor`, `/dom-xss`, `/ssrf`, `/request-exploration`, `/analyze-endpoint`, or `/create-wordlists`.",
        "- Evidence: exact strings, functions, fields, routes, or chunk lines that support the lead.",
        "- Trace: `source -> transforms/checks -> caller/callee -> sink/request/DOM effect`; include controllability and missing proof.",
        "- Confidence and gating condition: what must be true before this becomes worth live testing.",
        "- Adjacent chunks to inspect: callers, callees, lazy imports, source map modules, or packet numbers from the same chunk set.",
        "- Next test: one bounded follow-up action using owned accounts/resources.",
        "",
        "## Nearby In-Scope Extracted Endpoints",
        "",
    ]
    lines.extend(sample_bullets(record.in_scope_endpoints, 80))
    if nearby_sources:
        lines.extend(["", "## Named Input Review Sites", "",
                      "Character offsets refer to the complete downloaded bundle. These are candidate inputs, not proven controllable values or source-to-sink flows."])
        lines.extend(f"- {site['name']} [{site['family']}] at char {site['start']}" for site in nearby_sources)
    if nearby_sites:
        lines.extend(["", "## Individual XSS Sink Review Sites", "",
                      "Character offsets refer to the complete downloaded bundle, not this chunk. These are static review seeds, not proven source-to-sink flows."])
        lines.extend(f"- {site['signature']} [{site['tier']}] at char {site['start']}" for site in nearby_sites)
    if nearby_sites and not nearby_sources:
        lines.extend([
            "", "## Sinks Here, No Named Input: UNMEASURED, NOT CLEAN", "",
            "This chunk has sink sites and zero named input sites. That is a limit of "
            "the source vocabulary, not evidence the sinks are unreachable: "
            f"{SERVER_DATA_NOT_COVERED}. On an API-driven SPA such a value is the usual "
            "shape of the highest-value XSS, and this chunk is in no ranked list.",
            "Read this chunk by hand: find what fills the sink from the response, store, "
            "selector, hydration blob, or template parameter, and trace it back to the "
            "request that produced it.",
        ])
    if nearby_sources and nearby_sites:
        chunk_join = join_source_sink_sites(
            nearby_sources, nearby_sites,
            source_truncated=record.source_sites_truncated,
            sink_truncated=record.sink_sites_truncated)
        if chunk_join["pairs"]:
            lines.extend([
                "", "## Ranked Source-to-Sink Pairs In This Chunk", "",
                "Ranked by attacker reach of the input times consequence of the sink, "
                "NOT by hit count: frequency is anti-correlated with exploitability, so a "
                "frequency order puts library internals first. Read the highest-weight "
                "pairs before the long lists above.",
                f"Basis: {chunk_join['basis']}. A shared chunk or a small distance is a "
                "reason to read the code, not a proven edge; confirm at runtime with "
                "skills/xss/scripts/domtaint.py.",
                f"Complete over both scans: {chunk_join['exhaustive']}.", "",
            ])
            lines.extend(top_pair_lines(chunk_join))
    if record.external_endpoints:
        lines.extend([
            "",
            "## External Integration/Reference Endpoints",
            "",
            "Read-only context only: agents may open public pages to understand purpose, title, description, and parameters. Do not fuzz, mutate, replay, authenticate, or probe these hosts unless scope explicitly includes them.",
            "",
        ])
        lines.extend(sample_bullets(record.external_endpoints, 80))
    if record.route_hints:
        lines.extend(["", "## Route Hints", ""])
        lines.extend(sample_bullets(record.route_hints, 80))
    lines.extend([
        "",
        "## Chunk",
        "",
        "```javascript",
        chunk,
        "```",
        "",
    ])
    return "\n".join(lines)


def preflight_library_paths(library_root: Path, *, inventory: bool = False) -> None:
    names = ["observations.jsonl", "js_info.sqlite", "js_info.sqlite-journal",
             "js_info.sqlite-wal", "js_info.sqlite-shm"]
    if inventory:
        names += ["downloads", "sourcemaps", "chunks", "ledger.json", "ledger.json.tmp",
                  "metadata.jsonl", "provenance.jsonl", "profile.json", "profile.json.tmp"]
    preflight_artifact_paths(library_root, *(library_root / name for name in names))


def preflight_inventory_paths(root: Path, library_root: Path, integration_index_root: Path) -> None:
    preflight_library_paths(library_root, inventory=True)
    preflight_artifact_paths(
        root, integration_index_root,
        *(root / name for name in (
            "packets", "source_map_packets", "checkpoint.json", "manifest.json",
            "metadata.jsonl", "packets.jsonl", "source_map_modules.jsonl", "page_context.jsonl",
            "js_provenance.jsonl", "external_integrations.jsonl", "pending_urls.txt",
            "diff.jsonl", "evidence_ledger.jsonl",
        )),
        *(integration_index_root / name for name in ("external_urls.jsonl", "external_hosts.json")),
    )


def _validate_inventory_args(args: argparse.Namespace) -> None:
    if (args.source_map_wayback_max_requests < 0 or args.source_map_wayback_max_captures <= 0
            or args.source_map_wayback_max_bytes <= 0 or args.source_map_wayback_max_total_bytes <= 0
            or args.source_map_max_bytes <= 0 or (args.source_map_parse_max_bytes is not None and args.source_map_parse_max_bytes <= 0)
            or args.disk_free_floor_gib < 0
            or args.delay < 0 or args.timeout <= 0 or args.bundle_max_bytes <= 0):
        raise SystemExit("source-map byte/capture/time limits must be positive; request limit and delay must be non-negative")
    if args.source_map_parse_max_bytes is None:
        args.source_map_parse_max_bytes = SOURCE_MAP_PARSE_MAX_BYTES
    BUNDLE_MEMORY_LIMIT.set(args.bundle_max_bytes)
    if args.chunk_size <= 0 or args.chunk_overlap < 0 or args.chunk_overlap >= args.chunk_size:
        raise SystemExit("chunk overlap must be non-negative and smaller than chunk size")
    if args.source_map_max_packets < 0 or args.source_map_max_expanded_bytes < 0:
        raise SystemExit("source-map packet and expanded-byte limits must be non-negative")
    if args.sink_per_rule < 1 or args.sink_max_hits < 1:
        raise SystemExit("sink-site limits must be positive")
    try:
        set_extra_http_headers(getattr(args, "header", None))
    except ValueError as exc:
        raise SystemExit(f"invalid --header: {exc}")


def paced_fetch(limiter: RateLimiter, fetch, url: str, **options) -> tuple:
    """One request to a target host at the run's pace; a 429 or Retry-After holds back the next one."""
    limiter.wait_for_host(url_host(url))
    response = fetch(url, **options)
    limiter.adapt_to_response(SimpleNamespace(status_code=response[1], headers=getattr(response, "headers", {})))
    return response


def _command_inventory(args: argparse.Namespace) -> int:
    run_id = args._inventory_run_id
    root, library_root, integration_index_root, config_summary = args._inventory_paths
    preflight_inventory_paths(root, library_root, integration_index_root)
    provenance_input = Path(args.provenance_input).expanduser() if args.provenance_input else None
    downloads_dir = library_root / "downloads"
    source_maps_dir = library_root / "sourcemaps"
    library_chunks_dir = library_root / "chunks"
    packets_dir = root / "packets"
    for destination in (downloads_dir, source_maps_dir, library_chunks_dir, packets_dir):
        preflight_artifact_paths(destination)
        destination.mkdir(parents=True, exist_ok=True)
    ledger_path = library_root / "ledger.json"
    library_provenance_path = library_root / "provenance.jsonl"
    library_metadata_path = library_root / "metadata.jsonl"
    library_observations_path = library_root / "observations.jsonl"
    js_info_db_path = library_root / "js_info.sqlite"
    profile_path = library_root / "profile.json"
    previous_profile = read_profile(profile_path)
    ledger = load_ledger(ledger_path)
    provenance_hints = load_provenance_hints(provenance_input)

    raw_target_hosts = [args.target_host] if isinstance(args.target_host, str) else (args.target_host or [])
    target_hosts = dedupe([host for value in raw_target_hosts if (host := normalize_host_value(value))])
    target_host = ",".join(target_hosts) or None
    scope_hosts = build_scope_hosts(target_host=target_hosts, page=args.page)
    wayback = WaybackRecovery(args, scope_hosts, ledger, source_maps_dir)
    if args.page and (not normalize_url(args.page) or not in_scope_url(args.page, scope_hosts)):
        raise SystemExit("--page is outside --target-host scope or is not an HTTP URL")
    limiter = RateLimiter(1 / args.delay, burst=1) if args.delay else create_http_limiter(args.program)

    urls: list[str] = []
    page_urls: list[str] = []
    page_records: list[dict] = []
    inline_bodies: dict[str, bytes] = {}
    if args.input:
        urls.extend(read_lines(Path(args.input).expanduser()))
        if urls and not scope_hosts:
            raise SystemExit("--input needs --target-host: without a scope host every URL in the file would be fetched")
    if args.page:
        page_urls, page_rows, inline_bodies = collect_from_page(args.page, args.page_context or "", scope_hosts)
        urls.extend(page_urls)
        page_records.extend(page_rows)

    normalized_urls = []
    vendor_script_urls: dict[str, str] = {}  # vendor script URL -> in-scope executing document
    excluded_off_scope: dict[str, int] = {}  # host -> input URLs dropped as off-scope context
    not_a_url = 0
    not_script = 0  # in-scope input with a non-JS suffix and no browser evidence it is a script
    for url in urls:
        normalized = normalize_url(url)
        if not normalized:
            not_a_url += 1
            continue
        hints = provenance_hints.get(normalized, [])
        if in_scope_url(normalized, scope_hosts):
            if (url in page_urls or Path(urllib.parse.urlparse(normalized).path).suffix.lower() in JS_URL_SUFFIXES
                    or (target_host and has_browser_script_provenance(hints))):
                normalized_urls.append(normalized)
            else:
                not_script += 1
        elif public_vendor_host(normalized) and (
                document := args.page if url in page_urls else (
                    scoped_execution_document(hints, scope_hosts) if target_host else "")):
            # Vendor code running on an in-scope origin is analyzable surface; its
            # host stays out of scope (no program headers, source maps or Wayback).
            normalized_urls.append(normalized)
            vendor_script_urls[normalized] = document
        else:
            host = url_host(normalized).lower() or "(no host)"
            excluded_off_scope[host] = excluded_off_scope.get(host, 0) + 1
    if excluded_off_scope:
        top = ", ".join(f"{host}={count}" for host, count in sorted(
            excluded_off_scope.items(), key=lambda item: (-item[1], item[0]))[:10])
        print(
            f"[js_analyzer] excluded {sum(excluded_off_scope.values())} input URL(s) outside "
            f"scope hosts {scope_hosts} (repeat --target-host to add hosts): {top}",
            file=sys.stderr,
        )
    if not_a_url or not_script:
        print(f"[js_analyzer] skipped {not_a_url} input line(s) that are not HTTP URLs and {not_script} in-scope "
              "URL(s) with a non-JS suffix and no --provenance-input row showing a browser ran them", file=sys.stderr)
    normalized_urls = dedupe(normalized_urls)
    normalized_urls.extend(inline_bodies)
    # Vendor admission depends on scope, so a resume must keep it; runs without
    # vendor scripts keep their earlier identity.
    input_identity: object = normalized_urls if not vendor_script_urls else {
        "urls": normalized_urls, "scope_hosts": scope_hosts, "vendor_scripts": vendor_script_urls}
    input_id = hashlib.sha256(json.dumps(input_identity, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    checkpoint_path = root / "checkpoint.json"
    checkpoint = None
    if args.resume:
        if not args.run_id or not checkpoint_path.exists():
            raise SystemExit("--resume requires the original --run-id and checkpoint.json")
        checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        if checkpoint.get("input_id") != input_id or checkpoint.get("run_id") != run_id:
            raise SystemExit("resume input/run id differs from the checkpoint; original URL order is required")

    records: list[JsRecord] = [JsRecord(**row) for row in checkpoint["records"]] if checkpoint else []
    packet_rows: list[dict] = checkpoint["packet_rows"] if checkpoint else []
    source_map_module_rows: list[dict] = checkpoint["source_map_module_rows"] if checkpoint else []
    source_map_packet_budgets: list[dict] = checkpoint["source_map_packet_budgets"] if checkpoint else []
    external_integration_rows: list[ExternalIntegration] = [ExternalIntegration(**row) for row in checkpoint["external_integration_rows"]] if checkpoint else []
    provenance_rows: list[JsProvenance] = [JsProvenance(**row) for row in checkpoint["provenance_rows"]] if checkpoint else []
    provenance_rows_by_url: dict[str, list[dict]] = checkpoint["provenance_rows_by_url"] if checkpoint else {}
    diff_rows: list[dict] = checkpoint.get("diff_rows", []) if checkpoint else []
    diff_unchanged: set[str] = set(checkpoint.get("diff_unchanged", [])) if checkpoint else set()
    diff_baseline: dict[str, dict] = checkpoint.get("diff_baseline", {}) if checkpoint else {}
    succeeded: list[str] = checkpoint["succeeded"] if checkpoint else []
    published_urls: list[str] = checkpoint.get("published_urls", []) if checkpoint else []
    retryable_failed: dict[str, str] = checkpoint["retryable_failed"] if checkpoint else {}
    paused_reason = ""
    packet_limits = [args.source_map_module_limit, args.source_map_max_packets, args.source_map_max_expanded_bytes]
    map_limits = [args.source_map_max_bytes, args.source_map_parse_max_bytes]

    def save_checkpoint() -> None:
        # Publish only after all artifacts for a URL have been written. A crash
        # before this point retries that URL; deterministic packet paths are safe.
        write_text_atomic(checkpoint_path, json.dumps({
            "run_id": run_id, "input_id": input_id, "intended_urls": normalized_urls,
            "succeeded": succeeded, "retryable_failed": retryable_failed,
            "published_urls": published_urls,
            "packet_limits": packet_limits,
            "map_limits": map_limits,
            "records": [asdict(row) for row in records], "packet_rows": packet_rows,
            "source_map_module_rows": source_map_module_rows,
            "source_map_packet_budgets": source_map_packet_budgets,
            "external_integration_rows": [asdict(row) for row in external_integration_rows],
            "provenance_rows": [asdict(row) for row in provenance_rows],
            "provenance_rows_by_url": provenance_rows_by_url,
            "diff_rows": diff_rows, "diff_unchanged": sorted(diff_unchanged),
            "diff_baseline": diff_baseline,
        }, ensure_ascii=False) + "\n")

    OUTPUT_FLOOR.set(int(args.disk_free_floor_gib * 1024 ** 3))
    if not checkpoint:
        save_checkpoint()
    indexed_shas = ({str(row.get("sha256") or "") for row in iter_jsonl(library_metadata_path)}
                    if args.skip_cached_processing and library_metadata_path.exists() else set())
    reused_downloads = 0
    reused_chunk_sets = 0
    skipped_cached_urls = 0
    source_maps_downloaded = 0
    source_maps_reused = 0
    source_maps_too_large = 0
    attempted_this_run = 0
    for index, url in enumerate(normalized_urls, start=1):
        if url in succeeded:
            continue
        if (retryable_failed.get(url) == "module_budget" and checkpoint
                and checkpoint.get("packet_limits") == packet_limits):
            continue  # still parked; the rest of the list goes on
        if (retryable_failed.get(url) == "source_map_too_large"
                or (retryable_failed.get(url) == "source_map_scan_failed" and args.source_map_parse_max_bytes)):
            if checkpoint and checkpoint.get("map_limits") == map_limits:
                continue
        if args.limit and attempted_this_run >= args.limit:
            paused_reason = "url_limit"
            break
        if args.disk_free_floor_gib:
            floor = args.disk_free_floor_gib * 1024 ** 3
            if any(shutil.disk_usage(path if path.exists() else next(parent for parent in path.parents if parent.exists())).free < floor
                   for path in (root, library_root, integration_index_root)):
                paused_reason = "disk_floor"
                break
        try:
            attempted_this_run += 1
            # An earlier failed attempt may have produced partial metadata. Replace
            # its rows on retry, leaving immutable content-addressed artifacts intact.
            was_retry = url in retryable_failed
            retry_base = diff_baseline.get(url, {}) if was_retry else {}
            if was_retry:
                records[:] = [row for row in records if row.url != url]
                packet_rows[:] = [row for row in packet_rows if row.get("url") != url]
                source_map_module_rows[:] = [row for row in source_map_module_rows if row.get("bundle_url") != url]
                source_map_packet_budgets[:] = [row for row in source_map_packet_budgets if row.get("bundle_url") != url]
                provenance_rows[:] = [row for row in provenance_rows if row.js_url != url]
                provenance_rows_by_url.pop(url, None)
                external_integration_rows[:] = [row for row in external_integration_rows if row.found_in_js_url != url]
                diff_rows[:] = [row for row in diff_rows if row.get("url") != url and row.get("bundle_url") != url]
                stale_keys = [key for key in diff_unchanged if key.endswith(":" + url)]
                baseline_map_url = str(retry_base.get("source_map_url") or "")
                if baseline_map_url:
                    stale_keys.append(f"source_map:{baseline_map_url}")
                diff_unchanged.difference_update(stale_keys)
                retryable_failed.pop(url)
            previous_sha = ledger_lookup_url(ledger, url) or ""
            if retry_base and "sha256" in retry_base:
                previous_sha = str(retry_base.get("sha256") or "")
            previous_file = ledger.get("files", {}).get(previous_sha, {}) if previous_sha else {}
            if retry_base and "byte_count" in retry_base:
                previous_byte_count = retry_base.get("byte_count")
            else:
                previous_byte_count = previous_file.get("byte_count") if isinstance(previous_file, dict) else None
            observed_non_js_suffix = (
                url not in page_urls and url not in inline_bodies
                and Path(urllib.parse.urlparse(url).path).suffix.lower() not in JS_URL_SUFFIXES
            )
            fresh_cache = not args.refresh and url not in inline_bodies and cache_is_fresh(ledger, url)
            if args.skip_cached_processing and fresh_cache:
                cached_artifact = cached_artifact_from_ledger(ledger, url=url, downloads_dir=downloads_dir)
                # A stored bundle the library never indexed still needs processing.
                if cached_artifact and cached_artifact[0] in indexed_shas:
                    skipped_cached_urls += 1
                    succeeded.append(url)
                    save_checkpoint()
                    sha, artifact_path = cached_artifact
                    print(
                        f"[{index}/{len(normalized_urls)}] {url} -> skipped cached "
                        f"{sha[:16]} {artifact_path}",
                        file=sys.stderr,
                    )
                    continue

            reused_download = False
            map_header = ("", "")
            last_fetched_at = None
            cached = load_body_from_ledger(ledger, url=url, downloads_dir=downloads_dir) if fresh_cache else None
            if cached:
                body = cached[0]
                cached_response = ledger.get("urls", {}).get(url, {})
                last_fetched_at = cached_response.get("last_fetched_at")
                status = cached_response.get("status") if isinstance(cached_response, dict) else None
                content_type = cached_response.get("content_type", "") if isinstance(cached_response, dict) else ""
                if isinstance(cached_response, dict):
                    map_header = (cached_response.get("source_map_header", ""), cached_response.get("source_map_header_name", ""))
                reused_download = True
            else:
                response = None
                if url in inline_bodies:
                    body, status, content_type = inline_bodies[url], None, "application/javascript"
                else:
                    options = {"include_program_headers": False} if url in vendor_script_urls else {}
                    response = paced_fetch(limiter, http_get, url, timeout=args.timeout, **options)
                    body, status, content_type = response
                    map_header = getattr(response, "map_header", ("", ""))
                if getattr(response, "reason", "") == "bundle_memory":
                    retryable_failed[url] = "bundle_memory"
                    save_checkpoint()
                    continue
                if not body and (args.source_map_wayback == "off" or args.source_maps == "off"):
                    retryable_failed[url] = "bundle_unavailable"
                    save_checkpoint()
                    continue
            current_available = bool(body) and (url in inline_bodies or isinstance(status, int) and 200 <= status < 300)
            if current_available and cached is None and url not in inline_bodies:
                last_fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            if not current_available:
                # An HTTP error body (or an empty/failed fetch) is not JavaScript.
                # Retain status/history metadata for archive fallback, not live bytes.
                if args.source_map_wayback == "off" or args.source_maps == "off":
                    retryable_failed[url] = "bundle_unavailable"
                    save_checkpoint()
                    continue
                body = b""
                map_header = ("", "")
                cached = None
                reused_download = False
            if observed_non_js_suffix or url in vendor_script_urls:
                if (not isinstance(status, int) or not 200 <= status < 300
                        or not is_js_content_type(content_type)):
                    print(f"[{index}/{len(normalized_urls)}] {url} -> skipped non-JS response", file=sys.stderr)
                    retryable_failed[url] = "non_js_response"
                    save_checkpoint()
                    continue
            digest = ""
            artifact_path: Path | None = None
            if cached:
                body, digest, artifact_path = cached
                reused_downloads += 1
            elif current_available:
                digest = hashlib.sha256(body).hexdigest()
                artifact_path = downloads_dir / f"{digest}.js"
                if artifact_path.exists() and _artifact_matches_sha(artifact_path, digest):
                    reused_download = True
                    reused_downloads += 1
                elif artifact_path.exists():
                    # Replace corrupt content atomically so readers never see a partial repair.
                    temporary = artifact_path.parent / f".{artifact_path.name}.{secrets.token_hex(8)}.tmp"
                    created = False
                    try:
                        preflight_artifact_paths(temporary, artifact_path)
                        check_output_space(temporary, len(body))
                        with temporary.open("xb") as handle:
                            created = True
                            handle.write(body)
                            handle.flush()
                            os.fsync(handle.fileno())
                        preflight_artifact_paths(temporary, artifact_path)
                        temporary.replace(artifact_path)
                    finally:
                        if created:
                            preflight_artifact_paths(temporary)
                            temporary.unlink(missing_ok=True)
                else:
                    write_bytes_checked(artifact_path, body)
            text = body.decode("utf-8", errors="ignore")
            signals = extract_signals(text, url, scope_hosts, source_map_header=map_header,
                                      endpoint_base=vendor_script_urls.get(url),
                                      source_map_parse_max_bytes=args.source_map_parse_max_bytes,
                                      sink_max_hits=args.sink_max_hits,
                                      sink_per_rule=args.sink_per_rule,
                                      sink_region_size=args.chunk_size)
            source_map_discovery = signals["source_map_discovery"]
            scan_reason = signals["source_map_scan_reason"]
            if scan_reason:
                print(f"[{index}/{len(normalized_urls)}] {url} -> {SourceMapScanError(scan_reason)}", file=sys.stderr)
            source_map_status = "scan_failed" if scan_reason else "not_detected"
            source_map_reason = scan_reason or ("invalid_declaration" if map_header[1] and not signals["source_map"] else "not_detected")
            source_map_http_status = None
            source_map_sha256 = ""
            source_map_artifact_path = ""
            source_map_path: Path | None = None
            source_map_body: bytes | None = None
            source_map_modules: list[dict] = []
            source_map_modules_with_content = 0
            profile_signals = detect_chunked_signals(text, url)
            previous_source_map = (
                ledger.get("source_maps", {}).get(signals["source_map"], {})
                if signals["source_map"] else {}
            )
            previous_source_map = previous_source_map if isinstance(previous_source_map, dict) else {}
            previous_source_map_sha = str(previous_source_map.get("sha256") or "")
            previous_source_map_byte_count = previous_source_map.get("byte_count")
            if retry_base and retry_base.get("source_map_url") == signals["source_map"]:
                previous_source_map_sha = str(retry_base.get("source_map_sha256") or "")
                previous_source_map_byte_count = retry_base.get("source_map_byte_count")
            if signals["source_map"]:
                if args.source_maps == "off":
                    source_map_status = "disabled"
                    source_map_reason = "disabled"
                elif not in_scope_url(signals["source_map"], scope_hosts):
                    source_map_status = "external_not_fetched"
                    source_map_reason = "out_of_scope"
                else:
                    # A map describes one build. Reuse it only for the bundle it was fetched for;
                    # entries from before this was recorded are fetched once more.
                    same_bundle = bool(digest) and previous_source_map.get("bundle_sha256") == digest
                    cached_source_map = None if args.refresh or not same_bundle else load_source_map_from_ledger(
                        ledger,
                        url=signals["source_map"],
                        source_maps_dir=source_maps_dir,
                        max_bytes=args.source_map_max_bytes,
                    )
                    if cached_source_map:
                        source_map_body, source_map_sha256, source_map_path = cached_source_map
                        if source_map_body is None:
                            source_map_status = "too_large"
                            source_map_reason = "oversize"
                            source_maps_too_large += 1
                            source_map_sha256 = ""
                            source_map_path = None
                        else:
                            source_map_status = "cached"
                            source_map_reason = "ok"
                            source_maps_reused += 1
                    else:
                        map_response = paced_fetch(
                            limiter, http_get_limited, signals["source_map"],
                            timeout=args.timeout,
                            max_bytes=args.source_map_max_bytes,
                        )
                        source_map_body, source_map_status_code, _source_map_content_type, source_map_too_large = map_response
                        source_map_http_status = source_map_status_code
                        source_map_reason = fetch_reason(map_response)
                        if source_map_too_large:
                            source_map_status = "too_large"
                            source_maps_too_large += 1
                        elif not source_map_body or not (source_map_status_code and 200 <= source_map_status_code < 300):
                            source_map_status = "fetch_failed"
                        elif not is_source_map_body(source_map_body):
                            source_map_status = "invalid"
                            source_map_reason = "invalid"
                        else:
                            source_map_sha256 = hashlib.sha256(source_map_body).hexdigest()
                            source_map_path = source_maps_dir / f"{source_map_sha256}.map"
                            if not source_map_path.exists():
                                write_bytes_checked(source_map_path, source_map_body)
                            update_ledger_source_map(
                                ledger,
                                url=signals["source_map"],
                                sha256=source_map_sha256,
                                artifact_path=source_map_path,
                                byte_count=len(source_map_body),
                                status=source_map_status_code,
                                content_type=_source_map_content_type,
                                bundle_sha256=digest,
                            )
                            source_map_status = "downloaded"
                            source_maps_downloaded += 1
                    if source_map_sha256 and source_map_path and source_map_body is not None:
                        source_map_artifact_path = str(source_map_path)
                        source_map_modules, source_map_modules_with_content = parse_source_map(source_map_body)
            chunks = []
            chunk_rows = []
            chunk_set_key = ""
            chunk_manifest_path = None
            reused_chunks = False
            if current_available:
                chunks = chunk_text(text, args.chunk_size, args.chunk_overlap)
                chunk_set_key, chunk_manifest_path, chunk_rows, reused_chunks = write_chunk_set(
                    chunks_root=library_chunks_dir,
                    sha256=digest,
                    chunks=chunks,
                    chunk_size=args.chunk_size,
                    chunk_overlap=args.chunk_overlap,
                )
            if reused_chunks:
                reused_chunk_sets += 1
            record = JsRecord(
                url=url,
                status=status,
                content_type=content_type,
                byte_count=len(body),
                sha256=digest,
                artifact_path=str(artifact_path) if artifact_path is not None else "",
                last_fetched_at=last_fetched_at,
                reused_download=reused_download,
                reused_chunks=reused_chunks,
                page_context=args.page_context or "",
                source=args.input or args.page or "",
                vendor_on_scoped_origin=url in vendor_script_urls,
                source_map=signals["source_map"],
                source_map_status=source_map_status,
                source_map_discovery=source_map_discovery,
                source_map_reason=source_map_reason,
                source_map_http_status=source_map_http_status,
                source_map_sha256=source_map_sha256,
                source_map_artifact_path=source_map_artifact_path,
                source_map_module_count=len(source_map_modules),
                source_map_modules_with_content=source_map_modules_with_content,
                endpoints=signals["endpoints"],
                in_scope_endpoints=signals["in_scope_endpoints"],
                external_endpoints=signals["external_endpoints"],
                params=signals["params"],
                imports=signals["imports"],
                secret_hints=signals["secret_hints"],
                sources=signals["sources"],
                sinks=signals["sinks"],
                sink_sites=signals["sink_sites"],
                sink_sites_truncated=signals["sink_sites_truncated"],
                source_sites=signals["source_sites"],
                source_sites_truncated=signals["source_sites_truncated"],
                flow_hints=signals["flow_hints"],
                interesting_keys=signals["interesting_keys"],
                graphql_operations=signals["graphql_operations"],
                route_hints=signals["route_hints"],
                hidden_state_hints=signals["hidden_state_hints"],
                signal_coverage=signals["signal_coverage"],
                chunk_count=len(chunks),
                js_profile_signals=profile_signals,
            )
            if source_map_modules:
                module_rows, source_map_packets, source_map_budget = write_source_map_modules(
                    root=root,
                    source_maps_dir=source_maps_dir,
                    record=record,
                    source_map_sha256=source_map_sha256,
                    modules=source_map_modules,
                    chunk_size=args.chunk_size,
                    chunk_overlap=args.chunk_overlap,
                    module_limit=args.source_map_module_limit,
                    max_packets=args.source_map_max_packets,
                    max_expanded_bytes=args.source_map_max_expanded_bytes,
                    sink_max_hits=args.sink_max_hits,
                    sink_per_rule=args.sink_per_rule,
                )
                source_map_module_rows.extend(module_rows)
                packet_rows.extend(source_map_packets)
                source_map_packet_budgets.append(dict(source_map_budget, bundle_url=url))
                record.source_map_packet_count = len(source_map_packets)
            history, historical_body = wayback.recover(record)
            record.source_map_history = history
            if historical_body is not None:
                historical_sha = history["map_sha256"]
                historical_path = source_maps_dir / f"{historical_sha}.map"
                if not historical_path.exists():
                    write_bytes_checked(historical_path, historical_body)
                history["map_artifact_path"] = str(historical_path)
                historical_modules, content_count = parse_source_map(historical_body)
                history.update(module_count=len(historical_modules), modules_with_content=content_count,
                               embedded_source_recovered=content_count > 0)
                historical_record = replace(record, source_map=history["original_map_url"],
                                            sha256=history.get("archived_bundle_sha256") or record.sha256)
                module_rows, historical_packets, historical_budget = write_source_map_modules(
                    root=root, source_maps_dir=source_maps_dir, record=historical_record,
                    source_map_sha256=historical_sha, modules=historical_modules,
                    chunk_size=args.chunk_size, chunk_overlap=args.chunk_overlap,
                    module_limit=args.source_map_module_limit, max_packets=args.source_map_max_packets,
                    max_expanded_bytes=args.source_map_max_expanded_bytes,
                    sink_max_hits=args.sink_max_hits, sink_per_rule=args.sink_per_rule)
                history["packet_count"] = len(historical_packets)
                ledger.setdefault("historical_source_maps", {})[wayback.cache_key(record)] = history
                source_map_module_rows.extend(module_rows)
                for packet in historical_packets:
                    packet.update(artifact_kind="historical_source_map_module", historical=True, source_map_history=history)
                packet_rows.extend(historical_packets)
                source_map_packet_budgets.append(dict(historical_budget, historical=True, bundle_url=url))
            if digest:
                artifact_kind = "inline_script" if "#inline-script-" in url else "script"
                script_key = f"{artifact_kind}:{url}"
                if previous_sha and previous_sha == digest:
                    diff_unchanged.add(script_key)
                else:
                    diff_rows.append({
                        "program": args.program,
                        "run_id": run_id,
                        "kind": "new" if not previous_sha else "changed",
                        "artifact_kind": artifact_kind,
                        "url": url,
                        "previous_sha256": previous_sha,
                        "sha256": digest,
                        "byte_count": len(body),
                        "previous_byte_count": previous_byte_count,
                        "page_context": record.page_context,
                        "source": record.source,
                        "signal_counts": {
                            "endpoints": len(record.endpoints),
                            "in_scope_endpoints": len(record.in_scope_endpoints),
                            "params": len(record.params),
                            "source_sites": len(record.source_sites),
                            "sink_sites": len(record.sink_sites),
                        },
                    })
            if source_map_sha256:
                map_key = f"source_map:{signals['source_map']}"
                if previous_source_map_sha and previous_source_map_sha == source_map_sha256:
                    diff_unchanged.add(map_key)
                else:
                    map_byte_count = len(source_map_body) if source_map_body is not None else None
                    if map_byte_count is None and source_map_path is not None and source_map_path.exists():
                        map_byte_count = source_map_path.stat().st_size
                    diff_rows.append({
                        "program": args.program,
                        "run_id": run_id,
                        "kind": "new" if not previous_source_map_sha else "changed",
                        "artifact_kind": "source_map",
                        "url": signals["source_map"],
                        "bundle_url": url,
                        "previous_sha256": previous_source_map_sha,
                        "sha256": source_map_sha256,
                        "byte_count": map_byte_count,
                        "previous_byte_count": previous_source_map_byte_count,
                        "page_context": record.page_context,
                        "source": record.source,
                    })
            records.append(record)
            # A retry keeps the first attempt's time, so its provenance is not appended twice.
            observed_at = str(retry_base.get("observed_at") or "") or datetime.now(
                timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            record_provenance_rows = build_provenance_rows(
                record=record,
                run_id=run_id,
                source=args.provenance_source or args.input or args.page or "",
                page_url=args.page or "",
                target_host=target_host or "",
                hints=provenance_hints.get(url, []),
                observed_at=observed_at,
            )
            provenance_rows.extend(record_provenance_rows)
            provenance_rows_by_url.setdefault(url, []).extend(asdict(row) for row in record_provenance_rows)
            now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            for external_url in record.external_endpoints:
                host = url_host(external_url)
                classification = classify_external_url(external_url)
                external_integration_rows.append(ExternalIntegration(
                    external_url=external_url,
                    host=host,
                    classification=classification,
                    action_policy=external_action_policy(classification),
                    allowed_context_actions=allowed_context_actions(classification),
                    found_in_js_url=url,
                    found_in_sha256=digest,
                    found_in_source=record.source,
                    page_context=record.page_context,
                    run_id=run_id,
                    evidence_path=str(root / "metadata.jsonl"),
                    in_scope_target_host=",".join(scope_hosts),
                    first_seen=now,
                    last_seen=now,
                ))
            if current_available and artifact_path is not None and chunk_manifest_path is not None:
                update_ledger_for_file(
                    ledger,
                    url=url,
                    sha256=digest,
                    artifact_path=artifact_path,
                    byte_count=len(body),
                    status=status,
                    content_type=content_type,
                    chunk_set_key=chunk_set_key,
                    chunk_count=len(chunks),
                    chunk_manifest_path=chunk_manifest_path,
                    last_fetched_at=last_fetched_at,
                    fetched=cached is None and url not in inline_bodies,
                )
                ledger["urls"][url].update(source_map_header=map_header[0], source_map_header_name=map_header[1])
            for chunk_row in chunk_rows:
                chunk_index = int(chunk_row["chunk_index"])
                start = int(chunk_row["byte_start"])
                end = int(chunk_row["byte_end"])
                chunk_path = Path(str(chunk_row["chunk_path"]))
                chunk = chunk_path.read_text(encoding="utf-8", errors="ignore")
                packet_path = packets_dir / f"{digest[:16]}-{hashlib.sha256(url.encode('utf-8')).hexdigest()}-{chunk_index + 1:03d}.md"
                write_text_atomic(packet_path, build_packet(record, chunk_index, start, end, chunk))
                packet_rows.append({
                    "url": url,
                    "sha256": digest,
                    "chunk_set_key": chunk_set_key,
                    "chunk_index": chunk_index,
                    "chunk_count": len(chunks),
                    "chunk_path": str(chunk_path),
                    "packet_path": str(packet_path),
                    "byte_start": start,
                    "byte_end": end,
                })
            reuse_note = " reused" if reused_download else " downloaded"
            chunk_note = " reused-chunks" if reused_chunks else " chunked"
            if current_available:
                print(f"[{index}/{len(normalized_urls)}] {url} -> {len(chunks)} chunk(s){reuse_note}{chunk_note}", file=sys.stderr)
            else:
                print(f"[{index}/{len(normalized_urls)}] {url} -> current unavailable ({status}), historical={record.source_map_history.get('status', 'off')}", file=sys.stderr)
            if source_map_status in {"scan_failed", "fetch_failed", "too_large", "invalid"}:
                retryable_failed[url] = f"source_map_{source_map_status}"
            elif any(row["packet_status"] == "truncated_by_budget" for row in source_map_module_rows if row["bundle_url"] == url):
                retryable_failed[url] = "module_budget"
            elif not current_available and record.source_map_history.get("status") not in {"recovered", "cached"}:
                retryable_failed[url] = "bundle_unavailable"
            else:
                succeeded.append(url)
            if url in retryable_failed:
                diff_baseline[url] = {
                    "sha256": previous_sha,
                    "byte_count": previous_byte_count,
                    "source_map_url": signals["source_map"],
                    "source_map_sha256": previous_source_map_sha,
                    "source_map_byte_count": previous_source_map_byte_count,
                    "observed_at": observed_at,
                }
            else:
                diff_baseline.pop(url, None)
            save_ledger(ledger_path, ledger)
            save_checkpoint()
        except DiskFloorPause:
            paused_reason = "disk_floor"
            # Roll back in-memory additions too: the last durable checkpoint
            # alone defines which URL is complete after a pressure pause.
            committed = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            records[:] = [JsRecord(**row) for row in committed["records"]]
            packet_rows[:] = committed["packet_rows"]
            source_map_module_rows[:] = committed["source_map_module_rows"]
            source_map_packet_budgets[:] = committed["source_map_packet_budgets"]
            external_integration_rows[:] = [ExternalIntegration(**row) for row in committed["external_integration_rows"]]
            provenance_rows[:] = [JsProvenance(**row) for row in committed["provenance_rows"]]
            provenance_rows_by_url.clear()
            provenance_rows_by_url.update(committed["provenance_rows_by_url"])
            diff_rows[:] = committed.get("diff_rows", [])
            diff_unchanged.clear()
            diff_unchanged.update(committed.get("diff_unchanged", []))
            diff_baseline.clear()
            diff_baseline.update(committed.get("diff_baseline", {}))
            succeeded[:] = committed["succeeded"]
            retryable_failed.clear()
            retryable_failed.update(committed["retryable_failed"])
            break

    if not paused_reason:
        # Bundles over a per-bundle limit are parked, not a reason to stop the run;
        # name the limit so the action below says which one to raise.
        parked = set(retryable_failed.values())
        if "module_budget" in parked:
            paused_reason = "module_budget"
        elif "source_map_too_large" in parked or (
                "source_map_scan_failed" in parked and args.source_map_parse_max_bytes):
            paused_reason = "map_limit"
        elif "bundle_memory" in parked:
            paused_reason = "bundle_memory"

    # Publication remains resumable from the URL checkpoint; never waive the floor
    # for projections, shared evidence, SQLite, or the final manifest.
    save_ledger(ledger_path, ledger)
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    evidence_ledger_rows = build_evidence_ledger_rows(
        program=args.program, run_id=run_id, records=records,
        source_map_module_rows=source_map_module_rows,
    )
    profile_record = build_profile(
        requested=args.js_profile,
        detected_signals=merge_signals(
            signal for record in records for signal in record.js_profile_signals
        ),
        previous=previous_profile,
        run_id=run_id,
        updated_at=generated_at,
    )
    write_text_atomic(profile_path, json.dumps(profile_record, indent=2, sort_keys=True) + "\n")
    diff_summary = summarize_diff(diff_rows, diff_unchanged)
    packet_rows_by_sha: dict[str, list[dict]] = {}
    for packet_row in packet_rows:
        packet_rows_by_sha.setdefault(str(packet_row.get("sha256") or ""), []).append(packet_row)
    metadata_rows = [
        build_metadata_row(
            record=record,
            run_id=run_id,
            target_host=",".join(scope_hosts),
            packet_rows=[row for row in packet_rows_by_sha.get(record.sha256, []) if row.get("url") == record.url],
            provenance_rows=provenance_rows_by_url.get(record.url, []),
            library_root=library_root,
            generated_at=generated_at,
        )
        for record in records
    ]
    write_jsonl(root / "metadata.jsonl", metadata_rows)
    write_jsonl(root / "packets.jsonl", packet_rows)
    write_jsonl(root / "source_map_modules.jsonl", source_map_module_rows)
    write_jsonl(root / "page_context.jsonl", page_records)
    write_jsonl(root / "js_provenance.jsonl", (asdict(row) for row in provenance_rows))
    write_jsonl(root / "external_integrations.jsonl", (asdict(row) for row in external_integration_rows))
    write_jsonl(root / "diff.jsonl", diff_rows)
    write_jsonl(root / "evidence_ledger.jsonl", evidence_ledger_rows)
    # A bundle whose bytes are stored belongs in the library even while its source map
    # is still pending; a later resume adds a row once the map outcome changes.
    stored = {record.url for record in records if record.artifact_path or record.url in succeeded}
    existing_metadata = published_metadata_rows(library_metadata_path, run_id)
    existing_provenance = published_provenance_rows(library_provenance_path, run_id)
    new_metadata = [row for row in metadata_rows if row["url"] in stored
                    and metadata_identity(row) not in existing_metadata]
    new_provenance = [row for row in provenance_rows if row.js_url in stored
                      and provenance_identity(asdict(row)) not in existing_provenance]
    if new_metadata:
        append_jsonl(library_metadata_path, new_metadata)
    if new_provenance:
        append_jsonl(library_provenance_path, (asdict(row) for row in new_provenance))
    # An interrupted append or SQLite transaction can leave the JSONL ahead of
    # the index even when there are no rows left to append on this resume.
    if library_provenance_path.exists():
        check_output_space(js_info_db_path, 1024 * 1024)
        write_provenance_table(js_info_db_path, iter_jsonl(library_provenance_path))
        check_output_space(js_info_db_path, 0)
    if metadata_rows or packet_rows:
        check_output_space(js_info_db_path, 1024 * 1024)
        write_metadata_db(js_info_db_path, iter_jsonl(library_metadata_path), packet_rows)
        write_observations_table(js_info_db_path, iter_jsonl(library_observations_path))
        check_output_space(js_info_db_path, 0)
    integration_outputs = write_external_integration_index(integration_index_root, external_integration_rows)
    published_urls.extend(row["url"] for row in new_metadata if row["url"] not in published_urls)
    save_checkpoint()
    pending_urls = [url for url in normalized_urls if url not in succeeded]
    pending_path = root / "pending_urls.txt"
    write_text_atomic(pending_path, "".join(f"{url}\n" for url in pending_urls))
    limitations = {
        "pages_oversized": sum(row.get("page_scan_reason") == "bundle_memory" for row in page_records),
        "pages_unavailable": sum(row.get("page_scan_reason") not in (None, "bundle_memory") for row in page_records),
        "inline_scripts_truncated": sum(row.get("inline_scripts_truncated", 0) for row in page_records),
        "source_maps_too_large": sum(record.source_map_status == "too_large" for record in records),
        "source_map_modules_unpacketized": sum(row["packet_status"] == "truncated_by_budget" for row in source_map_module_rows),
        "source_map_scans_failed": sum(record.source_map_status == "scan_failed" for record in records),
        "sink_sites_capped": sum(record.sink_sites_truncated for record in records),
        "source_sites_capped": sum(record.source_sites_truncated for record in records),
    }
    ranked_artifacts = rank_source_sink_artifacts(records, limit=max(1, len(records)))
    unranked = sinks_without_named_input(records)
    collected = sum(bool(record.artifact_path) for record in records) + skipped_cached_urls
    status = ("incomplete" if pending_urls or any(limitations.values()) else
              "complete" if normalized_urls else "empty")
    manifest = {
        "coverage_state": {
            "status": status,
            "collected_count": collected,
            "partial_seed_counts": limitations,
            "pending_artifacts": [record.url for record in records if record.source_map_status in {"too_large", "scan_failed"}],
            "pending_pages": [row["page_url"] for row in page_records if row.get("page_scan_reason")],
            # --page reads one HTML response: <script src> plus modulepreload/preload links.
            "page_mode_limitation": (
                "page_mode_initial_scripts_only: lazy and route chunks (webpack/Next.js chunk maps) "
                "are not discovered; feed browser/proxy-observed chunk URLs with --input/--provenance-input"
            ) if args.page else "",
            "input_id": input_id,
            "intended_count": len(normalized_urls),
            "succeeded": succeeded,
            "retryable_failed": retryable_failed,
            "pending": pending_urls,
            "pause_reason": paused_reason,
            "action": ("Increase --source-map-module-limit, --source-map-max-packets, or "
                       "--source-map-max-expanded-bytes, then --resume; unchanged budgets stay paused"
                       if paused_reason == "module_budget" else
                       "Increase --source-map-max-bytes (or remove --source-map-parse-max-bytes) then --resume"
                       if paused_reason == "map_limit" else
                       "Increase --bundle-max-bytes for this bundle then --resume" if paused_reason == "bundle_memory" else
                       "Free space on every output filesystem then --resume" if paused_reason == "disk_floor" else ""),
            "checkpoint": str(checkpoint_path),
            "pending_input": str(pending_path),
        },
        "disk_free_floor_gib": args.disk_free_floor_gib,
        "program": args.program,
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "input": args.input,
        "page": args.page,
        "target_host": target_host,
        "scope_hosts": scope_hosts,
        "skipped_input": {"not_a_url": not_a_url, "not_script": not_script},
        "excluded_off_scope": {"total": sum(excluded_off_scope.values()), "by_host": excluded_off_scope},
        "config": config_summary,
        "root": str(root),
        "js_urls_seen": len(normalized_urls),
        "js_downloaded": sum(bool(record.artifact_path) for record in records),
        "js_unavailable": sum(not record.artifact_path for record in records),
        "cached_urls_skipped": skipped_cached_urls,
        "downloads_reused": reused_downloads,
        "chunk_sets_reused": reused_chunk_sets,
        "source_maps_downloaded": source_maps_downloaded,
        "source_maps_reused": source_maps_reused,
        "source_maps_too_large": source_maps_too_large,
        "source_map_parse_max_bytes": args.source_map_parse_max_bytes,
        "source_map_scans_failed": sum(record.source_map_status == "scan_failed" for record in records),
        "source_map_wayback": {
            "mode": args.source_map_wayback, "requests": wayback.requests, "bytes_read": wayback.bytes_read,
            "stopped_reason": wayback.stopped, "max_requests": args.source_map_wayback_max_requests,
            "max_captures": args.source_map_wayback_max_captures, "max_bytes": args.source_map_wayback_max_bytes,
            "max_total_bytes": args.source_map_wayback_max_total_bytes,
        },
        "historical_source_maps_recovered": sum(r.source_map_history.get("status") == "recovered" for r in records),
        "historical_source_maps_reused": sum(r.source_map_history.get("status") == "cached" for r in records),
        "historical_source_map_packets": sum(r.source_map_history.get("packet_count", 0) for r in records),
        "source_map_modules": len(source_map_module_rows),
        "source_map_packets": sum(record.source_map_packet_count for record in records),
        "source_map_packet_budgets": source_map_packet_budgets,
        "sink_site_hits": sum(len(record.sink_sites) for record in records) + sum(len(row["sink_sites"]) for row in source_map_module_rows),
        "sink_site_capped_artifacts": sum(record.sink_sites_truncated for record in records) + sum(row["sink_sites_truncated"] for row in source_map_module_rows),
        "source_site_hits": sum(len(record.source_sites) for record in records) + sum(len(row["source_sites"]) for row in source_map_module_rows),
        "source_site_capped_artifacts": sum(record.source_sites_truncated for record in records) + sum(row["source_sites_truncated"] for row in source_map_module_rows),
        # Which artifacts to open first. Ranked by attacker reach of the input
        # times consequence of the sink, NOT by hit count: a frequency ranking
        # puts library internals on top. Co-occurrence only, never a flow.
        "top_source_sink_artifacts": ranked_artifacts[:25],
        "source_sink_artifacts_total": len(ranked_artifacts),
        # What that list leaves out: these have sinks and no named input, so read them by hand.
        "sinks_without_named_input": unranked[:25],
        "sinks_without_named_input_total": len(unranked),
        "xss_census_is_not_a_surface_map": {
            "basis": "co-occurrence of two literal scans; NOT a data-flow edge",
            "blind_spots": list(XSS_CENSUS_BLIND_SPOTS),
            "run_alongside": "skills/xss/references/deterministic-surface-pass.md",
            "before_recording_a_zero": "that reference's definition-of-done",
        },
        "packets": len(packet_rows),
        "vendor_scripts_on_scoped_origin": sum(record.vendor_on_scoped_origin for record in records),
        "external_integrations": len(external_integration_rows),
        "diff": {**diff_summary, "path": str(root / "diff.jsonl")},
        "evidence_ledger": {
            "path": str(root / "evidence_ledger.jsonl"),
            "rows": len(evidence_ledger_rows),
            "source_site_rows": sum(row["kind"] == "source_site" for row in evidence_ledger_rows),
            "sink_site_rows": sum(row["kind"] == "sink_site" for row in evidence_ledger_rows),
        },
        "js_profile": {**profile_record, "path": str(profile_path)},
        "outputs": {
            "metadata": str(root / "metadata.jsonl"),
            "library_metadata": str(library_metadata_path),
            "packets": str(root / "packets.jsonl"),
            "source_map_modules": str(root / "source_map_modules.jsonl"),
            "page_context": str(root / "page_context.jsonl"),
            "js_provenance": str(root / "js_provenance.jsonl"),
            "library_provenance": str(library_provenance_path),
            "library_observations": str(library_observations_path),
            "js_info_db": str(js_info_db_path),
            "external_integrations": str(root / "external_integrations.jsonl"),
            "diff": str(root / "diff.jsonl"),
            "evidence_ledger": str(root / "evidence_ledger.jsonl"),
            "profile": str(profile_path),
            "integration_index": integration_outputs,
            "ledger": str(ledger_path),
            "library": str(library_root),
            "downloads": str(downloads_dir),
            "source_maps": str(source_maps_dir),
            "chunks": str(library_chunks_dir),
            "packet_dir": str(packets_dir),
        },
    }
    write_text_atomic(root / "manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(json.dumps(manifest, indent=2, sort_keys=True))
    print(f"[js_analyzer] {status}: {collected} of {len(normalized_urls)} script(s) collected, {len(pending_urls)} pending"
          + "".join(f"; {count} {reason}" for reason, count in sorted(Counter(retryable_failed.values()).items()))
          + (f" (limit: {paused_reason})" if paused_reason else "")
          + "".join(f"; page not read: {row['page_url']} ({row['page_scan_reason']})"
                    for row in page_records if row.get("page_scan_reason"))
          + ("" if collected or packet_rows else "; nothing was collected, so this is not a result"), file=sys.stderr)
    if not (collected or packet_rows):  # an archived source map counts as a result
        return 1
    return 3 if status == "incomplete" else 0


def _command_observe(args: argparse.Namespace) -> int:
    library_root, config_summary = args._library_paths
    preflight_library_paths(library_root)
    observations_path = library_root / "observations.jsonl"
    js_info_db_path = library_root / "js_info.sqlite"
    input_path = Path(args.input).expanduser()
    rows = read_jsonl(input_path)
    if not rows:
        raise SystemExit(f"no observation rows found in {input_path}")
    normalized_rows = append_observations(
        observations_path=observations_path,
        db_path=js_info_db_path,
        rows=rows,
    )
    manifest = {
        "program": args.program,
        "config": config_summary,
        "observations_added": len(normalized_rows),
        "outputs": {
            "library_observations": str(observations_path),
            "js_info_db": str(js_info_db_path),
        },
    }
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


_library_lock_handles: set = set()


def _close_inherited_library_locks() -> None:
    # Close, never unlock: an inherited flock refers to the owner's open file
    # description, so LOCK_UN here would release the live writer's lock.
    for handle in _library_lock_handles:
        handle.close()
    _library_lock_handles.clear()


os.register_at_fork(after_in_child=_close_inherited_library_locks)


def _with_library_lock(library_root: Path, operation, args: argparse.Namespace) -> int:
    # A stable lock inode must not be removed or replaced while writers run.
    # Older versions do not acquire it and must be externally fenced.
    preflight_library_paths(library_root)
    lock_path = library_root / ".js-writer.lock"
    preflight_artifact_paths(lock_path)
    library_root.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as handle:
        _library_lock_handles.add(handle)
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                return operation(args)
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            _library_lock_handles.discard(handle)


def command_inventory(args: argparse.Namespace) -> int:
    _validate_inventory_args(args)
    args._inventory_run_id = args.run_id or f"js-{utc_stamp()}"
    args._inventory_paths = resolve_inventory_paths(args, args._inventory_run_id)
    root, library_root, index_root, _ = args._inventory_paths
    preflight_inventory_paths(root, library_root, index_root)
    return _with_library_lock(library_root, _command_inventory, args)


def command_observe(args: argparse.Namespace) -> int:
    args._library_paths = resolve_library_root(args)
    library_root, _ = args._library_paths
    return _with_library_lock(library_root, _command_observe, args)


def command_adopt(args: argparse.Namespace) -> int:
    library_root, _ = resolve_library_root(args)
    preflight_library_paths(library_root, inventory=True)
    return js_adopt.adopt(sys.modules[__name__], args, library_root)     # it takes the library lock batch by batch


def command_tidy(args: argparse.Namespace) -> int:
    library_root, _ = resolve_library_root(args)
    preflight_library_paths(library_root, inventory=True)
    return js_adopt.tidy(sys.modules[__name__], args, library_root)


def command_find(args: argparse.Namespace) -> int:
    args._library_paths = resolve_library_root(args)
    return js_adopt.find(args, args._library_paths[0])


def tidy_afterwards(args: argparse.Namespace) -> None:
    """Whoever just worked with a program's JavaScript also gets its saved files stored. Trouble here never changes their result."""
    library_root = args._inventory_paths[1] if args.command == "inventory" else args._library_paths[0]
    try:
        js_adopt.start_tidy(args.program, library_root)
    except OSError as exc:
        print(f"[js_analyzer] couldn't start storing the JavaScript saved in Shared: {exc}", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="JavaScript inventory and deep-review packet builder")
    sub = parser.add_subparsers(dest="command", required=True)

    inv = sub.add_parser("inventory", help="Collect/download/hash/chunk JavaScript and write agent packets")
    inv.add_argument("program", help="Program name, e.g. canva")
    inv.add_argument("--input", help="File of JavaScript URLs; non-JS suffixes and off-scope hosts need observed script --provenance-input (an in-scope executing page for off-scope hosts) and a 2xx JavaScript response")
    inv.add_argument("--page", help="Page URL to fetch; extracts script[src] and modulepreload/preload-as-script links (initial scripts only, not lazy chunks)")
    inv.add_argument("--page-context", default="", help="Short context such as login/auth, billing, editor")
    inv.add_argument("--target-host", action="append", help="Host or parent domain in scope; repeat for several hosts. Off-scope scripts are kept only when an in-scope page executed them; dropped ones are counted per host in the manifest")
    inv.add_argument("--run-id", help="Stable run id")
    inv.add_argument("--resume", action="store_true", help="Resume a partial run from its checkpoint; requires the same input and run id")
    inv.add_argument("--output-root", help="Override output root")
    inv.add_argument("--library-root", help="Override shared JS library root")
    inv.add_argument("--config", help="Optional JSON config for default roots")
    inv.add_argument("--integration-index-root", help="Override external integration index root")
    inv.add_argument("--provenance-input", help="Optional JSONL mapping JS URLs to page/proxy/flow provenance")
    inv.add_argument("--provenance-source", help="Source label for provenance rows, e.g. ryushe-proxy, katana, playwright")
    inv.add_argument("--refresh", action="store_true", help="Refetch URLs even when the cached fetch is less than seven days old")
    inv.add_argument(
        "--skip-cached-processing",
        action="store_true",
        help="For exact URL aliases with a successful fetch at most seven days old and an existing cached artifact, skip processing and metadata updates; stale or unknown entries are fetched",
    )
    inv.add_argument("--limit", type=int, help="Maximum JS URLs per run; remaining URLs are written to pending_urls.txt")
    inv.add_argument("--disk-free-floor-gib", type=float, default=5.0,
                     help="Pause before the next URL if output or library filesystem has less free space (default: 5 GiB; 0 disables)")
    inv.add_argument(
        "--header",
        action="append",
        metavar="NAME: VALUE",
        help="Extra request header sent with every JS/page/source-map fetch; "
             "repeatable. Use for program-mandated attribution headers.",
    )
    inv.add_argument("--timeout", type=int, default=20)
    inv.add_argument("--bundle-max-bytes", type=int, default=64 * 1024 * 1024,
                     help="Per-bundle in-memory read limit; a larger bundle stays pending while the rest go on, raise after resource review")
    inv.add_argument("--delay", type=float, default=0.0, help="Seconds between requests to a host (default: the shared 15 per second); a 429 or Retry-After waits longer")
    inv.add_argument(
        "--source-maps",
        choices=("auto", "off"),
        default="auto",
        help="Fetch and unpack in-scope source maps referenced by collected JavaScript (default: auto)",
    )
    inv.add_argument(
        "--source-map-max-bytes",
        type=int,
        default=64 * 1024 * 1024,
        help="Maximum bytes to read from one source map before recording it as too large",
    )
    inv.add_argument(
        "--source-map-module-limit",
        type=int,
        default=500,
        help="Maximum embedded source modules to turn into review packets; all module names remain inventoried",
    )
    inv.add_argument("--source-map-parse-max-bytes", type=int, default=None,
                     help="Optional explicit UTF-8 bundle byte cap; default parses full bundle in a resource-fenced child above 8 MiB; response headers bypass parsing")
    inv.add_argument("--source-map-max-packets", type=int, default=1000, help="Maximum source-map review packets per bundle")
    inv.add_argument("--source-map-wayback", choices=("off", "auto"), default="auto", help="Automatically try bounded historical map/bundle recovery when live source maps are missing, unavailable or invalid (default: auto); sends original asset URLs to Internet Archive without program headers; use off when archive disclosure is prohibited; --source-maps off also disables archive work")
    inv.add_argument("--source-map-wayback-max-requests", type=int, default=20, help="Maximum archive requests for the entire run")
    inv.add_argument("--source-map-wayback-max-captures", type=int, default=2, help="Maximum exact CDX rows per asset lookup; not an exhaustive or latest-capture search")
    inv.add_argument("--source-map-wayback-max-bytes", type=int, default=8 * 1024 * 1024, help="Maximum bytes per archived response (CDX additionally capped at 256 KiB)")
    inv.add_argument("--source-map-wayback-max-total-bytes", type=int, default=32 * 1024 * 1024, help="Maximum archive response bytes for the entire run")
    inv.add_argument("--source-map-max-expanded-bytes", type=int, default=64 * 1024 * 1024, help="Maximum embedded source bytes materialized per bundle")
    inv.add_argument("--chunk-size", type=int, default=60000)
    inv.add_argument("--chunk-overlap", type=int, default=500)
    inv.add_argument("--sink-per-rule", type=int, default=DEFAULT_SINK_PER_RULE,
                     help="Individual sink-site pointers kept per signature per artifact (default: uncapped); when a limit is given, near-identical sites in one chunk-sized region share a slot and the rest are spread across regions")
    inv.add_argument("--sink-max-hits", type=int, default=DEFAULT_SINK_MAX_HITS,
                     help="Individual sink-site pointers kept per artifact across all signatures (default: uncapped)")
    inv.add_argument("--js-profile", choices=("auto", "chunked", "standard"), default="auto",
                     help="JavaScript handling profile to record: auto-detect chunked runtime evidence by default, or set an explicit chunked/standard override")
    inv.set_defaults(func=command_inventory)

    observe = sub.add_parser("observe", help="Append reviewed JS observations and index them in js_info.sqlite")
    observe.add_argument("program", help="Program name, e.g. canva")
    observe.add_argument("--input", required=True, help="JSONL file containing JS observation rows")
    observe.add_argument("--library-root", help="Override shared JS library root")
    observe.add_argument("--config", help="Optional JSON config for default roots")
    observe.set_defaults(func=command_observe)

    adopt = sub.add_parser("adopt", help="Move JavaScript we already hold (run scratch, old pulls) into the library, offline; big files leave a link behind")
    adopt.add_argument("program", help="Program name, e.g. canva")
    adopt.add_argument("--from", dest="source", required=True, metavar="FOLDER", help="Folder to take .js, .mjs, .cjs, .jsx and .map files from")
    adopt.add_argument("--apply", action="store_true", help="Do it; without this it only says what it would do")
    adopt.add_argument("--quiet-hours", type=float, default=24, help="Files changed in the last N hours get stored but don't become links yet, a run may still use them (default: 24)")
    adopt.add_argument("--show-ours", action="store_true", help="List the files left behind because they are our own scripts")
    adopt.add_argument("--run-id", help="Name for this move in the library's records")
    adopt.add_argument("--library-root", help="Override shared JS library root")
    adopt.add_argument("--config", help="Optional JSON config for default roots")
    adopt.set_defaults(func=command_adopt, keep_free=js_adopt.KEEP_FREE)

    tidy = sub.add_parser("tidy", help="Store the JavaScript this program has saved in Shared. inventory, observe and find start it in the background, so you rarely need it")
    tidy.add_argument("program", help="Program name, e.g. canva")
    tidy.add_argument("--everything", action="store_true", help="Look at every file again, not only what changed since the last tidy")
    tidy.add_argument("--quiet-hours", type=float, default=24, help="Files changed in the last N hours get stored but stay where they are (default: 24)")
    tidy.set_defaults(func=command_tidy, keep_free=js_adopt.KEEP_FREE, library_root=None, config=None)

    find = sub.add_parser("find", help="Find a stored script by part of its address, its old path (run, folder, file name) or its sha256")
    find.add_argument("program", help="Program name, e.g. canva")
    find.add_argument("text", help="Any part of the address, path or sha256")
    find.add_argument("--library-root", help="Override shared JS library root")
    find.add_argument("--config", help="Optional JSON config for default roots")
    find.set_defaults(func=command_find)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "inventory" and not args.input and not args.page:
        raise SystemExit("inventory requires --input and/or --page")
    token = OUTPUT_FLOOR.set(0)
    bundle_token = BUNDLE_MEMORY_LIMIT.set(64 * 1024 * 1024)
    try:
        code = args.func(args)
        if args.command in {"inventory", "observe", "find"}:
            tidy_afterwards(args)
        return code
    except DiskFloorPause as exc:
        print(f"JS publication paused: {exc}; free space above --disk-free-floor-gib and --resume", file=sys.stderr)
        return 2
    finally:
        OUTPUT_FLOOR.reset(token)
        BUNDLE_MEMORY_LIMIT.reset(bundle_token)


if __name__ == "__main__":
    raise SystemExit(main())
