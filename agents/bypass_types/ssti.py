"""
SSTI (Server-Side Template Injection) bypass module.

Injects arithmetic expressions that template engines evaluate. Looks for
the computed result in the response body to confirm. The product is high-entropy
(1337*7331 = 9801547) because a short one such as 49 occurs naturally in large
bodies (minified bundles, locale keys) and produced a baseline-identical false lead.

Supported engine probes:
  Engine          Syntax          Result marker
  ─────────────── ─────────────── ─────────────
  Jinja2 / Twig   {{1337*7331}}         9801547
  Jinja2 (str)    {{7*'7'}}       7777777  (Jinja2) / 49 (Twig)
  Freemarker      ${1337*7331}          9801547
  JSP EL          ${1337*7331}          9801547  (same probe, different engine)
  Velocity        #set($x=1337*7331)$x  9801547
  ERB (Ruby)      <%= 1337*7331 %>      9801547
  Slim / Pug      #{1337*7331}          9801547
  Razor (.NET)    @(1337*7331)          9801547
  Mako            ${1337*7331}          9801547
  Smarty          {1337*7331}           9801547
  Pebble          {{1337*7331}}         9801547
  Groovy          ${1337*7331}          9801547

Injection points:
  - All query parameters
  - Path segments (if param=None and URL contains template-like segments)
"""

import asyncio
import re
from typing import Optional
from urllib.parse import urlparse, parse_qs

import httpx

from . import BypassResult

try:
    from scope_validator import ScopeValidator
except ImportError:
    ScopeValidator = None
try:
    from rate_limiter import RateLimiter
except ImportError:
    RateLimiter = None

# ---------------------------------------------------------------------------
# Payloads
# ---------------------------------------------------------------------------

# 1337*7331 = 9801547. FreeMarker (and other number formatters) group digits by
# locale, so ${1337*7331} renders 9,801,547 (en_US), 9.801.547 (de), 9 801 547
# 9'801'547 or 9’801’547 (de-CH); allow one separator between the digit groups.
_PRODUCT = r"\b9[,.\u00a0\u202f'\u2019 ]?801[,.\u00a0\u202f'\u2019 ]?547\b"

# (category/engine, expression, expected_result_pattern)
_PROBES: list[tuple[str, str, str]] = [
    ("jinja2_twig",   "{{1337*7331}}",                _PRODUCT),
    ("jinja2_str",    "{{7*'7'}}",                   r"\b7{7}\b"),      # Jinja2 string repetition; Twig's 49 is left to the arithmetic probe
    ("freemarker",    "${1337*7331}",                 _PRODUCT),
    ("velocity",      "#set($x=1337*7331)${x}",      _PRODUCT),
    ("erb_ruby",      "<%= 1337*7331 %>",            _PRODUCT),
    ("slim_pug",      "#{1337*7331}",                _PRODUCT),
    ("razor_dotnet",  "@(1337*7331)",                _PRODUCT),
    ("smarty",        "{1337*7331}",                 _PRODUCT),
    ("generic_dollar","${1337*7331}",                _PRODUCT),
    ("generic_at",    "@{1337*7331}",                _PRODUCT),
    # Deeper probes — look for config/class objects (confirms Jinja2/Python)
    ("jinja2_config", "{{config}}",                  r"Config|SECRET|DEBUG|SQLALCHEMY"),
    ("jinja2_request","{{request}}",                 r"Request|environ|werkzeug|flask"),
    ("jinja2_class",  "{{''.__class__}}",            r"<class 'str'>|type 'str'"),
]

# ---------------------------------------------------------------------------
# SSTIBypass
# ---------------------------------------------------------------------------

class SSTIBypass:
    name = "SSTI"
    description = "Server-Side Template Injection"
    requires_param = False

    async def detect(
        self,
        target: str,
        client: httpx.AsyncClient,
        limiter,
    ) -> bool:
        """Quick check: inject {{1337*7331}} into first param, look for 9801547."""
        qs = parse_qs(urlparse(target).query)
        if not qs:
            return False
        param = next(iter(qs))
        sep = "&" if "?" in target else "?"
        url = f"{target}{sep}{param}={{{{1337*7331}}}}"
        try:
            async with limiter.http():
                resp = await client.get(url)
                limiter.adapt_to_response(resp)
                return bool(re.search(_PRODUCT, resp.text))
        except httpx.RequestError:
            return False

    async def scan(
        self,
        target: str,
        client: httpx.AsyncClient,
        sem: asyncio.Semaphore,
        limiter,
        param: Optional[str] = None,
    ) -> list[BypassResult]:
        # Collect injection params
        parsed = urlparse(target)
        qs = parse_qs(parsed.query)

        if param:
            params = [param]
        elif qs:
            params = list(qs.keys())
        else:
            # No query params — inject directly into path (common with some frameworks)
            params = ["_ssti_probe"]

        tasks: list[tuple[str, str, str, str, str]] = []  # param, engine, URL, expression, pattern
        for p in params:
            for engine, expr, pattern in _PROBES:
                sep = "&" if "?" in target else "?"
                url = f"{target}{sep}{p}={expr}"
                tasks.append((p, engine, url, expr, pattern))

        coros = [
            self._probe(param_name, engine, url, expr, pattern, target, client, sem, limiter)
            for param_name, engine, url, expr, pattern in tasks
        ]
        raw = await asyncio.gather(*coros, return_exceptions=True)

        results: list[BypassResult] = []
        for (param_name, engine, url, expr, pattern), result in zip(tasks, raw):
            if isinstance(result, (Exception, asyncio.CancelledError)):
                results.append(BypassResult(
                    success=False, vuln_type="ssti", technique="param_injection",
                    category=engine, payload=f"{param_name}={expr}", url=url,
                    status_code=0, evidence="", note=f"error: {type(result).__name__}",
                ))
            else:
                results.append(result)
        return results

    async def _probe(
        self,
        param_name: str,
        engine: str,
        url: str,
        expr: str,
        pattern: str,
        target: str,
        client: httpx.AsyncClient,
        sem: asyncio.Semaphore,
        limiter,
    ) -> BypassResult:

        async with sem:
            try:
                async with limiter.http():
                    resp = await client.get(url)
                    limiter.adapt_to_response(resp)
            except httpx.RequestError as e:
                return BypassResult(
                    success=False, vuln_type="ssti", technique="param_injection",
                    category=engine, payload=f"{param_name}={expr}", url=url,
                    status_code=0, evidence="", note=f"request_error: {type(e).__name__}",
                )

        matched = bool(re.search(pattern, resp.text, re.IGNORECASE))
        note = f"engine: {engine}" if matched else ""

        return BypassResult(
            success=matched,
            vuln_type="ssti",
            technique="param_injection",
            category=engine,
            payload=f"{param_name}={expr}",
            url=url,
            status_code=resp.status_code,
            evidence=resp.text[:300],
            note=note,
        )
