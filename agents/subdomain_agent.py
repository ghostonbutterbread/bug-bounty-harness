"""
Old subdomain enumerator that probes without a rate limit; use recon-ry, subfinder or assetfinder via bounty-tools.

Multi-source aggregation with takeover detection.

Phases:
  1. COLLECT  — passive APIs, brute-force wordlist, JS/HTML extraction, local files
  2. AGGREGATE — dedup via set + anew/uro if available
  3. PROBE    — httpx async probing (status, title, IP, content-length)
  4. ORGANIZE  — write structured output files
  5. TAKEOVER  — fingerprint dead subs against known vulnerable service patterns

Usage:
    python3 subdomain_agent.py --target example.com --program example
    python3 subdomain_agent.py --target example.com --program example \\
        --wordlist "$HARNESS_WORDLISTS/commonspeak2/subdomains.txt" \\
        --use-apis crtsh,otx,bufferover,urlscan,rdap,whoxy
"""

import argparse
import asyncio
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import unicodedata
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import socket

import requests

try:
    import idna
    if __package__:
        from .scope_validator import ScopeValidator, _safe_host, _extract_host
    else:
        from scope_validator import ScopeValidator, _safe_host, _extract_host
except ImportError as exc:
    ScopeValidator = None
    _scope_import_error = exc
else:
    _scope_import_error = None
try:
    from rate_limiter import RateLimiter, DEFAULT_TARGET_RPS
except ImportError:
    RateLimiter = None
    DEFAULT_TARGET_RPS = 15.0
try:
    from recon_store import record_recon_artifacts
except ImportError:
    record_recon_artifacts = None

# ---------------------------------------------------------------------------
# Config / constants
# ---------------------------------------------------------------------------

RECON_BASE = Path.home() / "Shared" / "bounty_recon"

TAKEOVER_FINGERPRINTS: dict[str, list[str]] = {
    "github-pages":    ["There isn't a GitHub Pages site here",
                        "For root URLs (like http://example.com/) you must provide an index"],
    "heroku":          ["No such app", "herokucdn.com/error-pages/no-such-app.html"],
    "aws-s3":          ["NoSuchBucket", "The specified bucket does not exist"],
    "cloudfront":      ["Bad request.", "ERROR: The request could not be satisfied"],
    "fastly":          ["Fastly error: unknown domain"],
    "shopify":         ["Sorry, this shop is currently unavailable.",
                        "Only one step left!"],
    "tumblr":          ["There's nothing here.", "Whatever you were looking for doesn't live here"],
    "wordpress":       ["Do you want to register"],
    "sendgrid":        ["The provided host name is not valid for this server"],
    "mailgun":         ["mailgun"],
    "stripe":          ["Activate your Stripe account"],
    "ghost":           ["The thing you were looking for is no longer here"],
    "helpjuice":       ["We could not find what you're looking for"],
    "helpscout":       ["No settings were found for this company"],
    "cargo":           ["If you're moving your domain away from Cargo you must make this configuration"],
    "feedpress":       ["The feed has not been found."],
    "surveysparrow":   ["Account not found"],
    "readme-io":       ["Project doesnt exist..."],
    "acquia":          ["Web Site Not Found"],
    "agile-crm":       ["Sorry, this page is no longer available"],
    "airee":           ["Ошибка. Сервис Айри.рф не работает"],
    "anima":           ["is not registered in Anima"],
    "pingdom":         ["This public status page has not been claimed"],
    "tave":            ["This page is no longer available"],
    "teamwork":        ["Oops - We didn't find your site."],
    "thinkific":       ["You may have mistyped the address or the page may have moved"],
    "tictail":         ["Building a brand new site"],
    "campaignmonitor": ["Trying to access your account?"],
    "canny":           ["There is no such company. Did you enter the right URL?"],
    "desk":            ["Please try again or try Desk.com free for 14 days"],
    "launchrock":      ["It looks like you may have taken a wrong turn somewhere"],
    "statuspage-io":   ["You are being redirected"],
    "surge-sh":        ["project not found"],
    "uberflip":        ["Non-Existing Domain"],
    "unbounce":        ["The requested URL was not found on this server"],
    "uservoice":       ["This UserVoice subdomain is currently available"],
    "vend":            ["Looks like you've traveled too far into cyberspace"],
    "wishpond":        ["https://www.wishpond.com/404"],
    "zendesk":         ["Help Center Closed", "Redirecting to https://www.zendesk.com"],
}

MUTATION_PREFIXES = [
    "dev", "dev2", "staging", "stage", "stg", "uat", "qa", "test", "testing",
    "prod", "production", "preprod", "pre-prod", "sandbox", "demo",
    "api", "api2", "api-v1", "api-v2", "rest", "graphql",
    "admin", "dashboard", "portal", "panel", "backoffice", "internal",
    "mail", "smtp", "webmail", "email",
    "cdn", "static", "assets", "media", "img", "images",
    "blog", "forum", "help", "support", "docs", "wiki",
    "vpn", "remote", "ssh", "ftp", "sftp",
    "corp", "intranet", "extranet", "private",
    "mobile", "m", "app", "apps",
    "beta", "alpha", "canary", "preview",
    "status", "monitor", "metrics", "grafana", "kibana", "jenkins", "jira",
    "git", "gitlab", "github", "bitbucket",
    "auth", "login", "sso", "oauth", "idp",
    "shop", "store", "checkout", "payment", "billing",
    "legacy", "old", "v1", "v2", "new",
    "us", "eu", "uk", "ap", "asia", "aws", "gcp",
]


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class ProbeResult:
    subdomain: str
    url: str
    status: int
    title: str
    content_length: int
    ip: str
    redirect_url: str
    source: str
    probed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ---------------------------------------------------------------------------
# Source collectors
# ---------------------------------------------------------------------------

class SubdomainCollector:
    def __init__(self, target: str, program: str, use_apis: list[str],
                 wordlist: Optional[str], verbose: bool = False):
        self.target = canonical_hostname(target)
        self.program = program
        self.use_apis = use_apis
        self.wordlist = wordlist
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers["User-Agent"] = (
            "Mozilla/5.0 (compatible; subdomain-recon/1.0)"
        )

        # Load scope
        if ScopeValidator is None:
            raise RuntimeError("Scope validator unavailable; provision dependencies from requirements.txt and retry") from _scope_import_error
        if program and ScopeValidator is not None:
            self.scope = ScopeValidator(program)
        else:
            self.scope = None

        # Third-party recon providers (crt.sh, OTX, urlscan...) stay deliberately
        # slow: their published quotas, not the program's rate, govern them.
        self.limiter = RateLimiter(requests_per_second=float(os.getenv("SUBAGENT_RPS", "5"))) if RateLimiter else None
        # In-scope target traffic runs at the program pace instead.
        self.target_limiter = (
            RateLimiter(requests_per_second=float(os.getenv("SUBAGENT_TARGET_RPS", str(DEFAULT_TARGET_RPS))))
            if RateLimiter
            else None
        )

    def is_in_scope(self, url: str) -> bool:
        """Honor exclusions even if no allow entries are available."""
        if not self.scope:
            return True
        if self.scope.is_out_of_scope(url):
            return False
        return self.scope.is_empty() or self.scope.is_in_scope(url)

    def accept_name(self, name: str, *, wildcard: bool = False) -> str:
        if wildcard and isinstance(name, str) and name.startswith('*.'):
            name = name[2:]
        try:
            host = canonical_hostname(name)
        except ValueError:
            self.log('rejected invalid provider hostname')
            return ''
        return host if is_target_host(host, self.target) else ''

    def log(self, msg: str) -> None:
        if self.verbose:
            print(f"  [collect] {msg}")

    # --- crt.sh ---
    def from_crtsh(self) -> set[str]:
        subs: set[str] = set()
        try:
            self.log("querying crt.sh ...")
            if self.limiter:
                self.limiter.wait()
            r = self.session.get(
                "https://crt.sh/",
                params={"q": f"%.{self.target}", "output": "json"},
                timeout=30,
            )
            if r.status_code == 200:
                for entry in r.json():
                    names = entry.get("name_value", "")
                    for name in names.split("\n"):
                        host = self.accept_name(name, wildcard=True)
                        if host:
                            subs.add(host)
            self.log(f"crt.sh → {len(subs)} subs")
        except Exception as e:
            print(f"  [warn] crt.sh failed: {e}")
        return subs

    # --- AlienVault OTX ---
    def from_otx(self) -> set[str]:
        subs: set[str] = set()
        try:
            self.log("querying AlienVault OTX ...")
            page = 1
            while True:
                if self.limiter:
                    self.limiter.wait()
                r = self.session.get(
                    f"https://otx.alienvault.com/api/v1/indicators/domain/"
                    f"{self.target}/passive_dns",
                    params={"page": page, "limit": 500},
                    timeout=30,
                )
                if r.status_code != 200:
                    break
                data = r.json()
                records = data.get("passive_dns", [])
                if not records:
                    break
                for rec in records:
                    hostname = self.accept_name(rec.get("hostname", ""), wildcard=True)
                    if hostname:
                        subs.add(hostname)
                if not data.get("has_next"):
                    break
                page += 1
                time.sleep(0.5)
            self.log(f"OTX → {len(subs)} subs")
        except Exception as e:
            print(f"  [warn] OTX failed: {e}")
        return subs

    # --- Bufferover ---
    def from_bufferover(self) -> set[str]:
        subs: set[str] = set()
        try:
            self.log("querying Bufferover ...")
            if self.limiter:
                self.limiter.wait()
            r = self.session.get(
                f"https://dns.bufferover.run/dns",
                params={"q": f".{self.target}"},
                timeout=20,
            )
            if r.status_code == 200:
                data = r.json()
                for record in data.get("FDNS_A", []) + data.get("RDNS", []):
                    parts = record.split(",")
                    hostname = self.accept_name(parts[-1])
                    if hostname:
                        subs.add(hostname)
            self.log(f"Bufferover → {len(subs)} subs")
        except Exception as e:
            print(f"  [warn] Bufferover failed: {e}")
        return subs

    # --- URLScan ---
    def from_urlscan(self) -> set[str]:
        subs: set[str] = set()
        try:
            self.log("querying URLScan ...")
            if self.limiter:
                self.limiter.wait()
            r = self.session.get(
                "https://urlscan.io/api/v1/search/",
                params={"q": f"domain:{self.target}", "size": 10000},
                timeout=30,
            )
            if r.status_code == 200:
                for result in r.json().get("results", []):
                    task = result.get("task", {})
                    page = result.get("page", {})
                    for key in ("domain", "apex"):
                        val = self.accept_name(page.get(key, ""))
                        if val:
                            subs.add(val)
                    sub = self.accept_name(_urlscan_task_host(task.get("url", "")))
                    if sub:
                        subs.add(sub)
            self.log(f"URLScan → {len(subs)} subs")
        except Exception as e:
            print(f"  [warn] URLScan failed: {e}")
        return subs

    # --- RDAP ---
    def from_rdap(self) -> set[str]:
        """RDAP gives registration info — less useful for subdomain enum but
        we mine nameservers + related entities."""
        subs: set[str] = set()
        try:
            self.log("querying RDAP ...")
            if self.limiter:
                self.limiter.wait()
            r = self.session.get(
                f"https://rdap.org/domain/{self.target}",
                timeout=20,
            )
            if r.status_code == 200:
                data = r.json()
                # Sometimes related subdomains show up in nameserver entries
                for ns in data.get("nameservers", []):
                    ldhName = self.accept_name(ns.get("ldhName", ""))
                    if ldhName and ldhName != self.target:
                        subs.add(ldhName)
            self.log(f"RDAP → {len(subs)} subs")
        except Exception as e:
            print(f"  [warn] RDAP failed: {e}")
        return subs

    # --- Whoxy ---
    def from_whoxy(self) -> set[str]:
        subs: set[str] = set()
        api_key = os.getenv("WHOXY_API_KEY", "")
        if not api_key:
            self.log("Whoxy skipped (no WHOXY_API_KEY)")
            return subs
        try:
            self.log("querying Whoxy ...")
            if self.limiter:
                self.limiter.wait()
            r = self.session.get(
                "https://api.whoxy.com/",
                params={"key": api_key, "reverse": "whois",
                        "keyword": self.target, "mode": "mini"},
                timeout=30,
            )
            if r.status_code == 200:
                # Whoxy returns JSON with search results — mine domain names
                data = r.json()
                for entry in data.get("search_result", []):
                    domain = self.accept_name(entry.get("domain_name", ""))
                    if domain:
                        subs.add(domain)
            self.log(f"Whoxy → {len(subs)} subs")
        except Exception as e:
            print(f"  [warn] Whoxy failed: {e}")
        return subs

    # --- Wordlist brute-force ---
    def from_wordlist(self) -> set[str]:
        subs: set[str] = set()
        if not self.wordlist:
            return subs
        wl_path = Path(self.wordlist).expanduser()
        if not wl_path.exists():
            print(f"  [warn] Wordlist not found: {wl_path}")
            return subs
        try:
            self.log(f"loading wordlist {wl_path} ...")
            count = 0
            with open(wl_path) as f:
                for line in f:
                    word = line.strip()
                    if word and not word.startswith("#"):
                        subs.add(f"{word}.{self.target}")
                        count += 1
            self.log(f"Wordlist → {count} candidates")
        except Exception as e:
            print(f"  [warn] Wordlist failed: {e}")
        return subs

    # --- Alteration mutations ---
    def from_mutations(self, known_subs: set[str]) -> set[str]:
        """Generate mutations from known subs + add common prefixes to base domain."""
        subs: set[str] = set()
        # Prefix mutations on base domain
        for prefix in MUTATION_PREFIXES:
            subs.add(f"{prefix}.{self.target}")
        # Prefix mutations on known subs (one level deep)
        for sub in list(known_subs)[:200]:  # cap to avoid explosion
            parts = sub.split(".")
            if len(parts) > 2:
                base = ".".join(parts[1:])
                first = parts[0]
                for prefix in ["dev", "staging", "test", "api", "old", "new", "v2"]:
                    subs.add(f"{prefix}-{first}.{base}")
                    subs.add(f"{first}-{prefix}.{base}")
        self.log(f"Mutations → {len(subs)} candidates")
        return subs

    # --- JS file extraction ---
    def from_js_files(self) -> set[str]:
        subs: set[str] = set()
        js_list = RECON_BASE / self.program / "ghost" / "recon" / "js_files.txt"
        if not js_list.exists():
            return subs
        try:
            self.log(f"parsing JS file list: {js_list}")
            pattern = re.compile(
                r'(?:https?://)?([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\.'
                + re.escape(self.target) + r')'
            )
            with open(js_list) as f:
                js_urls = [line.strip() for line in f if line.strip()]
            # Every collected JS file is parsed: the list is the discovery
            # surface, so a count cap would silently drop in-scope subdomains.
            failed: list[str] = []
            for js_url in js_urls:
                host = _extract_host(js_url)
                if not is_safe_url(js_url) or not is_target_host(host, self.target) or not self.is_in_scope(js_url):
                    continue
                if self.target_limiter:
                    self.target_limiter.wait_for_host(host or self.target)
                try:
                    r = self.session.get(js_url, timeout=10, allow_redirects=False)
                    if self.target_limiter:
                        # Pace alone has no backoff: a 429 or Retry-After from
                        # the target must slow this loop, not just meter it.
                        self.target_limiter.adapt_to_response(r)
                    for m in pattern.finditer(r.text):
                        subs.add(m.group(1).lower())
                except Exception as exc:
                    failed.append(type(exc).__name__)
            self.log(f"JS extraction → {len(subs)} subs")
            if failed:
                print(f"  [warn] JS extraction missed {len(failed)} of {len(js_urls)} files ({', '.join(sorted(set(failed)))})")
        except OSError:
            raise
        except Exception as e:
            print(f"  [warn] JS extraction failed: {e}")
        return subs

    # --- Local urls.txt extraction ---
    def from_local_urls(self) -> set[str]:
        subs: set[str] = set()
        urls_file = RECON_BASE / self.program / "ghost" / "recon" / "urls.txt"
        if not urls_file.exists():
            return subs
        try:
            self.log(f"parsing local urls.txt: {urls_file}")
            pattern = re.compile(
                r'([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\.'
                + re.escape(self.target) + r')'
            )
            with open(urls_file) as f:
                for line in f:
                    for m in pattern.finditer(line):
                        subs.add(m.group(1).lower())
            self.log(f"Local URLs → {len(subs)} subs")
        except Exception as e:
            print(f"  [warn] Local URL extraction failed: {e}")
        return subs

    # --- Wayback Machine ---
    def from_wayback(self) -> set[str]:
        subs: set[str] = set()
        try:
            self.log("querying Wayback CDX ...")
            if self.limiter:
                self.limiter.wait()
            r = self.session.get(
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": f"*.{self.target}/*",
                    "output": "json",
                    "fl": "original",
                    "collapse": "urlkey",
                    "limit": 50000,
                },
                timeout=60,
            )
            if r.status_code == 200:
                data = r.json()
                if not isinstance(data, list):
                    self.log(f"Wayback returned error: {data}")
                    return subs
                for row in data[1:]:  # skip header
                    url = row[0] if row else ""
                    host = self.accept_name(_extract_host(url))
                    if host:
                        subs.add(host)
            self.log(f"Wayback → {len(subs)} subs")
        except Exception as e:
            print(f"  [warn] Wayback failed: {e}")
        return subs


# ---------------------------------------------------------------------------
# URL safety helper
# ---------------------------------------------------------------------------

def is_safe_url(url: str) -> bool:
    """Return False for non-HTTP(S) schemes or private/internal hosts."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in ("localhost",) or host.endswith((".localhost", ".local", ".internal")):
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return True
    return not any(
        (
            addr.is_loopback,
            addr.is_private,
            addr.is_link_local,
            addr.is_multicast,
            addr.is_reserved,
            addr.is_unspecified,
        )
    )


def _urlscan_task_host(url: str) -> str:
    """Extract a structurally unambiguous HTTP URL authority for validation."""
    if (not isinstance(url, str) or not re.match(r'^https?://', url, re.IGNORECASE)
            or '\\' in url or any(unicodedata.category(c).startswith('C') for c in url)):
        return ''
    try:
        parsed = urlparse(url)
        authority = parsed.netloc
        if (not authority or any(c.isspace() or c in '@%[]' for c in authority)
                or authority.count(':') > 1):
            return ''
        host, separator, port = authority.partition(':')
        # The parser's port property validates the numeric range.
        if separator and (not port.isascii() or not port.isdigit() or parsed.port is None):
            return ''
        return host
    except ValueError:
        return ''


def canonical_hostname(host: str) -> str:
    """Canonicalize a hostname, never an authority or URL; errors omit input."""
    if ScopeValidator is None:
        raise RuntimeError("Scope validator unavailable; provision dependencies from requirements.txt and retry") from _scope_import_error
    if not isinstance(host, str) or not host or any(c.isspace() or unicodedata.category(c).startswith('C') for c in host):
        raise ValueError('invalid hostname')
    if any(c in host for c in '/\\@?#:%[]'):
        raise ValueError('invalid hostname')
    try:
        ascii_host = idna.encode(host, uts46=True, std3_rules=True).decode('ascii').lower()
    except (idna.IDNAError, UnicodeError):
        raise ValueError('invalid hostname') from None
    normalized = _safe_host(ascii_host)
    if not normalized:
        raise ValueError('invalid hostname')
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    raise ValueError('invalid hostname')


def is_target_host(host: str, target: str) -> bool:
    """Return True when host is the target domain or a real subdomain."""
    try:
        host = canonical_hostname(host)
        target = canonical_hostname(target)
    except ValueError:
        return False
    return bool(host and target and (host == target or host.endswith("." + target)))


# ---------------------------------------------------------------------------
# Async HTTP prober
# ---------------------------------------------------------------------------

async def _capture_probe_response(response):
    # HTTPX may parse Location before send() returns, even when not following.
    # Capture headers before that and before any response body is decoded.
    state = response.request.extensions.get("subdomain_probe_response")
    if state is not None:
        state.append(response)


async def probe_subdomain(subdomain: str, sem: asyncio.Semaphore,
                          client, timeout: int = 10, scope_check=None) -> Optional[ProbeResult]:
    """Probe once per scheme; retry HTTP only if HTTPS yielded no response.

    The client must keep _capture_probe_response as its first response hook for
    the whole operation. Callers must not mutate hooks while requests are live.
    """
    subdomain = canonical_hostname(subdomain)
    attempted = False
    for scheme in ("https", "http"):
        url = f"{scheme}://{subdomain}"
        if scope_check is not None and not scope_check(url):
            continue
        attempted = True
        captured = []
        resp = None
        async with sem:
            # The first response hook must capture headers even if a later hook
            # or HTTPX's Location parsing fails. Never mutate a shared client.
            hooks = client.event_hooks.get("response", [])
            if not hooks or hooks[0] is not _capture_probe_response:
                raise ValueError("probe client requires the capture hook first")
            try:
                request = client.build_request("GET", url)
                request.extensions["subdomain_probe_response"] = captured
                try:
                    resp = await client.send(request, stream=True, follow_redirects=False)
                finally:
                    request.extensions.pop("subdomain_probe_response", None)
            except Exception:
                # Exception messages can contain request URLs or Location values.
                if captured:
                    resp = captured[0]
                else:
                    continue
            try:
                title = ""
                content_length = 0
                redirect_url = ""
                if 300 <= resp.status_code < 400:
                    if "location" in resp.headers:
                        redirect_url = "[redacted]"
                else:
                    try:
                        await resp.aread()
                        content_length = len(resp.content)
                        m = re.search(r"<title[^>]*>([^<]{1,200})</title>",
                                      resp.text, re.IGNORECASE)
                        if m:
                            title = m.group(1).strip()
                    except Exception:
                        # Headers arrived: preserve status and never retry.
                        pass
                ip = ""
                try:
                    ip = socket.getaddrinfo(subdomain, None)[0][4][0]
                except Exception:
                    pass
                return ProbeResult(subdomain, url, resp.status_code, title,
                                   content_length, ip, redirect_url, "httpx")
            finally:
                try:
                    await resp.aclose()
                except Exception:
                    pass
    return ProbeResult(
        subdomain=subdomain,
        url=f"https://{subdomain}",
        status=0,
        title="",
        content_length=0,
        ip="",
        redirect_url="",
        source="httpx" if attempted else "skipped",
    )


async def probe_all(subdomains: list[str], threads: int = 20,
                    timeout: int = 10, scope_check=None) -> list[ProbeResult]:
    try:
        import httpx as _httpx
    except ImportError:
        print("[error] httpx not installed — run: pip install httpx")
        sys.exit(1)
    sem = asyncio.Semaphore(threads)
    async with _httpx.AsyncClient(
        verify=False,
        follow_redirects=False,
        timeout=timeout,
        event_hooks={"response": [_capture_probe_response]},
        limits=_httpx.Limits(max_keepalive_connections=20, max_connections=100),
    ) as client:
        tasks = [probe_subdomain(sub, sem, client, timeout, scope_check) for sub in subdomains]
        results = []
        total = len(tasks)
        done = attempted = responded = failed_count = skipped_count = 0
        for coro in asyncio.as_completed(tasks):
            result = await coro
            if result:
                results.append(result)
                if result.source == 'skipped':
                    skipped_count += 1
                else:
                    attempted += 1
                    if result.status:
                        responded += 1
                    else:
                        failed_count += 1
            done += 1
            if done % 50 == 0 or done == total:
                print(f"  [probe] {done}/{total} processed: {attempted} attempted, "
                      f"{responded} responded, {failed_count} failed, "
                      f"{skipped_count} skipped", end="\r", flush=True)
        print()
        return results



# ---------------------------------------------------------------------------
# Takeover checker
# ---------------------------------------------------------------------------

async def check_takeover_async(result: ProbeResult, semaphore: asyncio.Semaphore,
                               client, redirect_deferred: Optional[set[str]] = None,
                               failed: Optional[set[str]] = None) -> Optional[dict]:
    """Async takeover check. Returns candidate dict or None."""
    if result.status not in (200, 404, 403):
        return None
    try:
        host = canonical_hostname(result.subdomain)
    except ValueError:
        if failed is not None:
            failed.add('[invalid hostname]')
        return None
    if result.url not in (f'http://{host}', f'https://{host}'):
        if failed is not None:
            failed.add(host)
        return None
    async with semaphore:
        try:
            r = await client.get(result.url, timeout=10, follow_redirects=False)
            if 300 <= r.status_code < 400:
                if redirect_deferred is not None:
                    redirect_deferred.add(result.subdomain)
                return None
            if r.status_code not in (200, 403, 404):
                if failed is not None:
                    failed.add(result.subdomain)
                return None
            body = r.text
            for service, patterns in TAKEOVER_FINGERPRINTS.items():
                for pat in patterns:
                    if pat.lower() in body.lower():
                        return {
                            "subdomain": result.subdomain,
                            "url": result.url,
                            "status": result.status,
                            "service": service,
                        }
        except Exception:
            if failed is not None:
                failed.add(result.subdomain)
    return None


async def _run_takeover_checks(dead_results: list[ProbeResult],
                                threads: int, redirect_deferred: set[str],
                                failed: set[str]) -> list[dict]:
    try:
        import httpx as _httpx
    except ImportError as exc:
        raise RuntimeError("httpx is required for takeover checks") from exc
    sem = asyncio.Semaphore(threads)
    async with _httpx.AsyncClient(verify=False, follow_redirects=False,
                                   timeout=10) as client:
        async def check_one(probe_result):
            local_deferred, local_failed = set(), set()
            candidate = await check_takeover_async(
                probe_result, sem, client, local_deferred, local_failed)
            return candidate, local_deferred, local_failed

        tasks = [check_one(r) for r in dead_results]
        candidates: list[dict] = []
        total = len(tasks)
        done = checked_count = deferred_count = failed_count = 0
        for coro in asyncio.as_completed(tasks):
            result, local_deferred, local_failed = await coro
            redirect_deferred.update(local_deferred)
            failed.update(local_failed)
            if local_deferred:
                deferred_count += 1
            elif local_failed:
                failed_count += 1
            else:
                checked_count += 1
            if result:
                candidates.append(result)
            done += 1
            if done % 10 == 0 or done == total:
                print(f"  [takeover] {done}/{total} attempts completed: "
                      f"{checked_count} checked, {deferred_count} deferred, "
                      f"{failed_count} failed", end="\r", flush=True)
        if dead_results:
            print()
        return candidates


# ---------------------------------------------------------------------------
# Dedup helpers
# ---------------------------------------------------------------------------

def _filter_lines(command: list[str], lines: list[str]) -> list[str] | None:
    """Pipe lines through a tool; None, with a warning, when it failed, so the caller keeps its own list."""
    try:
        proc = subprocess.run(command, input="\n".join(lines), capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        problem = type(exc).__name__
    else:
        kept = [line for line in proc.stdout.splitlines() if line.strip()]
        if proc.returncode == 0 and (kept or not lines):
            return kept
        problem = f"exit {proc.returncode}, {len(kept)} of {len(lines)} lines returned"
    print(f"  [warn] {Path(command[0]).name} failed ({problem}); keeping the unfiltered list")
    return None


def dedup_with_anew(subs: set[str]) -> list[str]:
    """Try to use `anew` for order-preserving dedup; fall back to sorted set."""
    anew_bin = _which("anew")
    if anew_bin:
        kept = _filter_lines([anew_bin], sorted(subs))
        if kept is not None:
            return kept
    return sorted(subs)


def normalize_with_uro(urls: list[str]) -> list[str]:
    """Run `uro` for URL normalization if available; otherwise return as-is."""
    uro_bin = _which("uro")
    if uro_bin:
        kept = _filter_lines([uro_bin], urls)
        if kept is not None:
            return kept
    return urls


def _which(cmd: str) -> Optional[str]:
    try:
        result = subprocess.run(["which", cmd], capture_output=True, text=True)
        path = result.stdout.strip()
        return path if path else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Output writer
# ---------------------------------------------------------------------------

def write_outputs(program: str, target: str,
                  raw_subs: set[str],
                  all_subs: list[str],
                  probe_results: list[ProbeResult],
                  takeover_candidates: list[dict],
                  sources_used: Optional[dict] = None,
                  takeover_coverage: Optional[dict] = None) -> Path:
    out_dir = RECON_BASE / program / "ghost" / "subdomain"
    out_dir.mkdir(parents=True, exist_ok=True)

    # raw_subs.txt
    (out_dir / "raw_subs.txt").write_text("\n".join(sorted(raw_subs)) + "\n")

    # all_subs.txt
    (out_dir / "all_subs.txt").write_text("\n".join(all_subs) + "\n")

    alive = [r for r in probe_results if r.status in range(200, 400)]
    alive_urls = {r.url for r in alive}
    dead = [r for r in probe_results if r.url not in alive_urls]

    # alive_subs.txt
    (out_dir / "alive_subs.txt").write_text(
        "\n".join(r.subdomain for r in alive) + "\n"
    )

    # dead_subs.txt
    (out_dir / "dead_subs.txt").write_text(
        "\n".join(r.subdomain for r in dead) + "\n"
    )

    # takeover_candidates.txt
    (out_dir / "takeover_candidates.txt").write_text(
        "\n".join(
            f"{c['subdomain']}  [{c['service']}]  ({c['url']})"
            for c in takeover_candidates
        ) + "\n"
    )

    # scan_results.json
    scan_data = [asdict(r) for r in probe_results]
    (out_dir / "scan_results.json").write_text(
        json.dumps(scan_data, indent=2)
    )

    # summary.json
    summary = {
        "target": target,
        "program": program,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "total_raw": len(raw_subs),
        "total_deduped": len(all_subs),
        "total_probed": sum(1 for r in probe_results if r.source != 'skipped'),
        "alive": len(alive),
        "dead": len(dead),
        "takeover_candidates": len(takeover_candidates),
        "takeover_coverage": takeover_coverage or {"status": "unknown"},
        "sources": sources_used or {},
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))

    return out_dir


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

def run(target: str, program: str, use_apis: list[str],
        wordlist: Optional[str], threads: int, verbose: bool,
        skip_probe: bool, skip_takeover: bool) -> None:

    # Fix 7: path traversal guard
    if ".." in program or "/" in program or "\\" in program:
        raise ValueError(f"Invalid program name: {program}")

    target = canonical_hostname(target)
    print(f"\n[*] Target  : {target}")
    print(f"[*] Program : {program}")
    print(f"[*] APIs    : {', '.join(use_apis) if use_apis else 'none'}")
    print(f"[*] Wordlist: {wordlist or 'none'}")

    collector = SubdomainCollector(target, program, use_apis, wordlist, verbose)
    raw_subs: set[str] = set()
    sources_used: dict[str, int] = {}

    # ---- Phase 1: COLLECT ----
    print("\n[Phase 1] Collecting subdomains ...")

    if "crtsh" in use_apis:
        subs = collector.from_crtsh(); sources_used["crtsh"] = len(subs); raw_subs |= subs
    if "otx" in use_apis:
        subs = collector.from_otx(); sources_used["otx"] = len(subs); raw_subs |= subs
    if "bufferover" in use_apis:
        subs = collector.from_bufferover(); sources_used["bufferover"] = len(subs); raw_subs |= subs
    if "urlscan" in use_apis:
        subs = collector.from_urlscan(); sources_used["urlscan"] = len(subs); raw_subs |= subs
    if "rdap" in use_apis:
        subs = collector.from_rdap(); sources_used["rdap"] = len(subs); raw_subs |= subs
    if "whoxy" in use_apis:
        subs = collector.from_whoxy(); sources_used["whoxy"] = len(subs); raw_subs |= subs
    if "wayback" in use_apis:
        subs = collector.from_wayback(); sources_used["wayback"] = len(subs); raw_subs |= subs

    if wordlist:
        subs = collector.from_wordlist(); sources_used["wordlist"] = len(subs); raw_subs |= subs

    # Always try local sources
    subs = collector.from_js_files(); sources_used["js_files"] = len(subs); raw_subs |= subs
    subs = collector.from_local_urls(); sources_used["local_urls"] = len(subs); raw_subs |= subs

    # Validate before mutation as well as after it: source data is untrusted.
    def valid_names(names):
        accepted = set()
        rejected = 0
        for name in names:
            try:
                host = canonical_hostname(name)
            except ValueError:
                rejected += 1
                continue
            if is_target_host(host, target):
                accepted.add(host)
        if rejected:
            print(f"  [warn] Rejected {rejected} invalid hostname(s)")
        return accepted

    raw_subs = valid_names(raw_subs)
    # Mutations on what we've found so far
    raw_subs |= collector.from_mutations(raw_subs)
    raw_subs = valid_names(raw_subs)

    print(f"  [+] Raw collected : {len(raw_subs)}")

    # ---- Phase 2: AGGREGATE & DEDUPE ----
    print("\n[Phase 2] Deduplicating ...")
    scope_check = getattr(collector, 'is_in_scope', None)
    all_subs = sorted(valid_names(dedup_with_anew(raw_subs)))
    if scope_check is not None:
        all_subs = [s for s in all_subs if any(scope_check(f'{scheme}://{s}') for scheme in ('https', 'http'))]
    # Skip uro normalization — subdomains are not URLs; uro rejects them
    # all_subs = normalize_with_uro(all_subs)
    print(f"  [+] Deduped       : {len(all_subs)}")

    # ---- Phase 3: PROBE ----
    probe_results: list[ProbeResult] = []
    if not skip_probe and all_subs:
        print(f"\n[Phase 3] Probing {len(all_subs)} subdomains (threads={threads}) ...")
        import warnings
        import urllib3
        urllib3.disable_warnings()
        if scope_check is None:
            probe_results = asyncio.run(probe_all(all_subs, threads=threads))
        else:
            probe_results = asyncio.run(probe_all(all_subs, threads=threads, scope_check=scope_check))
        alive_count = sum(1 for r in probe_results if r.status in range(200, 400))
        skipped_count = sum(1 for r in probe_results if r.source == 'skipped')
        print(f"  [+] Alive         : {alive_count}")
        print(f"  [+] Dead/No-resp  : {len(probe_results) - alive_count - skipped_count}")
        print(f"  [+] Skipped       : {skipped_count}")
    else:
        print("\n[Phase 3] Probe skipped.")
        # Create stub results for all subs so output files are populated
        probe_results = [
            ProbeResult(s, f"https://{s}", 0, "", 0, "", "", "skipped")
            for s in all_subs
        ]

    # ---- Phase 4: ORGANIZE ----
    print("\n[Phase 4] Writing output files ...")
    out_dir = write_outputs(program, target, raw_subs, all_subs,
                            probe_results, [], sources_used)
    print(f"  [+] Output dir    : {out_dir}")

    # ---- Phase 5: TAKEOVER CHECK ----
    takeover_candidates: list[dict] = []
    redirect_deferred = {r.subdomain for r in probe_results if 300 <= r.status < 400} if not skip_takeover else set()
    takeover_failed = {r.subdomain for r in probe_results if r.status == 0 and r.source != 'skipped'} if not skip_takeover else set()
    skipped = {r.subdomain for r in probe_results if skip_takeover or r.source == 'skipped' or (r.status != 0 and r.status not in (403, 404) and not 300 <= r.status < 400)}
    eligible = [r for r in probe_results if r.status in (403, 404) and not skip_takeover]
    if not skip_takeover:
        print("\n[Phase 5] Checking takeover candidates ...")
        takeover_candidates = asyncio.run(
            _run_takeover_checks(eligible, threads, redirect_deferred, takeover_failed)
        )
        for c in takeover_candidates:
            print(f"  [!] TAKEOVER CANDIDATE: {c['subdomain']} [{c['service']}]")
        print(f"  [+] Candidates    : {len(takeover_candidates)}")

    else:
        print("\n[Phase 5] Takeover check skipped.")

    checked = {r.subdomain for r in eligible} - redirect_deferred - takeover_failed
    status = ('skipped' if skip_takeover else 'partial' if redirect_deferred or takeover_failed or any(r.source == 'skipped' for r in probe_results) else 'complete' if checked else 'no-eligible')
    coverage = {
        "status": status,
        "checked_count": len(checked),
        "deferred_count": len(redirect_deferred),
        "skipped_count": len(skipped),
        "failed_count": len(takeover_failed),
        "checked_subdomains": sorted(checked),
        "skipped_subdomains": sorted(skipped),
        "redirect_deferred_subdomains": sorted(redirect_deferred),
        "failed_subdomains": sorted(takeover_failed),
    }
    print(f"  [+] Takeover coverage {status}: {len(checked)} checked, {len(redirect_deferred)} deferred, {len(skipped)} skipped, {len(takeover_failed)} failed")
    # Re-write outputs with takeover data
    write_outputs(program, target, raw_subs, all_subs,
                  probe_results, takeover_candidates, sources_used, coverage)
    if record_recon_artifacts is not None:
        manifest_path = record_recon_artifacts(
            program=program,
            target=target,
            tool="subdomain-agent",
            source_paths=[
                out_dir / "raw_subs.txt",
                out_dir / "all_subs.txt",
                out_dir / "alive_subs.txt",
                out_dir / "dead_subs.txt",
                out_dir / "takeover_candidates.txt",
                out_dir / "scan_results.json",
                out_dir / "summary.json",
            ],
            command=f"subdomain_agent.py --program {program} --target {target}",
            scope_filter="auto",
            repull_scope=False,
            extra_manifest={"legacy_output_dir": str(out_dir)},
        )
        print(f"  [+] Recon store   : {manifest_path}")

    # ---- Summary ----
    print("\n" + "="*60)
    print(f"  Target    : {target}")
    print(f"  Raw subs  : {len(raw_subs)}")
    print(f"  Deduped   : {len(all_subs)}")
    print(f"  Alive     : {sum(1 for r in probe_results if r.status in range(200,400))}")
    print(f"  Takeovers : {len(takeover_candidates)}")
    print(f"  Output    : {out_dir}")
    print("="*60)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Subdomain enumeration agent — multi-source with takeover detection"
    )
    p.add_argument("--target",   required=True,
                   help="Root domain (e.g. example.com)")
    p.add_argument("--program",  required=True,
                   help="Program slug for output directory")
    p.add_argument("--wordlist", default=None,
                   help="Path to wordlist for brute-force")
    p.add_argument("--use-apis",
                   default="crtsh,otx,bufferover,urlscan,rdap,wayback",
                   help="Comma-separated APIs: crtsh,otx,bufferover,urlscan,rdap,whoxy,wayback")
    p.add_argument("--threads",  type=int, default=20,
                   help="Concurrent probe threads (default: 20)")
    p.add_argument("--skip-probe",    action="store_true",
                   help="Skip HTTP probing")
    p.add_argument("--skip-takeover", action="store_true",
                   help="Skip takeover fingerprinting")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Verbose output")
    return p.parse_args()


if __name__ == "__main__":
    args = parse_args()
    use_apis = [a.strip().lower() for a in args.use_apis.split(",") if a.strip()]
    run(
        target=args.target,
        program=args.program,
        use_apis=use_apis,
        wordlist=args.wordlist,
        threads=args.threads,
        verbose=args.verbose,
        skip_probe=args.skip_probe,
        skip_takeover=args.skip_takeover,
    )
