#!/usr/bin/env python3
"""Pull scope from bug bounty platforms."""

import argparse
import html
import ipaddress
import json
import os
import re
import tempfile
import unicodedata
import urllib.request
from datetime import timedelta
from html.parser import HTMLParser
from textwrap import dedent
from pathlib import Path
from urllib.parse import urlparse

try:
    from scope_seed_files import is_scope_rule_token, legacy_recon_base, recon_seed_lines, scopes_base, shared_root
    from scope_validator import _ScopeEntry
    import scope_inventory
except ModuleNotFoundError:
    from agents.scope_seed_files import is_scope_rule_token, legacy_recon_base, recon_seed_lines, scopes_base, shared_root
    from agents.scope_validator import _ScopeEntry
    from agents import scope_inventory

PLATFORMS = {
    "hackerone": "https://hackerone.com/{program}",
    "bugcrowd": "https://bugcrowd.com/{program}",
    "intigriti": "https://app.intigriti.com/researcher/programs/{program}",
}

RULE_SCHEMA_VERSION = 1
# Real program policies are a few tens of KB; far larger means captured page chrome.
POLICY_SIZE_WARN_BYTES = 100_000
# The scope was saved, but an exclusion in it is not enforced by the scope check.
UNPARSED_EXCLUSIONS_EXIT = 3


class TextExtractor(HTMLParser):
    """Small HTML-to-text helper for public program brief fragments."""

    BLOCK_TAGS = {"p", "div", "li", "br", "h1", "h2", "h3", "h4", "ol", "ul", "tr"}
    # Their text is CSS, JS, markup or vector data, never policy prose.
    SKIP_TAGS = {"style", "script", "noscript", "svg", "template"}

    def __init__(self):
        super().__init__()
        self.parts = []
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP_TAGS:
            self._skip_depth += 1
        elif tag in self.BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP_TAGS and self._skip_depth:
            self._skip_depth -= 1

    def handle_data(self, data):
        if self._skip_depth:
            return
        text = data.strip()
        if text:
            self.parts.append(text)

    def get_text(self) -> str:
        text = " ".join(self.parts)
        text = re.sub(r"[ \t\r\f\v]+", " ", text)
        text = re.sub(r"\n\s+", "\n", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return html.unescape(text).strip()


def fetch_page(url: str) -> str:
    """Fetch a page using curl."""
    import subprocess
    try:
        result = subprocess.run(
            ["curl", "-s", "-L", "--max-time", "30", url],
            capture_output=True, text=True, timeout=35
        )
        return result.stdout
    except Exception as e:
        print(f"[!] Error fetching {url}: {e}")
        return ""


def fetch_json(url: str) -> dict:
    """Fetch JSON using only public web access."""
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0 (compatible; ScopePuller/1.0)",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def html_to_text(fragment: str | None) -> str:
    if not fragment:
        return ""
    parser = TextExtractor()
    parser.feed(fragment)
    return parser.get_text()


def canonical_program_slug(program: str) -> str:
    """Convert a handle or URL into the local program directory name."""
    if not program.startswith("http"):
        return program.strip("/").split("/")[-1]
    parsed = urlparse(program)
    parts = [p for p in parsed.path.split("/") if p]
    if "engagements" in parts:
        idx = parts.index("engagements")
        if idx + 1 < len(parts):
            return parts[idx + 1]
    if "programs" in parts:
        # Intigriti: /programs/<owner>/<handle>[/detail|/updates|...] and
        # /researcher/programs/<owner>/<handle>. The handle follows the owner,
        # so the last path part can be a tab name ("detail"), never the program.
        idx = parts.index("programs")
        for offset in (2, 1):
            if idx + offset < len(parts):
                return parts[idx + offset]
    if parts:
        return parts[-1]
    return parsed.netloc.replace(".", "-")


def hackerone_handle(program: str) -> str:
    """Extract a HackerOne team handle from a handle, shorthand, or URL."""
    value = program.strip()
    if not value.startswith("http"):
        return value.strip("/").split("/")[-1]
    parts = [part for part in urlparse(value).path.split("/") if part]
    if not parts:
        raise RuntimeError(f"Cannot determine HackerOne handle from: {program}")
    return parts[0]


def write_if_changed(path: Path, content: str) -> bool:
    """Write a text file only when content changed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text() == content:
        return False
    path.write_text(content)
    return True


def extract_json_attr(html_content: str, attr: str) -> dict | None:
    match = re.search(attr + r'="([^"]*)"', html_content)
    if not match:
        return None
    return json.loads(html.unescape(match.group(1)))


def default_source_url(program: str, platform: str) -> str:
    """Return the resolved source URL for a program/platform pair."""
    if program.startswith("http"):
        return program
    if platform == "bugcrowd":
        return f"https://bugcrowd.com/engagements/{program}"
    if platform == "intigriti":
        return f"https://app.intigriti.com/researcher/programs/{program}"
    return PLATFORMS.get(platform, "https://{program}").format(program=program)


def build_rules_profile(
    *,
    program: str,
    platform: str,
    source_url: str,
    source_brief_url: str | None = None,
    rules_text: str = "",
    status: str | None = None,
    participation: str | None = None,
    safe_harbor_status: str | None = None,
    blocked_or_sensitive_classes: list[str] | None = None,
    needs_review: list[str] | None = None,
) -> dict:
    """Build the normalized program policy profile consumed by agents."""
    return {
        "schema_version": RULE_SCHEMA_VERSION,
        "program": canonical_program_slug(program),
        "platform": platform,
        "source_url": source_url,
        "source_brief_url": source_brief_url,
        "status": status,
        "participation": participation,
        "safe_harbor_status": safe_harbor_status,
        "blocked_or_sensitive_classes": blocked_or_sensitive_classes or [],
        "rules_text": rules_text,
        "needs_review": needs_review or [
            "Review rules_text before enabling live testing lanes.",
            "Only obvious exclusions are machine-tagged in v1.",
        ],
    }


HACKERONE_GRAPHQL = "https://hackerone.com/graphql"

H1_TEAM_QUERY = """query TeamScope($handle: String!, $after: String) {
  team(handle: $handle) {
    handle
    policy
    submission_state
    offers_bounties
    structured_scopes(first: 500, after: $after, archived: false) {
      pageInfo {
        hasNextPage
        endCursor
      }
      edges {
        node {
          asset_type
          asset_identifier
          eligible_for_bounty
          eligible_for_submission
          instruction
          max_severity
        }
      }
    }
  }
}"""

H1_ASSET_CATEGORY = {
    "URL": "url", "WILDCARD": "wildcard", "CIDR": "cidr",
    "GOOGLE_PLAY_APP_ID": "android", "OTHER_APK": "android",
    "APPLE_STORE_APP_ID": "ios", "TESTFLIGHT": "ios",
    "SOURCE_CODE": "source_code", "DOWNLOADABLE_EXECUTABLES": "executable",
    "WINDOWS_APP_STORE_APP_ID": "executable", "HARDWARE": "hardware",
    "AI_MODEL": "ai_model", "SMART_CONTRACT": "smart_contract", "OTHER": "other",
}

H1_NON_NETWORK_ASSET_TYPES = {
    "GOOGLE_PLAY_APP_ID", "OTHER_APK", "APPLE_STORE_APP_ID", "TESTFLIGHT",
    "WINDOWS_APP_STORE_APP_ID", "DOWNLOADABLE_EXECUTABLES", "HARDWARE",
    "AI_MODEL", "SMART_CONTRACT", "CIDR",
}

# Categories whose identifier is never a host, so a missing host line is expected.
NON_HOST_CATEGORIES = {
    "android", "ios", "mobile", "source_code", "executable", "hardware", "iot",
    "ai_model", "smart_contract",
}

# These are code-hosting services, not an executable web target just because a
# program lists one repository under HackerOne's broad SOURCE_CODE category.
H1_HOSTED_SOURCE_CODE_HOSTS = {
    "github.com", "gist.github.com", "gitlab.com", "bitbucket.org", "dev.azure.com",
}


def fetch_hackerone_team(handle: str) -> dict:
    """Fetch the public HackerOne policy and structured scope for one team."""
    cursor = None
    seen_cursors: set[str] = set()
    all_edges: list[dict] = []
    first_team = None

    while True:
        payload = json.dumps({
            "operationName": "TeamScope",
            "variables": {"handle": handle, "after": cursor},
            "query": H1_TEAM_QUERY,
        }).encode("utf-8")
        request = urllib.request.Request(
            HACKERONE_GRAPHQL,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "Mozilla/5.0 (compatible; ScopePuller/1.0)",
            },
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            body = json.loads(response.read().decode("utf-8"))
        errors = body.get("errors") or []
        if errors:
            first = errors[0]
            message = first.get("message", str(first)) if isinstance(first, dict) else str(first)
            raise RuntimeError(f"HackerOne GraphQL error: {message}")
        team = (body.get("data") or {}).get("team")
        if not team:
            raise RuntimeError(f"HackerOne program '{handle}' was not found or is not public")
        if first_team is None:
            first_team = team

        structured_scopes = team.get("structured_scopes")
        if not isinstance(structured_scopes, dict):
            raise RuntimeError("HackerOne GraphQL response omitted structured scope data")
        edges = structured_scopes.get("edges")
        page_info = structured_scopes.get("pageInfo")
        if not isinstance(edges, list) or not isinstance(page_info, dict):
            raise RuntimeError("HackerOne GraphQL response omitted scope pagination metadata")
        all_edges.extend(edges)

        has_next_page = page_info.get("hasNextPage")
        if not isinstance(has_next_page, bool):
            raise RuntimeError("HackerOne GraphQL response has invalid scope pagination metadata")
        if not has_next_page:
            result = dict(first_team)
            result["structured_scopes"] = {"edges": all_edges, "pageInfo": page_info}
            return result

        cursor = page_info.get("endCursor")
        if not isinstance(cursor, str) or not cursor or cursor in seen_cursors:
            raise RuntimeError("HackerOne GraphQL response cannot continue scope pagination")
        seen_cursors.add(cursor)


def add_hackerone_target_to_scope(
    domains: set[str], urls: set[str], *, asset_type: str, identifier: str,
) -> None:
    """Add a network-shaped HackerOne asset without treating prose as scope."""
    value = (identifier or "").strip()
    if not value or asset_type in H1_NON_NETWORK_ASSET_TYPES:
        return
    parsed = urlparse(value)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        host = parsed.hostname or ""
        # HackerOne uses SOURCE_CODE both for actual product URLs and hosted
        # repositories. A hosted repository is metadata, never a web seed.
        if asset_type == "SOURCE_CODE" and host.lower() in H1_HOSTED_SOURCE_CODE_HOSTS:
            return
        # Keep a wildcard URL whole: its bare host would also grant other paths, schemes and ports.
        urls.add(value)
        return
    domains.update(entry.lower() for entry in grant_scope_entries(value))


def parse_hackerone_scope(team: dict) -> dict:
    """Normalize a HackerOne structured-scope payload into BBH scope data."""
    domains: set[str] = set()
    urls: set[str] = set()
    groups: dict[str, list[dict]] = {}
    out_of_scope: list[dict] = []
    for edge in ((team.get("structured_scopes") or {}).get("edges") or []):
        node = edge.get("node") or {}
        asset_type = node.get("asset_type") or "OTHER"
        identifier = node.get("asset_identifier") or ""
        in_scope = bool(node.get("eligible_for_submission"))
        severity = node.get("max_severity") or "none"
        target = {
            "name": identifier,
            "uri": identifier,
            "category": H1_ASSET_CATEGORY.get(asset_type, "other"),
            "asset_type": asset_type,
            "description": (node.get("instruction") or "").strip(),
            "group": severity if in_scope else "out-of-scope",
            "in_scope": in_scope,
            "eligible_for_bounty": bool(node.get("eligible_for_bounty")),
            "max_severity": severity,
            "ip_address": None,
        }
        if not in_scope:
            out_of_scope.append(target)
            continue
        add_hackerone_target_to_scope(domains, urls, asset_type=asset_type, identifier=identifier)
        groups.setdefault(severity, []).append(target)
    severity_order = ["critical", "high", "medium", "low", "none"]
    assets = [
        {"name": name, "targets": groups[name]}
        for name in sorted(groups, key=lambda name: severity_order.index(name) if name in severity_order else len(severity_order))
    ]
    return {"domains": domains, "urls": urls, "assets": assets, "out_of_scope": out_of_scope}


def bugcrowd_descriptive_host(name: str) -> str | None:
    """Recognize only the unambiguous '<host> Web Apps' label, not prose."""
    match = re.fullmatch(r"(\S+)\s+Web\s+Apps", name.strip(), re.IGNORECASE)
    if match and SCOPE_DOMAIN_PATTERN.fullmatch(match.group(1)):
        return match.group(1).lower()
    return None


def add_bugcrowd_target_to_scope(domains: set[str], urls: set[str], *, name: str, uri: str) -> None:
    """Normalize a Bugcrowd target into scope sets without losing wildcard semantics."""
    if uri and has_scope_control(uri):
        raise ValueError("control character in scope URI")
    if not uri and has_scope_control(name):
        return
    value = uri or name
    if not value:
        return

    if not uri and (host := bugcrowd_descriptive_host(name)):
        domains.add(host)
        return

    # Without a URI, a URL-shaped label containing whitespace may be prose
    # qualifying the target rather than part of a URL. Do not turn it into
    # permission. Explicit URI values retain their existing path semantics.
    if not uri and any(char.isspace() for char in name):
        return

    if value.startswith("http"):
        # Validate the original authority before deriving any permission from it.
        if not grant_scope_entries(value):
            return
        parsed = urlparse(value)
        urls.add(value)
        # A wildcard name paired with its root URI grants subdomains only at
        # that URI's scheme and port, not an unrestricted hostname wildcard.
        if (name.startswith("*.") and SCOPE_DOMAIN_PATTERN.fullmatch(name)
                and parsed.hostname and name[2:].lower() == parsed.hostname.lower()
                and parsed.path in ("", "/") and not parsed.query and not parsed.fragment):
            netloc = f"{name}:{parsed.port}" if parsed.port is not None else name
            urls.add(parsed._replace(netloc=netloc).geturl())
        return

    if "." in value and " " not in value:
        domains.add(value)


def parse_bugcrowd_public_engagement(program: str, html_content: str) -> dict:
    """Parse Bugcrowd's public /engagements/<slug> page and brief JSON."""
    api_endpoints = extract_json_attr(html_content, "data-api-endpoints") or {}
    brief_path = (
        api_endpoints.get("engagementBriefApi", {})
        .get("getBriefVersionDocument")
    )
    if not brief_path:
        raise RuntimeError(f"no Bugcrowd engagement brief at {default_source_url(program, 'bugcrowd')} "
                           "(engagement not found or not public)")
    if not brief_path.endswith(".json"):
        brief_path = f"{brief_path}.json"
    brief_url = f"https://bugcrowd.com{brief_path}"
    raw = fetch_json(brief_url)

    data = raw.get("data", {})
    brief = data.get("brief", {})
    scope_groups = data.get("scope", [])

    domains: set[str] = set()
    urls: set[str] = set()
    assets = []
    out_of_scope = []
    for group in scope_groups:
        group_entry = {
            "id": group.get("id"),
            "name": group.get("name"),
            "in_scope": bool(group.get("inScope")),
            "description": html_to_text(group.get("descriptionHtml") or group.get("description")),
            "reward_range": group.get("rewardRangeData") or group.get("rewardRange"),
            "targets": [],
        }
        for target in group.get("targets") or []:
            uri = target.get("uri") or ""
            name = target.get("name") or ""
            if has_scope_control(uri) or (not group.get("inScope") and has_scope_control(name)):
                raise ValueError("control character in Bugcrowd scope target")
            uri = uri.strip()
            name = name.strip()
            target_entry = {
                "id": target.get("id"),
                "name": name,
                "uri": uri,
                "category": target.get("category"),
                "ip_address": target.get("ipAddress") or None,
                "in_scope": bool(group.get("inScope")),
                "group": group.get("name"),
            }
            group_entry["targets"].append(target_entry)
            if not group.get("inScope"):
                out_of_scope.append(target_entry)
                continue
            add_bugcrowd_target_to_scope(domains, urls, name=name, uri=uri)
        assets.append(group_entry)

    rules_text = "\n\n".join(
        part for part in [
            html_to_text(brief.get("targetsOverview")),
            html_to_text(brief.get("additionalInformation")),
            *(group.get("description") for group in assets if group.get("description")),
        ] if part
    )

    blocked_keywords = {
        "clickjacking": "clickjacking",
        "rate limit": "rate-limit testing",
        "brute force": "brute force",
        "social engineering": "social engineering",
        "physical": "physical attacks",
        "spam": "spam",
        "denial of service": "denial of service",
        "dos": "denial of service",
        "destruction of data": "destructive testing",
        "degradation of user experience": "user-impacting testing",
    }
    blocked = sorted({label for needle, label in blocked_keywords.items() if needle in rules_text.lower()})

    rules = build_rules_profile(
        program=program,
        platform="bugcrowd",
        source_url=f"https://bugcrowd.com/engagements/{canonical_program_slug(program)}",
        source_brief_url=brief_url,
        status=raw.get("statusLabel") or raw.get("data", {}).get("engagement", {}).get("state"),
        participation=raw.get("participation") or data.get("engagementConfiguration", {}).get("participation"),
        safe_harbor_status=brief.get("safeHarborStatus"),
        rules_text=rules_text,
        blocked_or_sensitive_classes=blocked,
    )

    return {
        "program": canonical_program_slug(program),
        "platform": "bugcrowd",
        "domains": domains,
        "urls": urls,
        "assets": assets,
        "out_of_scope": out_of_scope,
        "rules": rules,
        "raw": raw,
    }


INTIGRITI_ASSET_TYPES = {"URL", "Wildcard", "Other", "Android", "iOS", "Source code"}

# An Intigriti card may be a *category* whose own name is a product label
# ("Elvenar", "Backend/Non-Game") rather than a routable target. The real
# assets are then the markdown bullets of its description, each shaped
# "<host><br><what it does>". Those bullets are the only authoritative host
# list for such a program, so a parser reading card names alone records no
# scope at all.
INTIGRITI_HOST_RANGE = re.compile(r"\((\d+)\s*-\s*(\d+)\)")
INTIGRITI_MAX_HOST_RANGE = 16


def expand_intigriti_host_range(label: str) -> list[str] | None:
    """Expand one ``xs(1-3).example.com`` shorthand into its explicit hosts.

    Return ``None`` when the shorthand is absent, reversed, wider than
    ``INTIGRITI_MAX_HOST_RANGE``, or would yield a non-host, so the caller
    routes it to review instead of inventing permission for hosts the program
    never enumerated.
    """
    matches = INTIGRITI_HOST_RANGE.findall(label)
    if len(matches) != 1:
        return None
    start, end = (int(bound) for bound in matches[0])
    if start > end or end - start + 1 > INTIGRITI_MAX_HOST_RANGE:
        return None
    hosts = [
        INTIGRITI_HOST_RANGE.sub(str(index), label, count=1)
        for index in range(start, end + 1)
    ]
    if not all(SCOPE_DOMAIN_PATTERN.fullmatch(host) for host in hosts):
        return None
    return hosts


def intigriti_description_assets(description_html: str) -> list[dict]:
    """Return the ``<host><br><description>`` bullets of a category card."""
    assets: list[dict] = []
    for item in re.findall(
        r"<li\b[^>]*>(.*?)</li>", description_html, flags=re.IGNORECASE | re.DOTALL
    ):
        # Split on the whole <br> tag: partitioning on "<br" would leave the
        # tag's own ">" at the front of the description text.
        head, _, tail = (re.split(r"(<br\b[^>]*>)", item, maxsplit=1) + ["", ""])[:3]
        label = html_to_text(head).strip()
        if not label:
            continue
        description = html_to_text(tail).strip()
        # "a.example.com / b.example.com" names one asset reachable at either
        # host. Split only on a whitespace-padded separator: a URL's own path
        # separator never carries surrounding whitespace, so an explicit
        # "https://host/path" bullet stays intact.
        for candidate in re.split(r"\s+/\s+", label):
            candidate = candidate.strip()
            if candidate:
                assets.append({"name": candidate, "description": description})
    return assets


def parse_intigriti_public_program(program: str, html_content: str) -> dict:
    """Parse rendered public Intigriti asset cards without an authenticated API."""
    domains: set[str] = set()
    urls: set[str] = set()
    groups: dict[str, list[dict]] = {}
    out_of_scope: list[dict] = []
    unresolved: list[str] = []
    cards = re.findall(
        r"<lib-asset-detail\b.*?</lib-asset-detail>", html_content,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if not cards:
        raise RuntimeError("Intigriti public page did not expose rendered asset cards")

    for card in cards:
        name_match = re.search(
            r'class="[^"]*asset-name[^"]*"[^>]*>.*?<(?:span|a)\b[^>]*>(.*?)</(?:span|a)>',
            card,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if not name_match:
            continue
        name = html_to_text(name_match.group(1)).strip()
        if not name:
            continue
        # Read type, tier, and the out-of-scope flag from the card header only.
        # A description may itself say "out-of-scope" about one bullet or name
        # another asset type, which must not reclassify the whole card.
        description_match = re.search(
            r'<div[^>]*class="[^"]*asset-description[^"]*"[^>]*>(.*)\Z',
            card,
            flags=re.IGNORECASE | re.DOTALL,
        )
        description_html = description_match.group(1) if description_match else ""
        header_html = card[: description_match.start()] if description_match else card
        card_text = html_to_text(header_html)
        asset_type = next(
            (kind for kind in INTIGRITI_ASSET_TYPES if re.search(rf"\b{re.escape(kind)}\b", card_text, re.IGNORECASE)),
            "other",
        )
        is_out_of_scope = "oos-asset" in card or bool(re.search(r"\bOut of scope\b", card_text, re.IGNORECASE))
        tier_match = re.search(r"\bTier\s+(\d+)\b", card_text, re.IGNORECASE)
        group = "out-of-scope" if is_out_of_scope else (f"tier-{tier_match.group(1)}" if tier_match else "in-scope")
        target = {
            "name": name,
            "uri": name,
            "category": asset_type.lower().replace(" ", "_"),
            "asset_type": asset_type,
            "description": "",
            "group": group,
            "in_scope": not is_out_of_scope,
            "ip_address": None,
        }
        if is_out_of_scope:
            out_of_scope.append(target)
            continue

        # Prefer the card's own name whenever it is routable, so cards that
        # already resolved keep their exact previous scope entries.
        card_domains: set[str] = set()
        card_urls: set[str] = set()
        add_bugcrowd_target_to_scope(card_domains, card_urls, name=name, uri=name)
        if card_domains or card_urls:
            domains |= card_domains
            urls |= card_urls
            groups.setdefault(group, []).append(target)
            continue

        # The name is not routable. Keep the card itself as an inventory record,
        # as every non-routable asset (app, source tree, product label) already
        # was, then add any hosts its description enumerates.
        groups.setdefault(group, []).append(target)
        for sub_asset in intigriti_description_assets(description_html):
            label = sub_asset["name"]
            candidates = [label]
            if not SCOPE_DOMAIN_PATTERN.fullmatch(label):
                candidates = expand_intigriti_host_range(label) or [label]
            for candidate in candidates:
                sub_domains: set[str] = set()
                sub_urls: set[str] = set()
                add_bugcrowd_target_to_scope(sub_domains, sub_urls, name=candidate, uri=candidate)
                if not (sub_domains or sub_urls):
                    unresolved.append(f"{name}: {label}")
                    continue
                domains |= sub_domains
                urls |= sub_urls
                groups.setdefault(group, []).append({
                    **target,
                    "name": candidate,
                    "uri": candidate,
                    "description": sub_asset["description"],
                    "parent": name,
                })

    if not domains and not urls:
        if "asset-description" not in html_content:
            # Intigriti renders a category card's host list client-side, so a
            # plain fetch of such a program carries names like "Elvenar" and no
            # hosts at all. Say so, rather than implying an empty scope.
            raise RuntimeError(
                "Intigriti public page contained no in-scope network assets and no rendered asset "
                "descriptions: this program's assets are category cards whose hosts load client-side. "
                "Render the program page in a browser, expand the assets, save the DOM, and re-run with "
                "--html-file <saved.html>"
            )
        raise RuntimeError("Intigriti public page contained no in-scope network assets")

    source_url = default_source_url(program, "intigriti")
    rules_text = html_to_text(html_content)
    blocked_keywords = {
        "brute force": "brute force",
        "denial of service": "denial of service",
        "dos/ddos": "denial of service",
        "social engineering": "social engineering",
        "physical access": "physical attacks",
        "spam": "spam",
    }
    blocked = sorted({label for needle, label in blocked_keywords.items() if needle in rules_text.lower()})
    return {
        "program": canonical_program_slug(program),
        "platform": "intigriti",
        "domains": domains,
        "urls": urls,
        "assets": [{"name": group, "targets": groups[group]} for group in sorted(groups)],
        "out_of_scope": out_of_scope,
        "rules": build_rules_profile(
            program=program,
            platform="intigriti",
            source_url=source_url,
            source_brief_url=source_url,
            status="open" if re.search(r"\bOpen\b", rules_text) else None,
            participation="public" if re.search(r"\bPublic\b", rules_text) else None,
            rules_text=rules_text,
            blocked_or_sensitive_classes=blocked,
            needs_review=[
                "Public rendered Intigriti asset cards are authoritative for assets; review the program rules before live testing.",
                *(
                    [
                        "Unresolved Intigriti asset labels (review by hand; not added to scope): "
                        + "; ".join(sorted(set(unresolved)))
                    ]
                    if unresolved
                    else []
                ),
            ],
        ),
        "raw": html_content,
    }


def render_asset_descriptions(scope_data: dict) -> str:
    """Render what each asset is for, keeping the scope lists hosts-only.

    A platform that explains its assets ("the master server", "the actual game
    world") carries targeting detail that belongs with the scope but must never
    widen it, so it is written here instead of in in-scope.txt.
    """
    rows: list[tuple[str, str, str, str]] = []
    for group in scope_data.get("assets", []):
        for target in group.get("targets", []):
            description = str(target.get("description") or "").strip()
            if not description:
                continue
            rows.append((
                str(group.get("name") or target.get("group") or ""),
                str(target.get("parent") or ""),
                str(target.get("uri") or target.get("name") or ""),
                description,
            ))
    if not rows:
        return ""
    program = scope_data.get("program", "")
    lines = [f"# Asset descriptions - {program}", ""]
    lines += [
        "Platform-supplied notes on what each in-scope asset does. Reference only:",
        "`in-scope.txt` and `out-of-scope.txt` remain the authoritative scope lists.",
        "",
    ]
    current = None
    for group_name, parent, uri, description in sorted(rows):
        heading = f"{group_name} / {parent}" if parent else group_name
        if heading != current:
            if current is not None:
                lines.append("")
            lines += [f"## {heading}", ""]
            current = heading
        lines.append(f"- `{uri}` - {description}")
    return "\n".join(lines).rstrip() + "\n"


SCOPE_DOMAIN_PATTERN = re.compile(
    r"(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def has_scope_control(value: str) -> bool:
    """Scope entries must remain one physical line through every consumer."""
    return any(unicodedata.category(char) in {"Cc", "Zl", "Zp"} for char in value)


def routable_scope_entry(value: str, *, url_to_host: bool = False) -> str | None:
    """Return a strict scope entry, dropping non-routable platform metadata.

    Preserve an in-scope HTTP(S) URL exactly so a path-scoped grant never widens.
    Out-of-scope callers may conservatively reduce a path URL to its host.
    """
    if has_scope_control(value):
        return None
    candidate = value.strip()
    if not candidate:
        return None
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return None
    if parsed.scheme.lower() in {"http", "https"}:
        try:
            host = parsed.hostname
            parsed.port  # Forces validation, including range checking.
        except ValueError:
            return None
        authority = parsed.netloc
        if (not host or "\\" in candidate or any(char in authority for char in "@%")
                or any(char.isspace() for char in authority) or authority.endswith(":")):
            return None
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if "[" in authority or "]" in authority or not SCOPE_DOMAIN_PATTERN.fullmatch(host):
                return None
        else:
            if ("[" in authority or "]" in authority) and address.version != 6:
                return None
        if url_to_host:
            return host
        return candidate
    candidate = re.sub(r"\.\s+", ".", candidate)
    if candidate.endswith("/*") and SCOPE_DOMAIN_PATTERN.fullmatch(candidate[:-2]):
        candidate = candidate[:-2]
    if any(char.isspace() for char in candidate):
        return None
    if "/" in candidate:
        try:
            return str(ipaddress.ip_network(candidate, strict=False))
        except ValueError:
            return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    return candidate.lower() if SCOPE_DOMAIN_PATTERN.fullmatch(candidate) else None


def grant_scope_entries(value: str) -> list[str]:
    """Return the in-scope lines one platform value grants, never wider than it is written.

    Besides strict entries this keeps a host glob the scope check grants as
    written (``api-*.example.com``) and splits a comma list made only of those.
    """
    def one(text: str) -> str | None:
        text = text.strip()
        if entry := routable_scope_entry(text):
            return entry
        if "*" in text and is_scope_rule_token(text) and not _ScopeEntry(text).has_invalid_authority():
            return text if "://" in text else text.lower()
        return None

    parts = value.split(",")
    if len(parts) > 1 and not value.strip().lower().startswith(("http://", "https://")):
        entries = [one(part) for part in parts]
        if all(entries):
            return entries
    entry = one(value)
    return [entry] if entry else []


def exclusion_scope_entry(value: str) -> str | None:
    """Return the exclusion line for one value, or None when the scope check could not use it."""
    entry = _exclusion_line(value)
    if not entry or _ScopeEntry(entry, exclusion=True).has_invalid_authority():
        return None
    # "192.0.2.1-192.0.2.9" and "2.0" pass as dotted names but no host ends in a number.
    if re.search(r"\.\d+$", entry) and "/" not in entry:
        try:
            ipaddress.ip_address(entry)
        except ValueError:
            return None
    return entry


def _exclusion_line(value: str) -> str | None:
    """Return a saved exclusion: path-scoped URLs stay URLs, bare origins become hosts.

    Flattening ``http://www.example.com/blog`` to ``www.example.com`` would deny
    the whole host when the program excluded one path; ScopeValidator enforces
    URL path exclusions directly. Host globs (``dev-*.example.com``) are kept as
    written, and ``example.com/blog`` is saved as the URL the scope check needs.
    """
    text = value.strip()
    if any(char.isspace() for char in text):
        return routable_scope_entry(text) if "://" not in text else None
    if not text.lower().startswith(("http://", "https://")):
        head, slash, _ = text.partition("/")
        try:
            ipaddress.ip_address(head)
        except ValueError:
            pass
        else:
            # 192.0.2.0/* or a bad prefix may name a range; never save it as one address.
            if slash:
                try:
                    return str(ipaddress.ip_network(text, strict=False))
                except ValueError:
                    return None
        if entry := routable_scope_entry(text):
            return entry
        if not slash and is_scope_rule_token(text):
            return text.lower().rstrip(".")
        text = "https://" + text.split("://", 1)[-1]
    # A host glob is valid when a letter in place of each star makes a valid host.
    scheme, _, rest = text.partition("://")
    authority = re.match(r"[^/?#]*", rest).group()
    if not routable_scope_entry(f"{scheme}://{authority.replace('*', 'a')}{rest[len(authority):]}"):
        return None
    parsed = urlparse(text)
    path = parsed.path
    if "*" in path.rstrip("*"):
        # The scope check compares a literal prefix, so stop at the first star (wider, not narrower).
        path = path.split("*", 1)[0]
        if not path.strip("/"):
            return None  # "/*/admin" has no prefix to deny short of the whole host
    if path.strip("/*"):
        return parsed._replace(scheme=parsed.scheme.lower(), netloc=parsed.netloc.lower(), path=path).geturl()
    # No path: deny the whole host (wider than any port or query qualifier).
    return parsed.hostname


def exclusion_scope_entries(value: str) -> tuple[set[str], bool]:
    """Return ``(lines, complete)`` for one platform exclusion value.

    ``complete`` is False when part of the value is prose no line stands for;
    the hosts it names are still returned.
    """
    entries = [exclusion_scope_entry(token) or exclusion_scope_entry(token.strip("():"))
               for token in re.split(r"[\s,;]+", value) if token]
    if entries and all(entries):
        return set(entries), True
    if whole := exclusion_scope_entry(value):
        return {whole}, True
    return {entry for entry in entries if entry}, False


def covers_exact_grant(line: str, grants: set[str]) -> bool:
    """True when an exclusion line denies something in-scope.txt grants by exact name."""
    rule = _ScopeEntry(line, exclusion=True)
    for grant in grants:
        if not grant.lower().startswith(("http://", "https://")):
            if "/" in grant:  # a CIDR names a range
                continue
            grant = f"https://[{grant}]/" if ":" in grant else f"https://{grant}/"
        if "*" not in (urlparse(grant).hostname or "*") and rule.matches(grant, exclusion=True):
            return True
    return False


def bugcrowd_exclusion_entries(target: dict) -> set[str]:
    """Resolve both fields conservatively; never publish an ambiguous exclusion."""
    uri = str(target.get("uri") or "")
    name = str(target.get("name") or "")
    unresolved = (f"unresolved Bugcrowd exclusion {name or uri!r}; review scope before saving "
                  "(scope-review.json records how to read it)")
    if has_scope_control(uri) or has_scope_control(name):
        raise RuntimeError(unresolved)
    uri = uri.strip()
    name = name.strip()
    entries: set[str] = set()
    for field, value in (("uri", uri), ("name", name)):
        if not value:
            continue
        host = bugcrowd_descriptive_host(value) if field == "name" else None
        found, complete = ({host}, True) if host else exclusion_scope_entries(value)
        if not complete:
            raise RuntimeError(unresolved)
        entries |= found
    if not entries:
        raise RuntimeError(unresolved)
    return entries


def load_scope_review(slug: str) -> dict | None:
    """Load the operator-reviewed scope resolution file for a program."""
    path = scopes_root() / slug / "scope-review.json"
    if not path.exists():
        return None
    try:
        review = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"invalid scope review file {path}: {exc}") from exc
    if not isinstance(review, dict):
        raise ValueError(f"scope review file {path} must be a JSON object")
    return review


def apply_scope_review(slug: str, scope_data: dict) -> dict:
    """Apply reviewed grant/exclusion resolutions to parsed scope data.

    ``~/Shared/scopes/<slug>/scope-review.json`` records operator resolutions
    for platform targets the conservative parser refuses to auto-publish
    (wildcard grants paired with mismatched URIs, wildcard exclusions). The
    verbatim platform exclusion records are preserved under
    ``platform_exclusions_verbatim`` so ``out-of-scope.json`` keeps its
    complete-platform-record contract.
    """
    review = load_scope_review(slug)
    if not review:
        return scope_data
    applied = {"source": str(review.get("source") or ""), "grants": [], "exclusions": [], "skipped": []}

    listed = {str(value).strip().lower() for value in [*scope_data.get("domains", []), *scope_data.get("urls", [])]}
    for group in scope_data.get("assets") or []:
        for target in group.get("targets") or []:
            if target.get("in_scope", True):
                listed |= {str(target.get(field) or "").strip().lower() for field in ("name", "uri")}
    listed |= {host.lower() for value in listed if (host := routable_scope_entry(value, url_to_host=True))}
    for grant in review.get("grants") or []:
        entry = str(grant.get("entry") or "")
        if not str(grant.get("platform_name") or "") or not routable_scope_entry(entry):
            raise ValueError(f"invalid reviewed grant in scope-review.json: {grant!r}")
        if str(grant["platform_name"]).strip().lower() not in listed:
            print(f"[!] Reviewed grant '{entry}' not applied: the program no longer lists '{grant['platform_name']}'")
            continue
        if entry not in scope_data.get("domains", set()) and entry not in scope_data.get("urls", set()):
            scope_data.setdefault("domains", set()).add(entry)
        applied["grants"].append({"platform_name": grant["platform_name"], "entry": entry,
                                  "reason": str(grant.get("reason") or "")})

    resolutions = {}
    for exclusion in review.get("exclusions") or []:
        platform_name = str(exclusion.get("platform_name") or "")
        if not platform_name:
            raise ValueError(f"invalid reviewed exclusion in scope-review.json: {exclusion!r}")
        resolutions[platform_name] = exclusion

    scope_data["platform_exclusions_verbatim"] = [dict(t) for t in scope_data.get("out_of_scope", [])]
    resolved_out = []
    for target in scope_data["out_of_scope"]:
        reviewed = resolutions.get(str(target.get("name") or ""))
        if reviewed is None:
            resolved_out.append(target)
            continue
        if reviewed.get("skip"):
            applied["skipped"].append({"platform_name": reviewed["platform_name"],
                                       "reason": str(reviewed.get("reason") or "")})
            continue
        entry = str(reviewed.get("entry") or "")
        if not exclusion_scope_entry(entry):
            raise ValueError(f"invalid reviewed exclusion entry for {reviewed['platform_name']!r}: {entry!r}")
        resolved = dict(target)
        resolved["name"] = entry
        resolved["uri"] = ""
        resolved["review_resolved_from"] = reviewed["platform_name"]
        resolved_out.append(resolved)
        applied["exclusions"].append({"platform_name": reviewed["platform_name"], "entry": entry,
                                      "reason": str(reviewed.get("reason") or "")})
    scope_data["out_of_scope"] = resolved_out
    scope_data["scope_review_applied"] = applied
    return scope_data


def render_program_policy(scope_data: dict) -> str:
    rules = scope_data.get("rules", {})
    lines = [
        f"# {scope_data.get('program')} Program Policy",
        "",
        f"- Platform: {scope_data.get('platform')}",
        f"- Source: {rules.get('source_url', '')}",
        f"- Brief JSON: {rules.get('source_brief_url', '')}",
        f"- Participation: {rules.get('participation') or 'unknown'}",
        f"- Status: {rules.get('status') or 'unknown'}",
        "",
        "## In-Scope Assets",
        "",
    ]
    for domain in sorted(scope_data.get("domains", [])):
        lines.append(f"- `{domain}`")
    for url in sorted(scope_data.get("urls", [])):
        lines.append(f"- `{url}`")
    if scope_data.get("out_of_scope"):
        lines.extend(["", "## Out-Of-Scope Assets", ""])
        for target in scope_data["out_of_scope"]:
            lines.append(f"- `{target.get('uri') or target.get('name')}` ({target.get('group')})")
    lines.extend(["", "## Machine-Tagged Blocked/Sensitive Classes", ""])
    blocked = rules.get("blocked_or_sensitive_classes") or []
    if blocked:
        for item in blocked:
            lines.append(f"- {item}")
    else:
        lines.append("- None machine-tagged; review rules text before live testing.")
    lines.extend(["", "## Rules Text", "", rules.get("rules_text") or "No rules text extracted."])
    applied_review = scope_data.get("scope_review_applied")
    if applied_review:
        lines.extend(["", "## Reviewed Scope Resolution", ""])
        if applied_review.get("source"):
            lines.append(f"Review source: {applied_review['source']}")
        for grant in applied_review.get("grants") or []:
            reason = f" — {grant['reason']}" if grant.get("reason") else ""
            lines.append(f"- Grant `{grant['entry']}` resolved from platform target `{grant['platform_name']}`{reason}")
        for exclusion in applied_review.get("exclusions") or []:
            reason = f" — {exclusion['reason']}" if exclusion.get("reason") else ""
            lines.append(f"- Exclusion `{exclusion['entry']}` resolved from platform target `{exclusion['platform_name']}`{reason}")
        for skipped in applied_review.get("skipped") or []:
            reason = f" — {skipped['reason']}" if skipped.get("reason") else ""
            lines.append(f"- Platform exclusion `{skipped['platform_name']}` deliberately not published as a strict entry{reason}")
        lines.append("- Verbatim platform exclusion records: `out-of-scope.json`.")
    return "\n".join(lines).rstrip() + "\n"


def initialize_duplicate_intelligence(base: Path) -> bool:
    """Create a manual, non-authoritative record without replacing user data."""
    path = base / "duplicate-intelligence.md"
    if os.path.lexists(path):
        return False
    fd, name = tempfile.mkstemp(prefix=".duplicate-intelligence-", dir=base)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(
                "# Duplicate intelligence\n\n"
                "No observations recorded. Duplicate risk is unknown until evidence is supplied.\n\n"
                "## Program-level observations\n\n"
                "## Target and vulnerability-category observations\n"
            )
        try:
            os.link(temporary, path)
        except FileExistsError:
            return False
        return True
    finally:
        temporary.unlink(missing_ok=True)


def scopes_root() -> Path:
    return scopes_base()


def unsaved_in_scope_assets(scope_data: dict, saved: set[str]) -> list[str]:
    """Name the in-scope targets that put no line in in-scope.txt; apps and source trees never do."""
    targets = [target for group in scope_data.get("assets") or [] for target in group.get("targets") or []]
    parents = {target.get("parent") for target in targets}
    lines = {entry.lower() for entry in saved}
    names = []
    for target in targets:
        values = [str(target.get(field) or "").strip() for field in ("uri", "name")]
        if (not target.get("in_scope", True) or target.get("category") in NON_HOST_CATEGORIES
                or target.get("name") in parents):
            continue
        forms = {form.lower() for value in values if value
                 for form in (*grant_scope_entries(value), bugcrowd_descriptive_host(value) or "")}
        if not forms & lines:
            names.append(values[1] or values[0])
    return names


def save_scope(program: str, scope_data: dict, *, legacy: bool = True, release_check: bool = False):
    """Save scope data to the canonical Shared scopes folder.

    After the scope files are written, the typed inventory files
    (``scope-items.json``, ``scope-history.jsonl``, ``scope-pull.json``) are
    rebuilt from them. ``release_check`` adds the per-pull release-changed
    requests for in-scope app and executable items.
    """
    slug = canonical_program_slug(program)
    if not scope_data.get("domains") and not scope_data.get("urls"):
        raise RuntimeError(
            f"Parsed 0 in-scope network assets for '{slug}'; refusing to overwrite scope files. "
            "Check the program handle, platform response, and current program scope."
        )
    if any(has_scope_control(str(value)) for value in [*scope_data.get("domains", []), *scope_data.get("urls", [])]):
        raise ValueError("control character in scope entry; refusing to save")
    if any(has_scope_control(str(target.get(field) or ""))
           for target in scope_data.get("out_of_scope", []) for field in ("name", "uri")):
        raise ValueError("control character in scope exclusion; refusing to save")
    base = scopes_root() / slug
    raw_base = base / "raw"

    in_scope = "# In-scope domains and URLs\n"
    strict_in_scope: set[str] = set()
    dropped_in_scope: list[str] = []
    for value in [*scope_data.get("domains", []), *scope_data.get("urls", [])]:
        entries = grant_scope_entries(str(value))
        strict_in_scope.update(entries)
        if not entries:
            dropped_in_scope.append(str(value))
    if not strict_in_scope:
        raise RuntimeError(
            f"None of the in-scope entries for '{slug}' is a host or URL the scope check can use; "
            f"refusing to overwrite scope files: {'; '.join(sorted(dropped_in_scope))}"
        )
    dropped_in_scope += unsaved_in_scope_assets(scope_data, strict_in_scope)
    for entry in sorted(strict_in_scope):
        in_scope += f"{entry}\n"

    out_of_scope = ""
    unparsed_exclusions: list[str] = []
    if scope_data.get("platform") == "bugcrowd":
        strict_out_of_scope = set().union(*(
            bugcrowd_exclusion_entries(target) for target in scope_data.get("out_of_scope", [])
        ))
    else:
        strict_out_of_scope = set()
        for target in scope_data.get("out_of_scope", []):
            value = str(target.get("uri") or target.get("name") or "")
            entries, complete = exclusion_scope_entries(value)
            if not complete:
                # Prose often names the allowed host: "any system other than https://app.example.com".
                entries = {entry for entry in entries if not covers_exact_grant(entry, strict_in_scope)}
            strict_out_of_scope |= entries
            if not complete and (entries or target.get("category") not in NON_HOST_CATEGORIES):
                unparsed_exclusions.append(
                    (value or "(exclusion with no name)") + (f" (saved only: {', '.join(sorted(entries))})" if entries else ""))
    scope_data["unparsed_exclusions"] = unparsed_exclusions
    for entry in sorted(strict_out_of_scope):
        out_of_scope += f"{entry}\n"

    policy_body = render_program_policy(scope_data)
    if len(policy_body.encode("utf-8")) > POLICY_SIZE_WARN_BYTES:
        print(
            f"[!] program-policy.md for '{slug}' is {len(policy_body.encode('utf-8')) // 1024} KB; "
            "a page-wide text extraction may have captured site chrome. Review its Rules Text."
        )

    # Build every body and expand seeds before touching either scope tree.
    files = [
        (base / "in-scope.txt", in_scope),
        (base / "out-of-scope.txt", out_of_scope),
        (base / "out-of-scope.json", json.dumps(scope_data.get("platform_exclusions_verbatim") or scope_data.get("out_of_scope", []), indent=2, sort_keys=True) + "\n"),
        (base / "assets.json", json.dumps(scope_data.get("assets", []), indent=2, sort_keys=True) + "\n"),
        (base / "rules-of-engagement.json", json.dumps(scope_data.get("rules", {}), indent=2, sort_keys=True) + "\n"),
        (base / "program-policy.md", policy_body),
    ]
    if asset_descriptions := render_asset_descriptions(scope_data):
        files.append((base / "asset-descriptions.md", asset_descriptions))
    if scope_data.get("raw"):
        raw = scope_data["raw"]
        if isinstance(raw, str):
            files.append((raw_base / f"{scope_data.get('platform', 'source')}-page.html", raw))
        else:
            files.append((raw_base / f"{scope_data.get('platform', 'source')}-brief.json", json.dumps(raw, indent=2, sort_keys=True) + "\n"))

    if legacy:
        legacy_program_base = legacy_recon_base() / slug
        legacy_base = legacy_program_base / "scope"
        url_lines, wild_lines = recon_seed_lines(scope_data.get("domains", set()), scope_data.get("urls", set()))
        seed_counts = {"urls": len(url_lines), "wildcards": len(wild_lines)}
        files.extend([
            (legacy_base / "in-scope.txt", in_scope),
            (legacy_base / "out-of-scope.txt", out_of_scope),
            (legacy_program_base / "urls.txt", "\n".join(url_lines) + ("\n" if url_lines else "")),
            (legacy_program_base / "wild.txt", "\n".join(wild_lines) + ("\n" if wild_lines else "")),
        ])
    else:
        seed_counts = {"urls": 0, "wildcards": 0}

    changed = [write_if_changed(path, body) for path, body in files]
    try:
        intelligence_created = initialize_duplicate_intelligence(base)
    except OSError as exc:
        intelligence_created = False
        print(f"[!] Scope saved, but manual duplicate intelligence could not be initialized: {exc}")
    print(f"[+] Saved scope to: {base}")
    print(f"    Changed: {'yes' if any(changed) else 'no'}")
    if intelligence_created:
        print("    Initialized manual duplicate-intelligence.md (risk unknown)")
    url_count = sum(entry.lower().startswith(("http://", "https://")) for entry in strict_in_scope)
    print(f"    Domains: {len(strict_in_scope) - url_count}")
    print(f"    URLs: {url_count}")
    print(f"    Exclusions: {len(strict_out_of_scope)}")
    if dropped_in_scope:
        print("    Listed in scope but not saved, so the scope check refuses them: "
              + "; ".join(sorted(set(dropped_in_scope))))
    if unparsed_exclusions:
        print(f"[!] {len(unparsed_exclusions)} exclusion(s) have no line the scope check can enforce. Stay off them "
              f"by hand, or give each an entry (or skip) in {base / 'scope-review.json'} and pull again:")
        for value in unparsed_exclusions:
            print(f"    - {value}")
    report_published_limit(slug, base.parent)
    if legacy:
        print(f"    Recon seeds: {seed_counts['urls']} urls, {seed_counts['wildcards']} wildcards")
    try:
        summary = scope_inventory.write_inventory(base, source="pull", program=slug, release_check=release_check)
    except Exception as exc:  # noqa: BLE001 - the inventory never fails a saved pull
        print(f"[!] Scope saved, but the scope inventory could not be written: {exc}")
        if not isinstance(exc, scope_inventory.InventoryLockTimeout):
            try:  # Keep pulled_at current so --if-older-than does not re-pull every run.
                scope_inventory.record_attempt(base, "ok", program=slug)
            except OSError:
                pass
    else:
        note = f", history: {summary['history']}" if summary["history"] else ""
        print(f"    Inventory: {summary['items']} items{note}, release changes: {summary['release_changed']}")


def report_published_limit(slug: str, scopes: Path) -> None:
    """Put the rate the program publishes where everything that paces itself reads it."""
    try:
        from program_config import _parse_rate_limit_conf, ProgramConfig, published_day_cap, published_limit, save_published_limit

        written = save_published_limit(slug, shared_root(), scopes)
        if written:
            print(f"    Rate limit: saved from the program's rules in {written}")
            return
        published = published_limit(slug, scopes)
        folder = shared_root() / "web_bounty" / slug
        conf = next((p for p in (folder / "web" / "rate_limit.conf", folder / "rate_limit.conf") if p.is_file()), None)
        day = published_day_cap(slug, scopes)
        if day and conf and not re.search(r"^\s*day\s*=", conf.read_text(encoding="utf-8"), re.MULTILINE):
            print(f"[!] The rules allow {day[0]:,} requests a day ({day[1]}), and {conf} doesn't say so. If that's right, add day={day[0]}.")
        ours = _parse_rate_limit_conf(conf, ProgramConfig(slug)).rate_limit_rps if conf else None
        if published and conf and (ours is None or published[0] < ours):
            print(f"[!] The rules state {published[0]:.4g} requests a second ({published[2]}), lower than {conf}. Check which is right.")
    except (ImportError, OSError, ValueError) as exc:
        print(f"[!] Scope saved, but the program's rate limit wasn't checked: {exc}")


def detect_platform(program: str, platform: str | None = None) -> str:
    """Return the given platform or auto-detect one from the program string."""
    if platform:
        return platform
    if "hackerone" in program.lower() or "h1" in program.lower():
        return "hackerone"
    if "bugcrowd" in program.lower() or "bc" in program.lower():
        return "bugcrowd"
    if "intigriti" in program.lower():
        return "intigriti"
    return "hackerone"  # Default


def scope_slug(program: str, platform: str | None = None) -> str:
    """The scope directory name a pull of this program writes."""
    if detect_platform(program, platform) == "hackerone":
        return hackerone_handle(program)
    return canonical_program_slug(program)


def _pin_slug(scope_data: dict, slug: str | None) -> dict:
    """Keep a refresh's program name on the scope dir it refreshes."""
    if slug:
        scope_data["program"] = slug
        if isinstance(scope_data.get("rules"), dict):
            scope_data["rules"]["program"] = slug
    return scope_data


def pull_scope(program: str, platform: str = None, *, use_api: bool = False, release_check: bool = True,
               slug: str | None = None, html_file: str | None = None):
    """Pull scope for a program.

    ``slug`` pins the output directory. A refresh passes the existing dir name
    with the recorded source URL so the save lands in the dir being refreshed
    even when its name differs from the URL's last path part.

    ``html_file`` parses an already-rendered copy of the program page instead of
    fetching it. A platform that builds its asset list client-side cannot be
    read by a plain fetch, so the rendered DOM is the only complete source.
    """
    print(f"[*] Pulling scope for: {program}")
    platform = detect_platform(program, platform)

    if use_api and platform != "bugcrowd":
        print("[!] --api is currently only reserved for Bugcrowd API-backed scope pulls")
    if use_api and platform == "bugcrowd":
        raise RuntimeError("Bugcrowd API mode is not implemented yet; omit --api to use the public engagement scrape")

    if platform == "hackerone":
        handle = hackerone_handle(program)
        source_url = PLATFORMS["hackerone"].format(program=handle)
        print(f"[*] Fetching structured scope from: {HACKERONE_GRAPHQL} (handle={handle})")
        team = fetch_hackerone_team(handle)
        scope_data = parse_hackerone_scope(team)
        scope_data.update({
            "program": handle,
            "platform": "hackerone",
            "rules": build_rules_profile(
                program=handle,
                platform="hackerone",
                source_url=f"{source_url}/policy_scopes",
                source_brief_url=HACKERONE_GRAPHQL,
                rules_text=team.get("policy") or "",
                status="open" if team.get("submission_state") == "open" else team.get("submission_state"),
                participation="bounty" if team.get("offers_bounties") else "vdp",
                needs_review=["Structured scope is authoritative for assets; review policy text before live testing."],
            ),
            "raw": team,
        })
        scope_data = apply_scope_review(slug or handle, _pin_slug(scope_data, slug))
        save_scope(slug or handle, scope_data, release_check=release_check)
        return scope_data

    # Build URL
    if platform == "hackerone" and not program.startswith("http"):
        url = PLATFORMS.get(platform, PLATFORMS["hackerone"]).format(program=program)
    elif platform == "bugcrowd" and not program.startswith("http"):
        url = f"https://bugcrowd.com/engagements/{program}"
    elif platform == "intigriti" and not program.startswith("http"):
        url = default_source_url(program, "intigriti")
    else:
        url = program
    print(f"[*] Fetching from: {url}")
    
    # Fetch
    if html_file:
        content = Path(html_file).read_text(encoding="utf-8", errors="replace")
        print(f"[*] Parsing saved rendered page: {html_file} ({len(content)} bytes)")
    else:
        content = fetch_page(url)
    if not content:
        print("[!] Failed to fetch page")
        return
    
    # Parse
    if platform == "bugcrowd":
        scope_data = parse_bugcrowd_public_engagement(program, content)
    elif platform == "intigriti":
        scope_data = parse_intigriti_public_program(program, content)
    else:
        domains = set()
        domain_pattern = r'(?:[*]?\.)?([a-z0-9][-a-z0-9]*\.[a-z]{2,})'
        for match in re.finditer(domain_pattern, content):
            d = match.group(0)
            if d and not d.startswith("www.") and "." in d:
                domains.add(d)
        scope_data = {
            "program": canonical_program_slug(program),
            "platform": platform,
            "domains": domains,
            "urls": set(),
            "assets": [],
            "rules": build_rules_profile(
                program=program,
                platform=platform,
                source_url=url,
                rules_text=html_to_text(content),
                needs_review=[
                    f"{platform} fallback currently extracts assets best-effort; review policy text/API output before live testing.",
                ],
            ),
            "raw": None,
        }
    
    # Save
    scope_data = apply_scope_review(slug or canonical_program_slug(program), _pin_slug(scope_data, slug))
    save_scope(slug or program, scope_data, release_check=release_check)
    return scope_data


DAY_SECONDS = 86400
FAILED_PULL_BACKOFF = timedelta(hours=24)


def rebuild_inventory(slug: str) -> int:
    """Rebuild the inventory for one saved scope dir from its files only."""
    base = scopes_root() / slug
    if not base.is_dir():
        print(f"[!] No saved scope for '{slug}' at {base}")
        return 1
    try:
        summary = scope_inventory.write_inventory(base, source="rebuild", program=slug)
    except Exception as exc:  # noqa: BLE001 - report one line, not a traceback
        print(f"[!] {slug}: inventory rebuild failed: {type(exc).__name__}: {exc}")
        return 1
    note = f", history: {summary['history']}" if summary["history"] else ""
    print(f"[+] {slug}: {summary['items']} items{note}")
    return 0


def rebuild_all_inventories() -> int:
    root = scopes_root()
    if not root.is_dir():
        print(f"[!] No scopes directory at {root}")
        return 1
    failures = 0
    for base in sorted(root.iterdir()):
        # Alias symlinks point at a real program dir that is rebuilt on its own.
        if base.is_symlink() or not base.is_dir() or base.name.startswith("."):
            continue
        failures += rebuild_inventory(base.name)
    return 1 if failures else 0


def _age_days(moment) -> float:
    return (scope_inventory.utcnow() - moment).total_seconds() / DAY_SECONDS


def recorded_origin(base: Path) -> tuple[str | None, str | None]:
    """Platform and source URL an existing scope dir was pulled from."""
    platform = source_url = None
    for name in (scope_inventory.PULL_FILE, "rules-of-engagement.json"):
        data = scope_inventory.read_json(base / name)
        if not isinstance(data, dict):
            continue
        value = data.get("platform")
        if platform is None and isinstance(value, str) and value.strip():
            platform = value.strip().lower()
        if source_url is None:
            source_url = scope_inventory.saved_source_url(data)
    return platform, source_url


def _record(base: Path, status: str, *, error: str | None = None, program: str) -> None:
    try:
        scope_inventory.record_attempt(base, status, error=error, program=program)
    except OSError as exc:
        print(f"[!] could not record pull state: {exc}")


def run_pull(program: str, platform: str | None, *, use_api: bool, release_check: bool,
             if_older_than: float | None = None, force_platform: bool = False,
             html_file: str | None = None) -> int:
    """CLI pull with saved-origin reuse, freshness skip, failure recording and backoff.

    An existing scope dir is refreshed from the platform and source URL it
    records, never from platform auto-detection. A different explicit
    ``--platform`` refuses unless ``force_platform``.
    """
    slug = scope_slug(program, platform)
    base = scopes_root() / slug
    if base.is_symlink():
        # An alias (e.g. short -> canonical_name) refreshes under the canonical
        # dir name, so alternating names never flip the recorded program.
        try:
            real = base.resolve(strict=True)
            if real.parent == scopes_root().resolve():
                slug, base = real.name, real
        except OSError:
            pass
    saved = base.is_dir()
    target, target_slug = program, None
    recorded_source = None
    if saved:
        recorded_platform, recorded_source = recorded_origin(base)
        if recorded_platform:
            if platform and platform != recorded_platform and not force_platform:
                print(f"[!] {slug}: saved scope was pulled from {recorded_platform}; refusing --platform {platform} "
                      "(pass --force-platform to replace it)")
                return 1
            if not (platform and force_platform):
                platform = recorded_platform
                target, target_slug = recorded_source or program, slug
    pulled = scope_inventory.last_pulled(base) if saved else None
    if if_older_than is not None and saved:
        if pulled is not None and _age_days(pulled) < if_older_than:
            print(f"scope fresh (pulled {int(_age_days(pulled))} days ago)")
            return 0
        state = scope_inventory.read_json(base / scope_inventory.PULL_FILE)
        failed_at = scope_inventory.parse_iso(state.get("last_failed_at")) if isinstance(state, dict) else None
        if failed_at is not None and scope_inventory.utcnow() - failed_at < FAILED_PULL_BACKOFF:
            retry = scope_inventory.iso(failed_at + FAILED_PULL_BACKOFF)
            _record(base, "skipped_backoff", program=slug)
            print(f"[!] scope stale but last pull failed at {scope_inventory.iso(failed_at)}; "
                  f"not retrying before {retry}; continuing with saved scope")
            return 0

    if platform is not None and platform not in PLATFORMS:
        error = f"saved scope platform '{platform}' is not supported by scope_puller; refresh it manually"
        _record(base, "failed", error=error, program=slug)
        print(f"[!] {slug}: {error}" + ("; continuing with saved scope" if if_older_than is not None else ""))
        return 0 if if_older_than is not None else 1

    if saved and not recorded_source and not force_platform and not program.startswith("http"):
        # The dir name is not always the platform handle; guessing it can pull another program.
        error = (f"saved scope records no source URL; pull it explicitly: --platform P --force-platform "
                 f"pulls '{slug}' by name, or pass the program page URL (writes the dir named by its handle)")
        _record(base, "failed", error=error, program=slug)
        print(f"[!] {slug}: {error}" + ("; continuing with saved scope" if if_older_than is not None else ""))
        return 0 if if_older_than is not None else 1

    try:
        result = pull_scope(target, platform, use_api=use_api, release_check=release_check,
                            slug=target_slug, html_file=html_file)
        error = None if result is not None else "failed to fetch program page"
    except Exception as exc:  # noqa: BLE001 - any pull failure keeps the saved scope
        error = f"{type(exc).__name__}: {exc}"
    if error is None:
        unparsed = result.get("unparsed_exclusions") if isinstance(result, dict) else None
        return UNPARSED_EXCLUSIONS_EXIT if unparsed else 0
    _record(base, "failed", error=error, program=slug)
    if if_older_than is not None and saved:
        age = f"{int(_age_days(pulled))} days old" if pulled is not None else "of unknown age"
        print(f"[!] scope refresh failed ({error}); continuing with saved scope ({age})")
        return 0
    print(f"[!] {error}")
    return 1


def build_arg_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        description="Pull published bug bounty scope from a platform page.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=dedent(
            """\
            Example:
              bbh agents/scope_puller.py canva --platform bugcrowd
              bbh agents/scope_puller.py canva --if-older-than 7
              bbh agents/scope_puller.py --rebuild-inventory --all

            Output:
              ~/Shared/scopes/<program>/

            Exit codes:
              0 saved, 1 failed, 3 saved but an exclusion is not enforced (each is printed)
            """
        ),
    )


def main() -> int:
    parser = build_arg_parser()
    parser.add_argument("program", nargs="?", help="Program handle or full scope page URL")
    parser.add_argument(
        "--platform",
        "-p",
        choices=["hackerone", "bugcrowd", "intigriti"],
        help="Platform slug. Auto-detected when omitted.",
    )
    parser.add_argument(
        "--api",
        action="store_true",
        help="Use the platform API path where implemented. Bugcrowd defaults to public engagement scraping unless this is set.",
    )
    parser.add_argument(
        "--if-older-than",
        type=float,
        metavar="DAYS",
        help="Pull only when the saved scope is at least DAYS old. A failed refresh keeps the saved "
             "scope, prints a warning and exits 0; retries are skipped for 24 h after a failure.",
    )
    parser.add_argument(
        "--rebuild-inventory",
        action="store_true",
        help="Rebuild scope-items.json/scope-history.jsonl/scope-pull.json offline from the saved scope files.",
    )
    parser.add_argument(
        "--force-platform",
        action="store_true",
        help="Pull an existing scope dir with --platform as typed: replaces a different recorded platform, "
             "and is the way to pull a saved dir that records no source URL by its name.",
    )
    parser.add_argument("--all", action="store_true", help="With --rebuild-inventory: every saved scope dir.")
    parser.add_argument(
        "--no-release-check",
        action="store_true",
        help="Skip the per-pull app/executable release-changed requests.",
    )
    parser.add_argument(
        "--no-duplicate-intel",
        action="store_true",
        help="Skip refreshing duplicate-intelligence.md from the platform APIs (agents/duplicate_intel.py).",
    )
    parser.add_argument(
        "--html-file",
        metavar="PATH",
        help="Parse this already-rendered copy of the program page instead of fetching it. Use it when "
             "the platform builds its asset list client-side: render the page, expand the assets, save "
             "the DOM, then pass the file with the program URL or handle.",
    )
    args = parser.parse_args()

    if args.force_platform and not args.platform:
        parser.error("--force-platform requires --platform")
    if args.all and not args.rebuild_inventory:
        parser.error("--all requires --rebuild-inventory")
    if args.rebuild_inventory:
        if args.all == bool(args.program):
            parser.error("--rebuild-inventory needs exactly one of <program> or --all")
        if args.if_older_than is not None:
            parser.error("--if-older-than does not apply to --rebuild-inventory")
        return rebuild_all_inventories() if args.all else rebuild_inventory(scope_slug(args.program, args.platform))
    if not args.program:
        parser.error("program is required")
    if args.if_older_than is not None and args.if_older_than < 0:
        parser.error("--if-older-than must be >= 0")
    code = run_pull(args.program, args.platform, use_api=args.api, html_file=args.html_file,
                    release_check=not args.no_release_check, if_older_than=args.if_older_than,
                    force_platform=args.force_platform)
    if code in (0, UNPARSED_EXCLUSIONS_EXIT) and not args.no_duplicate_intel:
        refresh_duplicate_intelligence(args.program, args.platform, if_older_than=args.if_older_than)
    return code


def refresh_duplicate_intelligence(program: str, platform: str | None, *, if_older_than: float | None) -> None:
    """Best effort: a scope pull never fails because duplicate data is unavailable."""
    try:
        import duplicate_intel
    except ImportError:
        from agents import duplicate_intel

    base = scopes_root() / scope_slug(program, platform)
    if base.is_dir():
        duplicate_intel.report(base, if_older_than=if_older_than)


if __name__ == "__main__":
    raise SystemExit(main())
