#!/usr/bin/env python3
"""What is already known or tested on a host or URL: dedupe before testing, record app behavior and gadgets.

Stores agent observations in a filesystem tree that mirrors the application URL
structure, indexed by ``map.jsonl`` for cross-surface queries.

Layout::

    recon/maps/
    ├── map.jsonl                     # Index: one JSONL line per observation
    ├── _app/index.md                 # App-wide overview
    ├── _app/{observation}/index.md   # App-wide observations (scope=app)
    ├── {surface}/
    │   ├── _surface/index.md         # Surface-wide overview
    │   ├── _surface/{observation}/index.md  # Surface-wide observations
    │   └── {url_path}/{observation}/index.md  # URL observations
    └── _crossref/
        └── {url_path}/index.md       # Auto-regenerated: all surfaces for this URL

CLI Usage::

    # Initialise
    bbh agents/map_store.py init --program canva --family web_bounty --lane web

    # Write an observation
    printf '%s\n' 'CSRF token `_csrf`, reflected XSS in `?redirect=`.' > /tmp/mapstore-body.md
    bbh agents/map_store.py write --program canva \\
        --url "https://app.com/login" --surface js \\
        --body-file /tmp/mapstore-body.md \\
        --tags "csrf,xss-reflected" --scope url

    # Query by URL
    bbh agents/map_store.py query --program canva \\
        --url "app.com/login"

    # Query by URL + surface filter
    bbh agents/map_store.py query --program canva \\
        --url "app.com/login" --surface xss

    # Archive a stale gadget/note after current testing proves it no longer works
    bbh agents/map_store.py update-status --program canva \\
        --path "xss/app.com_s_login/old-gadget/index.md" \\
        --status archived \\
        --reason "Retested current login flow twice; sink no longer renders."

    # Mark a gadget one testable link from a submittable finding (marker tag, in place)
    bbh agents/map_store.py tag --program canva \\
        --path "xss/app.com_s_login/old-gadget/index.md" \\
        --add close-to-bug --reason "Only cross-account delivery remains; test invite render."

    # Rebuild cross-reference views
    bbh agents/map_store.py rebuild-crossref --program canva
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import re
import shlex
import shutil
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Reuse bounty_notes normalisation so URLs match across systems.
try:
    from agents.bounty_notes import normalize_url
except ImportError:
    def normalize_url(value: str) -> str:
        value = value.strip()
        if not value:
            return value
        parse_value = value if "://" in value else f"https://{value}"
        parsed = urlsplit(parse_value)
        host = parsed.netloc.lower()
        path = re.sub(r"/+", "/", parsed.path or "/")
        if path != "/":
            path = path.rstrip("/")
        query_pairs = sorted(
            (key, val) for key, val in parse_qsl(parsed.query, keep_blank_values=True)
        )
        query = "&".join(f"{key}={val}" if val else key for key, val in query_pairs)
        return urlunsplit((parsed.scheme.lower() or "https", host, path, query, ""))

from agents.chain_suppliers import class_gives, finding_suppliers, findings_without_host  # noqa: E402
from agents.cli_parser import AgentParser, run_cli  # noqa: E402
from agents.gadget_chain import (  # noqa: E402
    ANY_PAYOUT, ANY_SUPPLIER, CHAIN_RESULTS, PRECONDITIONS, WORDS as CHAIN_WORDS, ChainResults, chain_states, class_filter_value,
    entry_classes, entry_live, feeding, fold_guesses, format_gives, format_needs, gives_payout, impact_clue_class, parse_gives, parse_needs, parse_term,
    payoff_rank, satisfies,    suppliers_for, term_host, term_word, unclear_needs, unlocked_chains, write_chain_summary,
)
from agents.storage_resolver import resolve_storage  # noqa: E402
from agents.vuln_classes import class_labels  # noqa: E402
from bounty_core.provenance import AI_REVIEWED_BY_FIELD, merge_ai_reviewers, reviewer_labels  # noqa: E402

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAP_DIRNAME = "maps"
MAP_INDEX = "map.jsonl"
CHAIN_RESULTS_FILE = "chain_results.jsonl"
BEHAVIOR_INDEX = "application_behaviors.jsonl"
LOCK_FILE = ".mapstore.lock"
APP_SCOPE = "app"
SURFACE_SCOPE = "surface"
URL_SCOPE = "url"
VALID_SCOPES = {APP_SCOPE, SURFACE_SCOPE, URL_SCOPE}
ACTIVE_STATUS = "active"
CANDIDATE_STATUS = "candidate"
DEFENDED_STATUS = "defended"
FAILED_STATUS = "failed"
NEEDS_RECHECK_STATUS = "needs_recheck"
STALE_STATUS = "stale"
ARCHIVED_STATUS = "archived"
VALID_STATUSES = {
    ACTIVE_STATUS,
    CANDIDATE_STATUS,
    DEFENDED_STATUS,
    FAILED_STATUS,
    NEEDS_RECHECK_STATUS,
    STALE_STATUS,
    ARCHIVED_STATUS,
}
DEFAULT_QUERY_INTENT = "default"
APP_FACTS_INTENT = "app-facts"
DEDUPE_INTENT = "dedupe"
COVERAGE_INTENT = "coverage"
GADGET_INTENT = "gadget"
OLD_LEADS_INTENT = "old-leads"
VALID_QUERY_INTENTS = {
    DEFAULT_QUERY_INTENT,
    APP_FACTS_INTENT,
    DEDUPE_INTENT,
    COVERAGE_INTENT,
    GADGET_INTENT,
    OLD_LEADS_INTENT,
}
GOAL_RUN_MODES = {
    "find-vuln",
    "find-vulnerability",
    "goal",
    "goal-run",
    "hunt",
    "new-finding",
}
REPASS_RUN_MODES = {
    "cleanup",
    "duplicate-triage",
    "evidence-capture",
    "repass",
    "retest",
    "revalidation",
    "status",
}
OLD_LEAD_SOURCES = {
    "mapstore-old-lead",
    "mapstore:vuln-leads",
    "old-lead",
    "prior-lead",
}
CROSSREF_DIR = "_crossref"
APP_DIR = "_app"
BEHAVIORS_DIR = "_behaviors"
# A card changed this long after its recorded write was edited by someone else.
HAND_EDIT_SECONDS = 30
SURFACE_INDEX_DIR = "_surface"
OBSERVATION_FILE = "index.md"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_time_filter(value: str) -> datetime:
    """Parse an ISO/date/relative time filter into an aware UTC datetime."""
    value = value.strip()
    if not value:
        raise ValueError("time filter cannot be empty")

    relative = re.fullmatch(r"(\d+)([hdw])", value.lower())
    if relative:
        amount = int(relative.group(1))
        unit = relative.group(2)
        if unit == "h":
            delta = timedelta(hours=amount)
        elif unit == "d":
            delta = timedelta(days=amount)
        else:
            delta = timedelta(weeks=amount)
        return utc_now() - delta

    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        parsed = datetime.fromisoformat(value)
    else:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _entry_time(entry: dict) -> datetime | None:
    timestamp = str(entry.get("timestamp") or "").strip()
    if not timestamp:
        return None
    try:
        return parse_time_filter(timestamp)
    except ValueError:
        return None


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp")
    tmp_path.write_text(text, encoding="utf-8")
    tmp_path.replace(path)


CLOSE_TO_BUG_TAG = "close-to-bug"
# The remaining-link line a close-to-bug entry must carry. `tag --add` records the link in its
# required --reason; a write has no reason field, so it states the link in the body instead.
UNTRIED_LINE = re.compile(r"^\s*-\s*untried:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def slugify(value: str, *, fallback: str = "observation") -> str:
    value = value.strip().lower()
    value = re.sub(r"[^a-z0-9]+", "-", value)
    value = value.strip("-")
    return value or fallback


def observation_slug(
    *,
    surface: str,
    scope: str,
    title: str = "",
    run_id: str | None = None,
    tags: list[str] | None = None,
) -> str:
    """Build a stable readable slug for observation files."""
    descriptor = title or run_id or " ".join(tags or []) or "observation"
    pieces = [descriptor] if scope == URL_SCOPE else [surface, descriptor]
    if title and run_id:
        pieces.append(run_id)
    slug = slugify(" ".join(piece for piece in pieces if piece), fallback="observation")
    if len(slug) > 200:
        # Leave room for collision suffixes and distinguish titles with the same prefix.
        digest = hashlib.sha256(slug.encode("ascii")).hexdigest()[:12]
        slug = f"{slug[:187].rstrip('-')}-{digest}"
    return slug


def normalize_status(value: str | None, *, default: str = ACTIVE_STATUS) -> str:
    """Normalize a lifecycle status from CLI/index input."""
    status = slugify(value or default, fallback=default).replace("-", "_")
    aliases = {
        "fail": FAILED_STATUS,
        "failed_once": FAILED_STATUS,
        "recheck": NEEDS_RECHECK_STATUS,
        "needs-recheck": NEEDS_RECHECK_STATUS,
        "archive": ARCHIVED_STATUS,
        "defend": DEFENDED_STATUS,
        "defense_confirmed": DEFENDED_STATUS,
        "enforced": DEFENDED_STATUS,
    }
    status = aliases.get(status, status)
    if status not in VALID_STATUSES:
        raise ValueError(
            f"Invalid status: {value!r}. Use one of: {', '.join(sorted(VALID_STATUSES))}"
        )
    return status


def parse_status_argument(value: str) -> str:
    """Argparse adapter that accepts canonical statuses and their aliases."""
    try:
        return normalize_status(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def normalize_query_intent(value: str | None) -> str:
    intent = slugify(value or DEFAULT_QUERY_INTENT, fallback=DEFAULT_QUERY_INTENT)
    aliases = {
        "app": APP_FACTS_INTENT,
        "app-fact": APP_FACTS_INTENT,
        "app-memory": APP_FACTS_INTENT,
        "facts": APP_FACTS_INTENT,
        "tested": DEDUPE_INTENT,
        "tested-state": DEDUPE_INTENT,
        "have-we-tested": DEDUPE_INTENT,
        "gadgets": GADGET_INTENT,
        "lead": OLD_LEADS_INTENT,
        "leads": OLD_LEADS_INTENT,
        "old-lead": OLD_LEADS_INTENT,
        "vuln-leads": OLD_LEADS_INTENT,
    }
    intent = aliases.get(intent, intent)
    if intent not in VALID_QUERY_INTENTS:
        raise ValueError(
            f"Invalid query intent: {value!r}. Use one of: "
            f"{', '.join(sorted(VALID_QUERY_INTENTS))}"
        )
    return intent


def _entry_status(entry: dict) -> str:
    try:
        return normalize_status(str(entry.get("status") or ACTIVE_STATUS))
    except ValueError:
        return ACTIVE_STATUS


def _entry_tags(entry: dict) -> set[str]:
    return {slugify(tag) for tag in entry.get("tags", []) if tag}


# Marker tags say where a gadget stands, not what it is. They are set and
# cleared in place with ``tag`` as tests come back, so the supersede identity
# ignores them: a re-write with or without a marker still replaces the current
# entry instead of sitting beside it.
MARKER_TAGS = frozenset({"close-to-bug"})
# Ratings, ignored by the supersede identity for the same reason: a lead created again with
# another --impact is the same lead re-rated, not a second open one.
IMPACT_TAGS = frozenset({"impact-high", "impact-medium", "impact-low"})


def _require_gadget_for_markers(tags: set[str]) -> None:
    """close-to-bug says how near a gadget is to a finding, so it needs the gadget tag.

    The board and goal plans list ``gadget,close-to-bug``; a marker on any other
    entry is invisible to both.
    """
    if "close-to-bug" in tags and "gadget" not in tags:
        raise ValueError(
            "close-to-bug marks a gadget: write the entry with the gadget tag, its Capability "
            "block and promotion record, or leave close-to-bug off"
        )


MAX_HEADLINE_CHARS = 70


def _parse_chain(needs: str | None, gives: str | None) -> dict[str, Any]:
    """Validated ``needs``/``gives`` index fields from their text forms (see agents/gadget_chain.py)."""
    chain: dict[str, Any] = {}
    if needs is not None and str(needs).strip():
        try:
            chain["needs"] = parse_needs(needs)
        except ValueError as exc:
            raise ValueError(f"--needs: {exc}") from None
    if gives is not None and str(gives).strip():
        try:
            chain["gives"] = parse_gives(gives)
        except ValueError as exc:
            raise ValueError(f"--gives: {exc}") from None
    return chain


def _chain_header(entry: dict[str, Any]) -> list[str]:
    """Body header lines mirroring an entry's headline, needs and gives."""
    lines = []
    if entry.get("headline"):
        lines.append(f"Headline: {entry['headline']}")
    if entry.get("needs"):
        lines.append(f"Needs: {format_needs(entry['needs'])}")
    if entry.get("gives"):
        lines.append(f"Gives: {format_gives(entry['gives'])}")
    return lines


def _clean_headline(headline: str) -> str:
    headline = " ".join(str(headline).split())
    if len(headline) > MAX_HEADLINE_CHARS:
        raise ValueError(f"--headline: keep it to {MAX_HEADLINE_CHARS} characters (plain words, what is broken)")
    return headline


def _title_key(title: str) -> str:
    """Compare titles by case and whitespace only (Unicode-aware).

    Punctuation stays significant so semantically different titles such as
    ``a+b`` and ``a-b`` remain separate facts.
    """
    return " ".join(title.casefold().split())


def _observation_identity(entry: dict) -> tuple:
    """Identify one current titled fact: scope, surface, location, title and exact tags (markers and impact aside).

    Run, agent and body are deliberately excluded so a corrected re-write of the
    same fact from a later run supersedes the earlier entry instead of sitting
    beside it. Callers only apply this to explicitly titled writes.
    """
    url = normalize_url(str(entry.get("url") or "")) if entry.get("url") else ""
    return (
        str(entry.get("scope") or ""),
        slugify(str(entry.get("surface") or ""), fallback=""),
        url.rstrip("/") if url != "/" else url,
        _title_key(str(entry.get("title") or "")),
        tuple(sorted(_entry_tags(entry) - MARKER_TAGS - IMPACT_TAGS)),
    )


def _entry_test_labels(entry: dict) -> set[str]:
    """Return concise "tested for" labels from surface and vuln/status tags."""
    labels: set[str] = set()
    surface = slugify(str(entry.get("surface") or ""))
    if surface and surface not in {"recon", "app", "surface"}:
        labels.add(surface)

    generic_tags = {
        "active",
        "candidate",
        "confirmed",
        "dedupe",
        "false-positive",
        "gadget",
        "high",
        "investigated",
        "lead",
        "low",
        "medium",
        "negative",
        "needs-recheck",
        "recon",
        "tested",
    }
    for tag in _entry_tags(entry):
        if tag in generic_tags:
            continue
        if _is_class_tag(tag):
            labels.add(tag)
    return labels


def _on_host(url: str, wanted: str) -> bool:
    """Whether ``url`` is on this host; ``*.example.com`` also takes its subdomains, ``wanted`` may be a full URL."""
    host = (urlsplit(normalize_url(url)).hostname or "") if url else ""
    wanted = urlsplit(normalize_url(wanted)).hostname or ""
    if wanted.startswith("*."):
        return host == wanted[2:] or host.endswith(wanted[1:])
    return bool(host) and host == wanted


def _on_surface(entry: dict, surface: str) -> bool:
    """Filed on this surface, tagged with it or ``{surface}-...`` (``xss-relevant``, ``xss-stored``), or app-wide."""
    wanted = slugify(surface)
    return (entry.get("scope") == APP_SCOPE or slugify(str(entry.get("surface") or ""), fallback="") == wanted
            or any(tag == wanted or tag.startswith(f"{wanted}-") for tag in _entry_tags(entry)))


def _is_class_tag(tag: str) -> bool:
    return any(
        tag == prefix or tag.startswith(f"{prefix}-")
        for prefix in [
            "access-control",
            "auth",
            "bac",
            "csrf",
            "dom-xss",
            "idor",
            "lfi",
            "oauth",
            "open-redirect",
            "parser",
            "race",
            "reflected-xss",
            "sqli",
            "ssrf",
            "stored-xss",
            "xss",
        ]
    )


# What an entry's tags say about testing. A lead, a mapped fact and a class
# declined before any probe all name a class without a test behind it.
_TEST_TAG = re.compile(r"investigated|confirmed|false-positive|control-log|(?!not-)(?:.*-)?(?:tested|negative)(?:-.*)?")
_NO_TEST_TAGS = frozenset({"app-facts", "class-derivation", "lead", "recon", "untested"})
NO_TEST_RECORDED = "no test recorded"


def _records_test(entry: dict) -> bool:
    """Whether the entry records a test, not just an open lead or a recon fact."""
    status, tags = _entry_status(entry), _entry_tags(entry)
    surface = slugify(str(entry.get("surface") or ""), fallback="")
    if entry.get("superseded_by"):
        return False  # the entry that replaced it answers instead
    if status in {FAILED_STATUS, DEFENDED_STATUS, ARCHIVED_STATUS} or any(map(_TEST_TAG.fullmatch, tags)):
        return True
    if status == CANDIDATE_STATUS or surface == "recon" or tags & _NO_TEST_TAGS:
        return False
    return any(_is_class_tag(tag) or tag in class_labels() for tag in {surface, *tags})


def build_query_intent_summary(
    results: list[dict],
    *,
    intent: str = DEFAULT_QUERY_INTENT,
    limit: int | None = None,
) -> dict[str, Any]:
    """Build a bounded MapStore answer for intent-based agent queries.

    The verdict, labels and counts cover every result; ``limit`` only cuts the
    listed observations.
    """
    intent = normalize_query_intent(intent)
    if intent == GADGET_INTENT:
        results = [entry for entry in results if "gadget" in _entry_tags(entry)]
    elif intent == OLD_LEADS_INTENT:
        results = [entry for entry in results if "lead" in _entry_tags(entry)
                   or _entry_status(entry) in {CANDIDATE_STATUS, NEEDS_RECHECK_STATUS}]
    tested_for: set[str] = set()
    statuses: dict[str, int] = {}
    observations: list[dict[str, Any]] = []

    for entry in results:
        status = _entry_status(entry)
        statuses[status] = statuses.get(status, 0) + 1
        if _records_test(entry):
            tested_for.update(_entry_test_labels(entry))
        observations.append({
            "title": entry.get("title", ""),
            "url": entry.get("url", ""),
            "surface": entry.get("surface", ""),
            "scope": entry.get("scope", ""),
            "status": status,
            "tested_for": sorted(_entry_test_labels(entry)),
            "tags": entry.get("tags", []),
            "path": entry.get("path", ""),
            "timestamp": entry.get("timestamp", ""),
            **({"superseded_by": entry["superseded_by"]} if entry.get("superseded_by") else {}),
            **{key: entry[key] for key in ("needs", "gives", "headline") if entry.get(key)},
        })

    if not results:
        tested_state = "unknown"
    elif not any(map(_records_test, results)):
        tested_state = NO_TEST_RECORDED
    elif any(status in statuses for status in [FAILED_STATUS, NEEDS_RECHECK_STATUS, STALE_STATUS]):
        tested_state = "partial"
    else:
        tested_state = "yes"

    return {
        "intent": intent,
        "tested": tested_state,
        "tested_for": sorted(tested_for),
        "observation_count": len(results),
        "status_counts": statuses,
        "observations": observations[:limit],
    }


def evaluate_tunnel_vision_guard(
    events: list[dict[str, Any]],
    *,
    run_mode: str,
    old_lead_threshold: int = 2,
    stale_minutes: int = 45,
) -> dict[str, Any]:
    """Decide whether a goal-mode run should pause old-lead MapStore queries.

    ``events`` are newest-last run breadcrumbs. Each event can include:
    ``source`` (for example ``mapstore-old-lead`` or ``current-run``),
    ``fresh_observation`` (bool), and ``minutes_since_fresh``.
    """
    mode = slugify(run_mode, fallback="goal")
    if mode in REPASS_RUN_MODES:
        return {
            "active": False,
            "triggered": False,
            "reason": "disabled-for-repass-mode",
            "required_action": "",
        }
    if mode not in GOAL_RUN_MODES:
        return {
            "active": False,
            "triggered": False,
            "reason": "not-a-goal-run",
            "required_action": "",
        }

    consecutive_old_leads = 0
    for event in reversed(events):
        source = slugify(str(event.get("source") or ""), fallback="")
        if source in OLD_LEAD_SOURCES:
            consecutive_old_leads += 1
            continue
        if event.get("fresh_observation"):
            break
        break

    minutes_since_fresh = 0
    for event in reversed(events):
        if event.get("fresh_observation"):
            minutes_since_fresh = 0
            break
        value = event.get("minutes_since_fresh")
        if isinstance(value, (int, float)):
            minutes_since_fresh = max(minutes_since_fresh, int(value))
            break

    triggered = (
        consecutive_old_leads >= old_lead_threshold
        or minutes_since_fresh >= stale_minutes
    )
    reason = ""
    if consecutive_old_leads >= old_lead_threshold:
        reason = "consecutive-mapstore-old-leads"
    elif minutes_since_fresh >= stale_minutes:
        reason = "stale-current-run-observation"

    return {
        "active": True,
        "triggered": triggered,
        "reason": reason,
        "consecutive_old_leads": consecutive_old_leads,
        "minutes_since_fresh": minutes_since_fresh,
        "required_action": (
            "Pause old-lead MapStore queries and make 3 fresh current-app "
            "observations before following another old lead."
            if triggered else ""
        ),
    }


def _format_tag_note(*, timestamp: str, added: list[str], removed: list[str], agent: str, reason: str) -> str:
    change = " ".join([*(f"+{tag}" for tag in added), *(f"-{tag}" for tag in removed)])
    return (
        "\n\n## Lifecycle Update\n\n"
        f"- {timestamp}: tags {change} by `{agent}`\n"
        f"  Reason: {reason.strip()}\n"
    )


def _format_status_note(*, timestamp: str, status: str, agent: str, reason: str) -> str:
    reason = reason.strip() or "No reason recorded."
    return (
        "\n\n## Lifecycle Update\n\n"
        f"- {timestamp}: status -> `{status}` by `{agent}`\n"
        f"  Reason: {reason}\n"
    )


# ---------------------------------------------------------------------------
# URL → filesystem path
# ---------------------------------------------------------------------------

# Characters that are invalid or problematic in filesystem paths.
_PATH_ESCAPE_TABLE = str.maketrans({
    "/":  "_s_",
    "\\": "_b_",
    ":":  "_c_",
    "*":  "_a_",
    "?":  "_q_",
    '"':  "_dq_",
    "<":  "_lt_",
    ">":  "_gt_",
    "|":  "_pi_",
    "#":  "_hash_",
})


def url_to_dirname(url: str) -> str:
    """Convert a URL into a safe filesystem directory name.

    ``https://app.com/login?next=/admin`` → ``app.com/login_q_next_s__admin``
    """
    if not url:
        return "_root"
    # Strip scheme
    cleaned = re.sub(r"^https?://", "", url)
    # Strip trailing slash for dir name
    cleaned = cleaned.rstrip("/")
    # Escape remaining special chars
    cleaned = cleaned.translate(_PATH_ESCAPE_TABLE)
    # Collapse multiple underscores
    cleaned = re.sub(r"_+", "_", cleaned)
    cleaned = cleaned.strip("_")
    # One path component holds 255 bytes; an OAuth URL or a deep route is longer, and the write used to crash.
    if len(cleaned.encode("utf-8")) > 255:
        head = cleaned.encode("utf-8")[:200].decode("utf-8", errors="ignore")
        cleaned = f"{head}-{hashlib.sha256(url.encode('utf-8')).hexdigest()[:16]}"
    return cleaned or "_root"


def _decode_dirname(dirname: str) -> str:
    """Reverse url_to_dirname for display (best-effort)."""
    reverse_table = {v: k for k, v in _PATH_ESCAPE_TABLE.items()}
    result = dirname
    for escaped, original in reverse_table.items():
        result = result.replace(escaped, original)
    return result


# ---------------------------------------------------------------------------
# MapStore
# ---------------------------------------------------------------------------


class MapStore:
    """Read/write surface observations indexed by URL and surface type."""

    def __init__(
        self,
        program: str,
        *,
        family: str = "web_bounty",
        lane: str = "web",
        root: str | None = None,
        create: bool = True,
    ) -> None:
        self._program = program
        self._family = family
        self._lane = lane
        self._layout = resolve_storage(
            program, family=family, lane=lane, root_override=root, create=False
        )
        self._maps_root = self._layout.recon_root / MAP_DIRNAME
        self._named_damage: set[tuple[Path, str]] = set()

    # -- properties ----------------------------------------------------------

    @property
    def maps_root(self) -> Path:
        return self._maps_root

    @property
    def layout(self):
        """The resolved storage layout (lane and family roots) this store reads and writes under."""
        return self._layout

    @property
    def index_path(self) -> Path:
        return self._maps_root / MAP_INDEX

    @property
    def behavior_index_path(self) -> Path:
        return self._maps_root / BEHAVIOR_INDEX

    @property
    def lock_path(self) -> Path:
        return self._maps_root / LOCK_FILE

    @property
    def program(self) -> str:
        return self._program

    # -- init ----------------------------------------------------------------

    def missing_note(self) -> str:
        """Why an answer is empty when this program and lane has no MapStore at all; "" when it has one."""
        if self._maps_root.is_dir():
            return ""
        return (f"no MapStore at {self._maps_root}: nothing is recorded for this program and lane, so check "
                "--program, --family and --lane")

    def require_store(self) -> None:
        note = self.missing_note()
        if note:
            raise ValueError(note)

    @contextmanager
    def _locked(self, *, create: bool = False):
        """Serialize MapStore writers across concurrent agent processes.

        Only a write that adds something passes ``create``. Changing an entry in
        place needs a store that exists, so a mistyped program never becomes a tree.
        """
        if create:
            self._maps_root.mkdir(parents=True, exist_ok=True)
        else:
            self.require_store()
        with self.lock_path.open("a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def init(self) -> Path:
        """Create the maps directory structure. Idempotent."""
        with self._locked(create=True):
            # App-wide
            (self._maps_root / APP_DIR).mkdir(parents=True, exist_ok=True)
            app_index = self._maps_root / APP_DIR / OBSERVATION_FILE
            if not app_index.exists():
                _atomic_write_text(
                    app_index,
                    f"# App-Wide: {self._program}\n\n"
                    "Observations that apply to the entire application.\n",
                )
            # Index file
            if not self.index_path.exists():
                _atomic_write_text(self.index_path, "")
            (self._maps_root / BEHAVIORS_DIR).mkdir(parents=True, exist_ok=True)
            if not self.behavior_index_path.exists():
                _atomic_write_text(self.behavior_index_path, "")
            behavior_pointer = self._maps_root / BEHAVIORS_DIR / OBSERVATION_FILE
            if not behavior_pointer.exists():
                _atomic_write_text(
                    behavior_pointer,
                    f"# Application Behaviors: {self._program}\n\n"
                    "Named, evidence-backed capabilities; not vulnerability leads.\n",
                )
            # Crossref dir
            (self._maps_root / CROSSREF_DIR).mkdir(parents=True, exist_ok=True)
        return self._maps_root

    # -- index read/write ----------------------------------------------------

    def _split_rows(self, path: Path) -> tuple[list[dict], list[str]]:
        """An index file's entries, and the lines that aren't one, which are named once on stderr."""
        entries: list[dict] = []
        damaged: list[str] = []
        if not path.exists():
            return entries, damaged
        with path.open("r", encoding="utf-8") as handle:
            for number, raw in enumerate(handle, 1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    entry = None
                if isinstance(entry, dict):
                    entries.append(entry)
                    continue
                damaged.append(line)
                if (path, line) not in self._named_damage:
                    self._named_damage.add((path, line))
                    print(f"WARNING: {path} line {number} isn't a JSON object, so that entry is missing from every "
                          "answer. It's kept as it is; repair the line by hand", file=sys.stderr)
        return entries, damaged

    def _write_rows(self, path: Path, entries: list[dict]) -> None:
        """Replace an index file, carrying over the lines that can't be read rather than dropping them."""
        lines = [json.dumps(entry, ensure_ascii=False) for entry in entries] + self._split_rows(path)[1]
        _atomic_write_text(path, "".join(line + "\n" for line in lines))

    def _read_index(self) -> list[dict]:
        return self._split_rows(self.index_path)[0]

    def _write_index(self, entries: list[dict]) -> None:
        self._write_rows(self.index_path, entries)

    def _upsert_entry(self, entry: dict) -> None:
        entries = self._read_index()
        # Replace existing entry with same path
        path_key = entry.get("path", "")
        entries = [e for e in entries if e.get("path") != path_key]
        # Prepend before the stable sort so a new write wins same-second ties.
        entries.insert(0, entry)
        # Sort newest first
        entries.sort(key=lambda e: e.get("timestamp", ""), reverse=True)
        self._write_index(entries)

    def _observation_dir(
        self,
        *,
        scope: str,
        surface: str,
        url: str = "",
        title: str = "",
        run_id: str | None = None,
        tags: list[str] | None = None,
    ) -> str:
        """Return a collision-free directory for an observation."""
        slug = observation_slug(
            surface=surface, scope=scope, title=title, run_id=run_id, tags=tags
        )
        if scope == APP_SCOPE:
            base = f"{APP_DIR}/{slug}"
        elif scope == SURFACE_SCOPE:
            base = f"{surface}/{SURFACE_INDEX_DIR}/{slug}"
        else:
            url_dir = url_to_dirname(url)
            base = f"{surface}/{url_dir}/{slug}"

        candidate = base
        suffix = 2
        while (self._maps_root / candidate / OBSERVATION_FILE).exists():
            candidate = f"{base}-{suffix}"
            suffix += 1
        return candidate

    def _pointer_heading(self, *, scope: str, surface: str, url: str = "") -> str:
        if scope == APP_SCOPE:
            return f"App-Wide: {self._program}"
        if scope == SURFACE_SCOPE:
            return f"Surface-Wide: {surface}"
        return f"Observations: {normalize_url(url) if url else surface}"

    def _refresh_pointer_index(self, directory: Path, heading: str) -> None:
        """Write a small index.md that points agents at child observations."""
        directory.mkdir(parents=True, exist_ok=True)
        status_by_path = {
            entry.get("path", ""): _entry_status(entry)
            for entry in self._read_index()
        }
        lines = [
            f"# {heading}",
            "",
            f"Generated: {iso_now()}",
            "",
            "## Observations",
        ]
        children = sorted(path for path in directory.iterdir() if path.is_dir())
        if not children:
            lines.append("")
            lines.append("(none yet)")
        for child in children:
            obs_file = child / OBSERVATION_FILE
            if not obs_file.exists():
                continue
            rel_path = obs_file.relative_to(self._maps_root).as_posix()
            if status_by_path.get(rel_path) == ARCHIVED_STATUS:
                continue
            title = child.name
            try:
                first_line = obs_file.read_text(encoding="utf-8").splitlines()[0]
                title = first_line.lstrip("# ").strip() or title
            except (IndexError, OSError, UnicodeDecodeError):
                pass
            lines.append(f"- [{title}]({child.name}/{OBSERVATION_FILE})")
        if len(lines) == 5:
            lines.append("")
            lines.append("(none yet)")
        _atomic_write_text(directory / OBSERVATION_FILE, "\n".join(lines).rstrip() + "\n")

    # -- application behaviors ----------------------------------------------

    def _read_behavior_index(self) -> list[dict]:
        return self._split_rows(self.behavior_index_path)[0]

    def _write_behavior_index(self, entries: list[dict]) -> None:
        self._write_rows(self.behavior_index_path, entries)

    def _keep_hand_edit(self, path: Path, entry: dict) -> None:
        """Copy a behavior card aside when someone edited it after the last write.

        A behavior write replaces the whole card, so without this an edit made by
        hand is gone. The store writes the file and its timestamp together, so a
        file changed later than that was changed by someone else.
        """
        written = _entry_time(entry)
        if written is None or not path.is_file() or path.stat().st_mtime <= written.timestamp() + HAND_EDIT_SECONDS:
            return
        kept = path.with_name(f"edited-{datetime.fromtimestamp(path.stat().st_mtime, timezone.utc):%Y%m%dT%H%M%SZ}.md")
        _atomic_write_text(kept, path.read_text(encoding="utf-8", errors="replace"))
        print(f"MapStore: {path} was edited after its last write. That version is kept at {kept}; carry over what's "
              "still true", file=sys.stderr)

    def current_path(self, path: str, rows: dict[str, dict] | None = None) -> str:
        """The entry that replaced this one, through every re-write; the path itself when it's still current."""
        rows = rows if rows is not None else {str(row.get("path")): row for row in self._read_index()}
        seen = {path}
        while (following := str((rows.get(path) or {}).get("superseded_by") or "")) and following in rows \
                and following not in seen:
            seen.add(following)
            path = following
        return path

    def superseded(self, paths: list[str], rows: dict[str, dict] | None = None) -> dict[str, dict[str, str]]:
        """``{"superseded_observations": {old: current}}`` for cited paths a later write replaced, else empty.

        A card keeps the paths it was written with; this only tells its reader where the fact is now.
        """
        rows = rows if rows is not None else {str(row.get("path")): row for row in self._read_index()}
        replaced = {path: current for path in paths if (current := self.current_path(path, rows)) != path}
        return {"superseded_observations": replaced} if replaced else {}

    def write_behavior(self, *, name: str, kinds: list[str], observation_paths: list[str], body: str,
                       tags: list[str] | None = None, anchors: list[str] | None = None,
                       summary: str | None = None, agent: str = "ghost",
                       run_id: str | None = None, model_id: str | None = None) -> Path:
        """Create/update a named evidence-backed capability, not a vulnerability lead."""
        behavior_id = slugify(name, fallback="")
        normalized_kinds = list(dict.fromkeys(slugify(value) for value in kinds if value.strip()))
        normalized_paths = list(dict.fromkeys(value.strip() for value in observation_paths if value.strip()))
        observation_index = {str(entry.get("path")): entry for entry in self._read_index()}
        missing_paths = [path for path in normalized_paths if path not in observation_index]
        if missing_paths:
            raise ValueError("Unknown MapStore observation path(s): " + ", ".join(missing_paths))
        normalized_urls = sorted({normalize_url(str(observation_index[path].get("url") or "")) for path in normalized_paths if observation_index[path].get("url")})
        if not behavior_id:
            raise ValueError("Application behavior name is required")
        if not normalized_kinds:
            raise ValueError("At least one application behavior kind is required")
        if not normalized_paths:
            raise ValueError("At least one supporting MapStore observation path is required")
        if not normalized_urls:
            raise ValueError("Supporting observations must include at least one concrete URL")
        if not body.strip():
            raise ValueError("Application behavior body is required")
        if summary is not None and ("\n" in summary or "\r" in summary):
            raise ValueError("Application behavior summary must be one line")
        normalized_tags = sorted({slugify(value) for value in tags or [] if value.strip()})
        timestamp = iso_now()
        with self._locked():
            existing_entries = self._read_behavior_index()
            existing = next((entry for entry in existing_entries if entry.get("id") == behavior_id), {})
            if "control" in existing.get("kinds", []) and "control" not in normalized_kinds:
                raise ValueError(f"{behavior_id} is a control card; update it with `controls.py record`")
            normalized_anchors = (sorted({slugify(value) for value in anchors if value.strip()})
                                  if anchors is not None else existing.get("anchors", []))
            summary_text = summary.strip() if summary is not None else existing.get("summary", "")
            reviewers = merge_ai_reviewers(
                existing.get(AI_REVIEWED_BY_FIELD), agent_id=agent, model_id=model_id
            )
            path = self._maps_root / BEHAVIORS_DIR / behavior_id / OBSERVATION_FILE
            path.parent.mkdir(parents=True, exist_ok=True)
            self._keep_hand_edit(path, existing)
            header = [f"# {name.strip()}", "", "Record Type: application-behavior",
                      f"Kinds: {', '.join(normalized_kinds)}", "Observation Paths:",
                      *[f"- {path}" for path in normalized_paths], "URLs:",
                      *[f"- {url}" for url in normalized_urls]]
            if normalized_tags:
                header.append(f"Tags: {' '.join('#' + tag for tag in normalized_tags)}")
            if normalized_anchors:
                header.append(f"Location Anchors: {', '.join(normalized_anchors)}")
            if summary_text:
                header.append(f"Summary: {summary_text}")
            if reviewers:
                header.append(f"AI Reviewed By: {', '.join(reviewer_labels(reviewers))}")
            header.extend([f"Agent: {agent}", f"Run: {run_id or 'manual'}", f"Updated: {timestamp}", ""])
            _atomic_write_text(path, "\n".join(header) + body.rstrip() + "\n")
            entries = [entry for entry in existing_entries if entry.get("id") != behavior_id]
            entry = {"record_type": "application_behavior", "id": behavior_id, "name": name.strip(), "kinds": normalized_kinds,
                     "observation_paths": normalized_paths, "urls": normalized_urls, "tags": normalized_tags,
                     "anchors": normalized_anchors, "summary": summary_text,
                     "path": path.relative_to(self._maps_root).as_posix(),
                     "timestamp": timestamp, "agent": agent, "run_id": run_id or ""}
            if reviewers:
                entry[AI_REVIEWED_BY_FIELD] = reviewers
            entries.append(entry)
            entries.sort(key=lambda entry: entry["name"].lower())
            self._write_behavior_index(entries)
            lines = [f"# Application Behaviors: {self._program}", "", "Named, evidence-backed capabilities; not vulnerability leads.", "", "## Behaviors"]
            lines.extend(f"- [{entry['name']}]({entry['id']}/{OBSERVATION_FILE}) — {', '.join(entry['kinds'])}" for entry in entries)
            _atomic_write_text(self._maps_root / BEHAVIORS_DIR / OBSERVATION_FILE, "\n".join(lines) + "\n")
        return path

    def query_behaviors(self, *, kind: str | None = None, url: str | None = None,
                        location: str | None = None, tags: list[str] | None = None,
                        limit: int | None = None) -> list[dict]:
        """Find named capabilities at a selected location, without a broad lead feed.

        Location matches explicit anchors or the behavior name/ID. URL lookup
        remains exact so an unrelated route or host never inherits a behavior.
        """
        required_tags = {slugify(value) for value in tags or [] if value}
        normalized_kind = slugify(kind) if kind else ""
        normalized_url = normalize_url(url) if url else ""
        normalized_location = slugify(location) if location else ""
        results = [entry for entry in self._read_behavior_index()
                   if (not normalized_kind or normalized_kind in entry.get("kinds", []))
                   and (not normalized_url or normalized_url in entry.get("urls", []))
                   and (not normalized_location or normalized_location in
                        {entry.get("id"), slugify(str(entry.get("name") or "")),
                         *entry.get("anchors", [])})
                   and required_tags.issubset(set(entry.get("tags", [])))]
        if normalized_location and not normalized_url:
            hosts = {urlsplit(value).netloc for entry in results for value in entry.get("urls", [])}
            if len(hosts) > 1:
                raise ValueError("Location matches multiple hosts (" + ", ".join(sorted(hosts))
                                 + "); add --url for an exact host/route lookup")
        results = results[:limit] if limit is not None and limit >= 0 else results
        rows = {str(row.get("path")): row for row in self._read_index()} if results else {}
        return [{**entry, **self.superseded(entry.get("observation_paths", []), rows)} for entry in results]

    def behavior_detail(self, behavior_id: str) -> dict:
        """Read one selected behavior and its evidence-linked observation state."""
        key = slugify(behavior_id)
        entry = next((row for row in self._read_behavior_index() if row.get("id") == key), None)
        if entry is None:
            raise ValueError(f"Unknown application behavior: {behavior_id}")
        observations = {row.get("path"): row for row in self._read_index()}
        return {
            **entry,
            "body": (self._maps_root / entry["path"]).read_text(encoding="utf-8"),
            "observations": [
                {"path": path, "title": observations[path].get("title", ""),
                 "status": _entry_status(observations[path]),
                 "timestamp": observations[path].get("timestamp", ""),
                 "url": observations[path].get("url", ""),
                 **({"superseded_by": observations[path]["superseded_by"],
                     "current_path": self.current_path(path, observations)}
                    if observations[path].get("superseded_by") else {})}
                if path in observations else {"path": path, "missing": True}
                for path in entry.get("observation_paths", [])
            ],
        }

    def _behavior_ids(self, values: list[str]) -> list[str]:
        requested = sorted({slugify(value) for value in values if value.strip()})
        known = {str(entry.get("id")) for entry in self._read_behavior_index()}
        missing = [value for value in requested if value not in known]
        if missing:
            raise ValueError("Unknown application behavior ID(s): " + ", ".join(missing) + ". Create them first with `map_store.py behavior write`.")
        return requested

    # -- write observation ---------------------------------------------------

    def write(
        self,
        *,
        url: str = "",
        surface: str,
        body: str,
        scope: str = URL_SCOPE,
        tags: list[str] | None = None,
        crossfamily: list[str] | None = None,
        agent: str = "ghost",
        run_id: str | None = None,
        model_id: str | None = None,
        title: str = "",
        status: str = ACTIVE_STATUS,
        behaviors: list[str] | None = None,
        needs: str | None = None,
        gives: str | None = None,
    ) -> Path:
        """Write a surface observation and index it.

        Re-writing an explicitly titled fact with the same scope, surface, URL,
        title (case/whitespace-insensitive) and exact tag set supersedes the
        prior current entry: it is archived with ``superseded_by`` and kept on
        disk; the new entry lists ``supersedes``. Untitled writes never do.

        Args:
            url: Normalised URL (empty for app-wide or surface-wide).
            surface: Surface type (js, xss, api, auth, ssrf, etc.).
            body: Markdown observation content.
            scope: ``app``, ``surface``, or ``url``.
            tags: Lowercase tags for filtering and cross-relevance.
            crossfamily: List of ``family/program/lane`` strings this
                observation is relevant to outside its own family.
            agent: Agent name.
            run_id: Run identifier.
            title: Observation title for the markdown header and index.
            status: Lifecycle status for opportunistic memory hygiene.
            needs, gives: a gadget's chain terms (agents/gadget_chain.py),
                validated and stored on the index entry.

        Returns:
            Path to the written observation file.
        """
        if scope not in VALID_SCOPES:
            raise ValueError(f"Invalid scope: {scope!r}. Use: {VALID_SCOPES}")

        tags = tags or []
        _require_gadget_for_markers({slugify(tag) for tag in tags if tag})
        chain = _parse_chain(needs, gives)
        if chain and "gadget" not in {slugify(tag) for tag in tags if tag}:
            raise ValueError("needs and gives describe a gadget: write the entry with the gadget tag")
        crossfamily = crossfamily or []
        behaviors = self._behavior_ids(behaviors or [])
        status = normalize_status(status)

        with self._locked(create=True):
            obs_path = self._write_observation_unlocked(
                url=url,
                surface=surface,
                body=body,
                scope=scope,
                tags=tags,
                crossfamily=crossfamily,
                agent=agent,
                run_id=run_id,
                model_id=model_id,
                title=title,
                status=status,
                behaviors=behaviors,
                chain=chain,
            )
        self._sync_url_coverage(
            url=url,
            surface=surface,
            scope=scope,
            obs_path=obs_path,
            agent=agent,
            run_id=run_id,
            title=title,
        )
        return obs_path

    def _sync_url_coverage(
        self,
        *,
        url: str,
        surface: str,
        scope: str,
        obs_path: Path,
        agent: str,
        run_id: str | None,
        title: str,
    ) -> None:
        """Mirror URL-scoped web facts into the URL review tracker.

        This is deliberately a projection, not a replacement for the detailed
        MapStore record. Non-web lanes keep their existing storage semantics.
        A later reconciliation can safely retry a failed projection because the
        observation path is the URL Ingest idempotency key.
        """
        if scope != URL_SCOPE or not url or self._family != "web_bounty" or self._lane != "web":
            return
        try:
            from agents.url_ingest import sync_mapstore_observation

            sync_mapstore_observation(
                self._program,
                url=url,
                surface=surface,
                map_path=str(obs_path),
                agent_id=agent,
                run_id=run_id,
                title=title,
                shared_base=self._layout.family_root,
            )
        except Exception as exc:
            print(
                f"WARNING: MapStore wrote {obs_path}, but URL Ingest projection failed: {exc}",
                file=sys.stderr,
            )

    def reconcile_url_coverage(self) -> dict[str, int]:
        """Backfill missing URL Ingest receipts from existing web MapStore facts."""
        result = {"eligible": 0, "created": 0, "already_present": 0, "failed": 0}
        if self._family != "web_bounty" or self._lane != "web":
            return result
        from agents.url_ingest import sync_mapstore_observation

        for entry in self._read_index():
            if entry.get("scope") != URL_SCOPE or not entry.get("url"):
                continue
            result["eligible"] += 1
            relative_path = str(entry.get("path") or "")
            try:
                created = sync_mapstore_observation(
                    self._program,
                    url=str(entry["url"]),
                    surface=str(entry.get("surface") or "recon"),
                    map_path=str(self._maps_root / relative_path),
                    agent_id=str(entry.get("agent") or "map-store"),
                    run_id=str(entry.get("run_id") or "") or None,
                    title=str(entry.get("title") or ""),
                    shared_base=self._layout.family_root,
                )
            except Exception as exc:
                result["failed"] += 1
                print(f"WARNING: URL Ingest projection failed for {relative_path}: {exc}", file=sys.stderr)
            else:
                result["created" if created else "already_present"] += 1
        return result

    def _write_observation_unlocked(
        self,
        *,
        url: str,
        surface: str,
        body: str,
        scope: str,
        tags: list[str],
        crossfamily: list[str],
        agent: str,
        run_id: str | None,
        model_id: str | None,
        title: str,
        status: str,
        behaviors: list[str],
        chain: dict[str, Any] | None = None,
    ) -> Path:
        # Determine file path
        if scope == APP_SCOPE:
            rel_dir = self._observation_dir(
                scope=scope,
                surface=surface,
                title=title,
                run_id=run_id,
                tags=tags,
            )
        elif scope == SURFACE_SCOPE:
            rel_dir = self._observation_dir(
                scope=scope,
                surface=surface,
                title=title,
                run_id=run_id,
                tags=tags,
            )
        else:
            rel_dir = self._observation_dir(
                scope=scope,
                surface=surface,
                url=url,
                title=title,
                run_id=run_id,
                tags=tags,
            )

        obs_dir = self._maps_root / rel_dir
        obs_dir.mkdir(parents=True, exist_ok=True)
        obs_path = obs_dir / OBSERVATION_FILE
        timestamp = iso_now()
        existing = next(
            (entry for entry in self._read_index()
             if entry.get("path") == obs_path.relative_to(self._maps_root).as_posix()),
            {},
        )
        reviewers = merge_ai_reviewers(
            existing.get(AI_REVIEWED_BY_FIELD), agent_id=agent, model_id=model_id
        )

        # Build markdown content
        title_display = title or (f"{surface}/{url_to_dirname(url)}" if url else f"{surface}/{scope}")
        header = [
            f"# {title_display}",
            "",
            f"Surface: {surface}",
            f"Scope: {scope}",
            f"Status: {status}",
        ]
        if url:
            header.append(f"URL: {url}")
        if tags:
            header.append(f"Tags: {' '.join('#' + t for t in tags)}")
        header.extend(_chain_header(chain or {}))
        if behaviors:
            header.append(f"Application Behaviors: {', '.join(behaviors)}")
        if reviewers:
            header.append(f"AI Reviewed By: {', '.join(reviewer_labels(reviewers))}")
        header.extend([
            f"Agent: {agent}",
            f"Run: {run_id or 'manual'}",
            f"Updated: {timestamp}",
            "",
        ])

        _atomic_write_text(obs_path, "\n".join(header) + body.rstrip() + "\n")

        # Upsert index entry
        entry: dict[str, Any] = {
            "url": normalize_url(url) if url else "",
            "surface": slugify(surface),
            "scope": scope,
            "path": obs_path.relative_to(self._maps_root).as_posix(),
            "tags": sorted({slugify(t) for t in tags}),
            "crossfamily": sorted(set(crossfamily)),
            "timestamp": timestamp,
            "agent": agent,
            "run_id": run_id or "",
            "title": title_display,
            "status": status,
            "status_updated": timestamp,
            "status_agent": agent,
            "status_reason": "initial write",
            "behaviors": behaviors,
            **(chain or {}),
        }
        if reviewers:
            entry[AI_REVIEWED_BY_FIELD] = reviewers
        # One current entry per titled identity: a re-write of the same titled
        # fact archives the prior current entries (files and history kept) with
        # explicit links instead of leaving a sibling that reads as current.
        # Untitled writes never supersede: their derived title cannot tell facts
        # apart. Only entries update-status could archive (file present) qualify.
        superseded: list[str] = []
        if _title_key(title):
            identity = _observation_identity(entry)
            superseded = [
                str(old["path"]) for old in self._read_index()
                if old.get("path") and old.get("path") != entry["path"]
                and _entry_status(old) != ARCHIVED_STATUS
                and _observation_identity(old) == identity
                and (self._maps_root / str(old["path"])).is_file()
            ]
        dropped_markers = sorted({
            tag for old in self._read_index() if str(old.get("path") or "") in superseded
            for tag in _entry_tags(old) & (MARKER_TAGS | IMPACT_TAGS)
        } - set(entry["tags"]))
        if dropped_markers:
            print(
                f"MapStore: the superseded entry carried {', '.join(dropped_markers)}; the new entry "
                "does not. Pass it in --tags again if it still holds.",
                file=sys.stderr,
            )
        self._upsert_entry(entry)
        self._refresh_pointer_index(
            obs_dir.parent,
            self._pointer_heading(scope=scope, surface=surface, url=url),
        )
        # The new fact is already durable. Like the URL Ingest projection, an
        # archive failure is reported and left recoverable rather than failing
        # the write; each archive records both links in one index write.
        new_path = entry["path"]
        for old_path in superseded:
            try:
                self._update_status_unlocked(
                    path=old_path,
                    status=ARCHIVED_STATUS,
                    reason=f"Superseded by {new_path} (same scope, surface, location, title and tags).",
                    agent=agent,
                    model_id=None,
                    superseded_by=new_path,
                )
            except (OSError, ValueError) as exc:
                print(
                    f"WARNING: MapStore wrote {new_path}, but archiving superseded entry "
                    f"{old_path} did not complete: {exc}. Recover with: map_store.py "
                    f"update-status --program {self._program} --family {self._family} "
                    f"--lane {self._lane} --path {old_path} --status archived "
                    f"--reason 'Superseded by {new_path}'",
                    file=sys.stderr,
                )
            else:
                print(
                    f"MapStore: archived superseded entry {old_path} (superseded_by {new_path})",
                    file=sys.stderr,
                )

        return obs_path

    # -- update observation lifecycle ---------------------------------------

    def update_status(
        self,
        *,
        path: str,
        status: str,
        reason: str,
        agent: str = "ghost",
        model_id: str | None = None,
    ) -> dict:
        """Update the lifecycle status for an existing observation.

        Status changes are evidence-backed annotations from agents that tried a
        gadget/note or saw current app behavior change. They do not delete the
        observation; archived entries remain queryable with explicit filters.
        """
        status = normalize_status(status)
        reason = reason.strip()
        if not reason:
            raise ValueError("status update reason is required")

        with self._locked():
            return self._update_status_unlocked(
                path=path, status=status, reason=reason, agent=agent, model_id=model_id
            )

    def update_marker_tags(
        self,
        *,
        path: str,
        add: list[str] | tuple[str, ...] = (),
        remove: list[str] | tuple[str, ...] = (),
        reason: str,
        agent: str = "ghost",
    ) -> dict:
        """Add or remove marker tags (``MARKER_TAGS``) on an existing observation in place.

        Other tags define the fact; change them with a titled re-write instead.
        The body's ``Tags:`` line and a lifecycle note are rewritten before the
        index, as ``update_status`` does.
        """
        add_set = {slugify(tag) for tag in add if str(tag).strip()}
        remove_set = {slugify(tag) for tag in remove if str(tag).strip()}
        unknown = sorted((add_set | remove_set) - MARKER_TAGS)
        if unknown:
            raise ValueError(
                f"only marker tags ({', '.join(sorted(MARKER_TAGS))}) change in place; "
                f"{', '.join(unknown)} defines the fact, so change it with a titled re-write"
            )
        if not add_set and not remove_set:
            raise ValueError("name a marker tag with --add or --remove")
        if add_set & remove_set:
            raise ValueError("a tag cannot be added and removed in one change")
        reason = reason.strip()
        if not reason:
            raise ValueError("tag change reason is required")

        with self._locked():
            entries = self._read_index()
            match = next((entry for entry in entries if entry.get("path") == path), None)
            if match is None:
                raise ValueError(f"No MapStore entry found for path: {path}")
            obs_path = self._maps_root / path
            if not obs_path.is_file():
                raise ValueError(f"Observation file is missing: {path}")
            before = _entry_tags(match)
            after = (before - remove_set) | add_set
            added, removed = sorted(after - before), sorted(before - after)
            if not added and not removed:
                return match
            if added:
                _require_gadget_for_markers(after)
            timestamp = iso_now()
            match["tags"] = sorted(after)
            history = match.get("tag_history")
            history = list(history) if isinstance(history, list) else []
            history.append({"timestamp": timestamp, "added": added, "removed": removed,
                            "agent": agent, "reason": reason})
            match["tag_history"] = history

            lines = obs_path.read_text(encoding="utf-8").splitlines()
            tag_line = f"Tags: {' '.join('#' + tag for tag in match['tags'])}" if match["tags"] else ""
            index = next((i for i, line in enumerate(lines) if line.startswith("Tags: ")), None)
            if index is not None:
                if tag_line:
                    lines[index] = tag_line
                else:
                    del lines[index]
            elif tag_line:
                anchor = next((i for i, line in enumerate(lines) if line.startswith(("URL: ", "Status: "))), None)
                lines.insert(anchor + 1 if anchor is not None else min(4, len(lines)), tag_line)
            content = "\n".join(lines).rstrip() + _format_tag_note(
                timestamp=timestamp, added=added, removed=removed, agent=agent, reason=reason,
            )
            _atomic_write_text(obs_path, content.rstrip() + "\n")
            self._write_index(entries)
            return match

    def update_chain(
        self,
        *,
        path: str,
        needs: str | None = None,
        gives: str | None = None,
        headline: str | None = None,
        reason: str,
        agent: str = "ghost",
    ) -> dict:
        """Set a gadget's needs, gives or headline in place.

        These index a gadget for chain search and its board card; changing them
        does not change the fact, so unlike a titled re-write this keeps the
        path, timestamp and marker tags. An empty headline clears it. The body
        header mirrors the values and ``chain_history`` records each change.
        """
        reason = reason.strip()
        if not reason:
            raise ValueError("chain change reason is required")
        chain = _parse_chain(needs, gives)
        if headline is not None:
            chain["headline"] = _clean_headline(headline)
        if not chain:
            raise ValueError("name what changes: --needs, --gives or --headline")

        with self._locked():
            entries = self._read_index()
            match = next((entry for entry in entries if entry.get("path") == path), None)
            if match is None:
                raise ValueError(f"No MapStore entry found for path: {path}")
            if "gadget" not in _entry_tags(match):
                raise ValueError("needs and gives describe a gadget; this entry has no gadget tag")
            obs_path = self._maps_root / path
            if not obs_path.is_file():
                raise ValueError(f"Observation file is missing: {path}")
            changed = {key: value for key, value in chain.items()
                       if match.get(key, "" if key == "headline" else None) != value}
            if not changed:
                return match
            for key, value in changed.items():
                if key == "headline" and not value:
                    match.pop("headline", None)
                else:
                    match[key] = value
            if not match.get("needs") or not match.get("gives"):
                raise ValueError("a gadget carries both needs and gives: set the missing one in the same change")
            history = match.get("chain_history")
            history = list(history) if isinstance(history, list) else []
            history.append({"timestamp": iso_now(), "agent": agent, "reason": reason, **changed})
            match["chain_history"] = history

            lines = obs_path.read_text(encoding="utf-8").splitlines()
            end = next((i for i, line in enumerate(lines) if line.startswith("Updated: ")), min(15, len(lines)))
            lines = [line for i, line in enumerate(lines)
                     if not (i <= end and line.startswith(("Headline: ", "Needs: ", "Gives: ")))]
            end = next((i for i, line in enumerate(lines) if line.startswith("Updated: ")), min(15, len(lines)))
            anchor = next((i for i, line in enumerate(lines[:end + 1]) if line.startswith("Tags: ")), None)
            if anchor is None:
                anchor = next((i for i, line in enumerate(lines[:end + 1])
                               if line.startswith(("URL: ", "Status: "))), None)
            at = anchor + 1 if anchor is not None else min(4, len(lines))
            lines[at:at] = _chain_header(match)
            _atomic_write_text(obs_path, "\n".join(lines).rstrip() + "\n")
            self._write_index(entries)
            return match

    def _update_status_unlocked(
        self,
        *,
        path: str,
        status: str,
        reason: str,
        agent: str,
        model_id: str | None,
        superseded_by: str | None = None,
    ) -> dict:
        """Apply a normalized status change; the caller holds the store lock.

        The observation file is rewritten before the index, so a failure leaves
        the index (which queries read) unchanged. ``superseded_by`` also records
        the reverse ``supersedes`` link on the successor in the same index write.
        """
        entries = self._read_index()
        match: dict | None = None
        for entry in entries:
            if entry.get("path") == path:
                match = entry
                break
        if match is None:
            raise ValueError(f"No MapStore entry found for path: {path}")

        obs_path = self._maps_root / path
        if not obs_path.exists():
            raise ValueError(f"Observation file is missing: {path}")

        timestamp = iso_now()
        reviewers = merge_ai_reviewers(
            match.get(AI_REVIEWED_BY_FIELD), agent_id=agent, model_id=model_id
        )
        if reviewers:
            match[AI_REVIEWED_BY_FIELD] = reviewers
        match["status"] = status
        match["status_updated"] = timestamp
        match["status_agent"] = agent
        match["status_reason"] = reason
        if superseded_by:
            match["superseded_by"] = superseded_by
            successor = next((e for e in entries if e.get("path") == superseded_by), None)
            if successor is not None:
                links = successor.get("supersedes")
                links = list(links) if isinstance(links, list) else []
                successor["supersedes"] = links if path in links else [*links, path]
        history = match.get("status_history")
        if not isinstance(history, list):
            history = []
        history.append({
            "timestamp": timestamp,
            "status": status,
            "agent": agent,
            "reason": reason,
        })
        match["status_history"] = history
        entries.sort(key=lambda e: e.get("timestamp", ""), reverse=True)

        content = obs_path.read_text(encoding="utf-8")
        lines = content.splitlines()
        replaced = False
        for idx, line in enumerate(lines):
            if line.startswith("Status: "):
                lines[idx] = f"Status: {status}"
                replaced = True
                break
        if not replaced:
            insert_at = 4 if len(lines) >= 4 else len(lines)
            lines.insert(insert_at, f"Status: {status}")
        if reviewers:
            reviewer_line = f"AI Reviewed By: {', '.join(reviewer_labels(reviewers))}"
            for idx, line in enumerate(lines):
                if line.startswith("AI Reviewed By: "):
                    lines[idx] = reviewer_line
                    break
            else:
                lines.insert(5 if len(lines) >= 5 else len(lines), reviewer_line)
        content = "\n".join(lines).rstrip() + _format_status_note(
            timestamp=timestamp,
            status=status,
            agent=agent,
            reason=reason,
        )
        _atomic_write_text(obs_path, content.rstrip() + "\n")
        self._write_index(entries)
        self._refresh_pointer_index(
            obs_path.parent.parent,
            self._pointer_heading(
                scope=str(match.get("scope") or URL_SCOPE),
                surface=str(match.get("surface") or ""),
                url=str(match.get("url") or ""),
            ),
        )

        return dict(match)

    # -- query ---------------------------------------------------------------

    def query(
        self,
        *,
        url: str | None = None,
        surface: str | None = None,
        scope: str | None = None,
        tags: list[str] | None = None,
        statuses: list[str] | None = None,
        agent_id: str | None = None,
        run_id: str | None = None,
        include_archived: bool = False,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int | None = None,
        cross_family: bool = False,
        cross_family_entries: list[dict] | None = None,
        needs: str | None = None,
        gives: str | None = None,
        vuln_class: str | None = None,
        text: str | None = None,
        host: str | None = None,
    ) -> list[dict]:
        """Query observations from the index.

        Args:
            url: Exact normalised URL. App- and surface-wide entries always pass.
            surface: Filter to this surface type. Also includes entries from
                other surfaces tagged ``{surface}`` or ``{surface}-...``.
            scope: Filter to ``app``, ``surface``, or ``url``.
            tags: Filter to entries that contain every listed tag.
            statuses: Filter to entries with any listed lifecycle status.
            agent_id: Filter to observations authored by this exact agent ID.
            run_id: Filter to observations authored by this exact run ID.
            include_archived: Include archived entries when no explicit status
                filter is provided.
            since: Include observations at or after this UTC timestamp.
            until: Include observations at or before this UTC timestamp.
            limit: Maximum number of observations to return after sorting.
            cross_family: When True, also searches other family maps
                that have ``crossfamily`` pointing to this one.
            cross_family_entries: Pre-fetched cross-family entries (used
                internally when the query tool gathers them in advance).
            needs: A chain word (agents/gadget_chain.py): gadgets that need it,
                or need something it provides (``xss`` also finds gadgets
                that need a victim session). A ``@host`` term filters land on
                compatible hosts.
            gives: A chain word: gadgets that give it (host-aware with ``@host``).
            text: Words that must all appear in the entry's index fields or body.
            host: Every entry whose URL is on this host, at any path;
                ``*.example.com`` also takes subdomains.

        Returns:
            List of matching index entries, newest first.
        """
        entries = self._read_index()
        if cross_family_entries:
            entries = entries + cross_family_entries
        results: list[dict] = []
        required_tags = {slugify(tag) for tag in tags or [] if tag}
        required_statuses = {
            normalize_status(status) for status in statuses or [] if status
        }
        needs_term = str(needs or "").strip().lower() or None
        gives_term = str(gives or "").strip().lower() or None
        wanted_class = class_filter_value(vuln_class)
        if (needs_term or gives_term) and not required_statuses and not include_archived:
            # A supplier lookup is about usable gadgets; failed/defended/stale
            # entries stay out unless explicitly requested with --status.
            required_statuses = {ACTIVE_STATUS, CANDIDATE_STATUS, NEEDS_RECHECK_STATUS}

        def matches_needs(entry: dict) -> bool:
            if not needs_term:
                return True
            word = term_word(needs_term)
            if "@" not in needs_term and word in PRECONDITIONS:
                return any(term_word(want) == word for group in entry.get("needs") or [] for want in group)
            return any(satisfies(needs_term, want) for group in entry.get("needs") or [] for want in group)

        def matches_gives(entry: dict) -> bool:
            if not gives_term:
                return True
            if term_word(gives_term) == ANY_PAYOUT:
                return gives_payout(entry, term_host(gives_term))
            return any(satisfies(have, gives_term) for have in entry.get("gives") or [])

        if url:
            normalized = normalize_url(url)
            # Strip trailing slash for matching
            norm_no_slash = normalized.rstrip("/") if normalized != "/" else normalized

        for entry in entries:
            entry_url = entry.get("url", "")
            entry_scope = entry.get("scope", "")
            entry_tags = entry.get("tags", [])
            entry_status = _entry_status(entry)
            entry_time = _entry_time(entry)
            entry_tag_set = {slugify(tag) for tag in entry_tags}

            # --- Provenance filtering -----------------------------------------
            if agent_id is not None and entry.get("agent") != agent_id:
                continue
            if run_id is not None and entry.get("run_id") != run_id:
                continue

            # --- URL matching -------------------------------------------------
            if url and entry_scope == URL_SCOPE:
                # Normalised fuzzy match
                e_norm = normalize_url(entry_url) if entry_url else ""
                e_no_slash = e_norm.rstrip("/") if e_norm != "/" else e_norm
                if norm_no_slash != e_no_slash:
                    continue
            elif url and entry_scope != URL_SCOPE:
                # App-wide and surface-wide always pass URL filter
                pass
            if host and not _on_host(entry_url, host):
                continue

            # --- Scope filtering ----------------------------------------------
            if scope and entry_scope != scope:
                continue

            # --- Timestamp filtering -----------------------------------------
            if since or until:
                if entry_time is None:
                    continue
                if since and entry_time < since:
                    continue
                if until and entry_time > until:
                    continue

            # --- Tag filtering ------------------------------------------------
            if required_tags and not required_tags.issubset(entry_tag_set):
                continue
            if not matches_needs(entry):
                continue
            if not matches_gives(entry):
                continue
            if wanted_class and wanted_class not in entry_classes(entry):
                continue

            # --- Lifecycle status filtering ---------------------------------
            if required_statuses:
                if entry_status not in required_statuses:
                    continue
            elif entry_status == ARCHIVED_STATUS and not include_archived:
                continue

            # --- Surface filtering --------------------------------------------
            if surface and not _on_surface(entry, surface):
                continue

            results.append(entry)

        # Deduplicate by store-relative identity. Cross-family entries can have
        # the same relative path as local entries, so include their source.
        seen: set[tuple[str, str]] = set()
        deduped: list[dict] = []
        for entry in results:
            path = entry.get("path", "")
            source = entry.get("_crossfamily_source") or "local"
            identity = (source, path)
            if identity not in seen:
                seen.add(identity)
                deduped.append(entry)

        if text:
            deduped = [entry for entry in deduped if self._has_words(entry, text)]
        deduped.sort(key=lambda e: e.get("timestamp", ""), reverse=True)
        if limit is not None and limit >= 0:
            deduped = deduped[:limit]
        return deduped

    def _has_words(self, entry: dict, text: str) -> bool:
        """Whether every word is in the entry's index fields or, failing that, its body."""
        fields = [str(entry.get(key) or "") for key in ("title", "headline", "url", "path", "surface")]
        known = " ".join([*fields, *map(str, entry.get("tags") or [])]).casefold()
        missing = [word for word in text.casefold().split() if word not in known]
        if not missing:
            return True
        if entry.get("_crossfamily_source"):
            return False  # its path is relative to another program's maps root
        try:
            body = (self._maps_root / str(entry.get("path") or "")).read_text(encoding="utf-8").casefold()
        except (OSError, UnicodeDecodeError):
            return False
        return all(word in body for word in missing)

    def entry_at(self, path: str) -> dict:
        """Return the index entry for a MapStore-relative or absolute path, archived ones included."""
        for entry in self._read_index():
            if path in {entry.get("path"), str(self._maps_root / str(entry.get("path") or ""))}:
                return entry
        raise ValueError(f"no observation at {path!r}: pass a path printed by `map_store.py query`")

    # -- unlocked chain views -------------------------------------------------

    def chain_entries(self) -> list[dict]:
        """Gadgets, plus the findings and bypassed controls we also have (read-only, never in the index)."""
        from agents.controls import ControlStore  # controls imports this module
        entries = self._read_index()
        return [*entries, *finding_suppliers(*self._ledger_and_hosts(entries)), *ControlStore(self).standing_suppliers()]

    def _ledger_and_hosts(self, entries: list[dict]) -> tuple[Path, set[str]]:
        hosts = {(urlsplit(str(entry.get("url") or "")).hostname or "") for entry in entries if entry.get("url")}
        return self._layout.ledgers_root / "ledger.json", hosts

    def unclear_needs(self) -> list[dict]:
        """Live gadgets that need a capability "or" almost nothing, so they can't count as standing alone."""
        return [{"path": entry["path"], "title": entry.get("title", ""), "needs": entry["needs"], "gives": entry["gives"]}
                for entry in self._read_index() if entry_live(entry) and entry.get("gives") and unclear_needs(entry)]

    def findings_without_host(self) -> list[dict]:
        """Live findings that can't supply a chain yet because the ledger names no host for them."""
        return findings_without_host(*self._ledger_and_hosts(self._read_index()))

    def _chain_rows(self) -> list[dict]:
        path = self._maps_root / CHAIN_RESULTS_FILE
        rows = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                rows.append(row)
        return rows

    def chain_results(self) -> ChainResults:
        """The proven and dead supplier -> waiter pairs recorded with ``chain-result``."""
        return ChainResults(self._chain_rows(), self._read_index())

    def chain_states(self) -> list[dict]:
        """Every live gadget that needs a capability, with what we have that feeds it."""
        return chain_states(self.chain_entries(), self.chain_results())

    def unlocked_chains(self, *, vuln_class: str | None = None, host: str | None = None,
                        include_proven: bool = False) -> list[dict]:
        """Complete chains still to prove, optionally for one class and/or host."""
        return unlocked_chains(self.chain_entries(), vulnerability_class=vuln_class, host=host,
                               results=self.chain_results(), include_proven=include_proven)

    def chain_summary(self, path: str, *, vuln_class: str | None = None) -> dict:
        """What a written or updated gadget opens and what already supplies its needs."""
        return write_chain_summary(self.chain_entries(), path, vulnerability_class=vuln_class,
                                   results=self.chain_results())

    def suppliers_for(self, term: str) -> dict[str, list[dict]]:
        """Who gives a chain term: what we have now, and converters that still need feeding."""
        return suppliers_for(self.chain_entries(), term, self.chain_results())

    def record_chain_result(self, *, waiter: str, supplier: str, result: str, reason: str, wake: str = "",
                            agent: str = "ghost", run_id: str | None = None) -> dict:
        """Record what testing one supplier -> waiter pair showed. Append-only; the last row for a pair wins.

        ``supplier`` is a MapStore path, ``finding:<FID>``, ``control:<id>``, or
        ``any`` for "nothing we have today feeds this gadget". The terms tested are
        stored with the verdict, so a pair whose cards later change is open again.
        """
        result, reason, wake = result.strip().lower(), " ".join(reason.split()), " ".join(wake.split())
        if result not in CHAIN_RESULTS:
            raise ValueError(f"invalid chain result {result!r}; use one of {', '.join(CHAIN_RESULTS)}")
        if not reason:
            raise ValueError("say what the test showed: --reason")
        if result == "dead" and not wake:
            raise ValueError("a dead chain needs --wake: what change would make it worth testing again")
        if supplier == ANY_SUPPLIER and result == "proven":
            raise ValueError("name the supplier that proved the chain; 'any' is only for dead or open")
        have = self.chain_entries()
        entries = {str(entry.get("path") or ""): entry for entry in have}
        target = entries.get(waiter)
        if target is None or not target.get("needs"):
            raise ValueError(f"No gadget with needs at path: {waiter}")
        source = entries.get(supplier)
        results, had = self.chain_results(), {}
        if supplier == ANY_SUPPLIER and result == "dead":  # what an earlier `any` ruled out stays ruled out
            had = {**results.ruled_out(target), **feeding(have, target, results)}
        if supplier == ANY_SUPPLIER and result == "dead" and not had:
            raise ValueError(f"nothing we have gives what {waiter} needs, so no list shows it and there is"
                             " nothing to close")
        if supplier != ANY_SUPPLIER:
            if source is None:
                raise ValueError(f"No gadget, live finding or proven bypass at: {supplier}")
            if not any(satisfies(have, want) for have in source.get("gives") or []
                       for group in target["needs"] for want in group):
                raise ValueError(f"{supplier} gives nothing {waiter} needs, so there is no chain to record")
        row = {"timestamp": iso_now(), "supplier": supplier, "waiter": waiter, "result": result, "reason": reason,
               **({"wake": wake} if wake else {}), "waiter_needs": target["needs"],
               **({"supplier_gives": source["gives"]} if source else {"had": had}), "agent": agent,
               **({"run_id": run_id} if run_id else {})}
        with self._locked():
            with (self._maps_root / CHAIN_RESULTS_FILE).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, sort_keys=True) + "\n")
        return row

    # -- read observation file ------------------------------------------------

    def read_obs(self, path: str) -> str | None:
        """Read an observation file by its relative path from map.jsonl."""
        full = self._maps_root / path
        if not full.exists():
            return None
        return full.read_text(encoding="utf-8")

    # -- rebuild crossref ----------------------------------------------------

    def rebuild_crossref(self, cross_family_entries: list[dict] | None = None) -> int:
        """Regenerate ``_crossref/`` aggregated views from ``map.jsonl``.

        Returns the number of crossref files written.
        """
        entries = self._read_index()
        if cross_family_entries:
            entries = entries + cross_family_entries
        entries = [
            entry for entry in entries
            if _entry_status(entry) != ARCHIVED_STATUS
        ]

        # Group by URL
        by_url: dict[str, list[dict]] = {}
        for entry in entries:
            entry_url = entry.get("url", "")
            if not entry_url:
                continue
            normalized = normalize_url(entry_url)
            by_url.setdefault(normalized, []).append(entry)

        self.require_store()
        crossref_root = self._maps_root / CROSSREF_DIR
        crossref_root.mkdir(parents=True, exist_ok=True)

        count = 0
        for url_val, url_entries in by_url.items():
            url_dir = url_to_dirname(url_val)
            out_dir = crossref_root / url_dir
            out_dir.mkdir(parents=True, exist_ok=True)

            # Group by surface
            by_surface: dict[str, list[dict]] = {}
            for entry in url_entries:
                surface = entry.get("surface", "unknown")
                by_surface.setdefault(surface, []).append(entry)

            lines = [
                f"# Observations: {url_val}",
                "",
                f"Generated: {iso_now()}",
                f"Surfaces: {', '.join(sorted(by_surface))}",
                "",
            ]

            # Include app-wide entries
            app_entries = [e for e in entries if e.get("scope") == APP_SCOPE]
            if app_entries:
                lines.append("## App-Wide")
                for entry in app_entries:
                    lines.append(
                        f"- [{entry.get('title', entry.get('path', ''))}]"
                        f"(../../{entry.get('path', '')}) "
                        f"`{entry.get('timestamp', '')}`"
                    )
                lines.append("")

            for surface_name in sorted(by_surface):
                lines.append(f"## {surface_name}")
                for entry in by_surface[surface_name]:
                    title = entry.get("title", entry.get("path", ""))
                    path = entry.get("path", "")
                    ts = entry.get("timestamp", "")
                    tags = " ".join(
                        f"`#{t}`" for t in entry.get("tags", [])
                    )
                    source_family = ""
                    if entry.get("crossfamily"):
                        source_family = (
                            f" [→]{' '.join(entry['crossfamily'])}"
                        )
                    lines.append(
                        f"- [{title}](../../{path}) {tags} `{ts}`{source_family}"
                    )
                lines.append("")

            (out_dir / OBSERVATION_FILE).write_text(
                "\n".join(lines).rstrip() + "\n", encoding="utf-8"
            )
            count += 1

        return count

    # -- cross-family resolution ---------------------------------------------

    def find_crossfamily_entries(
        self, surface: str | None = None
    ) -> list[dict]:
        """Search other family maps that point TO this family via crossfamily.

        This is used by the query tool to gather observations from other
        families (e.g., binaries → web_bounty).
        """
        results: list[dict] = []
        this_key = f"{self._family}/{self._program}/{self._lane}"

        # Only search if there are other families — for now, check common
        # sibling family roots under the shared base.
        shared_base = self._layout.base_root
        for family_name in ["web_bounty", "binaries"]:
            if family_name == self._family:
                continue
            family_root = Path(shared_base) / family_name / self._program
            if not family_root.exists():
                continue

            # Try each lane
            for lane_dir in family_root.iterdir():
                if not lane_dir.is_dir():
                    continue
                lane = lane_dir.name
                maps_index = lane_dir / "recon" / MAP_DIRNAME / MAP_INDEX
                if not maps_index.exists():
                    continue

                try:
                    with maps_index.open("r", encoding="utf-8") as fh:
                        for line in fh:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                entry = json.loads(line)
                            except json.JSONDecodeError:
                                continue
                            cf = entry.get("crossfamily", [])
                            if this_key in cf:
                                # Tag with source family for display
                                entry["_crossfamily_source"] = (
                                    f"{family_name}/{lane}"
                                )
                                results.append(entry)
                except (OSError, ValueError) as exc:
                    print(f"map_store: other-family entries are missing, {maps_index} can't be read "
                          f"({type(exc).__name__})", file=sys.stderr)

        if surface:
            results = [e for e in results if _on_surface(e, surface)]

        return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def split_tags(value: str) -> list[str]:
    """Argparse type for a tag option that repeats and also takes a comma-separated list."""
    return [tag.strip() for tag in value.split(",") if tag.strip()]


class _Once(argparse.Action):
    """An option that takes one value: a repeat is an error, where argparse would keep only the last."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, self.default) != self.default:
            raise argparse.ArgumentError(self, "takes one value and was given twice; run the command once per value")
        setattr(namespace, self.dest, values)


def _build_parser() -> argparse.ArgumentParser:
    parser = AgentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    def _add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--program", required=True)
        p.add_argument("--family", default="web_bounty")
        p.add_argument("--lane", default="web")
        p.add_argument("--root", default=None)

    # application behavior map layer
    behavior_p = sub.add_parser("behavior", help="Create or query named application behaviors")
    behavior_sub = behavior_p.add_subparsers(dest="behavior_command", required=True)
    behavior_write_p = behavior_sub.add_parser("write", aliases=["add", "record"], help="Create or update a named application behavior")
    _add_common(behavior_write_p)
    behavior_write_p.add_argument("--name", required=True)
    behavior_write_p.add_argument("--kind", action="append", required=True, help="Behavior kind; repeat for multiple kinds")
    behavior_write_p.add_argument("--observation", action="append", required=True, help="Existing MapStore observation path that evidences the behavior; repeat for multiple")
    behavior_body = behavior_write_p.add_mutually_exclusive_group(required=True)
    behavior_body.add_argument("--body")
    behavior_body.add_argument("--body-file")
    behavior_body.add_argument("--body-stdin", action="store_true")
    behavior_write_p.add_argument("--tags", "--tag", type=split_tags, action="extend", default=[], help="Comma-separated or repeated")
    behavior_write_p.add_argument("--anchor", action="append", default=None, help="Feature/component/field identifier at which to retrieve this behavior; repeat")
    behavior_write_p.add_argument("--summary", default=None, help="One-line observed source-to-consumer map (unknown edges explicitly unknown)")
    behavior_write_p.add_argument("--agent", "--agent-id", dest="agent", default="ghost")
    behavior_write_p.add_argument("--model-id", help="Optional model identifier for AI-review attribution")
    behavior_write_p.add_argument("--run-id", default=None)
    behavior_query_p = behavior_sub.add_parser("query", aliases=["search", "list"], help="Query named application behaviors")
    _add_common(behavior_query_p)
    behavior_query_p.add_argument("--kind", default=None)
    behavior_query_p.add_argument("--url", action=_Once, default=None)
    behavior_query_p.add_argument("--location", default=None, help="Exact feature/component/field anchor or behavior name; combine with --kind")
    behavior_query_p.add_argument("--tags", "--tag", type=split_tags, action="extend", default=[], help="Comma-separated or repeated")
    behavior_query_p.add_argument("--limit", type=int, default=10)
    behavior_query_p.add_argument("--json", action="store_true")
    behavior_show_p = behavior_sub.add_parser("show", help="Read one selected behavior and linked observation state")
    _add_common(behavior_show_p)
    behavior_show_p.add_argument("--id", required=True, help="Exact behavior ID returned by query")
    behavior_show_p.add_argument("--json", action="store_true")

    # init
    init_p = sub.add_parser("init", help="Create maps directory structure")
    _add_common(init_p)

    # write
    write_p = sub.add_parser("write", aliases=["add", "record"], help="Write a surface observation")
    _add_common(write_p)
    write_p.add_argument("--url", action=_Once, default="", help="Normalised URL (empty for app/surface-wide)")
    write_p.add_argument("--surface", required=True, help="Surface type: js, xss, auth, etc.")
    body_group = write_p.add_mutually_exclusive_group(required=True)
    body_group.add_argument("--body", help="Markdown observation content. Prefer --body-file or --body-stdin for content with shell metacharacters.")
    body_group.add_argument("--body-file", help="Read Markdown observation content from file")
    body_group.add_argument("--body-stdin", action="store_true", help="Read Markdown observation content from stdin")
    write_p.add_argument("--scope", default=URL_SCOPE, choices=sorted(VALID_SCOPES))
    write_p.add_argument("--tags", "--tag", type=split_tags, action="extend", default=[], help="Tags; comma-separated or repeated")
    write_p.add_argument("--behavior", action="append", default=[], help="Existing application behavior name/ID to link; repeat for multiple")
    write_p.add_argument("--crossfamily", default="", help="Comma-separated family/program/lane refs")
    write_p.add_argument("--agent", "--agent-id", dest="agent", default="ghost")
    write_p.add_argument("--model-id", help="Optional model identifier for AI-review attribution")
    write_p.add_argument("--run-id", default=None)
    write_p.add_argument("--title", default="")
    write_p.add_argument(
        "--status",
        default=ACTIVE_STATUS,
        type=parse_status_argument,
        help="Lifecycle status for this observation (canonical name or supported alias)",
    )
    write_p.add_argument("--needs", default=None, help='Gadget needs: words from agents/gadget_chain.py, + joins what is all needed, | separates alternatives (e.g. "xss@www.example.com | victim-session")')
    write_p.add_argument("--gives", default=None, help='Gadget gives: words joined with + (e.g. "ato")')
    write_p.add_argument("--class", dest="vuln_class", default=None, help="Only show unlocks touching this vulnerability class or alias in the chain summary")

    # query
    query_p = sub.add_parser("query", aliases=["search", "list"], help="Find observations by URL, surface, tags or words")
    _add_common(query_p)
    query_p.add_argument("--url", action=_Once, default=None, help="Entries for exactly this URL, plus app-wide ones; use --host for a whole host")
    query_p.add_argument("--host", action=_Once, default=None, help="Every entry on this host at any path; *.example.com takes subdomains")
    query_p.add_argument("--surface", default=None, help="Surface filter")
    query_p.add_argument("--text", "--query", "--search", dest="text", default=None, help="Only entries whose title, URL, tags or body contain every one of these words")
    query_p.add_argument("--scope", default=None, choices=sorted(VALID_SCOPES))
    query_p.add_argument("--tags", "--tag", type=split_tags, action="extend", default=[], help="Required tags; comma-separated or repeated")
    query_p.add_argument("--status", default="", help="Comma-separated lifecycle statuses to include")
    query_p.add_argument("--agent-id", default=None, help="Only show observations written by this agent ID")
    query_p.add_argument("--run-id", default=None, help="Only show observations written by this run ID")
    query_p.add_argument("--include-archived", action="store_true", help="Include archived entries when no explicit --status filter is set")
    query_p.add_argument("--since", default=None, help="Only show observations since ISO time/date or relative value like 24h, 7d, 2w")
    query_p.add_argument("--until", default=None, help="Only show observations until ISO time/date or relative value like 24h, 7d, 2w")
    query_p.add_argument("--recent-days", type=int, default=None, help="Shortcut for --since now minus N days")
    query_p.add_argument("--limit", type=int, default=None, help="Maximum observations to show")
    query_p.add_argument("--cross-family", action="store_true", help="Include cross-family observations")
    query_p.add_argument("--intent", default=DEFAULT_QUERY_INTENT, choices=sorted(VALID_QUERY_INTENTS), help="Bound output for a specific agent question")
    query_p.add_argument("--needs", default=None, help="Gadgets that need this chain word, or something it provides (xss also finds victim-session needs); @host is host-aware")
    query_p.add_argument("--gives", default=None, help="Gadgets that give this chain word; @host is host-aware; payout means any real impact (ato, token-theft, cross-account-read...)")
    query_p.add_argument("--class", dest="vuln_class", default=None, help="Only entries touching this vulnerability class or alias")
    query_p.add_argument("--json", action="store_true", help="Output as JSON")

    # show
    show_p = sub.add_parser("show", aliases=["get", "read"], help="Print one observation's body")
    _add_common(show_p)
    show_p.add_argument("path", nargs="?", default="", help="Observation path from query output (relative or absolute)")
    show_p.add_argument("--path", dest="path_option", default="", help="Same as the positional path")
    show_p.add_argument("--json", action="store_true", help="Output the index entry and body as JSON")

    # unlocked
    unlocked_p = sub.add_parser("unlocked", help="List complete gadget chains whose needed capabilities are supplied")
    _add_common(unlocked_p)
    unlocked_p.add_argument("--class", dest="vuln_class", default=None, help="Only chains touching this vulnerability class or alias")
    unlocked_p.add_argument("--host", default=None, help="Only chains with a waiter or supplier on this host (for example *.example.com)")
    unlocked_p.add_argument("--limit", type=int, default=20, help="Maximum chains to show")
    unlocked_p.add_argument("--include-proven", action="store_true", help="Also list chains already proven end to end")
    unlocked_p.add_argument("--json", action="store_true", help="Output as JSON")

    # update-status
    status_p = sub.add_parser("update-status", help="Update an observation lifecycle status")
    _add_common(status_p)
    status_p.add_argument("--path", required=True, help="MapStore-relative observation path from query output")
    status_p.add_argument(
        "--status",
        required=True,
        type=parse_status_argument,
        help="Lifecycle status (canonical name or supported alias)",
    )
    status_p.add_argument("--reason", required=True, help="Evidence-backed reason for the status change")
    status_p.add_argument("--agent", "--agent-id", dest="agent", default="ghost")
    status_p.add_argument("--model-id", help="Optional model identifier for AI-review attribution")
    status_p.add_argument("--json", action="store_true", help="Output updated index entry as JSON")

    # tag (marker tags only)
    tag_p = sub.add_parser("tag", help="Add or remove a marker tag such as close-to-bug on an existing observation")
    _add_common(tag_p)
    tag_p.add_argument("--path", required=True, help="MapStore-relative observation path from query output")
    tag_p.add_argument("--add", action="append", default=[], help="Marker tag to add; repeat for several")
    tag_p.add_argument("--remove", action="append", default=[], help="Marker tag to remove; repeat for several")
    tag_p.add_argument("--reason", required=True, help="Evidence-backed reason for the change")
    tag_p.add_argument("--agent", "--agent-id", dest="agent", default="ghost")
    tag_p.add_argument("--json", action="store_true", help="Output updated index entry as JSON")

    chain_p = sub.add_parser("chain", help="Set a gadget's needs, gives or headline in place")
    _add_common(chain_p)
    chain_p.add_argument("--path", required=True, help="MapStore-relative observation path from query output")
    chain_p.add_argument("--needs", default=None, help='Gadget needs: words from agents/gadget_chain.py, + joins what is all needed, | separates alternatives (e.g. "xss@www.example.com | victim-session")')
    chain_p.add_argument("--gives", default=None, help='Gadget gives: words joined with + (e.g. "ato")')
    chain_p.add_argument("--headline", default=None, help="Plain-words name for the board when the title is unclear (max 70 chars; empty clears)")
    chain_p.add_argument("--class", dest="vuln_class", default=None, help="Only show unlocks touching this vulnerability class or alias in the chain summary")
    chain_p.add_argument("--reason", required=True, help="Why these values")
    chain_p.add_argument("--agent", "--agent-id", dest="agent", default="ghost")
    chain_p.add_argument("--json", action="store_true", help="Output updated index entry as JSON")

    result_p = sub.add_parser("chain-result", help="Record what testing one supplier -> waiting gadget pair showed")
    _add_common(result_p)
    result_p.add_argument("--supplier", required=True, help="Supplier path from `unlocked` (gadget path, finding:<FID>, control:<id>), or 'any' when nothing we have today feeds the gadget")
    result_p.add_argument("--waiter", required=True, help="Path of the gadget it was meant to feed")
    result_p.add_argument("--result", required=True, choices=CHAIN_RESULTS, help="proven end to end, dead, or open to take a verdict back")
    result_p.add_argument("--reason", required=True, help="What the test showed")
    result_p.add_argument("--wake", default="", help="For dead: what change would make it worth testing again")
    result_p.add_argument("--agent", "--agent-id", dest="agent", default="ghost")
    result_p.add_argument("--run-id", default=None)
    result_p.add_argument("--json", action="store_true", help="Output the recorded row as JSON")

    results_p = sub.add_parser("chain-results", help="List proven and ruled-out chains and what would reopen each")
    _add_common(results_p)
    results_p.add_argument("--json", action="store_true", help="Output as JSON")

    # rebuild-crossref
    xref_p = sub.add_parser("rebuild-crossref", help="Regenerate _crossref/ views")
    _add_common(xref_p)

    # sync-url-ingest
    sync_p = sub.add_parser("sync-url-ingest", help="Backfill URL review receipts from MapStore URL facts")
    _add_common(sync_p)

    # migrate-workspace
    mig_p = sub.add_parser("migrate-workspace", help="Scan workdir for agent notes and migrate to map store")
    mig_p.add_argument("--source-dir", default="~/workdir/working", help="Source directory to scan (default: ~/workdir/working)")
    mig_p.add_argument("--program", default=None, help="Limit to specific program (auto-detected if omitted)")
    mig_p.add_argument("--family", default="web_bounty", help="Storage family")
    mig_p.add_argument("--lane", default="web", help="Storage lane")
    mig_p.add_argument("--root", default=None)
    mig_p.add_argument("--dry-run", action="store_true", help="Show what would happen without writing")
    mig_p.add_argument("--no-move", action="store_true", help="Don't move source files, just index them")

    # cleanup-profiles
    cln_p = sub.add_parser("cleanup-profiles", help="Remove chromium profiles from working directories")
    cln_p.add_argument("--program", required=True)
    cln_p.add_argument("--family", default="web_bounty")
    cln_p.add_argument("--lane", default="web")
    cln_p.add_argument("--root", default=None)
    cln_p.add_argument("--dry-run", action="store_true", help="Show what would be deleted without deleting")

    return parser


def _run_init(store: MapStore) -> int:
    root = store.init()
    print(str(root))
    return 0


_SAYS_WHAT_REOPENS = re.compile(
    r"re-?open|wake|re-?test (?:if|when|only)|re-?check (?:if|when)|re-?visit (?:if|when)|come back (?:if|when)|"
    r"supersed|duplicate|merged into|moved to|promoted", re.IGNORECASE)


def _nudge_reopen(status: str | None, text: str) -> None:
    if status and normalize_status(status) in {ARCHIVED_STATUS, DEFENDED_STATUS} and not _SAYS_WHAT_REOPENS.search(text):
        print("NOTE: saved, but nothing here says what would reopen this. Add it (a new build or browser, a gadget "
              "that supplies the missing link, another consumer or role) so the next agent knows when to come back.",
              file=sys.stderr)


def _not_a_gadget_hint(tags: list[str], surface: str) -> str:
    """One line for a proven vulnerability saved as a plain note, which no chain or supplier query can see.

    Under 1% of writes (24 of about 3,500 from Dec 15 to 22, 2026) meet this.
    """
    named = {slugify(tag) for tag in tags}
    if "confirmed" not in named or named & {"gadget", "negative", "defended", "investigated"}:
        return ""
    if not entry_classes({"tags": [*tags, surface]}):
        return ""
    return ("NOT A GADGET: tagged `confirmed`, but no chain or `--gives` search will find it. If an attacker can use"
            " this, write it again with the `gadget` tag, --needs and --gives to see what it opens")


def _run_write(store: MapStore, args: argparse.Namespace) -> int:
    body = args.body
    if args.body_file:
        body = Path(args.body_file).read_text(encoding="utf-8").strip()
    elif args.body_stdin:
        body = sys.stdin.read().strip()
    tags = args.tags
    crossfamily = [c.strip() for c in args.crossfamily.split(",") if c.strip()]
    if "gadget" in {slugify(t) for t in tags} and not (str(args.needs or "").strip() and str(args.gives or "").strip()):
        print("ERROR: a gadget write needs --needs and --gives (see the map-store skill, Gadget Entries); "
              "e.g. --needs \"xss@www.example.com | victim-session\" --gives ato", file=sys.stderr)
        return 2
    if CLOSE_TO_BUG_TAG in {slugify(t) for t in tags} and not UNTRIED_LINE.search(body or ""):
        print("ERROR: a close-to-bug write needs the remaining link in the body, as a line "
              "'- untried: <the one test left>'. Without it the goal board shows the gadget with no "
              "statement of what is left to run. Use `tag --add close-to-bug --reason \"<remaining link>\"` "
              "to mark an entry that already exists.", file=sys.stderr)
        return 2
    try:
        chain = _parse_chain(args.needs, args.gives)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if chain and "gadget" not in {slugify(t) for t in tags}:
        print("ERROR: --needs and --gives describe a gadget, so nothing was saved: add `gadget` to --tags, or drop them.",
              file=sys.stderr)
        return 2
    path = store.write(
        url=args.url,
        surface=args.surface,
        body=body,
        scope=args.scope,
        tags=tags,
        crossfamily=crossfamily,
        agent=args.agent,
        run_id=args.run_id,
        model_id=args.model_id,
        title=args.title,
        status=args.status,
        behaviors=args.behavior,
        needs=args.needs,
        gives=args.gives,
    )
    headline = _not_a_gadget_hint(tags, args.surface)
    if "gadget" in {slugify(t) for t in tags}:
        rel_path = path.relative_to(store.maps_root).as_posix()
        headline = _show_chain_summary(store, rel_path, program=args.program, cls=args.vuln_class)
    print(str(path), flush=True)  # flushed, so a merged pipe keeps this order
    _nudge_reopen(args.status, body or "")
    if headline:
        print(headline, file=sys.stderr)
    return 0


def _run_behavior(store: MapStore, args: argparse.Namespace) -> int:
    if args.behavior_command == "write":
        if any(slugify(kind) == "control" for kind in args.kind):
            print("ERROR: control cards are written with `agents/controls.py record`, which keeps their"
                  " matrix and families; `behavior write` would drop them", file=sys.stderr)
            return 2
        body = args.body
        if args.body_file:
            body = Path(args.body_file).read_text(encoding="utf-8").strip()
        elif args.body_stdin:
            body = sys.stdin.read().strip()
        path = store.write_behavior(
            name=args.name, kinds=args.kind, observation_paths=args.observation, body=body,
            tags=args.tags,
            anchors=args.anchor, summary=args.summary,
            agent=args.agent, run_id=args.run_id, model_id=args.model_id,
        )
        print(path)
        return 0
    if args.behavior_command == "show":
        detail = store.behavior_detail(args.id)
        if args.json:
            print(json.dumps(detail, indent=2))
        else:
            print(detail["body"].rstrip())
            print("\nLinked observations (lifecycle status is not test coverage):")
            for obs in detail["observations"]:
                superseded = f" | superseded; read {obs['current_path']}" if obs.get("superseded_by") else ""
                print(f"- {obs['path']} | {obs.get('status', 'missing')}{superseded}")
        return 0
    if args.limit < 1:
        raise ValueError("Behavior query limit must be positive")
    try:
        entries = store.query_behaviors(
            kind=args.kind, url=args.url, location=args.location,
            tags=args.tags,
            limit=args.limit + 1,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    truncated = len(entries) > args.limit
    entries = entries[:args.limit]
    if args.json:
        print(json.dumps(entries, indent=2))
        if truncated:
            print("WARNING: behavior query truncated; narrow filters or raise --limit", file=sys.stderr)
    elif not entries:
        print("(no application behaviors found)")
    else:
        for entry in entries:
            print(f"{entry['name']} | {', '.join(entry['kinds'])} | {entry.get('summary') or '(open record for map)'}")
            print(f"  ID: {entry['id']}")
            print(f"  URLs: {', '.join(entry['urls'])}")
            print(f"  Path: {entry['path']}")
            for old, current in entry.get("superseded_observations", {}).items():
                print(f"  Superseded evidence: {old}; read {current}")
        if truncated:
            print("(more matches; narrow --location/--kind/--url or raise --limit)")
    return 0


def _run_show(store: MapStore, args: argparse.Namespace) -> int:
    path = args.path_option or args.path
    if not path:
        raise ValueError("show needs an observation path from `map_store.py query`")
    entry = store.entry_at(path)
    body = (store.maps_root / entry["path"]).read_text(encoding="utf-8")
    print(json.dumps({**entry, "body": body}, indent=2) if args.json else body.rstrip())
    return 0


def _run_query(store: MapStore, args: argparse.Namespace) -> int:
    cross_entries: list[dict] | None = None
    if args.cross_family:
        cross_entries = store.find_crossfamily_entries(surface=args.surface)

    since = None
    until = None
    if args.recent_days is not None:
        since = utc_now() - timedelta(days=args.recent_days)
    if args.since:
        since = parse_time_filter(args.since)
    if args.until:
        until = parse_time_filter(args.until)

    intent = normalize_query_intent(args.intent)
    if intent == GADGET_INTENT and args.limit is not None and args.limit < 1:
        print("ERROR: gadget query limit must be positive", file=sys.stderr)
        return 2
    requested_tags = list(args.tags)
    needs_term = None
    gives_term = None
    for flag, raw in (("--needs", str(args.needs or "").strip().lower()),
                      ("--gives", str(args.gives or "").strip().lower())):
        word = raw.partition("@")[0]
        if flag == "--gives" and word == ANY_PAYOUT:
            continue
        if raw and word not in CHAIN_WORDS:
            print(f"ERROR: {flag}: unknown chain word {word!r}; use one of {', '.join(CHAIN_WORDS)}",
                  file=sys.stderr)
            return 2
    if str(args.needs or "").strip():
        try:
            needs_term = parse_term(args.needs, allow_preconditions=True)
        except ValueError as exc:
            print(f"ERROR: --needs: {exc}", file=sys.stderr)
            return 2
    if str(args.gives or "").strip():
        try:
            word, at, host = args.gives.strip().lower().partition("@")
            any_payout = word == ANY_PAYOUT
            # Borrow a real word so the host is checked the same way.
            gives_term = parse_term(f"{'ato' if any_payout else word}{at}{host}", allow_preconditions=False)
            if any_payout:
                gives_term = gives_term.replace("ato", ANY_PAYOUT, 1)
        except ValueError as exc:
            print(f"ERROR: --gives: {exc}", file=sys.stderr)
            return 2
    if (needs_term or gives_term) and "gadget" not in {slugify(t) for t in requested_tags}:
        requested_tags.append("gadget")
    if intent == GADGET_INTENT and "gadget" not in {slugify(t) for t in requested_tags}:
        requested_tags.append("gadget")
    # Dedupe answers are an exact tested-state check for the requested URL.
    # Broad app/surface observations belong to app-facts or coverage queries;
    # including them here makes unrelated coverage look URL-specific.
    effective_scope = URL_SCOPE if intent == DEDUPE_INTENT and args.url else args.scope
    statuses = [s.strip() for s in args.status.split(",") if s.strip()]
    # A closed dead end is still a test we ran, so dedupe reads archived entries too. A superseded
    # copy adds nothing: the entry that replaced it is listed.
    add_closed = intent == DEDUPE_INTENT and not statuses and not args.include_archived
    # Cut last: the verdict and counts must not depend on --limit.
    limit = args.limit if args.limit is not None and args.limit >= 0 else None
    filters = dict(
        surface=args.surface,
        tags=requested_tags,
        statuses=statuses,
        agent_id=args.agent_id,
        run_id=args.run_id,
        include_archived=args.include_archived or add_closed,
        since=since,
        until=until,
        cross_family=args.cross_family,
        cross_family_entries=cross_entries,
        needs=needs_term,
        gives=gives_term,
        vuln_class=getattr(args, "vuln_class", None),
        text=args.text,
    )
    results = store.query(url=args.url, host=args.host, scope=effective_scope, **filters)
    if args.url and not args.host:
        # An exact lookup that misses must not read as "nothing known about this host".
        asked = normalize_url(args.url)
        host = urlsplit(asked).hostname
        elsewhere = sum(normalize_url(entry["url"]) != asked and not entry.get("superseded_by")
                        for entry in store.query(host=host, **filters)) if host else 0
        if elsewhere and (urlsplit(asked).path == "/" or not any(entry.get("scope") == URL_SCOPE for entry in results)):
            print(f"{elsewhere} more on {host} at other URLs: use --host {host} instead of --url",
                  file=sys.stderr if args.json else sys.stdout)
    if add_closed:
        results = [entry for entry in results if not entry.get("superseded_by")]
    if term_word(gives_term or "") == ANY_PAYOUT:
        results = sorted(results, key=lambda entry: payoff_rank(entry.get("gives") or []))
    summary = build_query_intent_summary(results, intent=intent, limit=limit) if intent != DEFAULT_QUERY_INTENT else None
    total = summary["observation_count"] if summary else len(results)
    shown = total if limit is None else min(limit, total)

    # "What gives me X?" is about what we have today, so it also counts findings and bypassed controls.
    any_payout = term_word(gives_term or "") == ANY_PAYOUT
    supply = (store.suppliers_for(gives_term)
              if gives_term and not any_payout and intent == GADGET_INTENT and not args.status.strip() else None)
    if args.json:
        payload: Any = summary or results[:limit]
        if intent == GADGET_INTENT:
            payload["has_more"] = shown < total
            if supply is not None:
                payload["supply"] = supply
        print(json.dumps(payload, indent=2))
    else:
        if supply is not None:
            _print_supply(supply, gives_term)
        if not total:
            print("(no observations found)")
            if any_payout:
                print("No impact is saved for this yet, which doesn't mean there is none: look at what the program's"
                      " proven findings reached, then look for new impact. Save what you prove as a gadget.")
                _print_impact_clues(args, needs_term)
            return 0
        if summary:
            print(f"Intent: {summary['intent']}")
            print(f"Tested: {summary['tested']}")
            tested_for = ", ".join(summary["tested_for"]) or "(none inferred)"
            print(f"Tested for: {tested_for}")
            print(f"Observations: {total}")
            if summary["status_counts"]:
                statuses = ", ".join(
                    f"{status}={count}"
                    for status, count in sorted(summary["status_counts"].items())
                )
                print(f"Statuses: {statuses}")
            print("Pointers:")
            shown = min(10 if limit is None else limit, total)
            for obs in summary["observations"][:shown]:
                labels = ", ".join(obs.get("tested_for", [])) or "unclassified"
                successor = f" | superseded by {obs['superseded_by']}" if obs.get("superseded_by") else ""
                close = " [close-to-bug]" if "close-to-bug" in {slugify(t) for t in obs.get("tags", [])} else ""
                chain = f" | {_chain_text(obs)}" if _chain_text(obs) else ""
                print(
                    f"- {obs.get('status')} | {labels} | "
                    f"{obs.get('title')}{close}{chain} | {obs.get('path')}{successor}"
                )
            if shown < total:
                print(f"(showing {shown} of {total}: more matches; narrow filters or raise --limit)")
            if any_payout:
                _print_impact_clues(args, needs_term, found=True)
            return 0
        for entry in results[:limit]:
            ts = entry.get("timestamp", "")
            surface_name = entry.get("surface", "")
            scope = entry.get("scope", "")
            url_val = entry.get("url", "") or "(app-wide)"
            title = entry.get("title", "")
            path = entry.get("path", "")
            tags = ", ".join(entry.get("tags", []))
            status = _entry_status(entry)
            cf_source = entry.get("_crossfamily_source", "")

            print(f"{ts} | {surface_name}/{scope} | {title}")
            print(f"  Status: {status}")
            print(f"  URL: {url_val}")
            print(f"  Path: {path}")
            if entry.get("superseded_by"):
                print(f"  Superseded by: {entry['superseded_by']}")
            if entry.get("supersedes"):
                print(f"  Supersedes: {', '.join(entry['supersedes'])}")
            if tags:
                print(f"  Tags: {tags}")
            if cf_source:
                print(f"  From: {cf_source} (cross-family)")
            print()

    if shown < total:
        print(f"showing {shown} of {total} observations; narrow filters or raise --limit", file=sys.stderr)
    return 0


def _print_impact_clues(args: argparse.Namespace, needs_term: str | None, *, found: bool = False) -> None:
    """Say how to open a hit, and where the leads are that nobody has turned into a gadget yet."""
    where = f"--program {args.program} --family {args.family} --lane {args.lane}"
    if found:
        print(f"Open one: bbh agents/map_store.py show {where} --path <path above>")
    if needs_term:
        print("Leads for new impact are often in plain notes, which aren't listed here: bbh agents/map_store.py query"
              f" {where} --class {impact_clue_class(term_word(needs_term))} --intent app-facts --limit 15")


def _supplier_matches_text(supplier: dict) -> str:
    return "; ".join(f"{item['have']} -> {item['want']}" for item in supplier.get("matched") or [])


def _chain_group_text(group: dict) -> str:
    parts = []
    if group.get("matched"):
        suppliers: dict[str, list[str]] = {}
        for item in group["matched"]:
            suppliers.setdefault(item["supplier_title"] or item["supplier"], []).append(
                f"{item['have']} -> {item['want']}"
            )
        text = "supplied by " + ", ".join(f"{title} ({'; '.join(matches)})"
                                          for title, matches in suppliers.items())
        text += " (host-confirmed)" if group.get("host_confirmed") else " (possible: host missing)"
        parts.append(text)
    if group.get("missing"):
        parts.append("missing " + " + ".join(group["missing"]))
    if group.get("preconditions"):
        parts.append("preconditions " + " + ".join(group["preconditions"]))
    return "; ".join(parts) or "no capability terms"


def _confidence_text(row: dict) -> str:
    return "host-confirmed" if row.get("host_confirmed") else "possible (host missing)"


def _chain_path_text(row: dict) -> str:
    """Everything the chain goes through before this row's gadget, starting from what we have."""
    steps = row.get("steps") or row.get("suppliers") or []
    parts = []
    for step in steps:
        proof = "" if step.get("proof") in (None, "gadget") else f" ({step['proof']})"
        parts.append(f"{step['title']}{proof} [{step['path']}]")
    return " -> ".join(parts)


def _print_ruled_out_before(row: dict, *, file=None) -> None:
    before = row.get("ruled_out_before")
    if before:
        print(f"    Ruled out {before['timestamp'][:10]}, open again because something changed: {before['reason']}"
              f" (reopens when: {before['wake']})", file=file or sys.stdout)


def _print_folded(card: dict, titles: dict[str, str], *, file=None) -> None:
    """One entry for several guesses that share a missing host, with the one edit that settles them."""
    file = file or sys.stdout
    terms = "; ".join(f"{side} {' + '.join(values)}" for side, values in card["terms"].items())
    what = ("possible chains hang on one card with no host" if card["why"] == "no-host" else
            "possible chains are fed by one card, but don't say which host they need it on")
    print(f"  - {len(card['chains'])} {what}: {card['title']} ({terms}) [{card['path']}]", file=file)
    if card["why"] == "wanted-anywhere":
        print("    Before working one, put the host it needs on it: map_store.py chain --path ... --needs ..."
              " --reason ...", file=file)
    else:
        if card["path"].startswith("control:"):
            name = shlex.quote(card["title"].removeprefix("Bypassed control: "))
            fix = f"controls.py record --name {name} --gives ... --reason ..."
        else:
            sides = " ".join(f"--{side} ..." for side in card["terms"])
            fix = f"map_store.py chain --path {shlex.quote(card['path'])} {sides} --reason ..."
        print(f"    Put its real host on it to settle them: {fix}", file=file)
    for path in card["chains"][:3]:
        print(f"      {titles.get(path, path)}", file=file)
    if len(card["chains"]) > 3:
        print(f"      ... {len(card['chains']) - 3} more (map_store.py unlocked --json lists them)", file=file)


def _show_chain_summary(store: MapStore, path: str, *, program: str, cls: str | None, action: str = "write") -> str:
    """Print the summary for a saved entry and return its headline, for the caller to print last.

    The save already happened, so a failure here is only a warning.
    """
    try:
        summary = store.chain_summary(path, vuln_class=cls)
        _print_chain_summary(summary, program=program, cls=cls, action=action)
        return _chain_headline(summary, path, where=_where(program, store._family, store._lane))
    except Exception as exc:  # noqa: BLE001 - an exit 1 here would make the agent write the same card again
        print(f"WARNING: the entry is saved; only its chain summary failed ({type(exc).__name__}: {exc})",
              file=sys.stderr)
        return ""


def _short(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _where(program: str, family: str, lane: str) -> str:
    """The flags that point a suggested command at this program; the defaults are left out."""
    return (f"--program {shlex.quote(program or '<program>')}" + (f" --family {family}" if family != "web_bounty" else "")
            + (f" --lane {lane}" if lane != "web" else ""))


def _own_host_fix(written: dict, path: str, where: str) -> str:
    """How to put the host on a gadget that says what it gives but not where, though its own URL names a host.

    98 of 373 live gadgets were saved that way on 2026-12-22, and every door they open is only a guess.
    """
    host = (urlsplit(str(written.get("url") or "")).hostname or "").lower()
    gives = written.get("gives") or []
    bare = [term for term in gives if not term_host(term) and term_word(term) not in ("ato", "other")]
    if not host or not bare:
        return ""
    full = " + ".join(f"{term}@{host}" if term in bare else term for term in gives)
    return (f"you left the host off `{format_gives(bare)}`. If that's on {host}: bbh agents/map_store.py chain {where}"
            f" --path {shlex.quote(path)} --gives {shlex.quote(full)} --reason ...")


def _chain_headline(summary: dict, path: str, where: str = "") -> str:
    """The write's one-line answer to "what did I just open?".

    Agents mostly pipe a write through ``tail -1`` to ``tail -4``, often with a
    ``cut``, so this goes last and says the useful part first.
    """
    opens = summary.get("opens") or []
    written = summary.get("written") or {}
    listed, folded = fold_guesses(opens)
    doors = f"{len(opens)} door{'' if len(opens) == 1 else 's'}"
    own_fix = "" if any(row["host_confirmed"] for row in opens) else _own_host_fix(written, path, where)
    if opens and own_fix:
        return f"OPENS {doors}, but only as guesses: {own_fix}"  # the command already names the saved path
    if opens and not listed:
        text = (f"OPENS {doors}, but only as guesses: a host is missing. Put the real host on"
                f" {_short(folded[0]['title'], 80)} first")
    elif opens:
        best = listed[0]
        top = f"best: {_short(best['title'], 80)} -> {format_gives(best['gain'])}, {_confidence_text(best)}"
        if summary.get("ready"):
            new = len(summary.get("newly_unlocked") or [])
            text = f"OPENS {doors} ({new} NEW); {top}. Prove it next"
        else:
            text = f"NOT FED YET, would open {doors}; {top}. Find what feeds it first"
    elif written and {term_word(term) for term in written.get("gives") or []} == {"other"}:
        text = "OPENS nothing: `gives other` can't be matched or searched. If a listed word fits, set it with `chain --gives`"
    else:
        text = "OPENS nothing we have on file yet"
    return f"{text} | saved {path}"


def finding_headline(program: str, finding: dict, *, family: str, lane: str, root: str | Path | None = None,
                     added: bool = True) -> str:
    """One line for a finding that was just recorded: what it opens, or why no chain can use it.

    Most ledger classes (IDOR, access control, ATO) name a kind of bug, not what
    an attacker walks away with, so 117 of 157 live findings fed no chain on
    2026-12-22 and nothing said so. The finding is already saved, so a failure
    here is only a warning.
    """
    fid = str(finding.get("fid") or "")
    if not fid:
        return ""
    where = _where(program, family, lane)
    try:
        store = MapStore(program, family=family, lane=lane, root=str(root) if root else None, create=False)
        summary = store.chain_summary(f"finding:{fid}")
        if summary["written"] is not None:
            see = f" | see them: bbh agents/map_store.py unlocked {where}" if summary["opens"] else ""
            return _chain_headline(summary, f"finding:{fid}") + see
        word = class_gives(finding.get("class_name"))
        if word and not any(row["path"] == f"finding:{fid}" for row in store.findings_without_host()):
            return ""  # dormant or closed: nothing should build on it
    except Exception as exc:  # noqa: BLE001 - an exit 1 here would make the agent record the same finding again
        print(f"WARNING: the finding is saved; only its chain summary failed ({type(exc).__name__}: {exc})",
              file=sys.stderr)
        return ""
    if not added or family != "web_bounty":
        return ""
    why = ("the ledger names no host for it" if word
           else f"class `{finding.get('class_name') or 'unknown'}` doesn't say what an attacker gets")
    return (f"NO CHAIN CAN USE {fid} YET: {why}. If an attacker can use this bug for something else, save it as a gadget"
            f" too, and it shows what it opens: bbh agents/map_store.py write {where} --url ... --surface ... --tags gadget"
            " --needs ... --gives ... --body ...")


def door_line(number: int, row: dict) -> str:
    """One chain on one line: what it opens, what that gives, and what we have that starts it."""
    start = (row.get("steps") or row.get("suppliers") or [{}])[0].get("title", "")
    proven = ", already proven" if row.get("proven") else ""
    return (f"{number}. {_short(row.get('title') or '', 80)} -> {format_gives(row.get('gives') or []) or '(no gives)'}"
            f" ({'confirmed' if row.get('host_confirmed') else 'possible'}{proven}); from {_short(start, 60)}")


def _print_chain_summary(summary: dict, *, program: str = "", cls: str | None = None,
                         action: str = "write", file=None) -> None:
    """A compact chain readout printed to stderr after a gadget write or chain update."""
    if file is None:
        file = sys.stderr
    written = summary.get("written")
    opens = summary.get("opens") or []
    newly = summary.get("newly_unlocked") or []
    advanced = summary.get("advanced") or []
    header = "Chain summary" + (f" (class {cls})" if cls else "")
    print(f"{header}:", file=file)
    if written and unclear_needs(written):
        print(f"  CHECK the needs: `{format_needs(written['needs'])}` says it works with almost nothing, so why name"
              " the capability? If it needs both, join them with +; if it really works alone, drop the rest"
              " (map_store.py chain --needs). Until then it counts only once something feeds it.", file=file)
    if opens and not summary.get("ready"):
        print("  Nothing we have feeds this gadget yet, so nothing is unlocked."
              f" Once something does, it opens {len(opens)}, best payoff first:", file=file)
    else:
        print(f"  Unlocked by this {action}: {len(newly)}", file=file)
        if opens:
            print(f"  Doors it opens: {len(opens)} ({len(newly)} NEW), best payoff first:", file=file)
    listed, folded = fold_guesses(opens)
    for row in listed[:10]:
        mark = "NEW " if row.get("new") and summary.get("ready") else ""
        print(f"  - {mark}{row['title']} [{row.get('surface') or 'gadget'}] adds {format_gives(row['gain'])} —"
              f" {_confidence_text(row)}; via {_chain_path_text(row)}", file=file)
        print(f"    {row['path']}", file=file)
        _print_ruled_out_before(row, file=file)
    titles = {row["path"]: row["title"] for row in opens}
    for card in folded:
        _print_folded(card, titles, file=file)
    if len(listed) > 10:
        print(f"  ... {len(listed) - 10} more (map_store.py query --needs <what this gives> --intent gadget)", file=file)
    if advanced:
        print(f"  Advanced but not complete: {len(advanced)}", file=file)
        for row in advanced[:3]:
            best = row.get("best_group") or {}
            missing = " + ".join(best.get("missing") or []) or "a capability"
            print(f"  - {row['title']} — still missing {missing}", file=file)
    if written:
        if written.get("groups"):
            print("  This gadget's needs:", file=file)
            for group in written["groups"]:
                print(f"  - {' + '.join(group['terms'])}: {_chain_group_text(group)}", file=file)
            missing_words = sorted({term_word(term) for group in written["groups"]
                                    for term in group.get("missing") or []} - {"other"})
            for card in (written.get("converters") or [])[:3]:
                print(f"  - would supply it once fed: {card['title']} (needs {format_needs(card['needs'])})"
                      f" [{card['path']}]", file=file)
            if missing_words:
                hint = f"bbh agents/map_store.py query --program {program or '<program>'} --gives {missing_words[0]} --intent gadget"
                if cls:
                    hint += f" --class {cls}"
                print(f"  Supplier query: {hint}", file=file)
        elif not written.get("needs"):
            print("  This gadget's needs: none recorded", file=file)


def _print_uncounted(without_host: list[dict], unclear: list[dict]) -> None:
    """Cards to correct. They print after the chains, which are what the caller came for."""
    if without_host:
        print("Not counted, the ledger names no host: "
              + "; ".join(f"{item['title'][:70]} [{item['path']}]" for item in without_host[:5])
              + (f"; {len(without_host) - 5} more" if len(without_host) > 5 else ""))
    if unclear:
        print("Counted only once fed, their needs say a capability or almost nothing (+ meant?): "
              + "; ".join(f"{format_needs(item['needs'])} [{item['path']}]" for item in unclear[:5])
              + (f"; {len(unclear) - 5} more in --json" if len(unclear) > 5 else ""))


def _run_unlocked(store: MapStore, args: argparse.Namespace) -> int:
    if args.limit is not None and args.limit < 1:
        print("ERROR: unlocked limit must be positive", file=sys.stderr)
        return 2
    rows = store.unlocked_chains(vuln_class=args.vuln_class, host=args.host, include_proven=args.include_proven)
    listed, folded = fold_guesses(rows)
    shown = listed[: args.limit]
    without_host = store.findings_without_host()
    unclear = store.unclear_needs()
    confirmed = sum(bool(row["host_confirmed"]) for row in rows)
    if args.json:
        print(json.dumps({
            "class": class_filter_value(args.vuln_class),
            "host": args.host or "",
            "total": len(rows),
            "host_confirmed": confirmed,
            "has_more": len(listed) > len(shown),
            "at_a_glance": [door_line(number, row) for number, row in enumerate(shown, 1)],
            "shown": shown,
            "folded": folded,
            "findings_without_host": without_host,
            "unclear_needs": unclear,
        }, indent=2))
        return 0
    scope = f"class={args.vuln_class}" if args.vuln_class else "all classes"
    host = args.host or "all hosts"
    print(f"Unlocked ({scope}, {host}): {len(rows)}")
    if not rows:
        print("(no complete chains found)")
        _print_uncounted(without_host, unclear)
        return 0
    print(f"{confirmed} host-confirmed, {len(rows) - confirmed} possible (a host is missing). Best payoff first.")
    for number, row in enumerate(shown, 1):
        print(door_line(number, row))
    print("\nDetails:")
    for row in shown:
        gives = format_gives(row.get("gives") or []) or "(no gives)"
        proven = ", already proven" if row.get("proven") else ""
        print(f"- {row['title']} [{row.get('surface') or 'gadget'}] ({_confidence_text(row)}{proven}) gives {gives}")
        print(f"  Path: {row['path']}")
        print(f"  Needs: {format_needs(row.get('needs') or [])}")
        for supplier in row.get("suppliers") or []:
            needs = f"needs {format_needs(supplier['needs'])}, " if supplier.get("needs") else ""
            print(f"  Supplied by: {supplier['title']} [{supplier['path']}] {supplier['proof']}; {needs}gives"
                  f" {format_gives(supplier.get('gives') or [])}; {_supplier_matches_text(supplier)}")
        if len(row.get("steps") or []) > len(row.get("suppliers") or []):
            print(f"  Starts from: {_chain_path_text(row)}")
        _print_ruled_out_before(row)
    titles = {row["path"]: row["title"] for row in rows}
    for card in folded:
        _print_folded(card, titles)
    if len(listed) > len(shown):
        print(f"(more: {len(listed) - len(shown)}; raise --limit)")
    _print_uncounted(without_host, unclear)
    return 0


def _run_chain_result(store: MapStore, args: argparse.Namespace) -> int:
    try:
        row = store.record_chain_result(
            waiter=args.waiter, supplier=args.supplier, result=args.result, reason=args.reason, wake=args.wake,
            agent=args.agent, run_id=args.run_id,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(row, indent=2, sort_keys=True) if args.json else
          f"{row['result']}: {row['supplier']} -> {row['waiter']}")
    return 0


def _run_chain_results(store: MapStore, args: argparse.Namespace) -> int:
    rows = store.chain_results().closed(store.chain_entries())
    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True))
        return 0
    print(f"Proven or ruled-out chains: {len(rows)}")
    for row in rows:
        who = "anything we have today" if row["supplier"] == ANY_SUPPLIER else row["supplier_title"]
        print(f"- {row['result']}: {who} -> {row['waiter_title']} ({row['timestamp'][:10]}): {row['reason']}")
        if row.get("wake"):
            print(f"  Reopens when: {row['wake']}")
        print(f"  {row['supplier']} -> {row['waiter']}")
    return 0


def _print_supply(supply: dict[str, list[dict]], term: str) -> None:
    """Answer "what do we have that gives this?" apart from gadgets that only convert something else into it."""
    for key, label in (("have", f"We have {term} now"), ("converters", f"Would give {term} once something feeds it")):
        rows = supply[key]
        print(f"{label}: {len(rows)}")
        for row in rows[:8]:
            needs = f" | needs {format_needs(row['needs'])}" if row.get("needs") else ""
            confidence = "" if key == "converters" or row["host_confirmed"] else " | host not confirmed"
            print(f"- {row['title']} | {row['proof']}{needs} | gives {format_gives(row['gives'])}{confidence}"
                  f" | {row['path']}")
        if len(rows) > 8:
            print(f"  ... {len(rows) - 8} more (--json lists them)")


def _run_update_status(store: MapStore, args: argparse.Namespace) -> int:
    entry = store.update_status(
        path=args.path,
        status=args.status,
        reason=args.reason,
        agent=args.agent,
        model_id=args.model_id,
    )
    if args.json:
        print(json.dumps(entry, indent=2, sort_keys=True))
    else:
        print(f"{entry.get('path')} -> {entry.get('status')}")
    _nudge_reopen(args.status, args.reason)
    return 0


def _run_tag(store: MapStore, args: argparse.Namespace) -> int:
    entry = store.update_marker_tags(
        path=args.path, add=args.add, remove=args.remove, reason=args.reason, agent=args.agent,
    )
    if args.json:
        print(json.dumps(entry, indent=2, sort_keys=True))
    else:
        print(f"{entry.get('path')} tags: {', '.join(entry.get('tags') or []) or '(none)'}")
    return 0


def _run_chain(store: MapStore, args: argparse.Namespace) -> int:
    try:
        entry = store.update_chain(
            path=args.path, needs=args.needs, gives=args.gives, headline=args.headline,
            reason=args.reason, agent=args.agent,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(entry, indent=2, sort_keys=True), flush=True)  # flushed, so the doors line stays last in a pipe
    else:
        print(f"{entry.get('path')}: {_chain_text(entry)}", flush=True)
    if entry.get("needs") and entry.get("gives"):
        headline = _show_chain_summary(store, args.path, program=getattr(store, "_program", ""), cls=args.vuln_class,
                                       action="change")
        if headline:
            print(headline, file=sys.stderr)
    return 0


def _chain_text(entry: dict[str, Any]) -> str:
    """``needs X -> gives Y`` for a pointer line, or empty when unset."""
    if not entry.get("needs") or not entry.get("gives"):
        return ""
    return f"needs {format_needs(entry['needs'])} -> gives {format_gives(entry['gives'])}"


def _run_rebuild_crossref(store: MapStore, args: argparse.Namespace) -> int:
    cross_entries = store.find_crossfamily_entries()
    count = store.rebuild_crossref(cross_family_entries=cross_entries)
    print(f"Regenerated {count} crossref views")
    return 0


def _run_sync_url_ingest(store: MapStore, args: argparse.Namespace) -> int:
    result = store.reconcile_url_coverage()
    print("URL Ingest sync: " + " ".join(f"{key}={value}" for key, value in result.items()))
    return 1 if result["failed"] else 0


# ---------------------------------------------------------------------------
# Migration helpers
# ---------------------------------------------------------------------------

_PROGRAM_MAP: dict[str, str | None] = {
    "canva": "canva", "flourish": "flourish", "portswigger": "portswigger",
    "juice": "juice-shop", "hacky": "hacky", "human": None,
}

_SURFACE_FROM_DIR: dict[str, str] = {
    "api": "api", "xss": "xss", "ssrf": "ssrf", "js": "js",
    "javascript": "js", "sourcesink": "js", "auth": "auth",
    "idor": "idor", "subdomain": "recon", "brainstorm": "recon",
    "flow": "api", "integration": "api", "brand": "js",
    "geo": "recon", "invoice": "api", "partner": "recon",
    "tracking": "recon", "deepdive": "recon", "newsurface": "recon",
    "recovery": "auth", "egress": "recon", "magicmedia": "recon",
    "mcp": "recon", "csv": "api", "design": "api",
    "apps": "api", "fuzz": "fuzz", "controls": "js",
    "enum": "recon", "map": "recon", "tester": "api",
    "explore": "recon", "seeds": "recon", "active": "recon",
}

_URL_RE = re.compile(r"https?://[^\s)\]`\"<>]+")


def _parse_program(dirname: str) -> str | None:
    first = dirname.split("-")[0]
    return _PROGRAM_MAP.get(first)


def _infer_surface(dirname: str, _content: str = "") -> str:
    parts = dirname.split("-")
    for part in parts:
        if part in _SURFACE_FROM_DIR:
            return _SURFACE_FROM_DIR[part]
    return "recon"


def _extract_urls(text: str) -> list[str]:
    seen: set[str] = set()
    urls: list[str] = []
    for match in _URL_RE.finditer(text):
        raw = match.group(0).rstrip(".;,:'\"")
        normalized = normalize_url(raw)
        if normalized and normalized not in seen:
            seen.add(normalized)
            urls.append(raw if "://" in raw else normalized)
    return urls


def _infer_tags(dirname: str, content: str, urls: list[str]) -> list[str]:
    tags: set[str] = set()
    # Keywords from directory name
    for part in dirname.split("-"):
        if part not in _PROGRAM_MAP and part not in _SURFACE_FROM_DIR and len(part) > 2:
            tags.add(slugify(part))
    # Vuln-class mentions in content
    lower = content.lower()
    if "xss" in lower:
        tags.add("xss-reflected" if "reflected" in lower else "xss")
    if "ssrf" in lower:
        tags.add("ssrf")
    if "idor" in lower:
        tags.add("idor")
    if "csrf" in lower:
        tags.add("csrf")
    if "csp" in lower:
        tags.add("csp")
    if "jwt" in lower or "bearer" in lower:
        tags.add("jwt")
    if "oauth" in lower:
        tags.add("oauth")
    if "rate" in lower and ("limit" in lower or "throttl" in lower):
        tags.add("rate-limit")
    return sorted(tags)


def _run_migrate_workspace(args: argparse.Namespace) -> int:
    source_dir = Path(args.source_dir).expanduser().resolve()
    if not source_dir.exists():
        raise SystemExit(f"Source directory does not exist: {source_dir}")

    migrated = 0
    skipped = 0
    moved = 0

    for subdir in sorted(source_dir.iterdir()):
        if not subdir.is_dir():
            continue
        notes_file = subdir / "notes.md"
        if not notes_file.exists():
            continue

        dirname = subdir.name
        program = args.program or _parse_program(dirname)
        if not program:
            print(f"SKIP {dirname}: its name doesn't say which program it is; pass --program")
            skipped += 1
            continue

        print(f"\n{'[DRY RUN] ' if args.dry_run else ''}MIGRATE {dirname} → program={program}")

        content = notes_file.read_text(encoding="utf-8")
        urls = _extract_urls(content)
        print(f"  URLs: {len(urls)}")
        for u in urls[:5]:
            print(f"    {u}")
        if len(urls) > 5:
            print(f"    ... and {len(urls) - 5} more")

        if args.dry_run:
            migrated += 1
            continue

        surface = _infer_surface(dirname, content)
        print(f"  Surface: {surface}")

        primary_url = urls[0] if urls else ""
        tags = _infer_tags(dirname, content, urls)
        # Add extracted hostnames as tags for cross-referencing
        for url in urls:
            try:
                host = urlsplit(url).netloc.lower()
                if host and host not in tags:
                    tags.append(slugify(host))
            except Exception:
                pass

        store = MapStore(
            program, family=args.family, lane=args.lane, root=args.root
        )
        store.init()

        store.write(
            url=primary_url,
            surface=surface,
            body=content,
            tags=tags,
            agent="migration",
            run_id=dirname,
            title=dirname,
        )
        print(f"  Wrote to map store")
        migrated += 1

        if not args.no_move:
            layout = store._layout
            dest = layout.working_root / "scratch" / dirname
            if not dest.exists():
                shutil.move(str(subdir), str(dest))
                print(f"  Moved → {dest}")
                moved += 1
            else:
                print(f"  SKIP move: destination exists {dest}")

    print(f"\nDone: {migrated} migrated, {skipped} skipped, {moved} moved")
    return 0


def _run_cleanup_profiles(args: argparse.Namespace) -> int:
    store = MapStore(
        args.program, family=args.family, lane=args.lane, root=args.root
    )
    working = store._layout.working_root
    profiles_dir = working / "chromium-profiles"

    if not profiles_dir.exists():
        print(f"No chromium-profiles found at {profiles_dir}")
        return 0

    size = sum(
        f.stat().st_size for f in profiles_dir.rglob("*") if f.is_file()
    )
    size_mb = size / (1024 * 1024)

    if args.dry_run:
        print(f"[DRY RUN] Would delete {profiles_dir} ({size_mb:.0f} MB)")
        return 0

    shutil.rmtree(profiles_dir)
    print(f"Deleted {profiles_dir} ({size_mb:.0f} MB)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        return _run(args, parser)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    # Commands that don't need an upfront MapStore
    if args.command == "migrate-workspace":
        return _run_migrate_workspace(args)
    if args.command == "cleanup-profiles":
        return _run_cleanup_profiles(args)

    store = MapStore(
        args.program,
        family=args.family,
        lane=args.lane,
        root=args.root,
    )

    if args.command == "init":
        return _run_init(store)
    if args.command in ("query", "show", "unlocked", "chain-results", "behavior") and store.missing_note():
        print(f"NOTE: {store.missing_note()}", file=sys.stderr)
    if args.command == "behavior":
        return _run_behavior(store, args)
    elif args.command == "write":
        return _run_write(store, args)
    elif args.command == "query":
        return _run_query(store, args)
    elif args.command == "show":
        return _run_show(store, args)
    elif args.command == "unlocked":
        return _run_unlocked(store, args)
    elif args.command == "update-status":
        return _run_update_status(store, args)
    elif args.command == "tag":
        return _run_tag(store, args)
    elif args.command == "chain":
        return _run_chain(store, args)
    elif args.command == "chain-result":
        return _run_chain_result(store, args)
    elif args.command == "chain-results":
        return _run_chain_results(store, args)
    elif args.command == "rebuild-crossref":
        return _run_rebuild_crossref(store, args)
    elif args.command == "sync-url-ingest":
        return _run_sync_url_ingest(store, args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    run_cli(main)
