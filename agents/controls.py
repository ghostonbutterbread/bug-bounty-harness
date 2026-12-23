#!/usr/bin/env python3
"""Record a defense you hit (filter, WAF, CSP, sanitizer, access check) as one card, and see which are weak or untested.

A control is a filter, sanitizer, encoder, validator, allowlist, WAF rule, CSP,
or other enforcement point that stopped a test. Its card is a MapStore
Application Behavior with kind ``control``, so the existing behavior query,
observation links and ``behavior show`` all see it. This module adds what a
plain behavior body cannot: a structured classification, an append-only
behavior matrix (input -> outcome) and bypass-family log that many agents add
to without rewriting each other, a ranked queue of controls worth a dedicated
bypass campaign, and the bypass board: one table answering "what can we
bypass?" per row: what getting past it gets (with its proof state), how hard it
looks (shape, measured evidence, the cross-program prior), and what it still
needs. A computed gem gate (gem / candidate / knowledge) reads the card's shape
axes; payoff ranks first. Proven sinks that nothing feeds yet are listed too.

Ownership, so nothing is written twice:
- exact payloads and requests stay in Attempts; rows here carry the Attempt ID,
  and an Attempt that names a ``control_id`` and ``verdict`` is a sighting the
  card counts (many canaries against one control roll up onto one card);
- surface facts stay in MapStore observations, linked as evidence (``--observation``)
  or by ``map_store.py write --behavior <control-id>``;
- a bypass question worth a goal run is a Lead created with ``leads.py create --control``;
- portable, cross-program bypass knowledge for a library or vendor control is a
  ResearchMap card, referenced here by ``--research-card``;
- what getting past the control gives uses the gadget chain words
  (agents/gadget_chain.py), so the board can follow stored gadgets to a payout.

Logging a control is one call: ``add`` (or an Attempt's ``"control"`` field through
scripts/append_attempt.py) matches an existing card or files a stub with what is
known. Each card says what getting past it gets (``bypass``: immediate, chain or
unknown) and may be marked ``unsure``; a chain card names its next hop, and
``next_control`` links cards into a multi-hop chain the board shows in order.
``reconcile`` audits recorded bypass evidence against each card's status, shape
axes and next-hop links, and flags chains whose remaining hop is still only
prose.

The board's doctrine (columns, shape axes, gem gate, ranking, difficulty
rubric, technique memory, naming rule, severity estimate) lives in
skills/bypass/references/bypass-board.md.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import re
import sys
import uuid
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.attempts import iter_lane_attempts, redact_attempt_value  # noqa: E402
from agents.cli_parser import AgentParser, run_cli  # noqa: E402
from agents.gadget_chain import (  # noqa: E402
    PAYOUT_RANK, PAYOUT_WORDS, PRECONDITIONS, hosts_compatible, parse_gives, satisfies, term_host, term_word,
)
from agents.leads import OPEN_LEAD_STATUSES  # noqa: E402
from agents.map_store import (  # noqa: E402
    BEHAVIORS_DIR, CLOSE_TO_BUG_TAG, UNTRIED_LINE, MapStore, _atomic_write_text, iso_now, normalize_status,
    normalize_url, slugify,
)
from agents.vuln_classes import _class_key, class_labels  # noqa: E402

CONTROL_KIND = "control"
CONTROL_FILE = "control.json"
ROWS_FILE = "control_rows.jsonl"
LOCK_FILE = ".control.lock"

# `authorization` is for a check tested between owned accounts/objects (idor-live-policy);
# a 403 on a non-owned user's object is never a bypass target (live-testing boundary 2).
LAYERS = ("edge-waf", "route-matcher", "authorization", "input-validator", "sanitizer",
          "output-encoder", "csp", "browser", "framework", "model", "third-party", "unknown")
# `challenge` marks a CAPTCHA, bot or managed challenge in our testing's way: not a bypass target (captcha-policy).
# `exact-match` marks a whole-value comparison (an exact origin, a fixed host list compared whole).
MECHANISMS = ("allowlist", "blocklist", "strip", "encode", "canonicalize", "truncate", "challenge",
              "length-cap", "reject", "rewrite", "exact-match", "unknown")
ORIGINS = ("custom", "library", "vendor", "unknown")
VISIBILITIES = ("code", "black-box")
# Estimated severity of what getting past the control leads to. It replaced the
# older `impact` (high/medium/low): a card that still carries `impact` reads it
# as severity, and `--impact` remains an alias for `--severity`.
SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("open", "not-bypassed", "bypassed", "retired")
OUTCOMES = ("accepted", "rejected", "stripped", "encoded", "truncated", "transformed", "error")
FAMILY_STATES = ("open", "walked-negative", "walked-positive")
# First-glance bypass difficulty, easiest first, and how a campaign would attack it.
DIFFICULTIES = ("easy", "easy-medium", "medium", "hard", "very-hard", "not-by-payload")
APPROACHES = ("grind-payloads", "parser-differential", "seams", "go-around")
# `gives` takes chain words, or one of these when nothing (or nothing yet known) follows.
GIVES_NONE, GIVES_UNKNOWN = "none", "unknown"

# Shape axes (bypass-board.md, "Shape and the gem gate"). Each is optional and reads as unknown
# until set, so older cards need no migration. What decides is never stored: decides_by() reads it
# from mechanism, origin and layer, so the two cannot disagree.
DECIDES_BY = ("blocklist", "strip", "reject-on-match", "canonicalize", "allowlist", "exact-match", "encoder",
              "library-sanitizer", "unknown")
LIST_SHAPED = ("blocklist", "strip", "reject-on-match", "canonicalize")
# What `record --decides-by` adds to the mechanism list (library-sanitizer sets origin and layer instead).
DECIDES_BY_MECHANISMS = {"blocklist": ("blocklist",), "strip": ("blocklist", "strip"),
                         "reject-on-match": ("blocklist", "reject"), "canonicalize": ("canonicalize",),
                         "allowlist": ("allowlist",), "exact-match": ("exact-match",), "encoder": ("encode",),
                         "library-sanitizer": ()}
BEHIND = ("raw", "encoded", "sanitized", "transformed-after", "unknown")
REACH = ("hypothetical", "sink-proven", "reach-proven", "unknown")
REACH_RANK = {"unknown": -1, "hypothetical": 0, "sink-proven": 1, "reach-proven": 2}
DELIVERIES = ("cross-user-stored", "link", "self-only", "unknown")
FEEDBACKS = ("instant", "slow", "human-queue", "unknown")
COST_GATES = ("none", "paid-plan", "captcha", "human-action", "approval", "other")
# The 30-second triage verdict an Attempt carries with its control_id: one sighting of the control.
VERDICTS = ("encoded", "stripped", "rejected", "raw", "truncated", "transformed")
# What getting past the control gets you: `immediate` means the bypass is the bug; `chain` means it is one hop
# of a longer chain (name the next hop); `unknown` means not known yet.
BYPASS_KINDS = ("immediate", "chain", "unknown")
# How long a chain the board walks before it stops (a cycle guard; real chains run 2-6 hops).
MAX_CHAIN_HOPS = 12
# Words too common to say two controls are the same one (used only for "maybe the same control" hints).
SIMILAR_FILLER = frozenset({"and", "the", "with", "when", "has", "have", "from", "into", "for", "not", "any",
                            "all", "its", "our", "you", "your", "are", "was", "but", "only", "this", "that", "than",
                            "then", "who", "what", "via", "per", "e2e", "test", "page", "field", "value", "request"})

# Fields `record` may set; the value of each is a plain string or a list of strings.
SCALAR_FIELDS = ("layer", "origin", "library", "visibility", "code_ref", "consumer",
                 "payoff", "severity", "research_card", "status", "vuln_class", "description",
                 "stops", "gives_reason", "victim_action", "difficulty", "approach", "difficulty_note",
                 "behind", "reach", "reach_evidence", "sink", "delivery", "feedback",
                 "bypass", "next_hop", "next_control", "raw_control")
LIST_FIELDS = ("mechanisms", "gives", "gates")
CLOSED_STATUSES = ("bypassed", "retired")

# An unestimated severity ranks after medium and before a known low, as `impact` did.
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "": 3, "low": 4}
VISIBILITY_RANK = {"code": 0, "black-box": 1, "": 2}
ORIGIN_RANK = {"custom": 0, "library": 1, "unknown": 2, "": 2, "vendor": 3}
STATUS_RANK = {"open": 0, "not-bypassed": 1}
DIFFICULTY_RANK = {name: index for index, name in enumerate(DIFFICULTIES)}

DIFFICULTY_LABEL = {"easy": "Easy", "easy-medium": "Easy-medium", "medium": "Medium", "hard": "Hard",
                    "very-hard": "Very hard by payload", "not-by-payload": "Not by payload"}
APPROACH_LABEL = {"grind-payloads": "grind payloads", "parser-differential": "parser differentials",
                  "seams": "push on the seams", "go-around": "go around it"}

# Gadgets whose chain still counts; failed, defended, stale and archived ones do not.
LIVE_GADGET_STATUSES = ("active", "candidate", "needs_recheck")
# The severity a payout implies when a row carries no estimate of its own (bypass-board.md): ranking only.
PAYOUT_SEVERITY = {"rce": "critical", "ato": "high", "token-theft": "high", "2fa-control": "high",
                   "cross-account-write": "high", "privilege": "high", "cross-account-read": "medium",
                   "internal-read": "medium", "file-write": "medium", "file-read": "medium", "data-leak": "medium",
                   "payment": "medium"}
# Chain words and classes a victim must receive; anything else the attacker sends, so delivery does not apply.
CLIENT_SIDE_WORDS = frozenset({"xss", "html-injection", "csp-bypass", "redirect", "csrf", "victim-session",
                               "token-theft", "cookie-write", "prototype-pollution", "host-control"})
CLIENT_SIDE_CLASSES = frozenset({"xss", "csrf"})
# Plain words for the Gets column; other chain words print with spaces for dashes.
PLAIN_WORDS = {"rce": "RCE", "ato": "ATO", "2fa-control": "2FA control", "xss": "XSS", "html-injection":
               "HTML injection", "csp-bypass": "CSP bypass", "csrf": "CSRF", "ssrf": "SSRF"}
# A description that names one of these as the control reads as a challenge even without the flag.
# Only the description is read: `stops` may name a challenge as a WAF rule's action, and
# "CAPTCHA-protected form" names a place, not the control.
CHALLENGE_TEXT = re.compile(r"\b(?:h|re)?captcha\b(?!-)|\bturnstile\b|\bbot (?:check|challenge)\b"
                            r"|\b(?:managed|js|javascript) challenge\b(?!-)", re.I)

# A control description made only of these words names a kind, not the control
# ("custom allowlist", "URL filter"); the board needs what it actually is.
GENERIC_WORDS = frozenset({
    *LAYERS, *MECHANISMS, *ORIGINS, "edge", "waf", "route", "matcher", "input", "output", "validator",
    "validation", "sanitizer", "sanitiser", "sanitization", "sanitisation", "encoder", "encoding", "escape",
    "escaping", "escaper", "filter", "filtering", "check", "rule", "rules", "control", "defense", "defence",
    "url", "host", "param", "parameter", "allow", "deny", "block", "list", "whitelist", "blacklist", "denylist",
    "safelist", "string", "regex", "html", "length", "limit", "cap", "a", "an", "the", "on", "of", "for", "some",
    "app", "server", "client", "side", "own", "hand", "written", "handwritten", "tbd", "todo", "na", "none",
    "unknown", "misc", "generic", "e.g", "eg", "etc", "xss", "sqli", "sql", "ssrf", "csrf", "lfi", "rce", "ssti",
    "xxe", "injection", "attack", "payload", "stored", "reflected", "dom", "blind", "idor", "bola", "traversal", "path",
})
# `waf` is a class in agents/class-skills.json but names the control, not what it guards.
CONTROL_NAMED_CLASSES = frozenset({"waf"})


def _choice(value: str | None, allowed: tuple[str, ...], field: str) -> str | None:
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized not in allowed:
        raise ValueError(f"invalid {field}: {value!r}; use one of {', '.join(allowed)}")
    return normalized


def _one_line(value: str | None, field: str, *, required: bool = False) -> str | None:
    if value is None:
        if required:
            raise ValueError(f"{field} is required")
        return None
    if "\n" in value or "\r" in value:
        raise ValueError(f"{field} must be one line")
    if required and not value.strip():
        raise ValueError(f"{field} must not be empty")
    return value.strip()


def _raw_control(value: str | None) -> str | None:
    """Validate an exact observed control value without altering a single byte."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("--raw-control must be a string")
    if not value.strip():
        raise ValueError("--raw-control must not be empty")
    return value


def _behavior_body(text: str) -> str:
    """The free-text body of a behavior file, without MapStore's generated header."""
    _, marker, rest = text.partition("\nUpdated: ")
    return rest.partition("\n")[2].strip() if marker else text.strip()


def class_label(value: str) -> str:
    """A validated class label: a class name or alias from agents/class-skills.json, normalized."""
    key = _class_key(value)
    if key not in class_labels():
        raise ValueError(f"unknown class {value!r}; use a class or alias from agents/class-skills.json: "
                         + ", ".join(sorted(set(class_labels().values()) - CONTROL_NAMED_CLASSES))
                         + "; leave it unset when none fits")
    if class_labels()[key] in CONTROL_NAMED_CLASSES:
        raise ValueError(f"{value!r} names the control; use the class of the vulnerability it guards, e.g. xss")
    return key


def control_url(url: str) -> str:
    """Where a control acted: scheme, host and path, plus a hash route (``#/settings``) without its query.

    The query and any other fragment are dropped: the card needs the place, and test requests carry
    tokens there.
    """
    parts = urlsplit(url)
    route = parts.fragment.split("?", 1)[0] if parts.fragment.startswith(("/", "!/")) else ""
    return f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}{parts.path or '/'}" + (f"#{route}" if route else "")


def _check_description(text: str) -> str:
    words = {word.strip(".") for word in re.split(r"[^\w.]+|_", text.lower())} - {""}
    if not any(len(word) > 1 and word not in GENERIC_WORDS and not re.fullmatch(r"v?\d+(?:\.[\dx]+)*", word)
               for word in words):
        raise ValueError(f"--description {text!r} names a kind of control, not the control: say what it actually"
                         " is and where, e.g. 'DOMPurify 3.x on comment bodies' or 'hand-written sanitizer for"
                         " the widget title'")
    return text


def parse_control_gives(text: str) -> list[str]:
    """``none``, ``unknown``, or chain words joined with ``+`` (agents/gadget_chain.py)."""
    word = str(text or "").strip().lower()
    if word in (GIVES_NONE, GIVES_UNKNOWN):
        return [word]
    try:
        return parse_gives(text)
    except ValueError as exc:
        raise ValueError(f"--gives: {exc}; or 'none' with --gives-reason, or 'unknown'") from None


def decides_by(record: dict) -> tuple[str, str]:
    """What decides which input gets through, and the fields it was read from.

    Read from mechanism, origin and layer; the first rule that matches wins
    (bypass-board.md, *Shape and the gem gate*). An allowlist decides before a
    blocklist on the same card; an explicit blocklist outranks the library
    sanitizer default, but a strip alone on a library sanitizer does not.
    """
    mechanisms = set(record.get("mechanisms") or [])
    layer, origin = record.get("layer") or "", record.get("origin") or ""
    library_sanitizer = origin == "library" and layer == "sanitizer"
    encodes = "encode" in mechanisms or layer == "output-encoder"
    # A hand-written encoder beside a list is partial, as the rubric treats it: the list decides.
    if encodes and not (origin == "custom" and mechanisms & {"blocklist", "strip", "canonicalize"}):
        return "encoder", "mechanism encode" if "encode" in mechanisms else "layer output-encoder"
    if "exact-match" in mechanisms:
        return "exact-match", "mechanism exact-match"
    if "allowlist" in mechanisms:
        return (("library-sanitizer", "origin library, layer sanitizer") if library_sanitizer
                else ("allowlist", "mechanism allowlist"))
    if "blocklist" in mechanisms:
        for action, value in (("reject", "reject-on-match"), ("strip", "strip")):
            if action in mechanisms:
                return value, f"mechanism blocklist + {action}"
        return "blocklist", "mechanism blocklist"
    if library_sanitizer:
        return "library-sanitizer", "origin library, layer sanitizer"
    for mechanism in ("strip", "canonicalize"):
        if mechanism in mechanisms:
            return mechanism, f"mechanism {mechanism}"
    return "unknown", "no deciding mechanism recorded"


def _with_decides_by(values: dict, existing: dict, wanted: str | None) -> dict:
    """Apply ``record --decides-by``: add its mechanisms (or origin and layer) and check it now decides."""
    if not wanted:
        return values
    wanted = _choice(wanted, DECIDES_BY[:-1], "decides-by")
    if decides_by({**existing, **values})[0] == wanted:
        return values  # already what decides: nothing to add, so no revision either
    values = dict(values)
    before = list(values.get("mechanisms", existing.get("mechanisms") or []))
    mechanisms = list(dict.fromkeys([*before, *DECIDES_BY_MECHANISMS[wanted]]))
    if mechanisms != list(existing.get("mechanisms") or []):
        values["mechanisms"] = mechanisms
    if wanted == "library-sanitizer":
        for key, want in (("origin", "library"), ("layer", "sanitizer")):
            have = values.get(key) or existing.get(key) or ""
            if have not in ("", "unknown", want):
                raise ValueError(f"--decides-by library-sanitizer reads from --origin library --layer sanitizer;"
                                 f" this card's {key} is {have}")
            if have != want:
                values[key] = want
    got, source = decides_by({**existing, **values})
    if got != wanted:
        raise ValueError(f"--decides-by {wanted}: the card would still read {got} ({source}), which decides"
                         " first; replace the list with --mechanism to say what decides")
    return values


def rubric(record: dict) -> tuple[str, str, str] | None:
    """First-glance (difficulty, approach, why) from the kind of control, or None.

    The first rule that matches wins, in this order; the rules and their reasoning
    are in skills/bypass/references/bypass-board.md.
    """
    mechanisms = set(record.get("mechanisms") or [])
    origin, layer = record.get("origin") or "", record.get("layer") or ""
    if is_challenge(record):
        return None  # not a bypass target, so no difficulty
    if origin != "custom" and ("encode" in mechanisms or layer == "output-encoder"):
        return "not-by-payload", "go-around", "correct encoder"
    if "exact-match" in mechanisms:
        return "not-by-payload", "go-around", "exact match"
    if layer == "edge-waf" or origin == "vendor":
        return "easy-medium", "grind-payloads", "vendor edge rule; check the origin also defends"
    if origin == "library":
        return "very-hard", "seams", "maintained library"
    if mechanisms & {"blocklist", "strip"}:
        return "easy-medium", "grind-payloads", "blocklist"
    if origin == "custom":
        return "medium", "parser-differential", "custom allowlist or validator"
    return None


def reads_as_challenge(record: dict) -> bool:
    """The description names a CAPTCHA or bot challenge but the card lacks the `challenge` flag."""
    return ("challenge" not in (record.get("mechanisms") or [])
            and bool(CHALLENGE_TEXT.search(str(record.get("description") or ""))))


def is_challenge(record: dict) -> bool:
    """A CAPTCHA, bot or managed challenge: flagged by mechanism, or its description names one.

    The board treats both alike, so a challenge is never ranked as a campaign target; reword a
    description that only mentions one in passing.
    """
    return "challenge" in (record.get("mechanisms") or []) or reads_as_challenge(record)


def _rubric_overrides(record: dict) -> tuple[tuple[str, str, str] | None, dict[str, str]]:
    """The rubric default and the card's difficulty/approach values that differ from it."""
    default = rubric(record)
    return default, {key: record[key] for index, key in enumerate(("difficulty", "approach"))
                     if record.get(key) and not (default and record[key] == default[index])}


def _migrate(record: dict) -> dict:
    """Read an older card in the current shape: `impact` became `severity`."""
    if "impact" in record:
        impact = record.pop("impact")
        if impact and not record.get("severity"):
            record["severity"] = impact
    return record


def _cell(value: object) -> str:
    text = str(value or "").replace("\\", "\\\\").replace("|", "\\|")
    return " ".join(text.splitlines())


def read_card(directory: Path) -> dict:
    """A control card's record from its behavior directory, in the current shape; {} when absent."""
    path = directory / CONTROL_FILE
    if not path.exists():
        return {}
    try:
        return _migrate(json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} isn't valid JSON ({exc}); repair or restore that card, then run this again") from exc


def read_rows(directory: Path) -> list[dict]:
    """A card's append-only rows; a torn line from a synced copy must not hide every other row."""
    path = directory / ROWS_FILE
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict) and row.get("id"):
            rows.append(row)
    return rows


def current_families(rows: Iterable[dict]) -> dict[str, dict]:
    """Current state of each family: the latest row for that family name wins.

    A parser mismatch recorded on an earlier row of the family stays with it.
    """
    current: dict[str, dict] = {}
    for row in rows:
        if row.get("type") != "family" or not isinstance(row.get("family"), str) or not row.get("state"):
            continue  # a damaged row must not hide the rest
        key = " ".join(row["family"].lower().split())
        previous = current.get(key)
        if previous and previous.get("mismatch") and not row.get("mismatch"):
            row = {**row, "mismatch": previous["mismatch"]}
        current[key] = row
    return current


class ControlStore:
    """Read and write control records inside one program's MapStore."""

    def __init__(self, store: MapStore) -> None:
        self.store = store

    # -- paths -----------------------------------------------------------------

    def _dir(self, control_id: str) -> Path:
        return self.store.maps_root / BEHAVIORS_DIR / control_id

    @contextmanager
    def _locked(self, control_id: str):
        directory = self._dir(control_id)
        directory.mkdir(parents=True, exist_ok=True)
        with (directory / LOCK_FILE).open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _read_record(self, control_id: str) -> dict:
        return read_card(self._dir(control_id))

    def _read_rows(self, control_id: str) -> list[dict]:
        return read_rows(self._dir(control_id))

    def _append_row(self, control_id: str, row: dict) -> dict:
        row = {"id": uuid.uuid4().hex[:10], "timestamp": iso_now(), **row}
        with (self._dir(control_id) / ROWS_FILE).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        return row

    @contextmanager
    def _rows_rollback(self, control_id: str):
        """Undo rows appended in this block if publishing the card then fails."""
        path = self._dir(control_id) / ROWS_FILE
        size = path.stat().st_size if path.exists() else 0
        try:
            yield
        except Exception:
            if path.exists():
                with path.open("r+b") as handle:
                    handle.truncate(size)
            raise

    def _check_evidence(self, paths: list[str]) -> None:
        """Fail before any write when evidence is unknown or carries no URL."""
        index = {str(entry.get("path")): entry for entry in self.store.query(include_archived=True)}
        missing = [path for path in paths if path not in index]
        if missing:
            raise ValueError("unknown MapStore observation path(s): " + ", ".join(missing))
        if paths and not any(index[path].get("url") for path in paths):
            raise ValueError("a control needs at least one evidencing observation with a concrete URL;"
                             " app-wide observations can be added alongside one")

    def _check_sink(self, path: str) -> None:
        """--sink names a stored gadget: the consumer behind the control, proven on its own."""
        entry = next((item for item in self.store.query(include_archived=True) if str(item.get("path")) == path), None)
        if entry is None:
            raise ValueError(f"--sink: unknown MapStore observation path {path}")
        if "gadget" not in {slugify(str(tag)) for tag in entry.get("tags", [])}:
            raise ValueError(f"--sink {path} is not a gadget; name the stored gadget this control guards, or leave it"
                             " unset and record --reach instead")

    def _behavior_entry(self, control_id: str) -> dict:
        return next((entry for entry in self.store.query_behaviors() if entry.get("id") == control_id), {})

    def require(self, control_id: str) -> dict:
        key = slugify(control_id)
        record = self._read_record(key)
        if not record:
            raise ValueError(f"unknown control: {control_id}; log it with `controls.py add`")
        return record

    def _check_next_control(self, control_id: str, next_control: str) -> str:
        """The next hop is another card in this lane, and following the links never comes back here."""
        key = slugify(next_control, fallback="")
        if not key or not self._read_record(key):
            raise ValueError(f"--next-control {next_control!r} names no control card in this lane; log the next hop"
                             " with `controls.py add` first, or describe it with --next")
        seen, current = {control_id}, key
        for _ in range(MAX_CHAIN_HOPS):
            if current in seen:
                raise ValueError(f"--next-control {key} would make the chain loop back to {current}")
            seen.add(current)
            current = self._read_record(current).get("next_control") or ""
            if not current:
                return key
        raise ValueError(f"--next-control {key} makes a chain longer than {MAX_CHAIN_HOPS} hops")

    def similar(self, *, name: str, url: str, stops: str = "", limit: int = 3) -> list[dict]:
        """Cards on the same host sharing at least two distinctive words with this one: maybe the same control.

        Only shown, never joined automatically: shared words across a whole program's cards are
        too weak a signal, and a sighting on the wrong card is worse than a duplicate. Filler words
        and the host's own labels do not count.
        """
        host = (urlsplit(url).hostname or "").lower()
        ignore = {*SIMILAR_FILLER, *host.split(".")}
        mine = _words(f"{name} {stops}") - ignore
        found = []
        for item in self.match(url=url, text=" ".join(sorted(mine)) or name):
            record = self._read_record(item["id"])
            shared = sorted(mine & _words(" ".join(str(record.get(key) or "") for key in (
                "name", "description", "stops", "summary", "library"))))
            if "same host" in item["reasons"] and len(shared) >= 2:
                found.append({"id": item["id"], "shared": shared})
        return found[:limit]

    def check_add(self, *, url: str, stops: str, bypass: str = "unknown", name: str | None = None,
                  next_hop: str | None = None, next_control: str | None = None, layer: str | None = None,
                  vuln_class: str | None = None, gives: str | None = None,
                  raw_control: str | None = None) -> dict:
        """Validate and normalize what `add` would log, writing nothing.

        The URL keeps only scheme, host and path (the card needs where the control acted, not the
        query), and the URL and ``stops`` go through the Attempt redactor, so a token in a test
        request never reaches a card or MapStore.
        """
        url = (url or "").strip()
        parts = urlsplit(url) if "//" in url else None
        if not parts or not parts.hostname:
            raise ValueError(f"--url {url!r} needs to be a full URL with a host, e.g. https://app.example.com/search")
        where = redact_attempt_value(control_url(url), key="target")
        stops = redact_attempt_value(_one_line(stops, "--stops", required=True).strip(), key="stop_reason")
        bypass = _choice(bypass or "unknown", BYPASS_KINDS, "bypass")
        layer = _choice(layer, LAYERS, "layer") if layer else None
        label = class_label(vuln_class) if vuln_class else ""
        gives_terms = parse_control_gives(gives) if gives else []
        if gives_terms == [GIVES_NONE]:
            raise ValueError("--gives none needs its evidence: use controls.py record --gives none --gives-reason")
        next_hop = (_one_line(next_hop, "--next") or "").strip()
        next_control = slugify(_one_line(next_control, "--next-control") or "", fallback="")
        name = (_one_line(name, "--name") or "").strip() or f"{parts.hostname} {stops}"[:80]
        key = slugify(name, fallback="")
        if not key:
            raise ValueError("--name needs at least one letter or digit")
        existing = self._read_record(key)
        if not existing:
            if next_control:
                self._check_next_control(key, next_control)
            if self._behavior_entry(key):
                raise ValueError(f"{name!r} is the name of an existing application behavior that is not a control"
                                 " card; pick another name, or adopt it with `controls.py record --adopt`")
        elif next_control and not existing.get("next_control"):
            self._check_next_control(key, next_control)
        return {"url": where, "stops": stops, "bypass": bypass, "layer": layer or "", "vuln_class": label,
                "gives": gives_terms, "next_hop": next_hop, "next_control": next_control,
                "raw_control": _raw_control(raw_control), "name": name, "id": key}

    def add(self, *, url: str, stops: str, bypass: str = "unknown", name: str | None = None,
            next_hop: str | None = None, next_control: str | None = None, unsure: bool = False,
            layer: str | None = None, vuln_class: str | None = None, gives: str | None = None,
            raw_control: str | None = None,
            agent: str, run_id: str | None = None, model_id: str | None = None) -> dict:
        """Log a control in one call: join its card, or file a stub card with what is known.

        The same name (or a card ID) is the same card. A stub needs only where it acted (``url``),
        what it stopped and what getting past it gets (``bypass``); this writes the evidencing
        MapStore observation itself and leaves every other field ``unknown`` for ``record`` to fill
        later. Joining fills only empty or ``unknown`` fields; a different stored value is left
        alone and reported. Joining also writes an observation, so the card gains the new URL, stops
        and run; a run that already logged this card at this URL adds none. A new card lists cards on
        the same host that may be the same control. Everything is validated before anything is written.
        """
        want = self.check_add(url=url, stops=stops, bypass=bypass, name=name, next_hop=next_hop,
                              next_control=next_control, layer=layer, vuln_class=vuln_class, gives=gives,
                              raw_control=raw_control)
        key = want["id"]
        card = self._read_record(key)
        if card and self._logged_here(card, want["url"], run_id):
            return self._join(key, want, unsure=unsure, extra_paths=[], agent=agent, run_id=run_id,
                              model_id=model_id)
        similar = [] if card else self.similar(name=want["name"], url=want["url"], stops=want["stops"])
        body = "\n".join([f"A control stopped a test here: {want['stops']}.",
                          f"Getting past it: {want['bypass']}"
                          + (f"; next hop: {want['next_hop']}" if want["next_hop"] else "") + ".",
                          *(["Unsure whether this is a security control."] if unsure else []),
                          f"Logged with controls.py add; the card is `{key}`."]) + "\n"
        surface = class_labels()[want["vuln_class"]] if want["vuln_class"] else "controls"
        # A timestamped title: two agents logging the same control at once must not supersede each other.
        observation = self.store.write(url=want["url"], surface=surface, body=body,
                                       title=f"Control: {want['name']} ({iso_now()} {uuid.uuid4().hex[:6]})",
                                       tags=["control-log", *([want["vuln_class"]] if want["vuln_class"] else [])],
                                       agent=agent, run_id=run_id, model_id=model_id)
        relative = observation.relative_to(self.store.maps_root).as_posix()
        fields = {"layer": want["layer"] or "unknown", "consumer": "unknown", "payoff": "unknown",
                  "stops": want["stops"], "bypass": want["bypass"], "next_hop": want["next_hop"] or None,
                  "next_control": want["next_control"] or None, "vuln_class": want["vuln_class"] or None,
                  "gives": " + ".join(want["gives"]) or None, "unsure": True if unsure else None}
        if want.get("raw_control") is not None:
            fields["raw_control"] = want["raw_control"]
        def join() -> dict:
            return self._join(key, want, unsure=unsure, extra_paths=[relative], agent=agent, run_id=run_id,
                              model_id=model_id)

        try:
            if self._read_record(key):  # filed before, or by another agent meanwhile: join it with this evidence
                return join()
            try:
                path = self.record(name=want["name"], observation_paths=[relative], anchors=None, fields=fields,
                                   mechanisms=None, summary=None, reason=None, agent=agent, run_id=run_id,
                                   model_id=model_id)
            except ValueError:
                if not self._read_record(key):
                    raise
                return join()  # lost the race inside record(): join instead
        except Exception:
            self.store.update_status(path=relative, status="archived", agent=agent,
                                     reason="controls.py add could not file or join the card this observation was for")
            raise
        return {"id": key, "filed": True, "reasons": [], "filled": [], "kept": {}, "path": path,
                "similar": similar, "status": "open"}

    def _logged_here(self, card: dict, url: str, run_id: str | None) -> bool:
        """Whether this run already has an observation at this URL behind the card."""
        cited, url = set(card.get("observation_paths", [])), normalize_url(url)
        return any(entry.get("path") in cited and entry.get("url") == url
                   for entry in self.store.query(run_id=run_id or "", include_archived=True))

    def _join(self, key: str, want: dict, *, unsure: bool, extra_paths: list[str], agent: str,
              run_id: str | None, model_id: str | None) -> dict:
        """Fill the card's empty or unknown fields from ``want``; report values it already had."""
        record = self.require(key)
        filled, kept = {}, {}
        for field in ("bypass", "next_hop", "next_control", "layer", "vuln_class", "raw_control"):
            value = want[field]
            if not value or (field == "bypass" and value == "unknown"):
                continue
            have = record.get(field) or ""
            if have in ("", "unknown"):
                filled[field] = value
            elif have != value:
                kept[field] = have
        have_gives = [term for term in record.get("gives") or [] if term != GIVES_UNKNOWN]
        if want["gives"]:
            if not have_gives:
                filled["gives"] = " + ".join(want["gives"])
            elif set(have_gives) != set(want["gives"]):
                kept["gives"] = " + ".join(have_gives)
        if unsure and record.get("unsure") is None:
            filled["unsure"] = True
        path = None
        if filled or extra_paths:
            path = self.record(name=record.get("name", key), observation_paths=extra_paths, anchors=None,
                               fields=filled, mechanisms=None, summary=None, reason=None, agent=agent,
                               run_id=run_id, model_id=model_id)
        return {"id": key, "filed": False, "reasons": ["same name"], "filled": sorted(filled), "kept": kept,
                "path": path, "similar": [], "status": record.get("status", "open"), "logged": bool(extra_paths)}

    def chains(self) -> list[dict]:
        """Every multi-hop chain the cards' ``next_control`` links make, head first.

        Each chain lists its hops in order with their status, the open end (the last hop's
        ``next_hop`` text, if any), how many hops are already past, and the first hop not past
        yet: the next piece of work.
        """
        records = {entry["id"]: self._read_record(entry["id"]) for entry in self.store.query_behaviors(kind=CONTROL_KIND)}
        records = {key: record for key, record in records.items() if record}
        pointed = {record.get("next_control") for record in records.values() if record.get("next_control")}
        result = []
        for key in sorted(records):
            record = records[key]
            if key in pointed or not record.get("next_control"):
                continue
            hops, seen, current = [], set(), key
            dangling_next = ""
            while current and current in records and current not in seen and len(hops) < MAX_CHAIN_HOPS:
                seen.add(current)
                card = records[current]
                hops.append({"id": current, "name": card.get("name", current), "status": card.get("status", "open"),
                             "bypass": card.get("bypass") or "unknown", "next_hop": card.get("next_hop", "")})
                following = card.get("next_control") or ""
                if following and following not in records:
                    dangling_next = following
                    current = ""
                    break
                current = following
            truncated = bool(current and current in records and current not in seen
                             and len(hops) >= MAX_CHAIN_HOPS)
            past = [hop for hop in hops if hop["status"] == "bypassed"]
            work = next((hop for hop in hops if hop["status"] not in CLOSED_STATUSES), None)
            result.append({"hops": hops, "open_end": hops[-1]["next_hop"], "past": len(past),
                           "next": work["id"] if work else "", "dangling_next": dangling_next,
                           "truncated": truncated})
        listed = {hop["id"] for chain in result for hop in chain["hops"]}
        for key in sorted(records):  # cards in a loop (only a race can make one) have no head; show them anyway
            if key in listed or not records[key].get("next_control"):
                continue
            hops, current = [], key
            while current and current in records and current not in listed and len(hops) < MAX_CHAIN_HOPS:
                listed.add(current)
                card = records[current]
                hops.append({"id": current, "name": card.get("name", current), "status": card.get("status", "open"),
                             "bypass": card.get("bypass") or "unknown", "next_hop": card.get("next_hop", "")})
                current = card.get("next_control") or ""
            result.append({"hops": hops, "open_end": "loops back", "past": sum(h["status"] == "bypassed" for h in hops),
                           "next": next((h["id"] for h in hops if h["status"] not in CLOSED_STATUSES), ""),
                           "dangling_next": "", "truncated": len(hops) >= MAX_CHAIN_HOPS and bool(current)})
        return result

    def chain_note(self, control_id: str) -> str:
        """What a chain card says to do next, once it is bypassed: the next hop, or the open end."""
        record = self.require(control_id)
        if record.get("bypass") != "chain" or record.get("status") != "bypassed":
            return ""
        if record.get("next_control"):
            following = self._read_record(record["next_control"])
            return (f"chain continues: next hop is card {record['next_control']} ({following.get('status', 'open')})"
                    f" - work it next: bbh agents/controls.py show --program {self.store.layout.program}"
                    f" --id {record['next_control']}")
        if record.get("next_hop"):
            return (f"chain continues: next hop needs {record['next_hop']}. When you find that hop, log it with"
                    " `controls.py add` and link it with `controls.py record --next-control <its id>`; record what"
                    " got through here as a gadget (map_store.py write --tags gadget,residual --needs ... --gives ...)")
        return ("chain continues, but this card names no next hop: say what the next hop needs with"
                " `controls.py record --next \"...\"`, or link the next card with --next-control")

    # -- writes ----------------------------------------------------------------

    def record(self, *, name: str, observation_paths: list[str], anchors: list[str] | None,
               fields: dict, mechanisms: list[str] | None, summary: str | None,
               reason: str | None, agent: str, run_id: str | None,
               model_id: str | None = None, adopt: bool = False) -> Path:
        """Create a control, or update its classification in place.

        Changing a field that already has a value needs a reason; the old and new
        values are kept as a revision row, so the card shows its own history instead
        of a stack of appended retractions.
        """
        control_id = slugify(name, fallback="")
        if not control_id:
            raise ValueError("control name is required")
        fields = dict(fields)
        impact = fields.pop("impact", None)  # the old name for severity
        if impact is not None:
            if fields.get("severity") not in (None, impact):
                raise ValueError("--impact is the old name for --severity; pass only --severity")
            fields["severity"] = impact
        gives = fields.pop("gives", None)
        gates = fields.pop("gates", None)
        wanted_decides = fields.pop("decides_by", None)
        unsure = fields.pop("unsure", None)
        raw_control = fields.pop("raw_control", None)
        unknown_fields = set(fields) - set(SCALAR_FIELDS)
        fields = {key: _one_line(value, key) if isinstance(value, str) else value for key, value in fields.items()}
        if unknown_fields:
            raise ValueError("unknown control field(s): " + ", ".join(sorted(unknown_fields)))
        values = {key: value for key, value in fields.items() if value is not None}
        for key, allowed in (("layer", LAYERS), ("origin", ORIGINS), ("visibility", VISIBILITIES),
                             ("severity", SEVERITIES), ("status", STATUSES), ("difficulty", DIFFICULTIES),
                             ("approach", APPROACHES), ("behind", BEHIND), ("reach", REACH),
                             ("delivery", DELIVERIES), ("feedback", FEEDBACKS), ("bypass", BYPASS_KINDS)):
            if key in values:
                values[key] = _choice(values[key], allowed, key)
        if raw_control is not None:
            values["raw_control"] = _raw_control(raw_control)
        if unsure is not None:
            values["unsure"] = bool(unsure)
        if values.get("next_control"):  # an empty --next-control clears the link
            values["next_control"] = self._check_next_control(control_id, values["next_control"])
        if gates is not None:
            values["gates"] = list(dict.fromkeys(_choice(gate, COST_GATES, "gate") for gate in gates))
            if "none" in values["gates"] and len(values["gates"]) > 1:
                raise ValueError("--gate none means nothing gates the test; do not combine it with other gates")
        if values.get("sink"):  # an empty --sink clears it
            self._check_sink(values["sink"])
        if "vuln_class" in values:
            values["vuln_class"] = class_label(values["vuln_class"])
        if "description" in values:
            _check_description(values["description"])
        if gives is not None:
            values["gives"] = parse_control_gives(gives)
        if mechanisms is not None:
            values["mechanisms"] = list(dict.fromkeys(_choice(m, MECHANISMS, "mechanism") for m in mechanisms))
        reason = _one_line(reason, "--reason")
        requested_paths = [path.strip() for path in observation_paths if path.strip()]
        plain = self._behavior_entry(control_id)
        if plain and CONTROL_KIND in plain.get("kinds", []):
            plain = {}
        if plain and not self._read_record(control_id) and not adopt:
            raise ValueError(f"{control_id} is an existing application behavior ({', '.join(plain.get('kinds', []))});"
                             " pass --adopt to turn it into a control card, or choose another name")
        base_values = values

        def prepare(existing: dict) -> tuple[list[str], dict]:
            """Validate before anything is written; returns the full evidence list and the values to write."""
            values = _with_decides_by(base_values, existing, wanted_decides)
            adopted = plain.get("observation_paths", []) if plain and not existing else []
            paths = list(dict.fromkeys([*existing.get("observation_paths", []), *adopted, *requested_paths]))
            if not existing:
                missing = [flag for flag, key in (("--layer", "layer"), ("--consumer", "consumer"),
                                                  ("--payoff", "payoff")) if not values.get(key)]
                if missing or not paths:
                    raise ValueError("a new control needs " + ", ".join(missing + ([] if paths else ["--observation"]))
                                     + " (use 'unknown' for a consumer or payoff not yet known)")
            merged = {**existing, **values}
            if merged.get("gives") == [GIVES_NONE] and not merged.get("gives_reason"):
                raise ValueError("--gives none needs --gives-reason: the evidence that getting past it buys nothing")
            if (REACH_RANK.get(merged.get("reach") or "unknown", -1) >= REACH_RANK["sink-proven"]
                    and not merged.get("reach_evidence")):
                raise ValueError(f"--reach {merged['reach']} needs --reach-evidence: the Attempt ID or MapStore path"
                                 " that proves it (a proof state needs its proof)")
            default, overrides = _rubric_overrides(merged)
            noted = values.get("difficulty_note") or (merged.get("difficulty_note")
                                                      and default and merged.get("overrides_rule") == default[2])
            if default and overrides and not noted:
                raise ValueError(f"the rubric says {default[0]} by {default[1]} ({default[2]}) and the card would say "
                                 + " by ".join(overrides.values()) + "; pass --difficulty-note with the evidence"
                                 " (an old version, what was already thrown), or follow the rubric with --difficulty"
                                 f" {default[0]} --approach {default[1]}")
            self._check_evidence(paths)
            return paths, values

        prepare(self._read_record(control_id))  # fail before the lock creates anything
        with self._locked(control_id):
            existing = self._read_record(control_id)
            all_paths, values = prepare(existing)
            if plain and not existing:
                anchors = [*(plain.get("anchors") or []), *(anchors or [])]
                values.setdefault("adopted_tags", plain.get("tags", []))
                if summary is None and plain.get("summary"):
                    summary = plain["summary"]
                values.setdefault("background", "Adopted from behavior kinds "
                                  + ", ".join(plain.get("kinds", [])) + ".\n" + _behavior_body(
                                      (self.store.maps_root / plain["path"]).read_text(encoding="utf-8")))
            changes = {key: (existing[key], value) for key, value in values.items()
                       if key not in ("background", "adopted_tags")
                       and existing.get(key) not in (None, "", [], value, GIVES_UNKNOWN, [GIVES_UNKNOWN])}
            if changes and not reason:
                raise ValueError("changing " + ", ".join(sorted(changes))
                                 + " on an existing control needs --reason")
            record = {"id": control_id, "name": name.strip(), "status": "open", **existing, **values}
            record["observation_paths"] = all_paths
            default, overrides = _rubric_overrides(record)
            for key in ("difficulty", "approach"):
                if key not in overrides:
                    record.pop(key, None)  # equal to the rubric: follow it if the control's kind changes later
            if default and overrides:
                record["overrides_rule"] = default[2]  # the note answers this rule; a kind change needs a new note
            else:
                record.pop("overrides_rule", None)
            if anchors is not None:
                record["anchors"] = sorted({*existing.get("anchors", []), *(slugify(a) for a in anchors if a.strip())})
            if summary is not None:
                record["summary"] = summary
            record["updated"] = iso_now()
            record.setdefault("created", record["updated"])
            with self._rows_rollback(control_id):
                for key, (old, new) in changes.items():
                    self._append_row(control_id, {"type": "revision", "field": key, "old": old, "new": new,
                                                  "reason": reason, "agent": agent, "run_id": run_id or ""})
                return self._publish(record, agent=agent, run_id=run_id, model_id=model_id)

    def observe(self, control_id: str, *, input_text: str, outcome: str, output: str = "",
                context: str = "", attempt: str = "", note: str = "", supersedes: str = "",
                agent: str, run_id: str | None, model_id: str | None = None) -> dict:
        """Append one input -> outcome row to the behavior matrix."""
        key = slugify(control_id)
        self.require(key)  # before locking, so an unknown ID leaves nothing behind
        outcome = _choice(outcome, OUTCOMES, "outcome")
        texts = {"input": _one_line(input_text, "--input", required=True), "output": _one_line(output, "--output"),
                 "context": _one_line(context, "--context"), "attempt": _one_line(attempt, "--attempt"),
                 "note": _one_line(note, "--note")}
        with self._locked(key):
            record = self.require(key)
            if supersedes and supersedes not in {row["id"] for row in self._read_rows(key)
                                                 if row.get("type") == "observe"}:
                raise ValueError(f"unknown matrix row to supersede: {supersedes}")
            with self._rows_rollback(key):
                row = self._append_row(key, {"type": "observe", **texts, "outcome": outcome,
                                             "supersedes": supersedes, "agent": agent, "run_id": run_id or "",
                                             **({"model_id": model_id} if model_id else {})})
                self._publish(record, agent=agent, run_id=run_id, model_id=model_id)
            return row

    def family(self, control_id: str, *, name: str, state: str, result: str = "",
               next_check: str = "", attempt: str = "", mismatch: str = "", agent: str, run_id: str | None,
               model_id: str | None = None) -> dict:
        """Log a bypass family as open (with its next check) or walked (with its result).

        ``mismatch`` names the two parsers that disagree when the family is a parser
        mismatch between the control and its consumer; the gem gate counts it.
        """
        key = slugify(control_id)
        self.require(key)  # before locking, so an unknown ID leaves nothing behind
        state = _choice(state, FAMILY_STATES, "family state")
        name = _one_line(name, "--name", required=True)
        result = _one_line(result, "--result") or ""
        next_check = _one_line(next_check, "--next") or ""
        attempt = _one_line(attempt, "--attempt") or ""
        mismatch = _one_line(mismatch, "--mismatch") or ""
        if state == "open" and not next_check:
            raise ValueError("an open family needs --next: the discriminator that would test it")
        if state != "open" and not result:
            raise ValueError("a walked family needs --result: what came back")
        with self._locked(key):
            record = self.require(key)
            with self._rows_rollback(key):
                if state == "open" and record.get("status") == "not-bypassed":
                    # a new idea reopens the card; it must not stay ranked below open controls
                    self._append_row(key, {"type": "revision", "field": "status", "old": "not-bypassed",
                                           "new": "open", "reason": f"open family logged: {name}",
                                           "agent": agent, "run_id": run_id or ""})
                    record = {**record, "status": "open", "updated": iso_now()}
                row = self._append_row(key, {"type": "family", "family": name, "state": state,
                                             "result": result, "next": next_check, "attempt": attempt,
                                             **({"mismatch": mismatch} if mismatch else {}),
                                             "agent": agent, "run_id": run_id or "",
                                             **({"model_id": model_id} if model_id else {})})
                self._publish(record, agent=agent, run_id=run_id, model_id=model_id)
            return row

    # -- reads -----------------------------------------------------------------

    def families(self, control_id: str) -> dict[str, dict]:
        """Current state of each family: the latest row for that family name wins."""
        return current_families(self._read_rows(slugify(control_id)))

    def matrix(self, control_id: str) -> list[dict]:
        rows = [row for row in self._read_rows(slugify(control_id)) if row.get("type") == "observe"]
        superseded = {row["supersedes"] for row in rows if row.get("supersedes")}
        return [row for row in rows if row["id"] not in superseded]

    def links(self, control_id: str) -> dict[str, list[dict]]:
        """Observations and leads that point at this control through MapStore's behavior link."""
        key = slugify(control_id)
        linked = [entry for entry in self.store.query(include_archived=True)
                  if key in entry.get("behaviors", [])]
        return {
            "leads": [entry for entry in linked if "lead" in entry.get("tags", [])],
            "observations": [entry for entry in linked if "lead" not in entry.get("tags", [])],
        }

    def detail(self, control_id: str) -> dict:
        """The card with its rows and links, plus ``computed``: its board row (gem gate, sightings, prior, needs)."""
        key = slugify(control_id)
        record = self.require(key)
        row = next((row for row in self.board(include_closed=True)["rows"]
                    if row["kind"] == "control" and row["id"] == key), None)
        return {**record, "matrix": self.matrix(key), "families": list(self.families(key).values()),
                "revisions": [row for row in self._read_rows(key) if row.get("type") == "revision"],
                **self.links(key), **self.store.superseded(record.get("observation_paths", [])),
                **({"computed": row} if row else {})}

    def sightings(self) -> dict[str, dict]:
        """Attempts that carry a ``control_id``, rolled up per control (count, input locations, verdicts, runs)."""
        return sighting_summary(iter_lane_attempts(self.store.layout.lane_root, having="control_id"))

    def queue(self, *, include_closed: bool = False, vuln_class: str | None = None) -> list[dict]:
        """Controls worth a bypass campaign, best first.

        CAPTCHA and bot-challenge cards are left out. Order: open before
        not-bypassed, then estimated severity, then whether
        we hold its code, then how custom it is (hand-rolled before library before
        vendor), then the most open families. Bypassed and retired controls leave the
        queue unless asked for.
        """
        wanted = class_label(vuln_class) if vuln_class else ""
        rows = [{**record, "open_families": open_families, "walked_count": len(walked)}
                for _entry, record, open_families, walked in self._cards(include_closed=include_closed)
                if not is_challenge(record) and not record.get("unsure")  # challenge: not a target; unsure: unranked
                and (not wanted or _class_matches([record.get("vuln_class", "")], wanted))]
        rows.sort(key=lambda row: (STATUS_RANK.get(row.get("status", "open"), 2),
                                   SEVERITY_RANK.get(row.get("severity", ""), 3),
                                   VISIBILITY_RANK.get(row.get("visibility", ""), 2),
                                   ORIGIN_RANK.get(row.get("origin", ""), 2),
                                   -len(row["open_families"]), row["walked_count"], row["id"]))
        return rows

    def _cards(self, *, include_closed: bool):
        """(index entry, record, open family rows, walked family rows) for each control card."""
        for entry in self.store.query_behaviors(kind=CONTROL_KIND):
            record = self._read_record(entry["id"])
            if not record or (record.get("status") in CLOSED_STATUSES and not include_closed):
                continue
            families = list(self.families(entry["id"]).values())
            yield (entry, record, [row for row in families if row["state"] == "open"],
                   [row for row in families if row["state"] != "open"])

    def standing_suppliers(self) -> list[dict]:
        """Bypassed controls whose payoff we really have, shaped as read-only gadgets for the chain matcher.

        Bypassed is not enough: the card's reach must be proven to the payoff,
        and nothing may be left behind it. A linked next hop has to be bypassed
        too, and a chain card that names a next hop nobody filed is still open.
        """
        entries = {entry["id"]: entry for entry in self.store.query_behaviors(kind=CONTROL_KIND)}
        records = {}
        for key in entries:
            try:
                records[key] = self._read_record(key)
            except (OSError, ValueError):  # one unreadable card must not hide every other chain
                continue
        gadgets = {str(entry.get("path")): entry for entry in self.store.query(tags=["gadget"])}
        live = [entry for entry in gadgets.values() if _status(entry) in LIVE_GADGET_STATUSES and entry.get("gives")]

        def nothing_left(record: dict) -> bool:
            for _hop in range(MAX_CHAIN_HOPS):
                if not record or record.get("status") != "bypassed" or record.get("unsure"):
                    return False
                following = record.get("next_control")
                if not following:
                    return not (record.get("bypass") == "chain" and record.get("next_hop"))
                record = records.get(following) or {}
            return False

        out = []
        for key, record in records.items():
            gives = [term for term in (record or {}).get("gives") or [] if term not in (GIVES_NONE, GIVES_UNKNOWN, "other")]
            if not gives or not nothing_left(record) or is_challenge(record):
                continue
            reach, _why = effective_reach(record, chain_hints(gives, live), gadgets.get(record.get("sink") or ""))
            if reach != "reach-proven":
                continue
            urls = entries[key].get("urls") or []
            out.append({
                "path": f"control:{key}", "title": f"Bypassed control: {record.get('name', key)}", "source": "control",
                "surface": record.get("vuln_class", ""), "tags": ["gadget"], "status": "active",
                "url": urls[0] if urls else "", "needs": [], "gives": gives, "timestamp": record.get("updated", ""),
            })
        return out

    def _context(self) -> dict:
        """What every board row reads beyond its own card, gathered once per board."""
        entries = self.store.query(include_archived=True)
        gadgets = {str(entry.get("path")): entry for entry in entries
                   if "gadget" in {slugify(str(tag)) for tag in entry.get("tags", [])}}
        linked: dict[str, list[dict]] = {}
        for entry in entries:
            for behavior in entry.get("behaviors", []):
                linked.setdefault(behavior, []).append(entry)
        layout = self.store.layout
        return {"entries": {str(entry.get("path")): entry for entry in entries}, "linked": linked,
                "gadgets_by_path": gadgets,
                "gadgets": [entry for entry in gadgets.values()
                            if _status(entry) in LIVE_GADGET_STATUSES and entry.get("gives")],
                "chains": {row["path"]: row for row in self.store.chain_states()},
                "sightings": self.sightings(), "memory": technique_memory(layout.family_root),
                "program": layout.program, "lane": layout.lane, "read": self.store.read_obs}

    def board(self, *, run_ids: list[str] | None = None, vuln_class: str | None = None, host: str | None = None,
              include_closed: bool = False) -> dict:
        """The bypass board: every open control and every unfed proven sink as one ranked row, plus a pick.

        Order (bypass-board.md, *Order and the suggested pick*): challenges and
        rows that buy nothing last; otherwise payoff tier (an unproven reach one
        tier lower), then gem before candidate before sink before knowledge,
        then chance of bypass (rubric, cross-program prior, walked families),
        then cost, then custom before library before vendor, code in hand
        before black box, open before not-bypassed, most open families.
        ``run_ids`` keeps controls any of those runs wrote to, logged rows or
        sightings on, evidenced, or linked a lead or observation to, and sinks
        those runs wrote; ``vuln_class`` takes a class (every alias under it) or
        one alias; ``host`` matches evidence URLs (``*.d`` allowed).
        """
        wanted_runs = {run for run in run_ids or [] if run}
        wanted_class = class_label(vuln_class) if vuln_class else ""
        host = str(host or "").strip().lower()
        host = (urlsplit(host if "//" in host else f"//{host}").hostname or "") if host else ""
        ctx = self._context()

        def on_host(urls: Iterable[str]) -> bool:
            names = [(urlsplit(url).hostname or "").lower() for url in urls if url]
            return not host or any(name and hosts_compatible(host, name) for name in names)

        rows, counts, fed, unsure, shown = [], {"open": 0, "closed": 0}, [], [], set()
        selected_ids: set[str] = set()
        closed_tail_records: dict[str, dict] = {}
        cards_all = list(self._cards(include_closed=True))
        for entry, record, open_families, walked in cards_all:
            closed = record.get("status") in CLOSED_STATUSES
            counts["closed" if closed else "open"] += 1
            buys_nothing = gem_gate(record, families=[], chain=[])["payoff"] == "negated"
            if not closed and not is_challenge(record) and not buys_nothing and not record.get("unsure"):
                # what can feed a proven sink (an unsure card is not yet a control, so it hides no sink)
                fed += [term for term in record.get("gives") or [] if term not in (GIVES_NONE, GIVES_UNKNOWN)]
            evidence = [ctx["entries"][path] for path in record.get("observation_paths", []) if path in ctx["entries"]]
            if wanted_runs and not wanted_runs & self._run_ids(
                    record, entry, [*ctx["linked"].get(record["id"], []), *evidence], ctx["sightings"]):
                continue
            if not _class_matches([record.get("vuln_class", "")], wanted_class) or not on_host(entry.get("urls", [])):
                continue
            selected_ids.add(record["id"])
            if closed and record.get("next_hop") and not record.get("next_control") \
                    and not record.get("unsure") and not is_challenge(record) and not buys_nothing:
                closed_tail_records[record["id"]] = record
            if closed and not include_closed:
                continue
            shown.add(record["id"])
            if record.get("unsure"):  # not yet a control anyone has confirmed: listed apart, never ranked
                unsure.append({"id": record["id"], "name": record.get("name", record["id"]),
                               "status": record.get("status", "open"),
                               "stops": record.get("stops", ""), "bypass": record.get("bypass") or "unknown",
                               "hosts": sorted({(urlsplit(url).hostname or "").lower()
                                                for url in entry.get("urls", [])} - {""})})
                continue
            rows.append(_board_row(record, entry, [*open_families, *walked], len(self.matrix(record["id"])), ctx))
        sinks = [row for row in _sink_rows(ctx, fed)
                 if (not wanted_runs or row["run_id"] in wanted_runs) and on_host([row["url"]])
                 and _class_matches(row["labels"], wanted_class)]
        rows += sinks
        rows.sort(key=_board_key)
        rows_by_id = {row["id"]: row for row in rows}
        all_chains = self.chains()
        has_filters = bool(wanted_runs or wanted_class or host)
        chains, chain_entries, chain_member_ids = [], [], set()
        for chain in all_chains:
            hop_ids = [hop["id"] for hop in chain["hops"]]
            open_ids = [hop["id"] for hop in chain["hops"] if hop["status"] not in CLOSED_STATUSES]
            last = chain["hops"][-1] if chain["hops"] else {}
            has_tail = bool(chain.get("dangling_next") or (
                last.get("next_hop") and chain.get("open_end") != "loops back"))
            remaining = len(open_ids) + (1 if has_tail else 0) + (1 if chain.get("truncated") else 0)
            if remaining <= 0 or (has_filters and not any(hop_id in shown for hop_id in hop_ids)):
                continue
            entry = _chain_entry(chain, rows_by_id, self._read_record)
            if not entry or entry.get("bottom") or entry.get("not_target"):
                continue
            chains.append(chain)
            chain_entries.append(entry)
            chain_member_ids.update(hop_ids)
            if entry.get("truncated"):
                current = hop_ids[-1] if hop_ids else ""
                seen = set(hop_ids)
                while current and len(seen) < MAX_CHAIN_HOPS + 1000:
                    record = self._read_record(current) or {}
                    following = record.get("next_control") or ""
                    if not following or following in seen:
                        break
                    seen.add(following)
                    chain_member_ids.add(following)
                    current = following
        standalone_entries = []
        for row in rows:
            if row.get("kind") != "control" or row["id"] in chain_member_ids:
                continue
            if row.get("state") in CLOSED_STATUSES or row.get("bottom") or row.get("not_target"):
                continue
            entry = _entry_from_row(row)
            if entry:
                standalone_entries.append(entry)
        sink_entries = []
        for row in rows:
            if row.get("kind") != "sink":
                continue
            entry = _entry_from_row(row)
            if entry and not entry.get("bottom") and not entry.get("not_target"):
                sink_entries.append(entry)
        tail_entries = []
        for control_id, record in closed_tail_records.items():
            if control_id in chain_member_ids:
                continue
            tail = record.get("next_hop") or ""
            hop = {"id": control_id, "name": record.get("name", control_id),
                   "status": record.get("status", "bypassed"),
                   "bypass": record.get("bypass") or "unknown", "next_hop": tail}
            rank_row = _default_rank_row(hop, self._read_record)
            tail_entries.append({
                "kind": "control", "id": control_id, "name": record.get("name", control_id), "row_id": "",
                "remaining_edges": 1, "total_hops": 1, "past": int(record.get("status") == "bypassed"),
                "closed_hops": 1, "hops": [hop], "open_end": tail, "dangling_next": "",
                "truncated": False, "missing": [f"next hop: {tail}"], "next": "",
                "severity": rank_row.get("severity", ""), "tier": rank_row.get("tier", 3),
                "state": rank_row.get("state", ""), "rank_state": rank_row.get("rank_state", "candidate"),
                "bottom": bool(rank_row.get("bottom")), "not_target": bool(rank_row.get("not_target")),
                "difficulty": rank_row.get("difficulty", ""), "chance": rank_row.get("chance", UNCLASSIFIED_CHANCE),
                "cost": rank_row.get("cost", (0, FEEDBACK_RANK["unknown"])),
                "origin": rank_row.get("origin", ""), "visibility": rank_row.get("visibility", ""),
                "status": rank_row.get("status", "open"),
                "open_families": list(rank_row.get("open_families") or []),
                "gives": list(rank_row.get("gives") or []), "then": rank_row.get("then", ""),
                "class": rank_row.get("class", ""),
            })
        entries = [entry for entry in [*chain_entries, *standalone_entries, *sink_entries, *tail_entries]
                   if not entry.get("bottom") and not entry.get("not_target")]
        single = sorted((entry for entry in entries if entry["remaining_edges"] == 1),
                        key=lambda entry: _entry_key(entry, multi=False))
        multi = sorted((entry for entry in entries if entry["remaining_edges"] >= 2),
                       key=lambda entry: _entry_key(entry, multi=True))
        suggested = _suggest_entries([*single, *multi], rows_by_id) or _suggest(rows)
        return {"rows": rows, "suggested": suggested, "open": counts["open"], "closed": counts["closed"],
                "sinks": sum(1 for row in sinks if row.get("state") == "sink"),
                "unlocked": sum(1 for row in sinks if row.get("state") == "unlocked"),
                "chains": chains, "tiers": {"single": single, "multi": multi},
                "unsure": unsure,
                "reconcile": self._reconcile_result(ctx, cards_all, wanted_ids=selected_ids)}

    def _run_ids(self, record: dict, entry: dict, related: list[dict], sightings: dict[str, dict]) -> set[str]:
        """Runs that wrote the card, logged a row or a sighting on it, or wrote an observation or lead it cites or
        that cites it."""
        runs = {*record.get("run_ids", []), entry.get("run_id", ""),
                *(row.get("run_id", "") for row in self._read_rows(record["id"])),
                *(item.get("run_id", "") for item in related),
                *sightings.get(record["id"], {}).get("runs", [])}
        return runs - {""}

    def match(self, *, url: str | None = None, host: str | None = None, layer: str | None = None,
              anchors: list[str] | None = None, text: str | None = None, library: str | None = None) -> list[dict]:
        """Existing cards that may be this control, best first, so a sighting joins a card instead of a new one.

        Scores what was given: same URL 3, same host 2, each anchor 3, vendor or
        library name 3, each shared distinctive word of the name, description,
        stops or summary 1, same layer 1. A card needs one hit besides the layer
        unless the layer is all that was given. Closed cards are listed too: a
        control that came back is an update to its card, not a new one.
        """
        layer = _choice(layer, LAYERS, "layer") if layer else ""
        wanted_url = normalize_url(url) if url else ""
        wanted_hosts = {name for name in ((urlsplit(value if "//" in value else f"//{value}").hostname or "").lower()
                                          for value in (url, host) if value) if name}
        wanted_anchors = {slugify(value) for value in anchors or [] if value.strip()}
        wanted_words = _words(text or "")
        wanted_stack = stack_name({"library": library}) if library else ""
        identifying = bool(wanted_url or wanted_hosts or wanted_anchors or wanted_words or wanted_stack)
        if not identifying and not layer:
            raise ValueError("match needs at least one of --url, --host, --layer, --anchor, --text, --library")
        matches = []
        for entry, record, _open, _walked in self._cards(include_closed=True):
            reasons, score = [], 0
            card_hosts = {(urlsplit(value).hostname or "").lower() for value in entry.get("urls", [])} - {""}
            if wanted_url and (wanted_url in entry.get("urls", []) or control_url(wanted_url) in {
                    control_url(value) for value in entry.get("urls", []) if "//" in value}):
                score, reasons = score + 3, [*reasons, "same URL"]
            if any(hosts_compatible(want, have) for want in wanted_hosts for have in card_hosts):
                score, reasons = score + 2, [*reasons, "same host"]
            for anchor in sorted(wanted_anchors & {*record.get("anchors", []), record["id"]}):
                score, reasons = score + 3, [*reasons, f"anchor {anchor}"]
            if wanted_stack and wanted_stack == stack_name(record):
                score, reasons = score + 3, [*reasons, f"{record.get('origin') or 'named'} {wanted_stack}"]
            shared = sorted(wanted_words & _words(" ".join(str(record.get(key) or "") for key in (
                "name", "description", "stops", "summary", "library"))))
            if shared:
                score, reasons = score + len(shared), [*reasons, "words: " + ", ".join(shared)]
            if identifying and not score:
                continue
            if layer and record.get("layer") == layer:
                score, reasons = score + 1, [*reasons, "same layer"]
            if score:
                matches.append({"id": record["id"], "name": record.get("name", record["id"]), "score": score,
                                "reasons": reasons, "layer": record.get("layer", ""),
                                "description": record.get("description", ""), "stops": record.get("stops", ""),
                                "status": record.get("status", "open"), "decides_by": decides_by(record)[0],
                                "hosts": sorted(card_hosts)})
        matches.sort(key=lambda item: (-item["score"], item["status"] in CLOSED_STATUSES, item["id"]))
        return matches

    def weak_points(self, *, vuln_class: str | None = None) -> dict:
        """Cards grouped by layer, host and stack.

        Counts gem / candidate / knowledge / bypassed / retired, how many open
        cards were walked out, and gives a read (soft, open, untested, hardened).
        """
        board = self.board(include_closed=True, vuln_class=vuln_class)
        groups: dict[str, dict[str, Counter]] = {"layer": {}, "host": {}, "stack": {}}
        for row in board["rows"]:
            if row["kind"] != "control" or row["not_target"]:
                continue
            for dimension, names in (("layer", [row["layer"] or "unknown"]), ("host", row["hosts"] or ["(no host)"]),
                                     ("stack", [row["stack"]])):
                for name in names:
                    counts = groups[dimension].setdefault(name, Counter())
                    counts[row["state"]] += 1
                    if row["state"] in CLOSED_STATUSES:
                        continue
                    if row["status"] == "not-bypassed" or (row["walked"] and not row["worked"]):
                        counts["walked_out"] += 1
                    counts["worked"] += bool(row["worked"])  # a family worked even if the status lags
        return {"groups": {dimension: [{"name": name, **{state: counts[state] for state in WEAK_POINT_STATES},
                                        "read": _weak_read(counts)}
                                       for name, counts in sorted(found.items(), key=_weak_key)]
                           for dimension, found in groups.items()},
                "sinks": board["sinks"]}

    def reconcile(self, *, run_ids: list[str] | None = None, ids: list[str] | None = None) -> dict:
        """Audit recorded bypass evidence against each card's status, shape axes and next-hop links.

        After a bypass campaign, the status, shape axes and chain link have to
        agree with the family rows and Attempts: a walked-positive family on a
        card still marked open, a bypassed card missing its shape axes, or a
        ``--bypass chain`` card whose remaining hop lives only in prose ``--next``
        are all flagged with the fix. ``run_ids`` selects cards the way ``board``
        does; ``ids`` keeps named cards; both intersect. Retired, challenge and
        unflagged unsure cards are skipped.
        """
        wanted_runs = {run for run in run_ids or [] if run}
        cards = list(self._cards(include_closed=True))
        record_map = {record["id"]: record for _entry, record, _open, _walked in cards}
        wanted_ids: set[str] = set()
        for raw in ids or []:
            key = slugify(raw or "", fallback="")
            if not key or key not in record_map:
                raise ValueError(f"unknown control: {raw}")
            wanted_ids.add(key)
        result = self._reconcile_result(self._context(), cards, wanted_runs=wanted_runs,
                                        wanted_ids=wanted_ids if ids else None)
        return {"program": self.store.layout.program,
                "filters": {"runs": sorted(wanted_runs), "ids": sorted(wanted_ids)},
                **result}

    def _reconcile_result(self, ctx: dict, cards, *, wanted_runs: set[str] | None = None,
                          wanted_ids: set[str] | None = None) -> dict:
        record_map = {record["id"]: record for _entry, record, _open, _walked in cards}
        flagged, checked = [], 0

        def dangling_message(next_control: str) -> str:
            return (f"next_control {next_control!r} names no control card; file the next gate with"
                    " `controls.py add` and link it, or clear --next-control and use --next")

        for entry, record, open_families, walked in cards:
            status = record.get("status") or "open"
            if status == "retired" or is_challenge(record):
                continue
            families = current_families([*open_families, *walked])

            def family_names(state: str) -> list[str]:
                return sorted((str(row.get("family") or name) for name, row in families.items()
                               if row.get("state") == state), key=str.casefold)

            positive = family_names("walked-positive")
            open_names = family_names("open")
            unsure = bool(record.get("unsure"))
            if unsure and not (positive or status == "bypassed"):
                continue
            if wanted_runs:
                evidence = [ctx["entries"][path] for path in record.get("observation_paths", [])
                            if path in ctx["entries"]]
                linked = [*ctx["linked"].get(record["id"], []), *evidence]
                if not wanted_runs & self._run_ids(record, entry, linked, ctx["sightings"]):
                    continue
            if wanted_ids is not None and record["id"] not in wanted_ids:
                continue
            checked += 1
            issues: list[dict] = []

            def add(code: str, message: str) -> None:
                issues.append({"code": code, "message": message})

            if unsure:
                if positive:
                    add("unsure-walked-positive",
                        f"walked-positive family {', '.join(repr(name) for name in positive)} is on an unsure"
                        " card; confirm it with `controls.py record --sure --reason \"<why it is a control>\"`"
                        " and reconcile the card")
                elif status == "bypassed":
                    add("unsure-walked-positive",
                        "status is bypassed but the card is unsure; confirm it with `controls.py record --sure"
                        " --reason \"<why it is a control>\"` and reconcile the card")
            elif positive and status != "bypassed":
                add("positive-family-unreconciled",
                    f"family {', '.join(repr(name) for name in positive)} is walked-positive but status is"
                    f" {status}; reconcile: record --status bypassed with"
                    " --gives/--behind/--reach/--delivery/--bypass, log the winning Attempt on the family, and"
                    " if only this hop fell split the remaining gate into its own card linked with"
                    " --next-control")

            next_control = record.get("next_control") or ""
            next_hop = record.get("next_hop") or ""
            dangling = bool(next_control) and next_control not in record_map
            bypass = record.get("bypass") or "unknown"
            chain_checked = False
            if status == "bypassed":
                if not positive:
                    add("bypassed-without-positive-family",
                        "status is bypassed but no family is walked-positive; log the winning family with"
                        f" `controls.py family --id {record['id']} --state walked-positive --result \"...\""
                        " --attempt <attempt id>`")
                if bypass == "unknown":
                    add("bypass-kind-missing",
                        "bypass kind is missing or unknown; set `--bypass immediate` (the bypass is the bug)"
                        " or `--bypass chain` (name the next hop)")
                gives = record.get("gives") or []
                if not gives or gives == [GIVES_UNKNOWN]:
                    add("gives-unknown",
                        "gives is unknown; record `--gives <term>` (e.g. xss@host), or `--gives none"
                        " --gives-reason \"...\"` if it buys nothing")
                if (record.get("behind") or "unknown") == "unknown":
                    add("behind-unknown",
                        "behind is unknown; record what sits behind the control with `--behind"
                        " raw|transformed-after|encoded|sanitized`")
                reach, _why = effective_reach(
                    record, chain_hints(gives, ctx["gadgets"]),
                    ctx["gadgets_by_path"].get(record.get("sink") or ""))
                if reach in ("unknown", "hypothetical"):
                    add("reach-unproven-after-bypass",
                        f"effective reach is {reach}; record the proof state and evidence with `--reach"
                        " sink-proven|reach-proven --reach-evidence <Attempt ID or MapStore path>`, or"
                        " `--sink <gadget path>`")
                if (record.get("reach") in ("sink-proven", "reach-proven")
                        and not record.get("reach_evidence") and not record.get("sink")):
                    add("reach-evidence-missing",
                        f"reach is {record['reach']} with no reach evidence or sink; add `--reach-evidence"
                        " <Attempt ID or MapStore path>`")
                gives_known = bool(gives) and not all(
                    term in (GIVES_UNKNOWN, GIVES_NONE) for term in gives)
                if (gives_known and not server_side(record)
                        and (record.get("delivery") or "unknown") == "unknown"):
                    add("delivery-unknown",
                        "gives is client-side but delivery is unknown; record `--delivery"
                        " cross-user-stored|link|self-only`")
                if bypass == "chain":
                    chain_checked = True
                    if dangling:
                        add("next-control-dangling", dangling_message(next_control))
                    elif not next_control and not next_hop:
                        add("chain-next-missing",
                            "bypass is chain but no next hop is recorded; name it with `--next \"<what the"
                            " next hop needs>\"` or link a card with `--next-control <card id>`")
                    elif not next_control and next_hop:
                        add("chain-next-unlinked",
                            f"next hop is only prose in --next ({next_hop!r}); split it into its own card with"
                            " `controls.py add` and link it with `controls.py record --next-control <card id>`")
            if dangling and not chain_checked:
                add("next-control-dangling", dangling_message(next_control))
            if status == "not-bypassed":
                if not families:
                    add("not-bypassed-without-negative-family",
                        "status is not-bypassed but no family row is logged; log the families that failed"
                        " (`controls.py family --state walked-negative --result ...`) or reopen with"
                        " `--status open --reason \"...\"`")
                if open_names:
                    add("open-family-on-not-bypassed",
                        f"status is not-bypassed but family {', '.join(repr(name) for name in open_names)} is"
                        " still open; the card is still open for bypass work — set `--status open --reason"
                        " \"...\"` or close the family")
            if issues:
                flagged.append({"id": record["id"], "name": record.get("name", record["id"]),
                                "status": status, "issues": issues})
        flagged.sort(key=lambda card: card["id"])
        return {"checked": checked, "clean": checked - len(flagged),
                "issue_count": sum(len(card["issues"]) for card in flagged), "cards": flagged}

    # -- rendering ---------------------------------------------------------------

    def _publish(self, record: dict, *, agent: str, run_id: str | None,
                 model_id: str | None = None) -> Path:
        """Save the record and re-render the MapStore behavior card from it."""
        control_id = record["id"]
        if run_id:
            record["run_ids"] = sorted({*record.get("run_ids", []), run_id})
        tags = [CONTROL_KIND, record.get("layer", ""), *record.get("adopted_tags", [])]
        if record.get("severity"):
            tags.append(f"severity-{record['severity']}")
        path = self.store.write_behavior(
            name=record["name"], kinds=[CONTROL_KIND, record.get("layer") or "unknown"],
            observation_paths=record["observation_paths"], body=self.render(record),
            tags=[tag for tag in tags if tag], anchors=record.get("anchors") or None,
            summary=record.get("summary") or self._summary(record),
            agent=agent, run_id=run_id, model_id=model_id)
        # The card is written first: a refused card leaves control.json unchanged.
        _atomic_write_text(self._dir(control_id) / CONTROL_FILE,
                           json.dumps(record, indent=2, ensure_ascii=False) + "\n")
        return path

    @staticmethod
    def _summary(record: dict) -> str:
        return (f"{record.get('layer', 'unknown')} control ({', '.join(record.get('mechanisms') or ['unknown'])})"
                f" guarding {record.get('consumer', 'unknown')}; status {record.get('status', 'open')}")

    def render(self, record: dict) -> str:
        key = record["id"]
        cell = _cell
        default = rubric(record)
        difficulty = record.get("difficulty") or (default[0] if default else "unclassified")
        approach = record.get("approach") or (default[1] if default else "unclassified")
        source = ("card" if record.get("difficulty") or record.get("approach")
                  else f"rubric: {default[2]}" if default else "no rubric match")
        gives = " + ".join(record.get("gives") or []) or "unclassified"
        lines = [
            "Bypass board fields (skills/bypass/references/bypass-board.md):",
            f"- class: {record.get('vuln_class') or 'unclassified'}",
            f"- control is: {record.get('description') or 'unclassified'}",
            f"- stops: {record.get('stops') or 'unclassified'}",
            f"- gives if bypassed: {gives}"
            + (f" ({record['gives_reason']})" if record.get("gives_reason") else ""),
            f"- getting past it: {record.get('bypass') or 'unknown'}"
            + (f"; next hop: {record['next_hop']}" if record.get("next_hop") else "")
            + (f"; next card: {record['next_control']}" if record.get("next_control") else ""),
            *(["- unsure: not yet sure this is a security control (`record --sure --reason` once it is)"]
              if record.get("unsure") else []),
            f"- severity (estimate): {record.get('severity') or 'unclassified'}"
            + f"; victim action: {record.get('victim_action') or 'unclassified'}",
            ("- bypass difficulty: not a target (captcha-policy)" if is_challenge(record) else
             f"- bypass difficulty: {difficulty} by {approach} ({source})"
             + (f"; {record['difficulty_note']}" if record.get("difficulty_note") else "")),
            "",
            "Control:",
            f"- layer: {record.get('layer', 'unknown')}",
            f"- mechanism: {', '.join(record.get('mechanisms') or ['unknown'])}",
            f"- origin: {record.get('origin', 'unknown')}"
            + (f" ({record['library']})" if record.get("library") else ""),
            f"- visibility: {record.get('visibility', 'unknown')}"
            + (f" — code: {record['code_ref']}" if record.get("code_ref") else ""),
            f"- consumer: {record.get('consumer', 'unknown')}",
            f"- payoff if bypassed: {record.get('payoff', 'unknown')}",
            f"- research card: {record.get('research_card') or 'none'}",
            f"- status: {record.get('status', 'open')}",
            *(["", "Raw control:", _raw_fence(record["raw_control"])] if record.get("raw_control") is not None else []),
            "",
            "Shape (bypass-board.md, Shape and the gem gate; `controls.py show` adds the computed gate):",
            "- decides by: {} ({})".format(*decides_by(record)),
            f"- behind: {record.get('behind') or 'unknown'}",
            f"- reach: {record.get('reach') or 'unknown'}"
            + (f" — evidence: {record['reach_evidence']}" if record.get("reach_evidence") else ""),
            f"- sink gadget: {record.get('sink') or 'none'}",
            f"- delivery: {record.get('delivery') or 'unknown'}",
            f"- cost: feedback {record.get('feedback') or 'unknown'};"
            f" gates {', '.join(record.get('gates') or []) or 'unknown'}",
            "",
            "Behavior matrix (exact payloads stay in Attempts; superseded rows hidden):",
        ]
        matrix = self.matrix(key)
        if matrix:
            lines += ["| row | input | context | outcome | output | note | attempt | by |",
                      "|---|---|---|---|---|---|---|---|"]
            lines += [f"| {row['id']} | {cell(row['input'])} | {cell(row.get('context'))} | {row['outcome']} | "
                      f"{cell(row.get('output'))} | {cell(row.get('note'))} | {cell(row.get('attempt'))} | "
                      f"{cell(row.get('agent'))} |" for row in matrix]
        else:
            lines.append("(no rows yet)")
        families = self.families(key).values()
        walked = [row for row in families if row["state"] != "open"]
        open_rows = [row for row in families if row["state"] == "open"]
        lines += ["", "Bypass families walked:"]
        lines += [f"- {row['family']} — {row['state'].removeprefix('walked-')}: {row['result']}"
                  + (f" (attempt {row['attempt']})" if row.get("attempt") else "") + _mismatch_note(row)
                  for row in walked] or ["(none)"]
        lines += ["", "Bypass families open:"]
        lines += [f"- {row['family']} — next: {row['next']}" + _mismatch_note(row)
                  for row in open_rows] or ["(none logged)"]
        revisions = [row for row in self._read_rows(key) if row.get("type") == "revision"]
        if revisions:
            lines += ["", "Revisions:"]
            for row in revisions:
                if row.get("field") == "raw_control":
                    lines.append(f"- {row['timestamp']} raw_control: changed (raw values kept in control_rows.jsonl)"
                                 f" ({row['reason']})")
                else:
                    lines.append(f"- {row['timestamp']} {row['field']}: {row['old']} -> {row['new']} ({row['reason']})")
        if record.get("background"):
            lines += ["", "Background (notes from the behavior this card adopted):", record["background"]]
        return "\n".join(lines) + "\n"


# -- bypass board ------------------------------------------------------------------

# The board cuts a card's difficulty note and its next test to these many words; `show` and --json keep them whole.
BOARD_NOTE_WORDS = 12
BOARD_NEXT_WORDS = 20

APPROACH_NEXT = {
    "grind-payloads": "log the first family and grind payloads (offline first when the code is in hand)",
    "parser-differential": "lift the code into an offline harness and test candidates against it",
    "parser-differential/black-box": "build its input -> outcome matrix one property at a time (character"
                                     " class, encoding depth, decode order, position) to find the differential",
    "seams": "check its version and config, output changed after it runs, and allowed input another part"
             " turns dangerous",
    "go-around": "look for a later decode, a context mismatch, or another reader or writer of the value",
}


def _raw_fence(text: str) -> str:
    """A markdown code fence longer than any backtick run in the raw value."""
    width = max([3, *(len(run) + 1 for run in re.findall(r"`+", text))])
    fence = "`" * width
    body = text if text.endswith("\n") else text + "\n"
    return f"{fence}\n{body}{fence}"


def _host_matched(have: str, want: str) -> bool:
    """Both terms name a host and the hosts agree; a missing host leaves the match unconfirmed."""
    return bool(term_host(have)) and bool(term_host(want)) and hosts_compatible(term_host(have), term_host(want))


def chain_hints(gives: list[str], gadgets: list[dict]) -> list[dict]:
    """Stored gadgets that take what this control gives and hand over a payout word, best first.

    One hop only: a live gadget (not failed, defended, stale or archived) whose
    needs group uses a given term and whose gives include a payout. A match is
    ``host_matched`` only when both the given term and the need name compatible
    hosts; a hostless side makes it a possible chain, not a confirmed one.
    ``also_needs`` lists the group's other capabilities, which the chain still
    lacks (preconditions such as one-click are not listed). Of a gadget's needs
    groups, the most complete and then host-matched one is kept.
    """
    have = [term for term in gives if term not in (GIVES_NONE, GIVES_UNKNOWN)]
    hints = [{"direct": term} for term in have if term_word(term) in PAYOUT_WORDS]
    for gadget in gadgets:
        payouts = sorted((term for term in gadget.get("gives", []) if term_word(term) in PAYOUT_WORDS),
                         key=lambda term: PAYOUT_RANK[term_word(term)])
        if not payouts or not have:
            continue
        options = []
        for group in gadget.get("needs") or []:
            used = [want for want in group if any(satisfies(term, want) for term in have)]
            if not used:
                continue
            matched = all(any(satisfies(term, want) and _host_matched(term, want) for term in have) for want in used)
            missing = [want for want in group if want not in used and term_word(want) not in PRECONDITIONS]
            options.append((bool(missing), not matched, len(missing), used, missing, matched))
        if options:
            *_, used, missing, matched = min(options, key=lambda option: option[:3])
            hints.append({"gadget": gadget.get("path", ""), "headline": gadget.get("headline", ""),
                          "title": gadget.get("title") or gadget.get("path", ""), "needs": used, "gives": payouts,
                          "also_needs": missing, "host_matched": matched})
    hints.sort(key=_hint_key)
    return hints


def _hint_key(hint: dict) -> tuple:
    """Direct payouts, then complete host-matched chains, then possible ones, then partial; best payout first."""
    if "direct" in hint:
        return (0, PAYOUT_RANK[term_word(hint["direct"])], "")
    return (1 + (not hint["host_matched"]) + 2 * bool(hint["also_needs"]),
            PAYOUT_RANK[term_word(hint["gives"][0])], hint["title"])


# -- shape, gem gate, sightings and technique memory -------------------------------------

EMPTY_SIGHTINGS = {"count": 0, "locations": 0, "verdicts": {}, "runs": []}
# Within a payoff tier: gem, then candidate, then an unfed proven sink, then knowledge; closed and challenges after.
STATE_RANK = {"unlocked": -1, "gem": 0, "candidate": 1, "sink": 2, "knowledge": 3, "bypassed": 4, "retired": 4,
              "not-target": 5}
# Weak-points counts: each card's state, plus walked_out (families tried, none worked; or marked not-bypassed).
WEAK_POINT_STATES = ("gem", "candidate", "knowledge", "walked_out", "bypassed", "retired")
FEEDBACK_RANK = {"instant": 0, "unknown": 1, "slow": 2, "human-queue": 3}
# First-glance chance of a bypass per difficulty, before evidence; bypass_chance() blends the evidence in.
DIFFICULTY_CHANCE = {"easy": 0.8, "easy-medium": 0.65, "medium": 0.5, "hard": 0.3, "very-hard": 0.15,
                     "not-by-payload": 0.05}
UNCLASSIFIED_CHANCE = 0.4
VERSION_TOKEN = re.compile(r"v?\d+(?:\.[\dx*]+)*")
LEAD_NEXT = re.compile(r"^- Next discriminator:\s*(.+)$", re.MULTILINE)
PROOF_LABEL = {"reach-proven": "proven", "sink-proven": "sink proven, path not", "hypothetical": "hypothetical",
               "unknown": "reach unknown"}
DELIVERY_LABEL = {"cross-user-stored": "stored, other users see it", "link": "victim opens a link",
                  "self-only": "self only"}
# The work a gate that did not pass leaves, keyed by its short name (a failed decides-by is "decides by").
# A gate that is merely unknown is listed in the State cell instead; filling it is a `record` flag.
GATE_TODO = {
    "reach hypothetical": "prove the sink (--reach sink-proven)",
    "path unproven": "prove the input reaches the sink: a benign canary through it (--reach reach-proven)",
    "behind encoded": "a later re-decode or another reader of the value (go around it)",
    "behind sanitized": "a way past the control behind it too",
    "decides by": "a parser mismatch between it and its consumer (family --mismatch)",
    "self-only": "a way to deliver it to a victim",
}


def _status(entry: dict) -> str:
    try:
        return normalize_status(str(entry.get("status") or "active"))
    except ValueError:
        return "active"


def _mismatch_note(row: dict) -> str:
    return f" (parser mismatch: {row['mismatch']})" if row.get("mismatch") else ""


def _words(text: str) -> set[str]:
    """Distinctive words for matching: no kind words, versions or words under three letters."""
    tokens = (token.strip(".-") for token in re.split(r"[^\w.-]+", str(text).lower()))
    return {token for token in tokens
            if len(token) > 2 and token not in GENERIC_WORDS and not VERSION_TOKEN.fullmatch(token)}


def _class_matches(labels: Iterable[str], wanted: str) -> bool:
    """A label is the wanted class or alias, or (for a class) one of its aliases."""
    if not wanted:
        return True
    class_names = set(class_labels().values())
    keys = {_class_key(label) for label in labels if label}
    return any(key == wanted or (wanted in class_names and class_labels().get(key) == wanted) for key in keys)


def server_side(record: dict) -> bool:
    """What a bypass gives needs no victim to receive it (the attacker sends it): delivery does not apply."""
    words = {term_word(term) for term in record.get("gives") or [] if term not in (GIVES_NONE, GIVES_UNKNOWN)}
    if words:
        return not words & CLIENT_SIDE_WORDS
    label = record.get("vuln_class") or ""
    return bool(label) and class_labels().get(label, label) not in CLIENT_SIDE_CLASSES


def effective_reach(record: dict, chain: list[dict], sink: dict | None) -> tuple[str, str]:
    """The proof state the gate uses, and why: the card's own ``reach``, or a live sink gadget.

    A ``--sink`` gadget (live and active) proves the sink; when what the control
    gives completes a host-matched chain into that same gadget, it also proves
    the path, since the gadget was shown working through the input the control
    guards.
    """
    reach = record.get("reach") or "unknown"
    why = record.get("reach_evidence") or ""
    if sink and _status(sink) == "active":
        title = sink.get("headline") or sink.get("title") or sink.get("path", "")
        if any(hint.get("gadget") == sink.get("path") and not hint["also_needs"] and hint["host_matched"]
               for hint in chain):
            return "reach-proven", f"the sink is the stored gadget the chain follows: {title}"
        if REACH_RANK.get(reach, -1) < REACH_RANK["sink-proven"]:
            return "sink-proven", f"sink gadget {title}; what the control gives does not complete a chain into it"
    return reach, why


def gem_gate(record: dict, *, families: Iterable[dict], chain: list[dict], sink: dict | None = None) -> dict:
    """gem / candidate / knowledge, each gate's result and why, and what the result does to the payoff.

    A gem passes every gate; a candidate failed none but has at least one
    unknown; a knowledge row failed at least one. ``payoff`` is ``negated`` when a failed gate means
    a bypass buys nothing as recorded (gives none, behind encoded or sanitized,
    self-only), ``unproven`` when the sink is not proven (reach hypothetical or
    not recorded), else ``full`` (bypass-board.md, *The gem gate*).
    """
    gates: list[dict] = []

    def gate(name: str, result: str, short: str, why: str, effect: str = "") -> None:
        gates.append({"gate": name, "result": result, "short": short, "why": why, "effect": effect})

    gives = record.get("gives") or []
    if gives == [GIVES_NONE]:
        gate("gives", "fail", "gives none", f"buys nothing: {record.get('gives_reason') or 'no reason given'}",
             "negated")
    elif not gives or gives == [GIVES_UNKNOWN]:
        gate("gives", "unknown", "gives", "what a bypass gives is not recorded")
    else:
        gate("gives", "pass", "gives", "gives " + " + ".join(gives))
    reach, reach_why = effective_reach(record, chain, sink)
    if reach == "reach-proven":
        gate("reach", "pass", "reach", f"the input is proven to reach the sink ({reach_why})")
    elif reach == "sink-proven":
        gate("reach", "unknown", "path unproven", f"the sink is proven ({reach_why}); the input's path to it is not")
    elif reach == "hypothetical":
        gate("reach", "fail", "reach hypothetical", "hypothetical: the sink is not proven", "unproven")
    else:
        gate("reach", "unknown", "reach", "reach is not recorded", "unproven")
    behind = record.get("behind") or "unknown"
    if behind == "raw":
        gate("behind", "pass", "behind", "behind raw: what gets past reaches the sink unchanged")
    elif behind == "transformed-after":
        gate("behind", "pass", "behind", "behind transformed-after: a later decode or rewrite can rebuild what it"
             " removed")
    elif behind == "encoded":
        gate("behind", "fail", "behind encoded", "behind encoded: a bypass buys nothing unless something re-decodes",
             "negated")
    elif behind == "sanitized":
        gate("behind", "fail", "behind sanitized", "behind sanitized: another control stands behind it, so getting"
             " past this one alone buys nothing", "negated")
    else:
        gate("behind", "unknown", "behind", "what sits behind it is not recorded")
    decided, source = decides_by(record)
    mismatch = next((row for row in families if row.get("mismatch") and row["state"] in ("open", "walked-positive")),
                    None)
    if decided in LIST_SHAPED:
        gate("decides-by", "pass", "decides-by", f"{decided} ({source}): list-shaped, so a payload campaign can find"
             " what it forgot")
    elif mismatch:
        gate("decides-by", "pass", "decides-by", f"parser mismatch recorded: {mismatch['family']}"
             f" ({mismatch['mismatch']})")
    elif decided == "unknown":
        gate("decides-by", "unknown", "decides-by", "what decides is not recorded")
    else:
        gate("decides-by", "fail", f"decides by {decided}", f"{decided} ({source}): nothing list-shaped to grind and"
             " no parser mismatch recorded", "unlikely")
    delivery = record.get("delivery") or "unknown"
    if delivery in ("cross-user-stored", "link"):
        gate("delivery", "pass", "delivery", f"delivery {delivery}")
    elif delivery == "self-only":
        gate("delivery", "fail", "self-only", "self-only: no victim unless something else delivers it", "negated")
    elif server_side(record):
        gate("delivery", "pass", "delivery", "server-side: the attacker sends it, no victim delivery")
    else:
        gate("delivery", "unknown", "delivery", "how a victim receives it is not recorded")
    results = {item["result"] for item in gates}
    effects = {item["effect"] for item in gates if item["result"] != "pass"}
    return {"state": "knowledge" if "fail" in results else "candidate" if "unknown" in results else "gem",
            "gates": gates, "reach": reach, "reach_source": reach_why,
            "payoff": "negated" if "negated" in effects else "unproven" if "unproven" in effects else "full"}


def sighting_summary(attempts: Iterable[dict]) -> dict[str, dict]:
    """Attempts that name a control, per control ID: count, distinct input locations, verdict mix, runs."""
    found: dict[str, dict] = {}
    for event in attempts:
        control_id = slugify(str(event.get("control_id") or ""), fallback="")
        if not control_id:
            continue
        entry = found.setdefault(control_id, {"count": 0, "locations": set(), "verdicts": Counter(), "runs": set()})
        entry["count"] += 1
        target = str(event.get("target") or event.get("subject") or "")
        try:
            parts = urlsplit(target) if "//" in target else None
        except ValueError:
            parts = None
        where = f"{parts.netloc}{parts.path}" if parts and parts.netloc else target
        entry["locations"].add((where, str(event.get("input_location") or "")))
        verdict = str(event.get("verdict") or "").strip().lower()
        if verdict:
            entry["verdicts"][verdict] += 1
        if event.get("run_id"):
            entry["runs"].add(str(event["run_id"]))
    return {key: {"count": entry["count"], "locations": len(entry["locations"]),
                  "verdicts": dict(entry["verdicts"].most_common()), "runs": sorted(entry["runs"])}
            for key, entry in found.items()}


def stack_name(record: dict) -> str:
    """The vendor or library name, lowercased, without a version: 'DOMPurify 3.1.6' -> 'dompurify'."""
    for token in re.split(r"[\s,;()/]+", str(record.get("library") or "").lower()):
        token = token.strip(".:")
        if token and not VERSION_TOKEN.fullmatch(token):
            return token
    return ""


def stack_label(record: dict) -> str:
    origin = record.get("origin") or "unknown"
    return f"{origin} {stack_name(record) if origin in ('library', 'vendor') else ''}".strip()


def kind_keys(record: dict) -> list[tuple[str, str]]:
    """Technique-memory keys for a control, most specific first: layer, decides-by, origin, then the
    vendor or library name when there is one; the second key drops the name so other vendors count."""
    layer, origin = record.get("layer") or "unknown", record.get("origin") or "unknown"
    decided = decides_by(record)[0]
    name = stack_name(record) if origin in ("library", "vendor") else ""
    base, label = f"{layer}|{decided}|{origin}", f"{layer}, {decided}, {origin}"
    return ([(f"{base}|{name}", f"{label} {name}")] if name else []) + [(base, label + (", any name" if name else ""))]


def technique_memory(family_root: Path) -> list[dict]:
    """One summary per control card in every program and lane under a family root. Read-only.

    Each summary carries the card's kind keys, whether anything was walked on
    it, whether it fell (a walked-positive family or status bypassed), and the
    current state of each walked family by normalized name.
    """
    cards = []
    for path in sorted(Path(family_root).glob(f"*/*/recon/maps/{BEHAVIORS_DIR}/*/{CONTROL_FILE}")):
        try:
            record, rows = read_card(path.parent), read_rows(path.parent)
            if not isinstance(record, dict) or not record or is_challenge(record):
                continue
            walked = {name: row["state"] for name, row in current_families(rows).items() if row["state"] != "open"}
            bypassed = record.get("status") == "bypassed"
            cards.append({"program": path.parts[-7], "lane": path.parts[-6],
                          "id": record.get("id") or path.parent.name,
                          "keys": [key for key, _label in kind_keys(record)], "walked": bool(walked) or bypassed,
                          "fell": bypassed or "walked-positive" in walked.values(), "families": walked})
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue  # one unreadable or hand-damaged card in any program must not hide the rest
    return cards


def prior_for(record: dict, *, program: str, lane: str, memory: list[dict]) -> dict:
    """How similar controls (other cards, any program) fared: at the most specific kind key with any walked card."""
    me, keys = (program, lane, record.get("id")), kind_keys(record)
    for key, label in keys:
        similar = [card for card in memory if key in card["keys"] and card["walked"]
                   and (card["program"], card["lane"], card["id"]) != me]
        if similar:
            break
    else:
        return {"label": keys[-1][1], "similar": 0, "fell": 0, "programs": 0, "families": []}
    tally: dict[str, tuple[int, int]] = {}
    for card in similar:
        for name, state in card["families"].items():
            worked, walked = tally.get(name, (0, 0))
            tally[name] = (worked + (state == "walked-positive"), walked + 1)
    ranked = sorted(tally.items(), key=lambda item: (-item[1][0], item[1][1] - item[1][0], item[0]))
    return {"label": label, "similar": len(similar), "fell": sum(card["fell"] for card in similar),
            "programs": len({card["program"] for card in similar}),
            "families": [{"family": name, "worked": worked, "walked": walked} for name, (worked, walked) in ranked]}


def bypass_chance(difficulty: str, prior: dict, own_negative: int) -> float:
    """Rough chance of a bypass, for ordering only: the rubric difficulty counts as two trials, then every
    similar control that was walked (fell or not) and every family that came back negative on this card."""
    base = DIFFICULTY_CHANCE.get(difficulty, UNCLASSIFIED_CHANCE)
    return round((2 * base + prior["fell"]) / (2 + prior["similar"] + own_negative), 3)


def _board_row(record: dict, entry: dict, families: list[dict], matrix_rows: int, ctx: dict) -> dict:
    open_families = [row for row in families if row["state"] == "open"]
    walked = [row for row in families if row["state"] != "open"]
    default = rubric(record)
    difficulty = record.get("difficulty") or (default[0] if default else "")
    approach = record.get("approach") or (default[1] if default else "")
    raised = False
    if record.get("status") == "not-bypassed" and not record.get("difficulty") and difficulty in DIFFICULTIES[:4]:
        difficulty, raised = DIFFICULTIES[DIFFICULTY_RANK[difficulty] + 1], True  # a card's own value already counts it
    gives = record.get("gives") or []
    chain = chain_hints(gives, ctx["gadgets"])
    gate = gem_gate(record, families=families, chain=chain, sink=ctx["gadgets_by_path"].get(record.get("sink") or ""))
    decided, decided_source = decides_by(record)
    prior = prior_for(record, program=ctx["program"], lane=ctx["lane"], memory=ctx["memory"])
    status = record.get("status", "open")
    row = {
        "kind": "control", "id": record["id"], "name": record.get("name", record["id"]),
        "class": record.get("vuln_class", ""), "description": record.get("description", ""),
        "stops": record.get("stops", ""), "gives": gives, "gives_reason": record.get("gives_reason", ""),
        "payoff": record.get("payoff", ""), "severity": record.get("severity", ""),
        "victim_action": record.get("victim_action", ""),
        "difficulty": difficulty, "approach": approach, "raised": raised,
        "difficulty_source": ("card" if record.get("difficulty") or record.get("approach")
                              else "rubric" if default else ""),
        "rubric": default[2] if default else "", "difficulty_note": record.get("difficulty_note", ""),
        "origin": record.get("origin", ""), "library": record.get("library", ""),
        "visibility": record.get("visibility", ""), "status": status,
        "open_families": [row["next"] for row in open_families], "walked": len(walked),
        "worked": sum(row["state"] == "walked-positive" for row in walked),
        "no_payoff": gives == [GIVES_NONE], "not_target": is_challenge(record), "chain": chain,
        "state": status if status in CLOSED_STATUSES else "not-target" if is_challenge(record) else gate["state"],
        "gates": gate["gates"], "payoff_proof": gate["payoff"], "reach": gate["reach"],
        "reach_source": gate["reach_source"], "decides_by": decided, "decides_by_source": decided_source,
        "behind": record.get("behind") or "unknown", "delivery": record.get("delivery") or "unknown",
        "feedback": record.get("feedback") or "unknown", "cost_gates": record.get("gates") or [],
        "sink": record.get("sink", ""), "layer": record.get("layer", ""), "stack": stack_label(record),
        "hosts": sorted({(urlsplit(url).hostname or "").lower() for url in entry.get("urls", [])} - {""}),
        "matrix_rows": matrix_rows, "sightings": ctx["sightings"].get(record["id"], EMPTY_SIGHTINGS),
        "bypass": record.get("bypass") or "unknown", "next_hop": record.get("next_hop", ""),
        "next_control": record.get("next_control", ""),
        "prior": prior, "chance": bypass_chance(difficulty, prior, sum(row["state"] == "walked-negative"
                                                                      for row in walked)),
    }
    confirmed, _possible = _payouts(row)
    row["severity_source"] = "card" if row["severity"] else ""
    if not row["severity"] and confirmed:
        row["severity"], row["severity_source"] = PAYOUT_SEVERITY[confirmed[0]], "payout"
    row["tier"] = SEVERITY_RANK.get(row["severity"], 3) + (gate["payoff"] == "unproven")
    row["bottom"] = row["no_payoff"] or gate["payoff"] == "negated"
    row["cost"] = (len([name for name in row["cost_gates"] if name != "none"]), FEEDBACK_RANK.get(row["feedback"], 1))
    # An unproven sink is already a tier lower; within that tier it sorts with the candidates, so leaving reach
    # blank (candidate) never ranks above recording it as hypothetical (knowledge).
    unproven_only = all(item["effect"] == "unproven" for item in gate["gates"] if item["result"] == "fail")
    row["rank_state"] = "candidate" if row["state"] == "knowledge" and unproven_only else row["state"]
    row["next"] = _next_test(row, open_families, ctx)
    row["needs"] = _control_needs(row)
    if row["bypass"] == "chain" and (row["next_control"] or row["next_hop"]):
        row["needs"].append("chain: then " + (f"card {row['next_control']}" if row["next_control"]
                                              else f"a hop that needs {row['next_hop']}"))
    best = next((hint for hint in chain if "gadget" in hint), None)
    if best and best["also_needs"] and not (row["not_target"] or row["state"] in CLOSED_STATUSES):
        row["needs"].append(f"the chain also needs {' + '.join(best['also_needs'])}")
    complete = next((hint for hint in chain if "gadget" in hint and not hint["also_needs"]), None)
    untried = UNTRIED_LINE.search(ctx["read"](complete["gadget"]) or "") if complete else None
    row["then"] = untried.group(1).strip() if untried else ""  # the chain gadget's remaining link after the bypass
    return row


def _next_test(row: dict, open_families: list[dict], ctx: dict) -> str:
    """The next test: the first open family, else an open lead's next discriminator, else the approach default."""
    if open_families:
        return f"{open_families[0]['family']}: {open_families[0]['next']}"
    for lead in ctx["linked"].get(row["id"], []):
        if "lead" in lead.get("tags", []) and _status(lead) in OPEN_LEAD_STATUSES:
            found = LEAD_NEXT.search(ctx["read"](str(lead.get("path", ""))) or "")
            if found:
                return f"lead: {found.group(1).strip()}"
    approach = row["approach"] + ("/black-box" if row["approach"] == "parser-differential"
                                  and row["visibility"] != "code" else "")
    return APPROACH_NEXT.get(approach, "classify it (class, gives, severity, difficulty), then log the first family")


def _control_needs(row: dict) -> list[str]:
    """What is still missing: the work each failed gate (or an unproven path) leaves, the cost gates and slow
    feedback. The next test is kept apart in ``next``."""
    if row["not_target"] or row["state"] in CLOSED_STATUSES:
        return []
    needs = [GATE_TODO[key] for key in (
        "decides by" if gate["short"].startswith("decides by ") else gate["short"]
        for gate in row["gates"] if gate["result"] != "pass") if key in GATE_TODO]
    real_gates = [name for name in row["cost_gates"] if name != "none"]
    if real_gates:
        needs.append("gates: " + ", ".join(real_gates))
    if row["feedback"] in ("slow", "human-queue"):
        needs.append(f"feedback: {row['feedback']}")
    return needs


def _sink_rows(ctx: dict, fed: list[str]) -> list[dict]:
    """Proven payoff gadgets with needs: unlocked chains first, then unfed sinks.

    A chain is unlocked when what we really have (gadget_chain.resolve_chains:
    standing gadgets, findings, bypassed controls) supplies one needs group; it
    stays visible with its suppliers and ranks above missing-input sinks. A sink
    that adds nothing to what feeds it, or whose chain is already proven, is not
    work and has no row. An open control that feeds a needs group keeps the old
    contract: the sink row disappears and the control row carries the chain.
    """
    rows = []
    for gadget in ctx["gadgets"]:
        status = _status(gadget)
        payouts = sorted({term_word(term) for term in gadget.get("gives", []) if term_word(term) in PAYOUT_WORDS},
                         key=PAYOUT_RANK.get)
        if status not in ("active", "needs_recheck") or not payouts or not gadget.get("needs"):
            continue
        path = str(gadget.get("path", ""))
        state = ctx["chains"].get(path)
        if state is None or state["state"] == "redundant" or state.get("proven"):
            continue
        tags = {slugify(str(tag)) for tag in gadget.get("tags", [])}
        severity = PAYOUT_SEVERITY[payouts[0]]
        untried = UNTRIED_LINE.search(ctx["read"](path) or "")
        base = {
            "kind": "sink", "id": path, "name": gadget.get("title") or path,
            "title": gadget.get("title") or path, "headline": gadget.get("headline", ""),
            "class": gadget.get("surface", ""),
            "labels": sorted({label for label in [gadget.get("surface", ""), *tags, *state.get("classes", [])] if label}),
            "status": status, "gives": gadget.get("gives", []), "payouts": payouts, "severity": severity,
            "severity_source": "payout",
            "tier": SEVERITY_RANK[severity] + (status == "needs_recheck"),
            "bottom": False, "not_target": False, "no_payoff": False,
            "close_to_bug": CLOSE_TO_BUG_TAG in tags, "run_id": gadget.get("run_id", ""),
            "url": gadget.get("url", ""), "chance": 0.0, "cost": (0, FEEDBACK_RANK["unknown"]),
            "origin": "", "visibility": "", "open_families": [],
        }
        if state["state"] == "unlocked":
            supplier_rows = state.get("suppliers") or []
            supplier_names = [item.get("title") or item.get("path") or "supplier" for item in supplier_rows]
            matched_text = "; ".join(
                f"{match['have']} -> {match['want']}"
                for item in supplier_rows for match in item.get("matched") or []
            )
            nxt = (untried.group(1).strip() if untried else
                   f"prove the supplied chain via {', '.join(supplier_names)[:160]} — confirm grants/requires")
            rows.append({
                **base, "state": "unlocked", "rank_state": "unlocked",
                "missing": [], "missing_alternatives": [],
                "suppliers": supplier_rows, "host_confirmed": bool(state.get("host_confirmed")),
                "untried": untried.group(1).strip() if untried else "",
                "next": nxt,
                "needs": [f"supplied by {', '.join(supplier_names)} ({matched_text}); confirm the chain to payout"],
            })
            continue
        missing_groups = []
        for group in state.get("groups") or []:
            if not group.get("has_capability"):
                continue
            missing_groups.append([
                want for want in group.get("missing") or []
                if not any(satisfies(have, want) for have in fed)
            ])
        if not missing_groups or not min(len(option) for option in missing_groups):
            continue
        missing = min(missing_groups, key=len)
        alternatives = []
        for option in missing_groups:
            if option != missing and option not in alternatives:
                alternatives.append(option)
        word = term_word(missing[0])
        nxt = (untried.group(1).strip() if untried else
               f"look for what gives {word}: map_store.py query --gives {word}")
        rows.append({
            **base, "state": "sink", "rank_state": "sink",
            "missing": missing, "missing_alternatives": alternatives,
            "untried": untried.group(1).strip() if untried else "", "next": nxt,
            "needs": [f"an input that gives {' + '.join(missing)}; nothing on the board gives it"],
        })
    rows.sort(key=lambda row: (row["state"] != "unlocked", row.get("id", "")))
    return rows


def _default_rank_row(hop: dict, record_reader) -> dict:
    """Fallback rank fields for a chain whose remaining work is an unfiled tail."""
    rec = record_reader(hop.get("id", "")) if callable(record_reader) else None
    rec = rec if isinstance(rec, dict) else {}
    severity = rec.get("severity") or ""
    gates = [name for name in rec.get("gates") or [] if name != "none"]
    feedback = rec.get("feedback") or "unknown"
    gives = list(rec.get("gives") or [])
    return {
        "id": hop.get("id", ""), "name": hop.get("name", hop.get("id", "")), "kind": "control",
        "state": rec.get("status", "open"), "rank_state": "candidate", "status": hop.get("status", "open"),
        "severity": severity, "tier": SEVERITY_RANK.get(severity, 3),
        "bottom": gives == [GIVES_NONE], "not_target": is_challenge(rec) if rec else False,
        "difficulty": rec.get("difficulty", ""), "chance": UNCLASSIFIED_CHANCE,
        "cost": (len(gates), FEEDBACK_RANK.get(feedback, 1)),
        "origin": rec.get("origin", ""), "visibility": rec.get("visibility", ""),
        "open_families": [], "gives": gives, "then": "", "class": rec.get("vuln_class", ""),
    }


def _chain_entry(chain: dict, rows_by_id: dict[str, dict], record_reader=None) -> dict | None:
    """Turn one linked chain into a tier entry, counting only the edges still ahead."""
    hops = chain.get("hops") or []
    if not hops:
        return None
    open_hops = [hop for hop in hops if hop.get("status") not in CLOSED_STATUSES]
    last = hops[-1]
    dangling = chain.get("dangling_next") or ""
    tail_text = last.get("next_hop") or ""
    tail_missing = ""
    if dangling:
        tail_missing = f"missing card {dangling}"
    elif tail_text and chain.get("open_end") != "loops back":
        tail_missing = f"next hop: {tail_text}"
    remaining = len(open_hops) + (1 if tail_missing else 0)
    truncated = bool(chain.get("truncated"))
    if truncated:
        remaining += 1
    if remaining <= 0:
        return None
    first_open = open_hops[0] if open_hops else None
    first_row = rows_by_id.get(first_open["id"]) if first_open else None
    if first_row is None and open_hops:
        first_row = next((rows_by_id[hop["id"]] for hop in open_hops if hop["id"] in rows_by_id), None)
    rank_row = first_row or _default_rank_row(first_open or last, record_reader)
    missing = [f"bypass {hop['id']}" for hop in open_hops]
    if tail_missing:
        missing.append(tail_missing)
    if truncated:
        missing.append(f"chain truncated at {MAX_CHAIN_HOPS} hops; more may remain")
    remaining_rows = [rows_by_id[hop["id"]] for hop in open_hops if hop["id"] in rows_by_id]
    buys_nothing = bool(rank_row.get("bottom"))
    if buys_nothing and first_open and first_open is not last:
        # Alone the next hop buys nothing; linked, it buys whatever the end of the chain does.
        end_row = rows_by_id.get(last["id"]) or _default_rank_row(last, record_reader)
        buys_nothing = bool(end_row.get("bottom"))
    best_tier = min((row["tier"] for row in remaining_rows), default=rank_row["tier"])
    closed_hops = sum(hop.get("status") in CLOSED_STATUSES for hop in hops)
    return {
        "kind": "chain", "id": hops[0]["id"],
        "name": " -> ".join(str(hop.get("name") or hop["id"]) for hop in hops),
        "row_id": rank_row["id"] if first_row else "",
        "remaining_edges": remaining, "total_hops": len(hops) + (1 if tail_missing else 0),
        "past": chain.get("past", 0), "closed_hops": closed_hops, "hops": hops,
        "open_end": chain.get("open_end", ""), "dangling_next": dangling, "truncated": truncated,
        "missing": missing, "next": first_open["id"] if first_open else "",
        "severity": rank_row.get("severity", ""), "tier": best_tier,
        "state": rank_row.get("state", ""), "rank_state": rank_row.get("rank_state", "candidate"),
        "bottom": buys_nothing, "not_target": bool(rank_row.get("not_target")),
        "difficulty": rank_row.get("difficulty", ""), "chance": rank_row.get("chance", UNCLASSIFIED_CHANCE),
        "cost": rank_row.get("cost", (0, FEEDBACK_RANK["unknown"])),
        "origin": rank_row.get("origin", ""), "visibility": rank_row.get("visibility", ""),
        "status": rank_row.get("status", "open"), "open_families": list(rank_row.get("open_families") or []),
        "gives": list(rank_row.get("gives") or []), "then": rank_row.get("then", ""),
        "class": rank_row.get("class", ""),
    }


def _entry_from_row(row: dict) -> dict | None:
    """Turn a standalone control or unfed-sink row into a tier entry."""
    if row.get("state") in CLOSED_STATUSES:
        return None
    base = {
        "id": row["id"], "name": row.get("name") or row.get("title") or row["id"], "row_id": row["id"],
        "past": 0, "closed_hops": 0, "open_end": row.get("next_hop", ""), "dangling_next": "",
        "truncated": False, "severity": row.get("severity", ""), "tier": row.get("tier", 3),
        "state": row.get("state", ""), "rank_state": row.get("rank_state", "candidate"),
        "bottom": bool(row.get("bottom")), "not_target": bool(row.get("not_target")),
        "difficulty": row.get("difficulty", ""), "chance": row.get("chance", UNCLASSIFIED_CHANCE),
        "cost": row.get("cost", (0, FEEDBACK_RANK["unknown"])),
        "origin": row.get("origin", ""), "visibility": row.get("visibility", ""),
        "status": row.get("status", "open"), "open_families": list(row.get("open_families") or []),
        "gives": list(row.get("gives") or []), "then": row.get("then", ""), "class": row.get("class", ""),
    }
    if row.get("kind") == "sink":
        if row.get("state") == "unlocked":
            suppliers = row.get("suppliers") or []
            names = ", ".join(item.get("title") or item.get("path") or "supplier" for item in suppliers) or "stored supplier"
            return {
                **base, "kind": "sink", "title": row.get("title", ""),
                "missing": [f"prove the supplied chain via {names}"], "remaining_edges": 1,
                "total_hops": 1, "hops": [], "next": row.get("next", ""), "row_id": row["id"],
                "unlocked": True, "suppliers": suppliers,
            }
        missing_terms = list(row.get("missing") or [])
        remaining = max(1, len(missing_terms))
        missing = [f"find an input that gives {term}" for term in missing_terms] or ["find an input"]
        for option in row.get("missing_alternatives") or []:
            label = " or ".join(str(term) for term in option)
            if label and f"alternative input: {label}" not in missing:
                missing.append(f"alternative input: {label}")
        return {
            **base, "kind": "sink", "title": row.get("title", ""), "missing": missing,
            "remaining_edges": remaining, "total_hops": remaining, "hops": [],
            "next": row.get("next", ""), "row_id": row["id"],
        }
    tail = row.get("next_hop") or ""
    dangling = row.get("next_control") or ""
    remaining = 1 + (1 if (tail or dangling) else 0)
    missing = [f"bypass {row['id']}"]
    if dangling:
        missing.append(f"missing card {dangling}")
    elif tail:
        missing.append(f"next hop: {tail}")
    hops = [{"id": row["id"], "name": row.get("name", row["id"]), "status": row.get("status", "open"),
             "bypass": row.get("bypass") or "unknown", "next_hop": tail}]
    return {
        **base, "kind": "control", "missing": missing, "remaining_edges": remaining,
        "total_hops": remaining, "hops": hops, "next": row.get("next", ""),
    }


def _entry_key(entry: dict, *, multi: bool) -> tuple:
    return (
        entry["tier"], STATE_RANK.get(entry.get("rank_state"), 3),
        entry["remaining_edges"] if multi else 0,
        -entry.get("chance", 0.0), entry.get("cost", (0, FEEDBACK_RANK["unknown"])),
        ORIGIN_RANK.get(entry.get("origin", ""), 2), VISIBILITY_RANK.get(entry.get("visibility", ""), 2),
        STATUS_RANK.get(entry.get("status", "open"), 2), -len(entry.get("open_families") or []),
        entry["id"],
    )


def _suggest_entries(entries: list[dict], rows_by_id: dict[str, dict]) -> dict | None:
    """Suggested pick over tier entries: single-tier first, always the first remaining hop."""
    candidates = [entry for entry in entries if (entry.get("kind") in ("chain", "control")
                  or entry.get("rank_state") == "unlocked")
                  and not entry.get("bottom") and not entry.get("not_target")
                  and entry.get("status") not in CLOSED_STATUSES and entry.get("row_id") in rows_by_id]
    if not candidates:
        return None
    pool = [entry for entry in candidates if entry["remaining_edges"] == 1]
    if not pool:
        pool = candidates

    def payoff_known(entry: dict) -> bool:
        gives = entry.get("gives") or []
        return bool(gives) and gives != [GIVES_UNKNOWN]

    top = [entry for entry in pool if entry["tier"] == pool[0]["tier"]]
    for group, wanted in ((top, lambda entry: entry.get("rank_state") == "gem"),
                          (top, lambda entry: (entry.get("rank_state") == "candidate" and payoff_known(entry)
                                               and entry.get("difficulty") != "not-by-payload")),
                          (pool, lambda entry: (payoff_known(entry) and entry.get("severity") in SEVERITIES[:3]
                                                and entry.get("difficulty") in DIFFICULTIES[:3])),
                          (pool, lambda entry: (payoff_known(entry) and entry.get("difficulty") != "not-by-payload"))):
        found = next((entry for entry in group if wanted(entry)), None)
        if found:
            return rows_by_id[found["row_id"]]
    return rows_by_id[pool[0]["row_id"]]
def _board_key(row: dict) -> tuple:
    return (row["not_target"], row["bottom"], row["tier"], STATE_RANK.get(row["rank_state"], 3), -row["chance"],
            row["cost"], ORIGIN_RANK.get(row["origin"], 2), VISIBILITY_RANK.get(row["visibility"], 2),
            STATUS_RANK.get(row["status"], 2), -len(row["open_families"]), row["id"])


def _suggest(rows: list[dict]) -> dict | None:
    """The campaign pick among open and not-bypassed controls that do not buy nothing, payoff first.

    In the best payoff tier that has any such control: the first gem, else the
    first candidate with a known `gives` a payload can attack. Failing both,
    across tiers in board order: the first with a known `gives`, severity medium
    or above, medium or easier to bypass; then the first with a known `gives` a
    payload can attack; then the first such control.
    """
    def payoff_known(row: dict) -> bool:
        return bool(row["gives"]) and row["gives"] != [GIVES_UNKNOWN]

    candidates = [row for row in rows if row["kind"] == "control" and row["status"] not in CLOSED_STATUSES
                  and not row["not_target"] and not row["bottom"]]
    if not candidates:
        return None
    top = [row for row in candidates if row["tier"] == candidates[0]["tier"]]
    for pool, wanted in ((top, lambda row: row["state"] == "gem"),
                         (top, lambda row: (row["rank_state"] == "candidate" and payoff_known(row)
                                            and row["difficulty"] != "not-by-payload")),
                         (candidates, lambda row: (payoff_known(row) and row["severity"] in SEVERITIES[:3]
                                                   and row["difficulty"] in DIFFICULTIES[:3])),
                         (candidates, lambda row: payoff_known(row) and row["difficulty"] != "not-by-payload")):
        found = next((row for row in pool if wanted(row)), None)
        if found:
            return found
    return candidates[0]


def _weak_read(counts: Counter) -> str:
    """soft: a gem, a bypassed control or a family that worked; open: candidates left to settle; hardened:
    neither, and an open card was walked out (families tried, none worked); untested: only knowledge rows."""
    if counts["gem"] or counts["bypassed"] or counts["worked"]:
        return "soft"
    if counts["candidate"]:
        return "open"
    if counts["walked_out"]:
        return "hardened"
    return "untested" if counts["knowledge"] else "closed"


def _weak_key(item: tuple[str, Counter]) -> tuple:
    name, counts = item
    order = {"soft": 0, "open": 1, "untested": 2, "hardened": 3, "closed": 4}[_weak_read(counts)]
    return (order, -(counts["gem"] + counts["bypassed"]), -sum(counts[state] for state in STATE_RANK), name)


def _payouts(row: dict) -> tuple[list[str], list[str]]:
    """(confirmed, possible) payout words: confirmed comes directly or through a complete chain
    whose hosts match; possible through a complete chain that a missing host leaves unconfirmed."""
    confirmed = [hint["direct"] for hint in row["chain"] if "direct" in hint]
    complete = [hint for hint in row["chain"] if "gadget" in hint and not hint["also_needs"]]
    confirmed += [term for hint in complete if hint["host_matched"] for term in hint["gives"]]
    possible = [term for hint in complete if not hint["host_matched"] for term in hint["gives"]]
    def best_first(terms: list[str]) -> list[str]:
        return sorted(dict.fromkeys(term_word(term) for term in terms), key=PAYOUT_RANK.get)
    return best_first(confirmed), best_first(possible)


def _plain(term: str) -> str:
    """A chain word in plain words: ``xss@app.example.com`` -> ``XSS on app.example.com``."""
    word, host = term_word(term), term_host(term)
    text = PLAIN_WORDS.get(word, word.replace("-", " "))
    return text + (f" on {host}" if host else "")


def _short(hint: dict) -> str:
    """A gadget's headline (map_store.py chain --headline), else the first eight words of its title."""
    if hint.get("headline"):
        return hint["headline"]
    words = str(hint["title"]).split()
    return " ".join(words[:8]) + ("…" if len(words) > 8 else "")


def _severity_text(row: dict) -> str:
    if not row["severity"]:
        return "severity unclassified"
    return f"{row['severity'].capitalize()}, est." + (" from payout" if row.get("severity_source") == "payout" else "")


def you_get(row: dict, *, chain: bool = True) -> str:
    """Gets, led by "Immediate:" when getting past the control is the bug itself."""
    text = _you_get(row, chain=chain)
    return f"Immediate: {text}" if row["kind"] == "control" and row.get("bypass") == "immediate" else text


def _you_get(row: dict, *, chain: bool = True) -> str:
    """Gets: the payout in plain words, its estimated severity and proof state, the victim action, then at most
    one chain."""
    if row["kind"] == "sink":
        more = ", ".join(_plain(word) for word in row["payouts"][1:])
        lead = _plain(row["payouts"][0])
        if row.get("state") == "unlocked":
            suppliers = row.get("suppliers") or []
            who = suppliers[0].get("title") or suppliers[0].get("path") if suppliers else "a stored gadget"
            return (f"{lead[0].upper()}{lead[1:]} ({_severity_text(row)}; chain supplied by {who})"
                    + (f"; also {more}" if more else ""))
        return (f"{lead[0].upper()}{lead[1:]} ({_severity_text(row)}; sink proven, input missing)"
                + (f"; also {more}" if more else ""))
    gives = row["gives"]
    paren = f"{_severity_text(row)}; {PROOF_LABEL.get(row['reach'], 'reach unknown')}"
    if not gives:
        payoff = row["payoff"] if row["payoff"] not in ("", "unknown") else ""
        return "unclassified" + (f" ({paren}; payoff: {payoff})" if payoff else f" ({paren})")
    if gives == [GIVES_NONE]:
        return "Nothing: " + row["gives_reason"]
    if gives == [GIVES_UNKNOWN]:
        return (f"Unknown ({paren})" + (f": {row['gives_reason']}" if row["gives_reason"] else "")
                + "; bypass to find out")
    confirmed, possible = _payouts(row)
    reached = ", ".join(_plain(term) for term in gives if term_word(term) not in PAYOUT_WORDS)
    if confirmed:
        lead = _plain(confirmed[0])
    elif possible:
        lead = f"{reached}, maybe {_plain(possible[0])}"
    else:
        lead = f"{reached}, " + ("no ATO" if any(term_word(term) == "xss" for term in gives) else "no payout chain")
    victim = row["victim_action"] or DELIVERY_LABEL.get(row["delivery"], "") or "victim action unclassified"
    text = f"{lead[0].upper()}{lead[1:]} ({paren}): {victim}"
    gadget_hints = [hint for hint in row["chain"] if "gadget" in hint]
    if not chain or not gadget_hints or (confirmed and any("direct" in hint for hint in row["chain"])):
        return text
    best = gadget_hints[0]
    label = ("Via" if best["host_matched"] and not best["also_needs"] else
             f"Also needs {' + '.join(best['also_needs'])}" if best["also_needs"] else "Host not recorded")
    more = f" (+{len(gadget_hints) - 1} more)" if len(gadget_hints) > 1 else ""
    return f"{text}. {label}: {_short(best)}{more}"


def state_text(row: dict) -> str:
    """The gem gate's answer in words: which gates failed (knowledge) or are still unknown (candidate)."""
    state = row["state"]
    if state == "not-target":
        return "Not a target"
    if state == "unlocked":
        return ("Unlocked chain (input supplied)" + (" (close to bug)" if row["close_to_bug"] else "")
                + (" (needs recheck)" if row["status"] == "needs_recheck" else ""))
    if state == "sink":
        return ("Sink, missing input" + (" (close to bug)" if row["close_to_bug"] else "")
                + (" (needs recheck)" if row["status"] == "needs_recheck" else ""))
    if state in CLOSED_STATUSES:
        return state.capitalize()
    if state == "gem":
        return "**Gem**"
    wanted = "fail" if state == "knowledge" else "unknown"
    shorts = [gate["short"] for gate in row["gates"] if gate["result"] == wanted]
    label = "Knowledge" if state == "knowledge" else "Candidate, unknown:"
    return f"{label} ({', '.join(shorts)})" if state == "knowledge" else f"{label} {', '.join(shorts)}"


def _sightings_text(sightings: dict) -> str:
    if not sightings["count"]:
        return "no sightings"
    verdicts = ", ".join(f"{name} {count}" for name, count in sightings["verdicts"].items())
    return (f"seen {sightings['count']} time{'s' if sightings['count'] != 1 else ''} at {sightings['locations']}"
            f" input{'s' if sightings['locations'] != 1 else ''}" + (f" ({verdicts})" if verdicts else ""))


def _prior_text(prior: dict, *, families: int | None = 2) -> str:
    """'3/7 similar fell (<kind>; 2 programs); best: <family> 2/3', with ``families`` best families at most."""
    if not prior["similar"]:
        return f"none yet ({prior['label']})"
    text = (f"{prior['fell']}/{prior['similar']} similar fell ({prior['label']}"
            + (f"; {prior['programs']} programs" if prior["programs"] > 1 else "") + ")")
    worked = [item for item in prior["families"] if item["worked"]]
    shown = worked if families is None else worked[:families]
    if shown:
        text += "; best: " + ", ".join(f"{item['family']} {item['worked']}/{item['walked']}" for item in shown)
        if len(worked) > len(shown):
            text += f" (+{len(worked) - len(shown)} more in show)"
    return text


def how_hard(row: dict, *, note_words: int | None = None) -> str:
    """How hard: difficulty and approach, the control's shape, measured evidence, and the cross-program prior."""
    if row["kind"] == "sink":
        if row.get("state") == "unlocked":
            return "No control to bypass; the chain is supplied — confirm grants/requires and prove it end to end" + (
                " (recheck the sink first)" if row["status"] == "needs_recheck" else "")
        return "No control to bypass; the work is finding an input" + (
            " (recheck the sink first)" if row["status"] == "needs_recheck" else "")
    text = bypass_cell(row, note_words=note_words)
    if row["not_target"]:
        return text
    shape = f"decides by {row['decides_by']}" + (f", behind {row['behind']}" if row["behind"] != "unknown" else "")
    evidence = [part for part in (_sightings_text(row["sightings"]) if row["sightings"]["count"] else "",
                                  f"{row['matrix_rows']} matrix row{'s' if row['matrix_rows'] != 1 else ''}"
                                  if row["matrix_rows"] else "") if part]
    return (f"{text}. Shape: {shape}. Evidence: {'; '.join(evidence) or 'none yet'}."
            f" Prior: {_prior_text(row['prior'])}")


def _cut(text: str, words: int | None) -> str:
    """At most ``words`` words of ``text``, with an ellipsis when cut; all of it when ``words`` is None."""
    parts = text.split()
    return text if words is None or len(parts) <= words else " ".join(parts[:words]) + "…"


def needs_text(row: dict, *, next_words: int | None = None) -> str:
    """Needs: the remaining links and gates, the next test, and after the bypass the chain gadget's own untried
    link (both cut to ``next_words`` on the board)."""
    if row["not_target"] or row["state"] in CLOSED_STATUSES:
        return "; ".join(row["needs"])
    then = [f"then the chain's untried link: {_cut(row['then'], next_words)}"] if row.get("then") else []
    return "; ".join([*row["needs"], f"Next: {_cut(row['next'], next_words)}", *then])


def control_text(row: dict) -> str:
    if row["kind"] == "sink":
        return (f"Gadget: {row['headline'] or row['title']} `{row['id']}`"
                + (" (close-to-bug)" if row["close_to_bug"] else ""))
    return (f"{row['class'] or 'class unclassified'}: {control_cell(row)}"
            + (f". Stops: {row['stops']}" if row["stops"] else ""))


def difficulty_text(row: dict) -> str:
    if not row["difficulty"]:
        return "bypass difficulty unclassified"
    text = DIFFICULTY_LABEL[row["difficulty"]]
    return text + (f": {APPROACH_LABEL[row['approach']]}" if row["approach"] else "")


def bypass_cell(row: dict, *, note_words: int | None = None) -> str:
    """Difficulty and approach, the card's note (cut to ``note_words`` on the board), and family counts."""
    if row["not_target"]:
        return "Not a target (captcha-policy)"
    text = difficulty_text(row) if row["difficulty"] else "unclassified"
    if row["raised"]:
        text += " (raised: marked not-bypassed)"
    if row["difficulty_note"].strip():
        text += "; " + _cut(row["difficulty_note"], note_words)
    counts = ([f"walked {row['walked']}, {row['worked']} worked"] if row["walked"] else []) + (
        [f"{len(row['open_families'])} open"] if row["open_families"] else [])
    if counts:
        text += "; " + ", ".join(counts)
    if row["no_payoff"]:
        text += ", but buys nothing"
    return text


def control_cell(row: dict) -> str:
    text = row["description"] or f"unclassified ({row['name']})"
    if row["origin"] == "custom":
        text = f"**{text}**"
    origin = row["origin"] if row["origin"] != "unknown" else ""
    kind = [f"{origin} {row['library']}".strip(),
            {"code": "code in hand", "black-box": "black box"}.get(row["visibility"], "")]
    kind = [part for part in kind if part] + ([row["status"]] if row["status"] != "open" else [])
    return text + (f" ({', '.join(kind)})" if kind else "") + f" `{row['id']}`"


def suggested_line(row: dict | None, *, next_words: int | None = BOARD_NEXT_WORDS, sinks_only: bool = False) -> str:
    if row is None:
        return ("Suggested pick: none; no control is listed, and each sink above needs an input first." if sinks_only
                else "Suggested pick: none; every listed control buys nothing or is not a target.")
    if row.get("kind") == "sink":
        return (f"Suggested pick: `{row['id']}` ({row['state']}; {you_get(row, chain=False)})."
                f" Next: {_cut(row['next'], next_words)}.")
    return (f"Suggested pick: `{row['id']}` ({row['state']}; {row['class'] or 'class unclassified'};"
            f" {you_get(row, chain=False)}; {difficulty_text(row)}). Next: {_cut(row['next'], next_words)}.")


def chain_lines(board: dict) -> list[str]:
    """Backward-compatible view of the Chains section; the board now renders tier_lines."""
    if not board.get("chains"):
        return []
    lines = ["", "### Chains (head first; a hop past is bypassed)"]
    for number, chain in enumerate(board["chains"], 1):
        hops = " -> ".join(f"{hop['name']} `{hop['id']}` ({hop['status']})" for hop in chain["hops"])
        end = f" -> then: {chain['open_end']}" if chain["open_end"] else ""
        work = f" Work next: `{chain['next']}`." if chain["next"] else " Every hop is past or retired."
        lines.append(f"{number}. {hops}{end}. {chain['past']} of {len(chain['hops'])} hops past.{work}")
    return lines


def tier_lines(board: dict) -> list[str]:
    """Single-tier and multi-tier entry sections, ordered within each tier."""
    tiers = board.get("tiers") or {}
    if not tiers or not (tiers.get("single") or tiers.get("multi")):
        return []
    lines = ["", "Tiers count remaining edges, not total hops; bypassed or retired hops count as closed."]
    for key, title in (("single", "### Single-tier (one edge missing)"),
                       ("multi", "### Multi-tier (multiple edges missing)")):
        lines += ["", title]
        entries = tiers.get(key) or []
        if not entries:
            lines.append("None.")
            continue
        for number, entry in enumerate(entries, 1):
            missing = "; ".join(entry.get("missing") or [])
            if entry.get("kind") == "chain":
                hops = " -> ".join(f"{hop['name']} `{hop['id']}` ({hop['status']})" for hop in entry["hops"])
                end = f" -> then: {entry['open_end']}" if entry.get("open_end") else ""
                if entry.get("dangling_next"):
                    end += f" -> missing card `{entry['dangling_next']}`"
                progress = f"{entry.get('closed_hops', 0)} of {len(entry['hops'])} hops closed"
                work = f" Work next: `{entry['next']}`." if entry.get("next") else ""
                lines.append(
                    f"{number}. {hops}{end}. {progress}; {entry['remaining_edges']} remaining edge(s)."
                    f" Missing: {missing}.{work}"
                )
            elif entry.get("kind") == "sink":
                if entry.get("unlocked"):
                    lines.append(
                        f"{number}. Unlocked chain `{entry.get('name', entry['id'])}` `{entry['id']}` —"
                        f" {missing}. Next: {entry.get('next', '')}"
                    )
                else:
                    lines.append(
                        f"{number}. Sink `{entry.get('name', entry['id'])}` `{entry['id']}` —"
                        f" {entry['remaining_edges']} missing input edge(s). Missing: {missing}."
                        f" Next: {entry.get('next', '')}"
                    )
            else:
                lines.append(
                    f"{number}. `{entry.get('name', entry['id'])}` `{entry['id']}` ({entry.get('status', 'open')}) —"
                    f" {entry['remaining_edges']} remaining edge(s). Missing: {missing}."
                    f" Next: {entry.get('next', '')}"
                )
    return lines


def unsure_lines(board: dict) -> list[str]:
    """The Unsure section: logged because they might matter, not yet confirmed as security controls."""
    if not board.get("unsure"):
        return []
    lines = ["", "### Unsure: is this a control? (logged, not ranked)"]
    lines += [f"- `{item['id']}` {item['name']}" + (f" on {', '.join(item['hosts'])}" if item["hosts"] else "")
              + (f". Stops: {item['stops']}" if item["stops"] else "") + f". Bypass: {item['bypass']}."
              + (f" ({item['status']})" if item.get("status", "open") in CLOSED_STATUSES else "")
              for item in board["unsure"]]
    lines.append("Confirm one with `controls.py record --name \"<its name>\" --sure --reason \"<why it is a control>\"`,"
                 " or retire it with `--status retired --reason \"<why not>\"`.")
    return lines


def reconcile_warning(result: dict | None, *, program: str, run_ids: list[str] | None = None) -> list[str]:
    """A one-line board header when the board's selection has reconciliation issues."""
    if not result or not result.get("issue_count"):
        return []
    cards = result.get("cards") or []
    shown = cards[:6]
    details = "; ".join(f"`{card['id']}` ({', '.join(issue['code'] for issue in card['issues'])})"
                        for card in shown)
    if len(cards) > len(shown):
        details += f"; +{len(cards) - len(shown)} more"
    command = f"bbh agents/controls.py reconcile --program {program}"
    command += "".join(f" --run-id {run}" for run in run_ids or [] if run)
    return [f"**Reconcile before answering:** {len(cards)} card(s) need updates"
            f" ({result['issue_count']} issue(s)) — {details}. Run `{command}` and fix each line.", ""]


def board_markdown(board: dict, *, program: str, filters: dict[str, str],
                   run_ids: list[str] | None = None) -> str:
    scope = ", ".join(f"{key} {value}" for key, value in filters.items() if value)
    title = f"## What can we bypass? {program}" + (f" ({scope})" if scope else "")
    warning = reconcile_warning(board.get("reconcile"), program=program, run_ids=run_ids)
    rows = board["rows"]
    tier = tier_lines(board)
    unsure_text = unsure_lines(board)
    extra = tier + unsure_text
    if not rows:
        if not board["open"] and not board["closed"]:
            return "\n".join([*warning, f"No control cards for {program} yet. When a control stops a test, log it in"
                                         f" the same turn: bbh agents/controls.py add --program {program} --url <url>"
                                         " --stops \"<what it blocked>\" --class <vuln class> --bypass"
                                         " immediate|chain|unknown --run-id <run> (or add \"control\" to the"
                                         " Attempt)."]) + "\n"
        closed = f" and {board['closed']} closed (--include-closed lists them)" if board["closed"] else ""
        unsure = len(board.get("unsure") or [])
        if not scope and unsure:
            head = f"No ranked control cards for {program}: {unsure} unsure, listed below{closed}."
        elif not scope:
            head = f"No open control cards for {program}: {board['open']} open{closed}."
        else:
            head = (f"No control cards match {scope}; the program has {board['open']} open{closed}. Drop a filter,"
                    " or log the controls this run hit with `controls.py add`.")
        return "\n".join([*warning, head, *extra]) + "\n"
    lines = [*warning, title, "", *tier, "",
             "| Gets | State | How hard | Needs | Control |", "|---|---|---|---|---|"]
    lines += [f"| {_cell(you_get(row))} | {_cell(state_text(row))} | "
              f"{_cell(how_hard(row, note_words=BOARD_NOTE_WORDS))} | "
              f"{_cell(needs_text(row, next_words=BOARD_NEXT_WORDS))} | "
              f"{_cell(control_text(row))} |" for row in rows]
    unfilled = sum(1 for row in rows if row["kind"] == "control" and not row["not_target"] and not all(
        (row["class"], row["description"], row["stops"], row["gives"], row["difficulty"],
         row["severity_source"] == "card" or row["no_payoff"])))
    states = Counter(row["state"] for row in rows)
    sinks_only = all(row["kind"] == "sink" for row in rows)
    unlocked_text = f", unlocked chains {states['unlocked']}" if states["unlocked"] else ""
    lines += ["", suggested_line(board["suggested"], sinks_only=sinks_only),
              f"Gems {states['gem']}, candidates {states['candidate']}, knowledge {states['knowledge']}, sinks"
              f" missing an input {states['sink']}{unlocked_text}.",
              "Severity is an estimate for ranking work, not a rating. Payoff ranks first; a sink not yet proven"
              " ranks one tier lower; rows that buy nothing as recorded sit last. Bold controls are custom."
              + (" Fill a candidate's unknown axes with `controls.py record` (--reach, --behind, --decides-by,"
                 " --delivery) as evidence arrives." if states["candidate"] else "")
              + (f" {unfilled} row(s) have unclassified cells: fill them with `controls.py record`."
                 if unfilled else "")]
    return "\n".join(lines + unsure_text) + "\n"


def show_computed(row: dict) -> str:
    """The computed part of `show`: the gem gate with each gate's reason, gets, how hard, needs, sightings, prior."""
    runs = row["sightings"]["runs"]
    lines = ["", f"Gem gate (computed; bypass-board.md, The gem gate): {state_text(row)}"]
    lines += [f"- {gate['gate']}: {gate['result']} — {gate['why']}" for gate in row["gates"]]
    lines += [f"Gets: {you_get(row)}", f"How hard: {how_hard(row)}",
              f"Needs: {needs_text(row) or 'nothing (closed or not a target)'}",
              f"Sightings (Attempts naming control_id {row['id']}): {_sightings_text(row['sightings'])}"
              + (f"; runs: {', '.join(runs)}" if runs else ""),
              f"Prior on similar controls: {_prior_text(row['prior'], families=None)}"]
    failed = [item for item in row["prior"]["families"] if not item["worked"]]
    if failed:
        lines.append("Families that failed on every similar control: "
                     + ", ".join(f"{item['family']} 0/{item['walked']}" for item in failed))
    return "\n".join(lines) + "\n"


def match_text(matches: list[dict]) -> str:
    if not matches:
        return ("No existing control card matches. File one with `controls.py record` (map-store"
                " references/control-records.md), then put its ID in each sighting's Attempt as control_id.\n")
    lines = ["Existing control cards that may be this one, best first. Reuse a match: put its ID in the Attempt as"
             " control_id with a verdict, and add to it with observe, family or record. File a new card only when"
             " none is the same control.", ""]
    lines += [f"- `{item['id']}` score {item['score']} ({'; '.join(item['reasons'])}) | {item['layer'] or 'layer ?'}"
              f" | decides by {item['decides_by']} | {item['description'] or item['name']} | stops:"
              f" {item['stops'] or 'unclassified'} | {item['status']}" for item in matches]
    return "\n".join(lines) + "\n"


def weak_points_markdown(result: dict, *, program: str) -> str:
    if not any(result["groups"].values()):
        return f"No control cards for {program} yet; weak points come from control cards.\n"
    lines = [f"## Weak points: {program}", "",
             "Read: soft (a gem or a bypassed control), open (candidates left to settle), untested (only knowledge"
             " rows, nothing walked), hardened (nothing soft or open, and a card was walked out: families tried, none"
             " worked). A card on two hosts counts under each; walked out overlaps the state counts.", ""]
    for dimension in ("layer", "host", "stack"):
        lines += [f"### By {dimension}", "", f"| {dimension.capitalize()} | Read | Gem | Candidate | Knowledge |"
                  " Walked out | Bypassed | Retired |", "|---|---|---|---|---|---|---|---|"]
        lines += [f"| {_cell(group['name'])} | {group['read']} | {group['gem']} | {group['candidate']} |"
                  f" {group['knowledge']} | {group['walked_out']} | {group['bypassed']} | {group['retired']} |"
                  for group in result["groups"][dimension]]
        lines.append("")
    lines.append(f"Proven sinks with no control in front: {result['sinks']} (listed on `controls.py board`).")
    return "\n".join(lines) + "\n"


def add_text(controls: ControlStore, result: dict) -> str:
    """What `add` did and what to do next, in a few lines an agent can act on."""
    record = controls.require(result["id"])
    if result["filed"]:
        lines = [f"filed {result['id']}: a stub card (layer, consumer and payoff unknown until you know them)"]
        if result["similar"]:
            lines.append("maybe the same control as: " + "; ".join(
                f"{item['id']} (shared: {', '.join(item['shared'])})" for item in result["similar"])
                + ". If so, log on that card from now on and retire this one as a duplicate.")
    else:
        lines = [f"matched {result['id']} ({', '.join(result['reasons'])})"
                 + (f"; filled {', '.join(result['filled'])}" if result["filled"] else "")]
        lines += [f"kept the card's {key}: {value} (change it with controls.py record --reason)"
                  for key, value in result["kept"].items()]
        if not result["logged"]:
            lines.append("this run already logged it at this URL, so no new observation was written")
    if record.get("status") in CLOSED_STATUSES:
        lines.append(f"this card is {record['status']}; if the control is back, reopen it: controls.py record --name"
                     f" {result['id']} --status open --reason \"<what changed>\"")
    lines.append(f"next: put \"control_id\": \"{result['id']}\" and a \"verdict\" ({', '.join(VERDICTS)}) on the"
                 " attempts it stopped")
    if record.get("bypass") == "chain" and not (record.get("next_hop") or record.get("next_control")):
        lines.append("chain: say what the next hop needs with --next, or link the next card with --next-control")
    if record.get("unsure") and record.get("status") not in CLOSED_STATUSES:
        lines.append("unsure: listed apart on the board until someone confirms it (record --sure) or retires it")
    return "\n".join(lines)


def reconcile_text(result: dict) -> str:
    """What `reconcile` found: a header with the filters, then one block per flagged card."""
    filters = result.get("filters") or {}
    runs = ", ".join(filters.get("runs") or []) or "any"
    ids = ", ".join(filters.get("ids") or []) or "any"
    scope = f"Reconcile ({result.get('program', '')}; run {runs}; id {ids}): "
    checked = result.get("checked", 0)
    cards = result.get("cards") or []
    if not checked:
        return scope + "no cards matched.\n"
    if not cards:
        return scope + f"all {checked} checked card(s) are reconciled.\n"
    lines = [scope + f"{len(cards)} of {checked} card(s) need reconciliation"
                      f" ({result.get('issue_count', 0)} issue(s))"]
    for card in cards:
        lines.append(f"- {card['id']} ({card.get('status', 'open')}; {card.get('name', card['id'])})")
        for issue in card.get("issues") or []:
            lines.append(f"  - [{issue['code']}] {issue['message']}")
    return "\n".join(lines) + "\n"


def _raw_control_from_args(args: argparse.Namespace) -> str | None:
    if getattr(args, "raw_control", None) is not None:
        return _raw_control(args.raw_control)
    path = getattr(args, "raw_control_file", None)
    if not path:
        return None
    try:
        text = Path(path).read_bytes().decode("utf-8")
    except OSError as exc:
        raise ValueError(f"--raw-control-file could not be read: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"--raw-control-file is not UTF-8: {exc}") from exc
    return _raw_control(text)


def _existing_card(controls: ControlStore, wanted: str) -> str:
    """Return a card ID, or name the closest cards when the wanted one is not filed."""
    if not wanted.strip():
        raise ValueError("show needs a control ID or name; find one with `controls.py match --text <words>`")
    try:
        return controls.require(wanted)["id"]
    except ValueError:
        near = [row["id"] for row in controls.match(text=wanted.replace("-", " "))[:3]]
        if near:
            raise ValueError(f"unknown control: {wanted}; closest cards: {', '.join(near)}") from None
        raise


def _store(args: argparse.Namespace) -> ControlStore:
    store = MapStore(args.program, family=args.family, lane=args.lane, root=args.root)
    # `add` is the only command that can start a program's MapStore, and it checks everything first.
    if args.command != "add" and not store.maps_root.is_dir():
        # a mapped program with no behaviors yet reads as empty; a missing MapStore is usually a typo
        raise ValueError(f"no MapStore behaviors for program {args.program!r}: no MapStore at {store.maps_root}")
    return ControlStore(store)


def parser() -> argparse.ArgumentParser:
    p = AgentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subs = p.add_subparsers(dest="command", required=True)

    def common(s: argparse.ArgumentParser) -> None:
        s.add_argument("--program", required=True)
        s.add_argument("--family", default="web_bounty")
        s.add_argument("--lane", default="web")
        s.add_argument("--root", default=None)

    def author(s: argparse.ArgumentParser) -> None:
        s.add_argument("--agent", default="ghost")
        s.add_argument("--run-id", default=None)
        s.add_argument("--model-id", default=None)

    def bypass_fields(s: argparse.ArgumentParser) -> None:
        s.add_argument("--bypass", choices=BYPASS_KINDS,
                       help="What getting past it gets you: immediate (the bypass is the bug), chain (one hop of a"
                            " longer chain; say what comes next with --next or --next-control), or unknown")
        s.add_argument("--next", dest="next_hop", default=None,
                       help="For a chain hop: what the next hop needs, e.g. 'a page script that acts on data-*"
                            " attributes'")
        s.add_argument("--next-control", default=None,
                       help="For a chain hop: the card ID of the next hop, linking the cards into one chain")

    record = subs.add_parser("record", aliases=["update", "write", "create"], help="Create a control or update its classification")
    common(record); author(record)
    record.add_argument("--name", required=True, help="Stable control name; its slug is the control ID")
    record.add_argument("--observation", action="append", default=[],
                        help="MapStore observation path that evidences the control; repeat; merged with existing")
    record.add_argument("--anchor", action="append", default=None,
                        help="Feature, component, or parameter the control guards; repeat; merged")
    record.add_argument("--layer", choices=LAYERS)
    record.add_argument("--mechanism", action="append", choices=MECHANISMS, default=None,
                        help="Repeat for several; replaces the stored list")
    record.add_argument("--origin", choices=ORIGINS)
    record.add_argument("--library", help="Library or vendor name when origin is library or vendor")
    record.add_argument("--visibility", choices=VISIBILITIES)
    record.add_argument("--code-ref", help="Where the control's code is, e.g. chunk file and function")
    record.add_argument("--consumer", help="What sits behind the control; 'unknown' allowed")
    record.add_argument("--payoff", help="What getting past it buys; 'unknown' allowed")
    record.add_argument("--class", dest="vuln_class",
                        help="Vulnerability class or alias from agents/class-skills.json, e.g. stored-xss, ssrf")
    record.add_argument("--description",
                        help="What the control actually is, in plain words: 'DOMPurify 3.x on comment bodies',"
                             " not 'allowlist'")
    record.add_argument("--stops", help="What it stops, e.g. 'scripts, event handlers, javascript: links'")
    record.add_argument("--gives", help="What getting past it gives, in chain words (agents/gadget_chain.py), e.g."
                                        " 'xss@www.example.com' or 'internal-read'; 'none' with --gives-reason;"
                                        " 'unknown'")
    record.add_argument("--gives-reason", help="Required with --gives none: the evidence that it buys nothing")
    record.add_argument("--severity", choices=SEVERITIES,
                        help="Estimated severity of what getting past it leads to (bypass-board.md)")
    record.add_argument("--impact", choices=SEVERITIES, help="Deprecated: the old name for --severity")
    record.add_argument("--victim-action", help="What the victim must do: zero-click, clicks a link, visits a page")
    record.add_argument("--difficulty", choices=DIFFICULTIES,
                        help="First-glance bypass difficulty; defaults from the rubric (bypass-board.md)")
    record.add_argument("--approach", choices=APPROACHES, help="How a campaign attacks it; defaults from the rubric")
    record.add_argument("--difficulty-note",
                        help="Evidence behind the difficulty; required to override the rubric, e.g."
                             " 'about 2,000 candidates offline, 0 fired'")
    record.add_argument("--decides-by", choices=DECIDES_BY[:-1],
                        help="What decides which input gets through; adds the mechanisms it is read from"
                             " (bypass-board.md, Shape and the gem gate)")
    record.add_argument("--behind", choices=BEHIND, help="What sits behind it: raw, encoded, sanitized, or"
                                                         " transformed-after (a later decode, markdown, templating)")
    record.add_argument("--reach", choices=REACH, help="Proof state: hypothetical, sink-proven, or reach-proven (the"
                                                       " input is proven to reach the sink)")
    record.add_argument("--reach-evidence", help="Required with --reach sink-proven or reach-proven: the Attempt ID"
                                                 " or MapStore path that proves it")
    record.add_argument("--sink", help="MapStore path of the stored gadget this control guards (its sink)")
    record.add_argument("--delivery", choices=DELIVERIES, help="How a victim receives it: cross-user-stored, link,"
                                                               " or self-only")
    record.add_argument("--feedback", choices=FEEDBACKS, help="How fast a test shows its result: instant (or a"
                                                              " preview), slow, or human-queue")
    record.add_argument("--gate", action="append", choices=COST_GATES, default=None,
                        help="What a test costs to run: paid-plan, captcha, human-action, approval, other, or none;"
                             " repeat; replaces the stored list")
    record.add_argument("--research-card", help="ResearchMap card ID for portable bypass knowledge")
    record.add_argument("--status", choices=STATUSES)
    record.add_argument("--summary", help="One-line card summary; generated when omitted")
    raw = record.add_mutually_exclusive_group()
    raw.add_argument("--raw-control", default=None,
                     help="Exact observed control value (e.g. the raw CSP header); stored verbatim")
    raw.add_argument("--raw-control-file", default=None,
                     help="Read the exact observed control value verbatim from a UTF-8 file")
    record.add_argument("--reason", help="Required when changing a field that already has a value")
    record.add_argument("--adopt", action="store_true",
                        help="Turn an existing application behavior with this name into a control card")
    bypass_fields(record)
    sure = record.add_mutually_exclusive_group()
    sure.add_argument("--unsure", dest="unsure", action="store_const", const=True, default=None,
                      help="Not sure this is a security control yet: listed apart on the board, never ranked")
    sure.add_argument("--sure", dest="unsure", action="store_const", const=False,
                      help="It is a security control after all (needs --reason when the card was unsure)")

    add = subs.add_parser("add", help="Log a control in one call: join its card, or file a stub with what you know")
    common(add); author(add)
    add.add_argument("--url", required=True, help="Full URL where the control acted")
    add.add_argument("--stops", required=True, help="What it blocked, e.g. 'script tags in the bio field'")
    add.add_argument("--name", default=None,
                     help="Short stable name, e.g. 'help search sanitizer', or an existing card ID; the same name is"
                          " the same card. Defaults to the host and --stops")
    add.add_argument("--layer", choices=LAYERS, default=None, help="Which part acted, when you know it")
    add.add_argument("--class", dest="vuln_class", default=None, help="The class it guards, e.g. xss, ssrf, lfi")
    add.add_argument("--gives", default=None, help="What getting past it gives, in chain words, when you know it")
    add.add_argument("--unsure", action="store_true",
                     help="Not sure this is a security control: logged and listed apart, never ranked")
    raw = add.add_mutually_exclusive_group()
    raw.add_argument("--raw-control", default=None,
                     help="Exact observed control value (e.g. the raw CSP header); stored verbatim")
    raw.add_argument("--raw-control-file", default=None,
                     help="Read the exact observed control value verbatim from a UTF-8 file")
    add.add_argument("--json", action="store_true")
    bypass_fields(add)
    add.set_defaults(bypass="unknown")

    observe = subs.add_parser("observe", help="Append one input -> outcome row to a control's matrix")
    common(observe); author(observe)
    observe.add_argument("--id", required=True)
    observe.add_argument("--input", required=True, help="Sanitized input or input class, e.g. 'raw <'")
    observe.add_argument("--outcome", required=True, choices=OUTCOMES)
    observe.add_argument("--output", default="", help="What came back, sanitized")
    observe.add_argument("--context", default="", help="Position or parameter, e.g. 'callback param'")
    observe.add_argument("--attempt", default="", help="Attempt ID holding the exact request")
    observe.add_argument("--note", default="")
    observe.add_argument("--supersedes", default="", help="Matrix row ID this row corrects; the old row is hidden")

    family = subs.add_parser("family", help="Log a bypass family as open or walked")
    common(family); author(family)
    family.add_argument("--id", required=True)
    family.add_argument("--name", required=True, help="Family name, e.g. 'newline anchoring'")
    family.add_argument("--state", required=True, choices=FAMILY_STATES)
    family.add_argument("--result", default="", help="Required for walked-*: what came back")
    family.add_argument("--next", dest="next_check", default="", help="Required for open: the test to send")
    family.add_argument("--attempt", default="")
    family.add_argument("--mismatch", default="",
                        help="For a parser-mismatch family: the two parsers that disagree, e.g. 'validator: WHATWG"
                             " URL; fetcher: another URL parser'")

    show = subs.add_parser("show", aliases=["get", "card", "read"], help="Print one control card with its linked observations and leads")
    common(show)
    show.add_argument("card", nargs="?", default="", help="Control ID or name, as printed by board or match")
    show.add_argument("--id", "--name", "--control-id", "--control", "--card", dest="id", default="", help="Same as the positional control")
    show.add_argument("--json", action="store_true")

    queue = subs.add_parser("queue", help="Rank controls worth a dedicated bypass campaign")
    common(queue)
    queue.add_argument("--class", dest="vuln_class", default=None, help="Only controls guarding this class or alias")
    queue.add_argument("--limit", type=int, default=20, help="Rows to print; the total is always shown (default 20)")
    queue.add_argument("--include-closed", action="store_true")
    queue.add_argument("--json", action="store_true")

    board = subs.add_parser("board", aliases=["list"], help="What can we bypass? One ranked table of controls, with a suggested pick")
    common(board)
    board.add_argument("--run-id", action="append", default=None,
                       help="Only controls this run wrote to, logged on, evidenced, or linked a lead to; repeat for"
                            " several runs, e.g. one per Bunny worker")
    board.add_argument("--class", dest="vuln_class", default=None,
                       help="A class (every alias under it) or one alias from agents/class-skills.json")
    board.add_argument("--host", default=None, help="Only controls evidenced on this host; *.example.com allowed")
    board.add_argument("--include-closed", action="store_true", help="Also list bypassed and retired controls")
    board.add_argument("--json", action="store_true")

    match = subs.add_parser("match", aliases=["search", "find"], help="Find the existing card for a control before filing a new one")
    common(match)
    match.add_argument("--url", default=None, help="URL where the control acted")
    match.add_argument("--host", default=None, help="Host where the control acted")
    match.add_argument("--layer", choices=LAYERS, default=None)
    match.add_argument("--anchor", action="append", default=None, help="Feature, component, or parameter; repeat")
    match.add_argument("words", nargs="*", help="Same as --text")
    match.add_argument("--text", "--query", "--stops", "--name", dest="text", default=None, help="Words from what it is or what it stops, e.g. 'callback charset'")
    match.add_argument("--library", default=None, help="Vendor or library name, e.g. DOMPurify")
    match.add_argument("--json", action="store_true")

    weak = subs.add_parser("weak-points", help="Where the app is soft and where it holds: cards by layer, host, stack")
    common(weak)
    weak.add_argument("--class", dest="vuln_class", default=None, help="Only controls guarding this class or alias")
    weak.add_argument("--json", action="store_true")

    reconcile = subs.add_parser("reconcile", help="Audit post-bypass evidence against card status, shape axes and"
                                                 " next-hop links")
    common(reconcile)
    reconcile.add_argument("--run-id", action="append", default=None,
                           help="Only controls this run wrote to, logged on, evidenced, or linked a lead to; repeat"
                                " for several runs")
    reconcile.add_argument("--id", action="append", default=None,
                           help="Only this control card id; repeat")
    reconcile.add_argument("--json", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        controls = _store(args)
        if args.command == "record":
            fields = {"layer": args.layer, "origin": args.origin, "library": _one_line(args.library, "--library"),
                      "visibility": args.visibility, "code_ref": _one_line(args.code_ref, "--code-ref"),
                      "consumer": _one_line(args.consumer, "--consumer"), "payoff": _one_line(args.payoff, "--payoff"),
                      "severity": args.severity, "impact": args.impact,
                      "research_card": _one_line(args.research_card, "--research-card"), "status": args.status,
                      "vuln_class": args.vuln_class, "description": _one_line(args.description, "--description"),
                      "stops": _one_line(args.stops, "--stops"), "gives": _one_line(args.gives, "--gives"),
                      "gives_reason": _one_line(args.gives_reason, "--gives-reason"),
                      "victim_action": _one_line(args.victim_action, "--victim-action"),
                      "difficulty": args.difficulty, "approach": args.approach,
                      "difficulty_note": _one_line(args.difficulty_note, "--difficulty-note"),
                      "decides_by": args.decides_by, "behind": args.behind, "reach": args.reach,
                      "reach_evidence": _one_line(args.reach_evidence, "--reach-evidence"),
                      "sink": _one_line(args.sink, "--sink"), "delivery": args.delivery, "feedback": args.feedback,
                      "gates": args.gate, "bypass": args.bypass, "next_hop": _one_line(args.next_hop, "--next"),
                      "next_control": _one_line(args.next_control, "--next-control"), "unsure": args.unsure,
                      "raw_control": _raw_control_from_args(args)}
            path = controls.record(name=args.name, observation_paths=args.observation, anchors=args.anchor,
                                   fields=fields, mechanisms=args.mechanism,
                                   summary=_one_line(args.summary, "--summary"), reason=args.reason,
                                   agent=args.agent, run_id=args.run_id, model_id=args.model_id,
                                   adopt=args.adopt)
            print(path.relative_to(controls.store.maps_root).as_posix())
            note = controls.chain_note(args.name)
            if note:
                print(f"next: {note}")
            if reads_as_challenge(controls.require(args.name)):
                print("note: the description reads like a CAPTCHA or bot challenge, so the board treats it as not a"
                      " target (captcha-policy). Add --mechanism challenge if it is one; reword the description if"
                      " it only mentions one.", file=sys.stderr)
        elif args.command == "observe":
            row = controls.observe(args.id, input_text=args.input, outcome=args.outcome, output=args.output,
                                   context=args.context, attempt=args.attempt, note=args.note,
                                   supersedes=args.supersedes, agent=args.agent, run_id=args.run_id,
                                   model_id=args.model_id)
            print(row["id"])
        elif args.command == "family":
            row = controls.family(args.id, name=args.name, state=args.state, result=args.result,
                                  next_check=args.next_check, attempt=args.attempt, mismatch=args.mismatch,
                                  agent=args.agent, run_id=args.run_id, model_id=args.model_id)
            print(row["id"])
            if args.state == "walked-positive":
                card_name = controls.require(args.id).get("name", args.id)
                run = args.run_id or "<run>"
                print(f"hint: walked-positive is recorded on `{args.id}` — reconcile the card with"
                      f" `controls.py record --program {args.program} --name \"{card_name}\" --status bypassed"
                      " --bypass immediate|chain --gives <term> --behind raw|transformed-after|encoded|sanitized"
                      " --reach sink-proven|reach-proven --reach-evidence <Attempt ID or MapStore path>"
                      " --delivery cross-user-stored|link|self-only"
                      f" --reason \"<why>\" --run-id {run}`; if only this hop fell, file the remaining gate with"
                      f" `controls.py add` and link this card to it with `controls.py record --name"
                      f" \"{card_name}\" --next-control <card-id> --reason \"<why>\" --run-id {run}`; then run"
                      f" `controls.py reconcile --program {args.program} --run-id {run}`.")
        elif args.command == "add":
            result = controls.add(url=args.url, stops=args.stops, bypass=args.bypass, name=args.name,
                                  next_hop=args.next_hop, next_control=args.next_control, unsure=args.unsure,
                                  layer=args.layer, vuln_class=args.vuln_class, gives=_one_line(args.gives, "--gives"),
                                  raw_control=_raw_control_from_args(args),
                                  agent=args.agent, run_id=args.run_id, model_id=args.model_id)
            if args.json:
                print(json.dumps({**result, "path": str(result["path"]) if result["path"] else None}, indent=2))
            else:
                print(add_text(controls, result))
        elif args.command == "show":
            detail = controls.detail(_existing_card(controls, args.id or args.card))
            if args.json:
                print(json.dumps(detail, indent=2, ensure_ascii=False))
            else:
                print(f"# {detail['name']}  [{detail['id']}]")
                print(controls.render(detail).rstrip())
                print("\nEvidence observations:")
                for path in detail["observation_paths"]:
                    current = detail.get("superseded_observations", {}).get(path)
                    print(f"- {path}" + (f" | superseded; read {current}" if current else ""))
                print("Linked observations (map_store.py write --behavior):")
                for entry in detail["observations"]:
                    print(f"- {entry.get('path')} | {entry.get('status', '')} | {entry.get('title', '')}")
                if not detail["observations"]:
                    print("(none)")
                print("Linked leads (leads.py create --control):")
                for entry in detail["leads"]:
                    print(f"- {entry.get('path')} | {entry.get('status', '')} | {entry.get('title', '')}")
                if not detail["leads"]:
                    print("(none)")
                if detail.get("computed"):
                    print(show_computed(detail["computed"]), end="")
        elif args.command == "board":
            board = controls.board(run_ids=args.run_id, vuln_class=args.vuln_class, host=args.host,
                                   include_closed=args.include_closed)
            if args.json:
                print(json.dumps({"program": args.program, **board}, indent=2, ensure_ascii=False))
            else:
                print(board_markdown(board, program=args.program,
                                     filters={"run": ", ".join(args.run_id or []), "class": args.vuln_class,
                                              "host": args.host,
                                              "including": "closed" if args.include_closed else ""},
                                     run_ids=args.run_id),
                      end="")
        elif args.command == "match":
            matches = controls.match(url=args.url, host=args.host, layer=args.layer, anchors=args.anchor,
                                     text=" ".join(filter(None, [args.text, *args.words])) or None,
                                     library=args.library)
            if args.json:
                print(json.dumps(matches, indent=2, ensure_ascii=False))
            else:
                print(match_text(matches), end="")
        elif args.command == "weak-points":
            result = controls.weak_points(vuln_class=args.vuln_class)
            if args.json:
                print(json.dumps({"program": args.program, **result}, indent=2, ensure_ascii=False))
            else:
                print(weak_points_markdown(result, program=args.program), end="")
        elif args.command == "reconcile":
            result = controls.reconcile(run_ids=args.run_id, ids=args.id)
            if args.json:
                print(json.dumps(result, indent=2, ensure_ascii=False))
            else:
                print(reconcile_text(result), end="")
        else:
            if args.limit < 1:
                raise ValueError("--limit must be positive")
            rows = controls.queue(include_closed=args.include_closed, vuln_class=args.vuln_class)
            total, rows = len(rows), rows[:args.limit]
            if len(rows) < total:
                print(f"showing {len(rows)} of {total} controls; raise --limit for the rest", file=sys.stderr)
            if args.json:
                print(json.dumps(rows, indent=2, ensure_ascii=False))
            elif not rows:
                print("(no open controls)")
            else:
                for row in rows:
                    if row["open_families"]:
                        top = row["open_families"][0]["next"]
                    else:
                        top = "no open family; log one or set --status" if row["walked_count"] else "log the first family"
                    print(f"{row['id']} | {row.get('layer', '')} | severity {row.get('severity') or '-'} | "
                          f"{row.get('visibility') or '-'} | {row.get('origin') or '-'} | "
                          f"walked {row['walked_count']} open {len(row['open_families'])} | next: {top}")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    run_cli(main)
