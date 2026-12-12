#!/usr/bin/env python3
"""Control records: one canonical MapStore card per defense.

A control is a filter, sanitizer, encoder, validator, allowlist, WAF rule, CSP,
or other enforcement point that stopped a test. Its card is a MapStore
Application Behavior with kind ``control``, so the existing behavior query,
observation links and ``behavior show`` all see it. This module adds what a
plain behavior body cannot: a structured classification, an append-only
behavior matrix (input -> outcome) and bypass-family log that many agents add
to without rewriting each other, a ranked queue of controls worth a dedicated
bypass campaign, and the bypass board: one table answering "what can we
bypass?" (class, what getting past it gives and its estimated severity, how
hard the bypass looks, what the control actually is, what it stops).

Ownership, so nothing is written twice:
- exact payloads and requests stay in Attempts; rows here carry the Attempt ID;
- surface facts stay in MapStore observations, linked as evidence (``--observation``)
  or by ``map_store.py write --behavior <control-id>``;
- a bypass question worth a goal run is a Lead created with ``leads.py create --control``;
- portable, cross-program bypass knowledge for a library or vendor control is a
  ResearchMap card, referenced here by ``--research-card``;
- what getting past the control gives uses the gadget chain words
  (agents/gadget_chain.py), so the board can follow stored gadgets to a payout.

The board's doctrine (columns, difficulty rubric, naming rule, severity
estimate) lives in skills/bypass/references/bypass-board.md.
"""
from __future__ import annotations

import argparse
import fcntl
import functools
import json
import re
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.gadget_chain import (  # noqa: E402
    PRECONDITIONS, hosts_compatible, parse_gives, satisfies, term_host, term_word,
)
from agents.map_store import BEHAVIORS_DIR, MapStore, _atomic_write_text, iso_now, slugify  # noqa: E402

CONTROL_KIND = "control"
CONTROL_FILE = "control.json"
ROWS_FILE = "control_rows.jsonl"
LOCK_FILE = ".control.lock"
CLASS_SKILLS = ROOT / "agents" / "class-skills.json"

# `authorization` is for a check tested between owned accounts/objects (idor-live-policy);
# a 403 on a non-owned user's object is never a bypass target (live-testing boundary 2).
LAYERS = ("edge-waf", "route-matcher", "authorization", "input-validator", "sanitizer",
          "output-encoder", "csp", "browser", "framework", "model", "third-party", "unknown")
# `challenge` marks a CAPTCHA, bot or managed challenge in our testing's way: not a bypass target (captcha-policy).
MECHANISMS = ("allowlist", "blocklist", "strip", "encode", "canonicalize", "truncate", "challenge",
              "length-cap", "reject", "rewrite", "unknown")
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

# Fields `record` may set; the value of each is a plain string or a list of strings.
SCALAR_FIELDS = ("layer", "origin", "library", "visibility", "code_ref", "consumer",
                 "payoff", "severity", "research_card", "status", "vuln_class", "description",
                 "stops", "gives_reason", "victim_action", "difficulty", "approach", "difficulty_note")
LIST_FIELDS = ("mechanisms", "gives")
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
# Chain words that are a payout on their own; the board follows stored gadgets to one.
# Most valuable first: the board leads with the best payout a row reaches.
PAYOUT_WORDS = ("rce", "ato", "token-theft", "2fa-control", "cross-account-write", "cross-account-read",
                "privilege", "internal-read", "file-write", "file-read", "data-leak", "payment")
PAYOUT_RANK = {word: index for index, word in enumerate(PAYOUT_WORDS)}
# Plain words for the "You get" column; other chain words print with spaces for dashes.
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


def _behavior_body(text: str) -> str:
    """The free-text body of a behavior file, without MapStore's generated header."""
    _, marker, rest = text.partition("\nUpdated: ")
    return rest.partition("\n")[2].strip() if marker else text.strip()


def _class_key(value: str) -> str:
    return "-".join(str(value).strip().lower().replace("_", " ").split())


@functools.lru_cache(maxsize=1)
def class_labels() -> dict[str, str]:
    """Class name or alias -> canonical class, from agents/class-skills.json."""
    classes = json.loads(CLASS_SKILLS.read_text(encoding="utf-8"))["classes"]
    return {_class_key(label): name for name, spec in classes.items()
            for label in [name, *(spec.get("aliases") or [])]}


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
        path = self._dir(control_id) / CONTROL_FILE
        if not path.exists():
            return {}
        return _migrate(json.loads(path.read_text(encoding="utf-8")))

    def _read_rows(self, control_id: str) -> list[dict]:
        path = self._dir(control_id) / ROWS_FILE
        if not path.exists():
            return []
        rows = []
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue  # a torn line from a synced copy must not hide every other row
            if isinstance(row, dict) and row.get("id"):
                rows.append(row)
        return rows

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

    def _behavior_entry(self, control_id: str) -> dict:
        return next((entry for entry in self.store.query_behaviors() if entry.get("id") == control_id), {})

    def require(self, control_id: str) -> dict:
        key = slugify(control_id)
        record = self._read_record(key)
        if not record:
            raise ValueError(f"unknown control: {control_id}; create it with `controls.py record`")
        return record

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
        unknown_fields = set(fields) - set(SCALAR_FIELDS)
        fields = {key: _one_line(value, key) if isinstance(value, str) else value for key, value in fields.items()}
        if unknown_fields:
            raise ValueError("unknown control field(s): " + ", ".join(sorted(unknown_fields)))
        values = {key: value for key, value in fields.items() if value is not None}
        for key, allowed in (("layer", LAYERS), ("origin", ORIGINS), ("visibility", VISIBILITIES),
                             ("severity", SEVERITIES), ("status", STATUSES), ("difficulty", DIFFICULTIES),
                             ("approach", APPROACHES)):
            if key in values:
                values[key] = _choice(values[key], allowed, key)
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

        def prepare(existing: dict) -> list[str]:
            """Validate before anything is written; returns the full evidence list."""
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
            default, overrides = _rubric_overrides(merged)
            noted = values.get("difficulty_note") or (merged.get("difficulty_note")
                                                      and default and merged.get("overrides_rule") == default[2])
            if default and overrides and not noted:
                raise ValueError(f"the rubric says {default[0]} by {default[1]} ({default[2]}) and the card would say "
                                 + " by ".join(overrides.values()) + "; pass --difficulty-note with the evidence"
                                 " (an old version, what was already thrown), or follow the rubric with --difficulty"
                                 f" {default[0]} --approach {default[1]}")
            self._check_evidence(paths)
            return paths

        prepare(self._read_record(control_id))  # fail before the lock creates anything
        with self._locked(control_id):
            existing = self._read_record(control_id)
            all_paths = prepare(existing)
            if plain and not existing:
                anchors = [*(plain.get("anchors") or []), *(anchors or [])]
                values.setdefault("adopted_tags", plain.get("tags", []))
                if summary is None and plain.get("summary"):
                    summary = plain["summary"]
                values.setdefault("background", "Adopted from behavior kinds "
                                  + ", ".join(plain.get("kinds", [])) + ".\n" + _behavior_body(
                                      (self.store.maps_root / plain["path"]).read_text(encoding="utf-8")))
            changes = {key: (existing[key], value) for key, value in values.items()
                       if key not in ("background", "adopted_tags") and existing.get(key) not in (None, "", [], value)}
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
                agent: str, run_id: str | None) -> dict:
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
                                             "supersedes": supersedes, "agent": agent, "run_id": run_id or ""})
                self._publish(record, agent=agent, run_id=run_id)
            return row

    def family(self, control_id: str, *, name: str, state: str, result: str = "",
               next_check: str = "", attempt: str = "", agent: str, run_id: str | None) -> dict:
        """Log a bypass family as open (with its next check) or walked (with its result)."""
        key = slugify(control_id)
        self.require(key)  # before locking, so an unknown ID leaves nothing behind
        state = _choice(state, FAMILY_STATES, "family state")
        name = _one_line(name, "--name", required=True)
        result = _one_line(result, "--result") or ""
        next_check = _one_line(next_check, "--next") or ""
        attempt = _one_line(attempt, "--attempt") or ""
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
                                             "result": result, "next": next_check,
                                             "attempt": attempt, "agent": agent, "run_id": run_id or ""})
                self._publish(record, agent=agent, run_id=run_id)
            return row

    # -- reads -----------------------------------------------------------------

    def families(self, control_id: str) -> dict[str, dict]:
        """Current state of each family: the latest row for that family name wins."""
        current: dict[str, dict] = {}
        for row in self._read_rows(slugify(control_id)):
            if row.get("type") == "family":
                current[row["family"].lower()] = row
        return current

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
        key = slugify(control_id)
        record = self.require(key)
        return {**record, "matrix": self.matrix(key), "families": list(self.families(key).values()),
                "revisions": [row for row in self._read_rows(key) if row.get("type") == "revision"],
                **self.links(key)}

    def queue(self, *, include_closed: bool = False) -> list[dict]:
        """Controls worth a bypass campaign, best first.

        CAPTCHA and bot-challenge cards are left out. Order: open before
        not-bypassed, then estimated severity, then whether
        we hold its code, then how custom it is (hand-rolled before library before
        vendor), then the most open families. Bypassed and retired controls leave the
        queue unless asked for.
        """
        rows = [{**record, "open_families": open_families, "walked_count": len(walked)}
                for _entry, record, open_families, walked in self._cards(include_closed=include_closed)
                if not is_challenge(record)]  # not a bypass target (captcha-policy)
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

    def board(self, *, run_ids: list[str] | None = None, vuln_class: str | None = None, host: str | None = None,
              include_closed: bool = False) -> dict:
        """The bypass board: every open control as one ranked row, plus a suggested pick.

        Order: rows whose bypass buys nothing last; otherwise estimated severity,
        then easiest bypass, then custom before library before vendor, code in
        hand before black box, open before not-bypassed, most open families.
        ``run_ids`` keeps controls any of those runs wrote to, logged rows on,
        evidenced, or linked a lead or observation to; ``vuln_class`` takes a
        class (every alias under it) or one alias; ``host`` matches the card's
        evidence URLs (``*.d`` allowed).
        """
        wanted_runs = {run for run in run_ids or [] if run}
        wanted_class = class_label(vuln_class) if vuln_class else ""
        class_names = set(class_labels().values())
        host = str(host or "").strip().lower()
        host = (urlsplit(host if "//" in host else f"//{host}").hostname or "") if host else ""
        gadgets = [entry for entry in self.store.query(tags=["gadget"], statuses=list(LIVE_GADGET_STATUSES))
                   if entry.get("gives")]
        linked: dict[str, list[dict]] = {}
        observations: dict[str, dict] = {}
        if wanted_runs:
            for entry in self.store.query(include_archived=True):
                observations[str(entry.get("path"))] = entry
                for behavior in entry.get("behaviors", []):
                    linked.setdefault(behavior, []).append(entry)
        rows, counts = [], {"open": 0, "closed": 0}
        for entry, record, open_families, walked in self._cards(include_closed=True):
            closed = record.get("status") in CLOSED_STATUSES
            counts["closed" if closed else "open"] += 1
            if closed and not include_closed:
                continue
            evidence = [observations[path] for path in record.get("observation_paths", []) if path in observations]
            if wanted_runs and not wanted_runs & self._run_ids(record, entry,
                                                               [*linked.get(record["id"], []), *evidence]):
                continue
            label = record.get("vuln_class", "")
            if wanted_class and not (label == wanted_class or (wanted_class in class_names
                                                               and class_labels().get(label) == wanted_class)):
                continue
            if host and not any(hosts_compatible(host, (urlsplit(url).hostname or "").lower())
                                for url in entry.get("urls", [])):
                continue
            rows.append(_board_row(record, open_families, walked, gadgets))
        rows.sort(key=_board_key)
        return {"rows": rows, "suggested": _suggest(rows), "open": counts["open"], "closed": counts["closed"]}

    def _run_ids(self, record: dict, entry: dict, related: list[dict]) -> set[str]:
        """Runs that wrote the card, logged a row on it, or wrote an observation or lead it cites or that cites it."""
        runs = {*record.get("run_ids", []), entry.get("run_id", ""),
                *(row.get("run_id", "") for row in self._read_rows(record["id"])),
                *(item.get("run_id", "") for item in related)}
        return runs - {""}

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
                  + (f" (attempt {row['attempt']})" if row.get("attempt") else "") for row in walked] or ["(none)"]
        lines += ["", "Bypass families open:"]
        lines += [f"- {row['family']} — next: {row['next']}" for row in open_rows] or ["(none logged)"]
        revisions = [row for row in self._read_rows(key) if row.get("type") == "revision"]
        if revisions:
            lines += ["", "Revisions:"]
            lines += [f"- {row['timestamp']} {row['field']}: {row['old']} -> {row['new']} ({row['reason']})"
                      for row in revisions]
        if record.get("background"):
            lines += ["", "Background (notes from the behavior this card adopted):", record["background"]]
        return "\n".join(lines) + "\n"


# -- bypass board ------------------------------------------------------------------

# The board cuts a card's difficulty note to this many words; `show` and --json keep it whole.
BOARD_NOTE_WORDS = 12

APPROACH_NEXT = {
    "grind-payloads": "log the first family and grind payloads (offline first when the code is in hand)",
    "parser-differential": "lift the code into an offline harness and test candidates against it",
    "parser-differential/black-box": "build its input -> outcome matrix one property at a time (character"
                                     " class, encoding depth, decode order, position) to find the differential",
    "seams": "check its version and config, output changed after it runs, and allowed input another part"
             " turns dangerous",
    "go-around": "look for a later decode, a context mismatch, or another reader or writer of the value",
}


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


def _board_row(record: dict, open_families: list[dict], walked: list[dict], gadgets: list[dict]) -> dict:
    default = rubric(record)
    difficulty = record.get("difficulty") or (default[0] if default else "")
    approach = record.get("approach") or (default[1] if default else "")
    raised = False
    if record.get("status") == "not-bypassed" and not record.get("difficulty") and difficulty in DIFFICULTIES[:4]:
        difficulty, raised = DIFFICULTIES[DIFFICULTY_RANK[difficulty] + 1], True  # a card's own value already counts it
    gives = record.get("gives") or []
    return {
        "id": record["id"], "name": record.get("name", record["id"]), "class": record.get("vuln_class", ""),
        "description": record.get("description", ""), "stops": record.get("stops", ""),
        "gives": gives, "gives_reason": record.get("gives_reason", ""), "payoff": record.get("payoff", ""),
        "severity": record.get("severity", ""), "victim_action": record.get("victim_action", ""),
        "difficulty": difficulty, "approach": approach, "raised": raised,
        "difficulty_source": ("card" if record.get("difficulty") or record.get("approach")
                              else "rubric" if default else ""),
        "rubric": default[2] if default else "", "difficulty_note": record.get("difficulty_note", ""),
        "origin": record.get("origin", ""), "library": record.get("library", ""),
        "visibility": record.get("visibility", ""), "status": record.get("status", "open"),
        "open_families": [row["next"] for row in open_families], "walked": len(walked),
        "worked": sum(row["state"] == "walked-positive" for row in walked),
        "no_payoff": gives == [GIVES_NONE], "not_target": is_challenge(record), "chain": chain_hints(gives, gadgets),
    }


def _board_key(row: dict) -> tuple:
    return (row["not_target"], row["no_payoff"], SEVERITY_RANK.get(row["severity"], 3),
            DIFFICULTY_RANK.get(row["difficulty"], len(DIFFICULTIES)), ORIGIN_RANK.get(row["origin"], 2),
            VISIBILITY_RANK.get(row["visibility"], 2), STATUS_RANK.get(row["status"], 2),
            -len(row["open_families"]), row["id"])


def _suggest(rows: list[dict]) -> dict | None:
    """The campaign pick, in board order, among open and not-bypassed rows: the first whose `gives`
    is known, with severity medium or above, that looks medium or easier to bypass; else the first
    with a known `gives` a payload can attack; else the first row that does not buy nothing."""
    def payoff_known(row: dict) -> bool:
        return not row["no_payoff"] and bool(row["gives"]) and row["gives"] != [GIVES_UNKNOWN]

    candidates = [row for row in rows if row["status"] not in CLOSED_STATUSES and not row["not_target"]]
    for wanted in (lambda row: (payoff_known(row) and row["severity"] in SEVERITIES[:3]
                                and row["difficulty"] in DIFFICULTIES[:3]),
                   lambda row: payoff_known(row) and row["difficulty"] != "not-by-payload",
                   lambda row: not row["no_payoff"]):
        found = next((row for row in candidates if wanted(row)), None)
        if found:
            return found
    return None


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


def you_get(row: dict, *, chain: bool = True) -> str:
    """Plain words first: the payout, its estimated severity, the victim action, then at most one chain."""
    gives = row["gives"]
    severity = f"{row['severity'].capitalize()}, est." if row["severity"] else "severity unclassified"
    if not gives:
        payoff = row["payoff"] if row["payoff"] not in ("", "unknown") else ""
        return "unclassified" + (f" ({severity}; payoff: {payoff})" if payoff else f" ({severity})")
    if gives == [GIVES_NONE]:
        return "Nothing: " + row["gives_reason"]
    if gives == [GIVES_UNKNOWN]:
        return (f"Unknown ({severity})" + (f": {row['gives_reason']}" if row["gives_reason"] else "")
                + "; bypass to find out")
    confirmed, possible = _payouts(row)
    reached = ", ".join(_plain(term) for term in gives if term_word(term) not in PAYOUT_WORDS)
    if confirmed:
        lead = _plain(confirmed[0])
    elif possible:
        lead = f"{reached}, maybe {_plain(possible[0])}"
    else:
        lead = f"{reached}, " + ("no ATO" if any(term_word(term) == "xss" for term in gives) else "no payout chain")
    text = f"{lead[0].upper()}{lead[1:]} ({severity}): {row['victim_action'] or 'victim action unclassified'}"
    gadget_hints = [hint for hint in row["chain"] if "gadget" in hint]
    if not chain or not gadget_hints or (confirmed and any("direct" in hint for hint in row["chain"])):
        return text
    best = gadget_hints[0]
    label = ("Via" if best["host_matched"] and not best["also_needs"] else
             f"Also needs {' + '.join(best['also_needs'])}" if best["also_needs"] else "Host not recorded")
    more = f" (+{len(gadget_hints) - 1} more)" if len(gadget_hints) > 1 else ""
    return f"{text}. {label}: {_short(best)}{more}"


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
    note = row["difficulty_note"].split()
    if note:
        cut = note_words is not None and len(note) > note_words
        text += "; " + " ".join(note[:note_words] if cut else note) + ("…" if cut else "")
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


def suggested_line(row: dict | None) -> str:
    if row is None:
        return "Suggested pick: none; every listed control buys nothing or is not a target."
    approach = row["approach"] + ("/black-box" if row["approach"] == "parser-differential"
                                  and row["visibility"] != "code" else "")
    nxt = row["open_families"][0] if row["open_families"] else APPROACH_NEXT.get(
        approach, "classify it (class, gives, severity, difficulty), then log the first family")
    return (f"Suggested pick: `{row['id']}` ({row['class'] or 'class unclassified'}; {you_get(row, chain=False)};"
            f" {difficulty_text(row)}). Next: {nxt}.")


def board_markdown(board: dict, *, program: str, filters: dict[str, str]) -> str:
    scope = ", ".join(f"{key} {value}" for key, value in filters.items() if value)
    title = f"## What can we bypass? {program}" + (f" ({scope})" if scope else "")
    rows = board["rows"]
    if not rows:
        if not board["open"] and not board["closed"]:
            return (f"No control cards for {program} yet. When a control stops a test, file it in the same turn:"
                    f" bbh agents/controls.py record --program {program} --name \"<what it is>\" --observation"
                    " <mapstore-path> --run-id <run> ... (map-store references/control-records.md).\n")
        closed = f" and {board['closed']} closed (--include-closed lists them)" if board["closed"] else ""
        if not scope:
            return f"No open control cards for {program}: {board['open']} open{closed}.\n"
        return (f"No control cards match {scope}; the program has {board['open']} open{closed}. Drop a filter,"
                " or file the controls this run hit (map-store references/control-records.md).\n")
    lines = [title, "", "| Class | You get (severity) | Bypass | Control | What it stops |", "|---|---|---|---|---|"]
    lines += [f"| {_cell(row['class'] or 'unclassified')} | {_cell(you_get(row))} | "
              f"{_cell(bypass_cell(row, note_words=BOARD_NOTE_WORDS))} | "
              f"{_cell(control_cell(row))} | {_cell(row['stops'] or 'unclassified')} |" for row in rows]
    unfilled = sum(1 for row in rows if not row["not_target"] and not all(
        (row["class"], row["description"], row["stops"], row["gives"], row["difficulty"],
         row["severity"] or row["no_payoff"])))
    lines += ["", suggested_line(board["suggested"]),
              "Severity is an estimate for ranking work, not a rating. Bold controls are custom."
              + (f" {unfilled} row(s) have unclassified cells: fill them with `controls.py record`."
                 if unfilled else "")]
    return "\n".join(lines) + "\n"


def _store(args: argparse.Namespace, *, write: bool) -> ControlStore:
    store = MapStore(args.program, family=args.family, lane=args.lane, root=args.root, create=write)
    if write:
        store.init()
    elif not store.maps_root.is_dir():
        # a mapped program with no behaviors yet reads as empty; a missing MapStore is usually a typo
        raise ValueError(f"no MapStore behaviors for program {args.program!r}: no MapStore at {store.maps_root}")
    return ControlStore(store)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subs = p.add_subparsers(dest="command", required=True)

    def common(s: argparse.ArgumentParser) -> None:
        s.add_argument("--program", required=True)
        s.add_argument("--family", default="web_bounty")
        s.add_argument("--lane", default="web")
        s.add_argument("--root", default=None)

    def author(s: argparse.ArgumentParser) -> None:
        s.add_argument("--agent", default="ghost")
        s.add_argument("--run-id", default=None)

    record = subs.add_parser("record", help="Create a control or update its classification")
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
    record.add_argument("--research-card", help="ResearchMap card ID for portable bypass knowledge")
    record.add_argument("--status", choices=STATUSES)
    record.add_argument("--summary", help="One-line card summary; generated when omitted")
    record.add_argument("--reason", help="Required when changing a field that already has a value")
    record.add_argument("--adopt", action="store_true",
                        help="Turn an existing application behavior with this name into a control card")
    record.add_argument("--model-id", default=None)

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

    show = subs.add_parser("show", help="Print one control card with its linked observations and leads")
    common(show)
    show.add_argument("--id", required=True)
    show.add_argument("--json", action="store_true")

    queue = subs.add_parser("queue", help="Rank controls worth a dedicated bypass campaign")
    common(queue)
    queue.add_argument("--limit", type=int, default=20)
    queue.add_argument("--include-closed", action="store_true")
    queue.add_argument("--json", action="store_true")

    board = subs.add_parser("board", help="What can we bypass? One ranked table of controls, with a suggested pick")
    common(board)
    board.add_argument("--run-id", action="append", default=None,
                       help="Only controls this run wrote to, logged on, evidenced, or linked a lead to; repeat for"
                            " several runs, e.g. one per Bunny worker")
    board.add_argument("--class", dest="vuln_class", default=None,
                       help="A class (every alias under it) or one alias from agents/class-skills.json")
    board.add_argument("--host", default=None, help="Only controls evidenced on this host; *.example.com allowed")
    board.add_argument("--include-closed", action="store_true", help="Also list bypassed and retired controls")
    board.add_argument("--json", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        controls = _store(args, write=args.command in ("record", "observe", "family"))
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
                      "difficulty_note": _one_line(args.difficulty_note, "--difficulty-note")}
            path = controls.record(name=args.name, observation_paths=args.observation, anchors=args.anchor,
                                   fields=fields, mechanisms=args.mechanism,
                                   summary=_one_line(args.summary, "--summary"), reason=args.reason,
                                   agent=args.agent, run_id=args.run_id, model_id=args.model_id,
                                   adopt=args.adopt)
            print(path.relative_to(controls.store.maps_root).as_posix())
            if reads_as_challenge(controls.require(args.name)):
                print("note: the description reads like a CAPTCHA or bot challenge, so the board treats it as not a"
                      " target (captcha-policy). Add --mechanism challenge if it is one; reword the description if"
                      " it only mentions one.", file=sys.stderr)
        elif args.command == "observe":
            row = controls.observe(args.id, input_text=args.input, outcome=args.outcome, output=args.output,
                                   context=args.context, attempt=args.attempt, note=args.note,
                                   supersedes=args.supersedes, agent=args.agent, run_id=args.run_id)
            print(row["id"])
        elif args.command == "family":
            row = controls.family(args.id, name=args.name, state=args.state, result=args.result,
                                  next_check=args.next_check, attempt=args.attempt,
                                  agent=args.agent, run_id=args.run_id)
            print(row["id"])
        elif args.command == "show":
            detail = controls.detail(args.id)
            if args.json:
                print(json.dumps(detail, indent=2, ensure_ascii=False))
            else:
                print(f"# {detail['name']}  [{detail['id']}]")
                print(controls.render(detail).rstrip())
                print("\nEvidence observations:")
                for path in detail["observation_paths"]:
                    print(f"- {path}")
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
        elif args.command == "board":
            board = controls.board(run_ids=args.run_id, vuln_class=args.vuln_class, host=args.host,
                                   include_closed=args.include_closed)
            if args.json:
                print(json.dumps({"program": args.program, **board}, indent=2, ensure_ascii=False))
            else:
                print(board_markdown(board, program=args.program,
                                     filters={"run": ", ".join(args.run_id or []), "class": args.vuln_class,
                                              "host": args.host,
                                              "including": "closed" if args.include_closed else ""}),
                      end="")
        else:
            if args.limit < 1:
                raise ValueError("--limit must be positive")
            rows = controls.queue(include_closed=args.include_closed)[:args.limit]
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
    raise SystemExit(main())
