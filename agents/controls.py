#!/usr/bin/env python3
"""Control records: one canonical MapStore card per defense.

A control is a filter, sanitizer, encoder, validator, allowlist, WAF rule, CSP,
or other enforcement point that stopped a test. Its card is a MapStore
Application Behavior with kind ``control``, so the existing behavior query,
observation links and ``behavior show`` all see it. This module adds what a
plain behavior body cannot: a structured classification, an append-only
behavior matrix (input -> outcome) and bypass-family log that many agents add
to without rewriting each other, and a ranked queue of controls worth a
dedicated bypass campaign.

Ownership, so nothing is written twice:
- exact payloads and requests stay in Attempts; rows here carry the Attempt ID;
- surface facts stay in MapStore observations, linked as evidence (``--observation``)
  or by ``map_store.py write --behavior <control-id>``;
- a bypass question worth a goal run is a Lead created with ``leads.py create --control``;
- portable, cross-program bypass knowledge for a library or vendor control is a
  ResearchMap card, referenced here by ``--research-card``.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.map_store import BEHAVIORS_DIR, MapStore, _atomic_write_text, iso_now, slugify

CONTROL_KIND = "control"
CONTROL_FILE = "control.json"
ROWS_FILE = "control_rows.jsonl"
LOCK_FILE = ".control.lock"

# `authorization` is for a check tested between owned accounts/objects (idor-live-policy);
# a 403 on a non-owned user's object is never a bypass target (live-testing boundary 2).
LAYERS = ("edge-waf", "route-matcher", "authorization", "input-validator", "sanitizer",
          "output-encoder", "csp", "browser", "framework", "model", "third-party", "unknown")
MECHANISMS = ("allowlist", "blocklist", "strip", "encode", "canonicalize", "truncate",
              "length-cap", "reject", "rewrite", "unknown")
ORIGINS = ("custom", "library", "vendor", "unknown")
VISIBILITIES = ("code", "black-box")
IMPACTS = ("high", "medium", "low")
STATUSES = ("open", "not-bypassed", "bypassed", "retired")
OUTCOMES = ("accepted", "rejected", "stripped", "encoded", "truncated", "transformed", "error")
FAMILY_STATES = ("open", "walked-negative", "walked-positive")

# Fields `record` may set; the value of each is a plain string or a list of strings.
SCALAR_FIELDS = ("layer", "origin", "library", "visibility", "code_ref", "consumer",
                 "payoff", "impact", "research_card", "status")
LIST_FIELDS = ("mechanisms",)
CLOSED_STATUSES = ("bypassed", "retired")

IMPACT_RANK = {"high": 0, "medium": 1, "": 2, "low": 3}
VISIBILITY_RANK = {"code": 0, "black-box": 1, "": 2}
ORIGIN_RANK = {"custom": 0, "library": 1, "unknown": 2, "": 2, "vendor": 3}
STATUS_RANK = {"open": 0, "not-bypassed": 1}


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
        return json.loads(path.read_text(encoding="utf-8"))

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
        unknown_fields = set(fields) - set(SCALAR_FIELDS)
        fields = {key: _one_line(value, key) if isinstance(value, str) else value for key, value in fields.items()}
        if unknown_fields:
            raise ValueError("unknown control field(s): " + ", ".join(sorted(unknown_fields)))
        values = {key: value for key, value in fields.items() if value is not None}
        for key, allowed in (("layer", LAYERS), ("origin", ORIGINS), ("visibility", VISIBILITIES),
                             ("impact", IMPACTS), ("status", STATUSES)):
            if key in values:
                values[key] = _choice(values[key], allowed, key)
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

        Order: open before not-bypassed, then impact of getting past it, then whether
        we hold its code, then how custom it is (hand-rolled before library before
        vendor), then the most open families. Bypassed and retired controls leave the
        queue unless asked for.
        """
        rows = []
        for entry in self.store.query_behaviors(kind=CONTROL_KIND):
            record = self._read_record(entry["id"])
            if not record or (record.get("status") in CLOSED_STATUSES and not include_closed):
                continue
            families = self.families(entry["id"]).values()
            open_families = [row for row in families if row["state"] == "open"]
            walked = [row for row in families if row["state"] != "open"]
            rows.append({**record, "open_families": open_families, "walked_count": len(walked)})
        rows.sort(key=lambda row: (STATUS_RANK.get(row.get("status", "open"), 2),
                                   IMPACT_RANK.get(row.get("impact", ""), 2),
                                   VISIBILITY_RANK.get(row.get("visibility", ""), 2),
                                   ORIGIN_RANK.get(row.get("origin", ""), 2),
                                   -len(row["open_families"]), row["walked_count"], row["id"]))
        return rows

    # -- rendering ---------------------------------------------------------------

    def _publish(self, record: dict, *, agent: str, run_id: str | None,
                 model_id: str | None = None) -> Path:
        """Save the record and re-render the MapStore behavior card from it."""
        control_id = record["id"]
        tags = [CONTROL_KIND, record.get("layer", ""), *record.get("adopted_tags", [])]
        if record.get("impact"):
            tags.append(f"impact-{record['impact']}")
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

        def cell(value: object) -> str:
            text = str(value or "").replace("\\", "\\\\").replace("|", "\\|")
            return " ".join(text.splitlines())

        lines = [
            "Control:",
            f"- layer: {record.get('layer', 'unknown')}",
            f"- mechanism: {', '.join(record.get('mechanisms') or ['unknown'])}",
            f"- origin: {record.get('origin', 'unknown')}"
            + (f" ({record['library']})" if record.get("library") else ""),
            f"- visibility: {record.get('visibility', 'unknown')}"
            + (f" — code: {record['code_ref']}" if record.get("code_ref") else ""),
            f"- consumer: {record.get('consumer', 'unknown')}",
            f"- payoff if bypassed: {record.get('payoff', 'unknown')}"
            + (f" (impact {record['impact']})" if record.get("impact") else ""),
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


def _store(args: argparse.Namespace, *, write: bool) -> ControlStore:
    store = MapStore(args.program, family=args.family, lane=args.lane, root=args.root, create=write)
    if write:
        store.init()
    elif not store.behavior_index_path.exists():
        raise ValueError(f"no MapStore behaviors for program {args.program!r} at {store.maps_root}")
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
    record.add_argument("--impact", choices=IMPACTS)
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
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        controls = _store(args, write=args.command in ("record", "observe", "family"))
        if args.command == "record":
            fields = {"layer": args.layer, "origin": args.origin, "library": _one_line(args.library, "--library"),
                      "visibility": args.visibility, "code_ref": _one_line(args.code_ref, "--code-ref"),
                      "consumer": _one_line(args.consumer, "--consumer"), "payoff": _one_line(args.payoff, "--payoff"),
                      "impact": args.impact, "research_card": _one_line(args.research_card, "--research-card"),
                      "status": args.status}
            path = controls.record(name=args.name, observation_paths=args.observation, anchors=args.anchor,
                                   fields=fields, mechanisms=args.mechanism,
                                   summary=_one_line(args.summary, "--summary"), reason=args.reason,
                                   agent=args.agent, run_id=args.run_id, model_id=args.model_id,
                                   adopt=args.adopt)
            print(path.relative_to(controls.store.maps_root).as_posix())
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
                    print(f"{row['id']} | {row.get('layer', '')} | impact {row.get('impact') or '-'} | "
                          f"{row.get('visibility') or '-'} | {row.get('origin') or '-'} | "
                          f"walked {row['walked_count']} open {len(row['open_families'])} | next: {top}")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
