"""Read-only audit of closed live-coverage assessments for reopen candidates.

The audit scans lane-local ``surface_coverage.sqlite`` stores, never writes to
them, and classifies closed assessment boundary/reason prose with a small,
non-exhaustive keyword heuristic. Every output labels that heuristic
``exhaustive: false``.
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from agents.storage_resolver import normalize_family, normalize_lane
from agents.gadget_chain import class_filter_value
from agents.surface_coverage import REVIEW_STATUS_SQL, is_browser_rule

CLASSIFICATIONS = ("reasoning", "absence", "enforcer", "unclassified")
REOPEN_CLASSIFICATIONS = frozenset({"reasoning", "enforcer"})
CLOSED_STATUSES = frozenset({"bounded_review", "exhausted"})

REASONING_PATTERNS = (
    re.compile(r"\bwould never\b"),
    re.compile(r"\bcan never\b"),
    re.compile(r"\bcannot arrive\b"),
    re.compile(r"\bcan't\b"),
    re.compile(r"\bcan\u2019t\b"),
    re.compile(r"\bimpossible\b"),
    re.compile(r"\bno raw [^\n]* can\b"),
    re.compile(r"\bmust be\b"),
)
ABSENCE_PATTERNS = (
    re.compile(r"\b404\b"),
    re.compile(r"\bnot found\b"),
    re.compile(r"\bdoes not exist\b"),
    re.compile(r"\babsent\b"),
    re.compile(r"\bretired\b"),
    re.compile(r"\bthird-party\b"),
    re.compile(r"\bthird party\b"),
    re.compile(r"\bexternal site\b"),
    re.compile(r"\bdead\b"),
    re.compile(r"\bno longer\b"),
    re.compile(r"\bgone\b"),
    re.compile(r"\bunavailable\b"),
)
# Enforcer terms are stems: matching as substrings covers encoded/encoding, etc.
ENFORCER_STEMS = (
    "gate", "escape", "encod", "allowlist", "nonce", "csp", "reject", "validat",
    "sanitiz", "filter", "blocked", "forbidden", "stripped", "truncat", "403", "401",
    "waf", "auth", "signed", "encrypted",
)


class ClosureAuditError(ValueError):
    """Input or environment error suitable for a clean CLI exit 2."""


def classify_closure(boundary: str, reason: str) -> str:
    """Classify closure prose in precedence order: reasoning, absence, enforcer."""
    text = f"{boundary or ''} {reason or ''}".lower()
    if any(pattern.search(text) for pattern in REASONING_PATTERNS):
        return "reasoning"
    if any(pattern.search(text) for pattern in ABSENCE_PATTERNS):
        return "absence"
    if any(stem in text for stem in ENFORCER_STEMS):
        return "enforcer"
    return "unclassified"


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})")}


def _has_table(db: sqlite3.Connection, table: str) -> bool:
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone() is not None


def _column_expr(columns: set[str], name: str, default: str = "") -> str:
    if name in columns:
        return f"COALESCE(\"{name}\", '') AS \"{name}\""
    escaped = default.replace("'", "''")
    return f"'{escaped}' AS \"{name}\""


def _axes_count(axes_json: Any) -> int:
    try:
        parsed = json.loads(axes_json if isinstance(axes_json, str) else "[]")
    except (TypeError, ValueError):
        return 0
    return len(parsed) if isinstance(parsed, list) else 0


def _read_store(path: Path, program: str) -> list[dict[str, Any]]:
    uri = path.resolve().as_uri() + "?mode=ro"
    db = sqlite3.connect(uri, uri=True, timeout=15)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        if not (_has_table(db, "surfaces") and _has_table(db, "assessments")):
            return []
        surface_cols = _columns(db, "surfaces")
        assessment_cols = _columns(db, "assessments")
        surface_select = ", ".join(
            _column_expr(surface_cols, name)
            for name in ("host", "surface_key", "input_key", "consumer")
        )
        assessment_select = ", ".join(
            _column_expr(assessment_cols, name, default=default)
            for name, default in (
                ("class_name", ""), ("status", ""), ("boundary", ""), ("reason", ""),
                ("axes_json", "[]"), ("evidence_json", "[]"), ("agent", ""),
                ("reviewed_version", ""), ("reopen_when", ""), ("updated_at", ""),
            )
        )
        # Older stores lack the version columns; there the stored status is all there is.
        review = REVIEW_STATUS_SQL if ("assessed_fingerprint" in assessment_cols
                                       and {"fingerprint", "run_id"} <= surface_cols) else "a.status"
        rows = db.execute(
            f"SELECT {surface_select}, {assessment_select}, {review} AS review_status "
            "FROM assessments a JOIN surfaces s ON s.id = a.surface_id"
        ).fetchall()
    finally:
        db.close()
    records: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        if str(item.get("review_status") or "") not in CLOSED_STATUSES:  # stale is open again, as brief says
            continue
        axes_json = item.get("axes_json") or "[]"
        axes_count = _axes_count(axes_json)
        boundary = item.get("boundary") or ""
        reason = item.get("reason") or ""
        records.append({
            "program": program,
            "host": item.get("host") or "",
            "surface_key": item.get("surface_key") or "",
            "input_key": item.get("input_key") or "",
            "consumer": item.get("consumer") or "",
            "class_name": item.get("class_name") or "",
            "status": item.get("status") or "",
            "boundary": boundary,
            "reason": reason,
            "axes_json": axes_json,
            "evidence_json": item.get("evidence_json") or "[]",
            "agent": item.get("agent") or "",
            "reviewed_version": item.get("reviewed_version") or "",
            "reopen_when": item.get("reopen_when") or "",
            "updated_at": item.get("updated_at") or "",
            "classification": classify_closure(boundary, reason),
            "axes_count": axes_count,
        })
    return records


def _plain_name(value: str, label: str) -> str:
    text = str(value or "").strip()
    if not text or "/" in text or "\\" in text or text in {".", ".."}:
        raise ClosureAuditError(f"invalid {label}: {value!r}")
    return text


def _parse_classes(values: Iterable[str] | None) -> set[str]:
    classes: set[str] = set()
    for value in values or ():
        for part in str(value).split(","):
            name = class_filter_value(part)
            if name:
                classes.add(name)
    return classes


def _browser_pattern(browser: str) -> re.Pattern[str]:
    match = re.fullmatch(r"\s*([A-Za-z]+)[\s/]*v?(\d+)(?:\.\d+)*\s*", browser or "")
    if not match:
        raise ClosureAuditError(f"--browser needs a name and major version such as 'Chrome 156': {browser!r}")
    name, major = match[1].lower(), match[2]
    names = "chrome|chromium" if name in {"chrome", "chromium"} else name
    return re.compile(rf"\b(?:{names})\b[\s/]*v?{major}\b", re.IGNORECASE)


def browser_recheck(rows: Iterable[dict[str, Any]], browser: str, limit: int = 20) -> dict[str, Any]:
    """Closures that rest on a browser rule and don't record a test in ``browser``, newest first."""
    if limit < 1:
        raise ClosureAuditError("--limit must be positive")
    tested = _browser_pattern(browser)
    found = [
        row for row in rows
        if is_browser_rule(row["boundary"]) and not tested.search(
            " ".join((row["boundary"], row["reason"], row["axes_json"], row["reviewed_version"])))
    ]
    found.sort(key=lambda row: row["updated_at"], reverse=True)
    return {"browser": browser.strip(), "total": len(found), "limit": limit, "shown": found[:limit]}


def audit(
    *,
    family: str = "web_bounty",
    lane: str = "web",
    root: str | Path = "~/Shared",
    programs: Iterable[str] | None = None,
    max_axes: int = 2,
    classes: Iterable[str] | None = None,
    browser: str | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    try:
        family = _plain_name(normalize_family(str(family or "web_bounty")), "family")
        lane = _plain_name(normalize_lane(str(lane or "web")), "lane")
    except ValueError as exc:
        raise ClosureAuditError(str(exc)) from None
    if max_axes < 0:
        raise ClosureAuditError("--max-axes must be zero or greater")
    root_path = Path(root).expanduser()
    family_root = root_path / family
    if not family_root.is_dir():
        raise ClosureAuditError(f"missing family root: {family_root}")
    requested = [_plain_name(name, "program") for name in (programs or [])]
    if requested:
        candidates = [(name, family_root / name) for name in requested]
    else:
        try:
            entries = sorted(family_root.iterdir(), key=lambda entry: entry.name)
        except OSError as exc:
            raise ClosureAuditError(f"cannot read family root {family_root}: {exc}") from None
        if not entries:
            raise ClosureAuditError(f"empty family root: {family_root}")
        candidates = [(entry.name, entry) for entry in entries if entry.is_dir()]

    stores: list[tuple[str, Path]] = []
    for program, program_root in candidates:
        store = program_root / lane / "ledgers" / "surface_coverage.sqlite"
        if store.is_file():
            stores.append((program, store))
        elif requested:
            raise ClosureAuditError(f"no {lane} coverage store for program {program}: {store}")
    if not stores:
        target = family_root if not requested else ", ".join(requested)
        raise ClosureAuditError(f"no {lane} surface_coverage.sqlite stores found under {target}")

    class_filter = _parse_classes(classes)
    rows: list[dict[str, Any]] = []
    for program, store in stores:
        try:
            records = _read_store(store, program)
        except sqlite3.Error as exc:
            raise ClosureAuditError(f"cannot read {store}: {exc}") from None
        for record in records:
            if class_filter and class_filter_value(record["class_name"]) not in class_filter:
                continue
            rows.append(record)

    counts = Counter(record["classification"] for record in rows)
    by_classification = {name: counts.get(name, 0) for name in CLASSIFICATIONS}
    reopen_total = sum(by_classification[name] for name in ("reasoning", "enforcer"))
    shallow_total = sum(1 for record in rows if record["axes_count"] <= max_axes)
    candidates = [
        record for record in rows
        if record["classification"] in REOPEN_CLASSIFICATIONS
        and record["axes_count"] <= max_axes
    ]
    candidates.sort(key=lambda record: (
        record["program"], record["host"], record["class_name"],
        record["surface_key"], record["input_key"],
    ))
    return {
        "coverage": {
            "exhaustive": False,
            "method": "heuristic keyword classification of closed boundary/reason text",
            "read_only": True,
            "family": family,
            "lane": lane,
            "root": str(root_path),
            "stores_scanned": len(stores),
        },
        "summary": {
            "closed": len(rows),
            "reopen_total": reopen_total,
            "shallow_total": shallow_total,
            "max_axes": max_axes,
            "programs": [program for program, _ in stores],
            "classes": sorted(class_filter),
        },
        "counts": by_classification,
        "candidates": candidates,
        **({"browser_recheck": browser_recheck(rows, browser, limit)} if browser is not None else {}),
    }


def _cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_browser_recheck(recheck: dict[str, Any]) -> str:
    lines = [
        f"# Closures that rest on a browser rule and don't record a test in {recheck['browser']}",
        "",
        f"{recheck['total']} found by keyword, showing {len(recheck['shown'])}, newest first. "
        "Each is a place to look, not a proven gap.",
        "",
    ]
    for row in recheck["shown"]:
        lines.append(f"- {row['updated_at'][:10]} {row['program']} {row['class_name']} {row['host']} "
                     f"{_cell(row['surface_key'])}: {_cell(row['boundary'])}")
    if recheck["total"] > len(recheck["shown"]):
        lines.append(f"- {recheck['total'] - len(recheck['shown'])} more; raise --limit or narrow --class")
    return "\n".join(lines) + "\n"


def render_markdown(result: dict[str, Any]) -> str:
    coverage = result["coverage"]
    summary = result["summary"]
    counts = result["counts"]
    lines = [
        "# Closed live-coverage closure audit",
        "",
        "Coverage: exhaustive: false — heuristic keyword classification of closed "
        "assessment boundary/reason text; read-only across existing SQLite stores. "
        "Candidates are unverified hints for manual inspection, not proof of a defect.",
        "",
        "## Summary",
        "",
        f"- family: {coverage['family']}",
        f"- lane: {coverage['lane']}",
        f"- stores scanned: {coverage['stores_scanned']}",
        f"- closed: {summary['closed']}",
        f"- reopen_total: {summary['reopen_total']}",
        f"- shallow_total (axes_count <= {summary['max_axes']}): {summary['shallow_total']}",
        f"- reopen-and-shallow candidates: {len(result['candidates'])}",
        "",
        "## Classifications",
        "",
    ]
    for name in CLASSIFICATIONS:
        lines.append(f"- {name}: {counts.get(name, 0)}")
    lines.extend([
        "",
        f"## Reopen-and-shallow candidates ({len(result['candidates'])})",
        "",
        "| program | host | class_name | status | classification | axes_count | surface_key | input_key | consumer | boundary | reason | agent |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for row in result["candidates"]:
        cells = [
            row["program"], row["host"], row["class_name"], row["status"],
            row["classification"], row["axes_count"], row["surface_key"],
            row["input_key"], row["consumer"], row["boundary"], row["reason"], row["agent"],
        ]
        lines.append("| " + " | ".join(_cell(cell) for cell in cells) + " |")
    if not result["candidates"]:
        lines.append("")
        lines.append("No candidates.")
    return "\n".join(lines) + "\n"
