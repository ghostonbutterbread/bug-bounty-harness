#!/usr/bin/env python3
"""Build one bounded, read-only surface decision packet from existing BBH stores."""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from agents.attempts import iter_lane_attempts
from agents.controls import ControlStore
from agents.leads import impact_of, open_leads
from agents.map_store import MapStore
from agents.storage_resolver import resolve_storage
from agents.surface_coverage import SurfaceCoverageStore
from bounty_core.evidence import validate_event

RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
BODY_EXCERPT_CHARS = 240
COUNT_LABEL_CHARS = 80
LATEST_OUTCOME_CHARS = 160
LATEST_ATTEMPTS = 5
MAX_LIMIT = 200
COVERAGE_ITEM_FIELDS = (
    "surface_id", "host", "surface_key", "input_key", "class_name", "status",
    "boundary", "axes", "reopen_when", "evidence_refs",
)


def _clean(value: str | None) -> str:
    return str(value).strip() if value is not None else ""


def _host_from_url(value: str) -> str:
    """Host with its port when that isn't the scheme's own: another port is another service."""
    text = value.strip()
    if not text:
        return ""
    try:
        parsed = urlsplit(text if "://" in text else f"//{text}")
        host, port = (parsed.hostname or "").lower(), parsed.port
    except ValueError:
        return ""
    return f"{host}:{port}" if host and port and port != {"http": 80}.get(parsed.scheme, 443) else host


def _body_text(raw: str | None) -> str:
    """Stored body without the generated MapStore header."""
    text = (raw or "").strip()
    _, marker, rest = text.partition("\nUpdated: ")
    return rest.partition("\n")[2].strip() if marker else text


def _excerpt(text: str) -> str:
    compact = " ".join(text.split())
    if len(compact) <= BODY_EXCERPT_CHARS:
        return compact
    return compact[:BODY_EXCERPT_CHARS].rstrip() + "…"


def _counts(values: list[str]) -> dict[str, int]:
    return dict(sorted(Counter(values).items()))


def _short_label(value: Any, limit: int = COUNT_LABEL_CHARS) -> str:
    compact = " ".join(str(value or "").split())
    return compact if len(compact) <= limit else compact[: limit - 1] + "…"


def _count_line(counts: dict[str, int], limit: int) -> str:
    if not counts:
        return "none"
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    shown = ", ".join(f"{_short_label(key)}={value}" for key, value in ordered[:limit])
    if len(ordered) > limit:
        shown += f" … (+{len(ordered) - limit} more)"
    return shown


def _url_prefix_match(target: str, wanted: str) -> bool:
    left = str(target or "").strip().rstrip("/")
    right = str(wanted or "").strip().rstrip("/")
    if not left or not right:
        return False
    if left == right:
        return True
    return left.startswith(right) and left[len(right)] in "/?#"


def _attempt_matches_packet(
    attempt: dict[str, Any],
    *,
    packet_url: str,
    packet_host: str,
    control_ids: set[str],
) -> bool:
    control_id = str(attempt.get("control_id") or "")
    if control_id and control_id in control_ids:
        return True
    target = str(attempt.get("target") or "")
    subject = str(attempt.get("subject") or "")
    if packet_url and (
        _url_prefix_match(target, packet_url) or _url_prefix_match(subject, packet_url)
    ):
        return True
    if packet_host and (
        _host_from_url(target) == packet_host or _host_from_url(subject) == packet_host
    ):
        return True
    return False


def _run_stream_path(layout: Any, run_id: str) -> Path:
    return layout.lane_root / "attempts" / "_runs" / run_id / "attempts.jsonl"


def _iter_run_attempts(path: Path) -> Iterator[dict[str, Any]]:
    """Read one exact Attempt run stream, skipping damaged lines like the lane reader."""
    if not path.is_file():
        return
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    continue
                yield validate_event(event)
            except ValueError:
                continue


def _iter_attempts(layout: Any, run_id: str | None) -> Iterator[dict[str, Any]]:
    if run_id:
        yield from _iter_run_attempts(_run_stream_path(layout, run_id))
    else:
        yield from iter_lane_attempts(layout.lane_root)


def _behavior_matches_host(entry: dict[str, Any], packet_host: str) -> bool:
    if not packet_host:
        return True
    hosts = {_host_from_url(value) for value in entry.get("urls", [])} - {""}
    return packet_host in hosts


def _lead_matches(entry_url: str, packet_url: str, packet_host: str) -> bool:
    if not packet_url and not packet_host:
        return False
    entry_host = _host_from_url(entry_url)
    if packet_host and entry_host == packet_host:
        return True
    if packet_url and entry_url:
        return _host_from_url(entry_url) == _host_from_url(packet_url)
    return False


def _empty_coverage(path: Path, ledger_exists: bool) -> dict[str, Any]:
    return {
        "counts": {},
        "total": 0,
        "ledger_exists": ledger_exists,
        "coverage_path": str(path),
        "items": [],
    }


def _coverage_item(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "surface_id": item.get("surface_id", ""),
        "host": item.get("host", ""),
        "surface_key": item.get("surface_key", ""),
        "input_key": item.get("input_key", ""),
        "class_name": item.get("class_name", ""),
        "status": item.get("status", ""),
        "boundary": item.get("boundary", ""),
        "axes": list(item.get("axes") or []),
        "reopen_when": item.get("reopen_when", ""),
        "evidence_refs": list(item.get("evidence_refs") or []),
    }


def build_packet(
    *,
    program: str,
    family: str = "web_bounty",
    lane: str = "web",
    root: str | None = None,
    url: str | None = None,
    location: str | None = None,
    host: str | None = None,
    class_name: str | None = None,
    limit: int = 10,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Collect one bounded decision packet from existing lane stores; read-only."""
    program = _clean(program)
    family = _clean(family) or "web_bounty"
    lane = _clean(lane) or "web"
    url = _clean(url) or None
    location = _clean(location) or None
    host_arg = _clean(host) or None
    class_name = _clean(class_name) or None
    run_id = _clean(run_id) or None
    if not program:
        raise ValueError("--program is required")
    if not url and not location and not host_arg:
        raise ValueError("at least one selector is required: --url, --location, or --host")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_LIMIT:
        raise ValueError(f"--limit must be between 1 and {MAX_LIMIT}")
    if run_id and not RUN_ID.fullmatch(run_id):
        raise ValueError("--run-id must be a path-safe identifier")

    layout = resolve_storage(program, family=family, lane=lane, root_override=root, create=False)
    program, family, lane = layout.program, layout.family, layout.lane
    url_host = _host_from_url(url) if url else ""
    packet_host = _host_from_url(host_arg) if host_arg else url_host
    host_for_match = host_arg or url_host or None

    store = MapStore(program, family=family, lane=lane, root=root, create=False)

    behaviors_all = store.query_behaviors(url=url, location=location)
    if packet_host:
        behaviors_all = [entry for entry in behaviors_all if _behavior_matches_host(entry, packet_host)]
    behaviors_items = []
    for entry in behaviors_all[:limit]:
        raw = store.read_obs(str(entry.get("path") or "")) or ""
        behaviors_items.append({
            "id": entry.get("id", ""),
            "name": entry.get("name", ""),
            "kinds": list(entry.get("kinds") or []),
            "summary": entry.get("summary", ""),
            "anchors": list(entry.get("anchors") or []),
            "urls": list(entry.get("urls") or []),
            "path": entry.get("path", ""),
            "body": _body_text(raw),
        })
    behaviors = {
        "total": len(behaviors_all),
        "index_path": str(store.behavior_index_path),
        "items": behaviors_items,
    }

    matches = ControlStore(store).match(
        url=url,
        host=host_for_match,
        anchors=[location] if location else None,
    )
    control_ids = {str(item.get("id")) for item in matches if item.get("id")}
    controls = {
        "total": len(matches),
        "items": matches[:limit],
    }

    coverage_store = SurfaceCoverageStore(program, family=family, lane=lane, root_override=root)
    if packet_host:
        brief = coverage_store.brief(class_name=class_name, host=packet_host, limit=limit)
        coverage = {
            "counts": dict(sorted((brief.get("counts") or {}).items())),
            "total": brief.get("total", 0),
            "ledger_exists": bool(brief.get("ledger_exists", False)),
            "coverage_path": brief.get("coverage_path", str(coverage_store.path)),
            "items": [_coverage_item(item) for item in brief.get("items", [])],
        }
    else:
        coverage = _empty_coverage(coverage_store.path, coverage_store.path.exists())

    lead_entries = [entry for entry in open_leads(store, class_name or "")
                    if _lead_matches(str(entry.get("url") or ""), url or "", packet_host)]
    lead_items = []
    for entry in lead_entries[:limit]:
        raw = store.read_obs(str(entry.get("path") or "")) or ""
        lead_items.append({
            "title": entry.get("title", ""),
            "status": entry.get("status", ""),
            "url": entry.get("url", ""),
            "path": entry.get("path", ""),
            "impact": impact_of(entry),
            "body_excerpt": _excerpt(_body_text(raw)),
        })
    leads = {"total": len(lead_entries), "items": lead_items}

    matched_attempts = []
    for attempt in _iter_attempts(layout, run_id):
        if _attempt_matches_packet(
            attempt,
            packet_url=url or "",
            packet_host=packet_host,
            control_ids=control_ids,
        ):
            matched_attempts.append(attempt)
    matched_attempts.sort(
        key=lambda row: (str(row.get("timestamp") or ""),
                         str(row.get("attempt_id") or row.get("id") or "")),
        reverse=True,
    )
    latest = [
        {
            "id": row.get("attempt_id") or row.get("id") or "",
            "outcome": row.get("outcome") or "",
            "payload_family": row.get("payload_family") or "",
            "timestamp": row.get("timestamp") or "",
        }
        for row in matched_attempts[:LATEST_ATTEMPTS]
    ]
    attempts = {
        "total": len(matched_attempts),
        "run_id": run_id or "",
        "stream_path": str(_run_stream_path(layout, run_id)) if run_id
        else str(layout.lane_root / "attempts" / "_runs"),
        "by_payload_family": _counts([str(row.get("payload_family") or "unknown")
                                      for row in matched_attempts]),
        "by_outcome": _counts([str(row.get("outcome") or "unknown") for row in matched_attempts]),
        "latest": latest,
    }

    return {
        "program": program,
        "family": family,
        "lane": lane,
        "maps_root": str(store.maps_root),
        "selector": {
            "url": url or "",
            "location": location or "",
            "host": host_arg or "",
            "host_match": packet_host,
        },
        "class_name": class_name or "",
        "limit": limit,
        "run_id": run_id or "",
        "behaviors": behaviors,
        "controls": controls,
        "coverage": coverage,
        "leads": leads,
        "attempts": attempts,
    }


def _joined(values: list[Any], *, code: bool = False) -> str:
    if not values:
        return "none"
    if code:
        return ", ".join(f"`{value}`" for value in values)
    return ", ".join(str(value) for value in values)


def render_markdown(packet: dict[str, Any]) -> str:
    """Render a deterministic Markdown decision packet."""
    selector = packet["selector"]
    selector_parts = [
        f"{key}={selector[key]}" for key in ("url", "location", "host") if selector.get(key)
    ]
    lines = [
        f"# Surface packet: {packet['program']}/{packet['lane']}",
        "",
        f"- Family: {packet['family']}",
        f"- Selector: {'; '.join(selector_parts)}",
        f"- Host match: {selector['host_match'] or 'none'}",
        f"- Class: {packet['class_name'] or 'any'}",
        f"- Limit: {packet['limit']}",
        f"- Maps root: `{packet['maps_root']}`",
        f"- Run stream: {packet['run_id'] or 'lane attempts'}",
        "",
    ]

    behaviors = packet["behaviors"]
    lines.append(f"## Behaviors — showing {len(behaviors['items'])} of {behaviors['total']}")
    lines.append(f"Index: `{behaviors['index_path']}`")
    lines.append("")
    if not behaviors["items"]:
        lines.append("No matching application behaviors.")
        lines.append("")
    for item in behaviors["items"]:
        lines.extend([
            f"### {item['name']} (`{item['id']}`)",
            f"- Kinds: {_joined(item['kinds'])}",
            f"- Summary: {item['summary'] or 'none'}",
            f"- Anchors: {_joined(item['anchors'], code=True)}",
            f"- URLs: {_joined(item['urls'])}",
            f"- Path: `{item['path']}`",
            f"- Body excerpt: {_excerpt(item['body']) or 'none'}",
            "",
        ])

    controls = packet["controls"]
    lines.append(f"## Controls — showing {len(controls['items'])} of {controls['total']}")
    lines.append("Closed matches are included.")
    lines.append("")
    if not controls["items"]:
        lines.append("No matching controls.")
        lines.append("")
    for item in controls["items"]:
        reasons = ", ".join(item.get("reasons") or [])
        lines.extend([
            f"- **{item.get('name') or item.get('id')}** (`{item.get('id', '')}`) — "
            f"{item.get('layer') or 'unknown'} / {item.get('status') or 'unknown'}",
            f"  - Match: score {item.get('score', 0)} ({reasons or 'none'}); hosts {_joined(item.get('hosts') or [])}",
            f"  - Description: {item.get('description') or 'none'}",
            f"  - Stops: {item.get('stops') or 'none'}",
            "",
        ])

    coverage = packet["coverage"]
    lines.append(f"## Live coverage — showing {len(coverage['items'])} of {coverage['total']}")
    lines.append(f"Ledger exists: {str(coverage['ledger_exists']).lower()}; path: `{coverage['coverage_path']}`")
    count_text = ", ".join(f"{key}={value}" for key, value in coverage["counts"].items()) or "none"
    lines.append(f"Counts: {count_text}")
    lines.append("")
    if not coverage["items"]:
        lines.append("No matching coverage items.")
        lines.append("")
    for item in coverage["items"]:
        lines.extend([
            f"- `{item['surface_id']}` {item['host']} — {item['surface_key']}"
            + (f" [{item['input_key']}]" if item["input_key"] else ""),
            f"  - Class: {item['class_name'] or 'untagged'}; status: {item['status']}",
            f"  - Boundary: {item['boundary'] or 'none'}; axes: {_joined(item['axes'])}",
            f"  - Reopen when: {item['reopen_when'] or 'none'}; evidence: {_joined(item['evidence_refs'], code=True)}",
            "",
        ])

    leads = packet["leads"]
    lines.append(f"## Open leads — showing {len(leads['items'])} of {leads['total']}")
    lines.append("")
    if not leads["items"]:
        lines.append("No matching open leads.")
        lines.append("")
    for item in leads["items"]:
        lines.extend([
            f"- **{item['title']}** ({item['status']}, impact {item['impact'] or 'unknown'})",
            f"  - URL: {item['url'] or 'none'}; path: `{item['path']}`",
            f"  - Body excerpt: {item['body_excerpt'] or 'none'}",
            "",
        ])

    attempts = packet["attempts"]
    lines.append(f"## Attempts — showing {len(attempts['latest'])} of {attempts['total']}")
    lines.append(f"Stream: `{attempts['stream_path']}`")
    family_text = _count_line(attempts["by_payload_family"], packet["limit"])
    outcome_text = _count_line(attempts["by_outcome"], packet["limit"])
    lines.extend([
        f"Payload families: {family_text}",
        f"Outcomes: {outcome_text}",
        "",
        f"Latest (up to {LATEST_ATTEMPTS}):",
    ])
    if not attempts["latest"]:
        lines.append("- none")
    for item in attempts["latest"]:
        lines.append(
            f"- {item['timestamp'] or 'unknown'} `{item['id']}` — "
            f"{_short_label(item['outcome'] or 'unknown', LATEST_OUTCOME_CHARS)}"
            f" ({_short_label(item['payload_family'] or 'unknown')})"
        )
    return "\n".join(lines).rstrip() + "\n"


__all__ = ["build_packet", "render_markdown"]
