"""Read-only Attempts grid view: filled and missing probe-ladder cells."""

from __future__ import annotations

import json
from itertools import product
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from bounty_core.evidence import validate_event


class UsageError(ValueError):
    """A caller-correctable input or stream problem."""


def parse_axis(spec: str) -> tuple[str, list[str]]:
    """Parse ``NAME=VAL1,VAL2,...`` into an ordered axis declaration."""
    if "=" not in spec:
        raise UsageError(f"invalid --axis {spec!r}: expected NAME=VAL1,VAL2,...")
    name, _, raw_values = spec.partition("=")
    name = name.strip()
    if not name:
        raise UsageError(f"invalid --axis {spec!r}: axis name is empty")
    values: list[str] = []
    for raw in raw_values.split(","):
        value = raw.strip()
        if not value:
            raise UsageError(f"invalid --axis {spec!r}: empty value")
        if value not in values:
            values.append(value)
    if not values:
        raise UsageError(f"invalid --axis {spec!r}: expected at least one value")
    return name, values


def parse_axes(specs: Sequence[str]) -> list[tuple[str, list[str]]]:
    """Parse every ``--axis`` declaration, rejecting duplicate names."""
    axes: list[tuple[str, list[str]]] = []
    seen: set[str] = set()
    for spec in specs:
        name, values = parse_axis(spec)
        if name in seen:
            raise UsageError(f"duplicate --axis name: {name}")
        seen.add(name)
        axes.append((name, values))
    return axes


def parse_where(spec: str) -> tuple[str, str]:
    """Parse ``KEY=VALUE`` for an exact top-level field filter."""
    if "=" not in spec:
        raise UsageError(f"invalid --where {spec!r}: expected KEY=VALUE")
    key, _, value = spec.partition("=")
    key = key.strip()
    if not key:
        raise UsageError(f"invalid --where {spec!r}: key is empty")
    return key, value


def parse_wheres(specs: Sequence[str]) -> list[tuple[str, str]]:
    return [parse_where(spec) for spec in specs]


def read_stream(path: str | Path) -> list[dict[str, Any]]:
    """Read every valid Attempt row; blank and damaged/invalid lines are skipped."""
    destination = Path(path)
    if not destination.exists() or not destination.is_file():
        raise UsageError(f"attempts stream not found: {destination}")
    rows: list[dict[str, Any]] = []
    try:
        with destination.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        continue
                    rows.append(validate_event(event))
                except ValueError:
                    continue
    except OSError as exc:
        raise UsageError(f"could not read attempts stream {destination}: {exc}") from None
    return rows


def _trim_text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def extract_axis_values(event: Mapping[str, Any]) -> dict[str, str]:
    """Extract an attempt's axis values in the documented precedence order."""
    raw_axes = event.get("axes")
    if isinstance(raw_axes, dict) and raw_axes:
        mapped: dict[str, str] = {}
        for key, value in raw_axes.items():
            name = _trim_text(key)
            if not name:
                continue
            mapped[name] = _trim_text(value)
        if mapped:
            return mapped

    variable = event.get("variable_changed")
    if variable is not None:
        text = _trim_text(variable)
        if text:
            parts = [part.strip() for part in text.split(";")]
            if parts and all("=" in part for part in parts):
                mapped = {}
                for part in parts:
                    key, _, value = part.partition("=")
                    key = key.strip()
                    if key:
                        mapped[key] = value.strip()
                if mapped:
                    return mapped
            return {"variable_changed": text}

    payload_family = event.get("payload_family")
    if payload_family is not None:
        text = _trim_text(payload_family)
        if text:
            return {"payload_family": text}

    return {"unlabeled": "unlabeled"}


def attempt_matches(
    event: Mapping[str, Any],
    *,
    target_contains: str | None = None,
    payload_family: str | None = None,
    control_id: str | None = None,
    where: Iterable[tuple[str, str]] = (),
) -> bool:
    """Apply the documented read-only filters to one validated Attempt."""
    if target_contains is not None:
        needle = target_contains.casefold()
        target = str(event.get("target") or "")
        subject = str(event.get("subject") or "")
        if needle not in target.casefold() and needle not in subject.casefold():
            return False
    if payload_family is not None and event.get("payload_family") != payload_family:
        return False
    if control_id is not None and event.get("control_id") != control_id:
        return False
    for key, value in where:
        if key not in event or event.get(key) is None:
            return False
        if str(event.get(key)) != value:
            return False
    return True


def _attempt_projection(event: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "attempt_id": event.get("attempt_id"),
        "payload_family": event.get("payload_family"),
        "outcome": event.get("outcome"),
        "stop_reason": event.get("stop_reason") if event.get("stop_reason") is not None else event.get("reason"),
        "target": event.get("target") if event.get("target") is not None else event.get("subject"),
    }


def build_view(
    stream: str,
    events: Sequence[Mapping[str, Any]],
    *,
    declared_axes: Sequence[tuple[str, list[str]]] = (),
    target_contains: str | None = None,
    payload_family: str | None = None,
    control_id: str | None = None,
    where: Iterable[tuple[str, str]] = (),
) -> dict[str, Any]:
    """Build the complete JSON view over all matching Attempts (no caps)."""
    where_pairs = list(where)
    matched = [
        event
        for event in events
        if attempt_matches(
            event,
            target_contains=target_contains,
            payload_family=payload_family,
            control_id=control_id,
            where=where_pairs,
        )
    ]
    extracted_rows = [extract_axis_values(event) for event in matched]
    unlabeled_events = [extracted == {"unlabeled": "unlabeled"} for extracted in extracted_rows]
    missing_marker = None

    if declared_axes:
        axes = [name for name, _ in declared_axes]
        values: dict[str, list[str]] = {name: list(vals) for name, vals in declared_axes}
        for extracted, is_unlabeled in zip(extracted_rows, unlabeled_events):
            if is_unlabeled:
                continue
            for name in axes:
                if name not in extracted:
                    continue
                value = extracted[name]
                if value not in values[name]:
                    values[name].append(value)
    else:
        axes = []
        values = {}
        for extracted, is_unlabeled in zip(extracted_rows, unlabeled_events):
            if is_unlabeled:
                continue
            for name, value in extracted.items():
                if name not in values:
                    axes.append(name)
                    values[name] = []
                if value not in values[name]:
                    values[name].append(value)
        if not axes and any(unlabeled_events):
            axes = ["unlabeled"]
            values = {"unlabeled": ["unlabeled"]}
        elif axes:
            missing_marker = "(absent)"
            for extracted, is_unlabeled in zip(extracted_rows, unlabeled_events):
                if is_unlabeled:
                    continue
                for name in axes:
                    if name not in extracted and missing_marker not in values[name]:
                        values[name].append(missing_marker)

    cells_by_key: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    if axes:
        for combo in product(*(values[axis] for axis in axes)):
            cells_by_key[combo] = []

    unlabeled = 0
    for event, extracted, is_unlabeled in zip(matched, extracted_rows, unlabeled_events):
        if not declared_axes and axes == ["unlabeled"] and is_unlabeled:
            cells_by_key[("unlabeled",)].append(_attempt_projection(event))
            continue
        if not axes or is_unlabeled:
            unlabeled += 1
            continue
        if declared_axes:
            if any(axis not in extracted for axis in axes):
                unlabeled += 1
                continue
            key = tuple(extracted[axis] for axis in axes)
        else:
            key = tuple(extracted.get(axis, missing_marker or "(absent)") for axis in axes)
        cell = cells_by_key.get(key)
        if cell is None:
            unlabeled += 1
            continue
        cell.append(_attempt_projection(event))

    cells: list[dict[str, Any]] = []
    for combo, attempts in cells_by_key.items():
        cells.append(
            {
                "values": dict(zip(axes, combo)),
                "filled": bool(attempts),
                "attempts": attempts,
            }
        )

    filters = {
        "target_contains": target_contains,
        "payload_family": payload_family,
        "control_id": control_id,
        "where": {key: value for key, value in where_pairs},
    }
    return {
        "stream": stream,
        "filters": filters,
        "axes": axes,
        "values": values,
        "cells": cells,
        "filled": sum(1 for cell in cells if cell["filled"]),
        "total": len(cells),
        "scanned": len(events),
        "matched": len(matched),
        "unlabeled": unlabeled,
    }


def _short_attempt_id(value: Any) -> str:
    text = _trim_text(value)
    if text.startswith("A-") and len(text) > 10:
        return text[:10]
    return text


def _attempt_label(attempt: Mapping[str, Any]) -> str:
    attempt_id = _short_attempt_id(attempt.get("attempt_id")) or "?"
    outcome = _trim_text(attempt.get("outcome"))
    return f"{attempt_id}/{outcome}" if outcome else attempt_id


def _md(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _cell_labels(attempts: Sequence[Mapping[str, Any]]) -> str:
    if not attempts:
        return "."
    return ", ".join(_attempt_label(attempt) for attempt in attempts)


def render_markdown(view: Mapping[str, Any]) -> str:
    """Render the deterministic Markdown grid view."""
    axes = list(view["axes"])
    values = view["values"]
    lines: list[str] = ["# Attempt grid", ""]
    lines.append(f"- **Stream:** `{view['stream']}`")
    lines.append(f"- **Scanned:** {view['scanned']}")
    lines.append(f"- **Matched:** {view['matched']}")
    lines.append(f"- **Filled:** {view['filled']}/{view['total']} cells")
    lines.append(f"- **Unlabeled:** {view['unlabeled']}")
    lines.extend(["", "## Axes", ""])
    if not axes:
        lines.append("- none")
    else:
        for axis in axes:
            rendered = ", ".join(f"`{_md(value)}`" for value in values[axis])
            lines.append(f"- `{_md(axis)}`: {rendered}")

    if not axes:
        lines.extend(["", "No grid cells.", ""])
        return "\n".join(lines)

    if len(axes) == 1:
        axis = axes[0]
        lines.extend(
            [
                "",
                "## Grid",
                "",
                f"| {_md(axis)} | status | attempts |",
                "| --- | --- | --- |",
            ]
        )
        for cell in view["cells"]:
            value = cell["values"][axis]
            status = "filled" if cell["filled"] else "missing"
            lines.append(f"| {_md(value)} | {status} | {_md(_cell_labels(cell['attempts']))} |")
        lines.append("")
        return "\n".join(lines)

    row_axis, col_axis = axes[0], axes[1]
    if len(axes) == 2:
        lines.extend(["", "## Grid", ""])
        header = [f"{_md(row_axis)} \\ {_md(col_axis)}"] + [_md(value) for value in values[col_axis]]
        lines.append("| " + " | ".join(header) + " |")
        lines.append("| " + " | ".join(["---"] * len(header)) + " |")
        cell_map = {tuple(cell["values"][axis] for axis in axes): cell for cell in view["cells"]}
        for row_value in values[row_axis]:
            row = [_md(row_value)]
            for col_value in values[col_axis]:
                cell = cell_map[(row_value, col_value)]
                row.append(_md(_cell_labels(cell["attempts"])))
            lines.append("| " + " | ".join(row) + " |")
        lines.append("")
        return "\n".join(lines)

    # Three or more axes: pivot the first two axes and list remaining values per cell.
    lines.extend(["", f"## Grid (rows: `{_md(row_axis)}`, columns: `{_md(col_axis)}`)", ""])
    header = [f"{_md(row_axis)} \\ {_md(col_axis)}"] + [_md(value) for value in values[col_axis]]
    lines.append("| " + " | ".join(header) + " |")
    lines.append("| " + " | ".join(["---"] * len(header)) + " |")
    remaining_axes = axes[2:]
    pivot: dict[tuple[str, str], list[str]] = {
        (row_value, col_value): []
        for row_value in values[row_axis]
        for col_value in values[col_axis]
    }
    for cell in view["cells"]:
        pair = (cell["values"][row_axis], cell["values"][col_axis])
        remaining = ", ".join(
            f"{axis}={cell['values'][axis]}" for axis in remaining_axes
        )
        for attempt in cell["attempts"]:
            pivot[pair].append(f"{_attempt_label(attempt)} ({remaining})")
    for row_value in values[row_axis]:
        row = [_md(row_value)]
        for col_value in values[col_axis]:
            labels = pivot[(row_value, col_value)]
            row.append(_md("; ".join(labels) if labels else "."))
        lines.append("| " + " | ".join(row) + " |")

    lines.extend(["", "## Missing cells", ""])
    missing = [
        "- " + ", ".join(f"{axis}={cell['values'][axis]}" for axis in axes)
        for cell in view["cells"]
        if not cell["filled"]
    ]
    lines.extend(missing or ["- none"])
    lines.append("")
    return "\n".join(lines)


def render_json(view: Mapping[str, Any]) -> str:
    return json.dumps(view, indent=2, sort_keys=False)
