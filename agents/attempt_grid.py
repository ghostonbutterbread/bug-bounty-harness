"""Read-only Attempts grid view: filled and missing probe-ladder cells."""

from __future__ import annotations

import json
import math
from itertools import product
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

from bounty_core.evidence import validate_event


class UsageError(ValueError):
    """A caller-correctable input or stream problem."""


MAX_GRID_CELLS = 1_000_000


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


def read_stream(path: str | Path) -> Iterator[dict[str, Any] | None]:
    """Yield every valid Attempt row, and None for each damaged or invalid line so callers can count it."""
    destination = Path(path)
    if not destination.exists() or not destination.is_file():
        raise UsageError(f"attempts stream not found: {destination}")

    def _iter_rows() -> Iterator[dict[str, Any] | None]:
        try:
            with destination.open(encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    try:
                        event = json.loads(line)
                        row = validate_event(event) if isinstance(event, dict) else None
                    except ValueError:
                        row = None
                    yield row
        except OSError as exc:
            raise UsageError(f"could not read attempts stream {destination}: {exc}") from None

    return _iter_rows()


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


class _LazyCells:
    """Lazy Cartesian cell sequence backed only by filled cells."""

    def __init__(
        self,
        axes: Sequence[str],
        values: Mapping[str, list[str]],
        filled: Mapping[tuple[str, ...], list[dict[str, Any]]],
        total: int,
    ) -> None:
        self.axes = list(axes)
        self._values = values
        self._filled = filled
        self._total = total

    def __len__(self) -> int:
        return self._total

    def attempts(self, combo: tuple[str, ...]) -> Sequence[Mapping[str, Any]]:
        return self._filled.get(combo, ())

    def _cell(self, combo: tuple[str, ...]) -> dict[str, Any]:
        attempts = self._filled.get(combo)
        return {
            "values": dict(zip(self.axes, combo)),
            "filled": bool(attempts),
            "attempts": attempts if attempts is not None else [],
        }

    def __iter__(self) -> Iterator[dict[str, Any]]:
        if not self.axes:
            return
        for combo in product(*(self._values[axis] for axis in self.axes)):
            yield self._cell(combo)

    def __getitem__(self, index: int | slice) -> Any:
        if isinstance(index, slice):
            return [self[position] for position in range(*index.indices(self._total))]
        if not self.axes:
            raise IndexError("cell index out of range")
        if index < 0:
            index += self._total
        if index < 0 or index >= self._total:
            raise IndexError("cell index out of range")
        remaining = index
        combo = [""] * len(self.axes)
        for position in range(len(self.axes) - 1, -1, -1):
            axis = self.axes[position]
            axis_values = self._values[axis]
            remaining, digit = divmod(remaining, len(axis_values))
            combo[position] = axis_values[digit]
        return self._cell(tuple(combo))


def build_view(
    stream: str,
    events: Iterable[Mapping[str, Any] | None],
    *,
    declared_axes: Sequence[tuple[str, list[str]]] = (),
    target_contains: str | None = None,
    payload_family: str | None = None,
    control_id: str | None = None,
    where: Iterable[tuple[str, str]] = (),
) -> dict[str, Any]:
    """Build the compact view over all matching Attempts without a full cell grid."""
    where_pairs = list(where)
    scanned = invalid = 0
    matched_rows: list[tuple[dict[str, str], bool, dict[str, Any]]] = []
    for event in events:
        if event is None:
            invalid += 1
            continue
        scanned += 1
        if not attempt_matches(
            event,
            target_contains=target_contains,
            payload_family=payload_family,
            control_id=control_id,
            where=where_pairs,
        ):
            continue
        extracted = extract_axis_values(event)
        is_unlabeled = extracted == {"unlabeled": "unlabeled"}
        matched_rows.append((extracted, is_unlabeled, _attempt_projection(event)))
    matched = len(matched_rows)
    missing_marker: str | None = None

    if declared_axes:
        axes = [name for name, _ in declared_axes]
        values: dict[str, list[str]] = {name: list(vals) for name, vals in declared_axes}
        for extracted, is_unlabeled, _projection in matched_rows:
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
        for extracted, is_unlabeled, _projection in matched_rows:
            if is_unlabeled:
                continue
            for name, value in extracted.items():
                if name not in values:
                    axes.append(name)
                    values[name] = []
                if value not in values[name]:
                    values[name].append(value)
        if not axes and any(is_unlabeled for _, is_unlabeled, _ in matched_rows):
            axes = ["unlabeled"]
            values = {"unlabeled": ["unlabeled"]}
        elif axes:
            missing_marker = "(absent)"
            for extracted, is_unlabeled, _projection in matched_rows:
                if is_unlabeled:
                    continue
                for name in axes:
                    if name not in extracted and missing_marker not in values[name]:
                        values[name].append(missing_marker)

    total = math.prod(len(values[axis]) for axis in axes) if axes else 0
    if total > MAX_GRID_CELLS:
        raise UsageError(
            f"grid has {total} cells (limit {MAX_GRID_CELLS}); narrow with --axis "
            "or filters --target-contains, --payload-family, --control-id, --where"
        )

    value_sets = {name: set(vals) for name, vals in values.items()}
    filled_cells: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    unlabeled = 0
    for extracted, is_unlabeled, projection in matched_rows:
        if not declared_axes and axes == ["unlabeled"] and is_unlabeled:
            filled_cells.setdefault(("unlabeled",), []).append(projection)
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
        if any(value not in value_sets[axis] for axis, value in zip(axes, key)):
            unlabeled += 1
            continue
        filled_cells.setdefault(key, []).append(projection)
    del matched_rows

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
        "cells": _LazyCells(axes, values, filled_cells, total),
        "filled": len(filled_cells),
        "total": total,
        "scanned": scanned,
        "skipped_invalid": invalid,
        "matched": matched,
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


def iter_markdown(view: Mapping[str, Any]) -> Iterator[str]:
    """Yield the deterministic Markdown grid view incrementally."""
    axes = list(view["axes"])
    values = view["values"]
    grid: _LazyCells = view["cells"]
    yield "# Attempt grid\n"
    yield "\n"
    yield f"- **Stream:** `{view['stream']}`\n"
    yield f"- **Scanned:** {view['scanned']}\n"
    if view["skipped_invalid"]:
        yield (f"- **Skipped (invalid):** {view['skipped_invalid']} (not in this grid: damaged JSON or a row missing "
               "timestamp, tool, target, outcome or stop_reason; bbh scripts/append_attempt.py writes valid rows)\n")
    yield f"- **Matched:** {view['matched']}\n"
    yield f"- **Filled:** {view['filled']}/{view['total']} cells\n"
    yield f"- **Unlabeled:** {view['unlabeled']}\n"
    yield "\n"
    yield "## Axes\n"
    yield "\n"
    if not axes:
        yield "- none\n"
    else:
        for axis in axes:
            rendered = ", ".join(f"`{_md(value)}`" for value in values[axis])
            yield f"- `{_md(axis)}`: {rendered}\n"

    if not axes:
        yield "\n"
        yield "No grid cells.\n"
        return

    if len(axes) == 1:
        axis = axes[0]
        yield "\n"
        yield "## Grid\n"
        yield "\n"
        yield f"| {_md(axis)} | status | attempts |\n"
        yield "| --- | --- | --- |\n"
        for value in values[axis]:
            attempts = grid.attempts((value,))
            status = "filled" if attempts else "missing"
            yield f"| {_md(value)} | {status} | {_md(_cell_labels(attempts))} |\n"
        return

    row_axis, col_axis = axes[0], axes[1]
    if len(axes) == 2:
        yield "\n"
        yield "## Grid\n"
        yield "\n"
        header = [f"{_md(row_axis)} \\ {_md(col_axis)}"] + [_md(value) for value in values[col_axis]]
        yield "| " + " | ".join(header) + " |\n"
        yield "| " + " | ".join(["---"] * len(header)) + " |\n"
        for row_value in values[row_axis]:
            row = [_md(row_value)]
            for col_value in values[col_axis]:
                attempts = grid.attempts((row_value, col_value))
                row.append(_md(_cell_labels(attempts)))
            yield "| " + " | ".join(row) + " |\n"
        return

    # Three or more axes: pivot the first two axes and list remaining values per cell.
    yield "\n"
    yield f"## Grid (rows: `{_md(row_axis)}`, columns: `{_md(col_axis)}`)\n"
    yield "\n"
    header = [f"{_md(row_axis)} \\ {_md(col_axis)}"] + [_md(value) for value in values[col_axis]]
    yield "| " + " | ".join(header) + " |\n"
    yield "| " + " | ".join(["---"] * len(header)) + " |\n"
    remaining_axes = axes[2:]
    remaining_value_lists = [values[axis] for axis in remaining_axes]
    for row_value in values[row_axis]:
        row = [_md(row_value)]
        for col_value in values[col_axis]:
            labels: list[str] = []
            for rest in product(*remaining_value_lists):
                combo = (row_value, col_value, *rest)
                attempts = grid.attempts(combo)
                if not attempts:
                    continue
                remaining = ", ".join(
                    f"{axis}={value}" for axis, value in zip(remaining_axes, rest)
                )
                for attempt in attempts:
                    labels.append(f"{_attempt_label(attempt)} ({remaining})")
            row.append(_md("; ".join(labels) if labels else "."))
        yield "| " + " | ".join(row) + " |\n"

    yield "\n"
    yield "## Missing cells\n"
    yield "\n"
    found_missing = False
    for combo in product(*(values[axis] for axis in axes)):
        if grid.attempts(combo):
            continue
        found_missing = True
        yield "- " + ", ".join(
            f"{axis}={value}" for axis, value in zip(axes, combo)
        ) + "\n"
    if not found_missing:
        yield "- none\n"


def _json_nested(value: Any, indent: str) -> str:
    return json.dumps(value, indent=2, sort_keys=False).replace("\n", "\n" + indent)


def iter_json(view: Mapping[str, Any]) -> Iterator[str]:
    """Yield the JSON view incrementally with the documented schema and key order."""
    grid: _LazyCells = view["cells"]
    yield "{\n"
    yield f'  "stream": {json.dumps(view["stream"], sort_keys=False)},\n'
    yield f'  "filters": {_json_nested(view["filters"], "  ")},\n'
    yield f'  "axes": {_json_nested(view["axes"], "  ")},\n'
    yield f'  "values": {_json_nested(view["values"], "  ")},\n'
    total = len(grid)
    if total == 0:
        yield '  "cells": [],\n'
    else:
        yield '  "cells": [\n'
        for index, cell in enumerate(grid):
            chunk = json.dumps(cell, indent=2, sort_keys=False).replace("\n", "\n    ")
            yield "    " + chunk + (",\n" if index + 1 < total else "\n")
        yield "  ],\n"
    yield f'  "filled": {json.dumps(view["filled"])},\n'
    yield f'  "total": {json.dumps(view["total"])},\n'
    yield f'  "scanned": {json.dumps(view["scanned"])},\n'
    yield f'  "skipped_invalid": {json.dumps(view["skipped_invalid"])},\n'
    yield f'  "matched": {json.dumps(view["matched"])},\n'
    yield f'  "unlabeled": {json.dumps(view["unlabeled"])}\n'
    yield "}\n"
