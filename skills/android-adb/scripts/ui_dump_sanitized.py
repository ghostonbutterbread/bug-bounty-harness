#!/usr/bin/env python3
"""Dump the current Android UI hierarchy as a fixed, value-free JSON schema.

`uiautomator dump` can return a masked input field's value in cleartext (the
accessibility node may not report it as a password). This helper never emits or
stores the raw XML: it dumps to a device temp file, reads it into memory, deletes
the device file, and prints only structural fields per node. Input nodes
(EditText and its subclasses, AutoCompleteTextView, anything flagged password)
never carry text, content-desc or hint, unconditionally. Other nodes report only
whether they hold text, unless --labels asks for the short label of plain
Button, ImageButton and menu-item nodes (class name ending in Button, or
containing MenuItem; never RadioButton, ToggleButton, CompoundButton, CheckBox or
Switch). Custom views such as PIN pads or account chips never get a label.

    bbh skills/android-adb/scripts/ui_dump_sanitized.py --serial 127.0.0.1:5555
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from typing import Callable, Sequence

LABEL_MAX = 60
BOOL_FIELDS = ("clickable", "enabled", "focusable", "focused", "checked", "selected", "scrollable", "password")
VALUE_ATTRS = ("text", "content-desc", "hint")

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[bytes]"]


def _run(args: Sequence[str]) -> "subprocess.CompletedProcess[bytes]":
    return subprocess.run(list(args), capture_output=True, timeout=60, check=False)


_STATEFUL_CONTROLS = ("RadioButton", "ToggleButton", "CompoundButton", "CheckBox", "Switch")


def is_labelled_control(attrs: dict[str, str]) -> bool:
    """Plain buttons, image buttons and menu items only; never stateful toggles."""
    short = attrs.get("class", "").rsplit(".", 1)[-1]
    if any(name in short for name in _STATEFUL_CONTROLS):
        return False
    return short.endswith("Button") or "MenuItem" in short


def is_input(attrs: dict[str, str]) -> bool:
    cls = attrs.get("class", "")
    return "EditText" in cls or "AutoCompleteTextView" in cls or attrs.get("password") == "true"


def sanitize(xml_bytes: bytes, *, labels: bool = False) -> list[dict[str, object]]:
    """Return one fixed-schema record per node; raises ValueError if unparseable."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as error:
        raise ValueError("hierarchy is not parseable XML") from error
    nodes: list[dict[str, object]] = []

    def walk(element: ET.Element, depth: int) -> None:
        if element.tag == "node":
            attrs = element.attrib
            entry: dict[str, object] = {
                "depth": depth,
                "class": attrs.get("class", ""),
                "resource_id": attrs.get("resource-id", ""),
                "package": attrs.get("package", ""),
                "bounds": attrs.get("bounds", ""),
                **{field: attrs.get(field) == "true" for field in BOOL_FIELDS},
                "input": is_input(attrs),
                "has_text": any(attrs.get(name) for name in VALUE_ATTRS),
            }
            if labels and not entry["input"] and is_labelled_control(attrs):
                label = attrs.get("text") or attrs.get("content-desc") or ""
                entry["label"] = label[:LABEL_MAX]
            nodes.append(entry)
            depth += 1
        for child in element:
            walk(child, depth)

    walk(root, 0)
    return nodes


def dump(serial: str, *, labels: bool = False, runner: Runner = _run) -> dict[str, object]:
    device_path = f"/data/local/tmp/bbh-ui-{uuid.uuid4().hex}.xml"
    adb = ["adb", "-s", serial]
    try:
        made = runner([*adb, "shell", "uiautomator", "dump", device_path])
        if made.returncode != 0:
            raise RuntimeError(f"uiautomator dump failed (exit {made.returncode})")
        read = runner([*adb, "exec-out", "cat", device_path])
        if read.returncode != 0 or not read.stdout:
            raise RuntimeError(f"reading the device dump failed (exit {read.returncode})")
        nodes = sanitize(read.stdout, labels=labels)
    finally:
        runner([*adb, "shell", "rm", "-f", device_path])
    return {
        "serial": serial,
        "node_count": len(nodes),
        "nodes": nodes,
        "redaction": "input nodes never carry text/content-desc/hint; other values reduced to has_text"
        + ("; button and menu-item labels truncated" if labels else ""),
    }


def main(argv: list[str] | None = None, *, runner: Runner = _run) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--serial", required=True, help="verified owned-emulator transport, e.g. 127.0.0.1:5555")
    parser.add_argument("--labels", action="store_true",
                        help="include the short label of button and menu-item nodes")
    args = parser.parse_args(argv)
    try:
        result = dump(args.serial, labels=args.labels, runner=runner)
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        # Never echo device output: it may contain the raw hierarchy.
        print(json.dumps({"error": str(error) if not isinstance(error, subprocess.TimeoutExpired)
                          else "adb timed out"}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
