"""Deterministic local JSON snapshot normalizer and differ for owned-world state readback.

No network access and no target traffic: callers provide authoritative JSON
readback files, and this module only normalizes, redacts, and compares them.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

REDACTED = "[REDACTED]"
DEFAULT_VOLATILE_FIELDS = frozenset({
    "timestamp",
    "server_time",
    "request_id",
    "trace_id",
    "csrf",
    "csrf_token",
    "nonce",
})
_SENSITIVE_WORDS = frozenset({
    "password", "passwd", "secret", "token", "cookie", "authorization",
    "credential", "credentials", "jwt", "bearer", "otp", "totp", "passcode",
    "auth", "recovery", "verification",
})
_SENSITIVE_COMPACT = frozenset({
    "sid", "auth", "xauth", "sessionid", "sessiontoken", "accesstoken",
    "refreshtoken", "idtoken", "apikey", "privatekey", "setcookie", "csrf",
})
_SENSITIVE_PAIRS = (
    ("session", ("id", "token", "key", "secret")),
    ("api", ("key", "secret", "token")),
    ("private", ("key",)),
    ("recovery", ("code", "token", "secret", "key")),
    ("verification", ("code", "token", "secret", "key")),
    ("access", ("token", "key")),
    ("refresh", ("token", "key")),
    ("client", ("secret", "token")),
    ("id", ("token",)),
)
_CREDENTIAL_VALUE_PATTERNS = (
    re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$"),
    re.compile(r"(?i)^(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}$"),
    re.compile(r"(?i)^[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
)
IDENTITY_CANDIDATES = ("id", "_id", "key", "uuid", "name", "slug")


class StateDiffError(Exception):
    """Caller-correctable input or usage problem."""


@dataclass(frozen=True)
class NormalizeOptions:
    """Normalization controls shared by ``normalize`` and ``diff``."""

    ignore_fields: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = ()
    default_ignore: bool = True


def _compact_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _key_words(key: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    return [part.casefold() for part in re.split(r"[^A-Za-z0-9]+", spaced) if part]


def is_sensitive_key(key: str) -> bool:
    """Return True when a key names a secret-bearing value."""

    if _compact_key(key) in _SENSITIVE_COMPACT:
        return True
    words = _key_words(key)
    if set(words) & _SENSITIVE_WORDS:
        return True
    return any(left in words and any(right in words for right in rights)
               for left, rights in _SENSITIVE_PAIRS)


def is_credential_value(value: Any) -> bool:
    """Return True for a scalar value shaped like a credential (not a key name)."""

    if not isinstance(value, str):
        return False
    text = value.strip()
    return any(pattern.search(text) for pattern in _CREDENTIAL_VALUE_PATTERNS)


def validate_pointer(pointer: str) -> str:
    """Require a non-empty JSON-pointer-like path rooted at ``/``."""

    if not isinstance(pointer, str) or not pointer.startswith("/"):
        raise StateDiffError(f"JSON pointer must start with '/': {pointer!r}")
    return pointer


def path_within(path: str, pointer: str) -> bool:
    """Return True when ``path`` equals or is nested under ``pointer``."""

    if pointer == "/":
        return path == "/" or path.startswith("/")
    return path == pointer or path.startswith(pointer + "/") or path.startswith(pointer + "[")


def _identity_token(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _identity_label(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _is_scalar_identity(value: Any) -> bool:
    return value is not None and not isinstance(value, (dict, list))


def _unique_identity_valid(items: Sequence[Any], key: str) -> bool:
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict) or key not in item:
            return False
        value = item[key]
        if not _is_scalar_identity(value):
            return False
        token = _identity_token(value)
        if token in seen:
            return False
        seen.add(token)
    return True


def choose_identity_key(*arrays: Sequence[Any]) -> str | None:
    """Pick the shared unique scalar identity key for keyed-array comparison."""

    if all(len(array) == 0 for array in arrays):
        return None
    for key in IDENTITY_CANDIDATES:
        if all(_unique_identity_valid(array, key) for array in arrays):
            return key
    return None


def _is_ignored_field(key: str, options: NormalizeOptions) -> bool:
    folded = key.casefold()
    if options.default_ignore and folded in DEFAULT_VOLATILE_FIELDS:
        return True
    return any(fnmatch.fnmatchcase(folded, pattern.casefold()) for pattern in options.ignore_fields)


def _is_ignored_path(pointer_path: str, display_path: str, options: NormalizeOptions) -> bool:
    for pointer in options.ignore_paths:
        if pointer_path and path_within(pointer_path, pointer):
            return True
        if display_path and display_path != pointer_path and path_within(display_path, pointer):
            return True
    return False


def normalize_snapshot(value: Any, options: NormalizeOptions | None = None) -> Any:
    """Return a sanitized canonical copy of a JSON snapshot."""

    options = options or NormalizeOptions()
    for pointer in options.ignore_paths:
        validate_pointer(pointer)
    return _normalize_value(value, "", "", options)


def _normalize_value(value: Any, pointer_path: str, display_path: str, options: NormalizeOptions) -> Any:
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for key in sorted(value):
            child_pointer = f"{pointer_path}/{key}"
            child_display = f"{display_path}/{key}"
            if _is_ignored_path(child_pointer, child_display, options):
                continue
            if _is_ignored_field(key, options):
                continue
            if is_sensitive_key(key):
                normalized[key] = REDACTED
            else:
                normalized[key] = _normalize_value(value[key], child_pointer, child_display, options)
        return normalized
    if isinstance(value, list):
        identity_key = choose_identity_key(value)
        normalized_list: list[Any] = []
        for index, item in enumerate(value):
            child_pointer = f"{pointer_path}/{index}"
            if identity_key is not None and isinstance(item, dict):
                child_display = f"{display_path}/[{identity_key}={_identity_label(item[identity_key])}]"
            else:
                child_display = f"{display_path}/{index}"
            if _is_ignored_path(child_pointer, child_display, options):
                continue
            normalized_list.append(_normalize_value(item, child_pointer, child_display, options))
        return normalized_list
    if is_credential_value(value):
        return REDACTED
    return value


def canonical_json(value: Any) -> str:
    """Serialize a normalized value as deterministic, key-sorted JSON text."""

    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def load_snapshot(path: str | Path) -> Any:
    """Read one local JSON snapshot file, reporting input errors cleanly."""

    source = Path(path)
    try:
        raw = source.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise StateDiffError(f"input file not found: {source}") from None
    except IsADirectoryError:
        raise StateDiffError(f"input path is a directory: {source}") from None
    except UnicodeDecodeError:
        raise StateDiffError(f"input file is not valid UTF-8: {source}") from None
    except OSError as exc:
        raise StateDiffError(f"cannot read input {source}: {exc.strerror or exc}") from None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        message = " ".join(exc.msg.splitlines())
        raise StateDiffError(f"invalid JSON in {source}: {message} (line {exc.lineno}, column {exc.colno})") from None


def diff_snapshots(
    before: Any,
    after: Any,
    options: NormalizeOptions | None = None,
    *,
    expect_changed: Sequence[str] = (),
    expect_unchanged: Sequence[str] = (),
) -> dict[str, Any]:
    """Normalize two snapshots and return changes plus assertion results."""

    options = options or NormalizeOptions()
    for pointer in (*options.ignore_paths, *expect_changed, *expect_unchanged):
        validate_pointer(pointer)
    normalized_before = normalize_snapshot(before, options)
    normalized_after = normalize_snapshot(after, options)
    changes: list[dict[str, Any]] = []
    _diff_values(normalized_before, normalized_after, "", changes)

    assertions: list[dict[str, Any]] = []
    for pointer in expect_changed:
        ok = any(path_within(change["path"], pointer) for change in changes)
        assertions.append({"path": pointer, "expect": "changed", "ok": ok})
    for pointer in expect_unchanged:
        ok = not any(path_within(change["path"], pointer) for change in changes)
        assertions.append({"path": pointer, "expect": "unchanged", "ok": ok})

    summary = {"added": 0, "removed": 0, "changed": 0}
    for change in changes:
        summary[change["change"]] += 1
    return {
        "ok": all(assertion["ok"] for assertion in assertions),
        "assertions": assertions,
        "changes": changes,
        "summary": summary,
    }


def _record_change(changes: list[dict[str, Any]], path: str, change: str, before: Any, after: Any) -> None:
    changes.append({
        "path": path or "/",
        "change": change,
        "before": before,
        "after": after,
    })


def _object_child(path: str, key: str) -> str:
    return f"{path}/{key}"


def _index_child(path: str, index: int) -> str:
    return f"{path}/{index}"


def _keyed_child(path: str, key: str, label: str) -> str:
    return f"{path}/[{key}={label}]"


def _diff_values(before: Any, after: Any, path: str, changes: list[dict[str, Any]]) -> None:
    if type(before) is not type(after):
        _record_change(changes, path, "changed", before, after)
        return
    if isinstance(before, dict):
        for key in sorted(set(before) | set(after)):
            child = _object_child(path, key)
            if key not in before:
                _record_change(changes, child, "added", None, after[key])
            elif key not in after:
                _record_change(changes, child, "removed", before[key], None)
            else:
                _diff_values(before[key], after[key], child, changes)
        return
    if isinstance(before, list):
        _diff_arrays(before, after, path, changes)
        return
    if before != after:
        _record_change(changes, path, "changed", before, after)


def _diff_arrays(before: list[Any], after: list[Any], path: str, changes: list[dict[str, Any]]) -> None:
    identity_key = choose_identity_key(before, after)
    if identity_key is not None:
        before_map = {_identity_token(item[identity_key]): item for item in before}
        after_map = {_identity_token(item[identity_key]): item for item in after}
        for token in sorted(set(before_map) | set(after_map)):
            if token not in before_map:
                item = after_map[token]
                child = _keyed_child(path, identity_key, _identity_label(item[identity_key]))
                _record_change(changes, child, "added", None, item)
            elif token not in after_map:
                item = before_map[token]
                child = _keyed_child(path, identity_key, _identity_label(item[identity_key]))
                _record_change(changes, child, "removed", item, None)
            else:
                before_item = before_map[token]
                after_item = after_map[token]
                child = _keyed_child(path, identity_key, _identity_label(after_item[identity_key]))
                _diff_values(before_item, after_item, child, changes)
        return

    for index in range(max(len(before), len(after))):
        child = _index_child(path, index)
        if index >= len(before):
            _record_change(changes, child, "added", None, after[index])
        elif index >= len(after):
            _record_change(changes, child, "removed", before[index], None)
        else:
            _diff_values(before[index], after[index], child, changes)


def render_markdown(result: dict[str, Any]) -> str:
    """Render a diff result as deterministic Markdown."""

    summary = result["summary"]
    lines = [
        "# State diff",
        "",
        "## Summary",
        "",
        f"- ok: {'true' if result['ok'] else 'false'}",
        f"- added: {summary['added']}",
        f"- removed: {summary['removed']}",
        f"- changed: {summary['changed']}",
        "",
        "## Assertions",
        "",
    ]
    if result["assertions"]:
        for assertion in result["assertions"]:
            status = "PASS" if assertion["ok"] else "FAIL"
            lines.append(f"- {status} expect {assertion['expect']}: `{assertion['path']}`")
    else:
        lines.append("- none")
    lines.extend(["", "## Changes", ""])
    if result["changes"]:
        for change in result["changes"]:
            before = json.dumps(change["before"], ensure_ascii=False, sort_keys=True)
            after = json.dumps(change["after"], ensure_ascii=False, sort_keys=True)
            lines.append(f"- `{change['path']}` {change['change']}: {before} -> {after}")
    else:
        lines.append("- none")
    return "\n".join(lines) + "\n"
