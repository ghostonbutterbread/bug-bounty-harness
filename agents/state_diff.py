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
from typing import Any, Iterator, Sequence

REDACTED = "[REDACTED]"
_MISSING = object()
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
        # Identity labels are printed in change paths, so a credential never serves as one.
        if not _is_scalar_identity(value) or is_credential_value(value):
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

    return _redact(_filter_snapshot(value, options or NormalizeOptions()))


def _filter_snapshot(value: Any, options: NormalizeOptions) -> Any:
    """Drop ignored fields and paths but keep raw values, so a diff can see a changed secret."""

    for pointer in options.ignore_paths:
        validate_pointer(pointer)
    return _filter_value(value, "", "", options)


def _filter_value(value: Any, pointer_path: str, display_path: str, options: NormalizeOptions) -> Any:
    if isinstance(value, dict):
        filtered: dict[str, Any] = {}
        for key in sorted(value):
            child_pointer = f"{pointer_path}/{key}"
            child_display = f"{display_path}/{key}"
            if _is_ignored_path(child_pointer, child_display, options):
                continue
            if _is_ignored_field(key, options):
                continue
            filtered[key] = _filter_value(value[key], child_pointer, child_display, options)
        return filtered
    if isinstance(value, list):
        identity_key = choose_identity_key(value)
        filtered_list: list[Any] = []
        for index, item in enumerate(value):
            child_pointer = f"{pointer_path}/{index}"
            if identity_key is not None and isinstance(item, dict):
                child_display = f"{display_path}/[{identity_key}={_identity_label(item[identity_key])}]"
            else:
                child_display = f"{display_path}/{index}"
            if _is_ignored_path(child_pointer, child_display, options):
                continue
            filtered_list.append(_filter_value(item, child_pointer, child_display, options))
        return filtered_list
    return value


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: REDACTED if is_sensitive_key(key) else _redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return REDACTED if is_credential_value(value) else value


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
    """Compare two snapshots by raw value and return redacted changes plus assertion results.

    A changed secret is reported as changed with both sides redacted.
    ``already_redacted`` lists paths whose inputs were masked before the diff, so
    whether they changed cannot be known; it is present only when there are any.
    """

    options = options or NormalizeOptions()
    for pointer in (*options.ignore_paths, *expect_changed, *expect_unchanged):
        validate_pointer(pointer)
    before = _filter_snapshot(before, options)
    after = _filter_snapshot(after, options)
    changes: list[dict[str, Any]] = []
    masked: list[str] = []
    _diff_values(before, after, "", changes, masked)

    assertions = [_assertion(before, after, pointer, "changed") for pointer in expect_changed]
    assertions += [_assertion(before, after, pointer, "unchanged") for pointer in expect_unchanged]

    summary = {"added": 0, "removed": 0, "changed": 0}
    for change in changes:
        summary[change["change"]] += 1
    return {
        "ok": all(assertion["ok"] for assertion in assertions),
        "assertions": assertions,
        "changes": changes,
        "summary": summary,
        **({"already_redacted": masked} if masked else {}),
    }


def _assertion(before: Any, after: Any, pointer: str, expect: str) -> dict[str, Any]:
    """Compare the raw values at ``pointer``; what was never compared is not unchanged."""

    found = _locate(before, after, "", "" if pointer == "/" else pointer)
    changes: list[dict[str, Any]] = []
    masked: list[str] = []
    if found is not None:
        _diff_values(*found, pointer, changes, masked)
    result: dict[str, Any] = {"path": pointer, "expect": expect, "ok": bool(changes)}
    if expect == "unchanged":
        result["ok"] = found is not None and not changes and not masked
        if found is None:
            result["reason"] = ("nothing at this path in either snapshot once ignored fields are dropped, so nothing was compared; "
                                "items with ids are written like /items/[id=abc]/role")
        elif masked and not changes:
            result["reason"] = "already redacted in both inputs, so a change would not show; diff the raw snapshots"
    return result


def _locate(before: Any, after: Any, path: str, pointer: str) -> tuple[Any, Any] | None:
    """Return both sides of the value at ``pointer``; a side without it is ``_MISSING``."""

    if path == pointer:
        return before, after
    for child, left, right, _secret in _children(before, after, path):
        if path_within(pointer, child):
            found = _locate(left, right, child, pointer)
            if found is not None:
                return found
    return None


def _record_change(changes: list[dict[str, Any]], path: str, change: str, before: Any, after: Any) -> None:
    changes.append({
        "path": path or "/",
        "change": change,
        "before": before,
        "after": after,
    })


def _children(before: Any, after: Any, path: str) -> Iterator[tuple[str, Any, Any, bool]]:
    """Pair the members of two objects or arrays as ``(path, before, after, named like a secret)``."""

    if isinstance(before, dict) or isinstance(after, dict):
        left = before if isinstance(before, dict) else {}
        right = after if isinstance(after, dict) else {}
        for key in sorted(set(left) | set(right)):
            yield f"{path}/{key}", left.get(key, _MISSING), right.get(key, _MISSING), is_sensitive_key(key)
        return
    left = before if isinstance(before, list) else []
    right = after if isinstance(after, list) else []
    identity_key = choose_identity_key(left, right)
    if identity_key is None:
        for index in range(max(len(left), len(right))):
            yield (f"{path}/{index}", left[index] if index < len(left) else _MISSING,
                   right[index] if index < len(right) else _MISSING, False)
        return
    left_map = {_identity_token(item[identity_key]): item for item in left}
    right_map = {_identity_token(item[identity_key]): item for item in right}
    for token in sorted(set(left_map) | set(right_map)):
        label = _identity_label((right_map.get(token) or left_map[token])[identity_key])
        yield (f"{path}/[{identity_key}={label}]", left_map.get(token, _MISSING),
               right_map.get(token, _MISSING), False)


def _diff_values(before: Any, after: Any, path: str, changes: list[dict[str, Any]], masked: list[str]) -> None:
    """Record every raw difference, redacted; ``masked`` collects values redacted before they got here."""

    if before is _MISSING:
        _record_change(changes, path, "added", None, _redact(after))
    elif after is _MISSING:
        _record_change(changes, path, "removed", _redact(before), None)
    elif type(before) is type(after) and isinstance(before, (dict, list)):
        for child, left, right, secret in _children(before, after, path):
            if not secret:
                _diff_values(left, right, child, changes, masked)
                continue
            # One entry for the whole secret: which part of it moved is not printed.
            inner: list[dict[str, Any]] = []
            unknown: list[str] = []
            _diff_values(left, right, child, inner, unknown)
            if inner:
                kind = "added" if left is _MISSING else "removed" if right is _MISSING else "changed"
                _record_change(changes, child, kind, None if left is _MISSING else REDACTED,
                               None if right is _MISSING else REDACTED)
            elif unknown:
                masked.append(child)
    elif type(before) is not type(after) or before != after:
        _record_change(changes, path, "changed", _redact(before), _redact(after))
    elif before == REDACTED:
        masked.append(path or "/")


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
            reason = f" ({assertion['reason']})" if assertion.get("reason") else ""
            lines.append(f"- {status} expect {assertion['expect']}: `{assertion['path']}`{reason}")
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
    if result.get("already_redacted"):
        lines.extend(["", "## Not compared", "",
                      "These were already redacted in both inputs, so a change would not show; diff the raw snapshots.",
                      ""])
        lines.extend(f"- `{path}`" for path in result["already_redacted"])
    return "\n".join(lines) + "\n"
