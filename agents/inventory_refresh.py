#!/usr/bin/env python3
"""Run configured incremental inventory refreshers for a BBH lane.

Configuration lives at ``<lane>/recon/inventory_refresh.json`` (version 1) as
an ordered ``steps`` list. Built-in steps run offline artifact builders with
incremental caches; ``command`` steps run an explicit local command. State is
kept atomically at ``<lane>/recon/inventory_refresh_state.json`` and runs are
serialized with ``recon/inventory_refresh.lock``. Missing configuration is a
disabled no-op; invalid configuration or a failed step is reported without
crashing callers.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import subprocess
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents import js_chunk_locations, js_proxy_provenance  # noqa: E402
from agents.storage_resolver import resolve_storage  # noqa: E402

CONFIG_RELPATH = "recon/inventory_refresh.json"
STATE_RELPATH = "recon/inventory_refresh_state.json"
LOCK_RELPATH = "recon/inventory_refresh.lock"
CONFIG_VERSION = 1
DEFAULT_COMMAND_TIMEOUT = 300.0
DIAGNOSTIC_LIMIT = 2000
STEP_KINDS = ("proxy_provenance", "js_chunk_locations", "command")


class InventoryConfigError(ValueError):
    """Invalid inventory refresh configuration."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _bound_text(value, limit: int = DIAGNOSTIC_LIMIT) -> str:
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return text
    head = limit // 2
    tail = limit - head - 5
    return text[:head] + "\n...\n" + text[-tail:]


def _safe_error(exc: BaseException) -> str:
    text = " ".join(f"{type(exc).__name__}: {exc}".split())
    return text[:500]


def config_path(root: str | Path) -> Path:
    return Path(root) / CONFIG_RELPATH


def state_path(root: str | Path) -> Path:
    return Path(root) / STATE_RELPATH


def _expand_path(value: str, field: str) -> Path:
    try:
        return Path(value).expanduser()
    except (RuntimeError, ValueError, KeyError) as exc:
        raise InventoryConfigError(f"{field}: cannot expand path: {exc}") from None


def _has_glob_magic(value: str) -> bool:
    return any(ch in value for ch in "*?[")


def _resolve_path(root: Path, value, field: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise InventoryConfigError(f"{field} must be a non-empty path string")
    path = _expand_path(value, field)
    if path.is_absolute():
        return Path(os.path.abspath(path))
    return Path(os.path.abspath(root / path))


def _resolve_glob_pattern(root: Path, value: str, field: str) -> str:
    path = _expand_path(value, field)
    if path.is_absolute():
        return os.fspath(path)
    # Escape the literal lane root so metacharacters in the root path do not
    # turn resolved literal paths into accidental glob patterns.
    return os.path.join(glob.escape(os.fspath(root)), os.fspath(path))


def _list_paths(root: Path, step: dict, key: str, *, required: bool = False) -> list[Path]:
    raw = step.get(key)
    if raw is None:
        if required:
            raise InventoryConfigError(f"missing required list {key}")
        return []
    if not isinstance(raw, list):
        raise InventoryConfigError(f"{key} must be a list of paths")
    values = []
    for index, item in enumerate(raw):
        values.append(_resolve_path(root, item, f"{key}[{index}]"))
    if required and not values:
        raise InventoryConfigError(f"{key} must not be empty")
    return values


def _single_path(root: Path, step: dict, key: str, *, required: bool = True) -> Path | None:
    raw = step.get(key)
    if raw is None:
        if required:
            raise InventoryConfigError(f"missing required path {key}")
        return None
    return _resolve_path(root, raw, key)


def _suffix_list(step: dict, key: str, alias: str) -> list[str]:
    raw = step.get(key)
    if raw is None:
        raw = step.get(alias)
    if raw is None:
        return []
    values = [raw] if isinstance(raw, str) else raw
    if not isinstance(values, list):
        raise InventoryConfigError(f"{key} must be a list of strings")
    normalized: list[str] = []
    for value in values:
        if not isinstance(value, str):
            raise InventoryConfigError(f"{key} entries must be strings")
        text = value.strip()
        if text:
            normalized.append(text)
    return normalized


def _number(step: dict, key: str, default: float | None = None, *,
            minimum: float | None = None) -> float | None:
    raw = step.get(key, default)
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise InventoryConfigError(f"{key} must be a number")
    value = float(raw)
    if minimum is not None and value < minimum:
        raise InventoryConfigError(f"{key} must be >= {minimum}")
    return value


def _integer(step: dict, key: str, default: int, *, minimum: int = 1) -> int:
    raw = step.get(key, default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise InventoryConfigError(f"{key} must be an integer")
    if raw < minimum:
        raise InventoryConfigError(f"{key} must be >= {minimum}")
    return raw


def _optional_string(step: dict, key: str) -> str | None:
    raw = step.get(key)
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise InventoryConfigError(f"{key} must be a string")
    text = raw.strip()
    return text or None


def _normalize_step(root: Path, raw: dict, index: int, seen_ids: set[str]) -> dict:
    kind = raw.get("kind")
    if kind not in STEP_KINDS:
        raise InventoryConfigError(f"step {index}: unknown kind {kind!r}")
    raw_id = raw.get("id", raw.get("name"))
    if raw_id is None:
        step_id = f"{kind}-{index}"
    else:
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise InventoryConfigError(f"step {index}: id must be a non-empty string")
        step_id = raw_id.strip()
    if step_id in seen_ids:
        raise InventoryConfigError(f"step {index}: duplicate step id {step_id!r}")
    seen_ids.add(step_id)
    base = {"id": step_id, "kind": kind}
    if kind == "proxy_provenance":
        base.update({
            "flows": _list_paths(root, raw, "flows", required=True),
            "output": _single_path(root, raw, "output", required=True),
            "cache": _single_path(root, raw, "cache", required=False),
            "known_chunks": _list_paths(root, raw, "known_chunks"),
            "page_host_suffixes": _suffix_list(raw, "page_host_suffixes", "page_host_suffix"),
            "chunk_host_suffixes": _suffix_list(raw, "chunk_host_suffixes", "chunk_host_suffix"),
            "sequence_window": _number(
                raw, "sequence_window",
                default=js_proxy_provenance.DEFAULT_SEQUENCE_WINDOW, minimum=0.0,
            ),
            "max_chunk_url": _integer(
                raw, "max_chunk_url", js_proxy_provenance.DEFAULT_MAX_CHUNK_URL, minimum=1,
            ),
            "max_html_bytes": _integer(
                raw, "max_html_bytes", js_proxy_provenance.DEFAULT_MAX_HTML_BYTES, minimum=0,
            ),
            "workers": _integer(
                raw, "workers", js_proxy_provenance.DEFAULT_WORKERS, minimum=1,
            ),
        })
    elif kind == "js_chunk_locations":
        route_chunks = _list_paths(root, raw, "route_chunks")
        chunk_origin = _list_paths(root, raw, "chunk_origin")
        provenance_sqlite = _list_paths(root, raw, "provenance_sqlite")
        if not (route_chunks or chunk_origin or provenance_sqlite):
            raise InventoryConfigError(
                "js_chunk_locations step requires route_chunks, chunk_origin, "
                "or provenance_sqlite"
            )
        base.update({
            "route_chunks": route_chunks,
            "chunk_origin": chunk_origin,
            "provenance_sqlite": provenance_sqlite,
            "output": _single_path(root, raw, "output", required=True),
            "default_host": _optional_string(raw, "default_host"),
            "max_chunk_url": _integer(raw, "max_chunk_url", 2048, minimum=1),
        })
    else:
        argv_raw = raw.get("argv")
        if (not isinstance(argv_raw, list) or not argv_raw
                or not all(isinstance(arg, str) and arg for arg in argv_raw)):
            raise InventoryConfigError("command step requires a non-empty argv list of strings")
        argv = [arg.replace("{root}", str(root)) for arg in argv_raw]
        inputs_raw = raw.get("inputs", [])
        if not isinstance(inputs_raw, list):
            raise InventoryConfigError("inputs must be a list of paths or globs")
        inputs = []
        input_globs = []
        input_patterns = []
        for i, item in enumerate(inputs_raw):
            resolved = _resolve_path(root, item, f"inputs[{i}]")
            is_glob = _has_glob_magic(item)
            inputs.append(resolved)
            input_globs.append(is_glob)
            input_patterns.append(
                _resolve_glob_pattern(root, item, f"inputs[{i}]") if is_glob else ""
            )
        outputs_raw = raw.get("outputs", [])
        if not isinstance(outputs_raw, list):
            raise InventoryConfigError("outputs must be a list of paths")
        outputs = [
            _resolve_path(root, item, f"outputs[{i}]")
            for i, item in enumerate(outputs_raw)
        ]
        timeout = _number(raw, "timeout_seconds", default=DEFAULT_COMMAND_TIMEOUT, minimum=0.001)
        base.update({
            "argv": argv,
            "inputs": inputs,
            "input_globs": input_globs,
            "input_patterns": input_patterns,
            "outputs": outputs,
            "timeout_seconds": timeout,
        })
    return base


def load_config(root: str | Path = ".") -> dict | None:
    """Load and validate lane configuration; return None when missing."""
    root_path = Path(root).resolve()
    path = config_path(root_path)
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InventoryConfigError(f"cannot read config {path}: {exc}") from None
    if not isinstance(raw, dict):
        raise InventoryConfigError("config must be a JSON object")
    version = raw.get("version")
    if isinstance(version, bool) or version != CONFIG_VERSION:
        raise InventoryConfigError(
            f"unsupported config version {version!r}; expected {CONFIG_VERSION}"
        )
    raw_steps = raw.get("steps")
    if not isinstance(raw_steps, list):
        raise InventoryConfigError("steps must be a list")
    steps: list[dict] = []
    seen_ids: set[str] = set()
    for index, raw_step in enumerate(raw_steps):
        if not isinstance(raw_step, dict):
            raise InventoryConfigError(f"step {index} must be an object")
        steps.append(_normalize_step(root_path, raw_step, index, seen_ids))
    return {
        "version": CONFIG_VERSION,
        "root": str(root_path),
        "config": str(path),
        "steps": steps,
    }


def _atomic_write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    try:
        tmp.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _load_state(path: Path) -> tuple[dict, list[str]]:
    if not path.is_file():
        return {"version": 1, "steps": {}}, []
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"version": 1, "steps": {}}, [f"ignored unreadable refresh state: {exc}"]
    if not isinstance(state, dict) or not isinstance(state.get("steps"), dict):
        return {"version": 1, "steps": {}}, ["ignored malformed refresh state"]
    state["version"] = 1
    return state, []


@contextmanager
def _refresh_lock(root: Path):
    lock_path = root / LOCK_RELPATH
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = lock_path.open("a+", encoding="utf-8")
    lock_mod = None
    try:
        import fcntl as lock_mod
        lock_mod.flock(handle.fileno(), lock_mod.LOCK_EX)
    except ImportError:
        lock_mod = None
    try:
        yield
    finally:
        if lock_mod is not None:
            try:
                lock_mod.flock(handle.fileno(), lock_mod.LOCK_UN)
            except OSError:
                pass
        handle.close()

def _stat_token(path: Path) -> dict:
    try:
        stat = path.stat()
    except OSError:
        return {"path": os.fspath(path), "missing": True}
    token = {
        "path": os.fspath(path),
        "size": int(stat.st_size),
        "mtime_ns": int(stat.st_mtime_ns),
        "inode": int(stat.st_ino),
    }
    if path.is_dir():
        token["type"] = "dir"
    else:
        token["type"] = "file"
    return token


def _path_entry_token(path: Path) -> dict:
    if path.is_dir():
        token = _stat_token(path)
        files = []
        try:
            children = sorted(path.rglob("*"))
        except OSError:
            children = []
        for child in children:
            if child.is_file():
                files.append(_stat_token(child))
        token["files"] = files
        return token
    return _stat_token(path)


def _path_tokens(paths: Iterable[Path]) -> list[dict]:
    """Return ordered tokens per configured path, preserving duplicates."""
    return [_path_entry_token(Path(path)) for path in paths]


def _command_input_tokens(step: dict) -> list[dict]:
    inputs = step.get("inputs") or []
    glob_flags = step.get("input_globs") or [False] * len(inputs)
    patterns = step.get("input_patterns") or [""] * len(inputs)
    tokens: list[dict] = []
    for path, is_glob, pattern in zip(inputs, glob_flags, patterns):
        if not is_glob:
            tokens.append(_path_entry_token(Path(path)))
            continue
        matches = sorted(glob.glob(pattern, recursive=True)) if pattern else []
        if not matches:
            tokens.append({
                "pattern": os.fspath(path),
                "glob": True,
                "missing": True,
            })
            continue
        tokens.append({
            "pattern": os.fspath(path),
            "glob": True,
            "matches": [_path_entry_token(Path(match)) for match in matches],
        })
    return tokens


def _file_tokens(paths: Iterable[Path]) -> list[dict]:
    return [_stat_token(Path(path)) for path in paths]


def _signature(tokens: list[dict], extra: dict) -> str:
    payload = json.dumps(
        {"tokens": tokens, "extra": extra},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _step_input_signature(step: dict, root: Path) -> str:
    kind = step["kind"]
    if kind == "proxy_provenance":
        flow_files = js_proxy_provenance.discover_flow_files(step["flows"])
        extra = {
            "page_host_suffixes": step["page_host_suffixes"],
            "chunk_host_suffixes": step["chunk_host_suffixes"],
            "sequence_window": step["sequence_window"],
            "max_chunk_url": step["max_chunk_url"],
            "max_html_bytes": step["max_html_bytes"],
            "inputs": {
                "flows": _path_tokens(step["flows"]),
                "flow_files": _file_tokens(flow_files),
                "known_chunks": _path_tokens(step["known_chunks"]),
            },
        }
        return _signature([], extra)
    if kind == "js_chunk_locations":
        extra = {
            "default_host": step["default_host"],
            "max_chunk_url": step["max_chunk_url"],
            "inputs": {
                "route_chunks": _path_tokens(step["route_chunks"]),
                "chunk_origin": _path_tokens(step["chunk_origin"]),
                "provenance_sqlite": _path_tokens(step["provenance_sqlite"]),
            },
        }
        return _signature([], extra)
    extra = {
        "argv": step["argv"],
        "outputs": [os.fspath(path) for path in step["outputs"]],
        "timeout_seconds": step["timeout_seconds"],
        "inputs": _command_input_tokens(step),
    }
    return _signature([], extra)


def _step_output_signature(step: dict, root: Path) -> str:
    kind = step["kind"]
    if kind in ("proxy_provenance", "js_chunk_locations"):
        tokens = _path_tokens([step["output"]])
    else:
        tokens = _path_tokens(step["outputs"])
    return _signature(tokens, {"kind": kind})


def _outputs_present(step: dict) -> bool:
    kind = step["kind"]
    if kind in ("proxy_provenance", "js_chunk_locations"):
        return Path(step["output"]).is_file()
    outputs = step["outputs"]
    if not outputs:
        return True
    return all(Path(path).exists() for path in outputs)


def _bound_value(value, depth: int = 0):
    if depth > 4:
        return _bound_text(value, 200)
    if isinstance(value, str):
        return _bound_text(value, 500)
    if isinstance(value, list):
        out = [_bound_value(item, depth + 1) for item in value[:50]]
        if len(value) > 50:
            out.append(f"... {len(value) - 50} more")
        return out
    if isinstance(value, dict):
        items = list(value.items())
        out = {}
        for key, item in items[:80]:
            out[str(key)] = _bound_value(item, depth + 1)
        if len(items) > 80:
            out["..."] = f"{len(items) - 80} more keys"
        return out
    return value


def _bound_summary(summary: dict | None) -> dict:
    if not summary:
        return {}
    return _bound_value(summary, 0)


def _run_proxy_provenance_step(step: dict, root: Path, force: bool) -> dict:
    summary = js_proxy_provenance.build_provenance(
        flows=step["flows"],
        output=step["output"],
        known_chunks=step["known_chunks"],
        page_host_suffixes=step["page_host_suffixes"],
        chunk_host_suffixes=step["chunk_host_suffixes"],
        sequence_window=step["sequence_window"],
        max_chunk_url=step["max_chunk_url"],
        max_html_bytes=step["max_html_bytes"],
        workers=step["workers"],
        cache_path=step["cache"],
        force=force,
    )
    warnings = []
    if summary.get("status") == "completed_with_failures":
        failed_files = summary.get("failed_files") or []
        detail = ""
        if failed_files and isinstance(failed_files[0], dict):
            first = failed_files[0]
            detail = f": {first.get('file', '')}: {first.get('error', '')}"
        warnings.append(
            f"proxy_provenance: {summary.get('flows_failed', 0)} flow file(s) failed; "
            "see step summary"
        )
        return {
            "status": "error",
            "changed": bool(summary.get("changed")),
            "error": _bound_text(
                f"proxy_provenance: {summary.get('flows_failed', 0)} flow file(s) failed{detail}",
                500,
            ),
            "summary": summary,
            "warnings": warnings,
        }
    return {
        "status": "success",
        "changed": bool(summary.get("changed")),
        "summary": summary,
        "warnings": warnings,
    }


def _run_js_chunk_locations_step(step: dict, root: Path, force: bool) -> dict:
    rows, summary = js_chunk_locations.build_records(
        route_chunks=step["route_chunks"],
        chunk_origin=step["chunk_origin"],
        provenance_sqlite=step["provenance_sqlite"],
        default_host=step["default_host"],
        max_chunk_url=step["max_chunk_url"],
    )
    changed = js_chunk_locations.write_jsonl(step["output"], rows)
    summary = {**summary, "output": str(step["output"].resolve()), "changed": changed}
    return {"status": "success", "changed": changed, "summary": summary, "warnings": []}


def _as_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _run_command_step(step: dict, root: Path, force: bool) -> dict:
    outputs = step["outputs"]
    before_sig = _step_output_signature({"kind": "command", "outputs": outputs}, root) if outputs else None
    timeout = step["timeout_seconds"]
    try:
        proc = subprocess.run(
            step["argv"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = _bound_text(_as_text(exc.stdout))
        stderr = _bound_text(_as_text(exc.stderr))
        return {
            "status": "error",
            "changed": False,
            "error": _bound_text(f"command timed out after {timeout}s", 500),
            "summary": {
                "exit_code": None, "timed_out": True,
                "stdout": stdout, "stderr": stderr,
            },
            "warnings": [],
        }
    except OSError as exc:
        return {
            "status": "error",
            "changed": False,
            "error": _safe_error(exc),
            "summary": {"exit_code": None, "stdout": "", "stderr": ""},
            "warnings": [],
        }
    stdout = _bound_text(proc.stdout or "")
    stderr = _bound_text(proc.stderr or "")
    summary = {
        "exit_code": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
    }
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip() or f"exit code {proc.returncode}"
        return {
            "status": "error",
            "changed": False,
            "error": _bound_text(f"command exited with {proc.returncode}: {detail}", 500),
            "summary": summary,
            "warnings": [],
        }
    if outputs:
        after_sig = _step_output_signature({"kind": "command", "outputs": outputs}, root)
        changed = after_sig != before_sig
    else:
        changed = True
    return {"status": "success", "changed": changed, "summary": summary, "warnings": []}


_HANDLERS = {
    "proxy_provenance": _run_proxy_provenance_step,
    "js_chunk_locations": _run_js_chunk_locations_step,
    "command": _run_command_step,
}


def run_refresh(root: str | Path = ".", *, force: bool = False) -> dict:
    """Run configured refresh steps for a lane; never raises expected failures."""
    root_path = Path(root).resolve()
    cfg_path = config_path(root_path)
    if not cfg_path.exists():
        return {
            "enabled": False,
            "status": "disabled",
            "changed": False,
            "force": bool(force),
            "config": str(cfg_path),
            "steps": [],
            "warnings": [],
        }
    try:
        config = load_config(root_path)
    except InventoryConfigError as exc:
        error = str(exc)
        return {
            "enabled": True,
            "status": "config_error",
            "changed": False,
            "force": bool(force),
            "config": str(cfg_path),
            "error": error,
            "steps": [],
            "warnings": [error],
        }
    assert config is not None
    with _refresh_lock(root_path):
        s_path = state_path(root_path)
        state, state_warnings = _load_state(s_path)
        state.setdefault("steps", {})
        warnings: list[str] = list(state_warnings)
        step_reports: list[dict] = []
        any_changed = False
        any_error = False
        for step in config["steps"]:
            step_id = step["id"]
            kind = step["kind"]
            prior = state["steps"].get(step_id)
            if not isinstance(prior, dict):
                prior = None
            started_at = _now_iso()
            try:
                input_sig = _step_input_signature(step, root_path)
            except Exception as exc:
                error = _safe_error(exc)
                finished_at = _now_iso()
                entry = {
                    "kind": kind,
                    "status": "error",
                    "input_signature": None,
                    "output_signature": None,
                    "changed": False,
                    "started_at": started_at,
                    "finished_at": finished_at,
                    "summary": {},
                    "error": error,
                }
                state["steps"][step_id] = entry
                _atomic_write_json(s_path, state)
                step_reports.append({
                    "id": step_id, "kind": kind, "status": "error",
                    "changed": False, "summary": {}, "error": error,
                })
                any_error = True
                continue
            current_output_sig = None
            if _outputs_present(step):
                try:
                    current_output_sig = _step_output_signature(step, root_path)
                except Exception:
                    current_output_sig = None
            prior_output_sig = prior.get("output_signature") if prior else None
            if (
                not force
                and prior is not None
                and prior.get("status") == "success"
                and prior.get("kind", kind) == kind
                and prior.get("input_signature") == input_sig
                and prior_output_sig is not None
                and current_output_sig == prior_output_sig
            ):
                prior_warnings = list(prior.get("warnings") or [])
                warnings.extend(prior_warnings)
                step_reports.append({
                    "id": step_id,
                    "kind": kind,
                    "status": "skipped",
                    "changed": False,
                    "summary": prior.get("summary") or {},
                    "output_signature": prior.get("output_signature"),
                    "warnings": prior_warnings,
                })
                continue
            handler = _HANDLERS[kind]
            outcome: dict = {}
            try:
                outcome = handler(step, root_path, force)
                status = str(outcome.get("status") or "success")
                error = outcome.get("error")
                changed = bool(outcome.get("changed"))
                step_summary = _bound_summary(outcome.get("summary") or {})
                step_warnings = list(outcome.get("warnings") or [])
            except Exception as exc:
                status = "error"
                error = _safe_error(exc)
                changed = False
                step_summary = {}
                step_warnings = []
            finished_at = _now_iso()
            try:
                output_sig = _step_output_signature(step, root_path)
            except Exception:
                output_sig = None
            entry = {
                "kind": kind,
                "status": status,
                "input_signature": input_sig,
                "output_signature": output_sig,
                "changed": changed,
                "started_at": started_at,
                "finished_at": finished_at,
                "summary": step_summary,
                "error": error,
            }
            if step_warnings:
                entry["warnings"] = step_warnings
            state["steps"][step_id] = entry
            state["updated_at"] = finished_at
            _atomic_write_json(s_path, state)
            report_step = {
                "id": step_id,
                "kind": kind,
                "status": status,
                "changed": changed,
                "summary": step_summary,
                "output_signature": output_sig,
            }
            if error:
                report_step["error"] = error
            if step_warnings:
                report_step["warnings"] = step_warnings
            step_reports.append(report_step)
            warnings.extend(step_warnings)
            any_changed = any_changed or changed
            if status == "error":
                any_error = True
        state["version"] = 1
        state["updated_at"] = _now_iso()
        _atomic_write_json(s_path, state)
        return {
            "enabled": True,
            "status": "completed_with_errors" if any_error else "success",
            "changed": any_changed,
            "force": bool(force),
            "config": str(cfg_path),
            "state": str(s_path),
            "steps": step_reports,
            "warnings": warnings,
        }


def status_report(root: str | Path = ".") -> dict:
    """Read configuration and last refresh state without mutating anything."""
    root_path = Path(root).resolve()
    cfg_path = config_path(root_path)
    s_path = state_path(root_path)
    config = None
    config_error = None
    try:
        config = load_config(root_path)
    except InventoryConfigError as exc:
        config_error = str(exc)
    state, state_warnings = _load_state(s_path)
    state_steps = state.get("steps") or {}
    steps: list[dict] = []
    if config is not None:
        for step in config["steps"]:
            record = state_steps.get(step["id"])
            if isinstance(record, dict):
                steps.append({
                    "id": step["id"],
                    "kind": step["kind"],
                    **record,
                })
            else:
                steps.append({
                    "id": step["id"],
                    "kind": step["kind"],
                    "status": "never_run",
                })
    elif not config_error:
        for step_id, record in state_steps.items():
            if isinstance(record, dict):
                steps.append({"id": step_id, **record})
    warnings = list(state_warnings)
    if config_error:
        warnings.append(config_error)
    if not cfg_path.exists():
        status = "disabled"
    elif config_error:
        status = "config_error"
    else:
        status = "configured"
    return {
        "enabled": config is not None,
        "status": status,
        "config_exists": cfg_path.exists(),
        "config": str(cfg_path),
        "state_path": str(s_path),
        "state_exists": s_path.is_file(),
        "updated_at": state.get("updated_at") if isinstance(state, dict) else None,
        "steps": steps,
        "warnings": warnings,
        "error": config_error,
    }


def _resolve_root(args) -> Path:
    if args.program:
        layout = resolve_storage(
            args.program, family=args.family, lane=args.lane,
            root_override=args.root, create=False,
        )
        return Path(layout.lane_root)
    return Path(args.root or ".").resolve()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "status"):
        p = sub.add_parser(name, help=f"{name} configured inventory refresh")
        p.add_argument("--program", default=None)
        p.add_argument("--family", default="web_bounty")
        p.add_argument("--lane", default="web")
        p.add_argument("--root", default=None)
        p.add_argument("--json", action="store_true", help="Emit JSON")
        if name == "run":
            p.add_argument("--force", action="store_true", help="Re-run every step")
    return parser


def _print_text_warnings(report: dict) -> None:
    seen: set[str] = set()
    for warning in report.get("warnings") or []:
        if not warning:
            continue
        text = str(warning)
        print(f"warning: {text}")
        seen.add(text)
    for step in report.get("steps") or []:
        step_id = step.get("id") or step.get("kind") or "step"
        for warning in step.get("warnings") or []:
            if not warning:
                continue
            text = str(warning)
            if text in seen:
                continue
            print(f"- {step_id} warning: {text}")
            seen.add(text)


def _print_text_run(report: dict) -> None:
    if report.get("status") == "disabled":
        print("inventory_refresh: disabled (no recon/inventory_refresh.json)")
        _print_text_warnings(report)
        return
    if report.get("status") == "config_error":
        print(f"inventory_refresh: config error: {report.get('error')}")
        _print_text_warnings(report)
        return
    counts = {"success": 0, "skipped": 0, "error": 0}
    for step in report.get("steps") or []:
        counts[step.get("status", "error")] = counts.get(step.get("status", "error"), 0) + 1
    print(
        f"inventory_refresh: {report.get('status')} "
        f"(changed={'yes' if report.get('changed') else 'no'}, "
        f"success={counts.get('success', 0)}, skipped={counts.get('skipped', 0)}, "
        f"error={counts.get('error', 0)})"
    )
    for step in report.get("steps") or []:
        if step.get("status") == "error":
            print(f"- {step.get('id')} ({step.get('kind')}): {step.get('error')}")
    _print_text_warnings(report)


def _print_text_status(report: dict) -> None:
    print(f"inventory_refresh: {report.get('status')} config={report.get('config')}")
    for step in report.get("steps") or []:
        line = f"- {step.get('id')} [{step.get('kind')}] {step.get('status')}"
        if step.get("changed") is not None and step.get("status") not in ("never_run", None):
            line += f" changed={'yes' if step.get('changed') else 'no'}"
        if step.get("finished_at"):
            line += f" at={step.get('finished_at')}"
        if step.get("error"):
            line += f" error={step.get('error')}"
        print(line)
    _print_text_warnings(report)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = _resolve_root(args)
    if args.command == "run":
        report = run_refresh(root, force=args.force)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            _print_text_run(report)
        if report.get("status") == "disabled":
            return 0
        if report.get("status") == "config_error":
            return 1
        return 1 if any(step.get("status") == "error" for step in report.get("steps") or []) else 0
    report = status_report(root)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        _print_text_status(report)
    return 1 if report.get("status") == "config_error" else 0


if __name__ == "__main__":
    raise SystemExit(main())
