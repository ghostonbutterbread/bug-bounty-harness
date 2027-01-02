#!/usr/bin/env python3
"""Central append helper for lightweight recon aggregate stores.

Agents use this when they discover URL-like recon facts during exploration.
Tool wrappers can also use it as the first promotion primitive before richer
manifest-based promotion exists.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

_RECON_DIR = Path(__file__).resolve().parent
_AGENT_DIR = _RECON_DIR.parent
for _path in (_AGENT_DIR, _RECON_DIR):
    _path_str = str(_path)
    if _path_str not in sys.path:
        sys.path.insert(0, _path_str)

import url_ingest
from rate_limiter import DEFAULT_TARGET_RPS
from scope_validator import ScopeValidator, strip_tool_annotation


# The portable shared-root contract for Recon Bus reads and writes. A caller can
# override it per command with --shared-base for controlled imports and tests.
SHARED_BASE = Path(os.environ.get("HARNESS_SHARED_BASE", "~/Shared/web_bounty")).expanduser()

AGGREGATE_FILES = {
    "url": "urls.txt",
    "alive": "alive.txt",
    "param": "params_raw.txt",
    "js": "jsfiles.txt",
    "dir": "dirs.txt",
    "host": "hosts.txt",
    "wild": "wild.txt",
}

# Query vocabulary is intentionally logical rather than path-shaped. Aliases are
# an input convenience only; every result returns the canonical artifact name.
ARTIFACT_ALIASES = {
    "url": "urls",
    "urls": "urls",
    "urls.txt": "urls",
    "alive": "alive",
    "alive.txt": "alive",
    "param": "params",
    "params": "params",
    "params.txt": "params",
    "param_raw": "params_raw",
    "params_raw": "params_raw",
    "params-raw": "params_raw",
    "params_raw.txt": "params_raw",
    "js": "jsfiles",
    "jsfiles": "jsfiles",
    "jsfiles.txt": "jsfiles",
    "dir": "dirs",
    "dirs": "dirs",
    "dirs.txt": "dirs",
    "host": "hosts",
    "hosts": "hosts",
    "hosts.txt": "hosts",
    "wild": "wild",
    "wild.txt": "wild",
}

QUERY_ARTIFACT_FILES = {
    "urls": "urls.txt",
    "alive": "alive.txt",
    "params": "params.txt",
    "params_raw": "params_raw.txt",
    "jsfiles": "jsfiles.txt",
    "dirs": "dirs.txt",
    "hosts": "hosts.txt",
    "wild": "wild.txt",
}

URL_INDEX_FILES = {"urls.txt", "alive.txt", "params_raw.txt", "jsfiles.txt"}

MIRRORS = {
    "urls.txt": ("urls/urls.txt",),
    "alive.txt": ("urls/alive.txt",),
    "params_raw.txt": ("params/params_raw.txt",),
    "params.txt": ("urls/params.txt", "params/params.txt"),
    "jsfiles.txt": ("js/js_urls.txt", "js/jsfiles.txt"),
    "hosts.txt": ("hosts/hosts.txt",),
}


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def aggregate_root(program: str) -> Path:
    return SHARED_BASE / program / "web" / "recon" / "aggregated"


def recon_root(program: str) -> Path:
    return SHARED_BASE / program / "web" / "recon"


def scopes_root() -> Path:
    """Where the scope puller saves scope for this shared root; same rule as ``scope_seed_files.scopes_base``."""
    base = SHARED_BASE.parent if SHARED_BASE.name in ("web_bounty", "binaries") else SHARED_BASE
    return base / "scopes"


def normalize_artifact(value: str) -> str:
    """Normalize a human artifact name to Recon Bus's canonical vocabulary."""
    normalized = str(value or "").strip().lower()
    artifact = ARTIFACT_ALIASES.get(normalized)
    if artifact is None:
        accepted = ", ".join(sorted(QUERY_ARTIFACT_FILES))
        raise ValueError(f"unsupported artifact {value!r}; use one of: {accepted}")
    return artifact


def query(args: argparse.Namespace) -> dict[str, object]:
    """Return one aggregate artifact's canonical location and compact metadata."""
    global SHARED_BASE
    original_shared_base = SHARED_BASE
    if args.shared_base:
        SHARED_BASE = Path(args.shared_base).expanduser()
    try:
        artifact = normalize_artifact(args.artifact)
        path = aggregate_root(args.program) / QUERY_ARTIFACT_FILES[artifact]
        result: dict[str, object] = {
            "program": args.program,
            "artifact": artifact,
            "path": str(path),
        }
        if not path.is_file():
            result.update({"status": "missing", "exit_code": 1})
            return result
        result.update({"status": "ok", "bytes": path.stat().st_size})
        if getattr(args, "format", "json") == "json":
            with path.open("r", encoding="utf-8", errors="ignore") as handle:
                result["line_count"] = sum(1 for _ in handle)
        return result
    finally:
        SHARED_BASE = original_shared_base


def safe_slug(value: str, *, default: str = "run") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "").strip()).strip("._-")
    return cleaned or default


def read_lines(paths: Iterable[str], values: Iterable[str], *, read_stdin: bool = False) -> list[str]:
    lines: list[str] = []
    for value in values:
        cleaned = normalize_line(value)
        if cleaned:
            lines.append(cleaned)
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            for raw in handle:
                cleaned = normalize_line(raw)
                if cleaned:
                    lines.append(cleaned)
    if read_stdin:
        for raw in sys.stdin:
            cleaned = normalize_line(raw)
            if cleaned:
                lines.append(cleaned)
    return dedupe_preserve_order(lines)


def normalize_line(value: str) -> str:
    text = str(value or "").strip()
    if not text or text.startswith("#"):
        return ""
    # Store exactly what the scope gate checks. Tool output such as
    # "https://host [1.2.3.4]" is unwrapped to its target; any other embedded
    # whitespace is preserved so the value stays refusable rather than being
    # admitted on the strength of its first token alone.
    return strip_tool_annotation(text)


def dedupe_preserve_order(lines: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        if line in seen:
            continue
        seen.add(line)
        out.append(line)
    return out


def write_lines(path: Path, lines: Iterable[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")


def read_file_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip()
    ]


def is_parameter_url(value: str) -> bool:
    """Return whether a value is a full HTTP(S) URL with a query string."""
    try:
        parsed = urlparse(value)
    except ValueError:
        # Unparseable authority is not a usable parameter URL.
        return False
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc and parsed.query)


@contextlib.contextmanager
def program_lock(root: Path):
    """Serialize aggregate writes for one program."""
    root.mkdir(parents=True, exist_ok=True)
    lock_path = root / ".recon_bus.lock"
    with lock_path.open("w", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def find_tool(name: str, explicit: str | None = None) -> str | None:
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.exists() and os.access(candidate, os.X_OK):
            return str(candidate)
        return explicit if shutil.which(explicit) else None
    resolved = shutil.which(name)
    if resolved:
        return resolved
    # Non-interactive SSH/tmux jobs often omit the user-level Go/local bin
    # directories even though recon tools are installed there.
    for directory in (Path.home() / "go" / "bin", Path.home() / ".local" / "bin", Path.home() / "bin"):
        candidate = directory / name
        if candidate.exists() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def merge_with_anew(source_path: Path, target_path: Path, delta_path: Path) -> dict[str, object]:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    delta_path.parent.mkdir(parents=True, exist_ok=True)
    if not target_path.exists():
        target_path.touch()

    source_lines = read_file_lines(source_path)
    anew_bin = find_tool("anew")
    if anew_bin:
        result = subprocess.run(
            [anew_bin, str(target_path)],
            input="".join(f"{line}\n" for line in source_lines),
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode == 0:
            delta_lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            write_lines(delta_path, delta_lines)
            return {"read": len(source_lines), "new": len(delta_lines), "mode": "anew"}

    existing = set(read_file_lines(target_path))
    delta_lines = [line for line in source_lines if line not in existing]
    if delta_lines:
        with target_path.open("a", encoding="utf-8") as handle:
            for line in delta_lines:
                handle.write(line + "\n")
    write_lines(delta_path, delta_lines)
    return {"read": len(source_lines), "new": len(delta_lines), "mode": "python"}


def run_uro(input_path: Path, output_path: Path, *, uro_bin: str | None = None) -> str:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    # Defense in depth: params.txt is a URL queue, never a parameter-name pack.
    input_lines = [line for line in read_file_lines(input_path) if is_parameter_url(line)]
    resolved = find_tool("uro", uro_bin)
    if resolved:
        tmp_output = output_path.with_name(f".{output_path.name}.{utc_stamp()}.tmp")
        result = subprocess.run(
            [resolved, "-o", str(tmp_output)],
            input="".join(f"{line}\n" for line in input_lines),
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode == 0 and tmp_output.exists():
            tmp_output.replace(output_path)
            return "uro"
        if tmp_output.exists():
            tmp_output.unlink()
    write_lines(output_path, sorted(set(input_lines)))
    return "sort-unique"


def published_rps(program: str) -> float | None:
    """The program's own limit in ``rate_limit.conf``; None when none is saved."""
    from program_config import ProgramConfig, _parse_rate_limit_conf

    conf = SHARED_BASE / program / "web" / "rate_limit.conf"
    if not conf.is_file():
        conf = SHARED_BASE / program / "rate_limit.conf"  # several programs keep it one level up
    return _parse_rate_limit_conf(conf, ProgramConfig(program)).rate_limit_rps if conf.is_file() else None


def probe_rps(program: str) -> float:
    """The default pace, or the program's own limit when that is lower."""
    published = published_rps(program)
    return DEFAULT_TARGET_RPS if published is None else min(DEFAULT_TARGET_RPS, published)


def run_httpx(input_path: Path, output_path: Path, *, httpx_bin: str | None = None,
              rps: float = DEFAULT_TARGET_RPS) -> dict[str, object]:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not read_file_lines(input_path):
        write_lines(output_path, [])
        return {"ran": False, "success": True, "reason": "empty-delta", "output": str(output_path), "count": 0}
    resolved = find_tool("httpx", httpx_bin)
    if not resolved:
        return {"ran": False, "success": False, "error": "httpx not found; install it or pass --httpx-bin", "output": str(output_path), "count": 0}
    # A delta is often one host, so the whole batch keeps the per-host pace
    # (httpx's own default is 150 a second on 50 threads).
    pace = ["-rl", str(int(rps)), "-t", str(int(rps))] if rps >= 1 else ["-rlm", str(max(1, int(rps * 60))), "-t", "1"]
    result = subprocess.run(
        [resolved, "-silent", "-no-color", *pace, "-l", str(input_path)],
        stdin=subprocess.DEVNULL,  # httpx reads an open stdin until it closes, even with -l
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return {"ran": True, "success": False, "error": f"httpx failed: {result.stderr.strip()[-500:]}", "output": str(output_path), "count": 0}
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    write_lines(output_path, dedupe_preserve_order(lines))
    return {"ran": True, "success": True, "output": str(output_path), "count": len(lines)}


def mirror_aggregates(program: str) -> dict[str, str]:
    root = aggregate_root(program)
    base = recon_root(program)
    mirrored: dict[str, str] = {}
    for source_name, destinations in MIRRORS.items():
        source = root / source_name
        if not source.exists():
            continue
        for relative in destinations:
            destination = base / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            sync_generated_mirror(source, destination)
            mirrored[relative] = str(destination)
    return mirrored


def sync_generated_mirror(source: Path, destination: Path) -> None:
    """Regenerate a derived mirror, leaving it non-writable between runs."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        destination.chmod(0o644)
    shutil.copy2(source, destination)
    destination.chmod(0o444)


class AllOutOfScope(SystemExit):
    """Every value was out of scope: nothing was appended, and all of them are quarantined."""

    def __init__(self, message: str, quarantined: dict[str, object]):
        super().__init__(message)
        self.quarantined = quarantined


def scope_violations(program: str, kind: str, values: Iterable[str]) -> list[str]:
    """Return values unsafe to promote into the program's routable corpus."""
    target_kinds = {"url", "alive", "param", "js", "host", "wild", "port"}
    if kind == "dir":
        values = [value for value in values if value.startswith(("http://", "https://"))]
    elif kind not in target_kinds:
        return []
    if not values:
        return []
    validator = ScopeValidator(program=program, strict=True, scopes_base=scopes_root())
    if validator.is_empty():
        raise SystemExit(f"no in-scope entries loaded for program {program!r}; refusing corpus append")
    invalid: list[str] = []
    for value in values:
        if kind == "wild":
            # wild.txt holds wildcard bases with the leading "*." stripped, so
            # accept either spelling and let is_wildcard_scope decide: it is
            # true only for a valid declared root not wholly excluded. It does
            # not mean every host/path under that root is allowed.
            base = value[2:] if value.startswith("*.") else value
            permitted = validator.is_wildcard_scope(base)
        elif kind == "host":
            # hosts.txt is an inventory. A host granted by URL, or with one path
            # excluded, belongs in it; is_in_scope needs the full URL to say so.
            permitted = validator.is_in_scope(value) or validator.classify_target(value)[0] != "out"
        elif kind == "port":
            # A "host:port" row. A URL rule grants only its own port.
            host, _, port = value.rpartition(":")
            permitted = port.isdigit() and validator.allows_port(host.strip("[]"), int(port))
        else:
            permitted = validator.is_in_scope(value)
        if not permitted:
            invalid.append(value)
    return invalid


def quarantine_scope_violations(program: str, kind: str, values: Iterable[str]) -> Path:
    path = recon_root(program) / "quarantine" / f"out_of_scope_{kind}.txt"
    existing = read_file_lines(path)
    write_lines(path, dedupe_preserve_order([*existing, *values]))
    return path


def index_delta(program: str, files: Iterable[Path], run_id: str, *, enabled: bool) -> list[str]:
    if not enabled:
        return []
    indexable_files = [path for path in files if path.name in URL_INDEX_FILES]
    if not indexable_files:
        return []
    indexed: list[str] = []
    original_base = url_ingest.SHARED_BASE
    url_ingest.SHARED_BASE = SHARED_BASE
    try:
        for path in indexable_files:
            if path.is_file() and path.stat().st_size > 0:
                url_ingest.ingest(
                    program,
                    source_file=str(path),
                    run_id=run_id,
                    scope_filter="off",
                    repull_scope=False,
                )
                indexed.append(str(path))
    finally:
        url_ingest.SHARED_BASE = original_base
    return indexed


def append(args: argparse.Namespace) -> dict[str, object]:
    global SHARED_BASE
    original_shared_base = SHARED_BASE
    original_url_ingest_base = url_ingest.SHARED_BASE
    if args.shared_base:
        SHARED_BASE = Path(args.shared_base).expanduser()
        url_ingest.SHARED_BASE = SHARED_BASE
    try:
        return _append(args)
    finally:
        SHARED_BASE = original_shared_base
        url_ingest.SHARED_BASE = original_url_ingest_base


def _append(args: argparse.Namespace) -> dict[str, object]:
    if args.kind not in AGGREGATE_FILES:
        raise SystemExit(f"unsupported kind: {args.kind}")
    if args.kind == "alive" and args.liveness == "probe":
        args.liveness = "known"

    run_id = safe_slug(args.run_id or f"recon-bus-{utc_stamp()}")
    root = aggregate_root(args.program)
    with program_lock(root):
        run_dir = root / "runs" / run_id
        incoming = run_dir / "incoming" / f"{args.kind}.txt"
        delta_dir = run_dir / "delta"

        lines = read_lines(args.input or [], args.value or [], read_stdin=args.stdin)
        if args.kind == "param":
            invalid = [line for line in lines if not is_parameter_url(line)]
            if invalid:
                raise ValueError(
                    "param inputs must be full HTTP(S) URLs with a query string; "
                    "store parameter-name observations in parameter_mining artifacts instead"
                )
        quarantined = None
        invalid = scope_violations(args.program, args.kind, lines)
        if invalid:
            quarantine = quarantine_scope_violations(args.program, args.kind, invalid)
            quarantined = {"count": len(invalid), "path": str(quarantine)}
            refused = set(invalid)
            lines = [line for line in lines if line not in refused]
            if not lines:
                raise AllOutOfScope(
                    f"refusing {len(invalid)} out-of-scope {args.kind} value(s); quarantined at {quarantine}",
                    quarantined,
                )
            print(
                f"recon-bus: {len(invalid)} out-of-scope {args.kind} value(s) NOT appended, quarantined at "
                f"{quarantine}; continuing with {len(lines)} in-scope value(s)",
                file=sys.stderr,
            )
        write_lines(incoming, lines)

        touched_files: list[Path] = []
        stats: dict[str, object] = {
            "program": args.program,
            "run_id": run_id,
            "kind": args.kind,
            "liveness": args.liveness,
            "incoming": str(incoming),
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "status": "ok",
        }
        if quarantined:
            stats["quarantined"] = quarantined

        target = root / AGGREGATE_FILES[args.kind]
        delta = delta_dir / AGGREGATE_FILES[args.kind]
        stats["primary"] = merge_with_anew(incoming, target, delta)
        touched_files.append(delta)

        if args.kind == "url" and args.liveness == "probe":
            httpx_output = run_dir / "normalized" / "httpx_alive.txt"
            pending_path = root / "pending_probe.txt"
            pending_batch = run_dir / "incoming" / "httpx_pending.txt"
            # Lines left from an earlier run were in scope then; an exclusion may be newer.
            waiting = read_file_lines(pending_path)
            stale = set(scope_violations(args.program, "url", waiting))
            if stale:
                path = quarantine_scope_violations(args.program, "url", sorted(stale))
                stats["pending_quarantined"] = {"count": len(stale), "path": str(path)}
            pending = dedupe_preserve_order([*(url for url in waiting if url not in stale), *read_file_lines(delta)])
            write_lines(pending_path, pending)
            write_lines(pending_batch, pending)
            stats["pending_probe"] = {"path": str(pending_path), "count": len(pending)}
            stats["httpx"] = run_httpx(pending_batch, httpx_output, httpx_bin=args.httpx_bin, rps=probe_rps(args.program))
            if stats["httpx"].get("success", stats["httpx"].get("ran", False)):
                write_lines(pending_path, [])
                alive_delta = delta_dir / "alive.txt"
                stats["alive"] = merge_with_anew(httpx_output, root / "alive.txt", alive_delta)
                touched_files.append(alive_delta)
            else:
                stats["status"] = "partial_probe_failed"
        elif args.kind == "url" and args.liveness == "known":
            alive_delta = delta_dir / "alive.txt"
            stats["alive"] = merge_with_anew(delta, root / "alive.txt", alive_delta)
            touched_files.append(alive_delta)
        elif args.kind == "alive":
            urls_delta = delta_dir / "urls.txt"
            stats["urls"] = merge_with_anew(incoming, root / "urls.txt", urls_delta)
            touched_files.append(urls_delta)

        if args.kind == "param":
            mode = run_uro(root / "params_raw.txt", root / "params.txt", uro_bin=args.uro_bin)
            stats["params_normalization"] = {"mode": mode, "output": str(root / "params.txt")}

        stats["mirrors"] = mirror_aggregates(args.program)
        try:
            stats["indexed"] = index_delta(args.program, touched_files, run_id, enabled=not args.no_index)
        except Exception as exc:
            stats["indexed"] = []
            stats["index_error"] = str(exc)
            stats["status"] = "partial_index_failed"

        manifest = run_dir / "manifest.json"
        manifest.write_text(json.dumps(stats, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        stats["manifest"] = str(manifest)
        return stats


def repair_params(args: argparse.Namespace) -> dict[str, object]:
    """Remove non-URL parameter observations from a legacy aggregate safely."""
    global SHARED_BASE
    original_shared_base = SHARED_BASE
    if args.shared_base:
        SHARED_BASE = Path(args.shared_base).expanduser()
    try:
        root = aggregate_root(args.program)
        raw_path = root / "params_raw.txt"
        params_path = root / "params.txt"
        with program_lock(root):
            raw_lines = read_file_lines(raw_path)
            url_lines = [line for line in raw_lines if is_parameter_url(line)]
            rejected = [line for line in raw_lines if not is_parameter_url(line)]
            rejected_path = recon_root(args.program) / "quarantine" / "non_url_param_candidates.txt"
            if rejected:
                existing = read_file_lines(rejected_path)
                write_lines(rejected_path, dedupe_preserve_order([*existing, *rejected]))
            write_lines(raw_path, url_lines)
            mode = run_uro(raw_path, params_path, uro_bin=args.uro_bin)
            mirrors = mirror_aggregates(args.program)
        return {
            "program": args.program,
            "params_raw": str(raw_path),
            "params": str(params_path),
            "kept_urls": len(url_lines),
            "quarantined_non_urls": len(rejected),
            "quarantine": str(rejected_path) if rejected else None,
            "params_normalization": mode,
            "mirrors": mirrors,
            "status": "ok",
        }
    finally:
        SHARED_BASE = original_shared_base


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Append recon discoveries into canonical aggregate stores.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    append_parser = subparsers.add_parser("append", help="Append URL-like discoveries into aggregate stores.")
    append_parser.add_argument("program")
    append_parser.add_argument(
        "--kind",
        choices=sorted(AGGREGATE_FILES),
        required=True,
        help="Type of input being appended.",
    )
    append_parser.add_argument("--value", action="append", help="Single value to append. Repeatable.")
    append_parser.add_argument("--input", action="append", help="Input file. Repeatable.")
    append_parser.add_argument("--stdin", action="store_true", help="Read input values from stdin.")
    append_parser.add_argument("--run-id", help="Run id for the append operation.")
    append_parser.add_argument(
        "--liveness",
        choices=("unknown", "known", "probe"),
        default="probe",
        help="For URL inputs: probe the new delta by default; use unknown for record-only imports or known for pre-probed input.",
    )
    append_parser.add_argument("--httpx-bin", help="Override httpx binary path.")
    append_parser.add_argument("--uro-bin", help="Override uro binary path.")
    append_parser.add_argument("--shared-base", help="Override Shared web_bounty root for tests or controlled imports.")
    append_parser.add_argument("--no-index", action="store_true", help="Skip url_index SQLite ingest.")
    append_parser.set_defaults(func=append)

    query_parser = subparsers.add_parser(
        "query",
        help="Resolve an aggregate artifact without searching cwd or compatibility mirrors.",
    )
    query_parser.add_argument("program")
    query_parser.add_argument("--artifact", required=True, help="Artifact such as params, urls, jsfiles, or hosts.")
    query_parser.add_argument(
        "--format",
        choices=("json", "path", "lines"),
        default="json",
        help="Return metadata (default), only the canonical path, or artifact lines.",
    )
    query_parser.add_argument("--shared-base", help="Override $HARNESS_SHARED_BASE for this query.")
    query_parser.set_defaults(func=query)

    promote_parser = subparsers.add_parser(
        "promote-run",
        help="Promote URL-like artifacts from a completed recon tool run.",
    )
    promote_parser.add_argument("program")
    promote_parser.add_argument("--run-root", required=True, help="Completed tool run directory to scan.")
    promote_parser.add_argument("--run-id", help="Stable source run id used for promoted artifact provenance.")
    promote_parser.add_argument("--shared-base", help="Override Shared web_bounty root for tests or controlled imports.")
    promote_parser.add_argument("--no-index", action="store_true", help="Skip url_index SQLite ingest.")
    promote_parser.add_argument("--no-probe", dest="probe_urls", action="store_false", help="Do not httpx-probe the new URL delta.")
    promote_parser.add_argument("--httpx-bin", help="Override httpx binary for automatic URL-delta probing.")
    promote_parser.set_defaults(probe_urls=True)
    from agents.recon.promote_run import promote_run

    promote_parser.set_defaults(func=promote_run)

    repair_parser = subparsers.add_parser(
        "repair-params",
        help="Repair a legacy params aggregate by retaining only full parameterized URLs.",
    )
    repair_parser.add_argument("program")
    repair_parser.add_argument("--uro-bin", help="Override uro binary path.")
    repair_parser.add_argument("--shared-base", help="Override Shared web_bounty root for tests or controlled repairs.")
    repair_parser.set_defaults(func=repair_params)

    from agents.recon.mirror import mirror, verify

    mirror_parser = subparsers.add_parser("mirror", help="Rebuild legacy recon compatibility files from aggregates.")
    mirror_parser.add_argument("program")
    mirror_parser.add_argument("--shared-base", help="Override Shared web_bounty root for tests or controlled imports.")
    mirror_parser.set_defaults(func=mirror)

    verify_parser = subparsers.add_parser("verify", help="Fail if generated recon mirrors are missing, stale, or writable.")
    verify_parser.add_argument("program")
    verify_parser.add_argument("--shared-base", help="Override Shared web_bounty root for tests or controlled imports.")
    verify_parser.set_defaults(func=verify)

    from agents.recon import watch_runs

    watch_runs.add_parser(subparsers)
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = args.func(args)
    except ValueError as exc:
        parser.error(str(exc))
    if args.command == "query" and result.get("status") == "ok" and args.format == "path":
        print(result["path"])
    elif args.command == "query" and result.get("status") == "ok" and args.format == "lines":
        sys.stdout.write(Path(str(result["path"])).read_text(encoding="utf-8", errors="ignore"))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    if not isinstance(result, dict):
        return 0
    # partial_*: something was stored, but a probe, index or promotion step was not.
    failed = str(result.get("status", "")).startswith("partial_")
    return int(result.get("exit_code", 1 if failed else 0))


if __name__ == "__main__":
    raise SystemExit(main())
