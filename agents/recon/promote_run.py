#!/usr/bin/env python3
"""Promote normalized artifacts from a completed recon tool run."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

from agents.recon import bus


DIRECTORY_NAMES = ("normalized", "parsed", "raw")
URL_BEARING_KINDS = ("url", "param", "js")

# Exact basenames, including the established plain-text aliases. Metadata,
# diagnostic subsets and backups are not queue inputs. In particular wild.txt
# is maintained from verified scope, never promoted from discovery output.
FILENAME_KINDS = {
    "params_raw.txt": "param",
    "params.txt": "param",
    "jsfiles.txt": "js",
    "js_urls.txt": "js",
    "javascript.txt": "js",
    "alive.txt": "alive",
    "httpx.txt": "alive",
    "live.txt": "alive",
    "hosts.txt": "host",
    "host.txt": "host",
    "subdomains.txt": "host",
    "subdomain.txt": "host",
    "dirs.txt": "dir",
    "directories.txt": "dir",
    "paths.txt": "dir",
    "urls.txt": "url",
    "url.txt": "url",
    "url-output.txt": "url",  # Existing manifest-declared output contract.
    "live-hosts.txt": "alive",
    "url_seed.txt": "url",
    "javascript_urls.txt": "js",
    "all_urls.txt": "url",
    "ports.txt": "port",
    "port.txt": "port",
    "naabu.txt": "port",
    "ports.jsonl": "port",
    "naabu.jsonl": "port",
}


def is_params_view(path: Path) -> bool:
    return path.name.lower() == "params.txt"


def is_params_raw(path: Path) -> bool:
    return path.name.lower() == "params_raw.txt"


def classify_path(path: Path) -> str | None:
    """Return the recon bus aggregate kind implied by a known output filename."""
    return FILENAME_KINDS.get(path.name.lower())


def _dedupe_paths(paths: Iterable[Path]) -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    for path in paths:
        resolved = path.resolve()
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        out.append(path)
    return out


def _direct_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(path for path in directory.iterdir() if path.is_file())


def _under_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False

def _internal_log(path: Path, run_root: Path) -> bool:
    """Exclude internal log directories in both declared and resolved paths."""
    try:
        declared = path.absolute().relative_to(run_root.absolute())
        resolved = path.resolve().relative_to(run_root.resolve())
    except ValueError:
        return True  # Never admit a path outside the run, including symlink escapes.
    return "_logs" in declared.parts[:-1] or "_logs" in resolved.parts[:-1]


def _resolve_manifest_path(value: str, run_root: Path, excluded: list[Path] | None = None) -> Path | None:
    text = str(value or "").strip()
    if not text:
        return None
    candidate = Path(text).expanduser()
    if not candidate.is_absolute():
        candidate = run_root / candidate
    if candidate.is_file() and _under_root(candidate, run_root):
        if _internal_log(candidate, run_root):
            if excluded is not None:
                excluded.append(candidate)
        else:
            return candidate
    return None


def _manifest_path_values(value: object, *, key_hint: str = "") -> Iterable[str]:
    if isinstance(value, dict):
        for key, child in value.items():
            hint = f"{key_hint}.{key}" if key_hint else str(key)
            yield from _manifest_path_values(child, key_hint=hint)
        return
    if isinstance(value, list):
        for child in value:
            yield from _manifest_path_values(child, key_hint=key_hint)
        return
    if not isinstance(value, str):
        return

    lowered = key_hint.lower()
    if any(marker in lowered for marker in ("output", "file", "path", "artifact", "normalized", "parsed")):
        yield value


def manifest_declared_files(run_root: Path, excluded: list[Path] | None = None) -> list[Path]:
    manifest = run_root / "manifest.json"
    if not manifest.is_file():
        return []
    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"recon-bus: {manifest} is not valid JSON ({exc}); outputs it declares outside "
              f"{', '.join(DIRECTORY_NAMES)} are not promoted", file=sys.stderr)
        return []

    paths = []
    for value in _manifest_path_values(payload):
        path = _resolve_manifest_path(value, run_root, excluded)
        if path is not None:
            paths.append(path)
    return _dedupe_paths(paths)


def discover_candidate_files(run_root: Path, excluded: list[Path] | None = None) -> dict[str, list[Path]]:
    files: list[Path] = []
    files.extend(_direct_files(run_root))
    for name in DIRECTORY_NAMES:
        files.extend(_direct_files(run_root / name))
    files.extend(manifest_declared_files(run_root, excluded))

    grouped: dict[str, list[Path]] = defaultdict(list)
    for path in _dedupe_paths(files):
        kind = classify_path(path)
        if not kind:
            continue
        if _internal_log(path, run_root):
            if excluded is not None:
                excluded.append(path)
            continue
        grouped[kind].append(path)
    # Recon-Ry keeps content-discovery output partitioned by HTTP status under
    # dirs_status/. Preserve those flat result files as the durable dir queue
    # rather than requiring every producer to create a duplicate dirs.txt.
    # Do not let the status-directory exception admit scope or metadata files.
    non_queue_names = {
        "wild.txt", "hosts.jsonl", "httpx.jsonl", "httpx_ip_raw.txt",
        "waf_hosts.txt", "unprotected_hosts.txt",
    }
    for status_dir in sorted(path for path in run_root.rglob("dirs_status") if path.is_dir() and not _internal_log(path, run_root)):
        for path in sorted(status_dir.rglob("*")):
            if not path.is_file():
                continue
            if _internal_log(path, run_root):
                if excluded is not None:
                    excluded.append(path)
            elif path.name.lower() not in non_queue_names:
                grouped["dir"].append(path)
    grouped = {kind: _dedupe_paths(paths) for kind, paths in grouped.items()}
    if any(is_params_raw(path) for path in grouped.get("param", [])):
        grouped["param"] = [path for path in grouped["param"] if not is_params_view(path)]
    return {kind: sorted(paths) for kind, paths in sorted(grouped.items())}


def append_kind(
    *,
    program: str,
    kind: str,
    files: list[Path],
    run_root: Path,
    shared_base: str | None,
    no_index: bool,
    run_id: str | None = None,
    liveness: str = "unknown",
    httpx_bin: str | None = None,
    values: list[str] | None = None,
) -> dict[str, object]:
    append_args = argparse.Namespace(
        program=program,
        kind=kind,
        value=values or [],
        input=[str(path) for path in files],
        stdin=False,
        run_id=f"{bus.safe_slug(run_id)}-{kind}" if run_id else f"promote-{bus.safe_slug(run_root.name)}-{kind}",
        liveness=liveness,
        httpx_bin=httpx_bin,
        uro_bin=None,
        shared_base=shared_base,
        no_index=no_index,
    )
    try:
        return bus.append(append_args)
    except bus.AllOutOfScope as exc:
        # One kind can be entirely third-party (CDN scripts); the others still count.
        print(f"recon-bus: {exc}", file=sys.stderr)
        return {"status": "all_out_of_scope", "quarantined": exc.quarantined}


def url_candidates(files: Iterable[Path]) -> tuple[list[str], dict[str, dict[str, int]]]:
    """Parse URL queues without treating console output as targets.

    Malformed URL-looking lines remain hard errors with source locations; ordinary
    console lines are counted so coverage is explicit rather than silently lost.
    """
    urls: list[str] = []
    seen: set[str] = set()
    coverage: dict[str, dict[str, int]] = {}
    for path in files:
        counts = {"lines": 0, "accepted_urls": 0, "ignored_non_url": 0, "duplicates": 0}
        coverage[str(path)] = counts
        for number, raw in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            value = bus.normalize_line(raw)
            counts["lines"] += 1
            if not value:
                continue
            if not value.lower().startswith(("http://", "https://")):
                counts["ignored_non_url"] += 1
                continue
            try:
                parsed = urlparse(value)
                if not parsed.netloc or not parsed.hostname or any(char.isspace() for char in value):
                    raise ValueError("invalid HTTP(S) authority or embedded whitespace")
                # Accessing port validates malformed authority ports if present.
                parsed.port
            except ValueError as exc:
                raise ValueError(f"invalid URL candidate at {path}:{number}: {exc}") from exc
            if value in seen:
                counts["duplicates"] += 1
                continue
            seen.add(value)
            urls.append(value)
            counts["accepted_urls"] += 1
    return urls, coverage

def normalize_host_port(host: object, port_value: object) -> tuple[str, int] | None:
    host_text = str(host or "").strip().lower()
    if "://" in host_text:
        parsed = urlparse(host_text)
        host_text = (parsed.hostname or "").lower()
        if port_value is None:
            port_value = parsed.port
    if isinstance(port_value, str) and "/" in port_value:
        port_value = port_value.split("/", 1)[0]
    try:
        port = int(port_value)
    except (TypeError, ValueError):
        return None
    if not host_text or port < 1 or port > 65535:
        return None
    return host_text, port


def parse_port_line(line: str) -> list[tuple[str, int]]:
    """Every host and port one scanner line names; empty when it names none."""
    value = str(line or "").strip()
    try:
        if value.startswith("{"):
            payload = json.loads(value)
            host = payload.get("host") or payload.get("ip") or payload.get("url")
            ports = payload.get("port") if payload.get("port") is not None else payload.get("ports")
            found = [normalize_host_port(host, port.get("Port") if isinstance(port, dict) else port)
                     for port in (ports if isinstance(ports, list) else [ports])]
        elif "://" in value:
            parsed = urlparse(value)
            found = [normalize_host_port(parsed.hostname, parsed.port)]
        else:
            host, _, port_value = value.rpartition(":")
            found = [normalize_host_port(host, port_value)]
    except ValueError:  # bad JSON, or an authority urlparse refuses
        return []
    return [row for row in found if row]


def _read_port_records(files: Iterable[Path], program: str, run_root: Path) -> tuple[list[dict[str, object]], int]:
    """Port rows sorted by host and port, and how many lines named no host and port."""
    seen: set[tuple[str, int]] = set()
    rows: list[dict[str, object]] = []
    unread = 0
    for path in files:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parsed = parse_port_line(raw)
            unread += bool(raw.strip()) and not parsed
            for host, port in parsed:
                if (host, port) in seen:
                    continue
                seen.add((host, port))
                rows.append(
                    {
                        "program": program,
                        "host": host,
                        "port": port,
                        "source": "promote-run",
                        "source_file": str(path),
                        "run_root": str(run_root),
                    }
                )
    rows.sort(key=lambda row: (str(row["host"]), int(row["port"])))
    return rows, unread


def _append_jsonl(path: Path, rows: Iterable[dict[str, object]]) -> dict[str, int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_keys: set[tuple[str, int]] = set()
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            parsed = normalize_host_port(payload.get("host") or payload.get("ip") or payload.get("url"), payload.get("port"))
            if parsed:
                existing_keys.add(parsed)
    new_rows = []
    for row in rows:
        parsed = normalize_host_port(row.get("host"), row.get("port"))
        if not parsed or parsed in existing_keys:
            continue
        existing_keys.add(parsed)
        new_rows.append(row)
    if new_rows:
        with path.open("a", encoding="utf-8") as handle:
            for row in new_rows:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
    return {"read": len(list(rows)) if not isinstance(rows, list) else len(rows), "new": len(new_rows)}


def _append_lines(path: Path, lines: Iterable[str]) -> dict[str, int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = set(bus.read_file_lines(path))
    new_lines = [line for line in lines if line not in existing]
    if new_lines:
        with path.open("a", encoding="utf-8") as handle:
            for line in new_lines:
                handle.write(line + "\n")
    return {"read": len(list(lines)) if not isinstance(lines, list) else len(lines), "new": len(new_lines)}


def promote_ports(
    *,
    program: str,
    files: list[Path],
    run_root: Path,
    shared_base: str | None,
) -> dict[str, object]:
    original_shared_base = bus.SHARED_BASE
    if shared_base:
        bus.SHARED_BASE = Path(shared_base).expanduser()
    try:
        rows, unread = _read_port_records(files, program, run_root)
        refused = set(bus.scope_violations(program, "port", [f"{row['host']}:{row['port']}" for row in rows]))
        rows = [row for row in rows if f"{row['host']}:{row['port']}" not in refused]
        lines = [f"{row['host']}:{row['port']}" for row in rows]
        checked = {"files": [str(path) for path in files], "normalized_count": len(rows), "unread_lines": unread}
        if refused:
            path = bus.quarantine_scope_violations(program, "port", sorted(refused))
            checked["quarantined"] = {"count": len(refused), "path": str(path)}
            print(f"recon-bus: {len(refused)} out-of-scope host:port row(s) NOT promoted, quarantined at {path}; "
                  f"continuing with {len(rows)} in-scope row(s)", file=sys.stderr)
            if not rows:
                return {**checked, "status": "all_out_of_scope"}
        services_root = bus.recon_root(program) / "services"
        services_jsonl = services_root / "ports.jsonl"
        services_txt = services_root / "ports.txt"
        services_append_jsonl = _append_jsonl(services_jsonl, rows)
        services_append_txt = _append_lines(services_txt, lines)
        aggregate_root = bus.aggregate_root(program)
        aggregate_jsonl = aggregate_root / "ports.jsonl"
        aggregate_txt = aggregate_root / "ports.txt"
        aggregate_append_jsonl = _append_jsonl(aggregate_jsonl, rows)
        aggregate_append_txt = _append_lines(aggregate_txt, lines)
        return {
            **checked,
            "status": "ok",
            "services_ports_jsonl": str(services_jsonl),
            "services_ports_txt": str(services_txt),
            "aggregated_ports_jsonl": str(aggregate_jsonl),
            "aggregated_ports_txt": str(aggregate_txt),
            "append": {
                "services_ports_jsonl": services_append_jsonl,
                "services_ports_txt": services_append_txt,
                "aggregated_ports_jsonl": aggregate_append_jsonl,
                "aggregated_ports_txt": aggregate_append_txt,
            },
        }
    finally:
        bus.SHARED_BASE = original_shared_base


def promote_run(args: argparse.Namespace) -> dict[str, object]:
    run_root = Path(args.run_root).expanduser()
    if not run_root.is_dir():
        raise SystemExit(f"--run-root is not a directory: {run_root}")

    excluded_logs: list[Path] = []
    discovered = discover_candidate_files(run_root, excluded_logs)
    appends: dict[str, dict[str, object]] = {}

    # A URL may arrive in an URL, parameter, or JavaScript artifact. Promote
    # every full HTTP(S) URL into the broad URL inventory first, and probe only
    # its newly deduplicated delta. Flat alive.txt remains a positive tool queue;
    # absence from it is not a claim that a URL is dead.
    # Parse all URL-shaped files before any append so malformed URL-looking
    # input cannot leave behind a partial promotion.
    parsed_by_kind: dict[str, list[str]] = {}
    coverage: dict[str, dict[str, int]] = {}
    for kind in (*URL_BEARING_KINDS, "alive"):
        parsed_by_kind[kind], file_coverage = url_candidates(discovered.get(kind, []))
        coverage.update(file_coverage)
    candidates = list(dict.fromkeys(url for kind in URL_BEARING_KINDS for url in parsed_by_kind[kind]))
    # Crawlers write query-less URLs into params_raw.txt. They are kept above as
    # URLs; only the ones with a query string are parameter URLs.
    param_urls = [url for url in parsed_by_kind["param"] if bus.is_parameter_url(url)]
    param_urls_without_query = len(parsed_by_kind["param"]) - len(param_urls)
    parsed_by_kind["param"] = param_urls

    if parsed_by_kind["alive"]:
        appends["alive"] = append_kind(
            program=args.program,
            kind="alive",
            files=[],
            values=parsed_by_kind["alive"],
            run_root=run_root,
            shared_base=args.shared_base,
            no_index=args.no_index,
            run_id=getattr(args, "run_id", None),
            liveness="known",
        )

    if candidates:
        appends["url"] = append_kind(
            program=args.program,
            kind="url",
            files=[],
            values=candidates,
            run_root=run_root,
            shared_base=args.shared_base,
            no_index=args.no_index,
            run_id=getattr(args, "run_id", None),
            liveness="probe" if getattr(args, "probe_urls", True) else "unknown",
            httpx_bin=getattr(args, "httpx_bin", None),
        )

    for kind, files in discovered.items():
        if kind in {"port", "url", "alive"}:
            continue
        if kind in {"param", "js"} and not parsed_by_kind[kind]:
            continue
        appends[kind] = append_kind(
            program=args.program,
            kind=kind,
            files=[] if kind in {"param", "js"} else files,
            values=parsed_by_kind[kind] if kind in {"param", "js"} else None,
            run_root=run_root,
            shared_base=args.shared_base,
            no_index=args.no_index,
            run_id=getattr(args, "run_id", None),
        )
    services = None
    if discovered.get("port"):
        services = promote_ports(
            program=args.program,
            files=discovered["port"],
            run_root=run_root,
            shared_base=args.shared_base,
        )

    outcomes = {**appends, **({"port": services} if services else {})}
    append_statuses = {
        kind: str(result.get("status", "ok"))
        for kind, result in outcomes.items()
        if isinstance(result, dict)
    }
    refused = {kind for kind, status in append_statuses.items() if status == "all_out_of_scope"}
    failed_appends = {
        kind: status for kind, status in append_statuses.items() if status != "ok" and kind not in refused
    }
    if refused and refused == set(append_statuses):
        failed_appends = {kind: append_statuses[kind] for kind in sorted(refused)}
    return {
        "program": args.program,
        "run_root": str(run_root),
        "discovered": {kind: [str(path) for path in files] for kind, files in discovered.items()},
        "excluded_internal_logs": [str(path) for path in _dedupe_paths(excluded_logs)],
        "coverage": coverage,
        "param_urls_without_query": param_urls_without_query,
        "appends": appends,
        "quarantined": {
            kind: result["quarantined"] for kind, result in outcomes.items() if result.get("quarantined")
        },
        "services": services,
        "probe_urls": bool(getattr(args, "probe_urls", True)),
        "status": "partial_promotion_failed" if failed_appends else "ok" if appends or services else "nothing_to_promote",
        "failed_appends": failed_appends,
    }
