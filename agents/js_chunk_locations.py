#!/usr/bin/env python3
"""Normalize JS chunk -> page/route mappings for Surface Index ingestion.

Reads JS route-chunk closure TSVs (including proxy-provenance TSVs from
``agents/js_proxy_provenance.py``) and/or chunk-origin TSVs (and optionally an
inventory provenance SQLite table) and writes the canonical JSONL source
``<lane>/recon/js/chunk_locations.jsonl``. Surface Index turns each row into a
``js_chunk`` location plus a ``route --loads_js_chunk--> js_chunk`` edge, so a
chunk can be resolved to the page that loads it and back.

Offline only: reads local artifacts and writes one local JSONL file; no
network or target traffic.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sqlite3
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.surface_index.schema import normalize_path, url_parts  # noqa: E402
from agents.storage_resolver import resolve_storage  # noqa: E402

DEFAULT_OUTPUT = "recon/js/chunk_locations.jsonl"
EVIDENCE_PRIORITY = {
    "entry_closure": 4,
    "chunk_origin_provenance": 3,
    "js_provenance": 2,
    "route_chunk_candidates": 1,
    # Existing route-chunk TSVs emit these kinds; keep them at the baseline
    # priority explicitly so proxy-only rows always rank below them.
    "html_script": 1,
    "next_routemap": 1,
    # Offline mitmproxy provenance is supplementary: it fills missing
    # route -> chunk mappings but never replaces richer closure/inventory rows
    # regardless of --route-chunks input order. The relative order also picks
    # the best proxy evidence deterministically: document HTML > full Referer
    # > same-file sequence attribution.
    "proxy_html_script": 0,
    "proxy_referer": -1,
    "proxy_sequence": -2,
}


def _clean(value) -> str:
    return str(value).strip() if value is not None else ""


def _int_or_none(value):
    raw = _clean(value)
    if raw == "":
        return None
    try:
        return int(raw)
    except ValueError:
        try:
            return int(float(raw))
        except ValueError:
            return None


def _split_list(value, separators=(",",)) -> list[str]:
    raw = _clean(value)
    if not raw:
        return []
    for sep in separators:
        raw = raw.replace(sep, ",")
    return sorted({part.strip() for part in raw.split(",") if part.strip()})


def _read_tsv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        return [dict(row) for row in csv.DictReader(fh, delimiter="\t")]


def _prefix(page_key: str) -> str:
    return page_key.split(":", 1)[0] if ":" in page_key else ""


def _host_from_page_key(page_key: str) -> str | None:
    if not page_key.startswith("wild:"):
        return None
    rest = page_key[5:]
    host = rest.split("/", 1)[0].strip().lower().rstrip(".")
    return host or None


def _route_from_row(row: dict, prefix_hosts: dict[str, str], default_host: str | None) -> str:
    route = _clean(row.get("route"))
    if not route:
        return ""
    if route.startswith(("http://", "https://")):
        return route
    if not route.startswith("/"):
        route = "/" + route
    page_key = _clean(row.get("page_key"))
    host = _host_from_page_key(page_key)
    if not host and page_key:
        host = prefix_hosts.get(_prefix(page_key))
    if not host and default_host:
        host = default_host.strip().lower().rstrip(".")
    if not host:
        return ""
    return f"https://{host}{route}"


def _lookup_origin(origin_by_key: dict, chunk_url: str, sha256: str) -> dict | None:
    if chunk_url:
        hit = origin_by_key.get(("url", chunk_url))
        if hit is not None:
            return hit
    if sha256:
        hit = origin_by_key.get(("sha", sha256))
        if hit is not None:
            return hit
    return None


def _origin_record(row: dict) -> dict:
    return {
        "url": _clean(row.get("url") or row.get("chunk_url")),
        "sha256": _clean(row.get("sha256") or row.get("chunk_sha256")),
        "chunk_id": _clean(row.get("chunk_id")),
        "filename": _clean(row.get("filename")),
        "bytes": _int_or_none(row.get("bytes")),
        "sink_sites": _int_or_none(row.get("sink_sites")),
        "source_sites": _int_or_none(row.get("source_sites")),
        "sink_families": _split_list(row.get("sink_families")),
        "source_families": _split_list(row.get("source_families")),
        "runtime_url": _clean(row.get("runtime_url")),
        "build_ids": _split_list(row.get("build_ids"), separators=(";",)),
        "provenance_pages": _split_list(row.get("provenance_pages")),
        "metadata_present": _clean(row.get("metadata_present")),
    }


def _row_record(*, route_url: str, chunk_url: str, sha256: str, evidence_kind: str,
                source: str, fields: dict | None = None) -> dict | None:
    route_parts = url_parts(route_url)
    if not route_parts.get("host") or not route_parts.get("path_key"):
        return None
    chunk_parts = url_parts(chunk_url)
    if not chunk_parts.get("host") or not chunk_parts.get("path_key"):
        return None
    fields = fields or {}
    record = {
        "route_url": route_url,
        "route_host": route_parts["host"],
        "route_path": route_parts["path"] or "/",
        "route_path_key": route_parts["path_key"],
        "chunk_url": chunk_url,
        "chunk_host": chunk_parts["host"],
        "chunk_path": chunk_parts["path"] or "/",
        "chunk_path_key": chunk_parts["path_key"],
        "chunk_sha256": sha256 or "",
        "evidence_kind": evidence_kind,
        "source": source,
    }
    for key in (
        "page_key", "chunk_id", "build_id", "build_ids", "runtime_file", "runtime_url",
        "closure_role", "bytes", "sink_sites", "source_sites", "sink_families",
        "source_families", "metadata_present", "narrowed_from", "provenance_pages",
        "page_context", "run_id", "timestamp", "status",
    ):
        value = fields.get(key)
        if value not in (None, "", [], {}):
            record[key] = value
    return record


def _is_empty_value(value) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip() == ""
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) == 0
    return False


def _merge_missing_fields(target: dict, source: dict) -> None:
    """Fill target gaps from source without overwriting richer non-empty fields."""
    for key, value in source.items():
        if key == "_priority":
            continue
        if _is_empty_value(target.get(key)) and not _is_empty_value(value):
            target[key] = value


def _base_key(record: dict) -> tuple:
    return (
        record["route_host"], record["route_path_key"],
        record["chunk_host"], record["chunk_path_key"],
    )


class _RecordIndex:
    """Per-route/chunk-path SHA index kept in sync with ``records``.

    Empty-SHA matching is O(1): a base maps each SHA to its record key, and
    ``best_nonempty`` caches the winning non-empty SHA by ``(-priority, sha)``
    so ``_put`` never scans all records.
    """

    def __init__(self) -> None:
        self.by_sha: dict[tuple, dict[str, tuple[tuple, int]]] = {}
        self.best_nonempty: dict[tuple, tuple[int, str, tuple]] = {}

    def _consider(self, base: tuple, sha: str, key: tuple, priority: int) -> None:
        if not sha:
            return
        best = self.best_nonempty.get(base)
        if (best is None or priority > best[0]
                or (priority == best[0] and sha < best[1])):
            self.best_nonempty[base] = (priority, sha, key)

    def add(self, key: tuple, priority: int) -> None:
        base, sha = key[:4], key[4]
        self.by_sha.setdefault(base, {})[sha] = (key, priority)
        self._consider(base, sha, key, priority)

    def replace(self, key: tuple, priority: int) -> None:
        base, sha = key[:4], key[4]
        self.by_sha.setdefault(base, {})[sha] = (key, priority)
        self._consider(base, sha, key, priority)

    def remove(self, key: tuple) -> None:
        base, sha = key[:4], key[4]
        shas = self.by_sha.get(base)
        if shas is None:
            return
        entry = shas.get(sha)
        if entry is None or entry[0] != key:
            return
        shas.pop(sha, None)
        if not shas:
            self.by_sha.pop(base, None)
        if sha:
            best = self.best_nonempty.get(base)
            if best is not None and best[2] == key:
                self.best_nonempty.pop(base, None)
                for other_sha, (other_key, other_priority) in shas.items():
                    self._consider(base, other_sha, other_key, other_priority)

    def related_key(self, base: tuple, sha: str) -> tuple | None:
        shas = self.by_sha.get(base)
        if not shas:
            return None
        if sha:
            entry = shas.get("")
            return entry[0] if entry is not None else None
        best = self.best_nonempty.get(base)
        return best[2] if best is not None else None


def _put(records: dict[tuple, dict], record: dict, priority: int,
         skipped: Counter, index: _RecordIndex) -> None:
    base = _base_key(record)
    sha = record.get("chunk_sha256") or ""
    key = (*base, sha)
    prior = records.get(key)
    if prior is not None:
        prior_priority = int(prior.get("_priority", 0))
        if priority <= prior_priority:
            # Keep the richer existing row, but accept missing metadata from it.
            _merge_missing_fields(prior, record)
            skipped["duplicate"] += 1
            return
        # A better-evidenced mapping for the same route/chunk/sha replaces the
        # row; carry richer scalar metadata forward rather than blanking it.
        merged = dict(record)
        _merge_missing_fields(merged, prior)
        merged["_priority"] = priority
        records[key] = merged
        index.replace(key, priority)
        skipped["replaced_duplicate"] += 1
        return

    # When only one side has a SHA-256 (e.g. an HTML proxy row with no captured
    # body vs. a known-SHA route row), match by route/chunk path via the index.
    old_key = index.related_key(base, sha)
    prior = records.get(old_key) if old_key is not None else None
    if old_key is not None and prior is None:
        index.remove(old_key)
        old_key = None
    if old_key is not None and prior is not None:
        prior_priority = int(prior.get("_priority", 0))
        prior_sha = prior.get("chunk_sha256") or ""
        if not sha:
            # Incoming row lacks SHA; fill it from the existing mapping.
            if prior_sha:
                if priority <= prior_priority:
                    _merge_missing_fields(prior, record)
                    skipped["duplicate"] += 1
                    return
                merged = dict(record)
                merged["chunk_sha256"] = prior_sha
                _merge_missing_fields(merged, prior)
                merged["_priority"] = priority
                records[old_key] = merged
                index.replace(old_key, priority)
                skipped["replaced_duplicate"] += 1
                return
        else:
            # Existing row lacks SHA; promote it to the known SHA and merge.
            new_key = (*base, sha)
            if priority <= prior_priority:
                prior["chunk_sha256"] = sha
                _merge_missing_fields(prior, record)
                records.pop(old_key, None)
                records[new_key] = prior
                index.remove(old_key)
                index.add(new_key, prior_priority)
                skipped["duplicate"] += 1
                return
            merged = dict(record)
            _merge_missing_fields(merged, prior)
            merged["chunk_sha256"] = sha
            merged["_priority"] = priority
            records.pop(old_key, None)
            records[new_key] = merged
            index.remove(old_key)
            index.add(new_key, priority)
            skipped["replaced_duplicate"] += 1
            return

    record = dict(record)
    record["_priority"] = priority
    records[key] = record
    index.add(key, priority)


def _load_origins(paths: list[Path], skipped: Counter) -> dict[tuple, dict]:
    origins: dict[tuple, dict] = {}
    for path in paths:
        for row in _read_tsv(path):
            rec = _origin_record(row)
            if rec["url"]:
                origins[("url", rec["url"])] = rec
            if rec["sha256"]:
                origins[("sha", rec["sha256"])] = rec
        skipped["origin_files"] += 1
    return origins


def _load_route_chunks(paths: list[Path], origins: dict[tuple, dict], default_host: str | None,
                       records: dict[tuple, dict], skipped: Counter, index: _RecordIndex) -> None:
    loaded_rows: list[tuple[str, dict]] = []
    prefix_hosts: dict[str, set[str]] = {}
    for path in paths:
        rows = _read_tsv(path)
        skipped["route_chunk_files"] += 1
        for row in rows:
            route = _clean(row.get("route"))
            page_key = _clean(row.get("page_key"))
            if route.startswith(("http://", "https://")):
                host = url_parts(route).get("host")
                if host and page_key:
                    prefix_hosts.setdefault(_prefix(page_key), set()).add(host)
            loaded_rows.append((path.name, row))
    unique_hosts = {prefix: next(iter(hosts)) for prefix, hosts in prefix_hosts.items() if len(hosts) == 1}

    for source_name, row in loaded_rows:
        route_url = _route_from_row(row, unique_hosts, default_host)
        chunk_url = _clean(row.get("chunk_url") or row.get("url"))
        sha256 = _clean(row.get("sha256") or row.get("chunk_sha256"))
        if not route_url or not chunk_url:
            skipped["invalid_route_or_chunk"] += 1
            continue
        origin = _lookup_origin(origins, chunk_url, sha256) or {}
        fields = {
            "page_key": _clean(row.get("page_key")),
            "chunk_id": _clean(row.get("chunk_id")),
            "build_id": _clean(row.get("build_id")),
            "build_ids": origin.get("build_ids") or [],
            "runtime_file": _clean(row.get("runtime_file")),
            "runtime_url": origin.get("runtime_url") or "",
            "closure_role": _clean(row.get("closure_role")),
            "bytes": _int_or_none(row.get("bytes")) if _clean(row.get("bytes")) != "" else origin.get("bytes"),
            "sink_sites": _int_or_none(row.get("sink_sites")) if _clean(row.get("sink_sites")) != "" else origin.get("sink_sites"),
            "source_sites": _int_or_none(row.get("source_sites")) if _clean(row.get("source_sites")) != "" else origin.get("source_sites"),
            "sink_families": _split_list(row.get("sink_families")) or origin.get("sink_families") or [],
            "source_families": _split_list(row.get("source_families")) or origin.get("source_families") or [],
            "metadata_present": _clean(row.get("metadata_present")),
            "narrowed_from": _clean(row.get("narrowed_from")),
            "provenance_pages": origin.get("provenance_pages") or [],
        }
        evidence = _clean(row.get("evidence_kind")) or "route_chunk_candidates"
        rec = _row_record(
            route_url=route_url, chunk_url=chunk_url, sha256=sha256,
            evidence_kind=evidence, source=source_name, fields=fields,
        )
        if rec is None:
            skipped["invalid_route_or_chunk"] += 1
            continue
        _put(records, rec, EVIDENCE_PRIORITY.get(evidence, 1), skipped, index)

        # Chunk-origin captures also carry coarse page provenance (typically
        # home, login, templates). Add those mappings when they are not already
        # present from a route-chunk candidate row.
        for page in origin.get("provenance_pages") or []:
            page_parts = url_parts(page)
            if not page_parts.get("host") or not page_parts.get("path_key"):
                skipped["invalid_provenance_page"] += 1
                continue
            page_rec = _row_record(
                route_url=page, chunk_url=chunk_url, sha256=sha256,
                evidence_kind="chunk_origin_provenance", source=source_name,
                fields={
                    **fields,
                    "provenance_pages": origin.get("provenance_pages") or [],
                },
            )
            if page_rec is not None:
                _put(records, page_rec, EVIDENCE_PRIORITY["chunk_origin_provenance"], skipped, index)


def _load_origins_only(origins: dict[tuple, dict], records: dict[tuple, dict], skipped: Counter,
                       index: _RecordIndex) -> None:
    """Add chunk-origin provenance for chunks that had no route-chunk row."""
    seen_chunks = {(r["chunk_url"], r["chunk_sha256"]) for r in records.values()}
    for key, rec in origins.items():
        if key[0] != "url":
            continue
        chunk_url = rec.get("url") or ""
        sha256 = rec.get("sha256") or ""
        if (chunk_url, sha256) in seen_chunks:
            continue
        for page in rec.get("provenance_pages") or []:
            page_parts = url_parts(page)
            if not page_parts.get("host") or not page_parts.get("path_key"):
                skipped["invalid_provenance_page"] += 1
                continue
            page_rec = _row_record(
                route_url=page, chunk_url=chunk_url, sha256=sha256,
                evidence_kind="chunk_origin_provenance", source="chunk-origin",
                fields={
                    "chunk_id": rec.get("chunk_id"),
                    "build_ids": rec.get("build_ids") or [],
                    "runtime_url": rec.get("runtime_url"),
                    "bytes": rec.get("bytes"),
                    "sink_sites": rec.get("sink_sites"),
                    "source_sites": rec.get("source_sites"),
                    "sink_families": rec.get("sink_families") or [],
                    "source_families": rec.get("source_families") or [],
                    "provenance_pages": rec.get("provenance_pages") or [],
                    "metadata_present": rec.get("metadata_present"),
                },
            )
            if page_rec is not None:
                _put(records, page_rec, EVIDENCE_PRIORITY["chunk_origin_provenance"], skipped, index)


def _load_provenance(paths: list[Path], max_chunk_url: int, records: dict[tuple, dict],
                     skipped: Counter, index: _RecordIndex) -> None:
    for path in paths:
        uri = path.resolve().as_uri() + "?mode=ro"
        con = sqlite3.connect(uri, uri=True)
        con.row_factory = sqlite3.Row
        try:
            table = con.execute(
                "select name from sqlite_master where type='table' and name='js_provenance'"
            ).fetchone()
            if table is None:
                skipped["provenance_missing_table"] += 1
                continue
            for row in con.execute(
                "select js_url, sha256, source, page_url, document_url, page_context, run_id, timestamp, status "
                "from js_provenance"
            ):
                chunk_url = _clean(row["js_url"])
                route_url = _clean(row["document_url"]) or _clean(row["page_url"])
                if not chunk_url or not route_url:
                    skipped["invalid_provenance_row"] += 1
                    continue
                if len(chunk_url) > max_chunk_url:
                    skipped["chunk_url_too_long"] += 1
                    continue
                rec = _row_record(
                    route_url=route_url, chunk_url=chunk_url,
                    sha256=_clean(row["sha256"]), evidence_kind="js_provenance",
                    source=path.name,
                    fields={
                        "source": _clean(row["source"]),
                        "page_context": _clean(row["page_context"]),
                        "run_id": _clean(row["run_id"]),
                        "timestamp": _clean(row["timestamp"]),
                        "status": row["status"],
                    },
                )
                if rec is None:
                    skipped["invalid_provenance_row"] += 1
                    continue
                # Preserve the provenance origin separately from the file source.
                rec["provenance_source"] = _clean(row["source"])
                _put(records, rec, EVIDENCE_PRIORITY["js_provenance"], skipped, index)
        finally:
            con.close()
        skipped["provenance_files"] += 1


def build_records(*, route_chunks: list[Path], chunk_origin: list[Path], provenance_sqlite: list[Path],
                  default_host: str | None = None, max_chunk_url: int = 2048) -> tuple[list[dict], dict]:
    records: dict[tuple, dict] = {}
    index = _RecordIndex()
    skipped: Counter = Counter()
    origins = _load_origins(chunk_origin, skipped)
    _load_route_chunks(route_chunks, origins, default_host, records, skipped, index)
    if origins:
        _load_origins_only(origins, records, skipped, index)
    _load_provenance(provenance_sqlite, max_chunk_url, records, skipped, index)

    rows = []
    for rec in records.values():
        rec = dict(rec)
        rec.pop("_priority", None)
        rows.append(rec)
    rows.sort(key=lambda r: (r["route_host"], r["route_path_key"], r["chunk_host"],
                             r["chunk_path_key"], r["chunk_sha256"], r["route_url"], r["chunk_url"]))
    summary = {
        "rows": len(rows),
        "routes": len({(r["route_host"], r["route_path_key"]) for r in rows}),
        "chunks": len({(r["chunk_host"], r["chunk_path_key"], r["chunk_sha256"]) for r in rows}),
        "skipped": dict(sorted(skipped.items())),
    }
    return rows, summary


def _resolve_root(args: argparse.Namespace) -> Path:
    if args.program:
        layout = resolve_storage(
            args.program, family=args.family, lane=args.lane,
            root_override=args.root, create=False,
        )
        return Path(layout.lane_root)
    return Path(args.root or ".").resolve()


def _render_jsonl(rows: list[dict]) -> bytes:
    return "".join(
        json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        for row in rows
    ).encode("utf-8")


def write_jsonl(path: Path, rows: list[dict]) -> bool:
    """Atomically write rows; return True only when the output changed."""
    path = Path(path)
    content = _render_jsonl(rows)
    try:
        if path.is_file() and path.read_bytes() == content:
            return False
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    try:
        tmp.write_bytes(content)
        os.replace(tmp, path)
        return True
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


_write_jsonl = write_jsonl


def _input_paths(values: list[str] | None) -> list[Path]:
    return [Path(v).expanduser() for v in (values or [])]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="Write canonical JS chunk -> route/page mapping JSONL")
    b.add_argument("--program", default=None)
    b.add_argument("--family", default="web_bounty")
    b.add_argument("--lane", default="web")
    b.add_argument("--root", default=None)
    b.add_argument("--route-chunks", action="append", default=[], help="route-chunk-candidates or proxy-provenance TSV (repeatable; merge is priority-based and order-independent)")
    b.add_argument("--chunk-origin", action="append", default=[], help="chunk-origin TSV (repeatable)")
    b.add_argument("--provenance-sqlite", action="append", default=[], help="js_provenance SQLite (repeatable)")
    b.add_argument("--output", default=None, help="Output JSONL path (default: <lane>/recon/js/chunk_locations.jsonl)")
    b.add_argument("--default-host", default=None, help="Fallback host for relative routes without a page_key host")
    b.add_argument("--max-chunk-url", type=int, default=2048, help="Skip provenance chunk URLs longer than this")
    b.add_argument("--json", action="store_true", help="Emit summary JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command != "build":
        return 2
    route_chunks = _input_paths(args.route_chunks)
    chunk_origin = _input_paths(args.chunk_origin)
    provenance_sqlite = _input_paths(args.provenance_sqlite)
    if not route_chunks and not chunk_origin and not provenance_sqlite:
        print("js_chunk_locations: at least one of --route-chunks, --chunk-origin, or --provenance-sqlite is required", file=sys.stderr)
        return 2
    for path in [*route_chunks, *chunk_origin, *provenance_sqlite]:
        if not path.is_file():
            print(f"js_chunk_locations: input not found: {path}", file=sys.stderr)
            return 2
    try:
        root = _resolve_root(args)
        output = Path(args.output).expanduser() if args.output else root / DEFAULT_OUTPUT
        rows, summary = build_records(
            route_chunks=route_chunks,
            chunk_origin=chunk_origin,
            provenance_sqlite=provenance_sqlite,
            default_host=args.default_host,
            max_chunk_url=args.max_chunk_url,
        )
        write_jsonl(output, rows)
    except Exception as exc:
        print(f"js_chunk_locations: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    summary["output"] = str(output.resolve())
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"wrote {summary['rows']} chunk-location rows ({summary['routes']} routes, {summary['chunks']} chunks) to {summary['output']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
