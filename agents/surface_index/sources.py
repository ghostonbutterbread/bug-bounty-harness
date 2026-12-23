#!/usr/bin/env python3
"""Read-only source loaders for the derived Surface Index."""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from .schema import file_stamp

SOURCE_SPECS = [
    ("url_index", "recon/url_index/url_index.sqlite", "sqlite", "url_index"),
    ("url_index.live_param_triage", "recon/url_index/live_param_triage*.jsonl", "jsonl", "live_param_triage"),
    ("apimap.endpoints", "recon/maps/api/*/endpoints.jsonl", "jsonl", "apimap_endpoints"),
    ("apimap.endpoint_ops", "recon/maps/api/*/endpoint_ops.jsonl", "jsonl", "apimap_endpoint_ops"),
    ("apimap.input_fields", "recon/maps/api/*/input_fields.jsonl", "jsonl", "apimap_input_fields"),
    ("apimap.dom_inputs", "recon/maps/api/*/dom_inputs_unique.jsonl", "jsonl", "apimap_dom_inputs"),
    ("apimap.routes", "recon/maps/api/*/routes.jsonl", "jsonl", "apimap_routes"),
    ("apimap.param_inventory", "recon/maps/api/*/param_inventory.json", "json", "apimap_param_inventory"),
    ("rpc.inventory", "recon/api-inventory/*rpc-inventory-js-derived*.json", "json", "rpc_inventory"),
    ("rpc.param_inventory", "recon/api-inventory/*rpc-param-inventory*.json", "json", "rpc_param"),
    ("rpc.params_merged", "recon/api-inventory/*rpc-params-merged*.json", "json", "rpc_merged"),
    ("rpc.proto_fields", "recon/api-inventory/*rpc-proto-fields*.json", "json", "rpc_proto"),
    ("rpc.residue_privileged", "recon/api-inventory/*rpc-residue-privileged*.json", "json", "rpc_privileged"),
    ("rpc.residue_wire", "recon/api-inventory/*rpc-residue-wire*.json", "json", "rpc_wire"),
    ("rpc.stream_inventory", "recon/api-inventory/*stream-rpc-inventory*.json", "json", "rpc_stream"),
    ("rpc.write_path_fields", "recon/api-inventory/*write-path-fields*.md", "md_write_path", "rpc_write_path"),
    ("app.routes", "recon/maps/_app/routes.jsonl", "jsonl", "app_routes"),
    ("app.flows", "recon/maps/_app/flows.jsonl", "jsonl", "app_flows"),
    ("app.state_actions", "recon/maps/_app/state-actions.jsonl", "jsonl", "app_state_actions"),
    ("app.objects", "recon/maps/_app/objects.jsonl", "jsonl", "app_objects"),
    ("app.auth_boundaries", "recon/maps/_app/auth-boundaries.jsonl", "jsonl", "app_auth_boundaries"),
    ("app.hypotheses", "recon/maps/_app/hypotheses.jsonl", "jsonl", "app_hypotheses"),
    ("app.surface_nodes", "recon/maps/_app/surface-nodes.jsonl", "jsonl", "app_surface_nodes"),
    ("app.dom_controls", "recon/maps/_app/dom-controls.jsonl", "jsonl", "app_dom_controls"),
    ("maps.map", "recon/maps/map.jsonl", "jsonl", "map_rows"),
    ("maps.behaviors", "recon/maps/application_behaviors.jsonl", "jsonl", "behaviors"),
    ("headers.observations", "recon/headers/header_observations.jsonl", "jsonl", "header_observations"),
    ("js.chunk_locations", "recon/js/chunk_locations.jsonl", "jsonl", "js_chunk_locations"),
    ("map.endpoint_map", "recon/map/endpoint_map.jsonl", "jsonl", "endpoint_map"),
    ("coverage", "ledgers/surface_coverage.sqlite", "sqlite", "coverage"),
]

FALLBACKS = [
    ("fallback.params_txt", "recon/params/params.txt"),
    ("fallback.urls_txt", "recon/urls/urls.txt"),
    ("fallback.alive_txt", "recon/urls/alive.txt"),
]

API_SURFACE_GLOB = "recon/api_surface_mapping/*/operations.jsonl"


def _status(source_id: str, rel: str, parser: str) -> dict:
    return {
        "source_id": source_id,
        "path": rel,
        "parser": parser,
        "exists_flag": 0,
        "loaded": 0,
        "records": None,
        "bytes": None,
        "mtime": None,
        "error": None,
        "note": None,
    }


def _is_glob(rel: str) -> bool:
    return any(ch in rel for ch in "*?[")


def _fill_status(st: dict, root: Path) -> tuple[Path, bool]:
    path = root / st["path"]
    if path.exists():
        st["exists_flag"] = 1
        st["mtime"], st["bytes"] = file_stamp(path)
    else:
        st["error"] = "missing"
    return path, path.exists()


def _load_jsonl(path: Path) -> tuple[list, int]:
    rows = []
    bad = 0
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    bad += 1
                    continue
                rows.append({**obj, "_line": n})
            except Exception:
                bad += 1
    return rows, bad


def _load_write_path_md(path: Path) -> dict:
    out = {}
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            m = re.match(r"\|\s*`([^`]+)`\s*\|\s*([^|]*)\|\s*([^|]*)\|\s*(\d+)\s*\|", line)
            if not m:
                continue
            methods = [x.strip() for x in m.group(2).split(",") if x.strip()]
            fields = [x.strip() for x in m.group(3).split(",") if x.strip() and x.strip() != "—"]
            out[m.group(1)] = {
                "methods": methods,
                "filtered_fields": fields,
                "total": int(m.group(4)),
                "line": n,
            }
    return out


def _read_table(con: sqlite3.Connection, table: str) -> list[dict]:
    """Every row; none when the store has no such table. A failed read raises, so it can't pass for an empty table."""
    if not con.execute("select 1 from sqlite_master where name = ?", (table,)).fetchone():
        return []
    return [dict(row) for row in con.execute(f"select * from {table}")]


def _load_sqlite_url_index(path: Path) -> tuple[dict, dict]:
    data = {"urls": [], "observations": [], "test_runs": [], "parameter_observations": []}
    counts = {}
    uri = path.resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row
    try:
        for table in ("urls", "observations", "test_runs", "parameter_observations"):
            data[table] = _read_table(con, table)
            counts[table] = len(data[table])
    finally:
        con.close()
    return data, counts


def _load_sqlite_coverage(path: Path) -> tuple[dict, dict]:
    data = {"surfaces": [], "assessments": []}
    counts = {}
    uri = path.resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row
    try:
        for table in ("surfaces", "assessments"):
            data[table] = _read_table(con, table)
            counts[table] = len(data[table])
    finally:
        con.close()
    return data, counts


def _source_id_for_match(base: str, path: Path, root: Path, multiple: bool) -> str:
    if not multiple:
        return base
    return f"{base}:{path.relative_to(root).as_posix()}"


def load_all(root: Path, include_fallbacks: bool = True) -> tuple[dict, list[dict]]:
    """Load every known canonical source read-only.

    Each source spec may be a literal relative path or a glob. Missing or
    malformed sources are recorded in the status list and represented by
    None/empty data; this function never raises for a missing source.
    """
    root = Path(root).resolve()
    data = {}
    statuses: list[dict] = []

    for source_id, rel, parser, key in SOURCE_SPECS:
        try:
            paths = sorted(root.glob(rel)) if _is_glob(rel) else [root / rel]
        except Exception:
            paths = []
        if not paths:
            st = _status(source_id, rel, parser)
            st["error"] = "no matches" if _is_glob(rel) else "missing"
            statuses.append(st)
            if parser == "jsonl":
                data[key] = []
            elif parser in {"json", "md_write_path"}:
                data[key] = {}
            else:
                data[key] = None
            continue

        multiple = len(paths) > 1
        merged_list: list = []
        merged_dict: dict = {}
        loaded_any = False
        for path in paths:
            rel_path = path.relative_to(root).as_posix()
            sid = _source_id_for_match(source_id, path, root, multiple)
            st = _status(sid, rel_path, parser)
            _fill_status(st, root)
            try:
                if parser == "jsonl":
                    rows, bad = _load_jsonl(path)
                    st.update(loaded=1, records=len(rows), error=f"{bad} malformed lines skipped" if bad else None)
                    if multiple:
                        for row in rows:
                            if isinstance(row, dict):
                                merged_list.append({**row, "_source_id": sid, "_source_path": rel_path})
                    else:
                        merged_list = rows
                    loaded_any = True
                elif parser == "json":
                    obj = json.loads(path.read_text(encoding="utf-8"))
                    if not isinstance(obj, dict):
                        raise ValueError("expected JSON object")
                    st.update(loaded=1, records=len(obj) if hasattr(obj, "__len__") else 1)
                    merged_dict.update(obj)
                    loaded_any = True
                elif parser == "md_write_path":
                    obj = _load_write_path_md(path)
                    st.update(loaded=1, records=len(obj))
                    merged_dict.update(obj)
                    loaded_any = True
                elif parser == "sqlite":
                    if key == "url_index":
                        obj, counts = _load_sqlite_url_index(path)
                        st.update(loaded=1, records=sum(counts.values()), note="tables: " + json.dumps(counts, sort_keys=True))
                    elif key == "coverage":
                        obj, counts = _load_sqlite_coverage(path)
                        st.update(loaded=1, records=sum(counts.values()), note="tables: " + json.dumps(counts, sort_keys=True))
                    else:
                        raise ValueError(f"unknown sqlite source {key}")
                    data[key] = obj
                    loaded_any = True
                else:
                    raise ValueError(f"unknown parser {parser}")
            except Exception as exc:
                st.update(loaded=0, error=f"{type(exc).__name__}: {exc}")
            statuses.append(st)
        if parser == "jsonl":
            data[key] = merged_list if loaded_any else []
        elif parser in {"json", "md_write_path"}:
            data[key] = merged_dict if loaded_any else {}
        elif parser != "sqlite" or not loaded_any:
            data[key] = None

    # Glob API surface mapping run files.
    matches = sorted(root.glob(API_SURFACE_GLOB))
    if not matches:
        st = _status("api_surface_mapping", API_SURFACE_GLOB, "jsonl-glob")
        st["error"] = "no matches"
        statuses.append(st)
        data["api_surface_mapping"] = []
    else:
        all_ops = []
        for path in matches:
            rel = path.relative_to(root).as_posix()
            sid = "api_surface_mapping:" + path.parent.name
            st = _status(sid, rel, "jsonl")
            _fill_status(st, root)
            try:
                rows, bad = _load_jsonl(path)
                st.update(loaded=1, records=len(rows), error=f"{bad} malformed lines skipped" if bad else None)
                for row in rows:
                    if isinstance(row, dict):
                        all_ops.append({**row, "_source_id": sid, "_source_path": rel})
            except Exception as exc:
                st.update(loaded=0, error=f"{type(exc).__name__}: {exc}")
            statuses.append(st)
        data["api_surface_mapping"] = all_ops

    # Optional fallback inputs are recorded only; URL index remains canonical.
    if include_fallbacks:
        for sid, rel in FALLBACKS:
            st = _status(sid, rel, "text-line-count")
            path, exists = _fill_status(st, root)
            if exists:
                try:
                    with path.open(encoding="utf-8", errors="replace") as fh:
                        st["records"] = sum(1 for _ in fh)
                    st["loaded"] = 0
                    st["note"] = "status only; canonical URL rows are in url_index.sqlite"
                    st["error"] = None
                except Exception as exc:
                    st["error"] = f"{type(exc).__name__}: {exc}"
            statuses.append(st)

    return data, statuses
