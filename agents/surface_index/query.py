#!/usr/bin/env python3
"""Read-only query views and packets over a built Surface Index."""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

from .schema import (
    SCHEMA_VERSION,
    clean_host,
    dom_control_location_id,
    file_stamp,
    jload,
    normalize_path,
    route_location_id,
    surface_location_id,
    url_parts,
)


def _resolve_pointer(p: Path, root_path: Path) -> Path:
    if p.is_dir():
        p = p / "surface_index.sqlite"
    if p.is_file() and p.suffix != ".sqlite":
        rel = p.read_text(encoding="utf-8").strip()
        q = Path(rel)
        if not q.is_absolute():
            q = (root_path / q).resolve()
        p = q
        if p.is_dir():
            p = p / "surface_index.sqlite"
    return p


def resolve_index(root=".", index=None) -> Path:
    root_path = Path(root).resolve()
    if index:
        p = Path(index)
        if not p.is_absolute():
            p = (root_path / p).resolve()
        p = _resolve_pointer(p, root_path)
    else:
        latest = root_path / "recon/surface_index/LATEST"
        if latest.exists():
            p = _resolve_pointer(latest, root_path)
        else:
            p = root_path / "recon/surface_index/current/surface_index.sqlite"
        if p.is_dir():
            p = p / "surface_index.sqlite"
    if not p.exists():
        raise FileNotFoundError(
            f"surface index not found: {p}. Build it with `bbh scripts/surface_index.py build --program <program> --lane <lane>`."
        )
    return p


def _connect(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def _table_exists(con: sqlite3.Connection, name: str) -> bool:
    row = con.execute("select 1 from sqlite_master where type='table' and name=?", (name,)).fetchone()
    return row is not None


def _column_exists(con: sqlite3.Connection, table: str, column: str) -> bool:
    if not _table_exists(con, table):
        return False
    return any(row[1] == column for row in con.execute(f"pragma table_info({table})"))


def _live_source(row: dict, root_path: Path) -> dict:
    """Add current filesystem evidence so callers can detect a stale build."""
    d = dict(row)
    p = Path(str(d.get("path") or ""))
    if not p.is_absolute():
        p = root_path / p
    try:
        live_mtime, live_bytes = file_stamp(p)
    except OSError:
        was_missing = d.get("exists_flag") == 0
        d.update({
            "live_exists": False,
            "live_mtime": None,
            "live_bytes": None,
            "stale": not was_missing,
            "stale_reason": None if was_missing else "missing",
        })
        return d
    changed = (
        str(d.get("mtime") or "") != live_mtime
        or d.get("bytes") != live_bytes
        or d.get("exists_flag") != 1
    )
    d.update({
        "live_exists": True,
        "live_mtime": live_mtime,
        "live_bytes": live_bytes,
        "stale": changed,
        "stale_reason": "changed_since_build" if changed else None,
    })
    return d

def _loc_row(row: sqlite3.Row, fields=None, field_count=None) -> dict:
    d = dict(row)
    d["source_ids"] = jload(d.get("source_ids"), [])
    details = jload(d.get("details_json"), {})
    # Keep output bounded; full details remain in SQLite.
    d["details"] = details if isinstance(details, dict) else {}
    d.pop("details_json", None)
    if fields is not None:
        d["fields"] = fields
        d["field_count"] = field_count if field_count is not None else len(fields)
    return d


def _field_row(row: sqlite3.Row) -> dict:
    d = dict(row)
    for key in ("constraints_json", "hints_json", "evidence_json", "details_json", "sources_json"):
        d.pop(key, None)
    d["constraints"] = jload(row["constraints_json"], []) if "constraints_json" in row.keys() else []
    d["hints"] = jload(row["hints_json"], {}) if "hints_json" in row.keys() else {}
    d["evidence"] = jload(row["evidence_json"], []) if "evidence_json" in row.keys() else []
    d["details"] = jload(row["details_json"], {}) if "details_json" in row.keys() else {}
    d["sources"] = jload(row["sources_json"], []) if "sources_json" in row.keys() else ([row["source"]] if "source" in row.keys() and row["source"] else [])
    return d


def _fields_by_location(con: sqlite3.Connection) -> dict[str, list[dict]]:
    out = defaultdict(list)
    for row in con.execute("select * from fields order by location_id, name, location_kind"):
        out[row["location_id"]].append(_field_row(row))
    return dict(out)


def _view_reasons(view: str, loc: dict, fields: list[dict]) -> list[str]:
    reasons = []
    if view == "general":
        return ["general"]
    if view == "csrf":
        if loc.get("write_capable") == 1:
            reasons.append("write_capable")
        if loc.get("method") and any(m.strip().upper() not in {"GET", "HEAD", "OPTIONS"} for m in str(loc.get("method")).split(",")):
            reasons.append("non_get_method")
        return reasons
    if view in {"xss", "injection"} and loc.get("kind") == "dom_control":
        # Buttons and links are how a state is reached, not where a value goes in.
        fields = [f for f in fields if f.get("attacker_controlled")]
        if not fields:
            return []
    if view == "xss":
        if loc.get("kind") == "dom_input":
            reasons.append("dom_input_location")
        elif loc.get("kind") == "dom_control":
            reasons.append("dom_control_location")
        elif loc.get("kind") == "surface":
            reasons.append("surface_location")
        for f in fields:
            h = f.get("hints") or {}
            if h.get("html_or_text_like"):
                reasons.append("html_or_text_like_field:" + str(f.get("name")))
                break
        for f in fields:
            h = f.get("hints") or {}
            if h.get("url_like"):
                reasons.append("url_like_field:" + str(f.get("name")))
                break
        for f in fields:
            if (f.get("location_kind") in {"dom", "stream"} or (f.get("hints") or {}).get("dom_input")):
                reasons.append("dom_or_stream_field:" + str(f.get("name")))
                break
        if fields and not reasons:
            reasons.append("has_input_fields")
        return reasons
    if view == "ssrf":
        for f in fields:
            if (f.get("hints") or {}).get("url_like"):
                reasons.append("url_like_field:" + str(f.get("name")))
        return reasons
    if view == "redirect":
        for f in fields:
            name = str(f.get("name") or "").lower()
            if (f.get("hints") or {}).get("url_like") or any(x in name for x in ("redirect", "return", "next", "continue", "url", "href", "callback")):
                reasons.append("redirect_or_url_field:" + str(f.get("name")))
                break
        return reasons
    if view == "idor":
        if loc.get("path_key") and "*" in str(loc.get("path_key")):
            reasons.append("dynamic_path_segment")
        for f in fields:
            h = f.get("hints") or {}
            if h.get("id_like"):
                reasons.append("id_like_field:" + str(f.get("name")))
                break
        if loc.get("kind") == "dom_input":
            reasons.append("dom_input_location")
        return reasons
    if view == "injection":
        for f in fields:
            h = f.get("hints") or {}
            if h.get("query_or_filter_like"):
                reasons.append("query_or_filter_field:" + str(f.get("name")))
                break
        if fields and not reasons:
            reasons.append("input_field")
        return reasons
    return reasons


def _filter_by_view(view: str, loc: dict, fields: list[dict], reasons: list[str]) -> bool:
    if view == "general":
        return True
    if view == "csrf":
        return bool(reasons)
    return bool(reasons)


def _score(view: str, loc: dict, fields: list[dict], reasons: list[str]) -> tuple:
    conf = {"high": 3, "medium": 2, "low": 1}.get(str(loc.get("confidence") or "").lower(), 0)
    field_bonus = min(len(fields), 20)
    hint_bonus = sum(1 for f in fields if (f.get("hints") or {}).get("any"))
    kind_bonus = {
        "rpc": 5, "route": 4, "stream": 3,
        "dom_input": 2, "dom_control": 2, "surface": 2,
    }.get(str(loc.get("kind") or ""), 1)
    if view == "xss":
        return (hint_bonus * 5 + field_bonus + kind_bonus + len(reasons), conf, str(loc.get("location_id")))
    return (len(reasons) * 3 + hint_bonus * 2 + field_bonus + kind_bonus, conf, str(loc.get("location_id")))


def _matches_text(loc: dict, fields: list[dict], text: str) -> bool:
    t = text.lower()
    hay = " ".join(str(loc.get(k) or "") for k in (
        "location_id", "kind", "host", "service", "operation", "name", "method", "path", "path_key", "display_name"
    )).lower()
    if t in hay:
        return True
    return any(t in str(f.get("name") or "").lower() for f in fields)


def _matches_host(host_filter: str, host: str | None) -> bool:
    if not host_filter:
        return True
    if not host:
        return False
    h = clean_host(host_filter) or ""
    if h.startswith("*."):
        h = h[2:]
    x = clean_host(host) or ""
    if ":" not in h:  # no port in the filter: match the host on every port
        x = x.split(":", 1)[0]
    return x == h or x.endswith("." + h)


def _header_row(row) -> dict:
    d = dict(row)
    d["csp_posture"] = jload(d.pop("csp_posture_json", None), {})
    return d


def _compact_header_row(d: dict, *, include_details: bool = False) -> dict:
    out = {
        "header_observation_id": d.get("header_observation_id"),
        "url": d.get("url"),
        "observed_at": d.get("observed_at"),
        "status": d.get("status"),
        "source": d.get("source"),
        "evidence_path": d.get("evidence_path"),
        "challenge": d.get("challenge"),
        "raw_csp": d.get("raw_csp"),
        "raw_csp_report_only": d.get("raw_csp_report_only"),
        "csp_verdict": d.get("csp_verdict"),
        "csp_class": d.get("csp_class"),
    }
    if include_details:
        out.update({
            "host": d.get("host"),
            "path": d.get("path"),
            "path_key": d.get("path_key"),
            "location_id": d.get("location_id"),
            "method": d.get("method"),
            "note": d.get("note"),
            "csp_posture": d.get("csp_posture"),
        })
    return out


def query_csp_headers(
    index: Path,
    *,
    host: str | None = None,
    url: str | None = None,
    csp_class: str | None = None,
    limit: int = 100,
) -> dict:
    """Raw CSP header observations with derived posture; old snapshots return an empty result."""
    con = _connect(index)
    try:
        rows = []
        if _table_exists(con, "header_observations"):
            rows = [
                _header_row(r)
                for r in con.execute(
                    "select * from header_observations order by host, path_key, observed_at, header_observation_id"
                )
            ]
        url_filter = None
        if url:
            if url.startswith("/"):
                url_filter = (None, normalize_path(url))
            else:
                parts = url_parts(url)
                url_filter = (parts.get("host"), parts.get("path_key"))
        wanted_class = csp_class.strip().lower() if csp_class else None
        matched = []
        for row in rows:
            if host and not _matches_host(host, row.get("host")):
                continue
            if url_filter:
                seed_host, seed_path_key = url_filter
                if seed_host:
                    if row.get("host") != seed_host or row.get("path_key") != seed_path_key:
                        continue
                elif row.get("path_key") != seed_path_key:
                    continue
            if wanted_class and str(row.get("csp_class") or "").lower() != wanted_class:
                continue
            matched.append(row)
        total = len(matched)
        cap = max(0, limit)
        return {
            "schema_version": SCHEMA_VERSION,
            "filters": {"host": host, "url": url, "csp_class": csp_class, "limit": limit},
            "total": total,
            "returned": min(total, cap),
            "results": matched[:cap],
        }
    finally:
        con.close()


def query_locations(
    index: Path,
    view: str = "general",
    *,
    kind: str | None = None,
    host: str | None = None,
    text: str | None = None,
    field: str | None = None,
    write_capable: bool = False,
    has_fields: bool = False,
    limit: int = 50,
    field_limit: int = 20,
    include_details: bool = False,
) -> dict:
    con = _connect(index)
    try:
        fields_map = _fields_by_location(con)
        locs = [dict(r) for r in con.execute("select * from locations order by location_id")]
        # Hostless RPC/stream locations inherit the host of their bridged route
        # for optional --host filtering.
        loc_host = {r["location_id"]: r["host"] for r in locs if r.get("host")}
        bridged_hosts = defaultdict(set)
        for e in con.execute("select src_id, dst_id from edges"):
            sh = loc_host.get(e["src_id"])
            dh = loc_host.get(e["dst_id"])
            if sh and not dh:
                bridged_hosts[e["dst_id"]].add(sh)
            if dh and not sh:
                bridged_hosts[e["src_id"]].add(dh)
        header_rows = []
        if _table_exists(con, "header_observations"):
            header_rows = [
                _header_row(r)
                for r in con.execute(
                    "select * from header_observations order by host, path_key, observed_at, header_observation_id"
                )
            ]
        headers_by_loc = defaultdict(list)
        headers_by_hostpath = defaultdict(list)
        for h in header_rows:
            if h.get("location_id"):
                headers_by_loc[h["location_id"]].append(h)
            if h.get("host") and h.get("path_key"):
                headers_by_hostpath[(h["host"], h["path_key"])].append(h)
        candidate_rows = []
        for raw in locs:
            loc = _loc_row_for_query(raw, fields_map.get(raw["location_id"], [])[:field_limit],
                                      len(fields_map.get(raw["location_id"], [])),
                                      compact=not include_details)
            all_fields = fields_map.get(raw["location_id"], [])
            if kind and str(raw.get("kind") or "") != kind:
                continue
            if host and not _matches_host(host, raw.get("host")) and not any(
                _matches_host(host, h) for h in bridged_hosts.get(raw["location_id"], ())
            ):
                continue
            if write_capable and raw.get("write_capable") != 1:
                continue
            if has_fields and not all_fields:
                continue
            if field and not any(field.lower() in str(f.get("name") or "").lower() for f in all_fields):
                continue
            if text and not _matches_text(raw, all_fields, text):
                continue
            reasons = _view_reasons(view, raw, all_fields)
            if not _filter_by_view(view, raw, all_fields, reasons):
                continue
            loc["candidate_reasons"] = reasons
            loc["fields"] = loc.get("fields") or []
            loc["field_count"] = len(all_fields)
            matches = list(headers_by_loc.get(raw["location_id"], []))
            if raw.get("host") and raw.get("path_key"):
                matches.extend(headers_by_hostpath.get((raw["host"], raw["path_key"]), []))
            if matches:
                seen = set()
                compact_headers = []
                for h in matches:
                    hid = h.get("header_observation_id")
                    if hid in seen:
                        continue
                    seen.add(hid)
                    compact_headers.append(_compact_header_row(h, include_details=include_details))
                loc["csp_headers"] = compact_headers
            loc["_score"] = _score(view, raw, all_fields, reasons)
            candidate_rows.append(loc)
        candidate_rows.sort(key=lambda x: x.pop("_score"), reverse=True)
        total = len(candidate_rows)
        return {
            "schema_version": SCHEMA_VERSION,
            "view": view,
            "detail_level": "full" if include_details else "compact",
            "filters": {
                "kind": kind, "host": host, "text": text, "field": field,
                "write_capable": write_capable, "has_fields": has_fields, "limit": limit,
            },
            "total_candidates": total,
            "returned": min(total, max(0, limit)),
            "results": candidate_rows[:max(0, limit)],
        }
    finally:
        con.close()


def _compact_query_field(field: dict) -> dict:
    hints = field.get("hints") or {}
    if isinstance(hints, dict):
        hints = {k: v for k, v in hints.items() if v is True and k != "any"}
    return {
        "name": field.get("name"),
        "location_kind": field.get("location_kind"),
        "value_shape": field.get("value_shape"),
        "attacker_controlled": field.get("attacker_controlled"),
        "confidence": field.get("confidence"),
        "source": field.get("source"),
        "hints": hints if isinstance(hints, dict) else {},
    }


def _loc_row_for_query(raw: dict, fields: list[dict], field_count: int, *, compact: bool = False) -> dict:
    loc = dict(raw)
    loc["source_ids"] = jload(raw.get("source_ids"), [])
    loc.pop("details_json", None)
    if compact:
        loc.pop("details", None)
        loc["fields"] = [_compact_query_field(f) for f in fields]
    else:
        loc["details"] = jload(raw.get("details_json"), {})
        loc["fields"] = fields
    loc["field_count"] = field_count
    return loc


def _md_query(data: dict) -> str:
    lines = [f"# Surface Index query: `{data['view']}`", "",
             f"Returned {data['returned']} of {data['total_candidates']} candidates", ""]
    for r in data["results"]:
        lines.append(f"## `{r['location_id']}`")
        lines.append(f"- kind: `{r.get('kind')}` host: `{r.get('host')}` method: `{r.get('method')}`")
        lines.append(f"- operation: `{r.get('operation')}` path: `{r.get('path')}`")
        lines.append(f"- reasons: `{'; '.join(r.get('candidate_reasons') or [])}`")
        lines.append(f"- fields: {r.get('field_count')} (showing {len(r.get('fields') or [])})")
        for h in r.get("csp_headers") or []:
            lines.append(f"- csp: `{h.get('csp_class')}` ({h.get('csp_verdict')}) {h.get('url')}")
        for f in (r.get("fields") or [])[:8]:
            lines.append(f"  - `{f.get('name')}` ({f.get('location_kind')}, {f.get('value_shape') or 'unknown'})")
        lines.append("")
    return "\n".join(lines)


def _kind_order_sql(alias: str = "l") -> str:
    return (f"CASE {alias}.kind WHEN 'route' THEN 0 WHEN 'rpc' THEN 1 WHEN 'stream' THEN 2 "
            f"WHEN 'surface' THEN 3 WHEN 'dom_input' THEN 3 WHEN 'dom_control' THEN 4 ELSE 5 END")


# A captured page can load hundreds of chunks. Without an order, a bounded packet
# fills with them and drops the controls and the state that introduced a chunk.
_EDGE_ORDER_SQL = (
    "CASE relation WHEN 'introduces_js_chunk' THEN 0 WHEN 'has_surface' THEN 1 WHEN 'parent_of' THEN 1 "
    "WHEN 'loads_js_chunk' THEN 9 ELSE 2 END, edge_id"
)


def _packet_seed_matches(con: sqlite3.Connection, seed: str) -> list[dict]:
    s = str(seed or "").strip()
    if not s:
        return []
    # exact id first
    row = con.execute("select * from locations where location_id = ?", (s,)).fetchone()
    if row:
        return [dict(row)]
    if s.startswith("SN-"):
        row = con.execute(
            "select * from locations where location_id = ?", (surface_location_id(s),)
        ).fetchone()
        if row:
            return [dict(row)]
    if s.startswith("DC-"):
        row = con.execute(
            "select * from locations where location_id = ?", (dom_control_location_id(s),)
        ).fetchone()
        if row:
            return [dict(row)]
    # URL/path seed -> normalized route or JS chunk; prefer kind=route over DOM inputs.
    # A URL names its host: never answer it with a location on another one.
    if "://" in s or s.startswith("/"):
        p = url_parts(s) if "://" in s else {"host": None, "path": s, "path_key": normalize_path(s)}
        if p.get("host") and p.get("path_key"):
            rows = [dict(r) for r in con.execute(
                f"select * from locations l where l.kind in ('route','js_chunk') and l.host=? and l.path_key=? "
                f"order by {_kind_order_sql()} limit 20",
                (p["host"], p["path_key"]),
            )]
            if rows:
                return rows
            rows = [dict(r) for r in con.execute(
                f"select * from locations l where l.host=? and l.path_key=? "
                f"order by {_kind_order_sql()}, l.location_id limit 20",
                (p["host"], p["path_key"]),
            )]
            return rows
        if "://" in s:
            return []
        if p.get("path_key"):
            rows = [dict(r) for r in con.execute(
                f"select * from locations l where l.path_key=? "
                f"order by {_kind_order_sql()}, l.host, l.location_id limit 20",
                (p["path_key"],),
            )]
            if rows:
                return rows
    # rpc exact
    rows = [dict(r) for r in con.execute(
        f"select * from locations l where l.operation = ? or l.name = ? or l.location_id = ? order by {_kind_order_sql()} limit 20",
        (s, s, "rpc:" + s),
    )]
    if rows:
        return rows
    # field name exact -> locations, prefer route/rpc
    rows = [dict(r) for r in con.execute(
        f"select distinct l.* from locations l join fields f on f.location_id=l.location_id "
        f"where lower(f.name)=lower(?) order by {_kind_order_sql()}, l.location_id limit 20",
        (s,),
    )]
    if rows:
        return rows
    # path key / substring fallback
    pk = normalize_path(s) if s.startswith("/") else None
    if pk:
        rows = [dict(r) for r in con.execute(
            f"select * from locations l where l.path_key = ? or l.path = ? order by {_kind_order_sql()} limit 20",
            (pk, s),
        )]
    else:
        rows = []
    if rows:
        return rows
    like = "%" + s.lower() + "%"
    rows = [dict(r) for r in con.execute(
        f"select * from locations l where lower(l.location_id) like ? or lower(l.operation) like ? or lower(l.name) like ? "
        f"or lower(l.path) like ? or lower(l.display_name) like ? order by {_kind_order_sql()}, l.location_id limit 20",
        (like, like, like, like, like),
    )]
    return rows


def _no_match_message(con: sqlite3.Connection, seed: str) -> str:
    message = f"no location matched seed: {seed}"
    p = url_parts(seed) if "://" in seed else {}
    if p.get("host"):
        others = [r[0] for r in con.execute(
            "select distinct host from locations where path_key=? and host is not null order by host",
            (p["path_key"],),
        )]
        if others:
            more = f" and {len(others) - 5} more" if len(others) > 5 else ""
            message += (f"; {p['host']} has no location for {p['path_key']}, "
                        f"but these hosts do: {', '.join(others[:5])}{more}")
    return message


def _coverage_key_matches(surface_key, input_key, path_key: str | None) -> bool:
    if not path_key:
        return False
    candidates = []
    for raw in (surface_key, input_key):
        if not raw:
            continue
        raw = str(raw)
        for m in re.findall(r"/[^\s,;]+", raw):
            candidates.append(m)
        stripped = raw.strip()
        if stripped and "/" not in stripped[:1]:
            candidates.append("/" + stripped.lstrip("/"))
        elif stripped.startswith("/"):
            candidates.append(stripped)
    target = [x for x in str(path_key).split("/") if x]
    for cand in candidates:
        cand = cand.split("?", 1)[0].split("#", 1)[0]
        nk = normalize_path(cand)
        if nk == path_key:
            return True
        ps = [x for x in nk.split("/") if x]
        if len(ps) < 2 or all(x == "*" for x in ps):
            continue
        if len(ps) <= len(target) and all(a == b or a == "*" for a, b in zip(ps, target)):
            return True
    return False


def _expand_related(
    con: sqlite3.Connection,
    loc_row: dict,
    base_edges: list[dict],
    limit: int = 100,
) -> tuple[set[str], set[tuple[str, str]], set[str], set[str], set[str]]:
    loc_id = loc_row["location_id"]
    related_ids = {loc_id}
    object_ids = set()
    flow_ids = set()
    seen_edges = set()

    def _add_endpoint(edge: dict, *, collect_new: list | None = None):
        for kind_key, id_key in (("src_kind", "src_id"), ("dst_kind", "dst_id")):
            other = edge.get(id_key)
            if not other or other == loc_id:
                continue
            if edge.get(kind_key) == "object":
                object_ids.add(other)
            elif edge.get(kind_key) == "flow":
                flow_ids.add(other)
            else:
                related_ids.add(other)
                if collect_new is not None:
                    collect_new.append(other)

    for e in base_edges:
        if e.get("edge_id"):
            seen_edges.add(e["edge_id"])
        _add_endpoint(e)
    if related_ids:
        q = ",".join("?" for _ in related_ids)
        for row in con.execute(f"select location_id, host, path_key from locations where location_id in ({q})", tuple(related_ids)):
            related_ids.add(row["location_id"])

    # Surface/control packets expand through surface edges: route -> surface ->
    # child surfaces, loaded chunks, and DOM controls.
    max_edges = max(1, int(limit))
    if len(base_edges) < max_edges:
        kind_cache: dict[str, str | None] = {}
        queue: list[str] = []
        expanded_surfaces: set[str] = set()

        def _load_kinds(ids):
            missing = [i for i in ids if i and i not in kind_cache]
            if not missing:
                return
            placeholders = ",".join("?" for _ in missing)
            for row in con.execute(
                f"select location_id, kind from locations where location_id in ({placeholders})",
                tuple(missing),
            ):
                kind_cache[row["location_id"]] = row["kind"]
            for i in missing:
                kind_cache.setdefault(i, None)

        def _queue_surfaces(ids):
            ids = [i for i in ids if i]
            _load_kinds(ids)
            for i in ids:
                if kind_cache.get(i) == "surface" and i not in expanded_surfaces:
                    expanded_surfaces.add(i)
                    queue.append(i)

        nearest = [e[key] for e in base_edges for key in ("src_id", "dst_id")]
        _queue_surfaces([loc_id, *nearest, *sorted(related_ids)])
        while queue and len(base_edges) < max_edges:
            sid = queue.pop(0)
            remaining = max(1, max_edges - len(base_edges))
            rows = [dict(r) for r in con.execute(
                "select * from edges where (src_kind='surface' and src_id=?) "
                f"or (dst_kind='surface' and dst_id=?) order by {_EDGE_ORDER_SQL} limit ?",
                (sid, sid, remaining),
            )]
            new_ids = []
            for e in rows:
                if e.get("edge_id") in seen_edges:
                    continue
                if e.get("edge_id"):
                    seen_edges.add(e["edge_id"])
                e["evidence"] = jload(e.pop("evidence_json", "[]"), [])
                base_edges.append(e)
                _add_endpoint(e, collect_new=new_ids)
                if len(base_edges) >= max_edges:
                    break
            _queue_surfaces(sorted(set(new_ids)))

    hostpaths = set()
    hosts = set()
    q = ",".join("?" for _ in related_ids)
    for row in con.execute(f"select host, path_key from locations where location_id in ({q})", tuple(related_ids)):
        if row["host"] and row["path_key"]:
            hostpaths.add((row["host"], row["path_key"]))
            hosts.add(row["host"])
    return related_ids, hostpaths, hosts, object_ids, flow_ids


def packet(index: Path, *, location_id: str | None = None, seed: str | None = None, limit: int = 100) -> dict:
    con = _connect(index)
    try:
        loc_row = None
        matches = []
        if location_id:
            row = con.execute("select * from locations where location_id = ?", (location_id,)).fetchone()
            if not row:
                raise KeyError(f"location not found: {location_id}")
            loc_row = dict(row)
        elif seed:
            matches = _packet_seed_matches(con, seed)
            if not matches:
                raise KeyError(_no_match_message(con, seed))
            loc_row = matches[0]
        else:
            raise ValueError("--location-id or --seed is required")
        loc_id = loc_row["location_id"]
        limit = max(1, limit)
        totals: dict[str, int] = {}

        def capped(name: str, rows: list) -> list:
            totals[name] = len(rows)
            return rows[:limit]

        fields = capped("fields", [_field_row(r) for r in con.execute(
            "select * from fields where location_id = ? order by name, location_kind", (loc_id,)
        )])
        edges = []
        totals["edges"] = con.execute(
            "select count(*) from edges where src_id = ? or dst_id = ?", (loc_id, loc_id)
        ).fetchone()[0]
        for r in con.execute(
            f"select * from edges where src_id = ? or dst_id = ? order by {_EDGE_ORDER_SQL} limit ?",
            (loc_id, loc_id, limit),
        ):
            e = dict(r)
            e["evidence"] = jload(e.pop("evidence_json", "[]"), [])
            edges.append(e)
        related_ids, hostpaths, hosts, object_ids, flow_ids = _expand_related(con, loc_row, edges, limit=limit)
        totals["edges"] = max(totals["edges"], len(edges))  # surfaces add edges of their own
        header_observations = []
        if _table_exists(con, "header_observations"):
            for r in con.execute(
                "select * from header_observations order by host, path_key, observed_at, header_observation_id"
            ):
                h = _header_row(r)
                if h.get("location_id") in related_ids or (h.get("host"), h.get("path_key")) in hostpaths:
                    header_observations.append(h)
        header_observations = capped("header_observations", header_observations)
        q_ids = ",".join("?" for _ in related_ids)
        urls = capped("urls", [dict(r) for r in con.execute(
            f"select * from urls where location_id in ({q_ids}) order by last_seen desc", tuple(related_ids),
        )])
        for u in urls:
            u["param_keys"] = jload(u.pop("param_keys_json", "[]"), [])
        observations = []
        for r in con.execute(
            f"select * from observations where location_id in ({q_ids}) order by timestamp desc", tuple(related_ids),
        ):
            o = dict(r)
            o["tags"] = jload(o.pop("tags_json", "[]"), [])
            observations.append(o)
        observations = capped("observations", observations)
        objects = []
        for r in con.execute("select * from objects order by object_id"):
            o = dict(r)
            if o.get("object_id") in object_ids:
                match = True
            else:
                parts = url_parts(o.get("source_url"))
                match = (parts.get("host"), parts.get("path_key")) in hostpaths
            if match:
                o["details"] = jload(o.pop("details_json", {}), {})
                objects.append(o)
        objects = capped("objects", objects)
        flows = []
        for r in con.execute("select * from flows order by flow_id"):
            f = dict(r)
            parts = url_parts(f.get("entry_url"))
            if f.get("flow_id") in flow_ids or (parts.get("host"), parts.get("path_key")) in hostpaths:
                f["steps"] = jload(f.pop("steps_json", "[]"), [])
                f["details"] = jload(f.pop("details_json", {}), {})
                flows.append(f)
        flows = capped("flows", flows)
        behaviors = []
        has_raw_control = _column_exists(con, "behaviors", "raw_control")
        for r in con.execute("select * from behaviors order by behavior_id"):
            b = dict(r)
            urls_b = jload(b.pop("urls_json", "[]"), [])
            if any((url_parts(u).get("host"), url_parts(u).get("path_key")) in hostpaths for u in urls_b):
                b["kinds"] = jload(b.pop("kinds_json", "[]"), [])
                b["tags"] = jload(b.pop("tags_json", "[]"), [])
                b["urls"] = urls_b
                if not has_raw_control:
                    b["raw_control"] = None
                behaviors.append(b)
        behaviors = capped("behaviors", behaviors)
        cov_surfaces = []
        if hosts:
            host_ph = ",".join("?" for _ in hosts)
            rows = [dict(r) for r in con.execute(
                f"select * from coverage_surfaces where lower(host) in ({host_ph}) order by last_seen desc",
                tuple(h.lower() for h in hosts),
            )]
            for s in rows:
                if not any(h == s.get("host") and _coverage_key_matches(s.get("surface_key"), s.get("input_key"), pk)
                           for h, pk in hostpaths):
                    continue
                cov_surfaces.append(s)
            cov_surfaces = capped("coverage_surfaces", cov_surfaces)
            for s in cov_surfaces:
                assessments = []
                for a in con.execute("select * from coverage_assessments where surface_id = ?", (s["surface_id"],)):
                    ad = dict(a)
                    ad["evidence"] = jload(ad.pop("evidence_json", "[]"), [])
                    assessments.append(ad)
                s["assessments"] = assessments
        url_obs = capped("url_observations", [dict(r) for r in con.execute(
            f"select * from url_observations where location_id in ({q_ids}) order by created_at desc",
            tuple(related_ids),
        )])
        url_tests = capped("url_test_runs", [dict(r) for r in con.execute(
            f"select * from url_test_runs where location_id in ({q_ids}) order by completed_at desc",
            tuple(related_ids),
        )])
        route_ids = set()
        for row in con.execute(
            f"select details_json from locations where location_id in ({q_ids})",
            tuple(related_ids),
        ):
            details = jload(row["details_json"], {})
            app_route = details.get("app.routes") if isinstance(details, dict) else None
            refs = app_route if isinstance(app_route, list) else [app_route]
            for ref in refs:
                if isinstance(ref, dict) and ref.get("id"):
                    route_ids.add(str(ref["id"]))
        hypotheses = []
        try:
            for r in con.execute("select * from hypotheses order by hypothesis_id"):
                h = dict(r)
                route_refs = {str(x) for x in jload(h.pop("source_route_ids_json", "[]"), [])}
                object_refs = {str(x) for x in jload(h.pop("source_object_ids_json", "[]"), [])}
                if not (route_refs & route_ids or object_refs & object_ids):
                    continue
                h["source_route_ids"] = sorted(route_refs)
                h["source_object_ids"] = sorted(object_refs)
                h["details"] = jload(h.pop("details_json", {}), {})
                hypotheses.append(h)
        except sqlite3.Error:
            hypotheses = []
        hypotheses = capped("hypotheses", hypotheses)
        gaps = []
        for r in con.execute("select * from gaps order by kind, gap_id"):
            g = dict(r)
            g["details"] = jload(g.pop("details_json", {}), {})
            gaps.append(g)
        gaps = capped("gaps", gaps)
        sources = [dict(r) for r in con.execute("select * from sources order by source_id")]
        loc = _loc_row_for_query(loc_row, fields, totals["fields"])
        truncated = {name: f"showing {limit} of {total}" for name, total in totals.items() if total > limit}
        if len(edges) >= limit:
            truncated.setdefault("edges", f"showing {limit}; the walk through surfaces stopped there")
        if len(matches) >= 20:
            truncated["seed_matches"] = "showing 20; more locations may match this seed"
        return {
            "schema_version": SCHEMA_VERSION,
            "query": {
                "location_id": location_id,
                "seed": seed,
                "seed_match_count": len(matches) if seed else 1,
                "seed_matches": [m.get("location_id") for m in matches[:20]] if seed and len(matches) > 1 else [],
            },
            "totals": totals,
            "truncated": truncated,
            "location": loc,
            "related_location_ids": sorted(related_ids),
            "fields": fields,
            "urls": urls,
            "edges": edges,
            "objects": objects,
            "flows": flows,
            "observations": observations,
            "behaviors": behaviors,
            "header_observations": header_observations,
            "coverage_surfaces": cov_surfaces,
            "url_observations": url_obs,
            "url_test_runs": url_tests,
            "hypotheses": hypotheses,
            "gaps": gaps,
            "sources": sources,
        }
    finally:
        con.close()


def _new_glob_source_rows(rows: list[dict], root_path: Path) -> list[dict]:
    try:
        from .sources import SOURCE_SPECS
    except ImportError:
        return []
    recorded_paths = {
        str(row.get("path") or "")
        for row in rows
        if row.get("path") and not any(ch in str(row.get("path")) for ch in "*?[")
    }
    out = []
    for _, rel, *_ in SOURCE_SPECS:
        if not any(ch in rel for ch in "*?["):
            continue
        actual = {
            path.relative_to(root_path).as_posix()
            for path in root_path.glob(rel)
        }
        recorded = {path for path in recorded_paths if Path(path).match(rel)}
        if not actual <= recorded:
            out.append({
                "source_id": f"glob:{rel}",
                "path": rel,
                "parser": "glob",
                "exists_flag": 1,
                "loaded": 1,
                "records": None,
                "bytes": None,
                "mtime": None,
                "error": None,
                "note": "new matching files since build",
                "live_exists": True,
                "live_mtime": None,
                "live_bytes": None,
                "stale": True,
                "stale_reason": "new_matching_files",
            })
    return out


def brief(index: Path) -> dict:
    con = _connect(index)
    try:
        counts = {}
        for table in ("locations", "fields", "urls", "objects", "flows", "edges", "behaviors",
                      "header_observations", "observations", "coverage_surfaces", "coverage_assessments",
                      "auth_boundaries", "hypotheses", "global_params", "url_observations", "url_test_runs",
                      "gaps", "sources"):
            try:
                counts[table] = con.execute(f"select count(*) from {table}").fetchone()[0]
            except sqlite3.Error:
                counts[table] = None
        csp_class_counts = {}
        if _table_exists(con, "header_observations"):
            for r in con.execute(
                "select csp_class, count(*) as n from header_observations group by csp_class order by csp_class"
            ):
                csp_class_counts[r["csp_class"] or "unknown"] = r["n"]
        meta = {r["key"]: r["value"] for r in con.execute("select key, value from meta")}
        root_path = Path(str(meta.get("root") or ".")).resolve()
        raw_sources = [dict(r) for r in con.execute("select * from sources order by source_id")]
        sources = [_live_source(r, root_path) for r in raw_sources]
        sources.extend(_new_glob_source_rows(raw_sources, root_path))
        stale_sources = [s["source_id"] for s in sources if s.get("stale")]
        gaps = []
        for r in con.execute("select * from gaps order by kind, gap_id limit 50"):
            g = dict(r)
            g["details"] = jload(g.pop("details_json", {}), {})
            gaps.append(g)
        view_counts = {}
        for view in ("general", "xss", "idor", "ssrf", "csrf", "redirect", "injection"):
            view_counts[view] = query_locations(index, view=view, limit=1)["total_candidates"]
        return {"schema_version": SCHEMA_VERSION, "meta": meta, "counts": counts,
                "csp_class_counts": csp_class_counts,
                "csp_headers": {"count": counts.get("header_observations"), "by_class": csp_class_counts},
                "sources": sources, "stale_sources": stale_sources, "stale_count": len(stale_sources),
                "gaps": gaps, "view_counts": view_counts}
    finally:
        con.close()


def brief_markdown(index: Path) -> str:
    md = index.parent / "SURFACE-BRIEF.md"
    if md.exists():
        return md.read_text(encoding="utf-8")
    data = brief(index)
    lines = ["# Surface Index Brief", ""]
    for k, v in data.get("counts", {}).items():
        lines.append(f"- {k}: {v}")
    return "\n".join(lines)


def list_sources(index: Path | None = None, root: str = ".") -> list[dict]:
    root_path = Path(root).resolve()
    if index and Path(index).exists():
        con = _connect(Path(index))
        try:
            rows = [dict(r) for r in con.execute("select * from sources order by source_id")]
        finally:
            con.close()
        live = [_live_source(r, root_path) for r in rows]
        live.extend(_new_glob_source_rows(rows, root_path))
        return live
    from .sources import load_all
    _, statuses = load_all(root_path)
    return statuses


def _stale_reasons(index: Path, root_path: Path) -> list[str]:
    """Return why a built index no longer matches its live source files."""
    try:
        con = _connect(index)
    except sqlite3.Error as exc:
        return [f"unreadable index: {exc}"]
    try:
        rows = [dict(r) for r in con.execute("select * from sources order by source_id")]
        meta = {r["key"]: r["value"] for r in con.execute("select key, value from meta")}
    except sqlite3.Error as exc:
        return [f"unreadable index: {exc}"]
    finally:
        con.close()
    reasons: list[str] = []
    if not rows:
        reasons.append("no sources recorded")
    if str(meta.get("schema_version") or "") != SCHEMA_VERSION:
        reasons.append(f"schema_version:{meta.get('schema_version') or 'unknown'}->{SCHEMA_VERSION}")
    recorded_paths = {str(row.get("path") or "") for row in rows}
    try:
        from .sources import SOURCE_SPECS
        for sid, rel, _parser, _key in SOURCE_SPECS:
            if not any(ch in rel for ch in "*?[") and rel not in recorded_paths:
                reasons.append(f"new_source:{sid}")
    except ImportError:
        pass
    built_root = str(meta.get("root") or "")
    if built_root:
        try:
            if Path(built_root).resolve() != root_path:
                reasons.append("built for a different root")
        except OSError:
            reasons.append("unresolvable built root")
    for row in rows:
        live = _live_source(row, root_path)
        if live.get("stale"):
            reasons.append(f"{row.get('source_id')}:{live.get('stale_reason')}")
    try:
        from .sources import API_SURFACE_GLOB
    except ImportError:
        API_SURFACE_GLOB = "recon/api_surface_mapping/*/operations.jsonl"
    for row in _new_glob_source_rows(rows, root_path):
        reasons.append(f"{row['source_id']}:{row['stale_reason']}")
    recorded_glob = {
        str(r.get("path")) for r in rows
        if str(r.get("source_id") or "").startswith("api_surface_mapping:")
    }
    actual_glob = {str(p.relative_to(root_path)) for p in root_path.glob(API_SURFACE_GLOB)}
    if recorded_glob != actual_glob:
        reasons.append("api_surface_mapping files changed")
    return reasons


def _run_inventory_refresh(root_path: Path) -> None:
    """Run configured lane inventory refreshers; report failures to stderr only."""
    try:
        from agents import inventory_refresh
        report = inventory_refresh.run_refresh(root_path)
    except Exception as exc:
        print(f"inventory_refresh: {type(exc).__name__}: {exc}", file=sys.stderr)
        return
    if not isinstance(report, dict):
        return
    warnings = list(report.get("warnings") or [])
    error = report.get("error")
    if error and error not in warnings:
        warnings.append(error)
    for warning in warnings:
        print(f"inventory_refresh: {warning}", file=sys.stderr)
    for step in report.get("steps") or []:
        if not isinstance(step, dict) or step.get("status") != "error":
            continue
        step_id = step.get("id") or step.get("kind") or "step"
        step_error = step.get("error") or "step failed"
        print(f"inventory_refresh: step {step_id} failed: {step_error}", file=sys.stderr)


def ensure_index(root=".", index=None, refresh: bool = True) -> Path:
    """Resolve the index; rebuild LATEST automatically when it is missing or stale.

    An explicitly supplied --index is treated as an immutable snapshot. Only the
    shared LATEST pointer auto-refreshes, under a local build lock. When refresh
    is enabled, configured lane inventory refreshers run first; their errors and
    warnings go to stderr and never block returning the current/latest snapshot.
    """
    root_path = Path(root).resolve()
    if index:
        return resolve_index(root_path, index)
    try:
        current = resolve_index(root_path, None)
    except FileNotFoundError:
        current = None
    if not refresh:
        if current is None:
            return resolve_index(root_path, None)
        return current
    _run_inventory_refresh(root_path)
    if current is not None and not _stale_reasons(current, root_path):
        return current
    latest_dir = root_path / "recon/surface_index"
    latest_dir.mkdir(parents=True, exist_ok=True)
    lock_path = latest_dir / ".build.lock"
    with lock_path.open("a+", encoding="utf-8") as lock:
        lock_mod = None
        try:
            import fcntl as lock_mod
            lock_mod.flock(lock.fileno(), lock_mod.LOCK_EX)
        except ImportError:
            lock_mod = None
        try:
            current = None
            try:
                current = resolve_index(root_path, None)
            except FileNotFoundError:
                current = None
            if current is not None and not _stale_reasons(current, root_path):
                return current
            from .build import build_index
            result = build_index(
                root=root_path,
                out_dir=None,
                program=None,
                export_jsonl=True,
                update_latest=True,
            )
            return Path(result["sqlite"])
        finally:
            if lock_mod is not None:
                try:
                    lock_mod.flock(lock.fileno(), lock_mod.LOCK_UN)
                except OSError:
                    pass
