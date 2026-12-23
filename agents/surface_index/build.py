#!/usr/bin/env python3
"""Build the derived Surface Index from canonical lane stores."""
from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from agents.csp_headers import analyze_csp_headers
from agents.scope_validator import ScopeValidator, _ambiguous_path
from agents.storage_resolver import VALID_FAMILIES, default_scopes_base

from . import schema
from .schema import (
    SCHEMA_VERSION,
    clean_host,
    control_takes_value,
    dom_control_location_id,
    dom_location_id,
    field_hints,
    file_stamp,
    is_asset_path,
    jdump,
    js_chunk_location_id,
    make_field_id,
    normalize_path,
    route_location_id,
    rpc_location_id,
    short_hash,
    stream_location_id,
    surface_location_id,
    url_parts,
    utc_now,
    valid_host,
)
from .sources import load_all

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
READ_METHODS = {"GET", "HEAD", "OPTIONS"}
_SURFACE_NODE_ID_RE = re.compile(r"^SN-[0-9a-f]{12}$", re.I)
_DOM_CONTROL_ID_RE = re.compile(r"^DC-[0-9a-f]{12}$", re.I)
_SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|cookie|authorization|credential|api[_-]?key|session[_-]?id)",
    re.I,
)
_CONTROL_CONSTRAINT_KEYS = (
    "required", "readonly", "disabled", "maxlength", "pattern",
    "autocomplete", "inputmode", "min", "max", "step",
)


def _safe_json_list(value):
    if isinstance(value, list):
        return value
    if value is None or value == "":
        return []
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def _safe_text(value):
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    return None


def _safe_scalar(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return None


def _safe_str_list(value):
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except Exception:
            parsed = None
        value = parsed if isinstance(parsed, list) else [value]
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        text = _safe_text(item)
        if text is not None and text != "":
            out.append(text)
    return out


def _safe_jsonish(value, depth: int = 0):
    if depth > 4:
        return None
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, list):
        return [
            cleaned for cleaned in (_safe_jsonish(item, depth + 1) for item in value[:200])
            if cleaned is not None
        ]
    if isinstance(value, dict):
        out = {}
        for key, val in list(value.items())[:200]:
            key_s = str(key)
            if _SENSITIVE_KEY_RE.search(key_s):
                continue
            cleaned = _safe_jsonish(val, depth + 1)
            if cleaned is not None:
                out[key_s] = cleaned
        return out
    return None


def _safe_observed_by(value) -> dict:
    if not isinstance(value, dict):
        return {}
    out = {}
    for key in ("agent_id", "run_id"):
        text = _safe_text(value.get(key))
        if text is not None:
            out[key] = text
    return out


def _safe_aria(row: dict) -> dict:
    out = {}
    raw = row.get("aria")
    if isinstance(raw, dict):
        cleaned = _safe_jsonish(raw)
        if isinstance(cleaned, dict):
            out.update(cleaned)
    elif _safe_scalar(raw) is not None:
        out["value"] = _safe_scalar(raw)
    for key, val in row.items():
        key_s = str(key)
        if "aria" not in key_s.lower() or key_s == "aria":
            continue
        if _SENSITIVE_KEY_RE.search(key_s):
            continue
        scalar = _safe_scalar(val)
        if scalar is not None:
            out[key_s] = scalar
    return out


def _control_constraints(row: dict) -> tuple[list[dict], dict]:
    raw = row.get("constraints") if isinstance(row.get("constraints"), dict) else {}
    merged = {}
    for key in _CONTROL_CONSTRAINT_KEYS:
        if key in raw and raw.get(key) is not None:
            val = _safe_scalar(raw.get(key))
        else:
            val = _safe_scalar(row.get(key))
        if val is not None:
            merged[key] = val
    for key, val in raw.items():
        if key in merged:
            continue
        scalar = _safe_scalar(val)
        if scalar is not None:
            merged[str(key)] = scalar
    ordered = {key: merged[key] for key in sorted(merged)}
    constraints = [{"name": key, "value": val} for key, val in ordered.items()]
    return constraints, ordered


def _latest_rows(rows, id_pattern: re.Pattern) -> tuple[dict, int]:
    latest = {}
    invalid = 0
    for idx, row in enumerate(rows or []):
        if not isinstance(row, dict):
            invalid += 1
            continue
        rid = str(row.get("id") or "").strip()
        if not rid or not id_pattern.match(rid):
            invalid += 1
            continue
        line = row.get("_line")
        try:
            line_n = int(line)
        except (TypeError, ValueError):
            line_n = 0
        key = (str(row.get("observed_at") or ""), line_n, idx)
        prev = latest.get(rid)
        if prev is None or key >= prev[0]:
            latest[rid] = (key, row)
    return {rid: row for rid, (_key, row) in latest.items()}, invalid


def _field_type_to_shape(ftype: str | None, name: str | None = None) -> str | None:
    if not ftype:
        return None
    t = str(ftype).lower()
    if "url" in t or "uri" in t:
        return "url"
    if "message" in t:
        return "object"
    if "repeated" in t or "array" in t or "list" in t:
        return "array"
    if "bool" in t:
        return "boolean"
    if "int" in t or "long" in t or "number" in t:
        return "integer"
    if "scalar" in t or "string" in t:
        return "string"
    return t


_RPC_BRACE = re.compile(r"\{([^{}]*)\}")


def _clean_rpc_path(path: str | None) -> str | None:
    p = str(path or "").strip()
    if not p.startswith("/") or any(ch.isspace() for ch in p):
        return None
    if any(ch in p for ch in ('"', "'", "$", ",", "<", ">")):
        return None
    for m in _RPC_BRACE.finditer(p):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", m.group(1)):
            return None
    return p


def _method_side_effect(methods: set[str] | None) -> tuple[int | None, str | None]:
    if not methods:
        return None, None
    ms = {str(m).upper() for m in methods if m}
    if any(m in WRITE_METHODS for m in ms):
        return 1, "mutation_or_action"
    if ms and all(m in READ_METHODS for m in ms):
        return 0, "read"
    return None, None


def _confidence_better(old: str | None, new: str | None) -> str | None:
    rank = {"low": 1, "medium": 2, "high": 3, "observed": 3, "source-derived": 2}
    if not new:
        return old
    if not old:
        return new
    return new if rank.get(str(new).lower(), 0) > rank.get(str(old).lower(), 0) else old


class SurfaceBuilder:
    def __init__(self, root: Path, program: str | None = None):
        self.root = Path(root).resolve()
        self.program = program or self._read_program()
        self.scope: ScopeValidator | None = None
        self._scope_verdicts: dict[str, str] = {}
        self.scope_sources: list[dict] = []
        self.scope_file: str | None = None
        self.locations: dict[str, dict] = {}
        self.fields: dict[str, dict] = {}
        self.urls: list[dict] = []
        self.objects: dict[str, dict] = {}
        self.flows: dict[str, dict] = {}
        self.edges: dict[str, dict] = {}
        self.behaviors: dict[str, dict] = {}
        self.header_observations: dict[str, dict] = {}
        self.observations: list[dict] = []
        self.coverage_surfaces: dict[str, dict] = {}
        self.coverage_assessments: dict[tuple[str, str], dict] = {}
        self.auth_boundaries: dict[str, dict] = {}
        self.hypotheses: dict[str, dict] = {}
        self.global_params: dict[tuple[str, str], dict] = {}
        self.url_observations: list[dict] = []
        self.url_test_runs: list[dict] = []
        self.gaps: dict[str, dict] = {}
        self.rpc_records: dict[str, dict] = defaultdict(self._new_rpc_record)
        self.source_status: list[dict] = []
        self.source_map: dict[str, dict] = {}
        self.url_by_id: dict[int, dict] = {}
        self.obs_counts = Counter()
        self.test_counts = Counter()
        self.dom_frame_counts = Counter()
        self.dom_skipped = 0
        self.dom_scope_skipped = 0
        self.url_skipped = 0
        self.scope_skipped: Counter = Counter()  # rows not indexed, by out-of-scope host
        self.header_skipped_invalid = 0
        self.header_skipped_scope = 0
        self.js_chunk_skipped = 0
        self.js_chunk_out_of_scope_hosts = 0
        self.js_chunk_meta: dict[str, dict] = {}
        self.js_chunk_route_meta: dict[str, dict] = {}
        self.surface_nodes_invalid = 0
        self.surface_nodes_out_of_scope = 0
        self.surface_nodes_missing_parent = 0
        self.surface_nodes_without_route = 0
        self.surface_chunks_invalid = 0
        self.dom_controls_invalid = 0
        self.dom_controls_orphaned = 0
        self.unlinked_map_rows = 0
        self.api_probe_skipped = 0
        self.warnings: list[str] = []
        self._load_scope()

    def _read_program(self) -> str:
        p = self.root / "context/target_profile.json"
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(obj, dict) and obj.get("program"):
                return str(obj["program"])
        except Exception:
            pass
        family = self.root.parent.parent.name  # <family>/<program>/<lane>
        return self.root.parent.name if family in VALID_FAMILIES else self.root.name

    def _load_scope(self):
        # The first allow file wins. Exclusions hold from both directories.
        dirs = {"context": self.root / "context", "program": default_scopes_base() / self.program}
        allow = [(name, folder / "in-scope.txt") for name, folder in dirs.items()]
        deny = [(name, folder / file) for name, folder in dirs.items() for file in ("out-of-scope.txt", "excluded.txt")]
        scope_path = next((p for _name, p in allow if p.exists()), None)
        # Recorded as sources, missing ones too: a scope edit has to make the index stale.
        for name, path in allow + deny:
            status = {"source_id": f"scope.{name}.{path.stem}", "path": str(path), "parser": "scope",
                      "exists_flag": 0, "loaded": 0, "records": None, "bytes": None, "mtime": None,
                      "error": "missing", "note": None}
            if path.exists():
                mtime, size = file_stamp(path)
                used = path == scope_path or (name, path) in deny
                status.update(exists_flag=1, loaded=int(used), bytes=size, mtime=mtime, error=None,
                              note=None if used else f"not read: {scope_path} comes first")
            self.scope_sources.append(status)
        if not scope_path:
            self.add_gap(
                "no_saved_scope",
                f"no in-scope.txt was found for program {self.program}, so rows on every host were indexed",
                source_id="context.in_scope", details={"looked_in": [str(p) for _name, p in allow]},
            )
            return
        self.scope_file = str(scope_path)
        # The constructor would also read the program's own allow file, so it is
        # pointed at no directory and given these files.
        scope = ScopeValidator(self.program, scopes_base=self.root / ".no-scopes", include_legacy=False)
        scope.load_from_file(str(scope_path))
        for _name, path in deny:
            if path.exists():
                scope.load_from_file(str(path), is_out_of_scope=True)
        broken = [entry.source for entry in scope._out_of_scope if entry.has_invalid_authority()]
        if broken:
            self.add_gap(
                "scope_exclusion_unusable",
                "an exclusion that names no usable host refuses every target, here and in the live scope check, so no row was indexed",
                source_id="context.in_scope", details={"count": len(broken), "lines": broken[:20]},
            )
        unusable = [line for kind, line in scope.skipped_scope_lines if kind == "grant"]
        unusable += [entry.source for entry in scope._entries if entry.has_invalid_authority()]
        if unusable:
            self.add_gap(
                "scope_lines_unusable",
                "scope file lines that name no usable host, wildcard, URL or CIDR rule; rows they were meant to cover are not indexed",
                source_id="context.in_scope",
                details={"file": self.scope_file, "count": len(unusable), "lines": unusable[:20]},
            )
        if scope.is_empty():
            self.add_gap(
                "scope_file_without_rules",
                "the scope file has no usable rule, so rows on every host were indexed",
                source_id="context.in_scope", details={"file": self.scope_file},
            )
            return
        self.scope = scope

    def in_scope_host(self, host: str | None, path: str | None = None) -> bool:
        if self.scope is None:
            return True
        if not valid_host(host):
            return False
        h = clean_host(host)
        if h not in self._scope_verdicts:
            name, _, port = h.partition(":")
            open_port = any(self.scope.allows_port(name, p) for p in ([int(port)] if port else (80, 443)))
            self._scope_verdicts[h] = self.scope.classify_target(name)[0] if open_port else "out"
        verdict = self._scope_verdicts[h]
        # "partial" is a host granted, or excluded, for some paths only. Leave out
        # the paths an exclusion plainly covers. A path the check can't read for
        # certain (":id", "%2f") stays, as the live gate decides the exact URL.
        if verdict == "partial" and path and ":" not in path and not _ambiguous_path(path):
            return not self.scope.is_out_of_scope(f"https://{h}{path}")
        return verdict != "out"

    @staticmethod
    def _new_rpc_record():
        return {
            "services": set(),
            "methods": set(),
            "paths": set(),
            "merged_paths": {},
            "sites": set(),
            "body_class": None,
            "fields_query": set(),
            "fields_body": set(),
            "field_types": {},
            "write_fields": set(),
            "privileged_fields": [],
            "wire": [],
            "sources": set(),
            "inventory_refs": [],
            "notes": [],
        }

    def add_location(
        self,
        location_id: str,
        kind: str,
        source_id: str,
        *,
        host=None,
        service=None,
        operation=None,
        name=None,
        method=None,
        path=None,
        path_key=None,
        display_name=None,
        auth_state=None,
        confidence=None,
        confidence_basis=None,
        freshness=None,
        details=None,
    ) -> dict:
        rec = self.locations.get(location_id)
        if rec is None:
            rec = {
                "location_id": location_id,
                "kind": kind,
                "host": None,
                "service": None,
                "operation": None,
                "name": None,
                "methods": set(),
                "path": None,
                "path_key": None,
                "display_name": None,
                "auth_state": None,
                "confidence": None,
                "confidence_basis": None,
                "freshness": None,
                "source_ids": set(),
                "details": {},
            }
            self.locations[location_id] = rec
        if kind and not rec.get("kind"):
            rec["kind"] = kind
        if host and not rec.get("host"):
            rec["host"] = clean_host(host)
        if service and not rec.get("service"):
            rec["service"] = service
        if operation and not rec.get("operation"):
            rec["operation"] = operation
        if name and not rec.get("name"):
            rec["name"] = name
        if method:
            rec["methods"].add(str(method).upper())
        if path and not rec.get("path"):
            rec["path"] = str(path)
        if path_key and not rec.get("path_key"):
            rec["path_key"] = str(path_key)
        if display_name and not rec.get("display_name"):
            rec["display_name"] = display_name
        if auth_state and not rec.get("auth_state"):
            rec["auth_state"] = auth_state
        if confidence:
            rec["confidence"] = _confidence_better(rec.get("confidence"), confidence)
        if confidence_basis and not rec.get("confidence_basis"):
            rec["confidence_basis"] = confidence_basis
        if freshness:
            if not rec.get("freshness") or str(freshness) > str(rec["freshness"]):
                rec["freshness"] = str(freshness)
        rec["source_ids"].add(source_id)
        if details:
            rec["details"].setdefault(source_id, {})
            if isinstance(details, dict):
                rec["details"][source_id].update(details)
        return rec

    def add_field(
        self,
        location_id: str,
        name: str,
        location_kind: str | None,
        source_id: str,
        *,
        value_shape=None,
        attacker_controlled=None,
        confidence=None,
        lifecycle_class=None,
        render_relevant=None,
        constraints=None,
        evidence=None,
        details=None,
    ) -> dict:
        if not name:
            return {}
        name = str(name)
        kind = location_kind or "unknown"
        fid = make_field_id(location_id, name, kind)
        rec = self.fields.get(fid)
        if rec is None:
            if attacker_controlled is None and kind in {"query", "body", "dom", "rpc_query", "rpc_body", "stream"}:
                attacker_controlled = 1
            rec = {
                "field_id": fid,
                "location_id": location_id,
                "name": name,
                "location_kind": kind,
                "value_shape": value_shape,
                "attacker_controlled": attacker_controlled,
                "source": source_id,
                "sources": set(),
                "confidence": confidence,
                "lifecycle_class": lifecycle_class,
                "render_relevant": render_relevant,
                "constraints_json": [],
                "hints_json": field_hints(name, kind),
                "evidence_json": [],
                "details_json": {},
            }
            self.fields[fid] = rec
        rec.setdefault("sources", set()).add(source_id)
        if source_id and source_id != rec.get("source"):
            # Keep the first source as legacy `source`; full union is in sources_json.
            pass
        if value_shape and not rec.get("value_shape"):
            rec["value_shape"] = value_shape
        if attacker_controlled is not None:
            if rec.get("attacker_controlled") is None:
                rec["attacker_controlled"] = attacker_controlled
            elif attacker_controlled == 1:
                rec["attacker_controlled"] = 1
        rec["confidence"] = _confidence_better(rec.get("confidence"), confidence)
        if lifecycle_class and not rec.get("lifecycle_class"):
            rec["lifecycle_class"] = lifecycle_class
        if render_relevant is not None and rec.get("render_relevant") is None:
            rec["render_relevant"] = render_relevant
        if constraints:
            rec["constraints_json"].extend(constraints if isinstance(constraints, list) else [constraints])
        if evidence:
            rec["evidence_json"].extend(evidence if isinstance(evidence, list) else [evidence])
        if details:
            rec["details_json"].setdefault(source_id, {})
            if isinstance(details, dict):
                rec["details_json"][source_id].update(details)
        rec["hints_json"] = field_hints(name, kind)
        return rec

    def add_edge(self, src_kind, src_id, relation, dst_kind, dst_id, confidence=None, evidence=None):
        key = short_hash(src_kind, src_id, relation, dst_kind, dst_id)
        eid = f"edge:{key}"
        if eid not in self.edges:
            self.edges[eid] = {
                "edge_id": eid,
                "src_kind": src_kind,
                "src_id": src_id,
                "relation": relation,
                "dst_kind": dst_kind,
                "dst_id": dst_id,
                "confidence": confidence,
                "evidence_json": [],
            }
        rec = self.edges[eid]
        rec["confidence"] = _confidence_better(rec.get("confidence"), confidence)
        if evidence:
            rec["evidence_json"].extend(evidence if isinstance(evidence, list) else [evidence])
        return rec

    def add_gap(self, kind: str, reason: str, source_id: str | None = None, details=None):
        gid = "gap:" + short_hash(kind, source_id, reason)
        if gid not in self.gaps:
            self.gaps[gid] = {
                "gap_id": gid,
                "source_id": source_id,
                "kind": kind,
                "reason": reason,
                "details_json": details or {},
            }

    def _ensure_route_location(
        self,
        host: str | None,
        method: str | None,
        path: str | None,
        source_id: str,
        **kwargs,
    ) -> tuple[str | None, dict | None]:
        host = clean_host(host)
        p = str(path or "")
        if not host or not p or not valid_host(host):
            return None, None
        if not self.in_scope_host(host, p):
            self.scope_skipped[host] += 1
            return None, None
        if not p.startswith("/") or any(ch.isspace() for ch in p):
            return None, None
        path_key = kwargs.pop("path_key", None) or normalize_path(p)
        loc_id = route_location_id(host, method, path_key)
        rec = self.add_location(
            loc_id,
            "route",
            source_id,
            host=host,
            method=method,
            path=p,
            path_key=path_key,
            display_name=kwargs.pop("display_name", f"{method or 'ANY'} {host}{p}"),
            **kwargs,
        )
        return loc_id, rec

    def load(self):
        data, statuses = load_all(self.root)
        self.data = data
        self.source_status = statuses + self.scope_sources
        self.source_map = {s["source_id"]: s for s in statuses}
        self._load_url_index(data.get("url_index"))
        self._load_live_param_triage(data.get("live_param_triage"))
        self._load_global_params(data.get("apimap_param_inventory"))
        self._load_api_surface_mapping(data.get("api_surface_mapping") or [])
        self._load_app_map(data)
        self._load_csv_map(data)
        self._load_api_map(data)
        self._load_rpc(data)
        self._load_coverage(data.get("coverage"))
        self._link_flow_object_routes()
        self._load_headers(data.get("header_observations"))
        self._load_js_chunk_locations(data.get("js_chunk_locations"))
        self._load_live_surfaces(
            data.get("app_surface_nodes") or [],
            data.get("app_dom_controls") or [],
        )
        self._finalize_gaps()

    def _load_live_param_triage(self, rows):
        for row in rows or []:
            url = row.get("url") or row.get("mutated_url")
            parts = url_parts(url)
            host = clean_host(parts.get("host"))
            if not host:
                continue
            loc_id, _ = self._ensure_route_location(
                host, "GET", parts.get("path") or "/", "url_index.live_param_triage",
                confidence="medium", confidence_basis="live parameter triage",
                details={
                    "lane": row.get("lane"),
                    "status": row.get("status"),
                    "params": row.get("params") or [],
                    "notes": row.get("notes") or [],
                    "base": row.get("base"),
                    "test": row.get("test"),
                    "url": row.get("url"),
                    "mutated_url": row.get("mutated_url"),
                },
            )
            if not loc_id:
                continue
            for param in row.get("params") or []:
                self.add_field(
                    loc_id, str(param), "query", "url_index.live_param_triage",
                    attacker_controlled=1, confidence="observed", lifecycle_class="request",
                    evidence=[{"source": "url_index.live_param_triage", "url": row.get("url")}],
                    details={"status": row.get("status"), "notes": row.get("notes") or []},
                )
            self.url_test_runs.append({
                "url_test_run_id": None,
                "url_id": None,
                "location_id": loc_id,
                "lane": row.get("lane"),
                "skill": "live_param_triage",
                "test_family": "param_reflection",
                "technique": "sampled_mutation",
                "status": row.get("status"),
                "depth": None,
                "run_id": row.get("run_id") or "live_param_triage",
                "param_key": ",".join(str(p) for p in row.get("params") or []) or None,
                "param_location": "query",
                "response_summary": jdump({"base": row.get("base"), "test": row.get("test")}),
                "notes": jdump(row.get("notes") or []),
                "completed_at": row.get("completed_at") or row.get("timestamp"),
            })

    def _load_global_params(self, pi):
        if not isinstance(pi, dict):
            return
        for kind in ("query_keys_semantic", "query_keys_all_incl_cachebusters", "body_keys_compact_protocol"):
            for p in pi.get(kind) or []:
                if p is None or str(p) == "":
                    continue
                self.global_params[(str(p), kind)] = {
                    "param": str(p),
                    "kind": kind,
                    "source": "apimap.param_inventory",
                }

    def _load_url_index(self, data):
        if not isinstance(data, dict):
            return
        urls = data.get("urls") or []
        observations = data.get("observations") or []
        test_runs = data.get("test_runs") or []
        pobs = data.get("parameter_observations") or []
        for row in observations:
            try:
                self.obs_counts[int(row.get("url_id"))] += 1
            except Exception:
                pass
        for row in test_runs:
            try:
                self.test_counts[int(row.get("url_id"))] += 1
            except Exception:
                pass
        for row in urls:
            try:
                uid = int(row.get("id"))
            except Exception:
                uid = None
            canonical = row.get("canonical_url") or ""
            parts = url_parts(canonical)
            host = clean_host(row.get("host")) or parts.get("host")
            path = row.get("path") or parts.get("path") or "/"
            path_key = normalize_path(path)
            loc_id = None
            if (valid_host(host) and path.startswith("/") and not any(ch.isspace() for ch in path)
                    and not is_asset_path(path)):
                loc_id, _ = self._ensure_route_location(
                    host,
                    None,
                    path,
                    "url_index",
                    path_key=path_key,
                    display_name=f"ANY {host or '*'} {path_key}",
                    confidence="medium",
                    confidence_basis="url_index rows",
                    freshness=row.get("last_seen"),
                    details={
                        "url_id": uid,
                        "canonical_url": canonical,
                        "source": row.get("source"),
                        "first_seen": row.get("first_seen"),
                        "last_seen": row.get("last_seen"),
                        "param_keys": _safe_json_list(row.get("param_keys")),
                        "observation_count": self.obs_counts.get(uid, 0),
                        "test_run_count": self.test_counts.get(uid, 0),
                    },
                )
            else:
                self.url_skipped += 1
            u = {
                "url_id": uid,
                "canonical_url": canonical,
                "host": host,
                "path": path,
                "path_key": path_key,
                "param_keys_json": jdump(_safe_json_list(row.get("param_keys"))),
                "source": row.get("source"),
                "first_seen": row.get("first_seen"),
                "last_seen": row.get("last_seen"),
                "location_id": loc_id,
                "observation_count": self.obs_counts.get(uid, 0),
                "test_run_count": self.test_counts.get(uid, 0),
            }
            self.urls.append(u)
            if uid is not None:
                self.url_by_id[uid] = u
            if loc_id:
                for key in _safe_json_list(row.get("param_keys")):
                    if key:
                        self.add_field(
                            loc_id,
                            str(key),
                            "query",
                            "url_index",
                            attacker_controlled=None,
                            confidence="observed_url",
                            lifecycle_class="request",
                            evidence=[{"source": "url_index.urls", "url_id": uid, "path": str(self.root / "recon/url_index/url_index.sqlite")}],
                            details={"param_source": row.get("source"), "last_seen": row.get("last_seen")},
                        )
        for row in pobs:
            try:
                uid = int(row.get("url_id"))
            except Exception:
                uid = None
            u = self.url_by_id.get(uid)
            if not u and uid is not None:
                continue
            # parameter observations may point to a URL not in the current urls table
            loc_id = u.get("location_id") if u else None
            if not loc_id:
                # resolve via canonical URL if present
                continue
            pname = row.get("param_key")
            if not pname:
                continue
            loc_kind = row.get("location") or "query"
            self.add_field(
                loc_id,
                pname,
                loc_kind,
                "url_index.parameter_observations",
                value_shape=row.get("value_shape"),
                attacker_controlled=None,
                confidence=row.get("confidence") or "observed",
                lifecycle_class="dom" if loc_kind == "dom" else "request",
                evidence=[{"source": "url_index.parameter_observations", "id": row.get("id"), "source_ref": row.get("source_ref")}],
                details={
                    "source": row.get("source"),
                    "source_ref": row.get("source_ref"),
                    "lane_hints": _safe_json_list(row.get("lane_hints")),
                    "first_seen": row.get("first_seen"),
                    "last_seen": row.get("last_seen"),
                },
            )
        for row in observations:
            try:
                uid = int(row.get("url_id"))
            except Exception:
                uid = None
            u = self.url_by_id.get(uid) or {}
            self.url_observations.append({
                "url_observation_id": row.get("id"),
                "url_id": uid,
                "location_id": u.get("location_id"),
                "lane": row.get("lane"),
                "status": row.get("status"),
                "param_key": row.get("param_key") or None,
                "param_location": row.get("param_location"),
                "evidence_path": row.get("evidence_path"),
                "notes": row.get("notes"),
                "created_at": row.get("created_at"),
            })
        for row in test_runs:
            try:
                uid = int(row.get("url_id"))
            except Exception:
                uid = None
            u = self.url_by_id.get(uid) or {}
            self.url_test_runs.append({
                "url_test_run_id": row.get("id"),
                "url_id": uid,
                "location_id": u.get("location_id"),
                "lane": row.get("lane"),
                "skill": row.get("skill"),
                "test_family": row.get("test_family"),
                "technique": row.get("technique"),
                "status": row.get("status"),
                "depth": row.get("depth"),
                "run_id": row.get("run_id"),
                "param_key": row.get("param_key") or None,
                "param_location": row.get("param_location"),
                "response_summary": row.get("response_summary"),
                "notes": row.get("notes"),
                "completed_at": row.get("completed_at"),
            })

    def _load_api_map(self, data):
        rows = data.get("apimap_endpoints") or []
        for row in rows:
            host, method, path = row.get("host"), row.get("method"), row.get("path_template")
            if not host or not path:
                continue
            loc_id, _ = self._ensure_route_location(
                host,
                method,
                path,
                "apimap.endpoints",
                confidence="high",
                confidence_basis="apimap endpoint observation",
                freshness=row.get("first_seen"),
                details={
                    "status": row.get("status"),
                    "resp_content_type": row.get("resp_content_type"),
                    "first_seen": row.get("first_seen"),
                    "count": row.get("count"),
                    "identity": row.get("identity"),
                },
            )
        for row in data.get("apimap_endpoint_ops") or []:
            host, method, path = row.get("host"), row.get("method"), row.get("path_template") or row.get("path")
            if not host or not path:
                continue
            loc_id, _ = self._ensure_route_location(
                host,
                method,
                path,
                "apimap.endpoint_ops",
                confidence="high",
                confidence_basis="apimap request observation",
                freshness=row.get("ts_iso"),
                details={
                    "status": row.get("status"),
                    "req_content_type": row.get("req_content_type"),
                    "resp_content_type": row.get("resp_content_type"),
                    "query_keys": row.get("query_keys") or [],
                    "body_keys": row.get("body_keys") or [],
                    "ts_iso": row.get("ts_iso"),
                },
            )
            if not loc_id:
                continue
            for key in row.get("query_keys") or []:
                self.add_field(
                    loc_id, key, "query", "apimap.endpoint_ops",
                    attacker_controlled=1, confidence="observed", lifecycle_class="request",
                    evidence=[{"source": "apimap.endpoint_ops", "line": row.get("_line")}],
                    details={"observed_status": row.get("status"), "ts_iso": row.get("ts_iso")},
                )
            for key in row.get("body_keys") or []:
                self.add_field(
                    loc_id, key, "body", "apimap.endpoint_ops",
                    attacker_controlled=1, confidence="observed", lifecycle_class="request",
                    evidence=[{"source": "apimap.endpoint_ops", "line": row.get("_line")}],
                    details={"observed_status": row.get("status"), "ts_iso": row.get("ts_iso")},
                )
        for row in data.get("apimap_input_fields") or []:
            host, method, path = row.get("host"), row.get("method"), row.get("path_template")
            if not host or not path:
                continue
            loc_id, _ = self._ensure_route_location(
                host, method, path, "apimap.input_fields",
                confidence="high", confidence_basis="observed request input fields",
                details={"body_content_type": row.get("body_content_type")},
            )
            if not loc_id:
                continue
            for key in row.get("query_keys") or []:
                self.add_field(
                    loc_id, key, "query", "apimap.input_fields",
                    attacker_controlled=1, confidence="observed", lifecycle_class="request",
                    evidence=[{"source": "apimap.input_fields", "line": row.get("_line")}],
                )
            for key in row.get("body_keys") or []:
                self.add_field(
                    loc_id, key, "body", "apimap.input_fields",
                    attacker_controlled=1, confidence="observed", lifecycle_class="request",
                    evidence=[{"source": "apimap.input_fields", "line": row.get("_line")}],
                )
        for row in data.get("apimap_routes") or []:
            url = row.get("url")
            parts = url_parts(url)
            if not parts.get("host"):
                continue
            method = row.get("method") or "GET"
            loc_id, _ = self._ensure_route_location(
                parts["host"], method, parts["path"] or "/", "apimap.routes",
                confidence="high", confidence_basis="browser route observation",
                freshness=row.get("observed_at"),
                details={k: row.get(k) for k in ("title", "step", "step_name", "desc", "auth_state", "observed_at")},
            )
        for i, row in enumerate(data.get("apimap_dom_inputs") or []):
            frame = row.get("frame")
            parts = url_parts(frame)
            host, path = parts.get("host"), parts.get("path") or "/"
            if not host or not valid_host(host):
                continue
            if not self.in_scope_host(host, path):
                self.dom_scope_skipped += 1
                continue
            path_key = parts.get("path_key") or normalize_path(path)
            # Prefer stable input attributes. Do not use aria_label/placeholder as
            # identifiers: live captures can contain user data or test payloads there.
            stable = row.get("name") or row.get("id") or row.get("data_testid")
            if not stable:
                if str(row.get("type") or "").lower() in {"checkbox", "radio"}:
                    self.dom_skipped += 1
                    continue
                frame_key = (host, path_key)
                ordinal = self.dom_frame_counts[frame_key]
                self.dom_frame_counts[frame_key] += 1
                stable = f"{row.get('tag') or 'input'}:{row.get('type') or 'text'}:{ordinal}"
            key = str(stable)
            dlid = dom_location_id(host, path_key, key)
            safe_details = {
                "tag": row.get("tag"),
                "type": row.get("type"),
                "name": row.get("name"),
                "id": row.get("id"),
                "data_testid": row.get("data_testid"),
                "form_action": row.get("form_action"),
                "form_method": row.get("form_method"),
                "required": row.get("required"),
                "pattern": row.get("pattern"),
                "maxlength": row.get("maxlength"),
                "autocomplete": row.get("autocomplete"),
                "readonly": row.get("readonly"),
                "disabled": row.get("disabled"),
                "inputmode": row.get("inputmode"),
                "visible": row.get("visible"),
                "step": row.get("step"),
                "observed_at": row.get("observed_at"),
            }
            constraints = [
                {"name": k, "value": row.get(k)}
                for k in ("required", "pattern", "maxlength", "autocomplete", "readonly", "disabled", "inputmode")
                if row.get(k) is not None
            ]
            self.add_location(
                dlid, "dom_input", "apimap.dom_inputs",
                host=host, operation="dom_input", name=key,
                path=path, path_key=path_key, display_name=f"DOM {host}{path} {key}",
                confidence="high", confidence_basis="browser DOM input observation",
                freshness=row.get("observed_at"),
                details=safe_details,
            )
            self.add_field(
                dlid, key, "dom", "apimap.dom_inputs",
                value_shape=row.get("type"), attacker_controlled=1, confidence="observed",
                lifecycle_class="dom", constraints=constraints,
                evidence=[{"source": "apimap.dom_inputs", "line": row.get("_line")}],
                details=safe_details,
            )
            rid = route_location_id(host, None, path_key)
            if rid in self.locations:
                self.add_edge("dom_input", dlid, "belongs_to_route", "route", rid,
                              confidence="high", evidence=[{"source": "apimap.dom_inputs", "line": row.get("_line")}])

    def _rpc_rec(self, rpc):
        return self.rpc_records[rpc]

    def _load_rpc(self, data):
        for service, rows in (data.get("rpc_inventory") or {}).items():
            for i, item in enumerate(rows or []):
                if not isinstance(item, (list, tuple)) or len(item) < 3:
                    continue
                method, path, rpc = item[0], item[1], item[2]
                rec = self._rpc_rec(rpc)
                rec["services"].add(service)
                rec["methods"].add(str(method).upper())
                if path and path != "?":
                    rec["paths"].add(str(path))
                rec["inventory_refs"].append({"service": service, "method": method, "path": path, "idx": i})
                rec["sources"].add("rpc.inventory")
        for rpc, row in (data.get("rpc_param") or {}).items():
            if not isinstance(row, dict):
                continue
            rec = self._rpc_rec(rpc)
            if row.get("service"):
                rec["services"].add(row["service"])
            for m in row.get("methods") or []:
                rec["methods"].add(str(m).upper())
            for p in row.get("paths") or []:
                # paths here may be JS concatenation expressions, keep them in details only
                if p and not any(ch in str(p) for ch in ('"', "'", ",")):
                    rec["paths"].add(str(p))
            for f in row.get("fields") or []:
                rec["fields_query"].add(str(f))
            if row.get("field_types"):
                rec["field_types"].update(row["field_types"] or {})
            if row.get("sites") is not None:
                rec["sites"].add(int(row["sites"]) if isinstance(row["sites"], int) else str(row["sites"]))
            rec["sources"].add("rpc.param_inventory")
        for rpc, row in (data.get("rpc_merged") or {}).items():
            if not isinstance(row, dict):
                continue
            rec = self._rpc_rec(rpc)
            if row.get("service"):
                rec["services"].add(row["service"])
            for m in row.get("methods") or []:
                rec["methods"].add(str(m).upper())
            for m, p in (row.get("paths") or {}).items():
                if p:
                    rec["merged_paths"][str(m).upper()] = str(p)
                    rec["paths"].add(str(p))
            for f in row.get("fields") or []:
                rec["fields_query"].add(str(f))
            for f in row.get("body_fields") or []:
                rec["fields_body"].add(str(f))
            rec["field_types"].update(row.get("field_types") or {})
            if row.get("body_class"):
                rec["body_class"] = row["body_class"]
            if row.get("sites") is not None:
                rec["sites"].add(int(row["sites"]) if isinstance(row["sites"], int) else str(row["sites"]))
            rec["sources"].add("rpc.params_merged")
        for rpc, row in (data.get("rpc_proto") or {}).items():
            if not isinstance(row, dict):
                continue
            rec = self._rpc_rec(rpc)
            for f in row.get("fields") or []:
                rec["fields_body"].add(str(f))
            if row.get("class") and not rec["body_class"]:
                rec["body_class"] = row.get("class")
            rec["sources"].add("rpc.proto_fields")
        for rpc, row in (data.get("rpc_write_path") or {}).items():
            if not isinstance(row, dict):
                continue
            rec = self._rpc_rec(rpc)
            for f in row.get("filtered_fields") or []:
                rec["write_fields"].add(str(f))
            for m in row.get("methods") or []:
                rec["methods"].add(str(m).upper())
            rec["sources"].add("rpc.write_path_fields")
        priv = data.get("rpc_privileged") or {}
        for row in (priv.get("rpcs") if isinstance(priv, dict) else []) or []:
            rpc = row.get("rpc")
            if not rpc:
                continue
            rec = self._rpc_rec(rpc)
            rec["privileged_fields"].extend(row.get("privileged_fields") or [])
            if row.get("service"):
                rec["services"].add(row["service"])
            for m in row.get("methods") or []:
                rec["methods"].add(str(m).upper())
            for p in (row.get("paths") or {}).values():
                if p:
                    rec["paths"].add(str(p))
            rec["sources"].add("rpc.residue_privileged")
        wire = data.get("rpc_wire") or {}
        wire_rpcs = wire.get("rpcs") if isinstance(wire, dict) else None
        if not isinstance(wire_rpcs, dict):
            wire_rpcs = {}
        for rpc, row in wire_rpcs.items():
            if not isinstance(row, dict):
                continue
            rec = self._rpc_rec(rpc)
            rec["wire"].extend(row.get("wire") or [])
            rec["sources"].add("rpc.residue_wire")
            if row.get("service"):
                rec["services"].add(row["service"])
        stream = data.get("rpc_stream") or {}
        stream_methods = stream.get("methods") if isinstance(stream, dict) else None
        if not isinstance(stream_methods, dict):
            stream_methods = {}
        for key, row in stream_methods.items():
            if not isinstance(row, dict):
                continue
            service = row.get("service") or key.partition("/")[0]
            method = row.get("method") or key.partition("/")[2]
            sid = stream_location_id(service, method)
            self.add_location(
                sid, "stream", "rpc.stream_inventory",
                service=service, operation=method, name=method,
                display_name=f"stream {service}/{method}", confidence="medium",
                confidence_basis="JS-derived stream inventory",
                details={"key": key, **{k: row.get(k) for k in ("builds_observed", "serA_class_example", "serB_class_example", "verdict", "example_call_site_chunk")}},
            )
            for label in ("serA_wire", "serB_wire", "deser_wire"):
                w = row.get(label) or {}
                for f in (w.get("fields") if isinstance(w, dict) else []) or []:
                    if not isinstance(f, dict):
                        continue
                    fname = f.get("js_prop") or f.get("wire_key") or f.get("name")
                    if not fname:
                        continue
                    self.add_field(
                        sid, str(fname), "stream", "rpc.stream_inventory",
                        attacker_controlled=1, confidence="medium", lifecycle_class="request",
                        evidence=[{"source": "rpc.stream_inventory", "key": key}],
                        details={"wire_key": f.get("wire_key"), "dialect": f.get("dialect"), "ctor": f.get("ctor"), "field_set": label},
                    )
        # Build HTTP RPC locations and fields.
        for rpc, rec in self.rpc_records.items():
            loc_id = rpc_location_id(rpc)
            methods = rec["methods"]
            all_paths = sorted(rec["paths"])
            clean_inventory = sorted(p for p in all_paths if _clean_rpc_path(p))
            clean_merged = sorted(p for p in set(rec["merged_paths"].values()) if _clean_rpc_path(p))
            bridge_paths = clean_merged or clean_inventory
            canonical_paths = clean_merged or clean_inventory
            services = sorted(rec["services"])
            path = canonical_paths[0] if canonical_paths else None
            path_key = normalize_path(path) if path else None
            initial_source = sorted(rec["sources"])[0] if rec["sources"] else "rpc.unknown"
            self.add_location(
                loc_id, "rpc", initial_source,
                service=",".join(services) if services else None,
                operation=rpc, name=rpc, method=None, path=path, path_key=path_key,
                display_name=rpc, confidence="medium",
                confidence_basis="JS-derived RPC inventory/merged/proto",
                details={
                    "services": services,
                    "methods": sorted(methods),
                    "paths": all_paths,
                    "canonical_paths": canonical_paths,
                    "merged_paths": rec["merged_paths"],
                    "body_class": rec["body_class"],
                    "sites": sorted(rec["sites"], key=str),
                    "inventory_refs": rec["inventory_refs"][:50],
                },
            )
            loc = self.locations[loc_id]
            loc["methods"].update(methods)
            loc["source_ids"] = set(rec["sources"]) if rec["sources"] else {initial_source}
            for key in rec["fields_query"]:
                self.add_field(
                    loc_id, key, "rpc_query", "rpc.param_inventory",
                    value_shape=_field_type_to_shape(rec["field_types"].get(key), key),
                    attacker_controlled=1, confidence="medium", lifecycle_class="request",
                    details={"source": "rpc inventory/merged fields", "field_type": rec["field_types"].get(key)},
                )
            for key in rec["fields_body"]:
                self.add_field(
                    loc_id, key, "rpc_body", "rpc.proto_fields",
                    value_shape=_field_type_to_shape(rec["field_types"].get(key), key),
                    attacker_controlled=1, confidence="medium", lifecycle_class="request",
                    details={"body_class": rec["body_class"], "field_types": rec["field_types"].get(key)},
                )
            for key in rec["write_fields"]:
                self.add_field(
                    loc_id, key, "rpc_body", "rpc.write_path_fields",
                    attacker_controlled=1, confidence="medium", lifecycle_class="request",
                    details={"write_path_field": True},
                )
            for pf in rec["privileged_fields"]:
                if not isinstance(pf, dict):
                    continue
                fname = pf.get("js_prop") or pf.get("wire_key")
                if not fname:
                    continue
                self.add_field(
                    loc_id, str(fname), "rpc_body", "rpc.residue_privileged",
                    attacker_controlled=1, confidence="medium", lifecycle_class="request",
                    details={"wire_key": pf.get("wire_key"), "dialect": pf.get("dialect"), "ctor": pf.get("ctor"), "privileged": True},
                )
            for wf in rec["wire"]:
                if not isinstance(wf, dict):
                    continue
                fname = wf.get("js_prop") or wf.get("wire_key")
                if not fname:
                    continue
                self.add_field(
                    loc_id, str(fname), "rpc_body", "rpc.residue_wire",
                    attacker_controlled=1, confidence="medium", lifecycle_class="request",
                    details={"wire_key": wf.get("wire_key"), "dialect": wf.get("dialect"), "ctor": wf.get("ctor")},
                )
        # RPC -> HTTP route bridge edges. Match exact route path keys or route
        # path suffixes under a generic API-like prefix so service-relative RPC
        # paths bridge to routes without assuming a target-specific prefix.
        api_prefix = re.compile(
            r"^(?:_[A-Za-z0-9-]+|api|apis?|rest|graphql|gql|rpc|services?|internal|public|v\d+)$",
            re.I,
        )

        def _path_segments(value: str) -> list[str]:
            return [x for x in str(value or "").split("/") if x]

        def _path_pattern_match(ps: list[str], ts: list[str]) -> bool:
            if len(ps) != len(ts) or not ps:
                return False
            if all(x == "*" for x in ps):
                return False
            # Literal pattern segments require the same literal target segment;
            # a pattern `*` may satisfy any target segment.
            return all(a == "*" or a == b for a, b in zip(ps, ts))

        suffix_by_len = defaultdict(list)
        suffix_by_len_first = defaultdict(list)
        for lid, loc in self.locations.items():
            if loc.get("kind") != "route" or not loc.get("path_key"):
                continue
            segs = _path_segments(loc["path_key"])
            for length in range(1, len(segs) + 1):
                suffix = segs[-length:]
                prefix = segs[:-length]
                entry = (prefix, suffix, lid)
                suffix_by_len[length].append(entry)
                first = suffix[0] if suffix[0] != "*" else None
                if first is not None:
                    suffix_by_len_first[(length, first)].append(entry)
        for rpc, rec in self.rpc_records.items():
            rpc_lid = rpc_location_id(rpc)
            clean_inventory = sorted(p for p in rec["paths"] if _clean_rpc_path(p))
            clean_merged = sorted(p for p in set(rec["merged_paths"].values()) if _clean_rpc_path(p))
            for path in (clean_merged or clean_inventory):
                pk = normalize_path(path)
                if not pk or pk in ("/", "/*"):
                    continue
                psegs = _path_segments(pk)
                if not psegs or all(x == "*" for x in psegs):
                    continue
                first = psegs[0] if psegs[0] != "*" else None
                entries = (
                    suffix_by_len_first.get((len(psegs), first), [])
                    if first is not None else suffix_by_len.get(len(psegs), [])
                )
                seen_lids = set()
                for prefix, suffix, lid in entries:
                    if lid in seen_lids:
                        continue
                    seen_lids.add(lid)
                    if prefix and not all(api_prefix.match(segment) for segment in prefix):
                        continue
                    if _path_pattern_match(psegs, suffix):
                        self.add_edge(
                            "rpc", rpc_lid, "http_bridge", "route", lid,
                            confidence="medium",
                            evidence=[{"source": "rpc.inventory", "matched_path": path, "path_key": pk}],
                        )

    def _load_api_surface_mapping(self, operations):
        for row in operations:
            host, method, path = row.get("host"), row.get("method"), row.get("path")
            if not host or not path or not valid_host(host):
                continue
            if str(method or "").upper() == "ANY":
                self.api_probe_skipped += 1
                continue
            if row.get("status") in (404, 405):
                self.api_probe_skipped += 1
                continue
            if str(row.get("state") or "").lower() in {"unrouted", "oracle"}:
                self.api_probe_skipped += 1
                continue
            pstr = str(path)
            if ("<unknown>" in pstr or " and " in pstr or "\n" in pstr
                    or any(ch.isspace() for ch in pstr)):
                self.api_probe_skipped += 1
                continue
            if "{" in pstr and "}" in pstr and "," in pstr:
                # brace-list probes/enumerations are not concrete route locations
                self.api_probe_skipped += 1
                continue
            src = row.get("_source_id") or "api_surface_mapping"
            loc_id, _ = self._ensure_route_location(
                host, method, path, src,
                confidence="high" if "freshly_observed" in str(row.get("evidence", "")) else "medium",
                confidence_basis="api_surface_mapping operation",
                details={
                    "op_id": row.get("op_id"),
                    "capability": row.get("capability"),
                    "auth": row.get("auth"),
                    "content_type": row.get("content_type"),
                    "headers": row.get("headers"),
                    "evidence": row.get("evidence"),
                    "result": row.get("result"),
                    "notes": row.get("notes"),
                    "status": row.get("status"),
                    "state": row.get("state"),
                    "anonymous": row.get("anonymous"),
                    "source_path": row.get("_source_path"),
                },
            )
            if not loc_id:
                continue
            body = row.get("body")
            if isinstance(body, dict):
                for key in body.keys():
                    self.add_field(loc_id, key, "body", src, attacker_controlled=1,
                                   confidence="medium", lifecycle_class="request",
                                   evidence=[{"source": src, "op_id": row.get("op_id")}])
            if row.get("headers") and isinstance(row.get("headers"), list):
                # Header names are context; do not persist raw values.
                for hn in row.get("headers") or []:
                    if isinstance(hn, str) and ":" in hn:
                        name = hn.split(":", 1)[0].strip()
                        if name:
                            self.add_field(loc_id, name, "header", src, attacker_controlled=None,
                                           confidence="medium", lifecycle_class="request",
                                           details={"header_surface": True})

    def _load_app_map(self, data):
        for row in data.get("app_routes") or []:
            url = row.get("url")
            parts = url_parts(url)
            if not parts.get("host"):
                continue
            method = row.get("method") or "GET"
            loc_id, _ = self._ensure_route_location(
                parts["host"], method, row.get("path") or parts["path"] or "/", "app.routes",
                confidence="high", confidence_basis="runtime route map",
                freshness=row.get("last_observed_at") or row.get("observed_at"),
                details={k: row.get(k) for k in ("id", "title", "status", "auth_state", "source", "notes", "tags", "observed_at", "query_keys")},
            )
            if loc_id:
                for key in row.get("query_keys") or []:
                    if key:
                        self.add_field(
                            loc_id, key, "query", "app.routes",
                            attacker_controlled=1, confidence="observed", lifecycle_class="request",
                            evidence=[{"source": "app.routes", "id": row.get("id"), "line": row.get("_line")}],
                        )
        for row in data.get("app_flows") or []:
            fid = str(row.get("id") or ("flow:" + short_hash(row.get("name"), row.get("entry_url"), row.get("observed_at"))))
            self.flows[fid] = {
                "flow_id": fid,
                "name": row.get("name"),
                "flow_type": row.get("flow_type"),
                "entry_url": row.get("entry_url"),
                "auth_state": row.get("auth_state"),
                "source": row.get("source"),
                "observed_at": row.get("observed_at"),
                "notes": row.get("notes"),
                "steps_json": row.get("steps") or [],
                "details_json": row,
            }
        for row in data.get("app_state_actions") or []:
            url = row.get("url")
            parts = url_parts(url)
            if not parts.get("host"):
                continue
            method = row.get("method") or "GET"
            loc_id, _ = self._ensure_route_location(
                parts["host"], method, parts.get("path") or "/", "app.state_actions",
                confidence="high", confidence_basis="runtime state action",
                freshness=row.get("observed_at"),
                details={k: row.get(k) for k in ("id", "action", "name", "auth_state", "observed_at", "notes", "route_id", "source")},
            )
        for row in data.get("app_objects") or []:
            oid = str(row.get("id") or row.get("object_type") or ("object:" + short_hash(str(row))))
            # Some objects share ids? use type prefix if collision
            if oid in self.objects and self.objects[oid].get("object_type") != (row.get("object_type") or row.get("kind")):
                oid = f"{row.get('object_type') or row.get('kind') or 'object'}:{oid}"
            self.objects[oid] = {
                "object_id": oid,
                "object_type": row.get("object_type") or row.get("kind"),
                "display_name": row.get("name") or row.get("value_hint") or row.get("id"),
                "owner": row.get("owner"),
                "visibility": row.get("visibility"),
                "source_url": row.get("source_url"),
                "source": row.get("source"),
                "observed_at": row.get("observed_at"),
                "details_json": row,
            }
        for row in data.get("app_auth_boundaries") or []:
            aid = str(row.get("id") or row.get("auth_boundary_id") or ("auth:" + short_hash(str(row))))
            self.auth_boundaries[aid] = {
                "auth_boundary_id": aid,
                "auth_state": row.get("auth_state"),
                "name": row.get("name") or row.get("auth_state"),
                "description": row.get("notes") or row.get("description"),
                "details_json": row,
            }
        for row in data.get("app_hypotheses") or []:
            hid = str(row.get("id") or row.get("hypothesis_id") or ("hyp:" + short_hash(str(row))))
            self.hypotheses[hid] = {
                "hypothesis_id": hid,
                "name": row.get("name") or row.get("title") or row.get("summary"),
                "status": row.get("status"),
                "confidence": row.get("confidence"),
                "lane": row.get("lane") or row.get("skill") or row.get("recommended_skill"),
                "summary": row.get("summary") or row.get("notes"),
                "source_route_ids_json": jdump(row.get("source_route_ids") or []),
                "source_object_ids_json": jdump(row.get("source_object_ids") or []),
                "details_json": jdump(row),
            }
        # A Map of top-level maps rows is loaded in _load_csv_map to keep order.

    def _link_flow_object_routes(self):
        for fid, flow in self.flows.items():
            parts = url_parts(flow.get("entry_url"))
            if not parts.get("host"):
                continue
            rid = route_location_id(parts["host"], None, parts.get("path_key"))
            if rid in self.locations:
                details = flow.get("details_json") or {}
                self.add_edge(
                    "flow", fid, "entry_at", "route", rid, confidence="medium",
                    evidence=[{"source": "app.flows", "line": details.get("_line")}],
                )
        for oid, obj in self.objects.items():
            parts = url_parts(obj.get("source_url"))
            if not parts.get("host"):
                continue
            rid = route_location_id(parts["host"], None, parts.get("path_key"))
            if rid in self.locations:
                details = obj.get("details_json") or {}
                self.add_edge(
                    "object", oid, "observed_on", "route", rid, confidence="medium",
                    evidence=[{"source": "app.objects", "line": details.get("_line")}],
                )

    def _load_csv_map(self, data):
        for row in data.get("map_rows") or []:
            parts = url_parts(row.get("url"))
            host = clean_host(parts.get("host"))
            raw_url = str(row.get("url") or "")
            pk = parts.get("path_key")
            path = parts.get("path") or "/"
            valid_url = (valid_host(host) and self.in_scope_host(host, path)
                         and raw_url.lower().startswith(("http://", "https://", "wss://", "ws://"))
                         and path.startswith("/") and not any(ch.isspace() for ch in raw_url)
                         and not is_asset_path(path))
            loc_id = route_location_id(host, None, pk) if valid_url and host and pk else None
            if loc_id and loc_id not in self.locations:
                # MapStore may reference a route not in URL index; keep as low-confidence route.
                loc_id, _ = self._ensure_route_location(
                    host, None, path, "maps.map",
                    confidence="low", confidence_basis="MapStore URL only",
                    details={"url": raw_url},
                )
            elif not loc_id:
                self.unlinked_map_rows += 1
            self.observations.append({
                "url": row.get("url"),
                "host": host,
                "path_key": pk,
                "surface": row.get("surface"),
                "scope": row.get("scope"),
                "title": row.get("title"),
                "status": row.get("status"),
                "tags_json": jdump(row.get("tags") or []),
                "evidence_path": row.get("path"),
                "timestamp": row.get("timestamp"),
                "run_id": row.get("run_id"),
                "agent": row.get("agent"),
                "location_id": loc_id if loc_id in self.locations else None,
            })
        for row in data.get("behaviors") or []:
            bid = str(row.get("id") or ("behavior:" + short_hash(str(row))))
            kinds = row.get("kinds") or []
            raw_control = self._control_raw_value(row.get("path")) if "control" in kinds else None
            self.behaviors[bid] = {
                "behavior_id": bid,
                "name": row.get("name"),
                "kinds_json": jdump(kinds),
                "summary": row.get("summary"),
                "urls_json": jdump(row.get("urls") or []),
                "tags_json": jdump(row.get("tags") or []),
                "anchors_json": jdump(row.get("anchors") or []),
                "path": row.get("path"),
                "timestamp": row.get("timestamp"),
                "agent": row.get("agent"),
                "run_id": row.get("run_id"),
                "raw_control": raw_control,
            }
        for row in data.get("endpoint_map") or []:
            host, route = row.get("host"), row.get("route")
            if not host or not route or not valid_host(host) or is_asset_path(route):
                continue
            if any(ch.isspace() for ch in str(route)):
                continue
            self._ensure_route_location(
                host, None, route, "map.endpoint_map",
                confidence="low", confidence_basis="aggregated endpoint_map recon only",
                details={"lanes": row.get("lanes") or [], "source": row.get("source"), "url": row.get("url")},
            )

    def _control_raw_value(self, row_path) -> str | None:
        """Exact raw_control from a control card's control.json beside its behavior index.md."""
        raw = str(row_path or "").strip()
        if not raw:
            return None
        p = Path(raw)
        candidates = [p] if p.is_absolute() else [self.root / "recon/maps" / p, self.root / p]
        card = None
        for candidate in candidates:
            try:
                card = json.loads((candidate.parent / "control.json").read_text(encoding="utf-8"))
                break
            except FileNotFoundError:
                continue
            except (OSError, ValueError) as exc:
                self.warnings.append(f"control card not readable, its raw value is missing: "
                                     f"{candidate.parent / 'control.json'} ({type(exc).__name__})")
        if not isinstance(card, dict):
            return None
        value = card.get("raw_control")
        return value if isinstance(value, str) else None

    def _load_headers(self, rows):
        """Ingest canonical raw CSP header observations; raw values stay byte-exact."""
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            url = str(row.get("url") or "").strip()
            parts = url_parts(url)
            host = clean_host(parts.get("host"))
            path = parts.get("path") or "/"
            path_key = parts.get("path_key")
            if (not url.lower().startswith(("http://", "https://"))
                    or not host or not valid_host(host) or not path_key
                    or not path.startswith("/") or any(ch.isspace() for ch in url)):
                self.header_skipped_invalid += 1
                continue
            if not self.in_scope_host(host, path):
                self.header_skipped_scope += 1
                continue
            method = row.get("method")
            method = str(method).strip().upper() if method else None
            status = row.get("status")
            if status is None or status == "":
                status = None
            else:
                try:
                    status = int(status)
                except (TypeError, ValueError):
                    status = None
            observed_at = row.get("observed_at")
            if observed_at is None:
                observed_at = row.get("captured_at")
            raw_csp = row.get("csp")
            if not isinstance(raw_csp, str):
                raw_csp = None
            raw_ro = row.get("csp_report_only") if "csp_report_only" in row else row.get("csp_ro")
            if not isinstance(raw_ro, str):
                raw_ro = None
            posture = analyze_csp_headers(raw_csp, raw_ro)
            rid = route_location_id(host, method, path_key)
            hid = "hdr:" + short_hash(
                url, method or "", str(observed_at or ""), str(row.get("source") or ""),
                str(row.get("evidence_path") or ""), str(row.get("_line") or ""),
                str(row.get("_source_path") or ""),
            )
            if hid in self.header_observations:
                continue
            self.header_observations[hid] = {
                "header_observation_id": hid,
                "url": url,
                "host": host,
                "path": path,
                "path_key": path_key,
                "location_id": rid if rid in self.locations else None,
                "method": method,
                "status": status,
                "observed_at": observed_at,
                "source": row.get("source"),
                "evidence_path": row.get("evidence_path"),
                "challenge": 1 if row.get("challenge") else 0,
                "raw_csp": raw_csp,
                "raw_csp_report_only": raw_ro,
                "csp_verdict": posture.get("verdict"),
                "csp_class": posture.get("csp_class"),
                "csp_posture_json": jdump(posture),
                "note": row.get("note"),
            }

    def _load_js_chunk_locations(self, rows):
        """Ingest bounded JS chunk -> route mappings as js_chunk locations and edges."""
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            route_url = str(row.get("route_url") or row.get("route") or "").strip()
            chunk_url = str(row.get("chunk_url") or "").strip()
            route_parts = url_parts(route_url)
            chunk_parts = url_parts(chunk_url)
            rhost, rpath = clean_host(route_parts.get("host")), route_parts.get("path") or "/"
            chost, cpath = clean_host(chunk_parts.get("host")), chunk_parts.get("path") or "/"
            cpath_key = chunk_parts.get("path_key") or normalize_path(cpath)
            if (not route_url.lower().startswith(("http://", "https://"))
                    or not chunk_url.lower().startswith(("http://", "https://"))
                    or not valid_host(rhost) or not valid_host(chost)
                    or not rpath.startswith("/") or not cpath.startswith("/")
                    or any(ch.isspace() for ch in route_url + chunk_url)
                    or not self.in_scope_host(rhost, rpath)):
                self.js_chunk_skipped += 1
                continue
            chunk_host_in_scope = self.in_scope_host(chost)
            if not chunk_host_in_scope:
                self.js_chunk_out_of_scope_hosts += 1
            rid, _ = self._ensure_route_location(
                rhost, None, rpath, "js.chunk_locations",
                confidence="high", confidence_basis="JS chunk route/page mapping",
                details={"route_url": route_url},
            )
            if not rid:
                self.js_chunk_skipped += 1
                continue
            cid = js_chunk_location_id(chost, cpath_key)
            chunk_name = cpath.rstrip("/").rsplit("/", 1)[-1] or "chunk"
            sha256 = str(row.get("chunk_sha256") or row.get("sha256") or "").strip()
            build_id = str(row.get("build_id") or "").strip()
            build_ids = _safe_json_list(row.get("build_ids"))
            if build_id and build_id not in build_ids:
                build_ids.append(build_id)
            provenance_pages = _safe_json_list(row.get("provenance_pages"))
            self.add_location(
                cid, "js_chunk", "js.chunk_locations",
                host=chost, operation="js_chunk", name=chunk_name,
                path=cpath, path_key=cpath_key,
                display_name=f"JS chunk {chost}{cpath}",
                confidence="high", confidence_basis="JS chunk inventory/provenance mapping",
                freshness=row.get("timestamp") or row.get("observed_at"),
                details={
                    "chunk_url": chunk_url,
                    "sha256": sha256 or None,
                    "chunk_id": row.get("chunk_id"),
                    "bytes": row.get("bytes"),
                    "closure_role": row.get("closure_role"),
                    "sink_sites": row.get("sink_sites"),
                    "source_sites": row.get("source_sites"),
                    "sink_families": row.get("sink_families") or [],
                    "source_families": row.get("source_families") or [],
                    "evidence_kind": row.get("evidence_kind"),
                    "source": row.get("source") or row.get("_source_path"),
                    "chunk_host_in_scope": chunk_host_in_scope,
                },
            )
            self.add_edge(
                "route", rid, "loads_js_chunk", "js_chunk", cid,
                confidence="high",
                evidence=[{
                    "source": "js.chunk_locations",
                    "line": row.get("_line"),
                    "file": row.get("_source_path"),
                    "evidence_kind": row.get("evidence_kind"),
                }],
            )
            chunk_meta = self.js_chunk_meta.setdefault(cid, {
                "sha256s": set(), "build_ids": set(), "chunk_ids": set(),
                "routes": set(), "provenance_pages": set(), "sources": set(),
            })
            if sha256:
                chunk_meta["sha256s"].add(sha256)
            chunk_meta["build_ids"].update(str(item) for item in build_ids if item)
            if row.get("chunk_id"):
                chunk_meta["chunk_ids"].add(str(row.get("chunk_id")))
            chunk_meta["routes"].add(f"{rhost}{normalize_path(rpath)}")
            chunk_meta["provenance_pages"].update(str(item) for item in provenance_pages if item)
            if row.get("source") or row.get("_source_path"):
                chunk_meta["sources"].add(str(row.get("source") or row.get("_source_path")))
            route_meta = self.js_chunk_route_meta.setdefault(rid, {"chunks": set(), "build_ids": set()})
            route_meta["chunks"].add(cid)
            route_meta["build_ids"].update(str(item) for item in build_ids if item)
        for cid, meta in self.js_chunk_meta.items():
            loc = self.locations.get(cid)
            if loc is None:
                continue
            loc["details"].setdefault("js.chunk_locations", {}).update({
                "sha256s": sorted(meta["sha256s"]),
                "build_ids": sorted(meta["build_ids"]),
                "chunk_ids": sorted(meta["chunk_ids"]),
                "routes": sorted(meta["routes"]),
                "provenance_pages": sorted(meta["provenance_pages"])[:50],
                "sources": sorted(meta["sources"]),
            })
        for rid, meta in self.js_chunk_route_meta.items():
            loc = self.locations.get(rid)
            if loc is None:
                continue
            loc["details"].setdefault("js.chunk_locations", {}).update({
                "chunk_count": len(meta["chunks"]),
                "build_ids": sorted(meta["build_ids"]),
            })

    def _load_live_surfaces(self, node_rows, control_rows):
        """Ingest live-map surface nodes and DOM controls as derived locations/fields/edges."""
        nodes, invalid_nodes = _latest_rows(node_rows, _SURFACE_NODE_ID_RE)
        self.surface_nodes_invalid += invalid_nodes
        controls, invalid_controls = _latest_rows(control_rows, _DOM_CONTROL_ID_RE)
        self.dom_controls_invalid += invalid_controls
        source_nodes = "app.surface_nodes"
        source_controls = "app.dom_controls"
        # A state adds its lazy chunks once per page load, so a later recapture may report none.
        introduced: dict[str, set] = {}
        for row in node_rows or []:
            if isinstance(row, dict):
                introduced.setdefault(str(row.get("id") or "").strip(), set()).update(
                    _safe_str_list(row.get("new_js_chunks"))
                )
        surface_info = {}

        for node_id, row in sorted(nodes.items()):
            raw_url = str(row.get("url") or "").strip()
            parts = url_parts(raw_url) if raw_url else {"host": None, "path": None, "path_key": None}
            url_valid = False
            if raw_url.lower().startswith(("http://", "https://")) and not any(ch.isspace() for ch in raw_url):
                url_valid = bool(
                    valid_host(parts.get("host"))
                    and str(parts.get("path") or "").startswith("/")
                )
            surface_kind = _safe_text(row.get("kind")) or "subsurface"
            url_host = clean_host(parts.get("host")) if url_valid else None
            stored_host = clean_host(row.get("host"))
            host = url_host if valid_host(url_host) else stored_host
            path_raw = _safe_text(row.get("path"))
            if not path_raw and url_valid:
                path_raw = parts.get("path")
            if not path_raw and raw_url.startswith("/") and not any(ch.isspace() for ch in raw_url):
                path_raw = raw_url.split("?", 1)[0].split("#", 1)[0]
            path_raw = str(path_raw or "/").strip()
            if not path_raw.startswith("/") or any(ch.isspace() for ch in path_raw):
                self.surface_nodes_invalid += 1
                continue
            if not valid_host(host):
                self.surface_nodes_invalid += 1
                continue
            if not self.in_scope_host(host, path_raw):
                self.surface_nodes_out_of_scope += 1
                continue
            path_key = normalize_path(_safe_text(row.get("path_key")) or path_raw)
            if not path_key.startswith("/") or any(ch.isspace() for ch in path_key):
                path_key = normalize_path(path_raw)
            default_state = "root" if surface_kind == "route-root" else "subsurface"
            state_key = (_safe_text(row.get("state_key")) or default_state).strip() or default_state
            method = _safe_text(row.get("method"))
            method = method.upper() if method else ("GET" if surface_kind == "route-root" else None)
            name = _safe_text(row.get("name")) or state_key
            observed_at = _safe_text(row.get("observed_at"))
            auth_state = _safe_text(row.get("auth_state"))
            parent_id = _safe_text(row.get("parent_id"))
            parent_id = parent_id.strip() if parent_id else None
            sloc = surface_location_id(node_id)
            details = {
                "schema": _safe_text(row.get("schema")),
                "type": _safe_text(row.get("type")),
                "surface_kind": surface_kind,
                "parent_id": parent_id,
                "state_key": state_key,
                "state_path": _safe_str_list(row.get("state_path")),
                "url": raw_url or None,
                "host": host,
                "path": path_raw,
                "path_key": path_key,
                "method": method,
                "route_id": _safe_text(row.get("route_id")),
                "route_identity": _safe_text(row.get("route_identity")),
                "trigger": _safe_str_list(row.get("trigger")),
                "auth_state": auth_state,
                "role": _safe_text(row.get("role")),
                "build": _safe_text(row.get("build")),
                "observed_at": observed_at,
                "observed_by": _safe_observed_by(row.get("observed_by")),
                "source_need_id": _safe_text(row.get("source_need_id")),
                "loaded_js_chunks": _safe_str_list(row.get("loaded_js_chunks")),
                "new_js_chunks": _safe_str_list(row.get("new_js_chunks")),
                "chunk_baseline": _safe_text(row.get("chunk_baseline")),
                "frame_gaps": _safe_jsonish(row.get("frame_gaps")) or [],
                "snapshot_path": _safe_text(row.get("snapshot_path")),
                "evidence": _safe_jsonish(row.get("evidence")) or [],
                "notes": _safe_text(row.get("notes")),
            }
            self.add_location(
                sloc,
                "surface",
                source_nodes,
                host=host,
                operation=state_key,
                name=name,
                method=method,
                path=path_raw,
                path_key=path_key,
                display_name=name,
                auth_state=auth_state,
                confidence="high",
                confidence_basis="live-map surface capture",
                freshness=observed_at,
                details=details,
            )
            surface_info[node_id] = {
                "location_id": sloc,
                "row": row,
                "host": host,
                "path": path_raw,
                "path_key": path_key,
                "auth_state": auth_state,
                "observed_at": observed_at,
                "url_valid": url_valid,
                "parts": parts if url_valid else {},
            }

        for node_id in sorted(surface_info):
            info = surface_info[node_id]
            row = info["row"]
            sloc = info["location_id"]
            evidence = [{
                "source": source_nodes,
                "line": row.get("_line"),
                "observed_at": info["observed_at"],
                "source_need_id": _safe_text(row.get("source_need_id")),
            }]
            if info["url_valid"]:
                parts = info["parts"]
                candidates = []
                if valid_host(parts.get("host")) and parts.get("path_key"):
                    candidates.append(route_location_id(parts["host"], None, parts["path_key"]))
                fallback = route_location_id(info["host"], None, info["path_key"])
                if fallback not in candidates:
                    candidates.append(fallback)
                rid = next((candidate for candidate in candidates if candidate in self.locations), None)
                if rid:
                    self.add_edge(
                        "route", rid, "has_surface", "surface", sloc,
                        confidence="high", evidence=evidence,
                    )
                else:
                    self.surface_nodes_without_route += 1
            else:
                self.surface_nodes_without_route += 1

            parent_id = _safe_text(row.get("parent_id"))
            parent_id = parent_id.strip() if parent_id else None
            if parent_id:
                parent = surface_info.get(parent_id)
                if parent and parent_id != node_id:
                    self.add_edge(
                        "surface", parent["location_id"], "parent_of", "surface", sloc,
                        confidence="high", evidence=evidence,
                    )
                else:
                    self.surface_nodes_missing_parent += 1

            seen_chunks = set()
            for chunk_url in _safe_str_list(row.get("loaded_js_chunks")):
                chunk_url = chunk_url.strip()
                if not chunk_url or chunk_url in seen_chunks:
                    continue
                seen_chunks.add(chunk_url)
                if not chunk_url.lower().startswith(("http://", "https://")) or any(ch.isspace() for ch in chunk_url):
                    self.surface_chunks_invalid += 1
                    continue
                cparts = url_parts(chunk_url)
                chost = clean_host(cparts.get("host"))
                cpath = str(cparts.get("path") or "/")
                if not valid_host(chost) or not cpath.startswith("/") or any(ch.isspace() for ch in cpath):
                    self.surface_chunks_invalid += 1
                    continue
                cpath_key = cparts.get("path_key") or normalize_path(cpath)
                cid = js_chunk_location_id(chost, cpath_key)
                if cid not in self.locations:
                    cname = cpath.rstrip("/").rsplit("/", 1)[-1] or "chunk"
                    self.add_location(
                        cid, "js_chunk", source_nodes,
                        host=chost, operation="js_chunk", name=cname,
                        path=cpath, path_key=cpath_key,
                        display_name=f"JS chunk {chost}{cpath}",
                        confidence="medium", confidence_basis="surface loaded JS chunk URL",
                        freshness=info["observed_at"],
                        details={
                            "chunk_url": chunk_url,
                            "chunk_host_in_scope": self.in_scope_host(chost),
                            "source": source_nodes,
                            "surface_node_id": node_id,
                        },
                    )
                relations = ["loads_js_chunk"]
                if chunk_url in introduced.get(node_id, ()):
                    relations.append("introduces_js_chunk")
                for relation in relations:
                    self.add_edge(
                        "surface", sloc, relation, "js_chunk", cid,
                        confidence="high",
                        evidence=[{
                            "source": source_nodes,
                            "line": row.get("_line"),
                            "chunk_url": chunk_url,
                            "surface_node_id": node_id,
                        }],
                    )

        for control_id in sorted(controls):
            row = controls[control_id]
            parent_id = _safe_text(row.get("surface_node_id"))
            parent_id = parent_id.strip() if parent_id else None
            parent = surface_info.get(parent_id) if parent_id else None
            if parent is None:
                self.dom_controls_orphaned += 1
                continue
            control_kind = _safe_text(row.get("kind")) or _safe_text(row.get("tag")) or "control"
            tag = _safe_text(row.get("tag"))
            input_type = _safe_text(row.get("input_type")) or _safe_text(row.get("type"))
            role = _safe_text(row.get("role"))
            name = _safe_text(row.get("name"))
            dom_id = _safe_text(row.get("dom_id"))
            data_testid = _safe_text(row.get("data_testid")) or _safe_text(row.get("data-testid"))
            label = _safe_text(row.get("label"))
            placeholder = _safe_text(row.get("placeholder"))
            selector = _safe_text(row.get("selector"))
            frame = _safe_text(row.get("frame")) or "top"
            shadow_path = _safe_str_list(row.get("shadow_path"))
            visible_raw = row.get("visible")
            visible = visible_raw if isinstance(visible_raw, bool) else None
            ordinal_raw = row.get("ordinal")
            ordinal = ordinal_raw if isinstance(ordinal_raw, int) and not isinstance(ordinal_raw, bool) else 0
            observed_at = _safe_text(row.get("observed_at"))
            constraints, constraints_map = _control_constraints(row)
            aria = _safe_aria(row)
            field_name = next(
                (value.strip() for value in (name, label, selector) if isinstance(value, str) and value.strip()),
                None,
            )
            if not field_name:
                field_name = f"{control_kind}:{ordinal}"
            dlid = dom_control_location_id(control_id)
            details = {
                "surface_node_id": parent_id,
                "control_kind": control_kind,
                "tag": tag,
                "input_type": input_type,
                "role": role,
                "name": name,
                "dom_id": dom_id,
                "data_testid": data_testid,
                "label": label,
                "placeholder": placeholder,
                "selector": selector,
                "frame": frame,
                "shadow_path": shadow_path,
                "visible": visible,
                "ordinal": ordinal,
                "aria": aria,
                "constraints": constraints_map,
                "observed_at": observed_at,
                "observed_by": _safe_observed_by(row.get("observed_by")),
                "source_need_id": _safe_text(row.get("source_need_id")),
            }
            self.add_location(
                dlid,
                "dom_control",
                source_controls,
                host=parent["host"],
                operation="dom_control",
                name=field_name,
                path=parent["path"],
                path_key=parent["path_key"],
                display_name=f"{control_kind} {field_name} @ {parent['host']}{parent['path']}",
                auth_state=parent["auth_state"],
                confidence="high",
                confidence_basis="live-map DOM control capture",
                freshness=observed_at,
                details=details,
            )
            self.add_field(
                dlid,
                field_name,
                "dom",
                source_controls,
                value_shape=input_type or tag or control_kind,
                attacker_controlled=int(control_takes_value(control_kind, input_type, role)),
                confidence="observed",
                lifecycle_class="dom",
                constraints=constraints,
                evidence=[{
                    "source": source_controls,
                    "line": row.get("_line"),
                    "control_id": control_id,
                    "observed_at": observed_at,
                }],
                details=details,
            )
            self.add_edge(
                "surface",
                parent["location_id"],
                "contains_control",
                "dom_control",
                dlid,
                confidence="high",
                evidence=[{
                    "source": source_controls,
                    "line": row.get("_line"),
                    "control_id": control_id,
                    "observed_at": observed_at,
                }],
            )

    def _load_coverage(self, data):
        if not isinstance(data, dict):
            return
        for row in data.get("surfaces") or []:
            sid = str(row.get("id") or "")
            if not sid:
                continue
            self.coverage_surfaces[sid] = {
                "surface_id": sid,
                "kind": row.get("kind"),
                "host": clean_host(row.get("host")),
                "surface_key": row.get("surface_key"),
                "input_key": row.get("input_key"),
                "consumer": row.get("consumer"),
                "source_ref": row.get("source_ref"),
                "run_id": row.get("run_id"),
                "fingerprint": row.get("fingerprint"),
                "first_seen": row.get("first_seen"),
                "last_seen": row.get("last_seen"),
            }
        for row in data.get("assessments") or []:
            sid = str(row.get("surface_id") or "")
            cname = str(row.get("class_name") or "")
            if not sid or not cname:
                continue
            self.coverage_assessments[(sid, cname)] = {
                "surface_id": sid,
                "class_name": cname,
                "status": row.get("status"),
                "pressure": row.get("pressure"),
                "reason": row.get("reason"),
                "boundary": row.get("boundary"),
                "evidence_json": row.get("evidence_json") or "[]",
                "reopen_when": row.get("reopen_when"),
                "agent": row.get("agent"),
                "assessment_run_id": row.get("assessment_run_id"),
                "updated_at": row.get("updated_at"),
            }

    def _finalize_gaps(self):
        for st in self.source_status:
            sid = st["source_id"]
            if sid.startswith(("fallback.", "scope.")):
                continue
            if not st.get("loaded"):
                self.add_gap(
                    "missing_or_unloaded_source",
                    st.get("error") or "source not loaded",
                    source_id=sid,
                    details={"path": st.get("path"), "parser": st.get("parser")},
                )
            elif st.get("error"):
                self.add_gap(
                    "malformed_source_lines",
                    st.get("error"),
                    source_id=sid,
                    details={"path": st.get("path")},
                )
        data = getattr(self, "data", {})
        if isinstance(data.get("apimap_param_inventory"), dict):
            pi = data["apimap_param_inventory"]
            self.add_gap(
                "flat_global_parameter_inventory",
                "param_inventory.json keys are stored in global_params without route scope; attributed fields are in fields table",
                source_id="apimap.param_inventory",
                details={k: len(v or []) for k, v in pi.items()},
            )
        if not self.auth_boundaries:
            self.add_gap("empty_auth_boundaries", "recon/maps/_app/auth-boundaries.jsonl is empty", source_id="app.auth_boundaries")
        if isinstance(data.get("url_index"), dict):
            nurls = len(data["url_index"].get("urls") or [])
            npobs = len(data["url_index"].get("parameter_observations") or [])
            if nurls and npobs < max(10, nurls // 1000):
                self.add_gap(
                    "sparse_parameter_observations",
                    "parameter_observations is sparse relative to URL rows; most fields come from url_index.param_keys or static inventories",
                    source_id="url_index",
                    details={"urls": nurls, "parameter_observations": npobs},
                )
        if isinstance(data.get("rpc_stream"), dict):
            methods = data["rpc_stream"].get("methods") or {}
            self.add_gap(
                "partial_stream_inventory",
                "stream RPC inventory is partial and does not cover every service",
                source_id="rpc.stream_inventory",
                details={"methods": len(methods)},
            )
        if self.url_skipped:
            self.add_gap(
                "url_rows_without_route_location",
                "invalid, whitespace, or static-asset URL rows remain in urls table but were not promoted to route locations",
                source_id="url_index",
                details={"skipped": self.url_skipped},
            )
        if self.scope_skipped:
            self.add_gap(
                "rows_out_of_scope",
                "source rows on hosts, ports or paths the saved scope does not allow were not promoted to locations",
                source_id="context.in_scope",
                details={"rows": sum(self.scope_skipped.values()), "hosts": len(self.scope_skipped),
                         "top_hosts": dict(self.scope_skipped.most_common(20)), "file": self.scope_file},
            )
        if self.dom_skipped:
            self.add_gap(
                "dom_inputs_skipped_low_signal",
                "unnamed checkbox/radio controls were not promoted to DOM locations",
                source_id="apimap.dom_inputs",
                details={"skipped": self.dom_skipped},
            )
        if self.dom_scope_skipped:
            self.add_gap(
                "dom_inputs_skipped_out_of_scope",
                "DOM inputs in out-of-scope frames were not promoted",
                source_id="apimap.dom_inputs", details={"skipped": self.dom_scope_skipped},
            )
        if self.unlinked_map_rows:
            self.add_gap(
                "map_rows_without_valid_url",
                "MapStore observation URLs that are free-form/malformed/out-of-scope remain observations without route locations",
                source_id="maps.map", details={"count": self.unlinked_map_rows},
            )
        if self.api_probe_skipped:
            self.add_gap(
                "api_surface_probe_rows_skipped",
                "404/unrouted/ANY/oracle or malformed rows from api_surface_mapping were treated as probes, not locations",
                source_id="api_surface_mapping", details={"skipped": self.api_probe_skipped},
            )
        if self.header_skipped_invalid:
            self.add_gap(
                "header_observations_invalid",
                "header observation rows without a valid HTTP(S) URL were skipped",
                source_id="headers.observations", details={"skipped": self.header_skipped_invalid},
            )
        if self.header_skipped_scope:
            self.add_gap(
                "header_observations_out_of_scope",
                "header observation rows on out-of-scope hosts were skipped",
                source_id="headers.observations", details={"skipped": self.header_skipped_scope},
            )
        if self.js_chunk_skipped:
            self.add_gap(
                "js_chunk_locations_skipped",
                "JS chunk mapping rows with invalid URLs or out-of-scope route hosts were skipped",
                source_id="js.chunk_locations", details={"skipped": self.js_chunk_skipped},
            )
        if self.js_chunk_out_of_scope_hosts:
            self.add_gap(
                "js_chunk_out_of_scope_chunk_hosts",
                "JS chunk mappings on out-of-scope static hosts are indexed as supporting route evidence; do not test those hosts",
                source_id="js.chunk_locations",
                details={"rows": self.js_chunk_out_of_scope_hosts},
            )
        if self.surface_nodes_invalid:
            self.add_gap(
                "surface_nodes_invalid",
                "surface node rows without a valid SN- id or usable host/path were skipped",
                source_id="app.surface_nodes", details={"skipped": self.surface_nodes_invalid},
            )
        if self.surface_nodes_out_of_scope:
            self.add_gap(
                "surface_nodes_out_of_scope",
                "surface node rows on out-of-scope hosts were not promoted",
                source_id="app.surface_nodes", details={"skipped": self.surface_nodes_out_of_scope},
            )
        if self.surface_nodes_missing_parent:
            self.add_gap(
                "surface_nodes_missing_parent",
                "surface node rows whose parent_id does not resolve to a captured surface were indexed without a parent edge",
                source_id="app.surface_nodes", details={"rows": self.surface_nodes_missing_parent},
            )
        if self.surface_nodes_without_route:
            self.add_gap(
                "surface_nodes_without_route",
                "surface node rows with no matching route location remain surface locations without a has_surface edge",
                source_id="app.surface_nodes", details={"rows": self.surface_nodes_without_route},
            )
        if self.surface_chunks_invalid:
            self.add_gap(
                "surface_chunks_invalid",
                "loaded_js_chunks URLs on surface rows that were not valid absolute URLs were skipped",
                source_id="app.surface_nodes", details={"skipped": self.surface_chunks_invalid},
            )
        if self.dom_controls_invalid:
            self.add_gap(
                "dom_controls_invalid",
                "DOM control rows without a valid DC- id were skipped",
                source_id="app.dom_controls", details={"skipped": self.dom_controls_invalid},
            )
        if self.dom_controls_orphaned:
            self.add_gap(
                "dom_controls_orphaned",
                "DOM control rows whose surface_node_id does not resolve to a captured surface were skipped",
                source_id="app.dom_controls", details={"skipped": self.dom_controls_orphaned},
            )
        if not self.locations:
            self.add_gap("empty_locations", "no locations were normalized from loaded sources", source_id=None)
        if not self.fields:
            self.add_gap("empty_fields", "no fields were normalized from loaded sources", source_id=None)

    def _finalize_records(self):
        # Convert internal mutable collections to serializable rows.
        loc_rows = []
        for loc in self.locations.values():
            write_capable, side_effect = _method_side_effect(loc.get("methods"))
            details = dict(loc.get("details") or {})
            if loc.get("methods"):
                details["_methods"] = sorted(loc["methods"])
            loc_rows.append({
                "location_id": loc["location_id"],
                "kind": loc["kind"],
                "host": loc.get("host"),
                "service": loc.get("service"),
                "operation": loc.get("operation"),
                "name": loc.get("name"),
                "method": ",".join(sorted(loc["methods"])) if loc.get("methods") else None,
                "path": loc.get("path"),
                "path_key": loc.get("path_key"),
                "display_name": loc.get("display_name"),
                "auth_state": loc.get("auth_state"),
                "write_capable": write_capable,
                "side_effect": side_effect,
                "confidence": loc.get("confidence"),
                "confidence_basis": loc.get("confidence_basis"),
                "freshness": loc.get("freshness"),
                "source_ids": jdump(sorted(loc.get("source_ids") or [])),
                "details_json": jdump(details),
            })
        loc_rows.sort(key=lambda r: r["location_id"])
        field_rows = []
        for f in self.fields.values():
            sources_set = set(f.get("sources") or [])
            if f.get("source"):
                sources_set.add(f.get("source"))
            field_rows.append({
                "field_id": f["field_id"],
                "location_id": f["location_id"],
                "name": f["name"],
                "location_kind": f["location_kind"],
                "value_shape": f.get("value_shape"),
                "attacker_controlled": f.get("attacker_controlled"),
                "source": f.get("source"),
                "sources_json": jdump(sorted(sources_set)),
                "confidence": f.get("confidence"),
                "lifecycle_class": f.get("lifecycle_class"),
                "render_relevant": f.get("render_relevant"),
                "constraints_json": jdump(f.get("constraints_json") or []),
                "hints_json": jdump(f.get("hints_json") or {}),
                "evidence_json": jdump(f.get("evidence_json") or []),
                "details_json": jdump(f.get("details_json") or {}),
            })
        field_rows.sort(key=lambda r: (r["location_id"], r["name"], r["location_kind"]))
        edge_rows = []
        for e in self.edges.values():
            edge_rows.append({**e, "evidence_json": jdump(e.get("evidence_json") or [])})
        edge_rows.sort(key=lambda r: r["edge_id"])
        obj_rows = []
        for o in self.objects.values():
            obj_rows.append({**o, "details_json": jdump(o.get("details_json") or {})})
        obj_rows.sort(key=lambda r: r["object_id"])
        flow_rows = []
        for f in self.flows.values():
            flow_rows.append({
                **{k: f.get(k) for k in ("flow_id", "name", "flow_type", "entry_url", "auth_state", "source", "observed_at", "notes")},
                "steps_json": jdump(f.get("steps_json") or []),
                "details_json": jdump(f.get("details_json") or {}),
            })
        flow_rows.sort(key=lambda r: r["flow_id"])
        behavior_rows = list(self.behaviors.values())
        behavior_rows.sort(key=lambda r: r["behavior_id"])
        observation_rows = list(self.observations)
        header_rows = sorted(self.header_observations.values(), key=lambda r: r["header_observation_id"])
        coverage_surface_rows = list(self.coverage_surfaces.values())
        coverage_assessment_rows = list(self.coverage_assessments.values())
        auth_rows = []
        for a in self.auth_boundaries.values():
            auth_rows.append({**a, "details_json": jdump(a.get("details_json") or {})})
        auth_rows.sort(key=lambda r: r["auth_boundary_id"])
        gap_rows = []
        for g in self.gaps.values():
            gap_rows.append({**g, "details_json": jdump(g.get("details_json") or {})})
        gap_rows.sort(key=lambda r: r["gap_id"])
        for idx, obs in enumerate(observation_rows, 1):
            obs["observation_id"] = idx
        hypothesis_rows = []
        for h in self.hypotheses.values():
            hypothesis_rows.append(h)
        hypothesis_rows.sort(key=lambda r: r["hypothesis_id"])
        global_param_rows = sorted(self.global_params.values(), key=lambda r: (r["kind"], r["param"]))
        url_obs_rows = sorted(self.url_observations, key=lambda r: (r.get("url_observation_id") or 0))
        url_test_rows = sorted(self.url_test_runs, key=lambda r: (r.get("url_test_run_id") or 0))
        next_test_id = max([int(r.get("url_test_run_id") or 0) for r in url_test_rows] or [0]) + 1
        for r in url_test_rows:
            if r.get("url_test_run_id") is None:
                r["url_test_run_id"] = next_test_id
                next_test_id += 1
        return {
            "locations": loc_rows,
            "fields": field_rows,
            "urls": self.urls,
            "objects": obj_rows,
            "flows": flow_rows,
            "edges": edge_rows,
            "behaviors": behavior_rows,
            "header_observations": header_rows,
            "observations": observation_rows,
            "coverage_surfaces": coverage_surface_rows,
            "coverage_assessments": coverage_assessment_rows,
            "auth_boundaries": auth_rows,
            "hypotheses": hypothesis_rows,
            "global_params": global_param_rows,
            "url_observations": url_obs_rows,
            "url_test_runs": url_test_rows,
            "gaps": gap_rows,
        }

    def _write_sqlite(self, path: Path, rows: dict, generated_at: str):
        if path.exists():
            path.unlink()
        con = schema.connect(path)
        try:
            schema.init_db(con)
            cur = con.cursor()
            # meta
            meta = {
                "schema_version": SCHEMA_VERSION,
                "generated_at": generated_at,
                "program": self.program,
                "root": str(self.root),
            }
            for k, v in meta.items():
                cur.execute("insert into meta(key, value) values (?, ?)", (k, str(v)))
            # sources
            for s in self.source_status:
                cur.execute(
                    """insert into sources(source_id, path, parser, exists_flag, loaded, records, bytes, mtime, error, note)
                       values (?,?,?,?,?,?,?,?,?,?)""",
                    (s["source_id"], s["path"], s.get("parser"), s.get("exists_flag", 0), s.get("loaded", 0),
                     s.get("records"), s.get("bytes"), s.get("mtime"), s.get("error"), s.get("note")),
                )
            def insert_rows(table, rows_list, columns):
                if not rows_list:
                    return
                q = f"insert into {table}({','.join(columns)}) values ({','.join('?'*len(columns))})"
                cur.executemany(q, [tuple(r.get(c) for c in columns) for r in rows_list])
            insert_rows("locations", rows["locations"], [
                "location_id", "kind", "host", "service", "operation", "name", "method", "path", "path_key",
                "display_name", "auth_state", "write_capable", "side_effect", "confidence", "confidence_basis",
                "freshness", "source_ids", "details_json",
            ])
            insert_rows("fields", rows["fields"], [
                "field_id", "location_id", "name", "location_kind", "value_shape", "attacker_controlled",
                "source", "sources_json", "confidence", "lifecycle_class", "render_relevant", "constraints_json",
                "hints_json", "evidence_json", "details_json",
            ])
            insert_rows("urls", rows["urls"], [
                "url_id", "canonical_url", "host", "path", "path_key", "param_keys_json", "source",
                "first_seen", "last_seen", "location_id", "observation_count", "test_run_count",
            ])
            insert_rows("objects", rows["objects"], [
                "object_id", "object_type", "display_name", "owner", "visibility", "source_url", "source",
                "observed_at", "details_json",
            ])
            insert_rows("flows", rows["flows"], [
                "flow_id", "name", "flow_type", "entry_url", "auth_state", "source", "observed_at", "notes",
                "steps_json", "details_json",
            ])
            insert_rows("edges", rows["edges"], [
                "edge_id", "src_kind", "src_id", "relation", "dst_kind", "dst_id", "confidence", "evidence_json",
            ])
            insert_rows("behaviors", rows["behaviors"], [
                "behavior_id", "name", "kinds_json", "summary", "urls_json", "tags_json", "anchors_json",
                "path", "timestamp", "agent", "run_id", "raw_control",
            ])
            insert_rows("header_observations", rows["header_observations"], [
                "header_observation_id", "url", "host", "path", "path_key", "location_id", "method",
                "status", "observed_at", "source", "evidence_path", "challenge", "raw_csp",
                "raw_csp_report_only", "csp_verdict", "csp_class", "csp_posture_json", "note",
            ])
            insert_rows("observations", rows["observations"], [
                "observation_id", "url", "host", "path_key", "surface", "scope", "title", "status", "tags_json",
                "evidence_path", "timestamp", "run_id", "agent", "location_id",
            ])
            insert_rows("coverage_surfaces", rows["coverage_surfaces"], [
                "surface_id", "kind", "host", "surface_key", "input_key", "consumer", "source_ref", "run_id",
                "fingerprint", "first_seen", "last_seen",
            ])
            insert_rows("coverage_assessments", rows["coverage_assessments"], [
                "surface_id", "class_name", "status", "pressure", "reason", "boundary", "evidence_json",
                "reopen_when", "agent", "assessment_run_id", "updated_at",
            ])
            insert_rows("auth_boundaries", rows["auth_boundaries"], [
                "auth_boundary_id", "auth_state", "name", "description", "details_json",
            ])
            insert_rows("hypotheses", rows["hypotheses"], [
                "hypothesis_id", "name", "status", "confidence", "lane", "summary",
                "source_route_ids_json", "source_object_ids_json", "details_json",
            ])
            insert_rows("global_params", rows["global_params"], ["param", "kind", "source"])
            insert_rows("url_observations", rows["url_observations"], [
                "url_observation_id", "url_id", "location_id", "lane", "status", "param_key",
                "param_location", "evidence_path", "notes", "created_at",
            ])
            insert_rows("url_test_runs", rows["url_test_runs"], [
                "url_test_run_id", "url_id", "location_id", "lane", "skill", "test_family", "technique",
                "status", "depth", "run_id", "param_key", "param_location", "response_summary", "notes",
                "completed_at",
            ])
            insert_rows("gaps", rows["gaps"], ["gap_id", "source_id", "kind", "reason", "details_json"])
            con.commit()
        finally:
            con.close()

    def _write_exports(self, out_dir: Path, rows: dict):
        for name in ("locations", "fields", "urls", "objects", "flows", "edges", "behaviors",
                     "header_observations", "observations", "coverage_surfaces", "coverage_assessments",
                     "auth_boundaries", "hypotheses", "global_params", "url_observations", "url_test_runs",
                     "gaps"):
            p = out_dir / f"{name}.jsonl"
            with p.open("w", encoding="utf-8") as fh:
                for row in rows.get(name) or []:
                    fh.write(jdump(row) + "\n")

    def _write_brief(self, out_dir: Path, rows: dict, generated_at: str):
        counts = {k: len(v) for k, v in rows.items()}
        loaded = [s for s in self.source_status if s.get("loaded")]
        missing = [s for s in self.source_status if not s.get("loaded") and not str(s.get("source_id", "")).startswith(("fallback.", "scope."))]
        hints = Counter()
        for f in rows["fields"]:
            h = schema.jload(f.get("hints_json"), {})
            for key in ("html_or_text_like", "url_like", "id_like", "file_like", "dom_input", "auth_or_permission_like"):
                if h.get(key):
                    hints[key] += 1
        by_kind = Counter(r.get("kind") for r in rows["locations"])
        top = Counter(r.get("location_id") for r in rows["fields"])
        loc_by_id = {r["location_id"]: r for r in rows["locations"]}
        lines = [
            "# Surface Index Brief",
            "",
            f"Generated: `{generated_at}`",
            f"Program: `{self.program}`",
            f"Schema: `{SCHEMA_VERSION}`",
            f"Root: `{self.root}`",
            "",
            "## Counts",
            "",
            "| table | rows |",
            "|---|---:|",
        ]
        for k in ("locations", "fields", "urls", "objects", "flows", "edges", "behaviors",
                  "header_observations", "observations", "coverage_surfaces", "coverage_assessments",
                  "auth_boundaries", "hypotheses", "global_params", "url_observations", "url_test_runs",
                  "gaps"):
            lines.append(f"| {k} | {counts.get(k, 0)} |")
        csp_classes = Counter(r.get("csp_class") or "unknown" for r in rows.get("header_observations") or [])
        if csp_classes:
            lines += ["", "## CSP classes", "", "| class | observations |", "|---|---:|"]
            for k, v in csp_classes.most_common():
                lines.append(f"| {k} | {v} |")
        lines += ["", "## View candidate counts (heuristic)", "", "| view | locations |", "|---|---:|"]
        try:
            from . import query as _q
            idx_path = out_dir / "surface_index.sqlite"
            for view in ("general", "xss", "idor", "ssrf", "csrf", "redirect", "injection"):
                try:
                    n = _q.query_locations(idx_path, view=view, limit=0)["total_candidates"]
                except Exception:
                    n = None
                lines.append(f"| {view} | {n if n is not None else 'n/a'} |")
        except Exception:
            pass
        lines += ["", "## Locations by kind", "", "| kind | count |", "|---|---:|"]
        for k, v in by_kind.most_common():
            lines.append(f"| {k} | {v} |")
        lines += ["", "## Field hint counts (heuristic only)", "", "| hint | fields |", "|---|---:|"]
        for k, v in hints.most_common():
            lines.append(f"| {k} | {v} |")
        lines += ["", "## Top locations by field count", "", "| location | kind | fields |", "|---|---|---:|"]
        for lid, n in top.most_common(20):
            loc = loc_by_id.get(lid, {})
            lines.append(f"| `{lid}` | {loc.get('kind', '')} | {n} |")
        lines += ["", "## Sources", "", f"- loaded: {len(loaded)} / {len(self.source_status)} (including fallbacks)",
                  f"- missing/unloaded primary: {len(missing)}"]
        if missing:
            lines += ["", "| source | path | error |", "|---|---|---|"]
            for s in missing[:30]:
                lines.append(f"| {s['source_id']} | `{s['path']}` | {s.get('error') or ''} |")
        lines += ["", "### Source freshness", "", "| source | loaded | mtime |", "|---|---|---|"]
        for s in self.source_status:
            lines.append(f"| {s['source_id']} | {s.get('loaded', 0)} | {s.get('mtime') or ''} |")
        lines += ["", "## Gaps", ""]
        for g in rows["gaps"][:40]:
            lines.append(f"- `{g['kind']}` ({g.get('source_id') or 'global'}): {g.get('reason')}")
        lines += ["", "## Notes", "", "- This is a derived, offline, read-only query view; it is not proof of vulnerability.",
                  "- Views and field hints are candidate-discovery heuristics. Verify behavior live.",
                  "- Raw evidence remains in canonical stores; `source_ids` and JSON details point back to them.", ""]
        (out_dir / "SURFACE-BRIEF.md").write_text("\n".join(lines), encoding="utf-8")

    def write(self, out_dir: Path, export_jsonl: bool = True, update_latest: bool = True):
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        generated_at = utc_now()
        rows = self._finalize_records()
        self._write_sqlite(out_dir / "surface_index.sqlite", rows, generated_at)
        if export_jsonl:
            self._write_exports(out_dir, rows)
        self._write_brief(out_dir, rows, generated_at)
        counts = {k: len(v) for k, v in rows.items()}
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": generated_at,
            "program": self.program,
            "root": str(self.root),
            "out_dir": str(out_dir.resolve()),
            "source_count": len(self.source_status),
            "sources_loaded": sum(1 for s in self.source_status if s.get("loaded")),
            "counts": counts,
            "sources": self.source_status,
            "warnings": [
                "Derived offline view; no live network/browser verification.",
                "Field hints and views are heuristic candidate discovery, not proof.",
                "Canonical stores remain authoritative; this index can be rebuilt.",
            ],
        }
        (out_dir / "manifest.json").write_text(jdump(manifest), encoding="utf-8")
        (out_dir / "sources.json").write_text(jdump(self.source_status), encoding="utf-8")
        latest_path = None
        if update_latest:
            latest = self.root / "recon/surface_index/LATEST"
            latest.parent.mkdir(parents=True, exist_ok=True)
            try:
                rel = str(out_dir.resolve().relative_to(self.root))
            except ValueError:
                rel = str(out_dir.resolve())
            tmp = latest.with_name(latest.name + ".tmp")
            tmp.write_text(rel + "\n", encoding="utf-8")
            tmp.replace(latest)
            latest_path = str(latest)
        return {
            "out_dir": str(out_dir.resolve()),
            "sqlite": str((out_dir / "surface_index.sqlite").resolve()),
            "manifest": str((out_dir / "manifest.json").resolve()),
            "latest": latest_path,
            "counts": counts,
            "sources_loaded": manifest["sources_loaded"],
            "source_count": manifest["source_count"],
        }


def build_index(root=".", out_dir=None, program=None, export_jsonl=True, update_latest=True):
    root_path = Path(root).resolve()
    if out_dir is None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_path = root_path / "recon/surface_index" / ts
        n = 2
        while out_path.exists():
            out_path = root_path / "recon/surface_index" / f"{ts}-{n}"
            n += 1
    else:
        out_path = Path(out_dir)
        if not out_path.is_absolute():
            out_path = (root_path / out_path).resolve()
    builder = SurfaceBuilder(root_path, program=program)
    builder.load()
    return builder.write(out_path, export_jsonl=export_jsonl, update_latest=update_latest)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Build the derived Surface Index")
    ap.add_argument("--root", default=".")
    ap.add_argument("--out")
    ap.add_argument("--program")
    ap.add_argument("--no-export", action="store_true")
    ap.add_argument("--no-latest", action="store_true")
    args = ap.parse_args()
    res = build_index(args.root, args.out, args.program, not args.no_export, not args.no_latest)
    print(json.dumps(res, indent=2))
