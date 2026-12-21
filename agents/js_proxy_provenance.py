#!/usr/bin/env python3
"""Extract offline JS chunk -> page/route provenance from mitmproxy flow files.

Streams local ``*.mitm`` files with ``mitmproxy.io.FlowReader`` (read-only, no
network) and emits a ``route-chunk-candidates``-compatible TSV consumed by
``agents/js_chunk_locations.py build --route-chunks``.

Evidence kinds, highest confidence first:
- ``proxy_html_script``: ``<script src>`` parsed from GET 200 text/html
  documents (bounded by ``--max-html-bytes``), resolved against the document
  URL.
- ``proxy_referer``: a full-page ``Referer`` on a JS/script request.
- ``proxy_sequence``: an origin-only or missing ``Referer`` attributed to the
  most recent preceding document navigation for that origin in the same flow
  file, preferring the same ``client_conn`` id within ``--sequence-window``.

Output carries only path-only page/chunk URLs (URL userinfo, query parameters,
and fragments are stripped), evidence metadata, SHA-256/byte counts, and flow
file names; cookies, tokens, raw headers, and bodies are never emitted.
Cloudflare challenge documents (``__cf_chl`` query or ``/cdn-cgi/`` path) and
``/cdn-cgi/`` scripts are skipped and counted as noise.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterable
from urllib.parse import urljoin, urlsplit, urlunsplit

from mitmproxy import http
from mitmproxy.io import FlowReader

TSV_COLUMNS = (
    "page_key",
    "route",
    "evidence_kind",
    "build_id",
    "runtime_file",
    "chunk_id",
    "closure_role",
    "chunk_url",
    "sha256",
    "bytes",
    "sink_sites",
    "source_sites",
    "sink_families",
    "source_families",
    "metadata_present",
    "narrowed_from",
)

PROXY_EVIDENCE_PRIORITY = {
    "proxy_html_script": 3,
    "proxy_referer": 2,
    "proxy_sequence": 1,
}

DEFAULT_MAX_CHUNK_URL = 2048
DEFAULT_MAX_HTML_BYTES = 2 * 1024 * 1024
DEFAULT_SEQUENCE_WINDOW = 300.0
DEFAULT_WORKERS = 2
MAX_WORKERS = 8


@dataclass(frozen=True)
class ExtractOptions:
    page_host_suffixes: tuple[str, ...] = ()
    chunk_host_suffixes: tuple[str, ...] = ()
    sequence_window: float = DEFAULT_SEQUENCE_WINDOW
    max_chunk_url: int = DEFAULT_MAX_CHUNK_URL
    max_html_bytes: int = DEFAULT_MAX_HTML_BYTES


def _clean(value) -> str:
    return str(value).strip() if value is not None else ""


def _normalize_suffixes(values: Iterable[str] | str | None) -> tuple[str, ...]:
    if isinstance(values, str):
        values = [values]
    normalized: list[str] = []
    for value in values or ():
        suffix = _clean(value).lower().strip(".")
        if suffix and suffix not in normalized:
            normalized.append(suffix)
    return tuple(normalized)


def _host_matches(host: str | None, suffixes: tuple[str, ...]) -> bool:
    if not suffixes:
        return True
    value = (host or "").strip().lower().rstrip(".")
    if not value:
        return False
    return any(value == suffix or value.endswith("." + suffix) for suffix in suffixes)


def _parse_http_url(url: str):
    try:
        parts = urlsplit(url)
    except (TypeError, ValueError):
        return None
    if parts.scheme.lower() not in ("http", "https"):
        return None
    try:
        host = parts.hostname
    except ValueError:
        return None
    if not host:
        return None
    return parts


def _host_of_parts(parts) -> str:
    try:
        return (parts.hostname or "").lower() if parts is not None else ""
    except ValueError:
        return ""


def _host_of_url(url: str) -> str:
    parts = _parse_http_url(url)
    return _host_of_parts(parts)


def _strip_userinfo(netloc: str) -> str:
    return netloc.rsplit("@", 1)[1] if "@" in netloc else netloc


def _sanitize_page_url(url: str) -> str:
    """Return scheme/host/path only: drop userinfo, query, and fragment."""
    try:
        parts = urlsplit(url)
    except (TypeError, ValueError):
        return ""
    netloc = _strip_userinfo(parts.netloc)
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _is_cdn_cgi_url(url: str) -> bool:
    try:
        path = urlsplit(url).path or ""
    except (TypeError, ValueError):
        return False
    return "/cdn-cgi/" in path.lower()


def _is_cf_challenge_url(parts) -> bool:
    if parts is None:
        return False
    query = (parts.query or "").lower()
    path = (parts.path or "").lower()
    return "__cf_chl" in query or "/cdn-cgi/" in path


def _canonical_chunk_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except (TypeError, ValueError):
        return ""
    netloc = _strip_userinfo(parts.netloc)
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _origin(url: str) -> str:
    try:
        parts = urlsplit(url)
    except (TypeError, ValueError):
        return ""
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return ""
    try:
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _is_full_page_url(parts) -> bool:
    path = parts.path or ""
    return path not in ("", "/") or bool(parts.query)


def _content_type(response) -> str:
    value = response.headers.get("content-type", "") if response is not None else ""
    return _clean(value).split(";", 1)[0].strip().lower()


def _request_timestamp(request) -> float | None:
    value = getattr(request, "timestamp_start", None)
    if isinstance(value, (int, float)) and value > 0:
        return float(value)
    return None


def _client_id(flow) -> str | None:
    client = getattr(flow, "client_conn", None)
    value = getattr(client, "id", None)
    return str(value) if value else None


def _safe_error(exc: BaseException) -> str:
    text = " ".join(f"{type(exc).__name__}: {exc}".split())
    return text[:300]


def _detail(flow_name: str, evidence_kind: str,
            extras: Iterable[tuple[str, str]] | None = None) -> str:
    def clean(value) -> str:
        return " ".join(str(value).replace(";", ",").split())

    parts = [f"flow={clean(flow_name)}", f"evidence={evidence_kind}"]
    for key, value in extras or ():
        parts.append(f"{key}={clean(value)}")
    return ";".join(parts)


class _ScriptSrcParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.srcs: list[str] = []
        self.base_href: str | None = None
        self.base_seen = False

    def handle_starttag(self, tag, attrs) -> None:
        tag_name = tag.lower()
        if tag_name == "base":
            if not self.base_seen:
                for name, value in attrs:
                    if name.lower() == "href":
                        # The first <base href> wins even when empty; empty
                        # freezes the document URL as the base.
                        self.base_seen = True
                        self.base_href = _clean(value) if value is not None else ""
                        break
            return
        if tag_name != "script":
            return
        for name, value in attrs:
            if name.lower() == "src" and value is not None:
                self.srcs.append(value)
                break

    def handle_startendtag(self, tag, attrs) -> None:
        self.handle_starttag(tag, attrs)


def _parse_html_script_srcs(content: bytes, max_bytes: int) -> tuple[list[str], str | None, bool]:
    if not content:
        return [], None, False
    truncated = len(content) > max_bytes
    bounded = content[:max_bytes] if truncated else content
    if not bounded:
        return [], None, truncated
    parser = _ScriptSrcParser()
    try:
        parser.feed(bounded.decode("utf-8", errors="replace"))
        parser.close()
    except Exception:
        # HTMLParser is tolerant; keep any srcs parsed before an unexpected error.
        pass
    return parser.srcs, parser.base_href, truncated


def _merge_candidate(records: dict[tuple[str, str], dict], key: tuple[str, str],
                     candidate: dict) -> None:
    prior = records.get(key)
    if prior is None:
        records[key] = {**candidate}
        return
    new_priority = int(candidate.get("priority", 0))
    old_priority = int(prior.get("priority", 0))
    new_sha = candidate.get("sha256") or ""
    old_sha = prior.get("sha256") or ""
    # Measured 200-response hashes always beat known-chunks fallbacks, even
    # when the fallback row has higher evidence priority (e.g. HTML script).
    new_measured = candidate.get("sha_source") == "measured" and bool(new_sha)
    old_measured = prior.get("sha_source") == "measured" and bool(old_sha)

    if new_priority > old_priority:
        merged = {**candidate}
    else:
        merged = {**prior}

    if new_measured and not old_measured:
        sha_winner = candidate
    elif old_measured and not new_measured:
        sha_winner = prior
    elif new_measured and old_measured:
        sha_winner = candidate if new_priority > old_priority else prior
    elif new_priority > old_priority:
        sha_winner = candidate if new_sha else (prior if old_sha else candidate)
    else:
        sha_winner = prior if old_sha else (candidate if new_sha else prior)

    merged["sha256"] = sha_winner.get("sha256") or ""
    merged["sha_source"] = sha_winner.get("sha_source") or ""
    if sha_winner.get("bytes") is not None:
        merged["bytes"] = sha_winner.get("bytes")
    elif merged.get("bytes") is None:
        fallback_bytes = (
            prior.get("bytes") if sha_winner is candidate else candidate.get("bytes")
        )
        if fallback_bytes is not None:
            merged["bytes"] = fallback_bytes
    records[key] = merged


class _FileExtractor:
    def __init__(self, flow_name: str, options: ExtractOptions,
                 known_chunks: dict[str, str]) -> None:
        self.flow_name = flow_name
        self.options = options
        self.known_chunks = known_chunks
        self.counts: Counter = Counter()
        self.candidates: dict[tuple[str, str], dict] = {}
        self.docs_by_origin: dict[str, dict] = {}
        self.docs_by_origin_conn: dict[tuple[str, str], dict] = {}

    def process(self, flow) -> None:
        if not isinstance(flow, http.HTTPFlow):
            return
        self.counts["http_flows"] += 1
        request = flow.request
        response = flow.response
        if request is None or response is None:
            return
        # Script handling runs before document registration so a flow never
        # attributes a sequence match to itself.
        self._handle_script(flow, request, response)
        self._handle_document(flow, request, response)

    def _is_script_request(self, request, request_url: str) -> bool:
        dest = _clean(request.headers.get("sec-fetch-dest", "")).lower()
        if dest.split(",", 1)[0].strip() == "script":
            return True
        try:
            path = urlsplit(request_url).path or ""
        except (TypeError, ValueError):
            return False
        return path.lower().endswith((".js", ".mjs", ".cjs"))

    def _handle_script(self, flow, request, response) -> None:
        status = response.status_code
        if not (200 <= status < 300 or status == 304):
            return
        request_url = request.url or ""
        if _parse_http_url(request_url) is None:
            return
        if not self._is_script_request(request, request_url):
            return
        chunk_url = _canonical_chunk_url(request_url)
        if not chunk_url:
            return
        if _is_cdn_cgi_url(chunk_url):
            self.counts["cdn_cgi_scripts"] += 1
            return
        if len(chunk_url) > self.options.max_chunk_url:
            self.counts["chunk_url_too_long"] += 1
            return
        chunk_host = _host_of_url(chunk_url)
        if not _host_matches(chunk_host, self.options.chunk_host_suffixes):
            self.counts["chunk_host_filtered"] += 1
            return
        self.counts["script_requests"] += 1

        sha256 = ""
        sha_source = ""
        bytes_len: int | None = None
        # Only a complete 200 response body is safe to hash; 204/206/304 may be
        # empty or partial and would otherwise produce bogus SHA-256/byte counts.
        if status == 200:
            try:
                content = response.content
            except Exception:
                content = None
            if content is not None:
                sha256 = hashlib.sha256(content).hexdigest()
                sha_source = "measured"
                bytes_len = len(content)
                self.counts["script_sha_from_response"] += 1
        if not sha256:
            known_sha = self.known_chunks.get(chunk_url)
            if known_sha:
                sha256 = known_sha
                sha_source = "known"
                self.counts["known_chunk_sha_fallbacks"] += 1

        referer_raw = _clean(request.headers.get("referer", ""))
        if referer_raw:
            referer_parts = _parse_http_url(referer_raw)
            if referer_parts is None:
                return
            if _is_cf_challenge_url(referer_parts):
                self.counts["cf_challenge_references"] += 1
                return
            if _is_full_page_url(referer_parts):
                if not _host_matches(_host_of_parts(referer_parts),
                                     self.options.page_host_suffixes):
                    self.counts["page_host_filtered"] += 1
                    return
                page_url = _sanitize_page_url(referer_raw)
                if not page_url:
                    return
                detail = _detail(self.flow_name, "proxy_referer", (("referer", "full"),))
                self._add(
                    page_url, chunk_url, "proxy_referer", sha256, bytes_len,
                    detail, sha_source,
                )
                return
            target_origin = _origin(referer_raw)
            if not target_origin:
                return
            referer_mode = "origin_only"
        else:
            target_origin = _origin(request_url)
            if not target_origin:
                return
            referer_mode = "missing"

        self._sequence_fallback(
            flow, request, target_origin, referer_mode, chunk_url,
            sha256, bytes_len, sha_source,
        )

    def _within_window(self, age: float | None) -> bool:
        if age is None:
            # Timestamps absent in a synthetic/partial flow: file order is the
            # only ordering available, so windowing cannot exclude it.
            return True
        return 0.0 <= age <= self.options.sequence_window

    @staticmethod
    def _age(script_ts: float | None, document_ts: float | None) -> float | None:
        if script_ts is None or document_ts is None:
            return None
        return script_ts - document_ts

    def _sequence_fallback(self, flow, request, target_origin: str, referer_mode: str,
                           chunk_url: str, sha256: str, bytes_len: int | None,
                           sha_source: str = "") -> None:
        conn_id = _client_id(flow)
        script_ts = _request_timestamp(request)
        chosen = None
        client_match = False
        if conn_id:
            same = self.docs_by_origin_conn.get((target_origin, conn_id))
            if same is not None:
                age = self._age(script_ts, same.get("timestamp"))
                if self._within_window(age):
                    chosen = same
                    client_match = True
        if chosen is None:
            latest = self.docs_by_origin.get(target_origin)
            if latest is not None:
                age = self._age(script_ts, latest.get("timestamp"))
                if self._within_window(age):
                    chosen = latest
                    client_match = bool(conn_id and latest.get("client_id") == conn_id)
        if chosen is None:
            self.counts["sequence_no_document"] += 1
            return
        age = self._age(script_ts, chosen.get("timestamp"))
        age_text = f"{age:.3f}" if age is not None else "unknown"
        detail = _detail(self.flow_name, "proxy_sequence", (
            ("referer", referer_mode),
            ("age_s", age_text),
            ("client_match", "yes" if client_match else "no"),
        ))
        self._add(
            chosen["page_url"], chunk_url, "proxy_sequence", sha256, bytes_len,
            detail, sha_source,
        )
        self.counts["sequence_matches"] += 1

    def _handle_document(self, flow, request, response) -> None:
        if (request.method or "").upper() != "GET":
            return
        if response.status_code != 200:
            return
        if _content_type(response) != "text/html":
            return
        request_url = request.url or ""
        parts = _parse_http_url(request_url)
        if parts is None:
            return
        if _is_cf_challenge_url(parts):
            self.counts["cf_challenge_documents"] += 1
            return
        page_url = _sanitize_page_url(request_url)
        if not page_url:
            return
        page_host = _host_of_parts(parts)
        if not _host_matches(page_host, self.options.page_host_suffixes):
            self.counts["page_host_filtered"] += 1
            return

        self.counts["html_documents"] += 1
        try:
            content = response.content
        except Exception:
            content = None
        if content:
            srcs, base_href, truncated = _parse_html_script_srcs(
                content, self.options.max_html_bytes,
            )
            if truncated:
                self.counts["html_truncated"] += 1
            self.counts["html_scripts_found"] += len(srcs)
            script_base = page_url
            if base_href:
                try:
                    resolved_base = urljoin(page_url, base_href)
                except (TypeError, ValueError):
                    resolved_base = page_url
                    self.counts["invalid_base_href"] += 1
                if _parse_http_url(resolved_base) is not None:
                    script_base = resolved_base
            for raw_src in srcs:
                src = _clean(raw_src)
                if not src:
                    continue
                try:
                    joined = urljoin(script_base, src)
                except (TypeError, ValueError):
                    self.counts["invalid_script_src"] += 1
                    continue
                joined_parts = _parse_http_url(joined)
                if joined_parts is None:
                    self.counts["non_http_script_src"] += 1
                    continue
                chunk_url = _canonical_chunk_url(joined)
                if not chunk_url:
                    continue
                if _is_cdn_cgi_url(chunk_url):
                    self.counts["cdn_cgi_scripts"] += 1
                    continue
                if len(chunk_url) > self.options.max_chunk_url:
                    self.counts["chunk_url_too_long"] += 1
                    continue
                chunk_host = _host_of_parts(joined_parts)
                if not _host_matches(chunk_host, self.options.chunk_host_suffixes):
                    self.counts["chunk_host_filtered"] += 1
                    continue
                known_sha = self.known_chunks.get(chunk_url, "")
                if known_sha:
                    self.counts["known_chunk_sha_fallbacks"] += 1
                detail = _detail(self.flow_name, "proxy_html_script")
                self._add(
                    page_url, chunk_url, "proxy_html_script", known_sha, None,
                    detail, "known" if known_sha else "",
                )
        elif content == b"":
            self.counts["html_empty_body"] += 1

        origin = _origin(page_url)
        if not origin:
            return
        document = {
            "page_url": page_url,
            "origin": origin,
            "client_id": _client_id(flow),
            "timestamp": _request_timestamp(request),
        }
        self.docs_by_origin[origin] = document
        if document["client_id"]:
            self.docs_by_origin_conn[(origin, document["client_id"])] = document

    def _add(self, page_url: str, chunk_url: str, evidence_kind: str,
             sha256: str, bytes_len: int | None, detail: str,
             sha_source: str = "") -> None:
        candidate = {
            "page_url": page_url,
            "chunk_url": chunk_url,
            "evidence_kind": evidence_kind,
            "priority": PROXY_EVIDENCE_PRIORITY[evidence_kind],
            "sha256": sha256 or "",
            "sha_source": sha_source if sha256 else "",
            "bytes": bytes_len,
            "narrowed_from": detail,
        }
        _merge_candidate(self.candidates, (page_url, chunk_url), candidate)


def discover_flow_files(flow_inputs: Iterable[str | Path] | str | Path) -> list[Path]:
    if isinstance(flow_inputs, (str, os.PathLike)):
        flow_inputs = [flow_inputs]
    found: list[Path] = []
    seen: set[str] = set()
    for raw in flow_inputs or ():
        path = Path(raw).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"flow input not found: {raw}")
        if path.is_dir():
            candidates = sorted(
                (child for child in path.rglob("*.mitm") if child.is_file()),
                key=os.fspath,
            )
        elif path.is_file():
            candidates = [path]
        else:
            raise FileNotFoundError(f"flow input is not a regular file or directory: {raw}")
        for candidate in candidates:
            resolved = os.fspath(candidate.resolve())
            if resolved in seen:
                continue
            seen.add(resolved)
            found.append(candidate)
    found.sort(key=lambda item: os.fspath(item.resolve()))
    return found


def _load_known_chunks(paths: Iterable[Path]) -> dict[str, str]:
    known: dict[str, str] = {}
    for path in paths:
        with Path(path).open(encoding="utf-8-sig", errors="replace") as handle:
            for line_number, line in enumerate(handle, 1):
                text = line.strip()
                if not text:
                    continue
                try:
                    row = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{line_number}: invalid JSON: {exc.msg}") from None
                if not isinstance(row, dict):
                    continue
                raw_url = row.get("chunk_url") or row.get("url")
                url = _clean(raw_url)
                sha = _clean(row.get("chunk_sha256") or row.get("sha256"))
                if not url or not sha:
                    continue
                key = _canonical_chunk_url(url) if _parse_http_url(url) else url
                if key and key not in known:
                    known[key] = sha
    return known


def _process_file(path_str: str, options: ExtractOptions,
                  known_chunks: dict[str, str]) -> dict:
    path = Path(path_str)
    extractor = _FileExtractor(path.name, options, known_chunks)
    flows_read = 0
    failed = None
    try:
        with path.open("rb") as handle:
            for flow in FlowReader(handle).stream():
                flows_read += 1
                extractor.process(flow)
    except Exception as exc:
        # Keep candidates already extracted from a truncated file, but mark the
        # file failed so callers report completed_with_failures and can retry.
        failed = _safe_error(exc)
    extractor.counts["flows"] = flows_read
    counts = {key: extractor.counts[key] for key in sorted(extractor.counts)}
    return {
        "path": path_str,
        "name": path.name,
        "flows": flows_read,
        "failed": failed,
        "counts": counts,
        "candidates": list(extractor.candidates.values()),
    }


def _failed_file_result(path_str: str, exc: BaseException) -> dict:
    path = Path(path_str)
    return {
        "path": path_str,
        "name": path.name,
        "flows": 0,
        "failed": _safe_error(exc),
        "counts": {},
        "candidates": [],
    }


_WORKER_OPTIONS: ExtractOptions | None = None
_WORKER_KNOWN: dict[str, str] = {}


def _init_worker(options: ExtractOptions, known_chunks: dict[str, str]) -> None:
    global _WORKER_OPTIONS, _WORKER_KNOWN
    _WORKER_OPTIONS = options
    _WORKER_KNOWN = known_chunks


def _worker_process_file(path_str: str) -> dict:
    if _WORKER_OPTIONS is None:
        raise RuntimeError("worker options not initialized")
    return _process_file(path_str, _WORKER_OPTIONS, _WORKER_KNOWN)


def _clamp_workers(value: int) -> int:
    try:
        numeric = int(value)
    except (TypeError, ValueError):
        numeric = 1
    return max(1, min(numeric, MAX_WORKERS))


def _candidate_to_row(candidate: dict) -> dict:
    page_url = candidate["page_url"]
    page_host = _host_of_url(page_url)
    bytes_len = candidate.get("bytes")
    row = {column: "" for column in TSV_COLUMNS}
    row.update({
        "page_key": f"proxy:{page_host}" if page_host else "proxy",
        "route": page_url,
        "evidence_kind": candidate["evidence_kind"],
        "chunk_url": candidate["chunk_url"],
        "sha256": candidate.get("sha256") or "",
        "bytes": "" if bytes_len is None else str(bytes_len),
        "narrowed_from": candidate.get("narrowed_from") or "",
    })
    return row


def extract_provenance(*, flows: Iterable[str | Path] | str | Path,
                       known_chunks: Iterable[str | Path] | str | Path | None = None,
                       page_host_suffixes: Iterable[str] | str | None = None,
                       chunk_host_suffixes: Iterable[str] | str | None = None,
                       sequence_window: float = DEFAULT_SEQUENCE_WINDOW,
                       max_chunk_url: int = DEFAULT_MAX_CHUNK_URL,
                       max_html_bytes: int = DEFAULT_MAX_HTML_BYTES,
                       workers: int = DEFAULT_WORKERS) -> tuple[list[dict], dict]:
    flow_files = discover_flow_files(flows)
    raw_known = known_chunks or ()
    if isinstance(raw_known, (str, os.PathLike)):
        raw_known = [raw_known]
    known_paths = [Path(value).expanduser() for value in raw_known]
    options = ExtractOptions(
        page_host_suffixes=_normalize_suffixes(page_host_suffixes),
        chunk_host_suffixes=_normalize_suffixes(chunk_host_suffixes),
        sequence_window=float(sequence_window),
        max_chunk_url=int(max_chunk_url),
        max_html_bytes=int(max_html_bytes),
    )
    requested_workers = _clamp_workers(workers)
    path_strs = [os.fspath(path) for path in flow_files]
    known = _load_known_chunks(known_paths)

    results: list[dict] = []
    effective_workers = 1
    if requested_workers == 1 or len(path_strs) <= 1:
        for path_str in path_strs:
            try:
                results.append(_process_file(path_str, options, known))
            except Exception as exc:
                results.append(_failed_file_result(path_str, exc))
    else:
        effective_workers = min(requested_workers, len(path_strs))
        results_by_index: list[dict | None] = [None] * len(path_strs)
        try:
            with ProcessPoolExecutor(
                max_workers=effective_workers,
                initializer=_init_worker,
                initargs=(options, known),
            ) as executor:
                pending: dict[int, object] = {}
                next_index = 0

                def submit_next() -> None:
                    nonlocal next_index
                    while next_index < len(path_strs) and len(pending) < effective_workers * 2:
                        index = next_index
                        try:
                            pending[index] = executor.submit(
                                _worker_process_file, path_strs[index],
                            )
                        except BrokenProcessPool as exc:
                            # The pool broke before submission; report this and
                            # every not-yet-submitted file as failed so a partial
                            # TSV is still written with completed_with_failures.
                            for remaining in range(index, len(path_strs)):
                                if results_by_index[remaining] is None:
                                    results_by_index[remaining] = _failed_file_result(
                                        path_strs[remaining], exc,
                                    )
                            next_index = len(path_strs)
                            return
                        next_index += 1

                submit_next()
                for index in range(len(path_strs)):
                    if results_by_index[index] is not None:
                        continue
                    future = pending.pop(index, None)
                    if future is None:
                        results_by_index[index] = _failed_file_result(
                            path_strs[index], RuntimeError("worker task was not submitted"),
                        )
                        continue
                    try:
                        results_by_index[index] = future.result()
                    except BrokenProcessPool as exc:
                        results_by_index[index] = _failed_file_result(path_strs[index], exc)
                        for remaining in range(index + 1, len(path_strs)):
                            if (results_by_index[remaining] is None
                                    and remaining not in pending):
                                results_by_index[remaining] = _failed_file_result(
                                    path_strs[remaining], exc,
                                )
                    except Exception as exc:
                        results_by_index[index] = _failed_file_result(path_strs[index], exc)
                    submit_next()
        except BrokenProcessPool as exc:
            for index in range(len(path_strs)):
                if results_by_index[index] is None:
                    results_by_index[index] = _failed_file_result(path_strs[index], exc)
        for index, path_str in enumerate(path_strs):
            item = results_by_index[index]
            if item is None:
                item = _failed_file_result(path_str, RuntimeError("worker produced no result"))
            results.append(item)

    merged: dict[tuple[str, str], dict] = {}
    failed_files: list[dict] = []
    counts: Counter = Counter()
    processed = 0
    for result in results:
        counts.update(result.get("counts") or {})
        if result.get("failed"):
            failed_files.append({
                "file": result.get("path") or result.get("name") or "",
                "error": result["failed"],
            })
        else:
            processed += 1
        for candidate in result.get("candidates") or ():
            _merge_candidate(
                merged,
                (candidate["page_url"], candidate["chunk_url"]),
                candidate,
            )

    ordered = sorted(merged.values(), key=lambda item: (item["page_url"], item["chunk_url"]))
    rows = [_candidate_to_row(candidate) for candidate in ordered]
    evidence_kinds = Counter(row["evidence_kind"] for row in rows)
    status = "completed_with_failures" if failed_files else "completed"
    summary = {
        "status": status,
        "flows_discovered": len(flow_files),
        "flows_processed": processed,
        "flows_failed": len(failed_files),
        "failed_files": failed_files,
        "rows": len(rows),
        "pages": len({row["route"] for row in rows}),
        "chunks": len({row["chunk_url"] for row in rows}),
        "evidence_kinds": {key: evidence_kinds[key] for key in sorted(evidence_kinds)},
        "counts": {key: counts[key] for key in sorted(counts)},
        "workers": effective_workers,
        "sequence_window": options.sequence_window,
        "max_chunk_url": options.max_chunk_url,
        "max_html_bytes": options.max_html_bytes,
    }
    return rows, summary


def _clean_tsv_value(value) -> str:
    if value is None:
        return ""
    text = str(value)
    return text.replace("\t", " ").replace("\r", " ").replace("\n", " ")


def write_tsv(path: Path, rows: list[dict]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    try:
        with tmp.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=list(TSV_COLUMNS),
                delimiter="\t",
                lineterminator="\n",
                extrasaction="ignore",
            )
            writer.writeheader()
            for row in rows:
                writer.writerow({column: _clean_tsv_value(row.get(column, ""))
                                 for column in TSV_COLUMNS})
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    build = subparsers.add_parser(
        "build",
        help="Extract route-chunk-candidates-compatible TSV from local .mitm flow files",
    )
    build.add_argument(
        "--flows", action="append", default=[], metavar="PATH",
        help=".mitm file or directory recursively scanned for sorted *.mitm (repeatable)",
    )
    build.add_argument(
        "--output", required=True, metavar="PATH",
        help="Output TSV path (route-chunk-candidates columns)",
    )
    build.add_argument(
        "--known-chunks", action="append", default=[], metavar="PATH",
        help="JSONL with chunk_url/chunk_sha256 for SHA-256 fallback (repeatable)",
    )
    build.add_argument(
        "--page-host-suffix", action="append", default=[], metavar="SUFFIX",
        help="Allowed page host suffix (repeatable; host == suffix or *.suffix; default all)",
    )
    build.add_argument(
        "--chunk-host-suffix", action="append", default=[], metavar="SUFFIX",
        help="Allowed chunk host suffix (repeatable; host == suffix or *.suffix; default all)",
    )
    build.add_argument(
        "--sequence-window", type=float, default=DEFAULT_SEQUENCE_WINDOW,
        metavar="SECONDS",
        help="Max document-to-script age for origin-only/missing Referer fallback (default: 300)",
    )
    build.add_argument(
        "--workers", type=int, default=DEFAULT_WORKERS, metavar="N",
        help=f"Bounded file-parallel workers, clamped to 1-{MAX_WORKERS} (default: {DEFAULT_WORKERS})",
    )
    build.add_argument(
        "--max-chunk-url", type=int, default=DEFAULT_MAX_CHUNK_URL, metavar="BYTES",
        help=f"Skip canonical chunk URLs longer than this (default: {DEFAULT_MAX_CHUNK_URL})",
    )
    build.add_argument(
        "--max-html-bytes", type=int, default=DEFAULT_MAX_HTML_BYTES, metavar="BYTES",
        help=f"Max decompressed HTML bytes parsed per document (default: {DEFAULT_MAX_HTML_BYTES})",
    )
    build.add_argument("--json", action="store_true", help="Emit summary JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command != "build":
        return 2
    if not args.flows:
        print("js_proxy_provenance: at least one --flows PATH is required", file=sys.stderr)
        return 2
    if args.sequence_window < 0:
        print("js_proxy_provenance: --sequence-window must be >= 0", file=sys.stderr)
        return 2
    if args.max_chunk_url < 1:
        print("js_proxy_provenance: --max-chunk-url must be >= 1", file=sys.stderr)
        return 2
    if args.max_html_bytes < 0:
        print("js_proxy_provenance: --max-html-bytes must be >= 0", file=sys.stderr)
        return 2
    known_paths = [Path(value).expanduser() for value in args.known_chunks]
    for path in known_paths:
        if not path.is_file():
            print(f"js_proxy_provenance: known-chunks input not found: {path}", file=sys.stderr)
            return 2
    try:
        flow_files = discover_flow_files(
            [Path(value).expanduser() for value in args.flows],
        )
    except (FileNotFoundError, OSError) as exc:
        print(f"js_proxy_provenance: {exc}", file=sys.stderr)
        return 2
    try:
        rows, summary = extract_provenance(
            flows=flow_files,
            known_chunks=known_paths,
            page_host_suffixes=args.page_host_suffix,
            chunk_host_suffixes=args.chunk_host_suffix,
            sequence_window=args.sequence_window,
            max_chunk_url=args.max_chunk_url,
            max_html_bytes=args.max_html_bytes,
            workers=args.workers,
        )
        output = Path(args.output).expanduser()
        write_tsv(output, rows)
    except Exception as exc:
        print(f"js_proxy_provenance: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    summary["output"] = str(output.resolve())
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        line = (
            f"{summary['status']}: wrote {summary['rows']} proxy provenance rows "
            f"({summary['pages']} pages, {summary['chunks']} chunks) from "
            f"{summary['flows_processed']}/{summary['flows_discovered']} flow files "
            f"to {summary['output']}"
        )
        if summary["flows_failed"]:
            line += f" ({summary['flows_failed']} failed)"
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
