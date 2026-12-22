#!/usr/bin/env python3
"""Tests for offline mitmproxy JS chunk -> route provenance extraction."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures.process import BrokenProcessPool
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mitmproxy import connection, http
from mitmproxy.io import FlowWriter

from agents import js_chunk_locations, js_proxy_provenance

HEADER = ["page_key", "route", "evidence_kind", "build_id", "runtime_file", "chunk_id",
          "closure_role", "chunk_url", "sha256", "bytes", "sink_sites", "source_sites",
          "sink_families", "source_families", "metadata_present", "narrowed_from"]

HTML = {"Content-Type": "text/html; charset=utf-8"}


def _flow(url: str, *, method: str = "GET", status: int = 200, body: bytes = b"",
          request_headers: dict | None = None, response_headers: dict | None = None,
          client_id: str = "client-1", timestamp: float = 1000.0,
          peer: tuple[str, int] = ("127.0.0.1", 1234)) -> http.HTTPFlow:
    request = http.Request.make(method, url, headers=request_headers or {})
    request.timestamp_start = timestamp
    request.timestamp_end = timestamp + 0.01
    response = http.Response.make(status, body, headers=response_headers or {})
    client = connection.Client(peername=peer, sockname=("127.0.0.1", 8080), id=client_id)
    flow = http.HTTPFlow(client, connection.Server(address=("example.test", 443)))
    flow.request = request
    flow.response = response
    return flow


def _write_flows(path: Path, flows: list[http.HTTPFlow]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        writer = FlowWriter(handle)
        for flow in flows:
            writer.add(flow)


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _flow_bytes(flows: list[http.HTTPFlow]) -> bytes:
    buffer = io.BytesIO()
    writer = FlowWriter(buffer)
    for flow in flows:
        writer.add(flow)
    return buffer.getvalue()


class ProxyProvenanceTests(unittest.TestCase):
    def test_html_script_extraction_decompresses_and_canonicalizes(self):
        html = (
            "<html><head>"
            "<script src='/static/app.js?v=1#frag'></script>"
            "<script SRC='//cdn.example.test/lib.mjs?x=1'></script>"
            "<script src=\"data:text/javascript,alert(1)\"></script>"
            "<script src=\"javascript:void(0)\"></script>"
            "<script src='https://www.example.test/inline?x=1#y'></script>"
            "</head></html>"
        )
        flow = _flow(
            "https://www.example.test/design/abc?tab=1",
            body=gzip.compress(html.encode()),
            response_headers=HTML,
            request_headers={"Cookie": "session=TOPSECRET", "Authorization": "Bearer TOPSECRET2"},
        )
        flow.response.headers["Content-Encoding"] = "gzip"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_flows(root / "flows.mitm", [flow])
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[root / "flows.mitm"], workers=1,
            )
            self.assertEqual(summary["status"], "completed")
            by_chunk = {row["chunk_url"]: row for row in rows}
            self.assertEqual(set(by_chunk), {
                "https://www.example.test/static/app.js",
                "https://cdn.example.test/lib.mjs",
                "https://www.example.test/inline",
            })
            for row in rows:
                self.assertEqual(row["route"], "https://www.example.test/design/abc")
                self.assertEqual(row["page_key"], "proxy:www.example.test")
                self.assertEqual(row["evidence_kind"], "proxy_html_script")
                self.assertEqual(row["sha256"], "")
                self.assertEqual(row["bytes"], "")
                self.assertIn("flow=flows.mitm", row["narrowed_from"])
                self.assertIn("evidence=proxy_html_script", row["narrowed_from"])

            out = root / "proxy.tsv"
            js_proxy_provenance.write_tsv(out, rows)
            text = out.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("\t".join(HEADER) + "\n"))
            self.assertNotIn("TOPSECRET", text)
            self.assertNotIn("session=", text)

    def test_full_referer_priority_dedup_and_sha_merge(self):
        doc = _flow(
            "https://www.example.test/design/one?x=1",
            body=b"<script src='https://static.example.test/static/shared.js?v=1'></script>",
            response_headers=HTML,
            timestamp=1000.0,
            client_id="client-1",
        )
        script_body = b"console.log('shared');"
        script_flow = _flow(
            "https://static.example.test/static/shared.js?v=2",
            body=script_body,
            request_headers={
                "Referer": "https://www.example.test/design/one?x=1#frag",
                "Sec-Fetch-Dest": "script",
            },
            timestamp=1001.0,
            client_id="client-1",
        )
        learn_body = b"console.log('learn');"
        learn_script = _flow(
            "https://static.example.test/learn.js?t=9",
            body=learn_body,
            request_headers={"Referer": "https://www.example.test/learn/page?q=1#section"},
            timestamp=1002.0,
            client_id="client-2",
        )
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, [doc, script_flow, learn_script])
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path], workers=1,
            )
            by_key = {(row["route"], row["chunk_url"]): row for row in rows}
            shared = by_key[(
                "https://www.example.test/design/one",
                "https://static.example.test/static/shared.js",
            )]
            self.assertEqual(shared["evidence_kind"], "proxy_html_script")
            self.assertIn("evidence=proxy_html_script", shared["narrowed_from"])
            self.assertEqual(shared["sha256"], hashlib.sha256(script_body).hexdigest())
            self.assertEqual(shared["bytes"], str(len(script_body)))

            learn = by_key[(
                "https://www.example.test/learn/page",
                "https://static.example.test/learn.js",
            )]
            self.assertEqual(learn["evidence_kind"], "proxy_referer")
            self.assertIn("referer=full", learn["narrowed_from"])
            self.assertEqual(learn["sha256"], hashlib.sha256(learn_body).hexdigest())
            self.assertEqual(summary["rows"], 2)
            self.assertEqual(summary["evidence_kinds"], {
                "proxy_html_script": 1, "proxy_referer": 1,
            })

    def test_origin_only_and_missing_referer_sequence_attribution(self):
        flows = [
            _flow("https://app.example.test/one", body=b"<html>one</html>",
                  response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            _flow("https://app.example.test/two", body=b"<html>two</html>",
                  response_headers=HTML, timestamp=1010.0, client_id="client-2"),
            _flow("https://app.example.test/assets/origin.js", body=b"1",
                  request_headers={"Referer": "https://app.example.test/"},
                  timestamp=1020.0, client_id="client-1"),
            _flow("https://app.example.test/assets/fallback.js", body=b"2",
                  request_headers={"Referer": "https://app.example.test"},
                  timestamp=1025.0, client_id="client-3"),
            _flow("https://app.example.test/assets/missing.js", body=b"3",
                  timestamp=1030.0, client_id="client-2"),
            _flow("https://app.example.test/assets/old.js", body=b"4",
                  request_headers={"Referer": "https://app.example.test/"},
                  timestamp=1400.0, client_id="client-1"),
        ]
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, flows)
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path], workers=1, sequence_window=300.0,
            )
            by_chunk = {row["chunk_url"]: row for row in rows}
            self.assertNotIn("https://app.example.test/assets/old.js", by_chunk)

            origin = by_chunk["https://app.example.test/assets/origin.js"]
            self.assertEqual(origin["route"], "https://app.example.test/one")
            self.assertEqual(origin["evidence_kind"], "proxy_sequence")
            self.assertIn("referer=origin_only", origin["narrowed_from"])
            self.assertIn("age_s=20.000", origin["narrowed_from"])
            self.assertIn("client_match=yes", origin["narrowed_from"])

            fallback = by_chunk["https://app.example.test/assets/fallback.js"]
            self.assertEqual(fallback["route"], "https://app.example.test/two")
            self.assertIn("age_s=15.000", fallback["narrowed_from"])
            self.assertIn("client_match=no", fallback["narrowed_from"])

            missing = by_chunk["https://app.example.test/assets/missing.js"]
            self.assertEqual(missing["route"], "https://app.example.test/two")
            self.assertIn("referer=missing", missing["narrowed_from"])
            self.assertIn("age_s=20.000", missing["narrowed_from"])
            self.assertIn("client_match=yes", missing["narrowed_from"])
            self.assertEqual(summary["rows"], 3)
            self.assertGreaterEqual(summary["counts"].get("sequence_no_document", 0), 1)

    def test_sequence_never_guesses_without_document(self):
        flow = _flow(
            "https://app.example.test/assets/orphan.js",
            body=b"orphan",
            request_headers={"Referer": "https://app.example.test/"},
            client_id="client-1",
        )
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, [flow])
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path], workers=1,
            )
            self.assertEqual(rows, [])
            self.assertEqual(summary["rows"], 0)
            self.assertEqual(summary["counts"].get("sequence_no_document"), 1)

    def test_host_filters_oversized_skip_and_sec_fetch_dest_batch(self):
        long_path = "https://static.canva.com/" + ("x" * 120) + ".js"
        html_doc = (
            "<script src='https://static.canva.com/a.js?x=1'></script>"
            "<script src='https://evil.example.test/b.js'></script>"
            f"<script src='{long_path}'></script>"
        )
        flows = [
            _flow("https://www.canva.com/page", body=html_doc.encode(),
                  response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            _flow("https://other.example.test/page",
                  body=b"<script src='/c.js'></script>",
                  response_headers=HTML, timestamp=1000.0, client_id="client-2"),
            _flow("https://static.canva.com/web/batch?chunk=1", body=b"batch",
                  request_headers={
                      "Sec-Fetch-Dest": "script",
                      "Referer": "https://www.canva.com/page",
                  },
                  timestamp=1001.0, client_id="client-1"),
            _flow("https://static.canva.com/missing.js", status=404, body=b"",
                  request_headers={"Referer": "https://www.canva.com/page"},
                  timestamp=1002.0, client_id="client-1"),
            _flow("https://evil.example.test/d.js", body=b"d",
                  request_headers={"Referer": "https://www.canva.com/page"},
                  timestamp=1003.0, client_id="client-1"),
            _flow("https://static.canva.com/assetc.css", body=b"css",
                  request_headers={"Referer": "https://www.canva.com/page"},
                  timestamp=1004.0, client_id="client-1"),
        ]
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, flows)
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path],
                page_host_suffixes=["canva.com"],
                chunk_host_suffixes=["canva.com"],
                max_chunk_url=100,
                workers=1,
            )
            by_chunk = {row["chunk_url"]: row for row in rows}
            self.assertEqual(set(by_chunk), {
                "https://static.canva.com/a.js",
                "https://static.canva.com/web/batch",
            })
            self.assertEqual(by_chunk["https://static.canva.com/a.js"]["evidence_kind"],
                             "proxy_html_script")
            self.assertEqual(by_chunk["https://static.canva.com/web/batch"]["evidence_kind"],
                             "proxy_referer")
            self.assertNotIn("https://evil.example.test/b.js", by_chunk)
            self.assertNotIn(long_path, by_chunk)
            self.assertNotIn("https://static.canva.com/missing.js", by_chunk)
            self.assertNotIn("https://static.canva.com/assetc.css", by_chunk)
            self.assertEqual(summary["rows"], 2)
            self.assertGreaterEqual(summary["counts"].get("chunk_url_too_long", 0), 1)
            self.assertGreaterEqual(summary["counts"].get("chunk_host_filtered", 0), 2)
            self.assertGreaterEqual(summary["counts"].get("page_host_filtered", 0), 1)

    def test_sha_from_response_and_known_chunks_fallback(self):
        body = b"console.log('abc');"
        flows = [
            _flow("https://www.example.test/page",
                  body=b"<script src='https://static.example.test/d.js'></script>",
                  response_headers=HTML, timestamp=999.0),
            _flow("https://static.example.test/a.js?cache=1", body=body,
                  request_headers={"Referer": "https://www.example.test/page"},
                  timestamp=1000.0),
            _flow("https://static.example.test/b.js?cache=1", status=304, body=b"",
                  request_headers={"Referer": "https://www.example.test/page"},
                  timestamp=1001.0),
            _flow("https://static.example.test/c.js", body=b"fresh",
                  request_headers={"Referer": "https://www.example.test/page"},
                  timestamp=1002.0),
        ]
        known = (
            json.dumps({"chunk_url": "https://static.example.test/b.js",
                        "chunk_sha256": "k" * 64}) + "\n"
            + json.dumps({"chunk_url": "https://static.example.test/c.js",
                          "chunk_sha256": "w" * 64}) + "\n"
            + json.dumps({"chunk_url": "https://static.example.test/d.js",
                          "chunk_sha256": "h" * 64}) + "\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            flow_path = root / "flows.mitm"
            _write_flows(flow_path, flows)
            known_path = root / "known.jsonl"
            _write_text(known_path, known)
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path], known_chunks=[known_path], workers=1,
            )
            by_chunk = {row["chunk_url"]: row for row in rows}
            self.assertEqual(by_chunk["https://static.example.test/a.js"]["sha256"],
                             hashlib.sha256(body).hexdigest())
            self.assertEqual(by_chunk["https://static.example.test/a.js"]["bytes"],
                             str(len(body)))
            self.assertEqual(by_chunk["https://static.example.test/b.js"]["sha256"],
                             "k" * 64)
            self.assertEqual(by_chunk["https://static.example.test/b.js"]["bytes"], "")
            self.assertEqual(by_chunk["https://static.example.test/c.js"]["sha256"],
                             hashlib.sha256(b"fresh").hexdigest())
            self.assertEqual(by_chunk["https://static.example.test/c.js"]["bytes"], "5")
            html_row = by_chunk["https://static.example.test/d.js"]
            self.assertEqual(html_row["evidence_kind"], "proxy_html_script")
            self.assertEqual(html_row["sha256"], "h" * 64)
            self.assertEqual(html_row["bytes"], "")
            self.assertEqual(summary["counts"].get("known_chunk_sha_fallbacks"), 2)

    def test_measured_sha_beats_stale_known_chunk_sha_both_orders(self):
        measured_a = b"measured-a"
        measured_b = b"measured-b"
        flows = [
            _flow("https://www.example.test/a",
                  body=b"<script src='https://static.example.test/a.js'></script>",
                  response_headers=HTML, timestamp=1000.0),
            _flow("https://static.example.test/a.js", body=measured_a,
                  request_headers={"Referer": "https://www.example.test/a"},
                  timestamp=1001.0),
            _flow("https://static.example.test/b.js", body=measured_b,
                  request_headers={"Referer": "https://www.example.test/b"},
                  timestamp=1002.0),
            _flow("https://www.example.test/b",
                  body=b"<script src='https://static.example.test/b.js'></script>",
                  response_headers=HTML, timestamp=1003.0),
        ]
        known = (
            json.dumps({"chunk_url": "https://static.example.test/a.js",
                        "chunk_sha256": "s" * 64}) + "\n"
            + json.dumps({"chunk_url": "https://static.example.test/b.js",
                          "chunk_sha256": "t" * 64}) + "\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            flow_path = root / "flows.mitm"
            _write_flows(flow_path, flows)
            known_path = root / "known.jsonl"
            _write_text(known_path, known)
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path], known_chunks=[known_path], workers=1,
            )
            by_chunk = {row["chunk_url"]: row for row in rows}
            for chunk, measured in (
                ("https://static.example.test/a.js", measured_a),
                ("https://static.example.test/b.js", measured_b),
            ):
                row = by_chunk[chunk]
                self.assertEqual(row["evidence_kind"], "proxy_html_script")
                self.assertIn("evidence=proxy_html_script", row["narrowed_from"])
                self.assertEqual(row["sha256"], hashlib.sha256(measured).hexdigest())
                self.assertEqual(row["bytes"], str(len(measured)))
            serialized = json.dumps(rows, sort_keys=True)
            self.assertNotIn("s" * 64, serialized)
            self.assertNotIn("t" * 64, serialized)
            self.assertEqual(summary["counts"].get("known_chunk_sha_fallbacks"), 2)
            self.assertEqual(summary["counts"].get("script_sha_from_response"), 2)

    def test_sensitive_query_and_userinfo_are_not_emitted(self):
        html_flow = _flow(
            (
                "https://user:pass@www.canva.com/design/play?"
                "x=1&code=OAUTHSECRET&access_token=TOKENSECRET"
                "&code[]=ARRAYCODESECRET&state[0]=ARRAYSTATESECRET"
                "&authCode=AUTHCODESECRET&code_verifier=VERIFIERSECRET"
                "&access-key=ACCESSKEYSECRET&authkey=AUTHKEYSECRET"
                "&foo=1;code=SEMICOLONSECRET"
            ),
            body=(
                b"<script src='https://user:pass@static.canva.com/a.js?"
                b"token=CHUNKTOKEN#frag'></script>"
            ),
            response_headers=HTML,
            timestamp=1000.0,
            client_id="client-1",
        )
        referer_flow = _flow(
            "https://static.canva.com/b.js?auth=AUTHSECRET#chunkfrag",
            body=b"b",
            request_headers={
                "Referer": (
                    "https://user:pass@www.canva.com/learn/page?"
                    "q=1&id_token=IDTOKSECRET&foo=eyJhbGciOiJIUzI1NiJ9."
                    "eyJzdWIiOiIxIn0.signature#frag"
                ),
                "Sec-Fetch-Dest": "script",
            },
            timestamp=1001.0,
            client_id="client-1",
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            flow_path = root / "flows.mitm"
            _write_flows(flow_path, [html_flow, referer_flow])
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path],
                page_host_suffixes=["canva.com"],
                chunk_host_suffixes=["canva.com"],
                workers=1,
            )
            by_key = {(row["route"], row["chunk_url"]): row for row in rows}
            self.assertIn(
                ("https://www.canva.com/design/play",
                 "https://static.canva.com/a.js"),
                by_key,
            )
            self.assertIn(
                ("https://www.canva.com/learn/page",
                 "https://static.canva.com/b.js"),
                by_key,
            )
            self.assertFalse(any("?" in row["route"] for row in rows))
            out = root / "proxy.tsv"
            js_proxy_provenance.write_tsv(out, rows)
            serialized = out.read_text(encoding="utf-8") + json.dumps(rows, sort_keys=True)
            for secret in (
                "OAUTHSECRET", "TOKENSECRET", "CHUNKTOKEN", "AUTHSECRET",
                "IDTOKSECRET", "eyJhbGciOiJIUzI1NiJ9", "user:pass",
                "ARRAYCODESECRET", "ARRAYSTATESECRET", "AUTHCODESECRET",
                "VERIFIERSECRET", "ACCESSKEYSECRET", "AUTHKEYSECRET",
                "SEMICOLONSECRET", "access_token=", "code=", "id_token=",
                "auth=", "code[]=", "state[0]=", "authCode=",
                "code_verifier=", "access-key=", "authkey=",
            ):
                self.assertNotIn(secret, serialized)
            self.assertEqual(summary["status"], "completed")

    def test_cloudflare_challenge_documents_and_cdn_cgi_scripts_are_skipped(self):
        flows = [
            _flow(
                "https://www.example.test/challenge?__cf_chl_rt_tk=TOKEN",
                body=b"<script src='/challenge-page.js'></script>",
                response_headers=HTML, timestamp=1000.0, client_id="client-1",
            ),
            _flow(
                "https://www.example.test/page",
                body=(
                    b"<script src='https://static.example.test/cdn-cgi/scripts/challenge.js'></script>"
                    b"<script src='https://static.example.test/app.js'></script>"
                ),
                response_headers=HTML, timestamp=1001.0, client_id="client-1",
            ),
            _flow(
                "https://static.example.test/cdn-cgi/challenge-platform/h/g/scripts/jsd/main.js",
                body=b"cf",
                request_headers={
                    "Referer": "https://www.example.test/page",
                    "Sec-Fetch-Dest": "script",
                },
                timestamp=1002.0, client_id="client-1",
            ),
            _flow(
                "https://static.example.test/ref.js", body=b"ref",
                request_headers={
                    "Referer": "https://www.example.test/challenge?__cf_chl_rt_tk=TOKEN",
                    "Sec-Fetch-Dest": "script",
                },
                timestamp=1003.0, client_id="client-1",
            ),
            _flow(
                "https://static.example.test/ref2.js", body=b"ref2",
                request_headers={
                    "Referer": "https://www.example.test/cdn-cgi/challenge-platform/h/g/orchestrate",
                    "Sec-Fetch-Dest": "script",
                },
                timestamp=1004.0, client_id="client-1",
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, flows)
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path], workers=1,
            )
            self.assertEqual(summary["status"], "completed")
            self.assertEqual(summary["rows"], 1)
            self.assertEqual(rows[0]["route"], "https://www.example.test/page")
            self.assertEqual(rows[0]["chunk_url"], "https://static.example.test/app.js")
            self.assertEqual(summary["counts"].get("cf_challenge_documents"), 1)
            self.assertEqual(summary["counts"].get("cdn_cgi_scripts"), 2)
            self.assertEqual(summary["counts"].get("cf_challenge_references"), 2)

    def test_base_href_resolves_scripts_before_host_filter(self):
        flows = [
            _flow(
                "https://www.canva.com/page1",
                body=(
                    b"<head><base href='https://static.canva.com/assets/'>"
                    b"<base href='https://evil.example.test/'></head>"
                    b"<body><script src='app.js?v=1'></script>"
                    b"<script src='//cdn.example.test/lib.js'></script></body>"
                ),
                response_headers=HTML,
                timestamp=1000.0,
                client_id="client-1",
            ),
            _flow(
                "https://www.canva.com/page2",
                body=b"<base href='/rel-assets/'><script src='rel.js'></script>",
                response_headers=HTML,
                timestamp=1001.0,
                client_id="client-1",
            ),
            _flow(
                "https://www.canva.com/page3",
                body=(
                    b"<base href='https://evil.example.test/x/'>"
                    b"<script src='a.js'></script>"
                ),
                response_headers=HTML,
                timestamp=1002.0,
                client_id="client-1",
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, flows)
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path],
                page_host_suffixes=["canva.com"],
                chunk_host_suffixes=["canva.com"],
                workers=1,
            )
            by_key = {(row["route"], row["chunk_url"]): row for row in rows}
            self.assertIn(
                ("https://www.canva.com/page1", "https://static.canva.com/assets/app.js"),
                by_key,
            )
            self.assertIn(
                ("https://www.canva.com/page2", "https://www.canva.com/rel-assets/rel.js"),
                by_key,
            )
            self.assertEqual(summary["rows"], 2)
            self.assertFalse(any(row["route"] == "https://www.canva.com/page3" for row in rows))
            self.assertFalse(any("cdn.example.test" in row["chunk_url"] for row in rows))

    def test_partial_and_no_content_responses_do_not_hash_bodies(self):
        flows = [
            _flow("https://static.example.test/partial.js", status=206, body=b"partial",
                  request_headers={"Referer": "https://www.example.test/page"},
                  timestamp=1000.0),
            _flow("https://static.example.test/empty.js", status=204, body=b"",
                  request_headers={"Referer": "https://www.example.test/page"},
                  timestamp=1001.0),
            _flow("https://static.example.test/cached.js", status=304, body=b"",
                  request_headers={"Referer": "https://www.example.test/page"},
                  timestamp=1002.0),
            _flow("https://static.example.test/full.js", status=200, body=b"full",
                  request_headers={"Referer": "https://www.example.test/page"},
                  timestamp=1003.0),
        ]
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, flows)
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path], workers=1,
            )
            by_chunk = {row["chunk_url"]: row for row in rows}
            for chunk in (
                "https://static.example.test/partial.js",
                "https://static.example.test/empty.js",
                "https://static.example.test/cached.js",
            ):
                row = by_chunk[chunk]
                self.assertEqual(row["evidence_kind"], "proxy_referer")
                self.assertEqual(row["sha256"], "")
                self.assertEqual(row["bytes"], "")
            full = by_chunk["https://static.example.test/full.js"]
            self.assertEqual(full["sha256"], hashlib.sha256(b"full").hexdigest())
            self.assertEqual(full["bytes"], "4")
            self.assertEqual(summary["counts"].get("script_sha_from_response"), 1)

    def test_broken_process_pool_reports_failed_files_and_writes_tsv(self):
        class BrokenExecutor:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def submit(self, *args, **kwargs):
                raise BrokenProcessPool("simulated broken pool")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_flows(root / "a.mitm", [
                _flow("https://www.example.test/a",
                      body=b"<script src='/a.js'></script>",
                      response_headers=HTML),
            ])
            _write_flows(root / "b.mitm", [
                _flow("https://www.example.test/b",
                      body=b"<script src='/b.js'></script>",
                      response_headers=HTML),
            ])
            out = root / "proxy.tsv"
            stdout = io.StringIO()
            with patch.object(js_proxy_provenance, "ProcessPoolExecutor", BrokenExecutor):
                with redirect_stdout(stdout):
                    code = js_proxy_provenance.main([
                        "build", "--flows", str(root), "--output", str(out),
                        "--workers", "2", "--json",
                    ])
            self.assertEqual(code, 0)
            summary = json.loads(stdout.getvalue())
            self.assertEqual(summary["status"], "completed_with_failures")
            self.assertEqual(summary["flows_discovered"], 2)
            self.assertEqual(summary["flows_processed"], 0)
            self.assertEqual(summary["flows_failed"], 2)
            self.assertEqual(
                {Path(item["file"]).name for item in summary["failed_files"]},
                {"a.mitm", "b.mitm"},
            )
            self.assertIn("BrokenProcessPool", summary["failed_files"][0]["error"])
            self.assertTrue(out.is_file())
            self.assertEqual(
                out.read_text(encoding="utf-8").splitlines(),
                ["\t".join(js_proxy_provenance.TSV_COLUMNS)],
            )

    def test_malformed_base_and_script_urls_do_not_fail_flow_file(self):
        flows = [
            _flow(
                "https://www.example.test/malformed1",
                body=b"<base href='http://[::1'><script src='/ok1.js'></script>",
                response_headers=HTML,
                timestamp=1000.0,
                client_id="client-1",
            ),
            _flow(
                "https://www.example.test/malformed2",
                body=(
                    b"<base href='http://[bad]/x/'>"
                    b"<script src='http://[bad]/a.js'></script>"
                    b"<script src='/ok2.js'></script>"
                ),
                response_headers=HTML,
                timestamp=1001.0,
                client_id="client-1",
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, flows)
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path], workers=1,
            )
            self.assertEqual(summary["status"], "completed")
            self.assertEqual(summary["failed_files"], [])
            self.assertEqual(summary["rows"], 2)
            by_chunk = {row["chunk_url"]: row for row in rows}
            self.assertIn("https://www.example.test/ok1.js", by_chunk)
            self.assertIn("https://www.example.test/ok2.js", by_chunk)
            self.assertNotIn("http://[bad]/a.js", by_chunk)
            self.assertEqual(summary["counts"].get("invalid_base_href"), 2)
            self.assertEqual(summary["counts"].get("invalid_script_src"), 1)

    def test_empty_first_base_href_freezes_document_base(self):
        flow = _flow(
            "https://www.canva.com/freeze",
            body=(
                b"<base href=''><base href='https://static.canva.com/assets/'>"
                b"<script src='app.js'></script>"
            ),
            response_headers=HTML,
            timestamp=1000.0,
            client_id="client-1",
        )
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, [flow])
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path],
                page_host_suffixes=["canva.com"],
                chunk_host_suffixes=["canva.com"],
                workers=1,
            )
            self.assertEqual(summary["rows"], 1)
            self.assertEqual(rows[0]["route"], "https://www.canva.com/freeze")
            self.assertEqual(rows[0]["chunk_url"], "https://www.canva.com/app.js")

    def test_max_html_bytes_bounds_document_parsing(self):
        flows = [
            _flow("https://www.example.test/first",
                  body=(b"<script src='/head.js'></script>" + b"x" * 200),
                  response_headers=HTML),
            _flow("https://www.example.test/second",
                  body=(b"x" * 200 + b"<script src='/tail.js'></script>"),
                  response_headers=HTML),
        ]
        with tempfile.TemporaryDirectory() as td:
            flow_path = Path(td) / "flows.mitm"
            _write_flows(flow_path, flows)
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flow_path], max_html_bytes=32, workers=1,
            )
            chunks = {row["chunk_url"] for row in rows}
            self.assertEqual(chunks, {"https://www.example.test/head.js"})
            self.assertEqual(summary["counts"].get("html_truncated"), 2)

    def test_failed_file_summary_and_bounded_workers(self):
        flows = [
            _flow("https://www.example.test/page",
                  body=b"<script src='https://static.example.test/a.js'></script>",
                  response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            _flow("https://static.example.test/a.js", body=b"a",
                  request_headers={"Referer": "https://www.example.test/page"},
                  timestamp=1001.0, client_id="client-1"),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "flows"
            _write_flows(root / "a.mitm", flows)
            (root / "b.mitm").write_bytes(b"not a valid mitm flow")
            _write_flows(root / "c.mitm", [
                _flow("https://www.example.test/other",
                      body=b"<script src='/c.js'></script>",
                      response_headers=HTML, timestamp=2000.0, client_id="client-2"),
            ])
            rows_one, summary_one = js_proxy_provenance.extract_provenance(
                flows=[root], workers=1,
            )
            rows_two, summary_two = js_proxy_provenance.extract_provenance(
                flows=[root], workers=2,
            )
            self.assertEqual(rows_one, rows_two)
            for summary in (summary_one, summary_two):
                self.assertEqual(summary["status"], "completed_with_failures")
                self.assertEqual(summary["flows_discovered"], 3)
                self.assertEqual(summary["flows_processed"], 2)
                self.assertEqual(summary["flows_failed"], 1)
                self.assertEqual(len(summary["failed_files"]), 1)
                self.assertTrue(summary["failed_files"][0]["file"].endswith("b.mitm"))
                self.assertIn("FlowReadException", summary["failed_files"][0]["error"])
                self.assertEqual(summary["rows"], 2)
            self.assertEqual(
                {row["chunk_url"] for row in rows_one},
                {"https://static.example.test/a.js", "https://www.example.test/c.js"},
            )
            self.assertLessEqual(summary_two["workers"], js_proxy_provenance.MAX_WORKERS)

    def test_proxy_priority_keeps_existing_route_chunk_rows(self):
        sha = "a" * 64
        route = "https://www.example.test/page"
        chunk = "https://static.example.test/a.js"
        proxy_rows = [
            {"page_key": "proxy:www.example.test", "route": route,
             "evidence_kind": kind, "chunk_url": chunk, "sha256": sha,
             "narrowed_from": f"flow=flows.mitm;evidence={kind}"}
            for kind in ("proxy_sequence", "proxy_referer", "proxy_html_script")
        ]
        existing_row = {
            "page_key": "wild:www.example.test", "route": route,
            "evidence_kind": "html_script", "build_id": "b1", "chunk_id": "c1",
            "closure_role": "html_script", "chunk_url": chunk, "sha256": sha,
            "bytes": "10", "sink_sites": "1", "source_sites": "2",
            "sink_families": "dom_write", "source_families": "url_param",
            "metadata_present": "yes", "narrowed_from": "existing",
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proxy_tsv = root / "proxy.tsv"
            existing_tsv = root / "route.tsv"

            def write_rows(path: Path, rows: list[dict]) -> None:
                lines = ["\t".join(HEADER)]
                for row in rows:
                    lines.append("\t".join(str(row.get(name, "")) for name in HEADER))
                _write_text(path, "\n".join(lines) + "\n")

            write_rows(proxy_tsv, proxy_rows)
            write_rows(existing_tsv, [existing_row])

            proxy_only_rows, _ = js_chunk_locations.build_records(
                route_chunks=[proxy_tsv], chunk_origin=[], provenance_sqlite=[],
            )
            self.assertEqual(len(proxy_only_rows), 1)
            self.assertEqual(proxy_only_rows[0]["evidence_kind"], "proxy_html_script")

            forward, _ = js_chunk_locations.build_records(
                route_chunks=[proxy_tsv, existing_tsv], chunk_origin=[], provenance_sqlite=[],
            )
            reverse, _ = js_chunk_locations.build_records(
                route_chunks=[existing_tsv, proxy_tsv], chunk_origin=[], provenance_sqlite=[],
            )
            self.assertEqual(forward, reverse)
            self.assertEqual(len(forward), 1)
            self.assertEqual(forward[0]["evidence_kind"], "html_script")
            self.assertEqual(forward[0]["chunk_id"], "c1")
            self.assertEqual(forward[0]["closure_role"], "html_script")
            self.assertEqual(forward[0]["sink_sites"], 1)

    def test_cli_writes_tsv_and_feeds_js_chunk_locations(self):
        script_body = b"console.log('cli');"
        flows = [
            _flow("https://www.example.test/design/play?x=1",
                  body=b"<script src='https://static.example.test/static/shared.js'></script>",
                  response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            _flow("https://static.example.test/static/shared.js", body=script_body,
                  request_headers={"Referer": "https://www.example.test/design/play?x=1"},
                  timestamp=1001.0, client_id="client-1"),
            _flow("https://www.example.test/learn/page",
                  body=b"<script src='https://static.example.test/static/learn.js'></script>",
                  response_headers=HTML, timestamp=1002.0, client_id="client-2"),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            flow_file = root / "flows.mitm"
            _write_flows(flow_file, flows)
            proxy_tsv = root / "proxy-route-chunks.tsv"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = js_proxy_provenance.main([
                    "build", "--flows", str(flow_file), "--output", str(proxy_tsv),
                    "--workers", "1", "--json",
                ])
            self.assertEqual(code, 0)
            summary = json.loads(stdout.getvalue())
            self.assertEqual(summary["status"], "completed")
            self.assertEqual(summary["rows"], 2)
            self.assertEqual(summary["output"], str(proxy_tsv.resolve()))

            existing_tsv = root / "route-chunk-candidates.tsv"
            sha = hashlib.sha256(script_body).hexdigest()
            _write_text(
                existing_tsv,
                "\t".join(HEADER) + "\n" + "\t".join(str(value) for value in [
                    "wild:www.example.test", "https://www.example.test/design/play",
                    "entry_closure", "build-1", "runtime.js", "chunk-7",
                    "entry", "https://static.example.test/static/shared.js", sha,
                    "19", "2", "1", "dom_write", "url_param", "yes", "existing",
                ]) + "\n",
            )
            rows_a, summary_a = js_chunk_locations.build_records(
                route_chunks=[proxy_tsv, existing_tsv],
                chunk_origin=[], provenance_sqlite=[],
            )
            rows_b, summary_b = js_chunk_locations.build_records(
                route_chunks=[existing_tsv, proxy_tsv],
                chunk_origin=[], provenance_sqlite=[],
            )
            self.assertEqual(rows_a, rows_b)
            self.assertEqual(summary_a["rows"], summary_b["rows"])
            by_key = {(row["route_url"], row["chunk_url"]): row for row in rows_a}
            merged = by_key[(
                "https://www.example.test/design/play",
                "https://static.example.test/static/shared.js",
            )]
            self.assertEqual(merged["evidence_kind"], "entry_closure")
            self.assertEqual(merged["chunk_id"], "chunk-7")
            self.assertEqual(merged["closure_role"], "entry")
            self.assertEqual(merged["build_id"], "build-1")
            self.assertEqual(merged["sink_sites"], 2)
            self.assertEqual(merged["chunk_sha256"], sha)

            proxy_only = by_key[(
                "https://www.example.test/learn/page",
                "https://static.example.test/static/learn.js",
            )]
            self.assertEqual(proxy_only["evidence_kind"], "proxy_html_script")
            self.assertEqual(proxy_only["page_key"], "proxy:www.example.test")
            self.assertEqual(proxy_only["narrowed_from"],
                             "flow=flows.mitm;evidence=proxy_html_script")
            self.assertEqual(summary_a["routes"], 2)
            self.assertEqual(summary_a["chunks"], 2)

    def test_incremental_cache_matches_full_scan_skips_unchanged_and_prunes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            flows_dir = root / "flows"
            _write_flows(flows_dir / "a.mitm", [
                _flow("https://www.example.test/a",
                      body=b"<script src='https://static.example.test/a.js'></script>",
                      response_headers=HTML, timestamp=1000.0, client_id="client-1"),
                _flow("https://static.example.test/a.js", body=b"a",
                      request_headers={"Referer": "https://www.example.test/a"},
                      timestamp=1001.0, client_id="client-1"),
            ])
            _write_flows(flows_dir / "b.mitm", [
                _flow("https://www.example.test/b",
                      body=b"<script src='https://static.example.test/b.js'></script>",
                      response_headers=HTML, timestamp=1002.0, client_id="client-2"),
            ])
            cache = root / "cache.sqlite"
            full_rows, full_summary = js_proxy_provenance.extract_provenance(
                flows=[flows_dir], workers=1,
            )
            rows, summary = js_proxy_provenance.extract_provenance(
                flows=[flows_dir], workers=1, cache_path=cache,
            )
            self.assertEqual(rows, full_rows)
            self.assertEqual(summary["rows"], full_summary["rows"])
            self.assertEqual(summary["counts"], full_summary["counts"])
            self.assertEqual(summary["cache_scanned"], 2)
            self.assertEqual(summary["cache_hits"], 0)
            self.assertEqual(summary["cache_resumed"], 0)

            rows_again, summary_again = js_proxy_provenance.extract_provenance(
                flows=[flows_dir], workers=1, cache_path=cache,
            )
            self.assertEqual(rows_again, rows)
            self.assertEqual(summary_again["counts"], summary["counts"])
            self.assertEqual(summary_again["cache_hits"], 2)
            self.assertEqual(summary_again["cache_scanned"], 0)
            self.assertEqual(summary_again["cache_resumed"], 0)

            (flows_dir / "b.mitm").unlink()
            rows_pruned, summary_pruned = js_proxy_provenance.extract_provenance(
                flows=[flows_dir], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_pruned["cache_hits"], 1)
            self.assertEqual(summary_pruned["cache_scanned"], 0)
            self.assertEqual({row["chunk_url"] for row in rows_pruned},
                             {"https://static.example.test/a.js"})
            con = sqlite3.connect(cache)
            cached_paths = [row[0] for row in con.execute("select path from flow_cache")]
            con.close()
            self.assertEqual(len(cached_paths), 1)
            self.assertTrue(cached_paths[0].endswith("a.mitm"))

    def test_cache_append_resume_preserves_sequence_attribution(self):
        doc_same_conn = _flow(
            "https://app.example.test/one",
            body=b"<html>one</html>", response_headers=HTML,
            timestamp=1000.0, client_id="client-1",
        )
        doc_other_conn = _flow(
            "https://app.example.test/two",
            body=b"<html>two</html>", response_headers=HTML,
            timestamp=1020.0, client_id="client-2",
        )
        late_script = _flow(
            "https://app.example.test/assets/late.js", body=b"late",
            request_headers={"Referer": "https://app.example.test/"},
            timestamp=1030.0, client_id="client-1",
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "grow.mitm"
            cache = root / "cache.sqlite"
            _write_flows(path, [doc_same_conn, doc_other_conn])
            rows_first, summary_first = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(rows_first, [])
            self.assertEqual(summary_first["cache_scanned"], 1)
            with path.open("ab") as handle:
                FlowWriter(handle).add(late_script)
            rows_second, summary_second = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_second["cache_resumed"], 1)
            self.assertEqual(summary_second["cache_scanned"], 0)
            self.assertEqual(summary_second["cache_hits"], 0)
            self.assertEqual(len(rows_second), 1)
            row = rows_second[0]
            self.assertEqual(row["route"], "https://app.example.test/one")
            self.assertEqual(row["chunk_url"], "https://app.example.test/assets/late.js")
            self.assertEqual(row["evidence_kind"], "proxy_sequence")
            self.assertIn("age_s=30.000", row["narrowed_from"])
            self.assertIn("client_match=yes", row["narrowed_from"])
            full_rows, _ = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1,
            )
            self.assertEqual(rows_second, full_rows)

    def test_cache_invalidates_on_options_replace_and_truncate(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "flows.mitm"
            cache = root / "cache.sqlite"
            _write_flows(path, [
                _flow("https://www.example.test/a",
                      body=b"<script src='https://static.example.test/a.js'></script>",
                      response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            ])
            rows_default, summary_default = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_default["cache_scanned"], 1)
            self.assertTrue(rows_default)

            rows_options, summary_options = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache, max_chunk_url=10,
            )
            self.assertEqual(summary_options["cache_scanned"], 1)
            self.assertEqual(summary_options["cache_hits"], 0)
            self.assertEqual(rows_options, [])

            old_size = path.stat().st_size
            _write_flows(path, [
                _flow("https://www.example.test/x", body=b"<html>x</html>",
                      response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            ])
            self.assertLess(path.stat().st_size, old_size)
            rows_truncated, summary_truncated = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_truncated["cache_scanned"], 1)
            self.assertEqual(rows_truncated, [])

            replacement = root / "replacement.tmp"
            _write_flows(replacement, [
                _flow("https://www.example.test/replaced",
                      body=b"<script src='/r.js'></script>",
                      response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            ])
            os.replace(replacement, path)
            rows_replaced, summary_replaced = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_replaced["cache_scanned"], 1)
            self.assertEqual({row["route"] for row in rows_replaced},
                             {"https://www.example.test/replaced"})

    def test_known_chunks_change_updates_sha_without_rescanning_cache(self):
        measured_body = b"console.log('measured');"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "flows.mitm"
            cache = root / "cache.sqlite"
            _write_flows(path, [
                _flow("https://www.example.test/page",
                      body=(
                          b"<script src='https://static.example.test/a.js'></script>"
                          b"<script src='https://static.example.test/c.js'></script>"
                      ),
                      response_headers=HTML, timestamp=1000.0, client_id="client-1"),
                _flow("https://static.example.test/a.js", status=304, body=b"",
                      request_headers={"Referer": "https://www.example.test/page"},
                      timestamp=1001.0, client_id="client-1"),
                _flow("https://static.example.test/c.js", body=measured_body,
                      request_headers={"Referer": "https://www.example.test/page"},
                      timestamp=1002.0, client_id="client-1"),
            ])
            rows_no_known, summary_no_known = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_no_known["cache_scanned"], 1)
            by_chunk = {row["chunk_url"]: row for row in rows_no_known}
            self.assertEqual(by_chunk["https://static.example.test/a.js"]["sha256"], "")
            self.assertEqual(
                by_chunk["https://static.example.test/c.js"]["sha256"],
                hashlib.sha256(measured_body).hexdigest(),
            )

            known_path = root / "known.jsonl"
            _write_text(known_path, (
                json.dumps({"chunk_url": "https://static.example.test/a.js",
                            "chunk_sha256": "k" * 64}) + "\n"
                + json.dumps({"chunk_url": "https://static.example.test/c.js",
                              "chunk_sha256": "w" * 64}) + "\n"
            ))
            rows_known, summary_known = js_proxy_provenance.extract_provenance(
                flows=[path], known_chunks=[known_path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_known["cache_hits"], 1)
            self.assertEqual(summary_known["cache_scanned"], 0)
            self.assertEqual(summary_known["cache_resumed"], 0)
            by_chunk = {row["chunk_url"]: row for row in rows_known}
            self.assertEqual(by_chunk["https://static.example.test/a.js"]["sha256"], "k" * 64)
            self.assertEqual(
                by_chunk["https://static.example.test/c.js"]["sha256"],
                hashlib.sha256(measured_body).hexdigest(),
            )
            self.assertEqual(summary_known["counts"].get("known_chunk_sha_fallbacks"), 3)
            full_rows, full_summary = js_proxy_provenance.extract_provenance(
                flows=[path], known_chunks=[known_path], workers=1,
            )
            self.assertEqual(rows_known, full_rows)
            self.assertEqual(summary_known["counts"], full_summary["counts"])

            _write_text(known_path,
                        json.dumps({"chunk_url": "https://static.example.test/a.js",
                                    "chunk_sha256": "z" * 64}) + "\n")
            rows_updated, summary_updated = js_proxy_provenance.extract_provenance(
                flows=[path], known_chunks=[known_path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_updated["cache_hits"], 1)
            by_chunk = {row["chunk_url"]: row for row in rows_updated}
            self.assertEqual(by_chunk["https://static.example.test/a.js"]["sha256"], "z" * 64)
            self.assertEqual(summary_updated["counts"].get("known_chunk_sha_fallbacks"), 2)

    def test_build_provenance_writes_only_when_changed_and_cli_cache(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            flow_path = root / "flows.mitm"
            _write_flows(flow_path, [
                _flow("https://www.example.test/page",
                      body=b"<script src='https://static.example.test/a.js'></script>",
                      response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            ])
            output = root / "proxy.tsv"
            cache = root / "cache.sqlite"
            first = js_proxy_provenance.build_provenance(
                flows=[flow_path], output=output, cache_path=cache, workers=1,
            )
            self.assertTrue(first["changed"])
            self.assertEqual(first["cache_scanned"], 1)
            first_stat = output.stat()
            second = js_proxy_provenance.build_provenance(
                flows=[flow_path], output=output, cache_path=cache, workers=1,
            )
            self.assertFalse(second["changed"])
            self.assertEqual(second["cache_hits"], 1)
            second_stat = output.stat()
            self.assertEqual(second_stat.st_mtime_ns, first_stat.st_mtime_ns)
            self.assertEqual(second_stat.st_ino, first_stat.st_ino)

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = js_proxy_provenance.main([
                    "build", "--flows", str(flow_path), "--output", str(output),
                    "--cache", str(cache), "--workers", "1", "--json",
                ])
            self.assertEqual(code, 0)
            summary = json.loads(stdout.getvalue())
            self.assertFalse(summary["changed"])
            self.assertEqual(summary["cache_hits"], 1)
            self.assertEqual(summary["output"], str(output.resolve()))

    def test_corrupt_partial_tail_reports_failure_and_resumes_after_growth(self):
        first_flow = _flow(
            "https://www.example.test/one",
            body=b"<script src='/a.js'></script>",
            response_headers=HTML, timestamp=1000.0, client_id="client-1",
        )
        second_flow = _flow(
            "https://www.example.test/two",
            body=b"<script src='/b.js'></script>",
            response_headers=HTML, timestamp=1001.0, client_id="client-2",
        )
        first_bytes = _flow_bytes([first_flow])
        second_bytes = _flow_bytes([second_flow])
        split = max(1, len(second_bytes) // 2)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "live.mitm"
            cache = root / "cache.sqlite"
            path.write_bytes(first_bytes + second_bytes[:split])
            rows_partial, summary_partial = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_partial["status"], "completed_with_failures")
            self.assertEqual(summary_partial["flows_failed"], 1)
            self.assertIn("FlowReadException", summary_partial["failed_files"][0]["error"])
            chunks_partial = {row["chunk_url"] for row in rows_partial}
            self.assertIn("https://www.example.test/a.js", chunks_partial)
            self.assertNotIn("https://www.example.test/b.js", chunks_partial)
            con = sqlite3.connect(cache)
            offset, failed = con.execute(
                "select offset, failed from flow_cache"
            ).fetchone()
            con.close()
            self.assertEqual(offset, len(first_bytes))
            self.assertTrue(failed)

            rows_cached, summary_cached = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_cached["status"], "completed_with_failures")
            self.assertEqual(summary_cached["cache_hits"], 0)
            self.assertEqual(summary_cached["cache_resumed"], 1)
            self.assertEqual(rows_cached, rows_partial)

            with path.open("ab") as handle:
                handle.write(second_bytes[split:])
            rows_complete, summary_complete = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_complete["status"], "completed")
            self.assertEqual(summary_complete["failed_files"], [])
            self.assertEqual(summary_complete["cache_resumed"], 1)
            self.assertEqual(summary_complete["cache_scanned"], 0)
            self.assertEqual(
                {row["chunk_url"] for row in rows_complete},
                {"https://www.example.test/a.js", "https://www.example.test/b.js"},
            )
            full_rows, _ = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1,
            )
            self.assertEqual(rows_complete, full_rows)

    def test_failed_cache_row_is_retried_and_transient_failure_recovers(self):
        class FailingReader:
            def __init__(self, handle):
                pass

            def stream(self):
                raise OSError("temporary read failure")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "flows.mitm"
            cache = root / "cache.sqlite"
            _write_flows(path, [
                _flow("https://www.example.test/page",
                      body=b"<script src='https://static.example.test/a.js'></script>",
                      response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            ])
            with patch.object(js_proxy_provenance, "FlowReader", FailingReader):
                rows_failed, summary_failed = js_proxy_provenance.extract_provenance(
                    flows=[path], workers=1, cache_path=cache,
                )
            self.assertEqual(summary_failed["status"], "completed_with_failures")
            self.assertEqual(summary_failed["flows_failed"], 1)
            self.assertIn("temporary read failure",
                          summary_failed["failed_files"][0]["error"])
            self.assertEqual(rows_failed, [])
            con = sqlite3.connect(cache)
            stored_failed = con.execute("select failed from flow_cache").fetchone()[0]
            con.close()
            self.assertTrue(stored_failed)

            rows_recovered, summary_recovered = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_recovered["status"], "completed")
            self.assertEqual(summary_recovered["cache_hits"], 0)
            self.assertEqual(summary_recovered["cache_resumed"], 1)
            self.assertTrue(rows_recovered)
            full_rows, _ = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1,
            )
            self.assertEqual(rows_recovered, full_rows)
            con = sqlite3.connect(cache)
            stored_failed = con.execute("select failed from flow_cache").fetchone()[0]
            con.close()
            self.assertIsNone(stored_failed)

    def test_corrupt_and_incompatible_cache_self_heal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "flows.mitm"
            cache = root / "cache.sqlite"
            _write_flows(path, [
                _flow("https://www.example.test/page",
                      body=b"<script src='https://static.example.test/a.js'></script>",
                      response_headers=HTML, timestamp=1000.0, client_id="client-1"),
            ])
            full_rows, _ = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1,
            )
            self.assertTrue(full_rows)

            cache.write_bytes(b"not a sqlite database")
            rows_garbage, summary_garbage = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(rows_garbage, full_rows)
            self.assertEqual(summary_garbage["cache_scanned"], 1)
            self.assertTrue(cache.is_file())
            _, summary_hit = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_hit["cache_hits"], 1)

            cache.write_bytes(b"still not a sqlite database")
            rows_forced, summary_forced = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache, force=True,
            )
            self.assertEqual(rows_forced, full_rows)
            self.assertEqual(summary_forced["cache_scanned"], 1)

            con = sqlite3.connect(cache)
            con.execute("update flow_cache set counts_json = ?", ("{broken",))
            con.commit()
            con.close()
            rows_malformed, summary_malformed = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(rows_malformed, full_rows)
            self.assertEqual(summary_malformed["cache_scanned"], 1)
            self.assertEqual(summary_malformed["cache_hits"], 0)
            _, summary_hit_again = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_hit_again["cache_hits"], 1)

            cache.unlink()
            con = sqlite3.connect(cache)
            con.execute("create table flow_cache (path text primary key)")
            con.commit()
            con.close()
            rows_incompatible, summary_incompatible = (
                js_proxy_provenance.extract_provenance(
                    flows=[path], workers=1, cache_path=cache,
                )
            )
            self.assertEqual(rows_incompatible, full_rows)
            self.assertEqual(summary_incompatible["cache_scanned"], 1)
            _, summary_healed = js_proxy_provenance.extract_provenance(
                flows=[path], workers=1, cache_path=cache,
            )
            self.assertEqual(summary_healed["cache_hits"], 1)


if __name__ == "__main__":
    unittest.main()
