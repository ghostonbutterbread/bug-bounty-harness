#!/usr/bin/env python3
"""Tests for the JS chunk -> route/page mapping normalizer."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from agents import js_chunk_locations


class JsChunkLocationsTests(unittest.TestCase):
    def _write_tsv(self, path: Path, header: list[str], rows: list[dict]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="") as fh:
            fh.write("\t".join(header) + "\n")
            for row in rows:
                fh.write("\t".join(str(row.get(name, "")) for name in header) + "\n")

    def test_build_merges_route_chunks_and_chunk_origin_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            route_tsv = root / "route-chunk-candidates.tsv"
            origin_tsv = root / "chunk-origin.tsv"
            self._write_tsv(route_tsv, [
                "page_key", "route", "evidence_kind", "build_id", "runtime_file", "chunk_id",
                "closure_role", "chunk_url", "sha256", "bytes", "sink_sites", "source_sites",
                "sink_families", "source_families", "metadata_present", "narrowed_from",
            ], [
                {"page_key": "www:design", "route": "https://www.example.test/design/play?x=1",
                 "evidence_kind": "entry_closure", "build_id": "b1", "runtime_file": "r.js",
                 "chunk_id": "10,11", "closure_role": "entry",
                 "chunk_url": "https://static.example.test/web/a.js", "sha256": "a" * 64,
                 "bytes": "100", "sink_sites": "2", "source_sites": "1",
                 "sink_families": "dom_write,eval", "source_families": "url_param",
                 "metadata_present": "yes"},
                {"page_key": "www:learn", "route": "/learn/page", "evidence_kind": "entry_closure",
                 "build_id": "b1", "runtime_file": "r.js", "chunk_id": "12",
                 "closure_role": "dep", "chunk_url": "https://static.example.test/web/b.js",
                 "sha256": "b" * 64, "bytes": "20", "sink_sites": "0", "source_sites": "0",
                 "metadata_present": "yes"},
                {"page_key": "wild:blog.example.test", "route": "/post", "evidence_kind": "entry_closure",
                 "build_id": "b2", "chunk_url": "https://static.example.test/web/c.js",
                 "sha256": "c" * 64, "bytes": "30", "metadata_present": "yes"},
            ])
            self._write_tsv(origin_tsv, [
                "build_ids", "runtime_file", "runtime_url", "chunk_id", "filename", "url", "sha256",
                "bytes", "sink_sites", "source_sites", "sink_families", "source_families",
                "metadata_present", "provenance_pages",
            ], [
                {"build_ids": "b1;b1-alt", "runtime_url": "https://static.example.test/web/r.js",
                 "chunk_id": "10", "filename": "a.js",
                 "url": "https://static.example.test/web/a.js", "sha256": "a" * 64,
                 "bytes": "100", "sink_sites": "2", "source_sites": "1",
                 "metadata_present": "yes", "provenance_pages": "https://www.example.test/"},
                {"build_ids": "b1", "runtime_url": "https://static.example.test/web/r.js",
                 "chunk_id": "13", "filename": "d.js",
                 "url": "https://static.example.test/web/d.js", "sha256": "d" * 64,
                 "bytes": "40", "metadata_present": "yes",
                 "provenance_pages": "https://www.example.test/login/,https://www.example.test/"},
            ])
            rows, summary = js_chunk_locations.build_records(
                route_chunks=[route_tsv], chunk_origin=[origin_tsv], provenance_sqlite=[],
            )
            self.assertEqual(summary["rows"], len(rows))
            self.assertGreaterEqual(summary["routes"], 4)
            by_key = {(r["route_url"], r["chunk_url"]): r for r in rows}
            entry = by_key[("https://www.example.test/design/play?x=1",
                            "https://static.example.test/web/a.js")]
            self.assertEqual(entry["evidence_kind"], "entry_closure")
            self.assertEqual(entry["build_ids"], ["b1", "b1-alt"])
            self.assertEqual(entry["provenance_pages"], ["https://www.example.test/"])
            self.assertEqual(entry["chunk_path_key"], "/web/a.js")
            self.assertIn(("https://www.example.test/learn/page",
                           "https://static.example.test/web/b.js"), by_key)
            self.assertIn(("https://blog.example.test/post",
                           "https://static.example.test/web/c.js"), by_key)
            self.assertIn(("https://www.example.test/", "https://static.example.test/web/d.js"), by_key)
            self.assertIn(("https://www.example.test/login/", "https://static.example.test/web/d.js"), by_key)

            out = root / "recon/js/chunk_locations.jsonl"
            js_chunk_locations._write_jsonl(out, rows)
            loaded = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(loaded), len(rows))

    def test_provenance_sqlite_rows_are_read(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "js_provenance.sqlite"
            con = sqlite3.connect(db)
            con.execute(
                "create table js_provenance (js_url text, sha256 text, source text, page_url text, "
                "document_url text, page_context text, run_id text, timestamp text, status integer)"
            )
            con.execute(
                "insert into js_provenance values (?,?,?,?,?,?,?,?,?)",
                ("https://static.example.test/web/a.js", "a" * 64, "browser", "/ignored",
                 "https://www.example.test/design", "proxy-observed", "run1",
                 "2026-12-21T00:00:00Z", 200),
            )
            con.execute(
                "insert into js_provenance values (?,?,?,?,?,?,?,?,?)",
                ("https://static.example.test/web/b.js", "b" * 64, "browser", "", "", "", "", "", None),
            )
            con.commit()
            con.close()
            rows, summary = js_chunk_locations.build_records(
                route_chunks=[], chunk_origin=[], provenance_sqlite=[db],
            )
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["route_url"], "https://www.example.test/design")
            self.assertEqual(rows[0]["provenance_source"], "browser")
            self.assertEqual(summary["skipped"].get("invalid_provenance_row"), 1)

    def test_empty_sha_proxy_row_merges_with_existing_rich_row_both_orders(self):
        header = [
            "page_key", "route", "evidence_kind", "build_id", "runtime_file", "chunk_id",
            "closure_role", "chunk_url", "sha256", "bytes", "sink_sites", "source_sites",
            "sink_families", "source_families", "metadata_present", "narrowed_from",
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            existing = root / "route.tsv"
            proxy = root / "proxy.tsv"
            self._write_tsv(existing, header, [{
                "page_key": "wild:www.example.test",
                "route": "https://www.example.test/design/play",
                "evidence_kind": "entry_closure",
                "build_id": "b1", "runtime_file": "r.js", "chunk_id": "c1",
                "closure_role": "entry",
                "chunk_url": "https://static.example.test/web/a.js",
                "sha256": "a" * 64, "bytes": "100",
                "sink_sites": "2", "source_sites": "1",
                "sink_families": "dom_write", "source_families": "url_param",
                "metadata_present": "yes", "narrowed_from": "existing",
            }])
            self._write_tsv(proxy, header, [{
                "page_key": "proxy:www.example.test",
                "route": "https://www.example.test/design/play",
                "evidence_kind": "proxy_html_script",
                "chunk_url": "https://static.example.test/web/a.js",
                "sha256": "",
                "narrowed_from": "flow=flows.mitm;evidence=proxy_html_script",
            }])
            forward, _ = js_chunk_locations.build_records(
                route_chunks=[existing, proxy], chunk_origin=[], provenance_sqlite=[],
            )
            reverse, _ = js_chunk_locations.build_records(
                route_chunks=[proxy, existing], chunk_origin=[], provenance_sqlite=[],
            )
            self.assertEqual(forward, reverse)
            self.assertEqual(len(forward), 1)
            row = forward[0]
            self.assertEqual(row["evidence_kind"], "entry_closure")
            self.assertEqual(row["chunk_sha256"], "a" * 64)
            self.assertEqual(row["chunk_id"], "c1")
            self.assertEqual(row["closure_role"], "entry")
            self.assertEqual(row["build_id"], "b1")
            self.assertEqual(row["runtime_file"], "r.js")
            self.assertEqual(row["bytes"], 100)
            self.assertEqual(row["sink_sites"], 2)
            self.assertEqual(row["source_sites"], 1)
            self.assertEqual(row["sink_families"], ["dom_write"])
            self.assertEqual(row["source_families"], ["url_param"])
            self.assertEqual(row["metadata_present"], "yes")
            self.assertEqual(row["narrowed_from"], "existing")
            self.assertEqual(row["page_key"], "wild:www.example.test")

    def test_empty_sha_existing_row_filled_from_proxy_sha_both_orders(self):
        header = [
            "page_key", "route", "evidence_kind", "build_id", "runtime_file", "chunk_id",
            "closure_role", "chunk_url", "sha256", "bytes", "sink_sites", "source_sites",
            "sink_families", "source_families", "metadata_present", "narrowed_from",
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            existing = root / "route.tsv"
            proxy = root / "proxy.tsv"
            self._write_tsv(existing, header, [{
                "page_key": "wild:www.example.test",
                "route": "https://www.example.test/design/play",
                "evidence_kind": "html_script",
                "build_id": "b2", "runtime_file": "r2.js", "chunk_id": "c2",
                "closure_role": "html_script",
                "chunk_url": "https://static.example.test/web/b.js",
                "sha256": "", "bytes": "55",
                "sink_sites": "3", "source_sites": "4",
                "sink_families": "eval", "source_families": "postmessage",
                "metadata_present": "yes", "narrowed_from": "existing",
            }])
            self._write_tsv(proxy, header, [{
                "page_key": "proxy:www.example.test",
                "route": "https://www.example.test/design/play",
                "evidence_kind": "proxy_html_script",
                "chunk_url": "https://static.example.test/web/b.js",
                "sha256": "b" * 64,
                "narrowed_from": "flow=flows.mitm;evidence=proxy_html_script",
            }])
            forward, _ = js_chunk_locations.build_records(
                route_chunks=[existing, proxy], chunk_origin=[], provenance_sqlite=[],
            )
            reverse, _ = js_chunk_locations.build_records(
                route_chunks=[proxy, existing], chunk_origin=[], provenance_sqlite=[],
            )
            self.assertEqual(forward, reverse)
            self.assertEqual(len(forward), 1)
            row = forward[0]
            self.assertEqual(row["evidence_kind"], "html_script")
            self.assertEqual(row["chunk_sha256"], "b" * 64)
            self.assertEqual(row["chunk_id"], "c2")
            self.assertEqual(row["closure_role"], "html_script")
            self.assertEqual(row["build_id"], "b2")
            self.assertEqual(row["runtime_file"], "r2.js")
            self.assertEqual(row["bytes"], 55)
            self.assertEqual(row["sink_sites"], 3)
            self.assertEqual(row["source_sites"], 4)
            self.assertEqual(row["sink_families"], ["eval"])
            self.assertEqual(row["source_families"], ["postmessage"])
            self.assertEqual(row["metadata_present"], "yes")
            self.assertEqual(row["narrowed_from"], "existing")

    def test_higher_priority_record_preserves_existing_rich_fields(self):
        header = [
            "page_key", "route", "evidence_kind", "build_id", "runtime_file", "chunk_id",
            "closure_role", "chunk_url", "sha256", "bytes", "sink_sites", "source_sites",
            "sink_families", "source_families", "metadata_present", "narrowed_from",
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rich = root / "rich.tsv"
            high = root / "high.tsv"
            sha = "c" * 64
            self._write_tsv(rich, header, [{
                "page_key": "wild:www.example.test",
                "route": "https://www.example.test/learn",
                "evidence_kind": "html_script",
                "build_id": "b3", "runtime_file": "r3.js", "chunk_id": "c3",
                "closure_role": "html_script",
                "chunk_url": "https://static.example.test/web/c.js",
                "sha256": sha, "bytes": "77",
                "sink_sites": "5", "source_sites": "6",
                "sink_families": "dom_write", "source_families": "url_param",
                "metadata_present": "yes", "narrowed_from": "rich",
            }])
            self._write_tsv(high, header, [{
                "page_key": "proxy:www.example.test",
                "route": "https://www.example.test/learn",
                "evidence_kind": "entry_closure",
                "chunk_url": "https://static.example.test/web/c.js",
                "sha256": sha,
            }])
            forward, _ = js_chunk_locations.build_records(
                route_chunks=[rich, high], chunk_origin=[], provenance_sqlite=[],
            )
            reverse, _ = js_chunk_locations.build_records(
                route_chunks=[high, rich], chunk_origin=[], provenance_sqlite=[],
            )
            self.assertEqual(forward, reverse)
            self.assertEqual(len(forward), 1)
            row = forward[0]
            self.assertEqual(row["evidence_kind"], "entry_closure")
            self.assertEqual(row["chunk_id"], "c3")
            self.assertEqual(row["closure_role"], "html_script")
            self.assertEqual(row["build_id"], "b3")
            self.assertEqual(row["runtime_file"], "r3.js")
            self.assertEqual(row["bytes"], 77)
            self.assertEqual(row["sink_sites"], 5)
            self.assertEqual(row["source_sites"], 6)
            self.assertEqual(row["sink_families"], ["dom_write"])
            self.assertEqual(row["source_families"], ["url_param"])
            self.assertEqual(row["metadata_present"], "yes")
            self.assertEqual(row["narrowed_from"], "rich")

    def test_empty_sha_merge_scales_with_many_rows(self):
        """Five times the rows costs about five times the CPU; a pairwise merge costs 25."""
        sha = "a" * 64

        def cpu_seconds(count: int) -> float:
            with tempfile.TemporaryDirectory() as td:
                tsv = Path(td) / "many-routes.tsv"
                with tsv.open("w", encoding="utf-8", newline="") as fh:
                    fh.write("route\tevidence_kind\tchunk_url\tsha256\n")
                    for kind, row_sha in (("entry_closure", sha), ("proxy_html_script", "")):
                        for index in range(count):
                            fh.write(
                                f"https://www.example.test/page/{index}\t"
                                f"{kind}\thttps://static.example.test/chunk-{index}.js\t{row_sha}\n"
                            )
                # CPU time, not the clock: a busy machine must not decide this test.
                started = time.process_time()
                rows, summary = js_chunk_locations.build_records(
                    route_chunks=[tsv], chunk_origin=[], provenance_sqlite=[],
                )
                elapsed = time.process_time() - started
            self.assertEqual(len(rows), count)
            self.assertEqual(summary["rows"], count)
            self.assertTrue(all(row["chunk_sha256"] == sha for row in rows))
            self.assertTrue(all(row["evidence_kind"] == "entry_closure" for row in rows))
            return elapsed

        small = min(cpu_seconds(2_000) for _ in range(3))
        large = min(cpu_seconds(10_000) for _ in range(2))
        self.assertLess(large / small, 12, f"{small:.3f}s for 2,000 rows, {large:.3f}s for 10,000")

    def test_cli_writes_default_lane_output(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tsv = root / "routes.tsv"
            self._write_tsv(tsv, ["route", "chunk_url", "sha256"], [
                {"route": "https://www.example.test/home",
                 "chunk_url": "https://static.example.test/web/a.js", "sha256": "a" * 64},
            ])
            code = js_chunk_locations.main([
                "build", "--root", str(root), "--route-chunks", str(tsv), "--json",
            ])
            self.assertEqual(code, 0)
            out = root / "recon/js/chunk_locations.jsonl"
            self.assertTrue(out.is_file())
            rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(rows[0]["route_url"], "https://www.example.test/home")


if __name__ == "__main__":
    unittest.main()
