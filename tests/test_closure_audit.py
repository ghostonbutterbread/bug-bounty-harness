"""Offline contract tests for the read-only closure audit."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path

from agents.closure_audit import audit, classify_closure
from agents.surface_coverage import SurfaceCoverageStore

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "closure_audit.py"


def _invoke(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False,
    )


class ClosureAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.alpha = self._store("alpha")
        self.beta = self._store("beta")

    def _store(self, program: str) -> SurfaceCoverageStore:
        return SurfaceCoverageStore(program, family="web_bounty", lane="web",
                                    root_override=self.root)

    def _row(self, store: SurfaceCoverageStore, *, host: str, surface_key: str,
             class_name: str, status: str, boundary: str, reason: str,
             axes: list[str] | None = None, input_key: str = "q", consumer: str = "html",
             reviewed_version: str = "Chrome 159") -> None:
        surface_id = store.discover(
            kind="route", host=host, surface_key=surface_key, input_key=input_key,
            consumer=consumer, class_name=class_name, source_ref="map/routes.jsonl",
            run_id="map-1", fingerprint="v1",
        )
        if status == "exhausted":
            # Legacy writer alias writes bounded_review; force legacy stored spelling below.
            store.assess(surface_id, class_name=class_name, status="bounded_review",
                         expected_fingerprint="v1", evidence_refs=["A-1"], reason=reason,
                         boundary=boundary, axes=axes or [], agent="tester", run_id="review-1",
                         reopen_when="a new build", reviewed_version=reviewed_version)
            with sqlite3.connect(store.path) as db:
                db.execute("UPDATE assessments SET status='exhausted' WHERE surface_id=? AND class_name=?",
                           (surface_id, class_name))
        elif status in {"no_assessment", "in_progress", "blocked"}:
            if status != "no_assessment":
                store.assess(surface_id, class_name=class_name, status=status,
                             expected_fingerprint="v1", evidence_refs=["A-1"], reason=reason,
                             boundary=boundary, axes=axes or [], reopen_when="fixture ready",
                             agent="tester", run_id="review-1")
        else:
            store.assess(surface_id, class_name=class_name, status=status,
                         expected_fingerprint="v1", evidence_refs=["A-1"], reason=reason,
                         boundary=boundary, axes=axes or [], agent="tester", run_id="review-1",
                         reopen_when="a new build", reviewed_version=reviewed_version)

    def test_stale_closure_is_open_again_and_class_filter_takes_aliases(self) -> None:
        for path in ("/kept", "/changed"):
            self._row(self.alpha, host="a.example", surface_key=path, class_name="dom-xss", status="bounded_review",
                      boundary="encoder", reason="encoded", axes=["quote"])
        self.alpha.discover(kind="route", host="a.example", surface_key="/changed", input_key="q", consumer="html",
                            class_name="dom-xss", source_ref="map/routes.jsonl", run_id="map-2", fingerprint="v2")
        self.assertEqual(self.alpha.brief()["counts"], {"bounded_review": 1, "stale": 1})
        for classes in (None, ["xss"], ["dom_xss"]):
            result = audit(root=self.root, programs=["alpha"], classes=classes)
            self.assertEqual(result["summary"]["closed"], 1)
            self.assertEqual([row["surface_key"] for row in result["candidates"]], ["/kept"])
        self.assertEqual(audit(root=self.root, programs=["alpha"], classes=["sqli"])["summary"]["closed"], 0)

    def test_classification_categories_and_precedence(self) -> None:
        self.assertEqual(classify_closure("parser", "payload can never arrive in this context"), "reasoning")
        self.assertEqual(classify_closure("route", "returns 403"), "enforcer")
        self.assertEqual(classify_closure("route", "endpoint 404, not found"), "absence")
        self.assertEqual(classify_closure("nonce gate", "blocked by CSP filter"), "enforcer")
        self.assertEqual(classify_closure("render path", "reviewed manually"), "unclassified")
        # Reasoning wins over absence/enforcer wording; absence wins over enforcer.
        self.assertEqual(classify_closure("blocked by CSP", "impossible to encode"), "reasoning")
        self.assertEqual(classify_closure("validated 403 gate", "third-party page gone"), "absence")
        for boundary, reason, expected in [
            ("", "must be stripped before render", "reasoning"),
            ("no raw payload can reach the sink", "", "reasoning"),
            ("", "would never execute", "reasoning"),
            ("", "sanitizer rejects", "enforcer"),
            ("", "truncated input", "enforcer"),
            ("", "no longer deployed", "absence"),
        ]:
            with self.subTest(boundary=boundary, reason=reason):
                self.assertEqual(classify_closure(boundary, reason), expected)

    def test_filters_shallow_candidates_and_totals(self) -> None:
        self._row(self.alpha, host="a.example", surface_key="GET /one", class_name="xss",
                  status="bounded_review", boundary="would never render raw",
                  reason="reasoning closure", axes=["quote"])
        self._row(self.alpha, host="a.example", surface_key="GET /two", class_name="xss",
                  status="bounded_review", boundary="route", reason="missing route 404", axes=["quote"])
        self._row(self.alpha, host="a.example", surface_key="GET /three", class_name="xss",
                  status="bounded_review", boundary="CSP nonce gate", reason="blocked by filter",
                  axes=["quote", "entity", "context"])
        self._row(self.alpha, host="a.example", surface_key="GET /four", class_name="xss",
                  status="bounded_review", boundary="sanitizer", reason="encoded output",
                  axes=["quote", "entity"])
        self._row(self.alpha, host="a.example", surface_key="GET /five", class_name="xss",
                  status="bounded_review", boundary="manual review", reason="checked",
                  axes=["quote"])
        self._row(self.alpha, host="a.example", surface_key="GET /six", class_name="xss",
                  status="exhausted", boundary="WAF blocked", reason="legacy closure", axes=["quote"])
        self._row(self.alpha, host="a.example", surface_key="GET /open", class_name="xss",
                  status="in_progress", boundary="sanitizer", reason="still testing", axes=["quote"])
        self._row(self.alpha, host="a.example", surface_key="GET /blocked", class_name="xss",
                  status="blocked", boundary="sanitizer", reason="fixture missing", axes=["quote"])
        self._row(self.alpha, host="a.example", surface_key="GET /none", class_name="xss",
                  status="no_assessment", boundary="sanitizer", reason="", axes=[])
        self._row(self.beta, host="b.example", surface_key="POST /submit", class_name="idor",
                  status="bounded_review", boundary="auth gate denies", reason="403",
                  axes=["object"])

        result = audit(family="web_bounty", lane="web", root=self.root, max_axes=2)
        aliased = audit(family="web", lane="Web", root=self.root, max_axes=2)
        self.assertEqual(aliased["counts"], result["counts"])
        self.assertEqual(aliased["coverage"]["family"], "web_bounty")
        self.assertEqual(aliased["coverage"]["lane"], "web")
        self.assertIs(result["coverage"]["exhaustive"], False)
        self.assertEqual(result["summary"]["closed"], 7)
        self.assertEqual(result["counts"], {
            "reasoning": 1, "absence": 1, "enforcer": 4, "unclassified": 1,
        })
        self.assertEqual(result["summary"]["reopen_total"], 5)
        # shallow: /one (1), /two (1), /four (2), /five (0), /six (1), beta (1) = 6; /three has 3.
        self.assertEqual(result["summary"]["shallow_total"], 6)
        keys = [(row["program"], row["surface_key"], row["class_name"])
                for row in result["candidates"]]
        self.assertEqual(keys, [
            ("alpha", "GET /four", "xss"),
            ("alpha", "GET /one", "xss"),
            ("alpha", "GET /six", "xss"),
            ("beta", "POST /submit", "idor"),
        ])
        candidate = result["candidates"][1]
        self.assertEqual(candidate["status"], "bounded_review")
        self.assertEqual(candidate["classification"], "reasoning")
        self.assertEqual(candidate["axes_count"], 1)
        for field in ("program", "host", "surface_key", "input_key", "consumer",
                      "class_name", "status", "boundary", "reason", "axes_json",
                      "evidence_json", "agent", "classification", "axes_count"):
            self.assertIn(field, candidate)

        filtered = audit(family="web_bounty", lane="web", root=self.root,
                         programs=["beta"], classes=["IDOR"])
        self.assertEqual([row["program"] for row in filtered["candidates"]], ["beta"])
        self.assertEqual(filtered["summary"]["closed"], 1)
        self.assertEqual(filtered["counts"]["enforcer"], 1)
        self.assertEqual(filtered["summary"]["programs"], ["beta"])
        # Legacy exhausted row is included as closed; in_progress/blocked/no_assessment are not.

        class_filtered = audit(family="web_bounty", lane="web", root=self.root,
                               classes=["xss"], max_axes=2)
        self.assertEqual(class_filtered["summary"]["closed"], 6)
        self.assertTrue(all(row["class_name"] == "xss" for row in class_filtered["candidates"]))

        deeper = audit(family="web_bounty", lane="web", root=self.root, max_axes=3)
        self.assertEqual(deeper["summary"]["shallow_total"], 7)
        self.assertIn("GET /three", [row["surface_key"] for row in deeper["candidates"]])

    def test_read_only_and_malformed_axes_json(self) -> None:
        self._row(self.alpha, host="a.example", surface_key="GET /bad", class_name="xss",
                  status="bounded_review", boundary="sanitizer", reason="encoded", axes=["quote"])
        with sqlite3.connect(self.alpha.path) as db:
            db.execute("UPDATE assessments SET axes_json='{not-json' WHERE class_name='xss'")
            before_counts = (db.execute("SELECT COUNT(*) FROM surfaces").fetchone()[0],
                             db.execute("SELECT COUNT(*) FROM assessments").fetchone()[0])
        before = self.alpha.path.read_bytes()
        result = audit(family="web_bounty", lane="web", root=self.root)
        self.assertEqual(result["summary"]["closed"], 1)
        self.assertEqual(result["candidates"][0]["axes_count"], 0)
        self.assertEqual(result["candidates"][0]["classification"], "enforcer")
        with sqlite3.connect(self.alpha.path) as db:
            after_counts = (db.execute("SELECT COUNT(*) FROM surfaces").fetchone()[0],
                            db.execute("SELECT COUNT(*) FROM assessments").fetchone()[0])
        self.assertEqual(before_counts, after_counts)
        self.assertEqual(self.alpha.path.read_bytes(), before)
        # Connecting read-only refuses writes for the same store.
        uri = self.alpha.path.resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True) as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM assessments")

    def test_legacy_schema_missing_columns_defaults(self) -> None:
        path = (self.root / "web_bounty" / "legacy" / "web" / "ledgers" /
                "surface_coverage.sqlite")
        path.parent.mkdir(parents=True)
        with sqlite3.connect(path) as db:
            db.executescript("""
                CREATE TABLE surfaces (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, host TEXT NOT NULL,
                    surface_key TEXT NOT NULL, source_ref TEXT NOT NULL, run_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
                );
                CREATE TABLE assessments (
                    surface_id TEXT NOT NULL, class_name TEXT NOT NULL, status TEXT NOT NULL,
                    reason TEXT NOT NULL, axes_json TEXT NOT NULL
                );
                INSERT INTO surfaces VALUES ('S-1','route','legacy.example','GET /old',
                    'map.jsonl','r1','v1','now','now');
                INSERT INTO surfaces VALUES ('S-2','route','legacy.example','GET /new',
                    'map.jsonl','r1','v1','now','now');
                INSERT INTO assessments VALUES ('S-1','xss','exhausted','blocked by CSP gate',
                    '["quote"]');
                INSERT INTO assessments VALUES ('S-2','xss','bounded_review','in progress', '[]');
            """)
            # S-2 is not a closed status; legacy missing columns must not crash.
            db.execute("UPDATE assessments SET status='in_progress' WHERE surface_id='S-2'")
        result = audit(family="web_bounty", lane="web", root=self.root)
        self.assertEqual(result["summary"]["closed"], 1)
        row = result["candidates"][0]
        self.assertEqual(row["program"], "legacy")
        self.assertEqual(row["host"], "legacy.example")
        self.assertEqual(row["surface_key"], "GET /old")
        self.assertEqual(row["input_key"], "")
        self.assertEqual(row["consumer"], "")
        self.assertEqual(row["boundary"], "")
        self.assertEqual(row["evidence_json"], "[]")
        self.assertEqual(row["agent"], "")
        self.assertEqual(row["status"], "exhausted")
        self.assertEqual(row["axes_count"], 1)

    def test_browser_recheck_lists_only_browser_closures_not_tested_there(self) -> None:
        for key, boundary, version in (
            ("GET /csp-159", "CSP strict-dynamic blocks the handler", "Chrome 159"),
            ("GET /csp-156", "CSP strict-dynamic blocks the handler", "Chromium/156.0.8078.49"),
            ("GET /encoded", "quote stays encoded", "Chrome 159"),
            ("GET /no-csp", "quote stays encoded; no CSP on this page", "Chrome 159"),
        ):
            self._row(self.alpha, host="a.example", surface_key=key, class_name="xss", status="bounded_review",
                      boundary=boundary, reason="reviewed", axes=["quote"], reviewed_version=version)
        with sqlite3.connect(self.alpha.path) as db:  # a close saved before versions were required
            db.execute("UPDATE assessments SET reviewed_version='' WHERE reviewed_version='Chrome 159'")
        before = self.alpha.path.read_bytes()
        common = ["--root", str(self.root), "--program", "alpha"]
        recheck = json.loads(_invoke(*common, "--browser", "Chrome 156", "--json").stdout)["browser_recheck"]
        self.assertEqual((recheck["total"], [row["surface_key"] for row in recheck["shown"]]), (1, ["GET /csp-159"]))
        text = _invoke(*common, "--browser", "Chrome 157", "--limit", "1").stdout
        self.assertIn("2 found by keyword, showing 1", text)
        self.assertIn("1 more; raise --limit", text)
        bad = _invoke(*common, "--browser", "the desktop app")
        self.assertEqual((bad.returncode, bad.stdout), (2, ""))
        self.assertIn("name and major version", bad.stderr)
        self.assertEqual(self.alpha.path.read_bytes(), before)

    def test_cli_json_markdown_and_errors(self) -> None:
        self._row(self.alpha, host="a.example", surface_key="GET /one", class_name="xss",
                  status="bounded_review", boundary="CSP nonce", reason="blocked", axes=["quote"])
        common = ["--root", str(self.root), "--family", "web_bounty", "--lane", "web"]
        json_result = _invoke(*common, "--json")
        self.assertEqual(json_result.returncode, 0, json_result.stderr)
        data = json.loads(json_result.stdout)
        self.assertEqual(set(data), {"coverage", "summary", "counts", "candidates"})
        self.assertIs(data["coverage"]["exhaustive"], False)
        self.assertEqual(data["summary"]["closed"], 1)
        self.assertEqual(len(data["candidates"]), 1)
        self.assertEqual(data["candidates"][0]["host"], "a.example")

        markdown = _invoke(*common)
        self.assertEqual(markdown.returncode, 0, markdown.stderr)
        self.assertIn("exhaustive: false", markdown.stdout)
        self.assertIn("closed: 1", markdown.stdout)
        self.assertIn("reopen_total: 1", markdown.stdout)
        self.assertIn("GET /one", markdown.stdout)
        self.assertIn("| alpha | a.example | xss |", markdown.stdout)

        # Program and class filters work through the CLI too.
        filtered = _invoke(*common, "--program", "alpha", "--class", "xss,ssrf", "--json")
        self.assertEqual(filtered.returncode, 0, filtered.stderr)
        self.assertEqual(json.loads(filtered.stdout)["summary"]["closed"], 1)
        empty_class = _invoke(*common, "--class", "ssrf", "--json")
        self.assertEqual(empty_class.returncode, 0, empty_class.stderr)
        self.assertEqual(json.loads(empty_class.stdout)["summary"]["closed"], 0)

        missing_root = self.root / "does-not-exist"
        failed = _invoke("--root", str(missing_root), "--family", "web_bounty", "--json")
        self.assertEqual(failed.returncode, 2)
        self.assertNotIn("Traceback", failed.stderr)
        self.assertEqual(len(failed.stderr.strip().splitlines()), 1)
        self.assertIn("missing family root", failed.stderr)

        empty_family = self.root / "empty_shared" / "web_bounty"
        empty_family.mkdir(parents=True)
        failed_empty = _invoke("--root", str(self.root / "empty_shared"), "--json")
        self.assertEqual(failed_empty.returncode, 2)
        self.assertNotIn("Traceback", failed_empty.stderr)
        self.assertEqual(len(failed_empty.stderr.strip().splitlines()), 1)
        self.assertIn("empty family root", failed_empty.stderr)

        bad_axes = _invoke(*common, "--max-axes", "-1")
        self.assertEqual(bad_axes.returncode, 2)
        self.assertEqual(len(bad_axes.stderr.strip().splitlines()), 1)
        self.assertNotIn("Traceback", bad_axes.stderr)


if __name__ == "__main__":
    unittest.main()
