"""Tests for agents.manual_hunter."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from agents.coverage_store import CoverageStore
from agents.snapshot_identity import get_snapshot_identity
from agents.manual_hunter import (
    ManualHunter,
    NotYetExploitableError,
    _explicit_class,
    parse_finding_text,
    _build_hunt_context,
    _build_subagent_handoff_bundle,
    main,
)
from agents.shared_brain import build_index, save_index
from agents.finding_report import register
from agents.storage_resolver import resolve_storage
from bounty_core.ledger import patch_finding_by_fid


class ManualHunterTests(unittest.TestCase):
    def test_list_prefixed_explicit_unknown_overrides_keyword_inference(self) -> None:
        base = "File: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nReview Tier: CONFIRMED\nDescription: DOM XSS was not observed.\n"
        for marker in ("+", "1.", "2)"):
            with self.subTest(marker=marker), patch("sys.stderr", new_callable=io.StringIO) as warning:
                finding = parse_finding_text(base + f"{marker} Class: unknown\n", source_label="fixture", family="binaries", lane="apk").finding
                self.assertEqual(finding["class_name"], "unknown")
                self.assertFalse(finding["class_inferred"])
                self.assertEqual(warning.getvalue(), "")

    def test_list_class_alias_markup_nesting_and_fences(self) -> None:
        base = "File: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nReview Tier: CONFIRMED\nDescription: DOM XSS was not observed.\n"
        for marker in ("+", "1.", "2)"):
            for field in ("**Class:** Broken_Access Control", "**Class: Broken_Access Control**", "**Class**: Broken_Access Control"):
                with self.subTest(marker=marker, field=field):
                    text = (base + "- Outer\n    - Inner\n      " + marker + " " + field + "\n"
                            "      + Discovered During Class Pass: broken-access-control\n"
                            "      - ```\n        Class: ssrf\n        ```\n")
                    finding = parse_finding_text(text, source_label="fixture", family="binaries", lane="apk").finding
                    self.assertEqual(finding["class_name"], "broken-access-control")
                    self.assertFalse(finding["class_inferred"])

    def test_list_class_conflict_fails_before_direct_report_write(self) -> None:
        for marker in ("+", "1.", "2)"):
            with self.subTest(marker=marker):
                note = self.tmp / "conflicting-list-class.md"
                note.write_text("File: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned fixture.\nClass: idor\n" + marker + " Class: ssrf\n")
                with self.assertRaisesRegex(ValueError, "Conflicting Class"):
                    main([self.program, "--lane", "apk", "--from-file", str(note)])
                self.assertFalse(self._ledger_path().exists())
                self.assertFalse(list(self.home.rglob("EVIDENCE.md")))

    def test_existing_nonclass_field_prefixes_keep_working(self) -> None:
        note = ("- File: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n* **Severity:** HIGH\n- Source: owned source\n"
                "* Sink: owned sink\n- Review Tier: CONFIRMED\n"
                "- Description: Owned fixture.\n+ Class: unknown\n")
        finding = parse_finding_text(note, source_label="fixture", family="binaries", lane="apk").finding
        self.assertEqual((finding["file"], finding["severity"], finding["source"], finding["sink"], finding["review_tier"], finding["description"]),
                         ("src/a.py", "HIGH", "owned source", "owned sink", "CONFIRMED", "Owned fixture."))

    def test_fence_opening_on_list_item_does_not_conflict_with_class(self) -> None:
        note = "File: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nReview Tier: CONFIRMED\nDescription: Fixture.\n- ```\n  Class: ssrf\n  ```\nClass: idor\n"
        finding = parse_finding_text(note, source_label="fixture", family="binaries", lane="apk").finding
        self.assertEqual(finding["class_name"], "idor")

    def test_list_continuation_prose_is_not_indented_code(self) -> None:
        base = "File: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nReview Tier: CONFIRMED\nDescription: Fixture.\n"
        with patch("sys.stderr", new_callable=io.StringIO):
            finding = parse_finding_text(base + "- Example:\n    SSRF is in this prose.\n", source_label="fixture", family="binaries", lane="apk").finding
        self.assertEqual(finding["class_name"], "ssrf")
        finding = parse_finding_text(base + "- Example:\n    Class: idor\n", source_label="fixture", family="binaries", lane="apk").finding
        self.assertEqual(finding["class_name"], "idor")

    def test_nested_list_and_quoted_list_fences_close_in_their_container(self) -> None:
        for code in (
            "- Outer\n    - ```\n      Class: ssrf\n      ```\n",
            "> - ```\n>   Class: ssrf\n>   ```\n",
            "1. ```\n   Class: ssrf\n   ```\n",
        ):
            with self.subTest(code=code):
                self.assertEqual(_explicit_class(code + "Class: idor\n")[0], "idor")
        nested = "- Outer\n    - ```\n      Class: ssrf\n      ```\n      Class: idor\n"
        self.assertEqual(_explicit_class(nested)[0], "idor")

    def test_list_fence_mismatch_and_container_end_are_safe(self) -> None:
        examples = (
            "- ````\n  Class: ssrf\n  ```\n  SSRF\n  ````\n  Class: idor\n",
            "> - ~~~\n>   Class: ssrf\n>   ```\nClass: idor\n",
            "- ```\n  Class: ssrf\nClass: idor\n",
        )
        for example in examples:
            with self.subTest(example=example):
                self.assertEqual(_explicit_class(example)[0], "idor")

    def test_blockquote_fenced_code_does_not_affect_class(self) -> None:
        base = "Title: Fixture\nFile: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nReview Tier: CONFIRMED\nDescription: Safe fixture.\n"
        for code in (
            "> ```\n> SSRF example\n> ```\n",
            "> > ~~~\n> > Class: ssrf\n> > ~~~\n",
            "> ```\n> Class: ssrf\n> ```\n",
        ):
            with self.subTest(code=code), patch("sys.stderr", new_callable=io.StringIO):
                finding = parse_finding_text(base + code, source_label="fixture", family="binaries", lane="apk").finding
                self.assertEqual(finding["class_name"], "unknown")
                finding = parse_finding_text(base + code + "Class: idor\n", source_label="fixture", family="binaries", lane="apk").finding
                self.assertEqual(finding["class_name"], "idor")

    def test_unclosed_and_mismatched_quote_fences_end_at_container_boundary(self) -> None:
        base = "File: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nReview Tier: CONFIRMED\nDescription: Safe fixture.\n"
        examples = (
            "> ````\n> Class: ssrf\n> ```\n> ssrf\n",
            "> > ~~~\n> > Class: ssrf\n> > ```\n> > ssrf\n",
            "> - Example:\n>     ```\n>     Class: ssrf\n>     ssrf\n",
        )
        for example in examples:
            with self.subTest(example=example), patch("sys.stderr", new_callable=io.StringIO):
                finding = parse_finding_text(base + example, source_label="fixture", family="binaries", lane="apk").finding
                self.assertEqual(finding["class_name"], "unknown")
                finding = parse_finding_text(base + example + "Class: idor\n", source_label="fixture", family="binaries", lane="apk").finding
                self.assertEqual(finding["class_name"], "idor")

    def test_blockquoted_prose_remains_available_for_class_inference(self) -> None:
        note = "File: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nReview Tier: CONFIRMED\nDescription: Safe fixture.\n> SSRF example in prose.\n"
        with patch("sys.stderr", new_callable=io.StringIO):
            finding = parse_finding_text(note, source_label="fixture", family="binaries", lane="apk").finding
        self.assertEqual(finding["class_name"], "ssrf")

    def test_class_heading_accepts_single_inline_code_token(self) -> None:
        self.assertEqual(_explicit_class("## Class\n`idor`\n")[0], "idor")
        self.assertEqual(_explicit_class("## Class: `custom/v1`\n")[0], "custom/v1")
        with self.assertRaisesRegex(ValueError, "Ambiguous Class"):
            _explicit_class("## Class\n`narrative sentence`\n")

    def test_unclosed_list_fence_ends_with_list_container(self) -> None:
        self.assertEqual(_explicit_class("- Example:\n    ```\n    Class: ssrf\nClass: idor\n")[0], "idor")

    def test_leading_indented_code_not_class_in_direct_note(self) -> None:
        note = "    Class: ssrf\nTitle: Fixture\nFile: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nClass: idor\nDescription: Fixture.\nReview Tier: CONFIRMED\n"
        parsed = parse_finding_text(note, source_label="fixture", family="binaries", lane="apk")
        self.assertEqual(parsed.finding["class_name"], "idor")

    def test_ordinary_note_fields_survive_fenced_metadata(self) -> None:
        note = ("Title: Fixture\nFile: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nClass: unknown\nSeverity: LOW\n"
                "Source: origin\nSink: destination\nReview Tier: CONFIRMED\n"
                "Description: Plain finding.\n```\nClass: ssrf\nReview Tier: DORMANT_ACTIVE\n```\n")
        finding = parse_finding_text(note, source_label="fixture", family="binaries", lane="apk").finding
        self.assertEqual((finding["class_name"], finding["severity"], finding["source"], finding["sink"], finding["review_tier"]),
                         ("unknown", "LOW", "origin", "destination", "CONFIRMED"))

    def test_class_ignores_indented_and_nested_code(self) -> None:
        for example in (
            "    Class: ssrf\n",
            "\tClass: ssrf\n",
            "- Example:\n    ```\n    Class: ssrf\n    ```\n",
            "- Example:\n    ~~~\n  Class: ssrf\n    ~~~\n",
        ):
            with self.subTest(example=example):
                self.assertEqual(_explicit_class(example + "Class: idor\n")[0], "idor")

    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.tmp = Path(self.tempdir.name)
        self.home = self.tmp / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.target_root = self.tmp / "workspace" / "source"
        (self.target_root / ".webpack" / "renderer").mkdir(parents=True, exist_ok=True)
        (self.target_root / ".webpack" / "renderer" / "preload.js").write_text(
            "\n".join(
                [
                    "function execSqliteStatement(sql) {",
                    "  return database.exec(sql);",
                    "}",
                    "window.addEventListener('message', (event) => {",
                    "  port.send(event.data.sql);",
                    "});",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        self.program = "notion"
        self.home_patcher = patch.dict(os.environ, {"HOME": str(self.home)})
        self.home_patcher.start()
        self.addCleanup(self.home_patcher.stop)

        index = build_index(self.target_root, self.program)
        save_index(index, self.program, family="binaries", lane="apk")

    def _storage(self):
        return resolve_storage(self.program, family="binaries", lane="apk", create=False)

    def _ledger_path(self) -> Path:
        return self._storage().ledgers_root / "ledger.json"

    def _coverage_path(self) -> Path:
        return self._storage().ledgers_root / "coverage.json"

    def _report_index_paths(self) -> list[Path]:
        return sorted(self._storage().reports_root.glob("*/*/index.md"))

    def test_from_file_ingests_then_dedupes_without_static_auto_review(self) -> None:
        note_path = self.tmp / "test_finding.md"
        note_path.write_text(
            "\n".join(
                [
                    "Title: SQLite injection via exposed IPC port",
                    "Type: arbitrary SQL execution",
                    "Class: native-module-abuse",
                    "Severity: HIGH",
                    "File: .webpack/renderer/preload.js:4",
                    "Source: renderer postMessage -> IPC port",
                    "Sink: execSqliteStatement()",
                    "Trust Boundary: renderer -> main process (IPC)",
                    "Flow: postMessage with SQL -> port.send -> execSqliteStatement",
                    "Attacker gets: arbitrary SQL against the app's local database",
                    "Attacker needs: the user to open one attacker-supplied document",
                    "Proof: an owned document's postMessage ran a SELECT through the bridge",
                    "Description: The preload bridge exposes a SQLite connection that accepts arbitrary SQL.",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        first_stdout = io.StringIO()
        with redirect_stdout(first_stdout):
            rc = main([self.program, "--lane", "apk", "--from-file", str(note_path)])
        self.assertEqual(rc, 0, first_stdout.getvalue())
        self.assertIn("Added finding D01", first_stdout.getvalue())

        ledger_payload = json.loads(self._ledger_path().read_text(encoding="utf-8"))
        self.assertEqual(len(ledger_payload["findings"]), 1)
        self.assertEqual(ledger_payload["findings"][0]["fid"], "D01")
        packet = Path(ledger_payload["findings"][0]["report_dir"])
        self.assertTrue((packet / "EVIDENCE.md").is_file())
        self.assertIn("## Claim and status", (packet / "EVIDENCE.md").read_text(encoding="utf-8"))
        self.assertFalse((packet / "REPORT.md").exists())
        self.assertFalse((packet / "SUBMISSION.md").exists())
        self.assertEqual(Path(ledger_payload["findings"][0]["evidence_path"]), packet / "EVIDENCE.md")
        self.assertFalse(ledger_payload["findings"][0].get("report_path"))
        self.assertEqual(ledger_payload["findings"][0]["class_name"], "native-module-abuse")

        report_files = sorted(self._storage().reports_root.rglob("*.md"))
        self.assertTrue(report_files)
        report_text = "\n".join(path.read_text(encoding="utf-8") for path in report_files)
        self.assertIn("SQLite injection via exposed IPC port", report_text)
        self.assertIn("execSqliteStatement()", ledger_payload["findings"][0]["sink"])
        self.assertFalse(list(self._storage().reports_root.glob("confirmed/[0-9][0-9]-[0-9][0-9]-[0-9][0-9][0-9][0-9]/index.md")))
        self.assertFalse(list(self._storage().reports_root.glob("dormant/[0-9][0-9]-[0-9][0-9]-[0-9][0-9][0-9][0-9]/index.md")))
        self.assertFalse(list(self._storage().reports_root.glob("novel/[0-9][0-9]-[0-9][0-9]-[0-9][0-9][0-9][0-9]/index.md")))

        self.assertFalse(self._coverage_path().exists(), "a finding is not a completed file/class review")

        second_stdout = io.StringIO()
        with redirect_stdout(second_stdout):
            rc = main([self.program, "--lane", "apk", "--from-file", str(note_path)])
        self.assertEqual(rc, 1, second_stdout.getvalue())
        self.assertIn("Duplicate: D01 overlaps with SQLite injection via exposed IPC port", second_stdout.getvalue())

        ledger_payload = json.loads(self._ledger_path().read_text(encoding="utf-8"))
        self.assertEqual(len(ledger_payload["findings"]), 1)

    def test_class_heading_links_existing_synthetic_finding(self) -> None:
        note = self.tmp / "synthetic-duplicate.md"
        common = (
            "Title: Synthetic record access\nType: Synthetic record access\n"
            "File: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nReview Tier: CONFIRMED\n"
            "Description: Owned fixture returned a record. DOM XSS was not observed.\n"
        )
        note.write_text(common + "Class: broken-access-control\n", encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note)]), 0)
        note.write_text(common + "## Class\nbroken-access-control\n", encoding="utf-8")
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main([self.program, "--lane", "apk", "--from-file", str(note), "--link-duplicate-comment"])
        self.assertEqual(rc, 1, out.getvalue())
        self.assertIn("Linked duplicate note to D01", out.getvalue())
        ledger = json.loads(self._ledger_path().read_text(encoding="utf-8"))
        self.assertEqual([(f["fid"], f["class_name"]) for f in ledger["findings"]], [("D01", "broken-access-control")])
        comments = (self._storage().ledgers_root / "manual_comments.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(comments), 1)
        self.assertEqual(json.loads(comments[0])["fid"], "D01")
        self.assertIn("## Class\nbroken-access-control", json.loads(comments[0])["raw_note"])

    def test_conflicting_explicit_class_values_fail_before_storage(self) -> None:
        note = self.tmp / "conflicting-class.md"
        common = "Title: Synthetic access\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned fixture.\n"
        for fields in (
            "Class: idor\nClass: dom-xss\n",
            "Class: idor\n## Class\ndom-xss\n",
            "## Class\nidor\nClass: dom-xss\n",
            "## Class\nidor\n## Class\ndom-xss\n",
        ):
            with self.subTest(fields=fields):
                note.write_text(common + fields, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "[Cc]onflicting.*[Cc]lass.*one"):
                    main([self.program, "--lane", "apk", "--from-file", str(note)])
                self.assertFalse(self._ledger_path().exists())

    def test_cli_duplicate_class_heading_uses_real_disposable_ledger(self) -> None:
        note = self.tmp / "cli-note.md"
        root = self.tmp / "cli-root"
        common = "Title: Synthetic access\nType: Synthetic access\nFile: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nReview Tier: CONFIRMED\nDescription: Owned fixture DOM XSS not observed.\n"
        command = [sys.executable, "-m", "agents.manual_hunter", self.program, "--lane", "apk", "--root", str(root), "--from-file", str(note)]
        note.write_text(common + "Class: custom/v1\n")
        first = subprocess.run(command, text=True, capture_output=True, check=False)
        self.assertEqual(first.returncode, 0, first.stderr)
        note.write_text(common + "## Class\ncustom/v1\n")
        second = subprocess.run(command + ["--link-duplicate-comment"], text=True, capture_output=True, check=False)
        self.assertEqual(second.returncode, 1, second.stderr)
        self.assertIn("Linked duplicate note to D01", second.stdout)
        ledger = next(root.rglob("ledger.json"))
        self.assertEqual([f["class_name"] for f in json.loads(ledger.read_text())["findings"]], ["custom/v1"])

    def test_direct_cli_class_conflict_is_actionable_without_traceback(self) -> None:
        note = self.tmp / "conflict.md"
        note.write_text("File: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned fixture.\nClass: idor\nClass: ssrf\n")
        result = subprocess.run(
            [sys.executable, "-m", "agents.manual_hunter", self.program, "--lane", "apk", "--root", str(self.tmp / "cli-root"), "--from-file", str(note)],
            text=True, capture_output=True, env=os.environ.copy(), check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Conflicting Class", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(list((self.tmp / "cli-root").rglob("ledger.json")))

    def test_empty_heading_infers_and_class_alias_conflicts_are_detected(self) -> None:
        from agents.manual_hunter import parse_finding_text
        common = "Title: Synthetic\nFile: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned DOM XSS fixture.\n"
        with patch("sys.stderr", new_callable=io.StringIO) as errors:
            finding = parse_finding_text(common + "## Class\n## Other\n", source_label="fixture", family="binaries", lane="apk").finding
        self.assertEqual(finding["class_name"], "dom-xss")
        self.assertTrue(finding["class_inferred"])
        self.assertIn("inferred", errors.getvalue())
        with self.assertRaisesRegex(ValueError, "Conflicting Class"):
            parse_finding_text(common + "Discovered During Class Pass: idor\nClass: ssrf\n", source_label="fixture", family="binaries", lane="apk")

    def test_class_markup_fences_and_ambiguous_prose(self) -> None:
        from agents.manual_hunter import parse_finding_text
        common = "Title: Synthetic\nFile: src/a.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned DOM XSS fixture.\n"
        for payload in ("## Class: idor\n", "## **Class**\n**idor**\n", "## Class\n- idor\n", "**Class: idor**\n", "```md\nClass: ssrf\n```\nClass: idor\n"):
            with self.subTest(payload=payload):
                finding = parse_finding_text(common + payload, source_label="fixture", family="binaries", lane="apk").finding
                self.assertEqual(finding["class_name"], "idor")
                self.assertFalse(finding["class_inferred"])
        with self.assertRaisesRegex(ValueError, "[Aa]mbiguous.*Class"):
            parse_finding_text(common + "## Class\nThis section intentionally has no classification.\n", source_label="fixture", family="binaries", lane="apk")
        with self.assertRaisesRegex(ValueError, "[Aa]mbiguous.*Class"):
            parse_finding_text(common + "## Class\nNot classified\n", source_label="fixture", family="binaries", lane="apk")

    def test_class_heading_and_field_variants_follow_existing_normalization(self) -> None:
        from agents.manual_hunter import parse_finding_text

        common = "Title: Synthetic access\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned fixture.\n"
        for field in (
            "Class: Broken_Access Control\n", "**Class:** Broken_Access Control\n",
            "**Class**: Broken_Access Control\n", "- Class: Broken_Access Control\n",
            "## Class\n**Broken_Access Control**\n", "### CLASS ###\n\n- Broken_Access Control\n",
            "Class: Broken_Access Control\n## Class\nbroken-access-control\n",
            "Class: Broken_Access Control\nClass:\n",
        ):
            with self.subTest(field=field), patch("sys.stderr", new_callable=io.StringIO) as warning:
                finding = parse_finding_text(common + field, source_label="synthetic", family="binaries", lane="apk").finding
                self.assertEqual(finding["class_name"], "broken-access-control")
                self.assertFalse(finding["class_inferred"])
                self.assertEqual(warning.getvalue(), "")

    def test_class_heading_consumes_only_one_value_line(self) -> None:
        from agents.manual_hunter import parse_finding_text

        note = (
            "Title: Synthetic access\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: First line.\nSecond line.\n## Class\nunknown-custom\n"
            "Follow-up prose is not part of the class.\nImpact: Owned fixture impact.\n"
        )
        finding = parse_finding_text(note, source_label="synthetic", family="binaries", lane="apk").finding
        self.assertEqual(finding["class_name"], "unknown-custom")
        self.assertEqual(finding["description"], "First line.\nSecond line.")
        self.assertIn("Follow-up prose is not part of the class.", finding["review_notes"])
        self.assertEqual(finding["impact"], "Owned fixture impact.")
        self.assertFalse(finding["class_inferred"])

    def test_empty_or_malformed_class_heading_preserves_inference_warning(self) -> None:
        from agents.manual_hunter import parse_finding_text

        for field in ("Class:\n", "## Class\n", "## Class\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n", "## Class\n## Other\n"):
            with self.subTest(field=field), patch("sys.stderr", new_callable=io.StringIO) as warning:
                note = "Title: Synthetic access\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: DOM XSS was not observed.\n" + field
                finding = parse_finding_text(note, source_label="synthetic", family="binaries", lane="apk").finding
                self.assertEqual(finding["class_name"], "dom-xss")
                self.assertTrue(finding["class_inferred"])
                self.assertIn("no 'Class:'", warning.getvalue())

    def test_unknown_explicit_class_is_not_rejected_or_inferred(self) -> None:
        from agents.manual_hunter import parse_finding_text

        for value in ("unknown", "custom/v1", "!? malformed"):
            with self.subTest(value=value), patch("sys.stderr", new_callable=io.StringIO) as warning:
                note = "File: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: DOM XSS was not observed.\nClass: " + value
                finding = parse_finding_text(note, source_label="synthetic", family="binaries", lane="apk").finding
                self.assertEqual(finding["class_name"], value.replace(" ", "-"))
                self.assertFalse(finding["class_inferred"])
                self.assertEqual(warning.getvalue(), "")

    def test_from_file_markdown_class_is_stored_without_bold_markers(self) -> None:
        note = self.tmp / "markdown-class.md"
        note.write_text(
            "Title: Synthetic record access\n**Class:** idor\n"
            "File: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned fixture returned an owned record.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note)]), 0)
        finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(finding["class_name"], "idor")
        self.assertFalse(finding["class_inferred"])

    def test_from_file_markdown_severity_is_normalized(self) -> None:
        note = self.tmp / "markdown-severity.md"
        note.write_text(
            "Title: Synthetic record access\nClass: idor\n**Severity:** HIGH\n"
            "File: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned fixture returned an owned record.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note)]), 0)
        finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["severity_label"], "HIGH")

    def test_from_file_heading_supplies_title_with_explicit_description(self) -> None:
        note = self.tmp / "markdown-heading.md"
        note.write_text(
            "# Synthetic record access\nClass: idor\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: Owned fixture returned an owned record.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note)]), 0)
        finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(finding["title"], "Synthetic record access")
        self.assertEqual(finding["type"], "Synthetic record access")
        self.assertEqual(finding["description"], "Owned fixture returned an owned record.")

    def test_from_file_bold_metadata_preserves_web_route_and_title_precedence(self) -> None:
        note = self.tmp / "web-metadata.md"
        note.write_text(
            "# Synthetic heading\n**Title:** Explicit title\n**Type:** Explicit type\n"
            "**Class:** idor\n**Severity:** P2\n**File:** src/access.py\n"
            "**URL:** https://app.example.test/records/owned?key=one\n"
            "**Description:** Owned fixture returned an owned record.\n"
            "**Scoring Authority:** Test rubric\n"
            "**Attacker gets:** a record owned by the second test account\n"
            "**Attacker needs:** one owned test account\n"
            "**Proof:** the response returned the second account record\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "web", "--from-file", str(note)]), 0)
        storage = resolve_storage(self.program, family="web_bounty", lane="web", create=False)
        finding = json.loads((storage.ledgers_root / "ledger.json").read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(finding["title"], "Explicit title")
        self.assertEqual(finding["type"], "Explicit type")
        self.assertEqual(finding["class_name"], "idor")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["file"], "https://app.example.test/records/owned")
        self.assertEqual(finding["asset"], "https://app.example.test/records/owned")
        self.assertEqual(finding["description"], "Owned fixture returned an owned record.")
        self.assertEqual(finding["scoring_authority"], "Test rubric")

    def test_markdown_preserves_plain_labels_value_format_and_type_precedence(self) -> None:
        from agents.manual_hunter import parse_finding_text

        parsed = parse_finding_text(
            "# Synthetic heading\n**Type**: Explicit type\nClass: idor\n"
            "Severity: HIGH\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: **Important** owned fixture detail.\n",
            source_label="synthetic", family="binaries", lane="apk",
        ).finding
        self.assertEqual(parsed["title"], "Explicit type")
        self.assertEqual(parsed["type"], "Explicit type")
        self.assertEqual(parsed["class_name"], "idor")
        self.assertEqual(parsed["severity"], "HIGH")
        self.assertEqual(parsed["description"], "**Important** owned fixture detail.")

    def test_set_submission_updates_existing_finding(self) -> None:
        note_path = self.tmp / "finding.md"
        note_path.write_text(
            "Title: SQLite injection via exposed IPC port\n"
            "Class: native-module-abuse\n"
            "File: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: Renderer-controlled input reaches SQLite execution.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note_path)]), 0)

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = main(
                [
                    self.program,
                    "--lane",
                    "apk",
                    "--set-submission",
                    "D01",
                    "--submission-state",
                    "submitted",
                    "--submission-report",
                    "H1-123",
                    "--submission-result",
                    "duplicate",
                ]
            )

        self.assertEqual(rc, 0, stdout.getvalue())
        self.assertIn("Submission updated: D01 -> submitted", stdout.getvalue())
        finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(
            finding["submission"],
            {"state": "submitted", "report": "H1-123", "result": "duplicate"},
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(
                main([self.program, "--lane", "apk", "--set-submission", "D01", "--submission-state", "dropped"]),
                0,
            )
        finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(
            finding["submission"],
            {"state": "dropped", "report": "H1-123", "result": "duplicate"},
        )

    def test_confirmed_note_without_attacker_fields_is_refused_as_a_primitive(self) -> None:
        base = "Title: Origin reflected\nClass: cors\nFile: src/api.py\nDescription: The API reflects any Origin.\n"
        fields = {
            "Attacker gets": "another user's saved addresses",
            "Attacker needs": "the victim to visit an attacker page while signed in",
            "Proof": "a cross-origin fetch from an owned page read the second account's addresses",
        }
        for missing in fields:
            note = base + "".join(f"{label}: {value}\n" for label, value in fields.items() if label != missing)
            for tier in ("", "Review Tier: CONFIRMED\n"):
                with self.subTest(missing=missing, explicit=bool(tier)):
                    with self.assertRaisesRegex(NotYetExploitableError, f"'{missing}:'.*MapStore gadget"):
                        parse_finding_text(tier + note, source_label="gate", family="binaries", lane="apk", manual_note=True)

        finding = parse_finding_text(
            base + "".join(f"{label}: {value}\n" for label, value in fields.items()),
            source_label="gate", family="binaries", lane="apk", manual_note=True,
        ).finding
        self.assertEqual(finding["review_tier"], "CONFIRMED")
        self.assertEqual(finding["impact"], fields["Attacker gets"])
        self.assertEqual(finding["exploitability"], fields["Attacker needs"])
        self.assertEqual(finding["poc"], fields["Proof"])

    def test_ordinary_attacker_needs_wording_keeps_a_proven_finding_confirmed(self) -> None:
        base = ("Title: Cross-account read\nClass: idor\nFile: src/api.py\nDescription: Owned fixture.\n"
                "Attacker gets: another tenant's invoices\nProof: account A read account B's invoice\n")
        for needs in ("authenticated access to any free account",
                      "the victim to click a link (user interaction)",
                      "an admin role in their own workspace; the victim may be anyone"):
            with self.subTest(needs=needs):
                finding = parse_finding_text(base + f"Attacker needs: {needs}\n", source_label="gate",
                                             family="binaries", lane="apk", manual_note=True).finding
                self.assertEqual((finding["review_tier"], finding["chain_requirements"]), ("CONFIRMED", ""))
        with self.assertRaisesRegex(NotYetExploitableError, "DORMANT_ACTIVE.*impact-escalation"):
            parse_finding_text(base + "Attacker needs: needs XSS on the dashboard first\n", source_label="gate",
                               family="binaries", lane="apk", manual_note=True)

    def test_edit_cannot_promote_or_blank_past_the_gate(self) -> None:
        note_path = self.tmp / "finding.md"
        note_path.write_text(
            "Title: Origin reflected\nClass: cors\nFile: src/api.py\nDescription: The API reflects any Origin.\n"
            "Attacker gets: another user's saved addresses\nAttacker needs: the victim visits an attacker page\n"
            "Proof: owned page read account B's addresses\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note_path)]), 0)
        patch_path = self.tmp / "patch.json"
        patch_path.write_text(json.dumps({"review_tier": "DORMANT_ACTIVE", "poc": ""}), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_path)]), 0)
        patch_path.write_text(json.dumps({"review_tier": "CONFIRMED"}), encoding="utf-8")
        with self.assertRaises(NotYetExploitableError):
            main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_path)])
        patch_path.write_text(json.dumps({
            "review_tier": "CONFIRMED", "impact": "another user's saved addresses",
            "exploitability": "the victim visits an attacker page", "poc": "owned page read account B's addresses",
        }), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_path)]), 0)
        patch_path.write_text(json.dumps({"poc": ""}), encoding="utf-8")
        with self.assertRaises(NotYetExploitableError):
            main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_path)])

    def test_manual_dormant_notes_are_refused_but_report_resync_is_not(self) -> None:
        primitive = (
            "Title: Origin reflected\nClass: cors\nFile: src/api.py\nReview Tier: DORMANT_ACTIVE\n"
            "Chain Requirements: a way to make the victim's browser send credentials cross-origin\n"
            "Description: The API reflects any Origin.\n"
        )
        for tier in ("DORMANT_ACTIVE", "DORMANT_HYPOTHETICAL"):
            with self.subTest(tier=tier), self.assertRaisesRegex(NotYetExploitableError, "submittable findings only"):
                parse_finding_text(primitive.replace("DORMANT_ACTIVE", tier), source_label="gate",
                                   family="binaries", lane="apk", manual_note=True)
        finding = parse_finding_text(primitive, source_label="sync", family="binaries", lane="apk").finding
        self.assertEqual(finding["review_tier"], "DORMANT_ACTIVE")
        resync = "Title: Origin reflected\nClass: cors\nFile: src/api.py\nDescription: The API reflects any Origin.\n"
        finding = parse_finding_text(resync, source_label="sync", family="binaries", lane="apk").finding
        self.assertEqual(finding["review_tier"], "CONFIRMED")

    def test_set_submission_records_non_paying_outcomes_and_bounty(self) -> None:
        note_path = self.tmp / "finding.md"
        note_path.write_text(
            "Title: Cross-account record read\nClass: idor\nFile: src/access.py\n"
            "Attacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\n"
            "Proof: the response returned the second account record.\nDescription: Owned fixture.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note_path)]), 0)
        for result in ("out_of_scope", "informative", "not_applicable"):
            with self.subTest(result=result), redirect_stdout(io.StringIO()):
                self.assertEqual(main([self.program, "--lane", "apk", "--set-submission", "D01",
                                       "--submission-result", result]), 0)
                finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
                self.assertEqual(finding["submission"], {"state": "submitted", "outcome": result})
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--set-submission", "D01",
                                   "--submission-result", "valid", "--submission-bounty", "750 USD"]), 0)
            self.assertEqual(main([self.program, "--lane", "apk", "--set-submission", "D01"]), 0)
        finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(finding["submission"], {"state": "submitted", "result": "valid", "bounty": "750 USD"})

    def test_set_submission_replaces_a_stored_state_it_does_not_recognise(self) -> None:
        # Only the new value is validated: legacy or agent-written stored states
        # ("raw", "unsubmitted") must not block recording a new one.
        note_path = self.tmp / "finding.md"
        note_path.write_text(
            "Title: SQLite injection via exposed IPC port\n"
            "Class: native-module-abuse\n"
            "File: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: Renderer-controlled input reaches SQLite execution.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note_path)]), 0)
        for stored, expected in (
            ({"state": "raw"}, {"state": "submitted"}),
            ({"state": "unsubmitted", "report": "H1-9", "result": "bogus"}, {"state": "submitted", "report": "H1-9"}),
            # A report an agent stored as a number is kept (as text), like before.
            ({"state": "raw", "report": 123456, "result": " Duplicate "}, {"state": "submitted", "report": "123456", "result": "duplicate"}),
        ):
            with self.subTest(stored=stored):
                ledger = json.loads(self._ledger_path().read_text(encoding="utf-8"))
                ledger["findings"][0]["submission"] = stored
                self._ledger_path().write_text(json.dumps(ledger), encoding="utf-8")
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    rc = main([self.program, "--lane", "apk", "--set-submission", "D01", "--submission-state", "submitted"])
                self.assertEqual(rc, 0, stdout.getvalue())
                finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
                self.assertEqual(finding["submission"], expected)
        # The new value is still validated.
        with self.assertRaises((ValueError, SystemExit)), redirect_stdout(io.StringIO()):
            main([self.program, "--lane", "apk", "--set-submission", "D01", "--submission-state", "raw"])

    def test_operator_submission_follows_frozen_packet_without_moving_evidence(self) -> None:
        note_path = self.tmp / "finding.md"
        note_path.write_text(
            "Title: SQLite injection via exposed IPC port\n"
            "Class: native-module-abuse\n"
            "Severity: HIGH\n"
            "File: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: Owned fixture reached SQLite execution.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note_path)]), 0)
        finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        packet = Path(finding["report_dir"])
        self.assertEqual(packet.name, "D01-sqlite-injection-via-exposed-ipc-port")
        evidence = packet / "EVIDENCE.md"
        self.assertTrue(evidence.is_file())
        report = packet / "app-example-sqlite-injection-D01.md"
        report.write_text("# Controlled fixture\n\nOne physical paragraph line.\n", encoding="utf-8")
        self.assertEqual(register(self.program, "D01", report, lane="apk")["report_path"], str(report))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--set-submission", "D01",
                                   "--submission-state", "submitted"]), 0)
        submitted = self._storage().reports_root / "submitted" / "index.md"
        self.assertIn("D01", submitted.read_text(encoding="utf-8"))
        categories = list((self._storage().reports_root / "categories").glob("*/index.md"))
        self.assertTrue(any("D01" in path.read_text(encoding="utf-8") for path in categories))
        high = self._storage().reports_root / "severity" / "high" / "index.md"
        self.assertIn("D01", high.read_text(encoding="utf-8"))
        self.assertTrue(evidence.is_file())
        self.assertEqual(report.parent, packet)
        self.assertFalse((self._storage().reports_root / "daily").exists())
        self.assertFalse((self._storage().reports_root / "raw").exists())
        after = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(after["report_path"], str(report))
        self.assertEqual(after["report_dir"], str(packet))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--set-submission", "D01",
                                   "--submission-state", "not_submitted"]), 0)
        self.assertFalse(submitted.exists())
        self.assertTrue(report.is_file())

    def test_cli_packet_lifecycle_keeps_stable_path_and_submission_view(self) -> None:
        note = self.tmp / "owned-finding.md"
        note.write_text(
            "Title: SQLite injection via exposed IPC port\n"
            "Class: native-module-abuse\nSeverity: HIGH\n"
            "File: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: Controlled fixture reaches SQLite.\n",
            encoding="utf-8",
        )

        def cli(module: str, *args: str) -> dict[str, object] | None:
            result = subprocess.run([sys.executable, "-m", module, self.program, *args],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
            return json.loads(result.stdout) if module == "agents.finding_report" else None

        cli("agents.manual_hunter", "--lane", "apk", "--from-file", str(note))
        finding = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(finding["fid"], "D01")
        packet = Path(finding["report_dir"])
        self.assertEqual(packet.name, "D01-sqlite-injection-via-exposed-ipc-port")
        evidence = packet / "EVIDENCE.md"
        evidence_before = evidence.read_bytes()
        self.assertFalse((packet / "poc").exists())
        self.assertFalse((packet / "evidence").exists())
        poc = packet / "poc.py"
        poc.write_text("# standalone fixture\n", encoding="utf-8")
        final = packet / "app-example-sqlite-D01.md"
        final.write_text("# Fixture report\n\nOne paragraph on one physical line.\n", encoding="utf-8")
        final_before = final.read_bytes()
        receipt = cli("agents.finding_report", "D01", "--lane", "apk", "--report", str(final),
                      "--storage-root", str(self.home / "Shared"))
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt["report_path"], str(final))
        cli("agents.manual_hunter", "--lane", "apk", "--set-submission", "D01",
            "--submission-state", "submitted")
        submitted = self._storage().reports_root / "submitted" / "index.md"
        self.assertIn("D01", submitted.read_text(encoding="utf-8"))
        cli("agents.manual_hunter", "--lane", "apk", "--set-submission", "D01",
            "--submission-state", "dropped")
        self.assertFalse(submitted.exists())
        after = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(after["report_dir"], str(packet))
        self.assertEqual(after["report_path"], str(final))
        self.assertEqual(evidence.read_bytes(), evidence_before)
        self.assertEqual(poc.read_text(encoding="utf-8"), "# standalone fixture\n")
        self.assertEqual(final.read_bytes(), final_before)
        self.assertFalse((self._storage().reports_root / "daily").exists())

    def test_edit_finding_corrects_content_and_refreshes_report_without_new_fid(self) -> None:
        note = self.tmp / "finding.md"
        note.write_text(
            "Title: Incorrect SQL claim\nClass: native-module-abuse\n"
            "File: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: An unverified initial claim.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note)]), 0)
        before = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        patch_file = self.tmp / "correction.json"
        patch_file.write_text(json.dumps({
            "title": "Verified SQLite IPC injection",
            "description": "Controlled renderer input reached SQLite execution.",
            "impact": "Owned database rows were read.",
            "poc": "Owned fixture query returned the marker.",
            "severity": "P2",
            "file": ".webpack/renderer/preload.js",
            "line": 5,
        }), encoding="utf-8")
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_file)]), 0)
        self.assertIn("Finding updated: D01", output.getvalue())
        entries = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"]
        self.assertEqual(len(entries), 1)
        after = entries[0]
        self.assertEqual(after["title"], "Verified SQLite IPC injection")
        self.assertEqual(after["vulnerability_name"], "Verified SQLite IPC injection")
        self.assertEqual(after["description"], "Controlled renderer input reached SQLite execution.")
        self.assertEqual(after["impact"], "Owned database rows were read.")
        self.assertEqual(after["poc"], "Owned fixture query returned the marker.")
        self.assertEqual(after["severity"], "HIGH")
        self.assertEqual(after["severity_label"], "HIGH")
        self.assertEqual(after["line"], 5)
        self.assertEqual(after["fid"], before["fid"])
        self.assertEqual(after["sightings"], before["sightings"])
        self.assertEqual(after["submission"], before["submission"])
        self.assertEqual(Path(after["evidence_path"]), Path(before["report_dir"]) / "EVIDENCE.md")
        self.assertEqual(after["report_dir"], before["report_dir"])
        self.assertFalse(after.get("report_path"))
        self.assertFalse((Path(before["report_dir"]) / "REPORT.md").exists())

    def test_edit_finding_rejects_unknown_fid_and_protected_patch_without_writing(self) -> None:
        note = self.tmp / "finding.md"
        note.write_text(
            "Title: Initial claim\nClass: native-module-abuse\n"
            "File: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Initial details.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note)]), 0)
        before = self._ledger_path().read_bytes()
        patch_file = self.tmp / "patch.json"
        patch_file.write_text('{"fid":"D02","description":"Wrong target"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "not editable"):
            main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_file)])
        self.assertEqual(self._ledger_path().read_bytes(), before)
        patch_file.write_text('{"description":"Wrong target"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "no finding found"):
            main([self.program, "--lane", "apk", "--edit-finding", "D99", "--patch-file", str(patch_file)])
        self.assertEqual(self._ledger_path().read_bytes(), before)
        patch_file.write_text('{"description":null}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "must be a string"):
            main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_file)])
        self.assertEqual(self._ledger_path().read_bytes(), before)
        for bad in ('{"status":"archived"}', '{"review_tier":"banana"}'):
            patch_file.write_text(bad, encoding="utf-8")
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "is not valid; use one of .*(archive|CONFIRMED)"):
                main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_file)])
            self.assertEqual(self._ledger_path().read_bytes(), before)
        for good in ("pending-review", "archive", "older-status", "confirmed"):  # an archived finding can be restored as it was
            patch_file.write_text(json.dumps({"status": good}), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_file)]), 0)

    def test_edit_finding_is_lane_scoped_and_keeps_hand_edited_report(self) -> None:
        note = self.tmp / "finding.md"
        note.write_text(
            "Title: Initial claim\nClass: native-module-abuse\n"
            "File: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Initial details.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note)]), 0)
        original = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        report = Path(original["report_dir"]) / f"app-example-sqlite-{original['fid']}.md"
        report.write_text("# Reviewer-edited report\nManual narrative.\n", encoding="utf-8")
        patch_finding_by_fid(
            self.program, original["fid"], {"report_path": str(report)},
            family="binaries", lane="apk", packet_mode="evidence_only",
            refresh=True,
        )
        patch_file = self.tmp / "patch.json"
        patch_file.write_text('{"description":"Corrected behavior","impact":"Owned rows read"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "no finding found"):
            main([self.program, "--lane", "web", "--edit-finding", "D01", "--patch-file", str(patch_file)])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_file)]), 0)
        updated = json.loads(self._ledger_path().read_text(encoding="utf-8"))["findings"][0]
        self.assertEqual(updated["description"], "Corrected behavior")
        self.assertEqual(updated["impact"], "Owned rows read")
        self.assertEqual(updated["report_path"], str(report))
        self.assertIn("Manual narrative.", report.read_text(encoding="utf-8"))

    def test_edit_finding_class_retires_false_generated_category(self) -> None:
        note = self.tmp / "finding.md"
        note.write_text(
            "Title: Incorrect type claim\nType: obsolete-unique-type\n"
            "Class: obsolete-unique-class\nFile: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: Initial details.\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note)]), 0)
        old_index = self._storage().reports_root / "categories" / "obsolete-unique-class" / "index.md"
        self.assertIn("Incorrect type claim", old_index.read_text(encoding="utf-8"))
        patch_file = self.tmp / "type-correction.json"
        patch_file.write_text('{"class_name":"corrected-class","type":"corrected-type","title":"Verified finding"}', encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.program, "--lane", "apk", "--edit-finding", "D01", "--patch-file", str(patch_file)]), 0)
        self.assertFalse(old_index.exists())
        new_index = self._storage().reports_root / "categories" / "corrected-class" / "index.md"
        self.assertIn("Verified finding", new_index.read_text(encoding="utf-8"))

    def test_documented_from_file_note_parses_without_ingest(self) -> None:
        skill = (Path(__file__).resolve().parents[1] / "skills/manual-hunter/SKILL.md").read_text(encoding="utf-8")
        example = re.search(r"## `--from-file` note format.*?```text\n(.*?)```", skill, re.S)
        if example is None:
            self.fail("--from-file text example missing from manual-hunter skill")
        note = example.group(1)
        from agents.manual_hunter import parse_finding_text
        with patch("sys.stderr", new_callable=io.StringIO) as warning:
            inferred = parse_finding_text(note, source_label="documented-example", family="binaries", lane="apk").finding
        self.assertEqual(inferred["file"], "src/example.py")
        self.assertEqual(inferred["description"], "An owned test fixture returned a private marker from another owned record.")
        self.assertTrue(inferred["class_inferred"])
        self.assertIn("no 'Class:'", warning.getvalue())

        with patch("sys.stderr", new_callable=io.StringIO) as warning:
            explicit = parse_finding_text("Class: idor\n" + note, source_label="documented-example", family="binaries", lane="apk").finding
        self.assertEqual(explicit["class_name"], "idor")
        self.assertFalse(explicit["class_inferred"])
        self.assertEqual(warning.getvalue(), "")

    def test_invalid_from_file_fails_before_constructor_side_effects(self) -> None:
        note_path = self.tmp / "missing-file.md"
        note_path.write_text(
            "# Uncaught exception on www.example.com/api/validate\n"
            "**Asset:** `www.example.com` (in scope).\n"
            "Description: Sending a brace pair returned an error.\n",
            encoding="utf-8",
        )
        with (
            patch("agents.manual_hunter.load_index", side_effect=RuntimeError("costly constructor ran")) as load,
            patch("agents.manual_hunter.create_team_ledger_from_storage") as ledger,
        ):
            with self.assertRaisesRegex(ValueError, "missing File"):
                main([self.program, "--lane", "apk", "--from-file", str(note_path)])
        load.assert_not_called()
        ledger.assert_not_called()
        self.assertFalse(self._ledger_path().exists())

    def test_valid_from_file_reaches_existing_ingest_gate(self) -> None:
        note_path = self.tmp / "valid.md"
        note_path.write_text(
            "Title: Owned fixture finding\nClass: native-module-abuse\n"
            "File: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: Owned fixture reached SQLite.\n", encoding="utf-8",
        )
        with patch.object(ManualHunter, "ingest", return_value=27) as gate:
            rc = main([self.program, "--lane", "apk", "--from-file", str(note_path)])
        self.assertEqual(rc, 27)
        gate.assert_called_once()
        self.assertEqual(gate.call_args.args[0].finding["file"], ".webpack/renderer/preload.js")
        self.assertFalse(self._ledger_path().exists())

    def test_from_file_preserves_file_hint_and_web_route_fallbacks(self) -> None:
        note_path = self.tmp / "fallback.md"
        note_path.write_text(
            "Title: Owned fixture finding\nClass: native-module-abuse\n"
            "Description: Observed in src/bridge.py:8 with the owned fixture.\n"
            "Attacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n",
            encoding="utf-8",
        )
        with patch.object(ManualHunter, "ingest", return_value=0) as gate:
            self.assertEqual(main([self.program, "--lane", "apk", "--from-file", str(note_path)]), 0)
        self.assertEqual(gate.call_args.args[0].finding["file"], "src/bridge.py")
        self.assertEqual(gate.call_args.args[0].finding["line"], 8)

        note_path.write_text(
            "Title: Owned route finding\nClass: idor\n"
            "Description: Observed at https://app.example.test/records/owned?key=one.\n"
            "Attacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n",
            encoding="utf-8",
        )
        with patch.object(ManualHunter, "ingest", return_value=0) as gate:
            self.assertEqual(main([self.program, "--lane", "api", "--from-file", str(note_path)]), 0)
        self.assertEqual(gate.call_args.args[0].finding["file"], "https://app.example.test/records/owned")

    def test_minimal_note_is_parsed_tolerantly(self) -> None:
        hunter = ManualHunter(self.program)
        parsed = hunter.parse_text(
            "\n".join(
                [
                    "Found SQLite injection in preload.js:4. The exposed port accepts arbitrary SQL.",
                    "File: .webpack/renderer/preload.js",
                ]
            ),
            source_label="unit-test",
        )

        self.assertEqual(parsed.finding["file"], ".webpack/renderer/preload.js")
        self.assertEqual(parsed.finding["class_name"], "native-module-abuse")
        self.assertEqual(parsed.finding["review_tier"], "CONFIRMED")
        self.assertTrue(parsed.finding["sink"])

    def test_ambiguous_narrative_requires_explicit_review_tier(self) -> None:
        hunter = ManualHunter(self.program)
        note = (
            "Title: Cross-account record read\n"
            "Class: idor\n"
            "File: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: Reproduced reading another owned test account's record; "
            "impact may extend to sibling records.\n"
        )
        with self.assertRaisesRegex(ValueError, "Review Tier"):
            hunter.parse_text(note, source_label="unit-test")

        confirmed = hunter.parse_text("Review Tier: CONFIRMED\n" + note, source_label="unit-test")
        self.assertEqual(confirmed.finding["review_tier"], "CONFIRMED")
        hypothetical = hunter.parse_text(
            "Review Tier: DORMANT_HYPOTHETICAL\n" + note, source_label="unit-test"
        )
        self.assertEqual(hypothetical.finding["review_tier"], "DORMANT_HYPOTHETICAL")

    def test_uncertain_note_with_neutral_fields_and_proof_in_review_notes_requires_tier(self) -> None:
        hunter = ManualHunter(self.program)
        note = (
            "Title: Cross-account record read\n"
            "Class: idor\n"
            "File: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: The response includes the other owned account's record; "
            "impact may extend to sibling records.\n"
            "Review Notes: The response body contained the other account ID and private field.\n"
            "Exploitability: none\n"
            "Blocked Reason: none\n"
            "Chain Requirements: none\n"
        )
        with self.assertRaisesRegex(ValueError, "Review Tier"):
            hunter.parse_text(note, source_label="unit-test")

    def test_uncertain_appears_to_note_requires_explicit_tier(self) -> None:
        hunter = ManualHunter(self.program)
        note = (
            "Title: Cross-account record read\n"
            "Class: idor\n"
            "File: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: The response includes another owned account's record; "
            "this appears to expose sibling records.\n"
        )
        with self.assertRaisesRegex(ValueError, "Review Tier"):
            hunter.parse_text(note, source_label="unit-test")

    def test_neutral_preconditions_do_not_downgrade_observed_finding(self) -> None:
        hunter = ManualHunter(self.program)
        base = (
            "Title: Cross-account record read\n"
            "Class: idor\n"
            "File: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: The response contains another owned account's private record.\n"
        )
        for field in ("Blocked Reason: none", "Chain Requirements: none"):
            with self.subTest(field=field):
                parsed = hunter.parse_text(base + field + "\n", source_label="unit-test")
                self.assertEqual(parsed.finding["review_tier"], "CONFIRMED")

    def test_pure_hypothetical_hedges_stay_dormant_without_proof(self) -> None:
        hunter = ManualHunter(self.program)
        for hedge in ("may", "might"):
            with self.subTest(hedge=hedge):
                note = (
                    "Title: Possible record access\nClass: idor\nFile: src/access.py\n"
                    f"Description: This {hedge} permit reading another account record.\n"
                )
                parsed = hunter.parse_text(note, source_label="unit-test")
                self.assertEqual(parsed.finding["review_tier"], "DORMANT_HYPOTHETICAL")

    def test_poc_with_concrete_response_and_potential_impact_requires_tier(self) -> None:
        hunter = ManualHunter(self.program)
        note = (
            "Title: Cross-account record read\nClass: idor\nFile: src/access.py\n"
            "Description: The response includes another owned account's private record; "
            "potential sibling-record exposure.\n"
            "PoC: GET /records/other-owned-ID showed the private field in the body.\n"
        )
        with self.assertRaisesRegex(ValueError, "Review Tier"):
            hunter.parse_text(note, source_label="unit-test")

    def test_conflicting_duplicate_review_tiers_are_rejected(self) -> None:
        hunter = ManualHunter(self.program)
        note = (
            "Title: Cross-account record read\nClass: idor\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Review Tier: CONFIRMED\nStatus: DORMANT_HYPOTHETICAL\n"
            "Description: Reproduced reading another owned account's record.\n"
        )
        with self.assertRaisesRegex(ValueError, "Conflicting Review Tier"):
            hunter.parse_text(note, source_label="unit-test")

    def test_bold_markdown_tier_is_accepted(self) -> None:
        hunter = ManualHunter(self.program)
        note = (
            "Title: Cross-account record read\nClass: idor\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "**Tier:** CONFIRMED\n"
            "Description: Reproduced reading another owned account's record; "
            "impact may extend.\n"
        )
        parsed = hunter.parse_text(note, source_label="unit-test")
        self.assertEqual(parsed.finding["review_tier"], "CONFIRMED")

    def test_invalid_explicit_tier_is_rejected(self) -> None:
        hunter = ManualHunter(self.program)
        note = (
            "Title: Cross-account record read\n"
            "Class: idor\n"
            "File: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Review Tier: CONFRIMED\n"
            "Description: Reproduced reading another owned account's record; "
            "impact may extend to sibling records.\n"
        )
        with self.assertRaisesRegex(ValueError, "Review Tier"):
            hunter.parse_text(note, source_label="unit-test")

    def test_scoring_fields_are_parsed_into_the_finding(self) -> None:
        hunter = ManualHunter(self.program)
        parsed = hunter.parse_text(
            "\n".join(
                [
                    "# Stored XSS in profile bio enables admin session theft",
                    "Type: Stored XSS",
                    "Class: dom-xss",
                    "Severity: HIGH",
                    "Scoring Authority: Bugcrowd VRT",
                    "Severity Rationale: Confirmed admin cookie exfiltration in live session.",
                    "Program Constraint: Program caps XSS at High without ATO proof.",
                    "File: assets/config.json",
                    "Description: Bio field renders unsanitized.",
                ]
            ),
            source_label="unit-test",
        )

        self.assertEqual(parsed.finding["severity"], "HIGH")
        self.assertEqual(parsed.finding["scoring_authority"], "Bugcrowd VRT")
        self.assertEqual(parsed.finding["severity_rationale"], "Confirmed admin cookie exfiltration in live session.")
        self.assertEqual(parsed.finding["program_constraint"], "Program caps XSS at High without ATO proof.")

    def test_severity_note_values_normalize_through_bounty_core(self) -> None:
        """Note severity values go through bounty_core normalization so platform
        labels (P0, P1, lowercase names) map to the canonical enum instead of
        being dropped to UNKNOWN by a local membership set."""
        hunter = ManualHunter(self.program)
        cases = {
            "P0": "EXCEPTIONAL",
            "P1": "CRITICAL",
            "p2": "HIGH",
            "critical": "CRITICAL",
            "bogus": "UNKNOWN",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                parsed = hunter.parse_text(
                    "\n".join(
                        [
                            "# XSS finding",
                            "Type: Stored XSS",
                            "Class: dom-xss",
                            f"Severity: {raw}",
                            "File: assets/config.json",
                            "Description: Bio field renders unsanitized.",
                        ]
                    ),
                    source_label="unit-test",
                )
                self.assertEqual(parsed.finding["severity"], expected)

    def test_hostname_is_not_mistaken_for_a_source_file(self) -> None:
        """Regression: '.c' inside 'www.example.com' used to be read as a C source file,
        silently truncating the finding's identity field to 'www.example.c'."""
        from agents.manual_hunter import FILE_HINT_RE

        for hostname in ("www.superdrugmobile.com", "www.example.go", "www.example.rs", "www.example.js"):
            with self.subTest(hostname=hostname):
                self.assertIsNone(FILE_HINT_RE.search(f"Asset: {hostname} (in scope)"))
        match = FILE_HINT_RE.search("Found SQLite injection in preload.js:4.")
        self.assertIsNotNone(match)
        self.assertEqual(match.group("path"), "preload.js")
        self.assertEqual(match.group("line"), "4")

    def test_unlabelled_path_keeps_its_dotted_folders(self) -> None:
        from agents.manual_hunter import FILE_HINT_RE

        for path in (".webpack/renderer/preload.js", "app/.next/server/page.js", ".github/workflows/ci.py"):
            self.assertEqual(FILE_HINT_RE.search(f"Observed in {path}:4").group("path"), path)
        self.assertEqual(FILE_HINT_RE.search("import '../lib/x.js'").group("path"), "lib/x.js")

    def test_class_inference_ignores_tokens_inside_longer_words(self) -> None:
        from agents.manual_hunter import _infer_class

        for text in ("The API returns another user's resource.", "Force the source to reload.", "Seen on Salesforce.",
                     "Run it from PowerShell.", "See https://stackoverflow.com/q/1."):
            self.assertEqual(_infer_class(text), "unknown", text)
        for text, expected in (("Pre-auth RCE.", "exec-sink-reachability"), ("Drops a webshell.", "exec-sink-reachability"),
                               ("Uses shell.openExternal().", "exec-sink-reachability"),
                               ("Calls fs.readFileSync(path).", "path-traversal"),
                               ("Sets dangerouslySetInnerHTML.", "dom-xss"),
                               ("A heap overflow in the parser.", "memory-unsafe-parser")):
            self.assertEqual(_infer_class(text), expected, text)

    def test_declared_url_keeps_parentheses_and_ipv6_but_drops_annotations(self) -> None:
        from agents.manual_hunter import _declared_url

        for value, expected in (
            ("https://a.example/wiki/A_(b)", "https://a.example/wiki/A_(b)"),
            ("https://a.example/odata/Users(1)/Orders (in scope)", "https://a.example/odata/Users(1)/Orders"),
            ("http://[::1]:8080/x", "http://[::1]:8080/x"),
            ("https://[2001:db8::1]/a?b=1", "https://[2001:db8::1]/a?b=1"),
            ("https://a.example/x(in scope)", "https://a.example/x"),
            ("(https://a.example/x).", "https://a.example/x"),
            ("[the page](https://a.example/x)", "https://a.example/x"),
            ("[page](https://a.example/wiki/A_(b))", "https://a.example/wiki/A_(b)"),
            ("[https://a.example/x](https://a.example/x)", "https://a.example/x"),
            ("https://a.example/x, https://a.example/y", ""),
        ):
            self.assertEqual(_declared_url(value), expected, value)

    def test_tier_reads_what_the_wording_says(self) -> None:
        from agents.manual_hunter import _infer_review_tier

        for text, imported, manual in (
            ("DOM XSS fires on page load with no user interaction at all.", "CONFIRMED", "CONFIRMED"),
            ("Works without login, clicks or user interaction.", "CONFIRMED", "CONFIRMED"),
            ("User interaction is not required.", "CONFIRMED", "CONFIRMED"),
            ("Unauthenticated access to the internal API gateway.", "CONFIRMED", "CONFIRMED"),
            ("Captured in May 2026. Eviction is impossible.", "CONFIRMED", "CONFIRMED"),
            ("Needs authenticated access.", "DORMANT_ACTIVE", "CONFIRMED"),
            ("Requires multiple user interactions.", "DORMANT_ACTIVE", "CONFIRMED"),
            ("Not exploitable without user interaction.", "DORMANT_ACTIVE", "CONFIRMED"),
            ("Input isn't validated and it needs XSS first.", "DORMANT_ACTIVE", "DORMANT_ACTIVE"),
            ("Not exploitable alone without renderer compromise.", "DORMANT_ACTIVE", "DORMANT_ACTIVE"),
            ("This may permit reading another record.", "DORMANT_HYPOTHETICAL", "DORMANT_HYPOTHETICAL"),
            ("Potentially exposes data.", "DORMANT_HYPOTHETICAL", "DORMANT_HYPOTHETICAL"),
        ):
            with self.subTest(text=text):
                self.assertEqual(_infer_review_tier({"description": text}), imported)
                self.assertEqual(_infer_review_tier({"description": text}, read_exploitability=False), manual)

    def test_a_refused_command_leaves_no_tree(self) -> None:
        root = self.tmp / "typo-root"
        patch_file = self.tmp / "patch.json"
        patch_file.write_text('{"title": "x"}', encoding="utf-8")
        base = ["typoprog", "--lane", "web", "--root", str(root)]
        for command in (["--set-submission", "D01"], ["--edit-finding", "D01", "--patch-file", str(patch_file)],
                        ["--set-duplicate-risk", "D01", "LOW", "why"], ["--add", "not a finding"]):
            with self.subTest(command=command), patch("sys.stderr", new_callable=io.StringIO):
                with self.assertRaises(ValueError):
                    main([*base, *command])
                self.assertFalse(root.exists())

    def test_command_line_refusals_are_one_line(self) -> None:
        script = Path(__file__).with_name("manual_hunter.py")
        base = [sys.executable, str(script), "typoprog", "--lane", "web", "--root", str(self.tmp / "typo-root")]
        broken = self.tmp / "patch.json"
        broken.write_text("{", encoding="utf-8")
        for command, said in ((["--set-submission", "D01"], "no finding found for fid D01"),
                              (["--from-file", str(self.tmp / "typo.md")], "typo.md"),
                              (["--edit-finding", "D01", "--patch-file", str(broken)], "patch.json isn't valid JSON")):
            with self.subTest(command=command):
                result = subprocess.run([*base, *command], capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn(said, result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_unlabelled_slash_path_is_inferred_by_parse_text(self) -> None:
        hunter = ManualHunter(self.program)
        parsed = hunter.parse_text(
            "Potential error-handling flaw in src/api/validate.py#12.",
            source_label="unit-test",
        )

        self.assertEqual(parsed.finding["file"], "src/api/validate.py")
        self.assertEqual(parsed.finding["line"], 12)

    def test_explicit_file_value_remains_authoritative_for_hostname_shaped_value(self) -> None:
        hunter = ManualHunter(self.program)
        parsed = hunter.parse_text(
            "\n".join(
                [
                    "File: www.example.go",
                    "Description: The explicitly supplied value must not be replaced by fallback inference.",
                ]
            ),
            source_label="unit-test",
        )

        self.assertEqual(parsed.finding["file"], "www.example.go")

    def test_web_ingest_uses_route_identity_instead_of_technology_label(self) -> None:
        root = self.tmp / "web-storage"
        hunter = ManualHunter(self.program, family="web_bounty", lane="web", storage_root=root)
        note = "\n".join([
            "Title: Login return DOM-XSS", "Class: dom-xss", "Review Tier: CONFIRMED",
            "File: Next.js", "Description: Observed at https://auth.example.test/im-logged-in?code=x. "
            "The affected page uses Next.js.",
        ])
        parsed = hunter.parse_text(note, source_label="unit-test")
        self.assertEqual(parsed.finding["file"], "https://auth.example.test/im-logged-in")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(hunter.ingest(parsed), 0)
        entries = json.loads((root / "web_bounty" / self.program / "web" / "ledgers" / "ledger.json").read_text())["findings"]
        self.assertEqual(entries[0]["file"], "https://auth.example.test/im-logged-in")
        self.assertEqual(entries[0]["asset"], "https://auth.example.test/im-logged-in")

    def test_web_explicit_url_wins_but_source_file_without_route_is_preserved(self) -> None:
        hunter = ManualHunter(self.program, family="web_bounty", lane="web", storage_root=self.tmp / "web-storage")
        note = "\n".join([
            "Class: dom-xss", "File: src/render.js", "URL: https://auth.example.test/one?code=x",
            "Description: This route is affected.",
        ])
        parsed = hunter.parse_text(note, source_label="unit-test")
        self.assertEqual(parsed.finding["file"], "https://auth.example.test/one")
        self.assertNotIn("url", parsed.finding)
        source_only = hunter.parse_text(note.replace("URL: https://auth.example.test/one?code=x\n", ""), source_label="unit-test")
        self.assertEqual(source_only.finding["file"], "src/render.js")
        route_only = hunter.parse_text(note.replace("File: src/render.js\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n", ""), source_label="unit-test")
        self.assertEqual(route_only.finding["file"], "https://auth.example.test/one")

    def test_markdown_note_without_file_field_is_rejected_not_corrupted(self) -> None:
        """Regression: a markdown note with no 'File:' used to be rescued by a bogus
        hostname match instead of failing loudly."""
        hunter = ManualHunter(self.program)
        note = "\n".join(
            [
                "# Uncaught exception on www.example.com/api/validate",
                "**Asset:** `www.example.com` (in scope).",
                "Sending a brace pair returns a 500 with the internal exception text.",
            ]
        )
        with self.assertRaises(ValueError) as ctx:
            hunter.parse_text(note, source_label="unit-test")
        self.assertIn("File", str(ctx.exception))

    def test_markdown_heading_yields_a_clean_title(self) -> None:
        """Regression: the title used to run the heading and the next paragraph together."""
        hunter = ManualHunter(self.program)
        note = "\n".join(
            [
                "# Uncaught exception on the validate endpoint",
                "**Asset:** `www.example.com` (in scope). **Severity:** low.",
                "File: src/api/validate.py",
                "Class: error-handling",
            ]
        )
        parsed = hunter.parse_text(note, source_label="unit-test")
        self.assertEqual(parsed.finding["title"], "Uncaught exception on the validate endpoint")
        self.assertEqual(parsed.finding["type"], "Uncaught exception on the validate endpoint")
        self.assertNotIn("**", parsed.finding["title"])
        self.assertNotIn("#", parsed.finding["title"])

    PAPERCUT_NOTE = (
        "# Reflected XSS in search page via q parameter\n"
        "**Program:** examplemusic\n"
        "**Vulnerability:** Reflected XSS\n"
        "**Asset:** examplecloud.com\n"
        "**URL:** https://examplecloud.com/search?q=marker\n"
        "**Severity:** High (CVSS 3.1: 7.1)\n"
        "**Review Tier:** CONFIRMED\n"
        "**Attacker gets:** script execution in a victim session on examplecloud.com\n"
        "**Attacker needs:** the victim to open one crafted search link\n"
        "**Proof:** the marker executed in the rendered page\n"
        "\n## Summary\n"
        "The search page reflects the q parameter into the HTML body without encoding.\n"
    )

    def test_from_file_bold_label_report_note_stores_correct_metadata(self) -> None:
        """Regression (papercut bf0e203f): a heading followed by bold-label lines
        stored an inferred class, UNKNOWN severity, and a truncated hostname."""
        note = self.tmp / "web-finding.md"
        note.write_text(self.PAPERCUT_NOTE, encoding="utf-8")
        with redirect_stdout(io.StringIO()), patch("sys.stderr", new_callable=io.StringIO) as warning:
            self.assertEqual(main([self.program, "--lane", "web", "--from-file", str(note)]), 0)
        self.assertEqual(warning.getvalue(), "")
        storage = resolve_storage(self.program, family="web_bounty", lane="web", create=False)
        finding, = json.loads((storage.ledgers_root / "ledger.json").read_text(encoding="utf-8"))["findings"]
        self.assertEqual(finding["title"], "Reflected XSS in search page via q parameter")
        self.assertEqual(finding["class_name"], "reflected-xss")
        self.assertFalse(finding["class_inferred"])
        self.assertEqual(finding["file"], "https://examplecloud.com/search")
        self.assertEqual(finding["asset"], "https://examplecloud.com/search")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertNotIn("**Vulnerability:**", finding["description"])
        self.assertIn("**Asset:** examplecloud.com", finding["description"])
        self.assertIn("reflects the q parameter", finding["description"])

    def test_bold_label_variants_parse_identically(self) -> None:
        variants = {
            "list-prefixed": lambda line: "- " + line if line.startswith("**") else line,
            "colon-outside-bold": lambda line: re.sub(r"^\*\*([^*:]+):\*\*", r"**\1**:", line),
            "plain": lambda line: line.replace("**", ""),
        }
        for name, transform in variants.items():
            note = "\n".join(transform(line) for line in self.PAPERCUT_NOTE.splitlines())
            with self.subTest(variant=name), patch("sys.stderr", new_callable=io.StringIO):
                finding = parse_finding_text(note, source_label=name, family="web_bounty", lane="web", manual_note=True).finding
                self.assertEqual(finding["title"], "Reflected XSS in search page via q parameter")
                self.assertEqual(finding["class_name"], "reflected-xss")
                self.assertEqual(finding["file"], "https://examplecloud.com/search")
                self.assertEqual(finding["severity"], "HIGH")
        for label in ("**Vuln class**: Reflected XSS (CWE-79)", "+ Vulnerability Type: Reflected XSS", "**Class:** `reflected-xss`"):
            note = self.PAPERCUT_NOTE.replace("**Vulnerability:** Reflected XSS", label)
            with self.subTest(label=label):
                finding = parse_finding_text(note, source_label="label", family="web_bounty", lane="web", manual_note=True).finding
                self.assertEqual((finding["class_name"], finding["class_inferred"]), ("reflected-xss", False))

    def test_explicit_class_wins_and_prose_vulnerability_is_refused(self) -> None:
        stated = self.PAPERCUT_NOTE.replace("**Vulnerability:**", "**Class:** idor\n**Vulnerability:**")
        finding = parse_finding_text(stated, source_label="both", family="web_bounty", lane="web", manual_note=True).finding
        self.assertEqual(finding["class_name"], "idor")
        self.assertIn("**Vulnerability:** Reflected XSS", finding["description"])

        prose = self.PAPERCUT_NOTE.replace(
            "**Vulnerability:** Reflected XSS",
            "**Vulnerability:** Reflected XSS in the search page leaks the session",
        )
        note = self.tmp / "prose-vulnerability.md"
        note.write_text(prose, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "not a class name; add an explicit 'Class: <value>'"):
            main([self.program, "--lane", "web", "--from-file", str(note)])
        conflicting = self.PAPERCUT_NOTE + "**Vulnerability:** SSRF\n"
        with self.assertRaisesRegex(ValueError, "Conflicting Class"):
            parse_finding_text(conflicting, source_label="conflict", family="web_bounty", lane="web", manual_note=True)
        self.assertFalse(list(self.home.rglob("ledger.json")))

    def test_web_note_without_class_is_unknown_not_keyword_guessed(self) -> None:
        note = self.PAPERCUT_NOTE.replace("**Vulnerability:** Reflected XSS\n", "") + "Payload: ../ in the resource path.\n"
        with patch("sys.stderr", new_callable=io.StringIO) as warning:
            finding = parse_finding_text(note, source_label="no-class", family="web_bounty", lane="web", manual_note=True).finding
        self.assertEqual(finding["class_name"], "unknown")
        self.assertTrue(finding["class_inferred"])
        self.assertIn("no 'Class:'", warning.getvalue())
        self.assertIn("'unknown'", warning.getvalue())

    def test_note_severity_accepts_markup_and_rationale_but_not_guesses(self) -> None:
        cases = {
            "High (CVSS 3.1: 7.1)": "HIGH", "**High**": "HIGH", "`Medium`": "MEDIUM",
            "P2 - High": "HIGH", "Critical.": "CRITICAL", "low \u2014 self-only": "LOW",
            "Medium/High": "UNKNOWN", "Medium-High": "UNKNOWN", "bogus": "UNKNOWN",
        }
        for raw, expected in cases.items():
            note = f"Class: idor\nSeverity: {raw}\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned fixture.\n"
            with self.subTest(raw=raw), patch("sys.stderr", new_callable=io.StringIO) as warning:
                finding = parse_finding_text(note, source_label="severity", family="binaries", lane="apk", manual_note=True).finding
                self.assertEqual(finding["severity"], expected)
                self.assertEqual("not a recognized level" in warning.getvalue(), expected == "UNKNOWN")

    def test_identity_values_drop_inline_markup(self) -> None:
        finding = parse_finding_text(
            "**Class:** `idor`\n**File:** `src/app.js:12`\n**Description:** Owned fixture.\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n",
            source_label="markup", family="binaries", lane="apk", manual_note=True,
        ).finding
        self.assertEqual((finding["class_name"], finding["file"], finding["line"]), ("idor", "src/app.js", 12))
        for value in (
            "`https://examplecloud.com/search?q=marker`",
            "<https://examplecloud.com/search>",
            "https://examplecloud.com/search (in scope)",
        ):
            note = self.PAPERCUT_NOTE.replace("https://examplecloud.com/search?q=marker", value)
            with self.subTest(url=value):
                finding = parse_finding_text(note, source_label="url", family="web_bounty", lane="web", manual_note=True).finding
                self.assertEqual(finding["file"], "https://examplecloud.com/search")

    def test_web_asset_url_declares_route_but_bare_hostname_fails_loudly(self) -> None:
        without_url = self.PAPERCUT_NOTE.replace("**URL:** https://examplecloud.com/search?q=marker\n", "")
        url_asset = without_url.replace("**Asset:** examplecloud.com", "**Asset:** `https://examplecloud.com/search`")
        finding = parse_finding_text(url_asset, source_label="asset", family="web_bounty", lane="web", manual_note=True).finding
        self.assertEqual(finding["file"], "https://examplecloud.com/search")

        note = self.tmp / "hostname-only.md"
        note.write_text(without_url, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"missing File; add 'File: <path>' or 'URL: https://"):
            main([self.program, "--lane", "web", "--from-file", str(note)])
        self.assertFalse(list(self.home.rglob("ledger.json")))

    def _web_ingest(self, name: str, text: str) -> int:
        note = self.tmp / name
        note.write_text("Class: idor\nReview Tier: CONFIRMED\n" + text + "Description: Owned fixture record returned.\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n", encoding="utf-8")
        with redirect_stdout(io.StringIO()) as out, patch("sys.stderr", new_callable=io.StringIO):
            rc = main([self.program, "--lane", "web", "--from-file", str(note)])
        self.assertNotIn("Duplicate", out.getvalue())
        return rc

    def _web_rows(self) -> list[dict]:
        storage = resolve_storage(self.program, family="web_bounty", lane="web", create=False)
        return json.loads((storage.ledgers_root / "ledger.json").read_text(encoding="utf-8"))["findings"]

    def test_explicit_route_file_wins_over_origin_asset(self) -> None:
        """Review B1(a): an origin Asset must not collapse distinct routes onto '/'."""
        for route in ("https://app.example.com/api/a/1", "https://app.example.com/api/b/1"):
            self.assertEqual(self._web_ingest(route.rsplit("/", 2)[-2] + ".md", f"File: {route}\nAsset: https://app.example.com\n"), 0)
        self.assertEqual([row["file"] for row in self._web_rows()],
                         ["https://app.example.com/api/a/1", "https://app.example.com/api/b/1"])

    def test_explicit_source_file_wins_over_asset_url(self) -> None:
        """Review B1(b): a declared source path keeps its identity beside an Asset URL."""
        self.assertEqual(self._web_ingest("source.md", "File: static/js/app.js:42\nAsset: https://app.example.com/search\n"), 0)
        row, = self._web_rows()
        self.assertEqual((row["file"], row["line"]), ("static/js/app.js", 42))

    def test_path_only_endpoint_with_origin_asset_is_refused(self) -> None:
        """Review B1(c): no origin+path composition; refuse as base did."""
        for text in (
            "Endpoint: GET /api/orders/{id}\nAsset: https://app.example.com\n",
            "Asset: https://app.example.com\n",
            "Asset: https://app.example.com/*\n",
        ):
            note = self.tmp / "endpoint.md"
            note.write_text("Class: idor\n" + text + "Description: Owned fixture record returned.\n", encoding="utf-8")
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "missing File"):
                main([self.program, "--lane", "web", "--from-file", str(note)])
        self.assertFalse(list(self.home.rglob("ledger.json")))

    def test_placeholder_vulnerability_is_absent_not_a_class(self) -> None:
        for value in ("N/A", "TBD", "Unknown", "none", "-"):
            note = self.PAPERCUT_NOTE.replace("**Vulnerability:** Reflected XSS", f"**Vulnerability:** {value}")
            with self.subTest(value=value), patch("sys.stderr", new_callable=io.StringIO) as warning:
                finding = parse_finding_text(note, source_label="placeholder", family="web_bounty", lane="web", manual_note=True).finding
                self.assertEqual((finding["class_name"], finding["class_inferred"]), ("unknown", True))
                self.assertIn("no 'Class:'", warning.getvalue())

    def test_two_named_severity_levels_stay_unknown(self) -> None:
        for raw in ("High | Medium", "High - Medium", "Critical (maybe high)"):
            note = f"Class: idor\nSeverity: {raw}\nFile: src/access.py\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\nDescription: Owned fixture.\n"
            with self.subTest(raw=raw), patch("sys.stderr", new_callable=io.StringIO):
                finding = parse_finding_text(note, source_label="severity", family="binaries", lane="apk", manual_note=True).finding
                self.assertEqual(finding["severity"], "UNKNOWN")

    PROOF_NOTE = (
        "File: /api/v1/invoices\nClass: idor\nDescription: Owned fixture.\nAttacker gets: another account's invoice.\n"
        "Attacker needs: one free account.\nProof: account A sent the request below.\n"
    )

    def parse_web(self, note: str) -> dict:
        return parse_finding_text(note, source_label="proof", family="web_bounty", lane="web", manual_note=True).finding

    def test_labels_inside_proof_stay_evidence_and_do_not_move_the_finding(self) -> None:
        plain = self.parse_web(self.PROOF_NOTE)
        evidence = "URL: https://app.example.test/login\nType: text/html\nLine: 9\nStatus: 200\nBody: marker B"
        with patch("sys.stderr", new_callable=io.StringIO) as warning:
            finding = self.parse_web(self.PROOF_NOTE + evidence + "\nSeverity: High\n")
        for key in ("file", "line", "type", "title", "class_name", "review_tier"):
            self.assertEqual(finding[key], plain[key], key)
        self.assertEqual(finding["poc"], "account A sent the request below.\n" + evidence)
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(warning.getvalue().count("as Proof text"), 4)

    def test_identity_after_proof_still_counts_when_the_note_has_no_other(self) -> None:
        note = self.PROOF_NOTE.replace("File: /api/v1/invoices\n", "") + "URL: https://app.example.test/api/v1/invoices\n"
        self.assertEqual(self.parse_web(note)["file"], "https://app.example.test/api/v1/invoices")

    def test_impact_and_attacker_gets_are_both_kept(self) -> None:
        note = self.PROOF_NOTE.replace("Attacker gets:", "Impact: billing data of any customer.\nAttacker gets:")
        self.assertEqual(self.parse_web(note)["impact"], "billing data of any customer.\nanother account's invoice.")
        repeated = self.PROOF_NOTE + "\nImpact: another account's invoice.\n"
        self.assertEqual(self.parse_web(repeated)["impact"], "another account's invoice.")

    def test_direct_cli_unusable_tier_is_one_line_without_traceback(self) -> None:
        note = self.tmp / "tier.md"
        note.write_text("Status: 200\n" + self.PROOF_NOTE, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "agents.manual_hunter", self.program, "--lane", "web", "--root", str(self.tmp / "cli-root"), "--from-file", str(note)],
            text=True, capture_output=True, env=os.environ.copy(), check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(result.stderr.strip().splitlines()), 1, result.stderr)
        self.assertIn("Invalid Review Tier", result.stderr)

    def test_direct_cli_missing_file_is_one_line_without_traceback(self) -> None:
        note = self.tmp / "hostname.md"
        note.write_text("Class: idor\nAsset: examplecloud.com\nDescription: Owned fixture.\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "agents.manual_hunter", self.program, "--lane", "web", "--root", str(self.tmp / "cli-root"), "--from-file", str(note)],
            text=True, capture_output=True, env=os.environ.copy(), check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.strip().splitlines(),
                         ["[manual_hunter] finding note is missing File; add 'File: <path>' or 'URL: https://<host>/<path>' "
                          "(a hostname or site origin is not a route identity)"])
        self.assertFalse(list((self.tmp / "cli-root").rglob("ledger.json")))

    def test_inferred_class_is_flagged_and_stated_class_is_not(self) -> None:
        """Regression: a class guessed from keywords was written to the ledger with the
        same confidence as one the operator stated. Text that DENIES a class used to be
        classified as that class."""
        hunter = ManualHunter(self.program)
        denial = "\n".join(
            [
                "No SSRF was demonstrated: every path and authority probe returned the ordinary 404.",
                "It is a precondition for SSRF, not evidence of it.",
                "File: src/api/validate.py",
            ]
        )
        inferred = hunter.parse_text(denial, source_label="unit-test").finding
        self.assertTrue(inferred["class_inferred"])

        stated = hunter.parse_text(denial + "\nClass: error-handling", source_label="unit-test").finding
        self.assertFalse(stated["class_inferred"])
        self.assertEqual(stated["class_name"], "error-handling")

    def test_ingest_materializes_once_in_explicit_storage(self) -> None:
        storage_root = self.tmp / "explicit-storage"
        hunter = ManualHunter(self.program, source_root=self.target_root, storage_root=storage_root)
        parsed = hunter.parse_text(
            "Title: SQLite injection via exposed IPC port\n"
            "Type: arbitrary SQL execution\nClass: native-module-abuse\nSeverity: HIGH\n"
            "File: .webpack/renderer/preload.js:4\nAttacker gets: a record owned by the second test account.\nAttacker needs: one owned test account.\nProof: the response returned the second account record.\n"
            "Description: The preload bridge exposes SQLite execution to renderer-controlled messages.\n",
            source_label="unit-test",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(hunter.ingest(parsed), 0)
        row, = hunter.ledger.list_all()
        self.assertEqual(row["file"], ".webpack/renderer/preload.js")
        self.assertEqual(len(row["sightings"]), 1)
        self.assertEqual(row["sightings"][0]["agent"], "manual-hunter")
        self.assertTrue(Path(row["evidence_path"]).is_file())
        self.assertFalse((Path(row["report_dir"]) / "REPORT.md").exists())
        self.assertTrue(Path(row["report_dir"]).is_relative_to(storage_root))

    def test_hunt_context_static_coverage_is_lane_scoped(self) -> None:
        (self.target_root / "renderer").mkdir(parents=True, exist_ok=True)
        (self.target_root / "renderer" / "view.js").write_text("document.body.textContent = 'ok';\n", encoding="utf-8")
        index = build_index(self.target_root, self.program)
        save_index(index, self.program, family="binaries", lane="apk")
        save_index(index, self.program, family="web_bounty", lane="web")
        snapshot_id = get_snapshot_identity(self.target_root)["snapshot_id"]
        apk = CoverageStore(self.program, self.target_root, family="binaries", lane="apk")
        apk.mark_examined("native-module-abuse", [".webpack/renderer/preload.js"],
                          method="test", snapshot_id=snapshot_id)
        web = CoverageStore(self.program, self.target_root, family="web_bounty", lane="web")
        web.mark_examined("dom-xss", ["renderer/view.js"], method="test",
                          snapshot_id=snapshot_id)

        context = _build_hunt_context(self.program, source_root=self.target_root,
                                      family="web_bounty", lane="web", hunt_type="web")
        self.assertIn("renderer/view.js (dom-xss) ✅", context)
        self.assertNotIn(".webpack/renderer/preload.js (native-module-abuse) ✅", context)

        api_context = _build_hunt_context(self.program, source_root=self.target_root,
                                          family="web_bounty", lane="api", hunt_type="api")
        self.assertIn("Coverage unavailable:", api_context)
        self.assertNotIn("renderer/view.js (dom-xss) ✅", api_context)
        self.assertNotIn(".webpack/renderer/preload.js (native-module-abuse) ✅", api_context)

    def test_source_root_explicit_override_wins_over_shared_brain(self) -> None:
        explicit_root = self.tmp / "explicit-source"
        explicit_root.mkdir(parents=True, exist_ok=True)

        hunter = ManualHunter(self.program, source_root=explicit_root)

        self.assertEqual(hunter.source_root, explicit_root.resolve(strict=False))

    def test_build_hunt_context_uses_shared_brain_target_before_default_source_root(self) -> None:
        fallback_root = self.home / "source" / self.program
        fallback_root.mkdir(parents=True, exist_ok=True)

        context = _build_hunt_context(self.program, lane="apk")

        self.assertIn(f"Target: {self.target_root}", context)
        self.assertNotIn(f"Target: {fallback_root}", context)

    def test_build_hunt_context_falls_back_to_default_source_root_without_shared_brain(self) -> None:
        program = "fallback_only"
        fallback_root = self.home / "source" / program
        fallback_root.mkdir(parents=True, exist_ok=True)

        context = _build_hunt_context(program, lane="apk", storage_root=self.tmp / "fallback-storage")

        self.assertIn(f"Target: ~/source/{program}", context)

    def test_build_hunt_context_includes_findings_examined_and_unexplored_surface(self) -> None:
        (self.target_root / "renderer").mkdir(parents=True, exist_ok=True)
        (self.target_root / "renderer" / "view.js").write_text(
            "document.body.innerHTML = userHtml;\n",
            encoding="utf-8",
        )
        (self.target_root / "updater.ts").write_text(
            "const child_process = require('child_process');\nchild_process.exec(userCommand);\n",
            encoding="utf-8",
        )
        save_index(build_index(self.target_root, self.program), self.program, family="binaries", lane="apk")

        hunter = ManualHunter(self.program, source_root=self.target_root)
        parsed = hunter.parse_text(
            "\n".join(
                [
                    "Title: SQLite injection via exposed IPC port",
                    "Type: arbitrary SQL execution",
                    "Class: native-module-abuse",
                    "Severity: HIGH",
                    "File: .webpack/renderer/preload.js:4",
                    "Description: The preload bridge exposes SQLite execution to renderer-controlled messages.",
                ]
            ),
            source_label="unit-test",
        )
        with redirect_stdout(io.StringIO()):
            rc = hunter.ingest(parsed)
        self.assertEqual(rc, 0)

        before_review = _build_hunt_context(self.program, source_root=self.target_root, lane="apk")
        self.assertNotIn(".webpack/renderer/preload.js (native-module-abuse) ✅", before_review)
        CoverageStore(self.program, self.target_root, family="binaries", lane="apk").mark_examined(
            "native-module-abuse", [".webpack/renderer/preload.js"],
            method="manual-review", snapshot_id=hunter.snapshot_id)

        context = _build_hunt_context(self.program, source_root=self.target_root, lane="apk")
        self.assertIn(f"Program: {self.program}", context)
        self.assertIn(f"Target: {self.target_root}", context)
        self.assertIn("Output: ~/Shared/binaries/notion/apk/reports/raw", context)
        self.assertNotIn("D01: SQLite injection via exposed IPC port", context)
        self.assertIn("## Prior findings lookup:", context)
        self.assertIn("Do not read or summarize the full findings ledger as the opening move.", context)
        self.assertIn("Confirmed, submitted, and dropped findings are closed to default work selection", context)
        self.assertIn(".webpack/renderer/preload.js (native-module-abuse) ✅", context)
        self.assertIn("renderer/view.js (dom-xss)", context)
        self.assertIn("updater.ts (exec-sink-reachability)", context)

    def test_hunt_context_does_not_trust_legacy_finding_auto_marks(self) -> None:
        (self.target_root / "renderer").mkdir(parents=True, exist_ok=True)
        (self.target_root / "renderer" / "view.js").write_text(
            "document.body.innerHTML = userHtml;\n", encoding="utf-8")
        save_index(build_index(self.target_root, self.program), self.program,
                   family="binaries", lane="apk")
        store = CoverageStore(self.program, self.target_root, family="binaries", lane="apk")
        snapshot_id = get_snapshot_identity(self.target_root)["snapshot_id"]
        store.mark_examined("dom-xss", ["renderer/view.js"],
                            method="manual-hunter", snapshot_id=snapshot_id)
        store.mark_examined("legacy-unindexed-class", ["renderer/view.js"],
                            method="sync-reports", snapshot_id=snapshot_id)
        before = self._coverage_path().read_bytes()

        context = _build_hunt_context(self.program, source_root=self.target_root, lane="apk")
        examined = context.split("## Already examined indexed source-file/class pairs:\n", 1)[1].split(
            "## Unexplored indexed source-file/class pairs:", 1)[0]
        unexplored = context.split("## Unexplored indexed source-file/class pairs:\n", 1)[1].split(
            "## Coordination:", 1)[0]
        self.assertNotIn("dom-xss", examined)
        self.assertNotIn("legacy-unindexed-class", examined)
        self.assertIn("renderer/view.js (dom-xss)", unexplored)
        self.assertNotIn("legacy-unindexed-class", unexplored)
        self.assertIn("Legacy manual-hunter/sync-reports auto-marks are not evidence of review", context)
        self.assertEqual(self._coverage_path().read_bytes(), before)

    def test_build_hunt_context_fresh_mode_rejects_historical_findings_as_success(self) -> None:
        context = _build_hunt_context(self.program, source_root=self.target_root, lane="apk", fresh=True)

        self.assertIn("Fresh context", context)
        self.assertIn("Historical findings are never a success condition", context)
        self.assertNotIn("## Current findings (from ledger):", context)

    def test_build_hunt_context_honors_web_lane(self) -> None:
        context = _build_hunt_context(
            self.program,
            source_root=self.target_root,
            family="web_bounty",
            lane="web",
            hunt_type="web",
        )

        self.assertIn("Output: ~/Shared/web_bounty/notion/web/reports/raw", context)
        self.assertIn("Hunt for vulnerabilities in this web application.", context)

    def test_build_subagent_handoff_bundle_includes_context_files(self) -> None:
        hunter = ManualHunter(self.program, source_root=self.target_root)
        hunter.snapshot_identity = {"snapshot_id": "snap-1", "version_label": "v1"}
        write_ctx = hunter.storage.context_root
        write_ctx.mkdir(parents=True, exist_ok=True)
        (write_ctx / "target_profile.json").write_text('{"program":"notion"}\n', encoding="utf-8")
        (write_ctx / "me_context.md").write_text("Program: notion\n", encoding="utf-8")
        (write_ctx / "session_handoff.md").write_text("# Session Handoff\n", encoding="utf-8")

        bundle = _build_subagent_handoff_bundle(
            hunter.storage,
            program=hunter.program,
            source_root=self.target_root,
            hunt_prompt="hunt here",
        )

        self.assertIn('"program": "notion"', bundle)
        self.assertIn('"hunt_prompt": "hunt here"', bundle)
        self.assertIn("target_profile.json", bundle)
        self.assertIn("me_context.md", bundle)
        self.assertIn("session_handoff.md", bundle)
        self.assertIn("Child-agent rules", bundle)

    def test_a_call_without_a_mode_prints_usage_and_starts_nothing(self) -> None:
        for extra in ([], ["--fresh"], ["--from-file", ""]):
            with self.subTest(extra=extra), patch("agents.manual_hunter.ManualHunter") as hunter, \
                    patch("sys.stderr", new_callable=io.StringIO) as err, self.assertRaises(SystemExit) as stopped:
                main([self.program, "--lane", "apk", *extra])
            self.assertEqual(stopped.exception.code, 2)
            self.assertIn("usage:", err.getvalue())
            self.assertIn("--hunt to start a Codex hunt", err.getvalue())
            hunter.assert_not_called()

    @patch("agents.sync_reports.sync_reports_main", return_value=0)
    @patch("agents.manual_hunter._run_codex_hunt")
    def test_hunt_mode_runs_hunt_then_sync_reports(
        self,
        mock_run_codex_hunt: patch,
        mock_sync_reports_main: patch,
    ) -> None:
        mock_run_codex_hunt.return_value = subprocess.CompletedProcess(
            args=["codex", "exec"],
            returncode=0,
        )

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = main([self.program, "--lane", "apk", "--hunt"])

        self.assertEqual(rc, 0, stdout.getvalue())
        mock_run_codex_hunt.assert_called_once()
        prompt, workdir = mock_run_codex_hunt.call_args.args
        self.assertIn("## Task:", prompt)
        self.assertEqual(workdir, self.target_root)
        self.assertIn("extra_instructions", mock_run_codex_hunt.call_args.kwargs)
        self.assertIn("/ledger context handoff bundle", mock_run_codex_hunt.call_args.kwargs["extra_instructions"])
        reports_dir = self._storage().reports_root / "raw"
        mock_sync_reports_main.assert_called_once_with(
            self.program,
            source_dir=str(reports_dir),
            source_root=str(self.target_root),
            family="binaries",
            lane="apk",
            hunt_type="apk",
            verbose=True,
        )
        self.assertTrue(reports_dir.is_dir())


if __name__ == "__main__":
    unittest.main()
