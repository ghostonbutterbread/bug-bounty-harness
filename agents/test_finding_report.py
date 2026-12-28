"""Integration contract for registering a Bunny report without writing its body."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agents.finding_report import register
from bounty_core.ledger import add_finding, ledger_get, patch_finding_by_fid
from bounty_core.storage import resolve_storage


class BunnyReportRegistrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.program = "fixture"
        self.layout = resolve_storage(
            self.program, family="web_bounty", lane="web",
            root_override=self.root, create=True,
        )
        added = add_finding(
            {"identity": "fixture:xss:owned", "title": "Owned XSS", "type": "xss",
             "class_name": "xss", "asset": "app.example", "status": "confirmed"},
            program=self.program, family="web_bounty", lane="web",
            root_override=self.root, packet_mode="evidence_only",
        )
        self.fid = added["finding"]["fid"]
        self.packet = Path(added["finding"]["report_dir"])

    def test_report_packet_and_submission_navigation_use_stable_descriptive_path(self):
        finding = ledger_get(self.program, self.fid, family="web_bounty", lane="web",
                             root_override=self.root)
        packet = Path(finding["report_dir"])
        self.assertEqual(packet.name, f"{self.fid}-owned-xss")
        evidence = packet / "EVIDENCE.md"
        self.assertTrue(evidence.is_file())
        final = packet / f"app-example-xss-{self.fid}.md"
        final.write_text("# Final report\n", encoding="utf-8")
        result = register(self.program, self.fid, final, lane="web", storage_root=self.root)
        self.assertEqual(result["report_path"], str(final))
        patch_finding_by_fid(self.program, self.fid, {"submission": {"state": "submitted"}},
                             family="web_bounty", lane="web", root_override=self.root,
                             packet_mode="evidence_only", write_report=False, refresh=True)
        submitted = self.layout.reports_root / "submitted" / "index.md"
        self.assertIn(self.fid, submitted.read_text(encoding="utf-8"))
        self.assertEqual(final.read_text(encoding="utf-8"), "# Final report\n")
        self.assertTrue(evidence.is_file())
        self.assertEqual(Path(ledger_get(self.program, self.fid, family="web_bounty",
                                         lane="web", root_override=self.root)["report_dir"]), packet)

    def test_provider_pin_is_accepted_evidence_only_revision(self):
        manifest = (Path(__file__).resolve().parents[1] / "requirements.txt").read_text(encoding="utf-8")
        # The safety-alert pin retains the evidence-only packet implementation:
        # 035c9a165fb6addfebb814d66b1b7f6143ab7e69 is its provider ancestor.
        # The registration tests below exercise that contract, not just the SHA.
        self.assertIn(
            "bounty-core @ git+https://github.com/ghostonbutterbread/bounty-core.git@"
            "5f5a66ac2e21426d360cccd950984a1a5ffa5de7",
            manifest.splitlines(),
        )
        self.assertNotIn("fd66f7ab9069a92c2aae624c85c00d15b6b34c90", manifest)
        self.assertNotIn("54ac5e8261edd313c815adde17d4fbb64fb4727d", manifest)

    def test_register_exact_fid_report_preserves_body_and_evidence(self):
        evidence = self.packet / "EVIDENCE.md"
        before = evidence.read_bytes()
        report = self.packet / f"app-example-xss-{self.fid}.md"
        report.write_text("# Verified owned fixture\n", encoding="utf-8")
        result = register(
            self.program, self.fid, report, lane="web", storage_root=self.root,
        )
        self.assertEqual(result["report_path"], str(report))
        self.assertIsNone(result["submission_state"])
        self.assertNotIn("ready", result)
        self.assertNotIn("submitted", result)
        self.assertEqual(report.read_text(encoding="utf-8"), "# Verified owned fixture\n")
        self.assertEqual(evidence.read_bytes(), before)
        self.assertFalse((self.packet / "REPORT.md").exists())
        self.assertFalse((self.packet / "SUBMISSION.md").exists())
        self.assertEqual(
            ledger_get(self.program, self.fid, family="web_bounty", lane="web",
                       root_override=self.root)["report_path"], str(report),
        )
        navigation = (self.layout.reports_root / "categories" / "xss" / "index.md").read_text()
        self.assertIn(f"[[../../{self.packet.name}/{report.stem}|{self.fid}]]", navigation)

    def test_registration_receipt_preserves_existing_submitted_state(self):
        report = self.packet / f"app-example-xss-{self.fid}.md"
        report.write_text("# historical final\n", encoding="utf-8")
        patch_finding_by_fid(
            self.program, self.fid, {"submission": {"state": "submitted"}},
            family="web_bounty", lane="web", root_override=self.root,
            packet_mode="evidence_only", write_report=False,
        )
        result = register(self.program, self.fid, report, lane="web", storage_root=self.root)
        self.assertEqual(result["submission_state"], "submitted")
        self.assertEqual(ledger_get(self.program, self.fid, family="web_bounty",
                                    lane="web", root_override=self.root)["submission"]["state"], "submitted")
        self.assertEqual(report.read_text(encoding="utf-8"), "# historical final\n")

    def test_cli_registers_existing_file_from_isolated_packet(self):
        report = self.packet / f"app-example-xss-{self.fid}.md"
        report.write_text("# Copy-paste-ready fixture\n", encoding="utf-8")
        command = [sys.executable, str(Path(__file__).with_name("finding_report.py")),
                   self.program, self.fid, "--lane", "web", "--report", str(report),
                   "--storage-root", str(self.root)]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["report_path"], str(report))
        self.assertEqual(report.read_text(encoding="utf-8"), "# Copy-paste-ready fixture\n")
        self.assertFalse((self.packet / "REPORT.md").exists())
        self.assertFalse((self.packet / "SUBMISSION.md").exists())
        self.assertEqual(ledger_get(self.program, self.fid, family="web_bounty",
                                    lane="web", root_override=self.root)["report_path"], str(report))

    def test_cli_accepts_a_report_path_relative_to_the_current_directory(self):
        report = self.packet / f"app-example-xss-{self.fid}.md"
        report.write_text("# fixture\n", encoding="utf-8")
        command = [sys.executable, str(Path(__file__).with_name("finding_report.py")),
                   self.program, self.fid, "--lane", "web", "--storage-root", str(self.root), "--report"]
        for cwd, given in ((self.packet, report.name), (self.root, os.path.relpath(report, self.root))):
            result = subprocess.run([*command, given], cwd=cwd, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["report_path"], str(report))
        # The packet boundary still holds for relative paths and for symlinks.
        outside = self.root / f"outside-{self.fid}.md"
        outside.write_text("# elsewhere\n", encoding="utf-8")
        link = self.packet / f"link-{self.fid}.md"
        link.symlink_to(outside)
        for given in (link.name, os.path.relpath(outside, self.packet)):
            result = subprocess.run([*command, given], cwd=self.packet, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2, result.stdout)

    def test_registration_rejects_wrong_fid_and_outside_packet(self):
        report = self.packet / f"app-example-xss-{self.fid}.md"
        report.write_text("# verified\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "existing"):
            register(self.program, self.fid, self.root / report.name,
                     lane="web", storage_root=self.root)
        with self.assertRaisesRegex(ValueError, "no finding"):
            register(self.program, "D999", report, lane="web", storage_root=self.root)
        current = ledger_get(self.program, self.fid, family="web_bounty", lane="web",
                             root_override=self.root)
        self.assertFalse(current.get("report_path"))

    # Registering also says when Ryushe wouldn't see the PoC (2026-12-28: linked PoCs vanished from the Board).
    def cli(self, body: str, env: dict | None = None, root: bool = True) -> tuple[int, dict, str]:
        self.report = self.packet / f"app-example-xss-{self.fid}.md"
        self.report.write_text(body, encoding="utf-8")
        command = [sys.executable, str(Path(__file__).with_name("finding_report.py")), self.program, self.fid,
                   "--lane", "web", "--report", str(self.report), *(["--storage-root", str(self.root)] if root else [])]
        done = subprocess.run(command, capture_output=True, text=True, check=False, env={**os.environ, **(env or {})})
        return done.returncode, json.loads(done.stdout or "{}"), done.stderr

    def test_a_named_poc_that_is_missing_or_a_link_is_reported(self):
        code, receipt, said = self.cli("Run `python3 poc.py`.\n")
        self.assertEqual((code, len(receipt["problems"])), (3, 1), said)
        self.assertIn("poc.py", said)
        self.assertTrue(ledger_get(self.program, self.fid, family="web_bounty", lane="web",
                                   root_override=self.root)["report_path"], "it is still registered")
        stored = self.root / "stored.py"
        stored.write_text("print(1)\n", encoding="utf-8")
        (self.packet / "poc.py").symlink_to(stored)
        code, _, said = self.cli("Run `python3 poc.py`.\n")
        self.assertEqual(code, 3)
        self.assertIn("poc.py is a link", said)

    def test_a_complete_report_passes(self):
        (self.packet / "poc.py").write_text("print(1)\n", encoding="utf-8")
        archive = self.packet / "_archive"
        archive.mkdir()
        (archive / "old.js").symlink_to(self.packet / "poc.py")
        body = "Run `python3 poc.py --proxy URL`. The page loads `app.min.js`. Save this as `attacker.html`.\n"
        code, receipt, said = self.cli(body)
        self.assertEqual((code, receipt["problems"]), (0, []), said)

    def test_a_running_board_is_asked_and_a_stopped_one_is_no_failure(self):
        import http.server
        import threading
        (self.packet / "poc.py").write_text("print(1)\n", encoding="utf-8")
        listed = [{"relative": f"reports/{self.packet.name}/EVIDENCE.md"}]
        asked = []

        class Board(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                self.send_response(200 if listed is not None else 404)
                self.end_headers()
                self.wfile.write(json.dumps({"artifacts": listed}).encode())

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Board)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        from agents import finding_report
        report = self.packet / f"app-example-xss-{self.fid}.md"
        report.write_text("Run `python3 poc.py`.\n", encoding="utf-8")
        old = os.environ.get("BOUNTY_BOARD_URL")
        self.addCleanup(lambda: os.environ.pop("BOUNTY_BOARD_URL", None) if old is None
                        else os.environ.__setitem__("BOUNTY_BOARD_URL", old))
        os.environ["BOUNTY_BOARD_URL"] = f"http://127.0.0.1:{server.server_port}"
        self.assertEqual(finding_report.board_view(report)[1], ["Bounty Board doesn't list poc.py, which the report uses."])
        self.assertIn(f"program={self.program}&lane=web&path={self.packet.name}%2F{report.name}", asked[0])
        listed.append({"relative": f"reports/{self.packet.name}/poc.py"})
        self.assertEqual(finding_report.board_view(report), ("shows the report and 2 files", []))
        server.shutdown()
        server.server_close()
        state, problems = finding_report.board_view(report)
        self.assertEqual(problems, [])
        self.assertIn("not checked, no answer", state)


if __name__ == "__main__":
    unittest.main()
