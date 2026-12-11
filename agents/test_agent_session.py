"""agent_session: the writing agent recorded on ledger findings for Bounty Board (synthetic storage only)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bounty_core.storage import resolve_storage

from agents.agent_session import current_agent_session

CLAUDE_ENV = {"CLAUDE_CODE_SESSION_ID": "fb28251a-0c38-490f-86ae-0925f5727d7f", "HERDR_PANE_ID": "w2A:p1W",
              "HERDR_SESSION": "ssh-workspace"}
AGENT_VARS = ("CLAUDE_CODE_SESSION_ID", "HERDR_PANE_ID", "HERDR_SESSION")


class CurrentAgentSession(unittest.TestCase):
    def test_claude_in_herdr(self):
        record = current_agent_session(CLAUDE_ENV)
        recorded_at = record.pop("recorded_at")
        self.assertRegex(recorded_at, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(record, {"cli": "claude", "id": "fb28251a-0c38-490f-86ae-0925f5727d7f",
                                  "pane_id": "w2A:p1W", "herdr_session": "ssh-workspace"})

    def test_pane_only_and_session_only(self):
        pane = current_agent_session({"HERDR_PANE_ID": "w1:p2", "HERDR_SESSION": "s"})
        self.assertEqual({k: pane[k] for k in pane if k != "recorded_at"}, {"pane_id": "w1:p2", "herdr_session": "s"})
        lone = current_agent_session({"CLAUDE_CODE_SESSION_ID": "abc", "HERDR_SESSION": "s"})
        self.assertEqual({k: lone[k] for k in lone if k != "recorded_at"}, {"cli": "claude", "id": "abc"})

    def test_nothing_outside_an_agent_and_odd_values_dropped(self):
        self.assertIsNone(current_agent_session({}))
        self.assertIsNone(current_agent_session({"HERDR_SESSION": "s"}))
        self.assertIsNone(current_agent_session({"HERDR_PANE_ID": "w1:p1\x1b[2J", "CLAUDE_CODE_SESSION_ID": "a b"}))
        self.assertIsNone(current_agent_session({"CLAUDE_CODE_SESSION_ID": "x" * 300}))


class ManualImportRecordsTheWriter(unittest.TestCase):
    """manual_hunter --from-file in a subprocess, as an agent runs it: the ledger row carries agent_session."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.storage = self.root / "storage"
        self.layout = resolve_storage("synthetic_writer", family="binaries", lane="apk", root_override=self.storage, create=False)
        base = {k: v for k, v in os.environ.items() if k not in AGENT_VARS}
        self.env = {**base, "HOME": str(self.root), "XDG_CONFIG_HOME": str(self.root / "config"),
                    "XDG_CACHE_HOME": str(self.root / "cache"), "XDG_DATA_HOME": str(self.root / "data"),
                    "TMPDIR": str(self.root)}
        self.note = self.root / "note.md"
        self.note.write_text("Title: Fixture finding\nClass: xss\nFile: src/app.js\nAttacker gets: a record owned by "
                             "the second test account.\nAttacker needs: one owned test account.\nProof: the response "
                             "returned the second account record.\nDescription: Synthetic observation.\n")

    def run_import(self, env):
        return subprocess.run([sys.executable, "-m", "agents.manual_hunter", "synthetic_writer", "--lane", "apk",
                               "--root", str(self.storage), "--source-root", str(self.root), "--from-file", str(self.note)],
                              cwd=Path(__file__).resolve().parents[1], env=env, text=True, capture_output=True, timeout=60)

    def row(self):
        row, = json.loads((self.layout.ledgers_root / "ledger.json").read_text())["findings"]
        return row

    def test_agent_import_records_agent_session(self):
        result = self.run_import({**self.env, **CLAUDE_ENV})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        writer = self.row()["agent_session"]
        self.assertEqual((writer["cli"], writer["id"], writer["pane_id"], writer["herdr_session"]),
                         ("claude", CLAUDE_ENV["CLAUDE_CODE_SESSION_ID"], "w2A:p1W", "ssh-workspace"))

    def test_import_outside_an_agent_records_nothing(self):
        result = self.run_import(self.env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("agent_session", self.row())


if __name__ == "__main__":
    unittest.main()
