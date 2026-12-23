import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents import bounty_notes


class BountyNotesTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.lane = self.tmp / "web_bounty" / "demo" / "web"

    def command(self, name, *args):
        return [name, "demo", "--family", "web_bounty", "--lane", "web", "--root", str(self.tmp), *args]

    def note(self, title, body, *args, bucket="handoffs"):
        return self.command("note", "--bucket", bucket, "--title", title, "--body", body, *args)

    def found(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(bounty_notes.main(self.command("search", "--json", *args)), 0)
        return [entry["path"] for entry in json.loads(out.getvalue())]

    def test_init_creates_note_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = bounty_notes.main(["init", "demo", "--family", "web_bounty", "--lane", "web", "--root", tmp])
            self.assertEqual(rc, 0)
            root = Path(tmp) / "web_bounty" / "demo" / "web"
            self.assertTrue((root / "notes" / "index.md").exists())
            self.assertTrue((root / "notes" / "hypotheses").is_dir())
            self.assertTrue((root / "working" / "scratch").is_dir())
            self.assertTrue((root / "context" / "target_profile.json").exists())

    def test_hypothesis_note_uses_bucket_and_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = bounty_notes.main(
                [
                    "note",
                    "demo",
                    "--family",
                    "web_bounty",
                    "--lane",
                    "web",
                    "--root",
                    tmp,
                    "--bucket",
                    "hypotheses",
                    "--title",
                    "Avatar metadata render",
                    "--status",
                    "testing",
                    "--run-id",
                    "run-1",
                    "--body",
                    "Check whether metadata reaches admin review.",
                    "--refs",
                    "notes/timeline/2026-06-15.md",
                    "--url",
                    "canva.com/api/designs?b=2&a=1",
                    "--tag",
                    "avatar",
                    "--report",
                    "FID-123",
                ]
            )
            self.assertEqual(rc, 0)
            note = Path(tmp) / "web_bounty" / "demo" / "web" / "notes" / "hypotheses" / "avatar-metadata-render.md"
            text = note.read_text(encoding="utf-8")
            self.assertIn("Status: testing", text)
            self.assertIn("https://canva.com/api/designs?a=1&b=2", text)
            self.assertIn("#avatar", text)
            self.assertIn("Check whether metadata reaches admin review.", text)
            index = note.parents[1] / "index.md"
            self.assertIn("hypotheses/avatar-metadata-render.md", index.read_text(encoding="utf-8"))
            machine_index = json.loads((note.parents[1] / "_index" / "notes.json").read_text(encoding="utf-8"))
            self.assertEqual(machine_index["notes"][0]["urls"], ["https://canva.com/api/designs?a=1&b=2"])
            self.assertIn("FID-123", machine_index["notes"][0]["reports"])
            self.assertIn("avatar", machine_index["notes"][0]["tags"])

    def test_search_and_link_use_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = ["demo", "--family", "web_bounty", "--lane", "web", "--root", tmp]
            bounty_notes.main(
                [
                    "note",
                    *base,
                    "--bucket",
                    "hypotheses",
                    "--title",
                    "Endpoint ownership",
                    "--status",
                    "untested",
                    "--run-id",
                    "run-1",
                    "--body",
                    "Check object ownership.",
                    "--url",
                    "https://canva.com/api/team/1",
                ]
            )
            bounty_notes.main(
                [
                    "note",
                    *base,
                    "--bucket",
                    "handoffs",
                    "--title",
                    "run-1",
                    "--slug",
                    "run-1",
                    "--run-id",
                    "run-1",
                    "--body",
                    "Continue endpoint ownership.",
                    "--link",
                    "hypotheses/endpoint-ownership.md",
                ]
            )
            rc = bounty_notes.main(
                [
                    "link",
                    *base,
                    "--source",
                    "hypotheses/endpoint-ownership.md",
                    "--target",
                    "handoffs/run-1.md",
                    "--relationship",
                    "handoff",
                ]
            )
            self.assertEqual(rc, 0)
            note = Path(tmp) / "web_bounty" / "demo" / "web" / "notes" / "hypotheses" / "endpoint-ownership.md"
            self.assertIn("[[handoffs/run-1]]", note.read_text(encoding="utf-8"))
            by_url = note.parents[1] / "_index" / "by-url.md"
            self.assertIn("[[hypotheses/endpoint-ownership|Endpoint ownership]]", by_url.read_text(encoding="utf-8"))

    def test_artifact_copies_to_scratch_and_writes_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "probe.json"
            src.write_text('{"ok": true}\n', encoding="utf-8")
            rc = bounty_notes.main(
                [
                    "artifact",
                    "demo",
                    "--family",
                    "web_bounty",
                    "--lane",
                    "web",
                    "--root",
                    tmp,
                    "--source",
                    str(src),
                    "--run-id",
                    "run-1",
                    "--note",
                    "baseline response shape",
                ]
            )
            self.assertEqual(rc, 0)
            run_root = Path(tmp) / "web_bounty" / "demo" / "web" / "working" / "scratch" / "run-1"
            self.assertTrue((run_root / "artifacts" / "probe.json").exists())
            manifest = json.loads((run_root / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["artifact_note"], "baseline response shape")

    def test_a_note_written_during_another_note_stays_in_the_index(self):
        write_index = bounty_notes.write_note_index
        others = []

        def overlap(layout, entries):
            others.append(subprocess.Popen(
                [sys.executable, bounty_notes.__file__, *self.note("Second", "b", "--run-id", "r2")],
                stdout=subprocess.DEVNULL))
            with contextlib.suppress(subprocess.TimeoutExpired):
                others[0].wait(timeout=1.5)
            write_index(layout, entries)

        with patch.object(bounty_notes, "write_note_index", overlap):
            self.assertEqual(bounty_notes.main(self.note("First", "a", "--run-id", "r1")), 0)
        self.assertEqual(others[0].wait(timeout=30), 0)
        self.assertEqual(sorted(self.found()), ["handoffs/first.md", "handoffs/second.md"])

    def test_a_damaged_index_stops_search_and_writes_without_losing_it(self):
        bounty_notes.main(self.note("First", "a", "--run-id", "r1"))
        index = self.lane / "notes" / "_index" / "notes.json"
        damaged = index.read_text(encoding="utf-8")[:-20]
        index.write_text(damaged, encoding="utf-8")
        for command in (self.command("search"), self.note("Second", "b"),
                        self.command("link", "--source", "handoffs/first.md", "--target", "x.md")):
            with self.assertRaisesRegex(SystemExit, "note index is damaged"):
                bounty_notes.main(command)
        self.assertEqual(index.read_text(encoding="utf-8"), damaged)
        self.assertFalse((self.lane / "notes" / "handoffs" / "second.md").exists())
        self.assertNotIn("Linked Context", (self.lane / "notes" / "handoffs" / "first.md").read_text(encoding="utf-8"))

    def test_same_title_from_another_run_does_not_replace_the_note(self):
        path = self.lane / "notes" / "handoffs" / "summary.md"
        bounty_notes.main(self.note("Summary", "first agent", "--run-id", "r1"))
        with self.assertRaisesRegex(SystemExit, "nothing was saved.*--slug.*--run-id r1 to replace"):
            bounty_notes.main(self.note("Summary", "second agent", "--run-id", "r2"))
        self.assertIn("first agent", path.read_text(encoding="utf-8"))

        bounty_notes.main(self.note("Summary", "first agent, revised", "--run-id", "r1"))
        self.assertIn("revised", path.read_text(encoding="utf-8"))
        bounty_notes.main(self.note("Summary", "second agent", "--run-id", "r2", "--slug", "summary-r2"))
        self.assertEqual(sorted(self.found()), ["handoffs/summary-r2.md", "handoffs/summary.md"])

        path.write_text("# by hand\n", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "not written by this tool"):
            bounty_notes.main(self.note("Summary", "again", "--run-id", "r1"))
        self.assertEqual(path.read_text(encoding="utf-8"), "# by hand\n")

    def test_every_timeline_entry_of_the_day_stays_searchable(self):
        bounty_notes.main(self.note("One", "a", "--url", "app.test/one", "--tag", "idor", bucket="timeline"))
        bounty_notes.main(self.note("Two", "b", "--url", "app.test/two", "--report", "D01", bucket="timeline"))
        for query in (("--url", "app.test/one"), ("--tag", "idor"), ("--url", "app.test/two"), ("--report", "D01")):
            self.assertEqual(len(self.found(*query)), 1, query)

    def test_artifacts_with_the_same_name_are_not_overwritten(self):
        for folder, text in (("a", "first"), ("b", "second")):
            (self.tmp / folder).mkdir()
            (self.tmp / folder / "resp.json").write_text(text, encoding="utf-8")
        (self.tmp / "c.txt").write_text("c", encoding="utf-8")
        first, second, third = (str(self.tmp / name) for name in ("a/resp.json", "b/resp.json", "c.txt"))
        run = self.lane / "working" / "scratch" / "r1"

        def store(*sources, note=""):
            return bounty_notes.main(self.command(
                "artifact", "--run-id", "r1", "--note", note, *[part for s in sources for part in ("--source", s)]))

        with self.assertRaisesRegex(SystemExit, "already exists.*nothing was copied"):
            store(third, first, second)
        self.assertEqual(list((run / "artifacts").iterdir()), [])
        self.assertEqual(store(first, note="baseline"), 0)
        with self.assertRaisesRegex(SystemExit, "already exists"):
            store(second)
        self.assertEqual(store(first, third), 0)
        self.assertEqual((run / "artifacts" / "resp.json").read_text(encoding="utf-8"), "first")
        manifest = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual([Path(item).name for item in manifest["artifacts"]], ["c.txt", "resp.json"])
        self.assertEqual(manifest["artifact_note"], "baseline")


if __name__ == "__main__":
    unittest.main()
