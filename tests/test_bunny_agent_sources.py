"""One physical source per reusable Bunny worker definition."""

from pathlib import Path
import io
import subprocess
import tarfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
ROLES = ("hunter", "recon", "verifier", "reporter")


class BunnyAgentSourcesTest(unittest.TestCase):
    def test_canonical_roles_are_regular_files_under_root_agents(self):
        for role in ROLES:
            name = f"bunny-{role}"
            source = ROOT / "agents" / f"{name}.md"
            with self.subTest(role=role):
                self.assertTrue(source.is_file())
                self.assertFalse(source.is_symlink())
                body = source.read_text(encoding="utf-8")
                self.assertTrue(body.startswith(f"---\nname: {name}\n"))
                self.assertIn("description: ", body)
                self.assertIn("load `bunny-collaborative`", body)
                self.assertIn("Do not allocate other workers", body)
                self.assertIn("**Load first** list", body)
                self.assertIn("first checkpoint", body)
                self.assertIn("load that class's set from `agents/class-skills.json`", body)
                self.assertNotIn("applicable policy and specialist skills before acting", body)

    def test_specialist_identity_leads_and_instincts_remain_evidence_led(self):
        specialties = {
            "hunter": "offensive-security researcher",
            "recon": "bug bounty reconnaissance specialist",
            "verifier": "vulnerability-validation specialist",
            "reporter": "vulnerability report writer",
        }
        for role, specialty in specialties.items():
            text = (ROOT / "agents" / f"bunny-{role}.md").read_text(encoding="utf-8")
            body = text.split("---", 2)[2].strip()
            identity = body.split("\n\n", 1)[0]
            with self.subTest(role=role):
                self.assertIn("world-class", identity)
                self.assertIn(specialty, identity)
                self.assertIn("among the best", identity)
                self.assertIn("Trust your", identity)
                self.assertIn("instincts", identity)
                self.assertIn("evidence", identity)
                self.assertLess(body.index("Trust your"), body.index("Follow the coordinator"))

    def test_skill_packaging_reads_the_same_canonical_files(self):
        for role in ROLES:
            name = f"bunny-{role}.md"
            source = ROOT / "agents" / name
            packaged = ROOT / "skills" / "bunny" / "agents" / name
            with self.subTest(role=role):
                self.assertTrue(packaged.is_symlink())
                self.assertEqual(packaged.resolve(strict=True), source.resolve(strict=True))
                self.assertEqual(packaged.read_bytes(), source.read_bytes())

    def test_git_archive_preserves_complete_package(self):
        # The index includes the migration before its first commit.
        tree = subprocess.run(
            ["git", "write-tree"], cwd=ROOT, text=True,
            capture_output=True, check=True,
        ).stdout.strip()
        archive = subprocess.run(
            ["git", "archive", tree, "agents", "skills/bunny/agents"],
            cwd=ROOT, capture_output=True, check=True,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as package:
            for role in ROLES:
                name = f"bunny-{role}.md"
                canonical = package.getmember(f"agents/{name}")
                exported = package.getmember(f"skills/bunny/agents/{name}")
                with self.subTest(role=role):
                    self.assertTrue(canonical.isfile())
                    self.assertTrue(exported.issym())
                    self.assertEqual(exported.linkname, f"../../../agents/{name}")
                    stream = package.extractfile(canonical)
                    self.assertIsNotNone(stream)
                    assert stream is not None
                    self.assertEqual(
                        stream.read(), (ROOT / "agents" / name).read_bytes(),
                    )

    def test_every_role_writes_scratch_only_in_its_packet_directory(self):
        # Sibling subagents share one session scratchpad; generic helper names at
        # its root were overwritten mid-run and retargeted another lane's browser.
        for role in ROLES:
            body = (ROOT / "agents" / f"bunny-{role}.md").read_text(encoding="utf-8")
            with self.subTest(role=role):
                self.assertIn("**Scratch:** directory your packet names", body)
                self.assertIn("`<scratchpad>/<worker-name>/`", body)
                self.assertIn("never at the session scratchpad root", body)
                self.assertIn("do not run a scratch file you did not write this run", body)

    def test_worker_packet_names_a_per_worker_scratch_directory(self):
        from agents.skill_text import norm

        dispatch = norm((ROOT / "skills" / "bunny" / "references" / "dispatch.md").read_text(encoding="utf-8"))
        packet = dispatch.split("## Worker packet", 1)[1].split("## Team communication", 1)[0]
        for phrase in ("Scratch: the worker's own directory, <scratchpad>/<worker-name>/",
                       "never at the scratchpad root", "bbh scripts/appendattempt.py",
                       "fails loudly", "Scratch: <scratchpad>/hunter-xss-search/"):
            self.assertIn(phrase, packet)
        collaborative = norm((ROOT / "skills" / "bunny-collaborative" / "SKILL.md").read_text(encoding="utf-8"))
        self.assertIn("its own Scratch: directory (<scratchpad>/<worker-name>/", collaborative)
        offhand = norm((ROOT / "skills" / "bunny-offhand" / "SKILL.md").read_text(encoding="utf-8"))
        self.assertIn("their own Scratch: directory (<scratchpad>/<worker-name>/, never the shared scratchpad root)", offhand)
        router = norm((ROOT / "skills" / "bunny" / "SKILL.md").read_text(encoding="utf-8"))
        self.assertIn("evidence destination, Scratch: directory (<scratchpad>/<worker-name>/", router)


if __name__ == "__main__":
    unittest.main()
