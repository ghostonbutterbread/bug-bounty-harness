"""Focused tests for APK deep-dive orchestration."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

import pytest

from agents import apk_deep_dive
from agents.apk_surface_registry import ApkSurfaceRegistry


class ApkDeepDiveLedgerPersistenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.tmp = Path(self.tempdir.name)

    def test_new_raw_finding_uses_check_reservation_then_team_adapter(self) -> None:
        raw_finding = {
            "type": "exported-provider-file-read",
            "title": "Exported provider exposes private files",
            "file": "smali/com/example/Provider.smali",
            "severity": "HIGH",
        }
        reserved_finding = {
            **raw_finding,
            "fid": "D01",
            "snapshot_id": "snap-1",
            "version_label": "1.2.3",
            "run_id": "run-1",
        }
        root_override = self.tmp / "storage-root"
        ledger = Mock()
        ledger.check.return_value = (False, "D01", reserved_finding)
        ledger.snapshot_id = "snap-1"
        ledger.version_label = "1.2.3"
        ledger.run_id = "run-1"
        ledger.family = "binaries"
        ledger.lane = "apk"
        ledger.root_override = root_override
        registry = Mock()

        parent = Mock()
        parent.attach_mock(ledger.check, "check")

        with (
            patch.object(apk_deep_dive, "update_team_finding", return_value=reserved_finding) as update_mock,
            patch("bounty_core.ledger.add_finding") as add_finding_mock,
        ):
            parent.attach_mock(update_mock, "update_team_finding")
            count = apk_deep_dive._persist_pass2_findings(
                [raw_finding],
                ledger=ledger,
                registry=registry,
                program="Example_Program",
            )

        self.assertEqual(count, 1)
        expected_calls = [
            call.check(raw_finding),
            call.update_team_finding(
                "Example_Program",
                reserved_finding,
                snapshot_id="snap-1",
                version_label="1.2.3",
                run_id="run-1",
                agent="deep-dive",
                family="binaries",
                lane="apk",
                root_override=root_override,
                write_report=False,
                refresh=False,
                update_current=False,
                update_sighting=False,
            ),
        ]
        self.assertEqual(parent.mock_calls[:2], expected_calls)
        ledger.update.assert_not_called()
        add_finding_mock.assert_not_called()
        registry.record_progressive_finding.assert_called_once_with(raw_finding, requested_by="deep_dive")
        self.assertNotIn("fid", raw_finding)


# --- whole runs, with a stand-in for the codex command

FAKE_CODEX = """#!/bin/bash
cat > "$FAKE_DIR/prompt.$$"
echo "$@" >> "$FAKE_DIR/calls"
if grep -q 'You are an exploit developer' "$FAKE_DIR/prompt.$$"; then cat "$FAKE_DIR/chains"; else cat "$FAKE_DIR/answer"; fi
exit "$(cat "$FAKE_DIR/exit")"
"""
FINDING = {"type": "other", "title": "exported screen runs input", "severity": "HIGH", "file": "smali/com/ex/Main.smali",
           "description": "extra reaches exec", "impact": "code runs"}


def component(name: str, kind: str = "activity", **metadata) -> dict:
    return {"class_name": name, "component_type": kind, "exported": True, "metadata": metadata,
            "file_path": "smali/com/ex/Main.smali"}


@pytest.fixture
def dive(tmp_path, monkeypatch, capsys):
    """Run the real command line; returns (exit code, output folder, stdout, stderr)."""
    app = tmp_path / "app"
    (app / "smali/com/ex").mkdir(parents=True)
    (app / "smali/com/ex/Main.smali").write_text(".class Lcom/ex/Main;\n", encoding="utf-8")
    (tmp_path / "app.apk").write_text("apk", encoding="utf-8")
    registry = ApkSurfaceRegistry.create(tmp_path / "surface_registry.json", apk_path=tmp_path / "app.apk",
                                         extracted_root=app, package_name="com.ex", version_name="1.0")
    registry.payload["components"] = [component("com.ex.Main")]
    registry.save()
    fakes = tmp_path / "fakes"
    fakes.mkdir()
    (fakes / "codex").write_text(FAKE_CODEX, encoding="utf-8")
    (fakes / "codex").chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    (home / ".profile").write_text(f'export PATH="{fakes}:$PATH"\n', encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"{fakes}:{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_DIR", str(fakes))
    monkeypatch.setattr(apk_deep_dive, "BountyMemory", None)
    ledger = Mock(root_override=None)
    ledger.check.side_effect = lambda finding: (False, "D01", {**finding, "fid": "D01"})
    monkeypatch.setattr(apk_deep_dive, "create_team_ledger", Mock(return_value=ledger))
    monkeypatch.setattr(apk_deep_dive, "update_team_finding", Mock())

    def run(answer: object, *flags: str, exit_code: int = 0, chains: object = {"chains": []}, apk="app.apk",
            components: list[dict] | None = None):
        if components is not None:
            registry.payload["components"] = components
            registry.save()
        (fakes / "answer").write_text(answer if isinstance(answer, str) else json.dumps(answer), encoding="utf-8")
        (fakes / "chains").write_text(chains if isinstance(chains, str) else json.dumps(chains), encoding="utf-8")
        (fakes / "exit").write_text(str(exit_code), encoding="utf-8")
        monkeypatch.setattr(sys, "argv", ["apk_deep_dive.py", "demo", "--apk", str(tmp_path / apk), "--registry",
                                          str(registry.registry_path), "--output-dir", str(tmp_path / "out"), *flags])
        code = apk_deep_dive.main()
        output = capsys.readouterr()
        return code, tmp_path / "out", output.out, output.err

    run.root = tmp_path
    run.registry = registry
    run.prompts = lambda: "\n".join(path.read_text(encoding="utf-8") for path in sorted(fakes.glob("prompt.*")))
    run.calls = lambda: (fakes / "calls").read_text(encoding="utf-8") if (fakes / "calls").exists() else ""
    return run


def test_an_apk_file_is_read_from_the_folder_it_was_decoded_to(dive):
    code, out, _, _ = dive({"findings": []})
    assert code == 0 and (out / "COMPLETE").exists()
    assert f"-C {dive.root / 'app'}" in dive.calls()
    assert sorted(path.name for path in (dive.root / "app").iterdir()) == ["smali"], "nothing is written into the app"


@pytest.mark.parametrize("apk", ["other.apk", "missing.apk", "empty"])
def test_a_source_the_registry_does_not_describe_is_an_error(dive, apk):
    (dive.root / "other.apk").write_text("other", encoding="utf-8")
    (dive.root / "empty").mkdir()
    code, out, _, error = dive({"findings": []}, apk=apk)
    assert code == 1 and "nothing was analysed" in error
    assert dive.calls() == "" and not (out / "COMPLETE").exists()


@pytest.mark.parametrize("answer, exit_code", [
    ("not logged in", 1), ("", 0), ("I could not read the file.", 0), ({"surface_analysis": {}}, 0), ('["a"]', 0),
    ({"findings": None}, 0), ({"findings": ["text"]}, 0),
])
def test_a_surface_without_a_usable_answer_is_not_complete_or_tested(dive, monkeypatch, answer, exit_code):
    memory = Mock()
    memory.is_tested.return_value = False
    monkeypatch.setattr(apk_deep_dive, "BountyMemory", Mock(return_value=memory))
    code, out, stdout, error = dive(answer, exit_code=exit_code)
    assert code == 1 and "surface not analysed: com.ex.Main" in error and "DEEP DIVE COMPLETE" not in stdout
    memory.claim_tested.assert_not_called()
    assert not (out / "COMPLETE").exists()
    assert dive({"findings": []})[0] == 0, "the next run does the work instead of saying it is complete"


def test_a_model_that_times_out_is_reported(dive, monkeypatch):
    monkeypatch.setattr(apk_deep_dive, "_call_codex", Mock(side_effect=subprocess.TimeoutExpired("codex", 600)))
    code, _, _, error = dive({"findings": []})
    assert code == 1 and "no answer after 600s" in error


def test_a_failed_chain_pass_is_not_no_chains(dive):
    code, out, _, error = dive({"findings": [FINDING, {**FINDING, "title": "second"}]}, chains="rate limited")
    assert code == 3 and "the chain pass failed" in error and not (out / "COMPLETE").exists()


def test_findings_the_ledger_refused_are_named(dive, monkeypatch):
    monkeypatch.setattr(apk_deep_dive, "update_team_finding", Mock(side_effect=OSError("locked")))
    code, out, _, error = dive({"findings": [FINDING]})
    assert code == 3 and "1 finding(s) not saved to the ledger" in error
    assert "exported screen runs input" in (out / "findings" / "findings.jsonl").read_text(encoding="utf-8")


def test_a_guarded_component_is_not_ranked_as_open(dive):
    provider = component("com.ex.Prov", "provider", permission="", read_permission="com.ex.READ")
    dive.registry.payload["content_providers"] = [provider]
    code, out, _, _ = dive({"findings": []}, components=[
        component("com.ex.Guarded", permission="com.ex.SIGNATURE", intent_actions=["android.intent.action.VIEW"]),
        component("com.ex.Open"), component("com.ex.Prov", "provider", permission=""),
    ])
    surfaces = {item["name"]: item for item in json.loads((out / "pass1_surface_scout.json").read_text())["all_surfaces"]}
    assert code == 0 and len(surfaces) == 3
    assert surfaces["com.ex.Open"]["reasons"] == ["exported with no permission"]
    assert surfaces["com.ex.Guarded"]["reasons"] == ["interesting action: android.intent.action.VIEW"]
    assert surfaces["com.ex.Prov"]["permissions"] == ["com.ex.READ"]
    assert dive.calls().count("exec") == 3, "a provider listed twice is read once"
    assert "Permissions: com.ex.SIGNATURE" in dive.prompts()


def test_the_summary_counts_what_was_not_read(dive):
    dive.registry.payload["url_schemes"] = [{"class_name": "exapp://"}]
    code, _, stdout, _ = dive({"findings": []}, "--max-surfaces", "1",
                              components=[component(f"com.ex.A{index}") for index in range(4)])
    assert code == 0
    assert "4 surfaces ranked, 0 already tested, 3 left out by --max-surfaces" in stdout
    assert "Not ranked or read by this script: 1 url_schemes" in stdout


def test_already_tested_surfaces_do_not_use_up_the_budget(dive, monkeypatch):
    memory = Mock()
    memory.is_tested.side_effect = lambda program, key: key.endswith("com_ex_a0") and ":1.0:" in key
    monkeypatch.setattr(apk_deep_dive, "BountyMemory", Mock(return_value=memory))
    code, out, _, _ = dive({"findings": []}, "--max-surfaces", "1",
                           components=[component(f"com.ex.A{index}") for index in range(2)])
    scout = json.loads((out / "pass1_surface_scout.json").read_text())
    assert (code, scout["selected"], scout["already_tested"]) == (0, ["com.ex.A1"], ["com.ex.A0"])


def test_two_apps_on_one_day_do_not_share_a_run_folder(dive, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: dive.root / "home"))
    argv = ["apk_deep_dive.py", "demo", "--apk", str(dive.root / "app"), "--registry", str(dive.registry.registry_path)]
    dive({"findings": []})
    for version in ("1.0", "2.0"):
        dive.registry.payload["version_name"] = version
        dive.registry.save()
        monkeypatch.setattr(sys, "argv", argv)
        assert apk_deep_dive.main() == 0
        assert "Already complete" not in capsys.readouterr().out
    assert len(list((dive.root / "home").rglob("COMPLETE"))) == 2


if __name__ == "__main__":
    unittest.main()
