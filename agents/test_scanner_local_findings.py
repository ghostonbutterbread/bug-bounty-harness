"""Guardrails for scanner-local finding collectors.

These scanners may emit local JSON/Markdown/campaign artifacts, but BUGSPEC-2
canonical ledger writes must stay in the team orchestration layer after review.
"""

from __future__ import annotations

import ast
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from agents import secrets_finder, zero_day_hunter


CANONICAL_LEDGER_MODULES = {
    "agents.ledger",
    "agents.ledger_v2",
    "bounty_core.ledger",
}


def _imports_for(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
    return imports


class ScannerLocalFindingGuardrailTests(unittest.TestCase):
    def test_zero_day_hunter_route_local_constants_and_generic_names_are_not_tainted(self) -> None:
        source = """
import json
import os

@app.route("/health")
def healthcheck():
    payload = "uptime"
    os.system("uptime")
    os.system(payload)
    json.loads("{}")
""".strip()

        findings = zero_day_hunter.PythonAnalyzer(Path("app.py"), source).analyze()

        self.assertEqual(findings, [])

    def test_zero_day_hunter_route_context_only_amplifies_proven_request_taint(self) -> None:
        source = """
import os

@app.route("/run")
def handler(request):
    os.system(request.args.get("cmd"))
""".strip()

        findings = zero_day_hunter.PythonAnalyzer(Path("app.py"), source).analyze()

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "python-os-command-injection")
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_scanner_modules_do_not_import_canonical_ledger_writers(self) -> None:
        for module in (zero_day_hunter, secrets_finder):
            path = Path(module.__file__).resolve()
            imported = _imports_for(path)
            self.assertTrue(
                CANONICAL_LEDGER_MODULES.isdisjoint(imported),
                f"{path.name} imported canonical ledger modules: "
                f"{sorted(CANONICAL_LEDGER_MODULES & imported)}",
            )

    def test_zero_day_hunter_add_finding_is_scanner_local_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            source_path = Path(tmpdir) / "app.py"
            source_path.write_text(
                "def handler(request):\n"
                "    return eval(request.args.get('cmd'))\n",
                encoding="utf-8",
            )

            hunter = zero_day_hunter.ZeroDayHunter(severity="MEDIUM", lang="python")
            with patch("bounty_core.ledger.add_finding") as ledger_add:
                files_scanned, findings = hunter.scan_file(source_path)

            self.assertEqual(files_scanned, 1)
            self.assertEqual(len(findings), 1)
            ledger_add.assert_not_called()

    def test_secrets_finder_save_results_keeps_legacy_local_sinks_outside_ledger(self) -> None:
        class FakeCampaignState:
            instances: list["FakeCampaignState"] = []

            def __init__(self) -> None:
                self.add_finding = Mock()
                self.instances.append(self)

        finding = secrets_finder.FindingRecord(
            type="github_token",
            severity="CRITICAL",
            value="ghp_" + "A" * 36,
            source_file="bundle.js",
            source_path="/tmp/bundle.js",
            line_number=7,
            line_context="const token = 'ghp_...';",
            description="GitHub token found in source",
            impact="Can permit repository, package, or workflow access",
            source_kind="js",
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            finder = secrets_finder.SecretsFinder(
                program="Example Program",
                campaign_id="campaign-1",
                max_workers=1,
            )
            finder._add_finding(finding)

            with (
                patch("bounty_core.ledger.add_finding") as ledger_add,
                patch.object(secrets_finder, "CampaignState", FakeCampaignState),
                patch.object(secrets_finder, "create_finding", Mock(return_value={"id": "local-1"})),
                patch.object(secrets_finder, "save_finding", Mock(return_value="/tmp/local-1.json")),
            ):
                outputs = finder.save_results(Path(tmpdir) / "out")

            self.assertTrue(Path(outputs["json"]).is_file())
            self.assertTrue(Path(outputs["report"]).is_file())
            self.assertTrue(Path(outputs["meta"]).is_file())
            ledger_add.assert_not_called()
            self.assertEqual(len(FakeCampaignState.instances), 1)
            FakeCampaignState.instances[0].add_finding.assert_called_once()


# --- zero_day_hunter runs, with stand-ins for the claude and codex commands


@pytest.fixture
def hunter_run(tmp_path, monkeypatch, capsys):
    """Run the command line over tmp files; returns (exit code, report, stderr)."""
    source = tmp_path / "src"
    source.mkdir()
    fakes = tmp_path / "fakes"
    fakes.mkdir()
    monkeypatch.setenv("PATH", f"{fakes}:/usr/bin:/bin")
    monkeypatch.setattr(zero_day_hunter, "SubagentLogger", None)

    def model(name: str, body: str) -> None:
        (fakes / name).write_text(f"#!/bin/bash\nprompt=$(cat)\n{body}\n", encoding="utf-8")
        (fakes / name).chmod(0o755)

    def run(files: dict[str, str], *flags: str, target: str = "--dir", name: str = ""):
        for file_name, text in files.items():
            (source / file_name).write_text(text, encoding="utf-8")
        code = zero_day_hunter.main([target, str(source / name), *flags])
        output = capsys.readouterr()
        return code, json.loads(output.out) if output.out else None, output.err

    run.model = model
    run.root = tmp_path
    return run


EVAL_TWICE = "def a(request):\n    eval(request.x)\n\ndef b(request):\n    eval(request.y)\n"


def test_one_unparseable_file_does_not_lose_the_scan(hunter_run) -> None:
    code, report, error = hunter_run({"app.py": EVAL_TWICE, "old.py": "print 'python 2'\n"}, "--no-validate")
    assert code == 3 and report["summary"]["finding_count"] == 2
    assert [Path(item["file"]).name for item in report["not_scanned"]] == ["old.py"] and "old.py" in error


def test_a_scan_of_no_source_files_is_an_error(hunter_run) -> None:
    for flags in ({}, {"target": "--file", "name": "notes.txt"}):
        code, report, error = hunter_run({"notes.txt": "x"}, "--no-validate", **flags)
        assert code == 2 and report is None and "nothing was scanned" in error


def test_the_gate_drops_only_the_finding_it_rejected(hunter_run) -> None:
    hunter_run.model("claude", "echo '[VALID] Id=1 - reachable'; echo '[REJECT] Id=2 - constant'; echo 'CONFIRMED: no'")
    report_path = hunter_run.root / "report.md"
    code, report, _ = hunter_run({"app.py": EVAL_TWICE + "\ndef c(request):\n    eval(request.z)\n"},
                                 "--report", str(report_path))
    assert code == 1 and [item["line"] for item in report["findings"]] == [2, 8]
    assert report["summary"]["finding_count"] == 2
    assert report["ai_gate"]["unreviewed_count"] == 1 and report["ai_gate"]["rejected"][0].endswith("app.py:5")
    assert "**AI Gate:** claude" in report_path.read_text(encoding="utf-8")


def test_a_gate_that_rejects_everything_leaves_nothing(hunter_run) -> None:
    hunter_run.model("claude", "echo '[REJECT] Id=1 - no'; echo '[REJECT] Id=2 - no'")
    report_path = hunter_run.root / "report.md"
    report_path.write_text("last week's findings", encoding="utf-8")
    code, report, _ = hunter_run({"app.py": EVAL_TWICE}, "--report", str(report_path))
    assert (code, report["findings"]) == (0, [])
    assert "**Findings:** 0" in report_path.read_text(encoding="utf-8"), "an older report must not stay in place"


def test_a_gate_that_did_not_run_is_not_reported_as_a_filter(hunter_run) -> None:
    hunter_run.model("claude", "exit 1")
    report_path = hunter_run.root / "report.md"
    code, report, error = hunter_run({"app.py": EVAL_TWICE}, "--report", str(report_path))
    assert code == 1 and len(report["findings"]) == 2
    assert report["ai_gate"]["filter_applied"] is False and "claude: exit code 1; codex: " in report["ai_gate"]["error"]
    assert "unreviewed" in error and "**AI Gate:** not run" in report_path.read_text(encoding="utf-8")


def test_codex_is_called_with_a_command_it_has_and_large_prompts_fit(hunter_run) -> None:
    hunter_run.model("codex", '[ "$1" = exec ] || exit 2; echo "[VALID] Id=1"; echo "${#prompt}" >> "$0.size"')
    lines = "".join(f"def f{index}(request):\n    eval(request.args['{'x' * 200}'])\n" for index in range(300))
    _, report, _ = hunter_run({"app.py": lines}, "--gate-model", "codex", "--min-poc-severity", "CRITICAL")
    assert report["ai_gate"]["model"] == "codex"
    assert int((hunter_run.root / "fakes/codex.size").read_text().split()[0]) > 131072


def test_a_poc_belongs_to_one_finding_and_low_ones_stay_in_the_report(hunter_run) -> None:
    hunter_run.model("claude", """case "$prompt" in
*'Findings (JSON)'*) echo '[VALID] Id=1'; echo '[VALID] Id=2' ;;
*request.x*) printf 'CONFIRMED: yes\\nIMPACT: runs code\\nPOC: curl one\\n  curl two\\nSEVERITY_OVERRIDE: none\\n' ;;
*) printf 'CONFIRMED: no\\nSEVERITY_OVERRIDE: LOW\\n' ;;
esac""")
    report_path = hunter_run.root / "report.md"
    _, report, _ = hunter_run({"app.py": EVAL_TWICE}, "--report", str(report_path))
    first, second = report["findings"]
    assert first["poc"]["confirmed"] is True and first["poc"]["poc_snippet"] == "curl one\n  curl two"
    assert second["poc"]["confirmed"] is False and second["severity"] == "LOW"
    assert report["summary"]["severity_counts"]["LOW"] == 1
    text = report_path.read_text(encoding="utf-8")
    assert text.count("judged real by claude") == 1 and "## LOW — 1 findings" in text


def test_an_apostrophe_in_page_text_does_not_hide_later_code(hunter_run) -> None:
    _, report, _ = hunter_run({"page.jsx": "<p>Don't</p>\neval(req.body.code)\n"}, "--no-validate")
    assert [item["line"] for item in report["findings"]] == [2]


if __name__ == "__main__":
    unittest.main()
