"""Offline checks for the legacy campaign CLI; no network or program data are used."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
# A None entry makes `import bac_checks` raise ModuleNotFoundError even when a
# copy happens to be installed, so these checks do not depend on the host.
BLOCK_BAC_CHECKS = "import sys; sys.modules['bac_checks'] = None; "


def test_campaign_cli_starts_without_the_external_bac_catalog():
    code = BLOCK_BAC_CHECKS + (
        "import runpy; sys.argv = ['run_campaign.py', '--help']; "
        f"runpy.run_path({str(ROOT / 'run_campaign.py')!r}, run_name='__main__')"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT, text=True, capture_output=True,
        env={**os.environ, "PYTHONPATH": str(ROOT)}, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "{init,status,run,report,list}" in result.stdout


def test_initializer_explains_the_missing_bac_catalog(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "bac_checks", None)
    import run_campaign

    saved = []
    state = SimpleNamespace(save=lambda *args: saved.append(args))
    status = run_campaign.run_initializer(
        SimpleNamespace(campaign="demo"), {"target": "https://example.test"}, state
    )

    out = capsys.readouterr().out
    assert status == 1
    assert "bac_checks.py is not installed" in out
    assert "run --agent fuzz" in out
    assert saved == []


def _run_fuzz_with(monkeypatch, tmp_path, failure):
    monkeypatch.setitem(sys.modules, "bac_checks", None)
    import run_campaign

    class Agent:
        def __init__(self, campaign_id, program=""):
            pass

        def run(self, max_requests):
            raise failure

    monkeypatch.setattr(run_campaign, "FuzzAgent", Agent)
    state = SimpleNamespace(CAMPAIGNS_DIR=tmp_path)
    args = SimpleNamespace(campaign="demo", max_requests=10)
    campaign = {"program_config": {"program": "synthetic"}}
    return run_campaign.run_fuzz(args, campaign, state)


def test_fuzz_failure_withholds_arbitrary_exception_text(monkeypatch, tmp_path, capsys):
    marker = "SYNTHETIC-MARKER-7f3a"
    assert _run_fuzz_with(monkeypatch, tmp_path, RuntimeError(f"upstream said {marker}")) == 1

    out = capsys.readouterr().out
    assert marker not in out
    assert "RuntimeError" in out and "withheld" in out
    logs = list((tmp_path / "demo").glob("fuzz_error_*.log"))
    assert len(logs) == 1 and str(logs[0]) in out
    assert logs[0].stat().st_mode & 0o777 == 0o600
    assert marker in logs[0].read_text()


def test_fuzz_failure_keeps_operator_messages(monkeypatch, tmp_path, capsys):
    from agents.fuzz_runner import operator_error

    failure = operator_error(ValueError("saved scope for program 'synthetic' has no allow entries"))
    assert _run_fuzz_with(monkeypatch, tmp_path, failure) == 1

    out = capsys.readouterr().out
    assert "has no allow entries" in out
    assert not list(tmp_path.glob("demo/fuzz_error_*.log"))


def test_fuzz_failure_log_survives_unencodable_text(monkeypatch, tmp_path, capsys):
    marker = "SYNTHETIC-MARKER-surrogate \udcff"
    assert _run_fuzz_with(monkeypatch, tmp_path, RuntimeError(marker)) == 1

    out = capsys.readouterr().out
    assert "SYNTHETIC-MARKER" not in out and "RuntimeError" in out
    logs = list((tmp_path / "demo").glob("fuzz_error_*.log"))
    assert len(logs) == 1 and "SYNTHETIC-MARKER-surrogate \\udcff" in logs[0].read_text()


def test_fuzz_failure_falls_back_to_type_only_when_the_log_write_fails(monkeypatch, tmp_path, capsys):
    import run_campaign

    def broken_format(exc):
        raise ValueError("synthetic formatter failure")

    monkeypatch.setattr(run_campaign.traceback, "format_exception", broken_format)
    assert _run_fuzz_with(monkeypatch, tmp_path, RuntimeError("SYNTHETIC-MARKER-x")) == 1
    out = capsys.readouterr().out
    assert "SYNTHETIC-MARKER" not in out
    assert "RuntimeError" in out and "not recorded (ValueError)" in out


def test_init_scopes_the_host_of_a_full_url_and_finds_its_program(monkeypatch, tmp_path, capsys):
    import run_campaign

    scopes = tmp_path / "scopes"
    (scopes / "synthetic").mkdir(parents=True)
    monkeypatch.setattr(run_campaign, "scopes_base", lambda: scopes)
    saved = {}

    class State:
        def exists(self, _name):
            return False

        def create(self, _name, target, domains):
            return {"target": target, "scope": {"domains": domains}, "stats": {}}

        def save(self, _name, campaign):
            saved.update(campaign)

    monkeypatch.setattr(run_campaign, "CampaignState", State)
    monkeypatch.setattr(run_campaign.ProgramConfig, "load", classmethod(lambda cls, program: cls(program=program)))
    args = SimpleNamespace(campaign="demo", target="HTTPS://www.synthetic.com/app", domains=None, program=None,
                           creds=None, account_a=None, account_b=None, force=False)
    assert run_campaign.cmd_init(args) == 0
    assert saved["scope"]["domains"] == ["www.synthetic.com"]
    assert saved["program_config"]["program"] == "synthetic"


def test_fuzz_run_names_the_paths_it_did_not_send(monkeypatch, tmp_path, capsys):
    import run_campaign

    class Agent:
        def __init__(self, campaign_id, program=""):
            pass

        def run(self, max_requests):
            return {"not_sent": ["https://synthetic.invalid: 40 paths of common.txt"]}

    monkeypatch.setattr(run_campaign, "FuzzAgent", Agent)
    run_campaign.run_fuzz(SimpleNamespace(campaign="demo", max_requests=10),
                          {"program_config": {"program": "synthetic"}}, SimpleNamespace(CAMPAIGNS_DIR=tmp_path))
    assert "NOT SENT: https://synthetic.invalid: 40 paths of common.txt" in capsys.readouterr().out
