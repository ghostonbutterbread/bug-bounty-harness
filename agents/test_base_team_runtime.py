"""Focused tests for shared BaseTeam runtime and review CLI sandboxing."""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from agents.base_team import AgentSpec, BaseTeam, load_findings
from agents.base_team.findings import normalize_finding, read_findings_jsonl, unusable_finding_lines
from agents.base_team.review import run_review_cli
from agents.base_team.runtime import spawn_agent
from agents import base_team_core, single_agent_runner, zero_day_team  # after agents.base_team, which base_team_core imports from


class DummyTeam(BaseTeam):
    def get_static_profiles(self) -> list[AgentSpec]:
        return []

    def generate_dynamic_from_surfaces(
        self,
        surfaces: list[dict],
        *,
        snapshot_id: str,
    ) -> list[AgentSpec]:
        return []


class _FakeReviewProcess:
    def __init__(self) -> None:
        self.returncode = 0

    def communicate(self, prompt: str, timeout: int | None = None) -> tuple[str, str]:
        self.prompt = prompt
        self.timeout = timeout
        return ('{"tier":"DORMANT","safety_assumption":"trusted input"}', "")


class _FakeSpawnProcess:
    def __init__(self) -> None:
        self.pid = 4242


def test_run_review_cli_uses_read_only_codex_with_cd_flag(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    captured: dict[str, object] = {}
    fake_process = _FakeReviewProcess()

    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return fake_process

    with patch("agents.base_team.review.subprocess.Popen", side_effect=fake_popen):
        output = run_review_cli("codex", "review prompt", 7, workdir=target)

    assert output == '{"tier":"DORMANT","safety_assumption":"trusted input"}'
    assert captured["command"] == [
        "codex",
        "exec",
        "-s",
        "read-only",
        "--skip-git-repo-check",
        "--cd",
        str(target),
    ]
    assert "danger-full-access" not in captured["command"]
    assert fake_process.prompt == "review prompt"
    assert fake_process.timeout == 7


def test_normalize_finding_preserves_phased_testing_fields() -> None:
    normalized = normalize_finding(
        {
            "agent": "agent-1",
            "category": "class",
            "class_name": "ipc-bridge",
            "type": "HostRpc branch",
            "file": "src/main.js",
            "line": 10,
            "finding_role": "amplifier",
            "entry_status": "missing",
            "reportability": "hold_for_chain",
            "required_entry_primitives": ["renderer_xss"],
            "chain_handles": ["HostRpc.DownloadService"],
            "unlocked_amplifiers": ["download"],
        },
        default_agent="agent-1",
    )

    assert normalized is not None
    assert normalized["finding_role"] == "amplifier"
    assert normalized["entry_status"] == "missing"
    assert normalized["reportability"] == "hold_for_chain"
    assert normalized["required_entry_primitives"] == ["renderer_xss"]
    assert normalized["chain_handles"] == ["HostRpc.DownloadService"]
    assert normalized["unlocked_amplifiers"] == ["download"]


def test_spawn_agent_uses_read_only_codex_with_prompt_file_stdin(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    team_dir = tmp_path / "team"
    team_dir.mkdir()
    workdir = tmp_path / "repo"
    workdir.mkdir()
    log_path = tmp_path / "logs" / "agent.log"
    traces: list[dict[str, object]] = []
    active_handles: dict[str, _FakeSpawnProcess] = {}
    captured: dict[str, object] = {}
    fake_process = _FakeSpawnProcess()

    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return fake_process

    with patch("agents.base_team.runtime.subprocess.Popen", side_effect=fake_popen):
        process = spawn_agent(
            "prompt body",
            "static-review",
            log_path,
            ensure_parent=lambda path: path.parent.mkdir(parents=True, exist_ok=True),
            team_dir=team_dir,
            workdir=workdir,
            target_path=target,
            active_handles=active_handles,
            write_traces=lambda events: traces.extend(events),
            slug=lambda value: value.replace("-", "_"),
        )

    assert process is fake_process
    assert captured["command"][0:2] == ["bash", "-lc"]
    shell_command = str(captured["command"][2])
    assert "codex exec -s read-only --skip-git-repo-check --cd" in shell_command
    assert "danger-full-access" not in shell_command
    assert " < " in shell_command
    assert active_handles["static-review"] is fake_process
    assert "env" in captured["kwargs"]
    assert "CODEX_HOME" not in captured["kwargs"]["env"]
    prompt_path = Path(str(getattr(fake_process, "_bbh_prompt_path")))
    assert prompt_path.is_file()
    assert prompt_path.read_text(encoding="utf-8") == "prompt body\n"
    assert traces[0]["command"] == shell_command

    log_handle = getattr(fake_process, "_bbh_log_handle", None)
    if log_handle is not None:
        log_handle.close()


def test_spawn_agent_drops_inherited_openclaw_codex_home(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CODEX_HOME", "/home/ryushe/.openclaw/agents/main/agent/codex-home")
    target = tmp_path / "target"
    target.mkdir()
    team_dir = tmp_path / "team"
    team_dir.mkdir()
    workdir = tmp_path / "repo"
    workdir.mkdir()
    log_path = tmp_path / "logs" / "agent.log"
    active_handles: dict[str, _FakeSpawnProcess] = {}
    captured: dict[str, object] = {}
    fake_process = _FakeSpawnProcess()

    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return fake_process

    with patch("agents.base_team.runtime.subprocess.Popen", side_effect=fake_popen):
        process = spawn_agent(
            "prompt body",
            "static-review",
            log_path,
            ensure_parent=lambda path: path.parent.mkdir(parents=True, exist_ok=True),
            team_dir=team_dir,
            workdir=workdir,
            target_path=target,
            active_handles=active_handles,
            write_traces=lambda events: None,
            slug=lambda value: value.replace("-", "_"),
        )

    assert process is fake_process
    assert "CODEX_HOME" not in captured["kwargs"]["env"]

    log_handle = getattr(fake_process, "_bbh_log_handle", None)
    if log_handle is not None:
        log_handle.close()


def test_spawn_agent_artifact_write_mode_scopes_codex_to_artifact_dir(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    team_dir = tmp_path / "team"
    team_dir.mkdir()
    workdir = tmp_path / "repo"
    workdir.mkdir()
    artifacts = tmp_path / "artifacts"
    log_path = tmp_path / "logs" / "agent.log"
    traces: list[dict[str, object]] = []
    active_handles: dict[str, _FakeSpawnProcess] = {}
    captured: dict[str, object] = {}
    fake_process = _FakeSpawnProcess()

    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return fake_process

    with patch("agents.base_team.runtime.subprocess.Popen", side_effect=fake_popen):
        process = spawn_agent(
            "prompt body",
            "poc-writer",
            log_path,
            ensure_parent=lambda path: path.parent.mkdir(parents=True, exist_ok=True),
            team_dir=team_dir,
            workdir=workdir,
            target_path=target,
            active_handles=active_handles,
            write_traces=lambda events: traces.extend(events),
            slug=lambda value: value.replace("-", "_"),
            sandbox_mode="artifact-write",
            writable_artifact_dir=artifacts,
        )

    assert process is fake_process
    shell_command = str(captured["command"][2])
    assert "codex exec -s workspace-write --skip-git-repo-check --cd" in shell_command
    assert str(artifacts) in shell_command
    assert "danger-full-access" not in shell_command
    assert artifacts.is_dir()
    assert traces[0]["command"] == shell_command

    log_handle = getattr(fake_process, "_bbh_log_handle", None)
    if log_handle is not None:
        log_handle.close()


def test_base_team_review_prompt_uses_shared_normalize_relpath(tmp_path: Path) -> None:
    target = tmp_path / "target"
    src = target / "src"
    src.mkdir(parents=True)
    source_file = src / "main.js"
    source_file.write_text("console.log('demo');\n", encoding="utf-8")

    team = DummyTeam(
        "demo",
        "0day_team",
        target,
        output_root=tmp_path / "storage",
        max_agents=1,
        hunting_policy="off",
    )

    prompt = team._build_review_prompt(
        {
            "agent": "dom-xss",
            "category": "class",
            "class_name": "dom-xss",
            "type": "hash reaches html sink",
            "file": "./src\\main.js",
            "line": 1,
            "description": "User-controlled hash reaches an HTML interpretation sink.",
            "severity": "HIGH",
        },
        target,
    )

    assert f"Resolved source path: {source_file}" in prompt
    assert "Source excerpt:" in prompt
    assert "1: console.log('demo');" in prompt


def test_a_bad_line_in_held_findings_does_not_wipe_the_others(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    team = DummyTeam("demo", "0day_team", tmp_path / "app", output_root=tmp_path / "out")
    jsonl = team.storage.reports_root / "findings/amplifier_findings.jsonl"
    team._route_amplifier_findings([{"hypothesis_id": "HP-1", "type": "first"}])
    with jsonl.open("a", encoding="utf-8") as handle:
        handle.write('{"hypothesis_id": "HP-2", "type": "cut o\n')
    team._route_amplifier_findings([{"hypothesis_id": "HP-3", "type": "third"}])
    text = jsonl.read_text(encoding="utf-8")
    assert '"type": "first"' in text and '"type": "third"' in text and '"type": "cut o' in text
    assert "1 unreadable lines were kept" in jsonl.with_name("amplifier.md").read_text(encoding="utf-8")


# --- whole runs of base_team_core.main, with a stand-in for codex

FAKE_CODEX = """#!/bin/bash
case "$(cat)" in
  *answers*) echo '{}' ;;
  *crashes*) echo "not logged in" >&2; exit 7 ;;
  *hangs*) for _ in $(seq 40); do echo tick >> "$FAKE_DIR/ticks"; sleep 0.1; done ;;
esac
"""


@pytest.fixture
def main_run(tmp_path, monkeypatch, capsys):
    """Run agents that do what their name says; returns (exit code, output, stderr, covered surfaces)."""
    (tmp_path / "app").mkdir()
    (tmp_path / "home").mkdir()
    (tmp_path / "codex").write_text(FAKE_CODEX, encoding="utf-8")
    (tmp_path / "codex").chmod(0o755)
    # The agents start in a login shell, which sets PATH again from the profile.
    (tmp_path / "home/.profile").write_text(f'export PATH="{tmp_path}:$PATH"\n', encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("FAKE_DIR", str(tmp_path))
    monkeypatch.delenv("HUNTER_MEMORY_LOOP_ROOT", raising=False)
    covered: list[str] = []
    monkeypatch.setattr(BaseTeam, "update_coverage", lambda self, agent_name, surface, finding_count: covered.append(surface))

    def run(*names, flags=()):
        specs = [AgentSpec(name, "xss", name, f"this agent {name}", [], [], "demo", "", "s1") for name in names]
        monkeypatch.setattr(zero_day_team.ZeroDayTeam, "get_static_profiles", lambda self: specs)
        code = base_team_core.main(["--program", "demo", "--target-path", str(tmp_path / "app"), "--team-type", "0day_team",
                                    "--output-root", str(tmp_path / "out"), "--agents", "static", *flags])
        output = capsys.readouterr()
        return code, json.loads(output.out), output.err, covered

    run.covered = covered
    return run


@pytest.mark.parametrize("flags", [("--parallel",), ("--no-parallel",)])
def test_only_agents_that_answered_count_as_covered(main_run, flags) -> None:
    code, output, error, covered = main_run("answers", "crashes", "stays silent", flags=flags)
    assert code == 3 and covered == ["answers"]
    assert output["agents_failed"] == {
        "crashes": "exit code 7", "stays silent": "ended without a finding or an empty result"}
    assert "INCOMPLETE: crashes: exit code 7" in error


@pytest.mark.parametrize("goal, covered", [("stays silent", ["parser"]), ("crashes", [])])
def test_an_agent_told_to_leave_notes_only_is_covered_without_json(main_run, tmp_path, goal, covered) -> None:
    single_agent_runner.main(["demo", "--target", str(tmp_path / "app"), "--goal", goal, "--surface", "parser",
                              "--output-dir", str(tmp_path / "out")])
    assert main_run.covered == covered


@pytest.mark.parametrize("flags", [("--parallel",), ("--no-parallel",)])
def test_an_agent_past_the_time_limit_is_stopped_and_not_covered(main_run, monkeypatch, tmp_path, flags) -> None:
    monkeypatch.setattr(base_team_core, "DEFAULT_AGENT_TIMEOUT_SECONDS", 1)
    code, output, _, covered = main_run("hangs", flags=flags)
    assert code == 1 and covered == [] and output["agents_failed"] == {"hangs": "stopped at the time limit"}
    ticks = (tmp_path / "ticks").stat().st_size
    time.sleep(0.5)
    assert (tmp_path / "ticks").stat().st_size == ticks, "codex must stop, not only its launcher"


def test_base_team_main_exit_codes(main_run) -> None:
    code, output, _, _ = main_run("answers")
    assert code == 0 and output["incomplete"] == []
    code, _, error, _ = main_run("answers", flags=("--hunter-memory",))
    assert code == 3 and "--hunter-memory was asked for but is off" in error
    code, _, error, _ = main_run()
    assert code == 1 and "no agent was selected" in error


@pytest.mark.parametrize("read", [load_findings, read_findings_jsonl, unusable_finding_lines])
def test_findings_are_only_read_from_a_regular_file(tmp_path, read) -> None:
    assert read(tmp_path / "missing.jsonl") == []
    with pytest.raises(ValueError, match="is not a regular file"):
        read(tmp_path)
