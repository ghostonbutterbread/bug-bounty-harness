"""Offline tests for the cross-run summary (skills/agent-audit/scripts/run_summary.py).

Every transcript and git repository here is synthetic and lives under tmp_path.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from test_run_timeline import BEARER, JWT, LOAD_FIRST_PACKET, Claude, _omp_rows, _write, attempt, tool

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "agent-audit" / "scripts" / "run_summary.py"
SINCE = "2026-12-01 00:00"


def _run(args: list[str], home: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "HOME": str(home), "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True,
                          check=False, env=env, cwd=home)


def _at(rows: list[dict], start: str) -> list[dict]:
    """Re-stamp rows one second apart from ``start`` (UTC, 'YYYY-MM-DDTHH:MM')."""
    base = datetime.fromisoformat(start).replace(tzinfo=timezone.utc).timestamp()
    for offset, row in enumerate(rows):
        if "timestamp" in row:
            row["timestamp"] = datetime.fromtimestamp(base + offset, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return rows


def _age(path: Path, seconds: float) -> None:
    moment = time.time() - seconds
    os.utime(path, (moment, moment))


def _home(tmp_path: Path) -> tuple[Path, dict[str, Path]]:
    home = tmp_path / "home"
    slug = re.sub(r"[^A-Za-z0-9]", "-", str(home)) + "-Shared-lab"
    projects = home / ".claude" / "projects" / slug
    main = _write(projects / "sess-m.jsonl", _at(Claude("sess-m").user(f"Run bunny on the lab {BEARER}").assistant(
        tool("m1", "Skill", skill="general-security-testing-policy"),
        tool("m2", "Skill", skill="injection-testing-policy"),
        tool("m3", "Skill", skill="xss"),
        tool("m4", "Bash", description="Record xss", command=attempt("xss")),
        tool("m5", "Bash", description="Record sqli", command=attempt("sqli")),
        tool("s1", "Agent", description="Hunt1 xss", subagent_type="bunny-hunter", prompt=LOAD_FIRST_PACKET),
        tool("s2", "Agent", description="Recon gaps", subagent_type="bunny-recon", prompt="PROMPT-MARKER map gaps"),
        tool("m6", "Bash", description="Probe", command="curl http://127.0.0.1/COMMAND-MARKER"),
    ).result("m6", "RESULT-MARKER").rows, "2026-12-01T10:00"))
    subagents = projects / "sess-m" / "subagents"
    hunter = _write(subagents / "agent-hhh.jsonl", _at(Claude("sess-m", "hhh").assistant(
        tool("h1", "Skill", skill="general-security-testing-policy"),
        tool("h2", "Skill", skill="bunny-collaborative"),
        tool("h3", "Skill", skill="xss"),
    ).rows, "2026-12-01T10:05"))
    recon = _write(subagents / "agent-rrr.jsonl", _at(Claude("sess-m", "rrr").assistant(
        tool("r1", "Read", file_path="/lab/notes.md")).rows, "2026-12-01T10:40"))
    for agent_id, meta in {
        "hhh": {"agentType": "bunny-hunter", "description": f"Hunt1 xss {JWT}", "toolUseId": "s1"},
        "rrr": {"agentType": "bunny-recon", "description": "Recon gaps", "toolUseId": "s2"},
    }.items():
        (subagents / f"agent-{agent_id}.meta.json").write_text(json.dumps(meta), encoding="utf-8")
    chores = _write(projects / "sess-c.jsonl", _at(Claude("sess-c").user("Fix my dotfiles CHORE-MARKER").assistant(
        tool("c1", "Read", file_path="/home/u/.bashrc")).rows, "2026-12-01T10:10"))
    old = _write(projects / "sess-o.jsonl", _at(Claude("sess-o").user("Old hunt OLD-MARKER").assistant(
        tool("o1", "Skill", skill="general-security-testing-policy")).rows, "2026-11-20T10:00"))

    sessions = home / ".omp" / "agent" / "sessions" / "-Shared-lab"
    omp_main = sessions / "2026-12-01T10-45-00-000Z_omp-1.jsonl"
    context = "## Load first\n- `general-security-testing-policy`\n- `idor-live-policy`\n- `idor`\n"
    _write(omp_main, _at(_omp_rows(
        ("read", {"i": "Entry policy", "path": "skill://general-security-testing-policy"}),
        ("read", {"i": "IDOR policy", "path": "skill://idor-live-policy"}),
        ("read", {"i": "IDOR skill", "path": "skill://idor"}),
        ("bash", {"i": "Record swap", "command": attempt("idor")}),
        ("task", {"i": "Dispatch", "context": context,
                  "tasks": [{"agent": "bunny-hunter", "name": "HuntOrders", "task": "swap ids"}]}),
    ), "2026-12-01T10:45"))
    omp_child = _write(omp_main.with_suffix("") / "HuntOrders.jsonl", _at([
        {"type": "session", "version": 3, "id": "omp-child", "timestamp": "", "parentSession": str(omp_main)},
        {"type": "message", "id": "x1", "timestamp": "", "message": {"role": "assistant", "model": "omp-model",
         "content": [{"type": "toolCall", "id": "k1", "name": "read",
                      "arguments": {"i": "Read policy", "path": "skill://idor-live-policy"}}]}},
    ], "2026-12-01T10:46"))
    changes = _write(sessions / "changes.jsonl", [{"type": "change"}])

    files = {"main": main, "hunter": hunter, "recon": recon, "chores": chores, "old": old,
             "omp_main": omp_main, "omp_child": omp_child, "changes": changes}
    for name, path in files.items():
        _age(path, 0 if name == "omp_child" else 3600)
    os.utime(old, (datetime(2026, 11, 20, tzinfo=timezone.utc).timestamp(),) * 2)
    return home, files


def _table(out: str, title: str) -> list[list[str]]:
    body = out.split(f"## {title}", 1)[1].split("\n## ", 1)[0]
    return [[c.strip() for c in line.strip().strip("|").split(" | ")]
            for line in body.splitlines() if line.startswith("| ") and not line.startswith(("| Start", "| From", "| Time"))]


def test_summary_rows_periods_and_packet_compliance(tmp_path: Path) -> None:
    home, files = _home(tmp_path)
    before = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in files.items()}

    result = _run(["--since", SINCE, "--markers", "2026-12-01 10:30=pairs change"], home)

    assert result.returncode == 0, result.stderr
    out = result.stdout
    assert "**Transcripts modified since then:** 6 (Claude 4, omp 2)" in out
    assert "**security runs:** 5 (3 subagents)" in out

    runs = _table(out, "Runs")
    assert len(runs) == 5
    main, hunter, recon, omp_main, omp_child = runs
    assert main[:6] == ["12-01 10:00", "12-01 10:00", "0m", "claude", "Shared-lab",
                        "main: Run bunny on the lab Bearer REDACTED"]
    assert main[6:9] == ["8", "3", "1/0/1"] and main[9] == "—"
    assert hunter[5] == "bunny-hunter — Hunt1 xss REDACTED"
    assert hunter[9] == "3/6 (missing `live-testing-policy`, `injection-testing-policy`, `dom-xss`)"
    assert recon[5] == "bunny-recon — Recon gaps" and recon[9] == "none named"  # security by agent type alone
    assert omp_main[3] == "omp" and omp_main[4] == "Shared-lab" and omp_main[8] == "1/0/0"
    assert omp_child[5] == "bunny-hunter — HuntOrders" and omp_child[9] == "1/3 (missing `general-security-testing-policy`, `idor`)"
    assert omp_child[10] == "running" and all(row[10] == "" for row in runs[:4])

    markers = _table(out, "Change markers")
    assert markers == [["12-01 10:30", "--markers", "pairs change"]]
    totals = {row[2]: row for row in _table(out, "Totals by period")}
    assert set(totals) == {"window start", "--markers: pairs change", "all periods"}
    assert totals["window start"][3:] == ["2", "1", "11", "2", "1 (50%)", "0 (0%)", "1 (50%)", "3/6 (50%)", "0"]
    assert totals["--markers: pairs change"][3:] == ["3", "2", "7", "1", "1 (100%)", "0 (0%)", "0 (0%)", "1/3 (33%)", "1"]
    assert totals["all periods"][3:] == ["5", "3", "18", "3", "2 (66%)", "0 (0%)", "1 (33%)", "4/9 (44%)", "1"]

    for marker in ("COMMAND-MARKER", "RESULT-MARKER", "PROMPT-MARKER", "PACKET-SECRET-MARKER", "CHORE-MARKER",
                   "OLD-MARKER", "s3cr3t-bearer-value-123", "eyJhbGciOiJIUzI1NiJ9", "changes.jsonl", str(home)):
        assert marker not in out, marker
    assert not re.search(r"(?<!\\)<", out)
    after = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in files.items()}
    assert after == before


def test_empty_markers_give_one_period_and_out_file_is_private(tmp_path: Path) -> None:
    home, files = _home(tmp_path)
    report = tmp_path / "summary.md"
    assert _run(["--since", SINCE, "--markers", "", "--out", str(report)], home).returncode == 0
    out = report.read_text(encoding="utf-8")
    assert report.stat().st_mode & 0o077 == 0
    assert "No change markers in this window." in out
    assert [row[2] for row in _table(out, "Totals by period")] == ["window start", "all periods"]

    for args in (["--since", "yesterday"], ["--since", SINCE, "--markers", "soon=x"],
                 ["--since", SINCE, "--markers", "", "--out", str(tmp_path / "x.jsonl")],
                 ["--since", SINCE, "--markers", "", "--out", str(files["main"])]):
        result = _run(args, home)
        assert result.returncode == 2, args
        assert result.stderr.startswith("run_summary: ") and "Traceback" not in result.stderr
    assert not (tmp_path / "x.jsonl").exists()


# ---------------------------------------------------------------- change markers from git


def _git(repo: Path, *args: str, when: str = "") -> None:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    if when:
        env.update(GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def _repo(path: Path, branch: str) -> Path:
    path.mkdir(parents=True)
    _git(path, "init", "-q", "-b", branch)
    for name, when, subject in (("skills/a/SKILL.md", "2026-11-20T09:00:00+00:00", "old skill change"),
                                ("docs/notes.md", "2026-12-01T09:00:00+00:00", "docs only"),
                                ("skills/a/SKILL.md", "2026-12-01T10:20:00+00:00", "pairs: load the technique now")):
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(subject + "\n", encoding="utf-8")
        _git(path, "add", name)
        _git(path, "commit", "-q", "-m", subject, when=when)
    return path


def _module():
    spec = importlib.util.spec_from_file_location("run_summary_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve annotations through sys.modules
    spec.loader.exec_module(module)
    return module


def test_git_markers_keep_first_parent_skill_commits_since(tmp_path: Path) -> None:
    summary = _module()
    repo = _repo(tmp_path / "bbh", "beta")
    since = datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()
    markers, note = summary.git_markers(repo, "beta", since, "BBH")
    assert note == ""
    assert [(m.source, m.label) for m in markers] == [("BBH", "pairs: load the technique now")]
    assert markers[0].at == datetime(2026, 12, 1, 10, 20, tzinfo=timezone.utc).timestamp()
    missing, note = summary.git_markers(repo, "beta/grant-policies", since, "AI Policies")
    assert missing == [] and "branch beta/grant-policies not found" in note


def test_ai_policies_markers_resolve_through_the_installed_skill_link(tmp_path: Path) -> None:
    home, _ = _home(tmp_path)
    repo = _repo(tmp_path / "ai-policies", "beta/grant-policies")
    skill = repo / "skills" / "security" / "core" / "general-security-testing-policy"
    skill.mkdir(parents=True)
    installed = home / ".claude" / "skills"
    installed.mkdir(parents=True)
    (installed / "general-security-testing-policy").symlink_to(skill)

    out = _run(["--since", SINCE], home).stdout

    assert ["12-01 10:20", "AI Policies", "pairs: load the technique now"] in _table(out, "Change markers")
    assert "old skill change" not in out and "docs only" not in out
    assert "| AI Policies: pairs: load the technique now |" in out.split("## Totals by period", 1)[1]
