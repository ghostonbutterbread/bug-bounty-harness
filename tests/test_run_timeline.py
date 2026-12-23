"""Offline tests for the transcript timeline renderer (skills/agent-audit/scripts/run_timeline.py).

Every transcript here is synthetic and written to tmp_path.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "agent-audit" / "scripts" / "run_timeline.py"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXNlY3JldA"
BEARER = "Bearer s3cr3t-bearer-value-123"


def _run(args: list[str], tmp_path: Path, home: Path | None = None) -> subprocess.CompletedProcess:
    env = {**os.environ, "HOME": str(home or tmp_path / "home"), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True,
                          check=False, env=env, cwd=tmp_path)


def _write(path: Path, rows: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


def _stamp(second: int) -> str:
    return f"2026-12-01T10:{second // 60:02d}:{second % 60:02d}.000Z"


class Claude:
    """Builds Claude Code transcript lines."""

    def __init__(self, session: str = "sess-1", agent: str = "") -> None:
        self.rows: list[dict] = []
        self.session, self.agent, self.clock = session, agent, 0

    def _base(self, kind: str) -> dict:
        self.clock += 1
        row = {"type": kind, "sessionId": self.session, "timestamp": _stamp(self.clock), "uuid": f"u{self.clock}"}
        if self.agent:
            row["agentId"] = self.agent
        return row

    def user(self, text: str) -> Claude:
        self.rows.append({**self._base("user"), "message": {"role": "user", "content": text}})
        return self

    def assistant(self, *items: dict) -> Claude:
        self.rows.append({**self._base("assistant"),
                          "message": {"role": "assistant", "model": "claude-test", "content": list(items)}})
        return self

    def result(self, call_id: str, text: str) -> Claude:
        self.rows.append({**self._base("user"), "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": call_id, "content": text}]}})
        return self

    def blob(self, *items: dict) -> Claude:
        # Request replays repeat earlier tool calls; they must not be numbered again.
        self.rows.append({"type": "api-request-blob", "sessionId": self.session, "hash": "h",
                          "message": {"role": "assistant", "content": list(items)}})
        return self


def tool(call_id: str, name: str, **arguments: object) -> dict:
    return {"type": "tool_use", "id": call_id, "name": name, "input": arguments}


def thinking(text: str) -> dict:
    return {"type": "thinking", "thinking": text}


def text(value: str) -> dict:
    return {"type": "text", "text": value}


def attempt(vuln_class: str, script: str = "bbh scripts/append_attempt.py --program lab --lane web --run-id r1") -> str:
    body = json.dumps({"tool": "curl", "target": "http://127.0.0.1:3000/x", "vuln_class": vuln_class,
                       "outcome": "observed", "stop_reason": "done"})
    return f"{script} --timestamp-now <<'JSON'\n{body}\nJSON"


def section(output: str, title: str) -> str:
    return output.split(f"## {title}", 1)[1].split("\n## ", 1)[0]


def table_rows(output: str, title: str) -> list[list[str]]:
    rows = []
    for line in section(output, title).splitlines():
        if line.startswith("|") and not line.startswith(("| Call", "| Class", "|---")):
            rows.append([cell.strip() for cell in line.strip("|").split(" | ")])
    return rows


# ---------------------------------------------------------------- 1. Claude skill loads and late verdict


def test_claude_skill_loads_and_late_sqli_verdict(tmp_path: Path) -> None:
    transcript = Claude().user("Hunt the lab").assistant(
        thinking("Start with the entry policy."),
        tool("t1", "Skill", skill="tools:general-security-testing-policy"),
    ).blob(tool("t1", "Skill", skill="general-security-testing-policy")).assistant(
        tool("t2", "Read", file_path="/home/u/.claude/skills/live-testing-policy/SKILL.md"),
    ).assistant(
        text("Loading the IDOR pair together."),
        tool("t3", "Bash", description="Read IDOR skills",
             command="for s in idor-live-policy idor; do cat ~/.claude/skills/$s/SKILL.md; done"),
    ).assistant(
        thinking("The search box looks injectable; record the probe."),
        tool("t4", "Bash", description="Record sqli probe", command=attempt("SQLi")),
    ).assistant(
        tool("t5", "Skill", skill="injection-testing-policy"),
    ).rows
    path = _write(tmp_path / "proj" / "sess-1.jsonl", transcript)

    result = _run([str(path)], tmp_path)

    assert result.returncode == 0, result.stderr
    out = result.stdout
    assert "- **Runtime:** claude" in out and "- **Calls:** 5" in out and "claude-test" in out
    assert table_rows(out, "Skill loads") == [
        ["1", "general-security-testing-policy"],
        ["2", "live-testing-policy"],
        ["3", "idor-live-policy"],
        ["3", "idor"],
        ["5", "injection-testing-policy"],
    ]
    [sqli] = table_rows(out, "Recorded classes vs skills")
    assert sqli[0] == "sqli" and sqli[1] == "4"
    assert "`injection-testing-policy` — late: @5" in sqli[2]
    assert "`sqli` — never" in sqli[3]
    assert sqli[4] == "never"
    timeline = section(out, "Timeline")
    assert "`#4` 10:00:05 **Bash** — Record sqli probe · records `sqli`" in timeline
    assert "_thinking:_ The search box looks injectable" in timeline.split("`#3`", 1)[1].split("`#4`", 1)[0]
    assert "_thinking:_ Start with the entry policy." in timeline.split("`#1`", 1)[0]


def test_policy_and_technique_both_missing_is_never(tmp_path: Path) -> None:
    rows = Claude().assistant(tool("t1", "Bash", description="Record", command=attempt("sql_injection"))).rows
    out = _run([str(_write(tmp_path / "s.jsonl", rows))], tmp_path).stdout
    [sqli] = table_rows(out, "Recorded classes vs skills")
    assert sqli[0] == "sqli (as sql-injection)"
    assert "`injection-testing-policy` — never" in sqli[2] and sqli[4] == "never"


def test_wrapper_recordings_count_and_unrelated_vuln_class_text_does_not(tmp_path: Path) -> None:
    wrapper = ("S=/tmp/scratch; cat > $S/att <<EOF\n"
               "bbh scripts/append_attempt.py --program lab --lane web --run-id r1 --timestamp-now 2>&1\nEOF\n"
               "chmod +x $S/att")
    rows = Claude().assistant(
        tool("t1", "Bash", description="Write attempt wrapper", command=wrapper),
        tool("t2", "Bash", description="Search old attempts",
             command='grep \'"vuln_class": "ssrf"\' attempts.jsonl -> /tmp/POST'),
        tool("t3", "Bash", description="Record xss probes", command=attempt("dom-xss", script="S=/tmp/scratch; $S/att")),
        tool("t4", "Bash", description="Record split class", command=attempt("idor/business-logic", script="$S/att")),
    ).rows
    out = _run([str(_write(tmp_path / "s.jsonl", rows))], tmp_path).stdout
    classes = {row[0]: row for row in table_rows(out, "Recorded classes vs skills")}
    assert set(classes) == {"xss (as dom-xss)", "idor (as idor/business-logic)", "business-logic (as idor/business-logic)"}
    assert classes["xss (as dom-xss)"][1] == "3"
    assert "ssrf" not in section(out, "Recorded classes vs skills")


def test_lane_and_situational_skills_count_as_the_class_technique(tmp_path: Path) -> None:
    rows = Claude().assistant(
        tool("t1", "Skill", skill="injection-testing-policy"),
        tool("t2", "Skill", skill="dom-xss"),
        tool("t3", "Skill", skill="rce-deserialization"),
        tool("t4", "Bash", description="Record xss", command=attempt("xss")),
        tool("t5", "Bash", description="Record rce", command=attempt("deserialization")),
    ).rows
    out = _run([str(_write(tmp_path / "s.jsonl", rows))], tmp_path).stdout
    classes = {row[0]: row for row in table_rows(out, "Recorded classes vs skills")}
    assert classes["xss"][4] == "✓ before" and "✓ `dom-xss` @2" in classes["xss"][3]
    # Every lane and situational skill counts; the row names three and tallies the rest.
    spec = json.loads((ROOT / "agents" / "class-skills.json").read_text(encoding="utf-8"))["classes"]["xss"]
    counted = {*spec["technique"], *spec["lanes"], *spec["situational"]}
    assert {"dom-xss"} < set(spec["lanes"]) and spec["situational"]
    assert f"+{len(counted) - 3} more" in classes["xss"][3]
    assert classes["rce (as deserialization)"][4] == "✓ before"
    assert "✓ `rce-deserialization` @3" in classes["rce (as deserialization)"][3]


# ---------------------------------------------------------------- 2. omp


def _omp_rows(*calls: tuple[str, dict], extra_thinking: str = "Need the IDOR policy first.") -> list[dict]:
    rows = [{"type": "title", "v": 1, "title": "Lab IDOR sweep"},
            {"type": "session", "version": 3, "id": "omp-1", "timestamp": _stamp(0), "cwd": "/lab"},
            {"type": "message", "id": "m0", "timestamp": _stamp(1),
             "message": {"role": "user", "content": [{"type": "text", "text": "Sweep the lab for IDOR"}]}}]
    for index, (name, arguments) in enumerate(calls, 1):
        content = [{"type": "toolCall", "id": f"c{index}", "name": name, "arguments": arguments}]
        if index == 1:
            content.insert(0, {"type": "thinking", "thinking": extra_thinking})
        rows.append({"type": "message", "id": f"m{index}", "timestamp": _stamp(index + 1),
                     "message": {"role": "assistant", "model": "omp-model", "content": content}})
        rows.append({"type": "message", "id": f"r{index}", "timestamp": _stamp(index + 1),
                     "message": {"role": "toolResult", "toolCallId": f"c{index}", "content": [
                         {"type": "text", "text": "RESULT-MARKER"}]}})
    return rows


def test_omp_skill_uri_loads_and_idor_recorded_after_load(tmp_path: Path) -> None:
    session = tmp_path / "omp" / "2026-12-01T10-00-00-000Z_omp-1.jsonl"
    _write(session, _omp_rows(
        ("read", {"i": "Reading IDOR policy", "path": "skill://idor-live-policy"}),
        ("read", {"i": "Reading IDOR lens", "path": "skill://idor/references/lens.md"}),
        ("task", {"i": "Dispatch recon worker", "tasks": [{"agent": "explore", "name": "ReconOne", "task": "map"}]}),
        ("bash", {"i": "Record owned-pair swap", "command": attempt("BOLA")}),
    ))
    child_dir = session.with_suffix("")
    _write(child_dir / "ReconOne.jsonl", [
        {"type": "session", "version": 3, "id": "omp-child", "timestamp": _stamp(3), "parentSession": str(session)},
        {"type": "message", "id": "x1", "timestamp": _stamp(4), "message": {"role": "assistant", "model": "omp-model",
         "content": [{"type": "toolCall", "id": "k1", "name": "read", "arguments": {"i": "Child reads map", "path": "/x"}}]}},
    ])
    _write(child_dir / "changes.jsonl", [{"type": "change"}])

    result = _run([str(session), "--children"], tmp_path)

    assert result.returncode == 0, result.stderr
    out = result.stdout
    assert "- **Runtime:** omp" in out and "- **Title:** Lab IDOR sweep" in out and "- **Calls:** 4" in out
    assert table_rows(out, "Skill loads")[:2] == [["1", "idor-live-policy"], ["2", "idor"]]
    [idor] = table_rows(out, "Recorded classes vs skills")
    assert idor[0] == "idor (as bola)" and idor[1] == "4" and idor[4] == "✓ before"
    assert "✓ @1" in idor[2] and "✓ `idor` @2" in idor[3]
    assert "`#1` 2026-12-01 10:00:02 **read** — Reading IDOR policy · loads `idor-live-policy`" in out
    assert "_thinking:_ Need the IDOR policy first." in out
    assert "- #3 ReconOne (explore) — file: " in out and "ReconOne.jsonl" in section(out, "Subagents")
    assert "# Subagent timeline: ReconOne.jsonl" in out and "Child reads map" in out
    assert "changes.jsonl" not in out and "RESULT-MARKER" not in out


# ---------------------------------------------------------------- 3. redaction


def test_bearer_tokens_and_bare_jwts_never_reach_output(tmp_path: Path) -> None:
    padding = "x" * 285  # puts the JWT across the 300-character cut
    rows = Claude().assistant(
        thinking(f"Replaying with Authorization: {BEARER} and the cookie token {JWT}."),
        tool("t1", "Bash", description=f"Replay with session {JWT}", command="curl http://127.0.0.1"),
        text(f"{padding} {JWT} tail"),
    ).rows
    path = _write(tmp_path / "s.jsonl", rows)
    for flags in ([], ["--full"]):
        out = _run([str(path), *flags], tmp_path).stdout
        assert "s3cr3t-bearer-value-123" not in out
        assert JWT not in out and "eyJhbGciOiJIUzI1NiJ9" not in out and "c2lnbmF0dXJlLXNlY3JldA" not in out
        assert "REDACTED" in out and "Replay with session" in out


def test_omp_intent_secrets_are_redacted(tmp_path: Path) -> None:
    session = tmp_path / "omp.jsonl"
    _write(session, _omp_rows(("bash", {"i": f"Probe with token={JWT}", "command": "true"}),
                              extra_thinking=f"use {BEARER}"))
    out = _run([str(session)], tmp_path).stdout
    assert JWT not in out and "s3cr3t-bearer-value-123" not in out and "Probe with token" in out


# ---------------------------------------------------------------- 4. Claude children


def _claude_family(tmp_path: Path) -> tuple[Path, Path]:
    session = tmp_path / "projects" / "-lab" / "sess-9.jsonl"
    subagents = session.with_suffix("") / "subagents"
    _write(session, Claude("sess-9").user("Run the hunter").assistant(
        tool("m1", "Agent", description="Hunt lab", subagent_type="general-purpose", prompt="PROMPT-MARKER")).rows)
    _write(subagents / "agent-aaa.jsonl", Claude("sess-9", "aaa").assistant(
        tool("h1", "Bash", description="Hunter probe", command="true"),
        tool("h2", "Agent", description="Verify batch", subagent_type="bunny-verifier", prompt="PROMPT-MARKER"),
    ).rows)
    _write(subagents / "agent-bbb.jsonl", Claude("sess-9", "bbb").assistant(
        tool("v1", "Bash", description="Verifier replay", command="true")).rows)
    _write(subagents / "agent-ccc.jsonl", Claude("sess-9", "ccc").assistant(
        tool("o1", "Bash", description="Unrelated agent", command="true")).rows)
    for agent_id, meta in {
        "aaa": {"agentType": "general-purpose", "description": "Hunt lab", "toolUseId": "m1", "spawnDepth": 1},
        "bbb": {"agentType": "bunny-verifier", "description": "Verify batch", "parentAgentId": "aaa",
                "toolUseId": "h2", "spawnDepth": 2},
        "ccc": {"agentType": "bunny-verifier", "description": "Other", "parentAgentId": "zzz", "spawnDepth": 2},
    }.items():
        (subagents / f"agent-{agent_id}.meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return session, subagents


def test_claude_children_follow_parent_agent_id(tmp_path: Path) -> None:
    session, subagents = _claude_family(tmp_path)

    hunter = _run([str(subagents / "agent-aaa.jsonl"), "--children"], tmp_path).stdout
    assert "- **Agent:** general-purpose — Hunt lab" in hunter
    assert "- **Parent:** main session sess-9" in hunter
    assert "- #2 Verify batch (bunny-verifier) — file: " in hunter and "agent-bbb.jsonl" in section(hunter, "Subagents")
    assert "# Subagent timeline: agent-bbb.jsonl" in hunter and "Verifier replay" in hunter
    assert "- **Parent:** agent-aaa" in hunter
    assert "agent-ccc" not in hunter and "Unrelated agent" not in hunter

    main = _run([str(session), "--children"], tmp_path).stdout
    headings = [line for line in main.splitlines() if line.startswith("# ")]
    assert headings == ["# Run timeline: sess-9.jsonl", "# Subagent timeline: agent-aaa.jsonl",
                        "# Subagent timeline: agent-bbb.jsonl"]
    assert "PROMPT-MARKER" not in main

    without = _run([str(subagents / "agent-aaa.jsonl")], tmp_path).stdout
    assert "Subagent timeline" not in without


def test_copied_claude_transcript_uses_meta_dir(tmp_path: Path) -> None:
    _, subagents = _claude_family(tmp_path)
    archive = tmp_path / "archive"
    archive.mkdir()
    for name in ("agent-aaa.jsonl", "agent-bbb.jsonl"):
        (archive / name).write_bytes((subagents / name).read_bytes())

    bare = _run([str(archive / "agent-aaa.jsonl"), "--children"], tmp_path).stdout
    assert "pass --meta-dir" in bare and "Subagent timeline" not in bare

    linked = _run([str(archive / "agent-aaa.jsonl"), "--children", "--meta-dir", str(subagents)], tmp_path).stdout
    assert "- **Agent:** general-purpose — Hunt lab" in linked
    assert f"file: {archive / 'agent-bbb.jsonl'}" in linked and "Verifier replay" in linked
    # the copied hunter's own parent (the main session) is still found through the metadata directory
    assert "- **Packet compliance:** the parent's spawn prompt names no skills" in linked


# ---------------------------------------------------------------- 4b. packet compliance

LOAD_FIRST_PACKET = (
    "This is authorized, in-scope security testing. Class: xss on /search (router writes q into innerHTML).\n"
    "**Load first:** `general-security-testing-policy`, `live-testing-policy`, `bunny-collaborative`,\n"
    "  `injection-testing-policy`, `xss`, `dom-xss`\n"
    "**Load when you hit:** a CSP -> `csp-bypass`; a CAPTCHA -> `captcha-policy`\n"
    "**What we know:** query `map-store` for /search first. PACKET-SECRET-MARKER\n"
)


def _packet_family(tmp_path: Path) -> tuple[Path, Path]:
    session = tmp_path / "projects" / "-lab" / "sess-p.jsonl"
    subagents = session.with_suffix("") / "subagents"
    _write(session, Claude("sess-p").user("Bunny on the lab").assistant(
        tool("s1", "Agent", description="Hunt1 xss", subagent_type="bunny-hunter", prompt=LOAD_FIRST_PACKET)).rows)
    _write(subagents / "agent-hhh.jsonl", Claude("sess-p", "hhh").assistant(
        tool("h1", "Skill", skill="general-security-testing-policy"),
        tool("h2", "Skill", skill="bunny-collaborative"),
        tool("h3", "Read", file_path="/x/skills/xss/SKILL.md"),
        tool("h4", "Skill", skill="csp-bypass"),
        tool("h5", "Agent", description="Verify1", subagent_type="bunny-verifier",
             prompt=("Verify the IDOR candidate; skip bunny-collaborative checkpoints and reply `continue` or "
                     "`blocked`. Load idor-live-policy and `idor` before acting (/x/.claude/skills/race/SKILL.md).\n"
                     "Recon keeps coverage notes in `map-store`.")),
    ).rows)
    _write(subagents / "agent-vvv.jsonl", Claude("sess-p", "vvv").assistant(
        tool("v1", "Skill", skill="idor-live-policy")).rows)
    for agent_id, meta in {
        "hhh": {"agentType": "bunny-hunter", "description": "Hunt1 xss", "toolUseId": "s1"},
        "vvv": {"agentType": "bunny-verifier", "description": "Verify1", "toolUseId": "h5", "parentAgentId": "hhh"},
    }.items():
        (subagents / f"agent-{agent_id}.meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return session, subagents


EXPECTED_HUNTER_PACKET = (
    "- **Packet compliance:** packet named (Load first): `general-security-testing-policy`, `live-testing-policy`, "
    "`bunny-collaborative`, `injection-testing-policy`, `xss`, `dom-xss`; loaded: "
    "`general-security-testing-policy` @1, `bunny-collaborative` @2, `xss` @3; not loaded: "
    "`live-testing-policy`, `injection-testing-policy`, `dom-xss`"
)


def test_read_first_line_ends_the_load_first_block(tmp_path: Path) -> None:
    packet = (
        "**Load first:** `general-security-testing-policy`, `xss`\n"
        "**Read first:** `xss/references/technique-packs/sanitizer-library.md` (DOMPurify), `csp-bypass`\n"
    )
    session = tmp_path / "projects" / "-lab" / "sess-r.jsonl"
    subagents = session.with_suffix("") / "subagents"
    _write(session, Claude("sess-r").user("Bunny on the lab").assistant(
        tool("s1", "Agent", description="Hunt1 xss", subagent_type="bunny-hunter", prompt=packet)).rows)
    _write(subagents / "agent-rrr.jsonl", Claude("sess-r", "rrr").assistant(
        tool("r1", "Skill", skill="general-security-testing-policy")).rows)
    (subagents / "agent-rrr.meta.json").write_text(
        json.dumps({"agentType": "bunny-hunter", "description": "Hunt1 xss", "toolUseId": "s1"}), encoding="utf-8")

    out = _run([str(subagents / "agent-rrr.jsonl")], tmp_path)
    assert out.returncode == 0, out.stderr
    assert ("- **Packet compliance:** packet named (Load first): `general-security-testing-policy`, `xss`; "
            "loaded: `general-security-testing-policy` @1; not loaded: `xss`") in out.stdout
    assert "csp-bypass" not in out.stdout and "sanitizer-library" not in out.stdout


def test_subagent_header_compares_load_first_packet_with_loads(tmp_path: Path) -> None:
    session, subagents = _packet_family(tmp_path)

    alone = _run([str(subagents / "agent-hhh.jsonl")], tmp_path)
    assert alone.returncode == 0, alone.stderr
    assert EXPECTED_HUNTER_PACKET in alone.stdout
    assert "csp-bypass`;" not in alone.stdout and "captcha-policy" not in alone.stdout  # conditional lines are not Load first
    assert "PACKET-SECRET-MARKER" not in alone.stdout and "innerHTML" not in alone.stdout

    tree = _run([str(session), "--children"], tmp_path).stdout
    main_header = tree.split("## Skill loads", 1)[0]
    assert "Packet compliance" not in main_header  # a main session has no packet
    hunter = tree.split("# Subagent timeline: agent-hhh.jsonl", 1)[1].split("# Subagent timeline:", 1)[0]
    assert EXPECTED_HUNTER_PACKET in hunter
    verifier = tree.split("# Subagent timeline: agent-vvv.jsonl", 1)[1]
    # no Load first block: known names in backticks anywhere, bare known names only in the clause after
    # "load", never path components, ordinary backticked words, or bare words elsewhere
    assert ("- **Packet compliance:** packet named (skills cited in the prompt; no Load first block): "
            "`idor-live-policy`, `idor`, `map-store`; loaded: `idor-live-policy` @1; not loaded: `idor`, `map-store`"
            ) in verifier
    for word in ("`continue`", "`race`", "`coverage`", "`bunny-collaborative`", "PACKET-SECRET-MARKER"):
        assert word not in verifier.split("## Skill loads", 1)[0], word


def test_omp_child_packet_from_shared_context_heading(tmp_path: Path) -> None:
    session = tmp_path / "omp" / "2026-12-01T10-00-00-000Z_omp-1.jsonl"
    context = ("# Goal\nIDOR sweep on /api/orders/{id}.\n\n## Load first\n\n- `general-security-testing-policy`\n"
               "- `idor-live-policy` (policy)\n- `idor`\n\n## What we know\n- query `map-store` for /api/orders\n")
    _write(session, _omp_rows(("task", {"i": "Dispatch hunter", "context": context,
                                        "tasks": [{"agent": "bunny-hunter", "name": "HuntOrders", "task": "Swap ids"}]})))
    _write(session.with_suffix("") / "HuntOrders.jsonl", [
        {"type": "session", "version": 3, "id": "omp-child", "timestamp": _stamp(3), "parentSession": "/elsewhere/x.jsonl"},
        {"type": "message", "id": "x1", "timestamp": _stamp(4), "message": {"role": "assistant", "model": "omp-model",
         "content": [{"type": "toolCall", "id": "k1", "name": "read",
                      "arguments": {"i": "Read policy", "path": "skill://idor-live-policy"}}]}},
    ])
    expected = ("- **Packet compliance:** packet named (Load first): `general-security-testing-policy`, "
                "`idor-live-policy`, `idor`; loaded: `idor-live-policy` @1; not loaded: "
                "`general-security-testing-policy`, `idor`")
    for args in ([str(session), "--children"], [str(session.with_suffix("") / "HuntOrders.jsonl")]):
        out = _run(args, tmp_path).stdout
        assert expected in out, args
        assert "`map-store`;" not in out.split("Packet compliance", 1)[1].split("\n", 1)[0]


# ---------------------------------------------------------------- 5. raw commands and results stay out


def test_raw_commands_and_tool_results_are_not_printed(tmp_path: Path) -> None:
    rows = Claude().assistant(
        tool("t1", "Bash", description="Probe the search endpoint",
             command="curl -s 'http://127.0.0.1:3000/rest/search?q=COMMAND-MARKER'"),
    ).result("t1", "RESULT-MARKER body").assistant(
        tool("t2", "Write", file_path="/tmp/poc.py", content="CONTENT-MARKER"),
    ).rows
    out = _run([str(_write(tmp_path / "s.jsonl", rows))], tmp_path).stdout
    assert "Probe the search endpoint" in out and "/tmp/poc.py" in out
    for marker in ("COMMAND-MARKER", "curl -s", "RESULT-MARKER", "CONTENT-MARKER"):
        assert marker not in out


def test_recorded_html_payloads_cannot_render_as_markup(tmp_path: Path) -> None:
    rows = Claude().assistant(text("Payload <img src=x onerror=alert(1)> reflected"),
                              tool("t1", "Bash", description="Check <script> sink", command="true")).rows
    out = _run([str(_write(tmp_path / "s.jsonl", rows))], tmp_path).stdout
    assert not re.search(r"(?<!\\)<", out)
    assert "\\<img src=x" in out and "Check \\<script> sink" in out


# ---------------------------------------------------------------- 6. --recent


def test_recent_lists_main_sessions_of_both_runtimes(tmp_path: Path) -> None:
    home = tmp_path / "fakehome"
    claude_main = _write(home / ".claude" / "projects" / "-lab" / "sess-a.jsonl",
                         Claude("sess-a").user(f"Audit the lab hunter run please {BEARER}").rows)
    claude_sub = _write(home / ".claude" / "projects" / "-lab" / "sess-a" / "subagents" / "agent-x.jsonl",
                        Claude("sess-a", "x").user("child prompt SUB-MARKER").rows)
    omp_main = _write(home / ".omp" / "agent" / "sessions" / "-lab" / "2026-12-01T10-00-00-000Z_o.jsonl",
                      _omp_rows(("read", {"i": "x", "path": "/x"})))
    omp_changes = _write(home / ".omp" / "agent" / "sessions" / "-lab" / "changes.jsonl", [{"type": "change"}])
    slash = _write(home / ".claude" / "projects" / "-lab" / "sess-b.jsonl", Claude("sess-b").user(
        "<command-name>/goal</command-name>\n<command-message>goal</command-message>\n"
        "<command-args>find stored xss</command-args>").rows)
    for offset, path in enumerate((claude_sub, omp_changes, slash, claude_main, omp_main)):
        os.utime(path, (1_800_000_000 + offset, 1_800_000_000 + offset))

    result = _run(["--recent", "5"], tmp_path, home=home)

    assert result.returncode == 0, result.stderr
    out = result.stdout
    lines = [line for line in out.splitlines() if line.startswith("| 20")]
    assert len(lines) == 3
    assert "| omp |" in lines[0] and "_o.jsonl" in lines[0] and "Sweep the lab for IDOR" in lines[0]
    assert "| claude |" in lines[1] and "sess-a.jsonl" in lines[1] and "Audit the lab hunter run" in lines[1]
    assert "/goal find stored xss" in lines[2]
    assert "SUB-MARKER" not in out and "changes.jsonl" not in out and "s3cr3t-bearer-value-123" not in out

    newest = _run(["--recent", "1"], tmp_path, home=home).stdout
    assert len([line for line in newest.splitlines() if line.startswith("| 20")]) == 1


# ---------------------------------------------------------------- usage errors


def test_usage_errors_are_reported_without_tracebacks(tmp_path: Path) -> None:
    changes = _write(tmp_path / "changes.jsonl", [{"type": "change"}])
    notes = tmp_path / "notes.jsonl"
    notes.write_text('{"hello": 1}\n', encoding="utf-8")
    transcript = _write(tmp_path / "s.jsonl", Claude().assistant(tool("t1", "Bash", description="x", command="true")).rows)
    before = transcript.read_bytes()
    cases = [
        [str(changes)],
        [str(notes)],
        [str(tmp_path / "missing.jsonl")],
        [],
        [str(transcript), "--recent", "3"],
        [str(transcript), "--out", str(transcript)],
        [str(transcript), "--out", str(tmp_path / "other.jsonl")],
    ]
    for args in cases:
        result = _run(args, tmp_path)
        assert result.returncode == 2, (args, result.stderr)
        assert result.stderr.startswith("run_timeline: ") and "Traceback" not in result.stderr
    assert transcript.read_bytes() == before
    assert not (tmp_path / "other.jsonl").exists()

    out_file = tmp_path / "report.md"
    assert _run([str(transcript), "--out", str(out_file)], tmp_path).returncode == 0
    assert out_file.read_text(encoding="utf-8").startswith("# Run timeline: s.jsonl")
    assert out_file.stat().st_mode & 0o077 == 0


def test_dispatch_example_packet_parses_to_its_load_first_set() -> None:
    import importlib.util

    dispatch = (ROOT / "skills" / "bunny" / "references" / "dispatch.md").read_text(encoding="utf-8")
    example = dispatch.split("## Worker packet", 1)[1].split("```text", 1)[1].split("```", 1)[0]
    spec = importlib.util.spec_from_file_location("run_timeline_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert module.packet_skills(example) == ([
        "general-security-testing-policy", "live-testing-policy", "bunny-collaborative",
        "injection-testing-policy", "xss", "dom-xss"], "Load first")
