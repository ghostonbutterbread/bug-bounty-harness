import contextlib
import io
import json
from pathlib import Path

import pytest

from agents.hunter_memory_adapter import build_hunter_memory_ref, harvest_hunter_memory_from_log
from agents.hunter_memory_tool import main as hunter_memory_tool_main


HUNTER_MEMORY_LOOP_ROOT = Path.home() / "projects" / "hunter-memory-loop"


def _configure_hunter_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    if not HUNTER_MEMORY_LOOP_ROOT.is_dir():
        pytest.skip("optional hunter-memory-loop checkout is unavailable")
    monkeypatch.setenv("HUNTER_MEMORY_LOOP_ROOT", str(HUNTER_MEMORY_LOOP_ROOT))


def test_hunter_memory_adapter_harvests_attempts_and_claims(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _configure_hunter_memory(monkeypatch)
    ref = build_hunter_memory_ref(
        program="adapter-smoke",
        agent_key="xss",
        vulnerability="xss",
        surface="file-upload",
        goal="learn upload behavior",
        target="/tmp/target",
        root=tmp_path,
    )
    assert ref.enabled
    assert ref.agent_path is not None

    log_path = tmp_path / "agent.log"
    log_path.write_text(
        """
```hunter-memory-attempts
{"goal":"learn upload behavior","action":"sent benign upload","result":"inconclusive","observation":"accepted png","interpretation":"content-type allowed","learning":"png path works","next_action":"try filename reflection","evidence_refs":["evidence/upload.txt"]}
{"goal":"learn upload behavior","action":"sent Cookie: sessionid=abc123","result":"blocked","observation":"Authorization: Bearer verysecretvalue","interpretation":"token should redact","learning":"password=secret","next_action":"stop","evidence_refs":[]}
```
```hunter-memory-claims
{"claim":"Upload accepts png baseline","status":"confirmed","confidence":"medium"}
```
""",
        encoding="utf-8",
    )

    result = harvest_hunter_memory_from_log(log_path, ref)
    assert result["attempts"] == 2
    assert result["claims"] == 1
    assert result["errors"] == []

    attempts_path = ref.agent_path / "attempts.jsonl"
    rows = [json.loads(line) for line in attempts_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2
    assert rows[0]["learning"] == "png path works"
    assert "abc123" not in json.dumps(rows[1])
    assert "verysecretvalue" not in json.dumps(rows[1])
    assert "secret" not in rows[1]["learning"]

    claims_path = ref.run_path / "claims.jsonl"
    claims = [json.loads(line) for line in claims_path.read_text(encoding="utf-8").splitlines()]
    assert claims[0]["claim"] == "Upload accepts png baseline"


def test_one_bad_claim_row_does_not_stop_the_rest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _configure_hunter_memory(monkeypatch)
    ref = build_hunter_memory_ref(program="adapter-smoke", agent_key="xss", vulnerability="xss", surface="upload",
                                  goal="learn", target="/tmp/target", root=tmp_path)
    log_path = tmp_path / "agent.log"
    refs = [f"evidence/{number}.txt" for number in range(60)]
    attempts = [json.dumps({"goal": "learn", "action": "a", "result": "inconclusive", "evidence_refs": value})
                for value in ("evidence/one.txt", refs)]
    rows = [json.dumps({"claim": "first"}), json.dumps({"claim": "bad", "status": "no-such-status"}),
            '{"claim": "cut off', json.dumps({"claim": "last"})]
    log_path.write_text("```hunter-memory-attempts\n" + "\n".join(attempts) + "\n```\n"
                        "```hunter-memory-claims\n" + "\n".join(rows) + "\n```\n", encoding="utf-8")

    result = harvest_hunter_memory_from_log(log_path, ref)

    stored = [json.loads(line)["claim"] for line in (ref.run_path / "claims.jsonl").read_text().splitlines()]
    assert stored == ["first", "last"]
    assert result["claims"] == 2
    assert len(result["errors"]) == 2
    assert "1 claim row(s) skipped: not a JSON object" in result["errors"]
    saved = [json.loads(line) for line in (ref.agent_path / "attempts.jsonl").read_text().splitlines()]
    assert [row["evidence_refs"] for row in saved] == [["evidence/one.txt"], refs]


def test_hunter_memory_adapter_ignores_missing_disabled_ref(tmp_path: Path) -> None:
    log_path = tmp_path / "agent.log"
    log_path.write_text("{}", encoding="utf-8")

    result = harvest_hunter_memory_from_log(log_path, None)

    assert result == {"enabled": False, "attempts": 0, "claims": 0, "errors": []}


def test_hunter_memory_tool_start_attempt_claim_and_harvest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _configure_hunter_memory(monkeypatch)
    prompt_path = tmp_path / "prompt.md"
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        exit_code = hunter_memory_tool_main(
            [
                "start",
                "tool-smoke",
                "--vulnerability",
                "xss",
                "--surface",
                "avatar upload",
                "--goal",
                "learn avatar upload render behavior",
                "--agent-id",
                "scout",
                "--root",
                str(tmp_path),
                "--prompt-out",
                str(prompt_path),
                "--json",
            ]
        )
    assert exit_code == 0
    payload = json.loads(output.getvalue())
    assert Path(payload["run_path"]).exists()
    assert Path(payload["agent_path"]).exists()
    prompt_text = prompt_path.read_text(encoding="utf-8")
    assert "```hunter-memory-attempts" not in prompt_text
    assert "canonical Attempts stream" in prompt_text

    exit_code = hunter_memory_tool_main(
        [
            "attempt",
            "--agent-dir",
            payload["agent_path"],
            "--goal",
            "learn avatar upload render behavior",
            "--action",
            "uploaded safe png",
            "--result",
            "inconclusive",
            "--learning",
            "baseline upload succeeds",
        ]
    )
    assert exit_code == 0

    exit_code = hunter_memory_tool_main(
        [
            "claim",
            "--run-path",
            payload["run_path"],
            "--agent-id",
            "scout",
            "--claim",
            "Avatar upload baseline succeeds",
            "--status",
            "interesting_signal",
        ]
    )
    assert exit_code == 0

    log_path = tmp_path / "agent.log"
    log_path.write_text(
        """```hunter-memory-attempts
{"goal":"learn avatar upload render behavior","action":"uploaded svg","result":"blocked","learning":"svg blocked","next_action":"try metadata context"}
```""",
        encoding="utf-8",
    )
    harvest_output = io.StringIO()
    with contextlib.redirect_stdout(harvest_output):
        exit_code = hunter_memory_tool_main(
            [
                "harvest",
                "--run-path",
                payload["run_path"],
                "--agent-id",
                "scout",
                "--log",
                str(log_path),
            ]
        )
    assert exit_code == 0
    harvest = json.loads(harvest_output.getvalue())
    assert harvest["attempts"] == 1
