"""FuzzAgent against a stand-in ffuf: what counts as tested, found and rate limited."""
from __future__ import annotations

import json
import sys

import pytest

import agents.fuzz_runner as fuzz_runner
from harness_core import CampaignState

TARGET = "https://example.test"
# Answers like `ffuf -json -s`: one record per response, and exit 0 even when
# every request failed. ANSWERS maps a word to [status, size, redirect].
FAKE_FFUF = """#!{python}
import base64, json, sys
args = sys.argv[1:]
open({calls!r}, "a").write(json.dumps(args) + "\\n")
answers, default, code = json.load(open({plan!r}))
for word in open(args[args.index("-w") + 1]).read().split("\\n")[:-1]:
    answer = answers.get(word, default)
    if answer:
        print(json.dumps({{"input": {{"FUZZ": base64.b64encode(word.encode()).decode()}}, "status": answer[0],
                          "length": answer[1], "words": 1, "lines": 1, "redirectlocation": answer[2]}}), flush=True)
print("Encountered error(s): 1 errors occured." if code else "")
sys.exit(code)
"""


@pytest.fixture
def fuzz(monkeypatch, tmp_path):
    class State(CampaignState):
        CAMPAIGNS_DIR = tmp_path / "campaigns"

        def git_commit(self, *args):
            pass

    monkeypatch.setattr(fuzz_runner, "CampaignState", State)
    monkeypatch.setattr(fuzz_runner, "SubagentLogger", None)
    monkeypatch.setattr(fuzz_runner.ScopeValidator, "SCOPES_BASE", tmp_path / "scopes")
    monkeypatch.setattr(fuzz_runner.ScopeValidator, "LEGACY_RECON_BASE", tmp_path / "legacy")
    monkeypatch.setattr(fuzz_runner.time, "sleep", lambda seconds: None)
    monkeypatch.setenv("HARNESS_WORDLISTS", str(tmp_path))
    (tmp_path / "scopes/demo").mkdir(parents=True)
    (tmp_path / "scopes/demo/in-scope.txt").write_text("example.test\n", encoding="utf-8")
    ffuf, calls, plan = tmp_path / "ffuf", tmp_path / "calls", tmp_path / "plan.json"
    ffuf.write_text(FAKE_FFUF.format(python=sys.executable, calls=str(calls), plan=str(plan)), encoding="utf-8")
    ffuf.chmod(0o755)
    monkeypatch.setattr(fuzz_runner, "FFUF_PATH", str(ffuf))

    def run(words, answers, *, default=(404, 9, ""), code=0, rps=15, max_requests=100):
        (tmp_path / "common.txt").write_text("\n".join(words) + "\n", encoding="utf-8")
        plan.write_text(json.dumps([answers, default, code]), encoding="utf-8")
        state = State()
        try:
            campaign = state.load("demo")
        except Exception:
            campaign = state.create("demo", TARGET, ["example.test"])
        campaign["target"] = TARGET
        campaign["stats"].update(rate_limit_rpm=600, rate_limit_rps=rps, max_requests_per_session=1000)
        campaign.get("fuzz_state", {}).pop("backoff_until", None)
        state.save("demo", campaign)
        try:
            result = fuzz_runner.FuzzAgent("demo", "demo").run(max_requests=max_requests)
        except RuntimeError as exc:
            result = exc
        saved = state.load("demo")
        sent = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
        return result, saved, sent

    return run


def _found(campaign):
    return {item["path"]: item["status"] for item in campaign["findings"]["potential"]}


def test_answers_become_findings_and_redirects_are_not_followed(fuzz):
    result, saved, sent = fuzz(
        ["admin", "login", "internal", "size429", "a", "b", "api"],
        {"admin": [200, 30, ""], "login": [302, 0, "https://elsewhere.invalid/x"], "internal": [403, 0, ""],
         "size429": [200, 429, ""], "api": [200, 0, ""]})
    assert _found(saved) == {"/admin": 200, "/login": 302, "/internal": 403}
    assert result["interesting_findings"] == 3 and result["rate_limited"] is False
    login = next(item for item in saved["findings"]["potential"] if item["path"] == "/login")
    assert login["redirect_location"] == "https://elsewhere.invalid/x"
    assert "-r" not in sent[0]


def test_redirects_are_not_followed_after_a_rate_limit(fuzz):
    fuzz(["a", "slow"], {"slow": [429, 3, ""]})
    _, saved, sent = fuzz(["a", "slow", "b"], {})
    assert saved["fuzz_state"]["rate_limit_events"] == 1 and len(sent) == 2
    assert "-r" not in sent[1] and sent[1][sent[1].index("-t") + 1] == "5"


@pytest.mark.parametrize("rps,flags", [(15, ["-t", "20", "-rate", "15"]), (4.5, ["-t", "20", "-rate", "4"]),
                                       (0.5, ["-t", "1", "-p", "2.000"])])
def test_ffuf_gets_the_program_rate(fuzz, rps, flags):
    _, _, sent = fuzz(["a"], {}, rps=rps)
    assert sent[0][4:8] == flags


def test_a_429_stops_the_batch_and_its_paths_stay_untested(fuzz):
    result, saved, _ = fuzz(["a", "slow"], {"slow": [429, 3, ""]})
    assert result["rate_limited"] is True
    assert saved["fuzz_state"]["tested_pairs"] == ["example.test::/a"]
    assert result["not_sent"] == [f"{TARGET}: 1 paths of common.txt"]


@pytest.mark.parametrize("default,code,message", [(None, 0, "no response"), (None, 1, "exited with code 1")])
def test_nothing_is_tested_when_nothing_answered(fuzz, default, code, message):
    result, saved, _ = fuzz(["a", "b"], {}, default=default, code=code)
    assert isinstance(result, RuntimeError) and message in str(result)
    assert result.bbh_operator_message is True
    assert saved["fuzz_state"]["tested_pairs"] == [] and saved["fuzz_state"]["targets_tested"] == []
    retried, saved, _ = fuzz(["a", "b"], {})
    assert retried["not_sent"] == [] and len(saved["fuzz_state"]["tested_pairs"]) == 2


def test_missing_ffuf_is_an_error_and_sends_nothing(fuzz, monkeypatch):
    monkeypatch.setattr(fuzz_runner, "FFUF_PATH", "/nonexistent/ffuf")
    result, saved, _ = fuzz(["a"], {})
    assert "not installed" in str(result)
    assert saved["stats"]["requests_this_session"] == 0


def test_the_answer_most_paths_get_is_not_a_finding(fuzz):
    words = [f"w{i}" for i in range(20)] + ["admin", "api"]
    _, saved, _ = fuzz(words, {"admin": [403, 512, ""]}, default=(403, 77, ""))
    assert _found(saved) == {"/admin": 403}


def test_paths_left_over_are_named(fuzz, tmp_path, capsys):
    result, _, _ = fuzz([f"w{i}" for i in range(12)], {}, max_requests=5)
    assert result["not_sent"] == [f"{TARGET}: 7 paths of common.txt"]
    assert "7 paths of common.txt" in capsys.readouterr().out
    text = next((tmp_path / "campaigns/demo").glob("fuzz_findings_*")).read_text(encoding="utf-8")
    assert f"not tested: {TARGET}: 7 paths of common.txt" in text
