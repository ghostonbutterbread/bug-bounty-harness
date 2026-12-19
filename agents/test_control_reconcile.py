"""Tests for `controls.py reconcile`: post-bypass card reconciliation and split chains.

Every fixture is synthetic (example.com hosts, temporary roots); no network or
shared data.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents import controls as cli
from agents.controls import ControlStore
from agents.map_store import MapStore
from agents.storage_resolver import resolve_storage

URL = "https://app.example.com/comments/new"
GEM = {"layer": "sanitizer", "consumer": "comment view", "payoff": "script for viewers",
       "origin": "custom", "gives": "xss@app.example.com", "behind": "raw", "reach": "reach-proven",
       "reach_evidence": "A-1", "delivery": "cross-user-stored"}
MINIMAL = {"layer": "sanitizer", "consumer": "comment view", "payoff": "script for viewers"}


@pytest.fixture
def root(tmp_path: Path) -> Path:
    shared = tmp_path / "shared"
    resolve_storage("alpha", lane="web", root_override=shared, create=True)
    return shared


@pytest.fixture
def store(root: Path) -> MapStore:
    store = MapStore("alpha", root=str(root), create=True)
    store.init()
    return store


@pytest.fixture
def controls(store: MapStore) -> ControlStore:
    return ControlStore(store)


def _obs(store: MapStore, run_id: str | None = None) -> str:
    path = store.write(url=URL, surface="xss", body="observed\n", title="seen", run_id=run_id)
    return path.relative_to(store.maps_root).as_posix()


def _card(controls: ControlStore, obs: str, name: str, *, mechanisms: list[str] | None = None,
          run_id: str | None = None, reason: str | None = None, **fields) -> None:
    controls.record(name=name, observation_paths=[obs], anchors=None, fields=fields, mechanisms=mechanisms,
                    summary=None, reason=reason, agent="t", run_id=run_id)


def _family(controls: ControlStore, control_id: str, **kwargs) -> dict:
    return controls.family(control_id, agent="t", **kwargs)


def _codes(result: dict, card_id: str | None = None) -> list[str]:
    cards = result["cards"]
    if card_id is not None:
        cards = [card for card in cards if card["id"] == card_id]
    return [issue["code"] for card in cards for issue in card["issues"]]


def _edit_record(controls: ControlStore, control_id: str, mutate) -> None:
    path = controls._dir(control_id) / "control.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    mutate(record)
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


# --- positive-family reconciliation -------------------------------------------------


def test_positive_family_on_open_card_is_flagged_then_clean_after_bypass(controls: ControlStore,
                                                                         store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Comment filter", **GEM)
    _family(controls, "comment-filter", name="Newline Anchoring", state="walked-positive",
                    result="script tag through the newline", attempt="A-1", run_id="run-1")
    result = controls.reconcile()
    assert _codes(result) == ["positive-family-unreconciled"]
    message = result["cards"][0]["issues"][0]["message"]
    assert "Newline Anchoring" in message and "open" in message and "--status bypassed" in message

    controls.record(name="Comment filter", observation_paths=[], anchors=None,
                    fields={"status": "bypassed", "bypass": "immediate"}, mechanisms=None, summary=None,
                    reason="family worked and the bypass is the bug", agent="t", run_id="run-1")
    result = controls.reconcile()
    assert result["cards"] == [] and result["checked"] == 1 and result["clean"] == 1
    assert result["issue_count"] == 0


# --- split chains -------------------------------------------------------------------


def test_chain_with_prose_next_hop_is_flagged_until_the_next_gate_is_linked(controls: ControlStore,
                                                                            store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "CSP hop", status="bypassed", bypass="chain", **GEM,
          next_hop="a page script that acts on data-* attributes")
    _family(controls, "csp-hop", name="wildcard cdn", state="walked-positive", result="cdn allowed",
                    attempt="A-2", run_id="run-1")
    result = controls.reconcile()
    assert _codes(result, "csp-hop") == ["chain-next-unlinked"]
    assert "split it into its own card" in result["cards"][0]["issues"][0]["message"]

    _card(controls, obs, "Script consumer", **{**GEM, "gives": "internal-read"})
    controls.record(name="CSP hop", observation_paths=[], anchors=None,
                    fields={"next_control": "script-consumer"}, mechanisms=None, summary=None,
                    reason="split the remaining gate", agent="t", run_id="run-1")
    result = controls.reconcile()
    assert result["cards"] == [] and result["checked"] == 2 and result["clean"] == 2
    chains = controls.chains()
    assert [hop["id"] for hop in chains[0]["hops"]] == ["csp-hop", "script-consumer"]


def test_chain_with_no_next_hop_is_flagged(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Chain without next", status="bypassed", bypass="chain", **GEM)
    _family(controls, "chain-without-next", name="wildcard cdn", state="walked-positive",
                    result="cdn allowed", attempt="A-3", run_id="run-1")
    result = controls.reconcile()
    assert _codes(result) == ["chain-next-missing"]
    assert "--next" in result["cards"][0]["issues"][0]["message"]


def test_dangling_next_control_is_flagged_for_bypassed_and_open_cards(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Damaged chain", status="bypassed", bypass="immediate", **GEM)
    _family(controls, "damaged-chain", name="wildcard cdn", state="walked-positive", result="cdn allowed",
            attempt="A-4", run_id="run-1")
    _edit_record(controls, "damaged-chain", lambda record: record.update({"next_control": "ghost-gate"}))
    assert _codes(controls.reconcile()) == ["next-control-dangling"]

    _card(controls, obs, "Open dangling", **MINIMAL)
    _edit_record(controls, "open-dangling", lambda record: record.update({"next_control": "ghost-gate"}))
    assert _codes(controls.reconcile(ids=["open-dangling"])) == ["next-control-dangling"]

    _card(controls, obs, "Chain dangling", status="bypassed", bypass="chain", **GEM)
    _family(controls, "chain-dangling", name="wildcard cdn", state="walked-positive", result="cdn allowed",
            attempt="A-13", run_id="run-1")
    _edit_record(controls, "chain-dangling", lambda record: record.update({"next_control": "ghost-gate"}))
    assert _codes(controls.reconcile(ids=["chain-dangling"])) == ["next-control-dangling"]


# --- bypassed card shape axes --------------------------------------------------------


def test_bypassed_card_missing_shape_axes_lists_each_gap_then_cleans(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Bare bypass", status="bypassed", bypass="immediate", **MINIMAL)
    result = controls.reconcile()
    assert _codes(result) == ["bypassed-without-positive-family", "gives-unknown", "behind-unknown",
                              "reach-unproven-after-bypass"]

    _family(controls, "bare-bypass", name="tag filter", state="walked-positive", result="script ran",
                    attempt="A-5", run_id="run-1")
    controls.record(name="Bare bypass", observation_paths=[], anchors=None,
                    fields={"gives": "xss@app.example.com", "behind": "raw", "reach": "reach-proven",
                            "reach_evidence": "A-5", "delivery": "cross-user-stored"},
                    mechanisms=None, summary=None, reason="shape recorded from the winning Attempt",
                    agent="t", run_id="run-1")
    result = controls.reconcile()
    assert result["cards"] == [] and result["checked"] == 1 and result["clean"] == 1


def test_client_side_known_gives_without_delivery_is_flagged(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    shape = {key: value for key, value in GEM.items() if key != "delivery"}
    _card(controls, obs, "No delivery", status="bypassed", bypass="immediate", **shape)
    _family(controls, "no-delivery", name="tag filter", state="walked-positive", result="script ran",
                    attempt="A-6", run_id="run-1")
    result = controls.reconcile()
    assert _codes(result) == ["delivery-unknown"]

    controls.record(name="No delivery", observation_paths=[], anchors=None,
                    fields={"delivery": "cross-user-stored"}, mechanisms=None, summary=None,
                    reason="stored on the viewer page", agent="t", run_id="run-1")
    assert controls.reconcile()["cards"] == []


def test_reach_proof_without_evidence_on_a_damaged_card_is_flagged(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Legacy proof", status="bypassed", bypass="immediate", **GEM)
    _family(controls, "legacy-proof", name="tag filter", state="walked-positive", result="script ran",
                    attempt="A-7", run_id="run-1")

    def damage(record: dict) -> None:
        record["reach"] = "sink-proven"
        record.pop("reach_evidence", None)
        record.pop("sink", None)

    _edit_record(controls, "legacy-proof", damage)
    result = controls.reconcile()
    assert _codes(result) == ["reach-evidence-missing"]
    assert "--reach-evidence" in result["cards"][0]["issues"][0]["message"]


# --- not-bypassed cards --------------------------------------------------------------


def test_not_bypassed_needs_a_walked_negative_family(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Walked card", status="not-bypassed", **MINIMAL)
    result = controls.reconcile()
    assert _codes(result) == ["not-bypassed-without-negative-family"]

    _family(controls, "walked-card", name="tag filter", state="walked-negative", result="rejected",
                    attempt="A-8", run_id="run-1")
    result = controls.reconcile()
    assert result["cards"] == [] and result["checked"] == 1 and result["clean"] == 1


def test_not_bypassed_with_a_positive_family_does_not_ask_for_negatives(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Contradicted close", status="not-bypassed", **MINIMAL)
    _family(controls, "contradicted-close", name="tag filter", state="walked-positive", result="script ran",
                    attempt="A-15", run_id="run-1")
    assert _codes(controls.reconcile()) == ["positive-family-unreconciled"]


def test_open_family_on_not_bypassed_card_is_flagged(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Stale closed", **MINIMAL)
    _family(controls, "stale-closed", name="tag filter", state="walked-negative", result="rejected",
                    attempt="A-9", run_id="run-1")
    _family(controls, "stale-closed", name="unicode normalization", state="open", next_check="try NFKC",
                    run_id="run-1")
    _edit_record(controls, "stale-closed", lambda record: record.update({"status": "not-bypassed"}))
    result = controls.reconcile()
    assert _codes(result) == ["open-family-on-not-bypassed"]
    assert "--status open" in result["cards"][0]["issues"][0]["message"]


# --- selection, filters and skipped cards --------------------------------------------


def test_run_and_id_filters_select_cards_and_skip_retired_challenge_and_unsure(controls: ControlStore,
                                                                                store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Run touched", **MINIMAL, run_id=None)
    rows_file = store.maps_root / "_behaviors" / "run-touched" / "control_rows.jsonl"
    rows_file.write_text(json.dumps({"id": "row-1", "timestamp": "t", "type": "family", "family": "probe",
                                     "state": "open", "result": "", "next": "try x", "attempt": "",
                                     "run_id": "run-fam", "agent": "t"}) + "\n", encoding="utf-8")

    selected = controls.reconcile(run_ids=["run-fam"])
    assert selected["checked"] == 1 and selected["cards"] == []
    assert selected["filters"] == {"runs": ["run-fam"], "ids": []}
    assert controls.reconcile(run_ids=["run-other"])["checked"] == 0

    _card(controls, obs, "Other card", **MINIMAL, run_id="run-other")
    narrowed = controls.reconcile(ids=["run-touched"])
    assert narrowed["checked"] == 1 and narrowed["filters"]["ids"] == ["run-touched"]
    assert controls.reconcile(run_ids=["run-other"], ids=["run-touched"])["checked"] == 0
    assert controls.reconcile(ids=["run-touched", "run-touched"])["checked"] == 1
    assert controls.reconcile(run_ids=[""])["checked"] == 2

    with pytest.raises(ValueError, match="unknown control: ghost"):
        controls.reconcile(ids=["ghost"])
    with pytest.raises(ValueError, match="unknown control"):
        controls.reconcile(ids=["  "])

    _card(controls, obs, "Retired card", status="retired", **MINIMAL)
    _family(controls, "retired-card", name="tag filter", state="walked-positive", result="script ran",
                    attempt="A-10", run_id="run-1")
    _card(controls, obs, "Challenge card", status="bypassed", bypass="immediate", **MINIMAL,
          mechanisms=["challenge"], reason=None)
    _card(controls, obs, "Unsure quiet", unsure=True, **MINIMAL)
    result = controls.reconcile()
    assert result["checked"] == 2 and result["cards"] == []

    _card(controls, obs, "Unsure worked", unsure=True, **MINIMAL)
    _family(controls, "unsure-worked", name="tag filter", state="walked-positive", result="script ran",
                    attempt="A-11", run_id="run-1")
    worked = controls.reconcile(ids=["unsure-worked"])
    assert worked["checked"] == 1
    assert _codes(worked) == ["unsure-walked-positive"]
    assert "positive-family-unreconciled" not in _codes(worked)
    assert "--sure" in worked["cards"][0]["issues"][0]["message"]


# --- CLI -----------------------------------------------------------------------------


def test_cli_reconcile_text_json_and_clean_output(controls: ControlStore, store: MapStore, root: Path,
                                                   capsys: pytest.CaptureFixture[str]):
    obs = _obs(store)
    _card(controls, obs, "CLI card", **GEM, run_id="run-1")
    _family(controls, "cli-card", name="tag filter", state="walked-positive", result="script ran",
                    attempt="A-12", run_id="run-1")
    base = ["reconcile", "--program", "alpha", "--root", str(root)]

    assert cli.main([*base, "--run-id", "run-1"]) == 0
    out = capsys.readouterr().out
    assert "cli-card" in out and "positive-family-unreconciled" in out and "run run-1" in out

    assert cli.main([*base, "--run-id", "run-1", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    for key in ("program", "filters", "checked", "clean", "issue_count", "cards"):
        assert key in data
    assert data["checked"] == 1 and data["issue_count"] == 1
    assert data["cards"][0]["id"] == "cli-card"

    controls.record(name="CLI card", observation_paths=[], anchors=None,
                    fields={"status": "bypassed", "bypass": "immediate"}, mechanisms=None, summary=None,
                    reason="family worked", agent="t", run_id="run-1")
    assert cli.main([*base, "--run-id", "run-1"]) == 0
    out = capsys.readouterr().out
    assert "all 1 checked card(s) are reconciled" in out and "need reconciliation" not in out

    assert cli.main([*base, "--run-id", "run-nope"]) == 0
    assert "no cards matched" in capsys.readouterr().out

    assert cli.main([*base, "--id", "ghost"]) == 2
    assert "unknown control: ghost" in capsys.readouterr().err


def test_board_surfaces_reconcile_warning_and_json_result(controls: ControlStore, store: MapStore, root: Path,
                                                          capsys: pytest.CaptureFixture[str]):
    obs = _obs(store, run_id="run-1")
    _card(controls, obs, "Board stale card", **GEM, vuln_class="xss", run_id="run-1")
    _family(controls, "board-stale-card", name="Tag filter", state="walked-positive", result="script ran",
                    attempt="A-1", run_id="run-1")
    base = ["board", "--program", "alpha", "--root", str(root)]

    assert cli.main([*base, "--run-id", "run-1"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("**Reconcile before answering:** 1 card(s) need updates (1 issue(s))")
    assert "`board-stale-card` (positive-family-unreconciled)" in out
    assert "Run `bbh agents/controls.py reconcile --program alpha --run-id run-1` and fix each line." in out
    assert "## What can we bypass? alpha (run run-1)" in out

    assert cli.main([*base, "--run-id", "run-1", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["reconcile"] == {
        "checked": 1, "clean": 0, "issue_count": 1,
        "cards": [{"id": "board-stale-card", "name": "Board stale card", "status": "open",
                   "issues": [{"code": "positive-family-unreconciled",
                               "message": payload["reconcile"]["cards"][0]["issues"][0]["message"]}]}]}

    controls.record(name="Board stale card", observation_paths=[], anchors=None,
                    fields={"status": "bypassed", "bypass": "immediate"}, mechanisms=None, summary=None,
                    reason="family worked", agent="t", run_id="run-1")
    assert cli.main([*base, "--run-id", "run-1"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("No control cards match run run-1")
    assert "Reconcile before answering" not in out


def test_board_warning_covers_closed_cards_hidden_from_rows_and_respects_class_filter(
        controls: ControlStore, store: MapStore, root: Path, capsys: pytest.CaptureFixture[str]):
    obs = _obs(store, run_id="run-1")
    _card(controls, obs, "Bypassed stale", **GEM, vuln_class="xss", run_id="run-1")
    controls.record(name="Bypassed stale", observation_paths=[], anchors=None,
                    fields={"status": "bypassed", "bypass": "immediate"}, mechanisms=None, summary=None,
                    reason="marked bypassed without its family row", agent="t", run_id="run-1")
    _card(controls, obs, "Other class stale", **GEM, vuln_class="idor", run_id="run-1")
    _family(controls, "other-class-stale", name="tag filter", state="walked-positive", result="script ran",
                    attempt="A-2", run_id="run-1")

    base = ["board", "--program", "alpha", "--root", str(root), "--run-id", "run-1"]
    assert cli.main([*base, "--class", "xss"]) == 0
    out = capsys.readouterr().out
    assert "`bypassed-stale` (bypassed-without-positive-family)" in out
    assert "No control cards match" in out
    assert "other-class-stale" not in out

    assert cli.main([*base]) == 0
    out = capsys.readouterr().out
    assert "`other-class-stale` (positive-family-unreconciled)" in out
    assert "`bypassed-stale` (bypassed-without-positive-family)" in out


def test_family_walked_positive_prints_reconcile_hint(controls: ControlStore, store: MapStore, root: Path,
                                                      capsys: pytest.CaptureFixture[str]):
    obs = _obs(store)
    _card(controls, obs, "Hint card", **GEM)
    base = ["family", "--program", "alpha", "--root", str(root), "--id", "hint-card", "--name", "tag filter"]

    assert cli.main([*base, "--state", "walked-negative", "--result", "blocked", "--run-id", "run-7"]) == 0
    assert "hint:" not in capsys.readouterr().out
    assert cli.main([*base, "--state", "open", "--next", "try parser", "--run-id", "run-7"]) == 0
    assert "hint:" not in capsys.readouterr().out
    assert cli.main([*base, "--state", "walked-positive", "--result", "script ran", "--run-id", "run-7"]) == 0
    out = capsys.readouterr().out
    assert "hint: walked-positive is recorded on `hint-card`" in out
    assert 'record --program alpha --name "Hint card" --status bypassed' in out
    assert "--reach-evidence <Attempt ID or MapStore path>" in out
    assert '`controls.py add` and link this card to it with `controls.py record --name "Hint card" --next-control <card-id>' in out
    assert "`controls.py reconcile --program alpha --run-id run-7`" in out
    assert cli.main([*base, "--state", "walked-positive", "--result", "script ran"]) == 0
    out = capsys.readouterr().out
    assert "`controls.py reconcile --program alpha --run-id <run>`" in out
