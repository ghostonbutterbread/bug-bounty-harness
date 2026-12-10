"""Tests for agents/controls.py: control records stored as MapStore behaviors."""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents import controls as controls_cli
from agents import leads as leads_cli
from agents.controls import ControlStore
from agents.map_store import MapStore

URL = "https://widgets.example.com/v1/count.json"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    web_root = tmp_path / "web_bounty" / "testprog" / "web"
    for name in ("recon", "context", "notes", "ledgers", "reports"):
        (web_root / name).mkdir(parents=True)
    profile = {
        "program": "testprog", "family": "web_bounty", "lane": "web", "root_mode": "shared-default",
        "base_root": str(tmp_path), "family_root": str(tmp_path / "web_bounty"),
        "program_root": str(tmp_path / "web_bounty" / "testprog"), "canonical_root": str(web_root),
        "reports_root": str(web_root / "reports"), "ledger_root": str(web_root / "ledgers"),
        "working_root": str(web_root / "working"), "context_root": str(web_root / "context"),
        "notes_root": str(web_root / "notes"), "shared_root": str(tmp_path / "web_bounty" / "testprog" / "shared"),
        "recon_root": str(web_root / "recon"), "input_root": "", "allow_lane_autocreate": True,
    }
    (web_root / "context" / "target_profile.json").write_text(json.dumps(profile))
    return tmp_path


@pytest.fixture
def store(root: Path) -> MapStore:
    store = MapStore("testprog", root=str(root), create=True)
    store.init()
    return store


@pytest.fixture
def controls(store: MapStore) -> ControlStore:
    return ControlStore(store)


def _observation(store: MapStore, title: str = "callback reflected", url: str = URL) -> str:
    path = store.write(url=url, surface="xss", body="callback param is reflected at byte 0.\n", title=title)
    return path.relative_to(store.maps_root).as_posix()


def _callback_control(controls: ControlStore, store: MapStore, **overrides) -> Path:
    fields = {"layer": "input-validator", "origin": "custom", "visibility": "black-box",
              "consumer": "JSONP body served as application/javascript", "payoff": "arbitrary JS",
              "impact": "high"}
    fields.update(overrides)
    return controls.record(name="Widgets callback validator", observation_paths=[_observation(store)],
                           anchors=["callback"], fields=fields, mechanisms=["allowlist", "truncate"],
                           summary=None, reason=None, agent="tester", run_id="run-1")


def test_new_control_needs_classification_and_evidence(controls: ControlStore, store: MapStore):
    with pytest.raises(ValueError, match="--layer.*--consumer.*--payoff.*--observation"):
        controls.record(name="Bare", observation_paths=[], anchors=None, fields={}, mechanisms=None,
                        summary=None, reason=None, agent="t", run_id=None)
    controls.record(name="Owned pair authz", observation_paths=[_observation(store, title="owned pair")],
                    anchors=None, fields={"layer": "authorization", "consumer": "owned B's board",
                                          "payoff": "cross-account read"}, mechanisms=["reject"],
                    summary=None, reason=None, agent="t", run_id=None)
    with pytest.raises(ValueError, match="invalid layer"):
        controls.record(name="Bad layer", observation_paths=[_observation(store)], anchors=None,
                        fields={"layer": "firewallish", "consumer": "x", "payoff": "y"}, mechanisms=None,
                        summary=None, reason=None, agent="t", run_id=None)


def test_control_is_a_queryable_mapstore_behavior(controls: ControlStore, store: MapStore):
    path = _callback_control(controls, store)
    assert path == store.maps_root / "_behaviors" / "widgets-callback-validator" / "index.md"
    found = store.query_behaviors(kind="control")
    assert [entry["id"] for entry in found] == ["widgets-callback-validator"]
    assert found[0]["kinds"] == ["control", "input-validator"]
    assert "impact-high" in found[0]["tags"]
    card = path.read_text(encoding="utf-8")
    assert "Record Type: application-behavior" in card
    assert "- layer: input-validator" in card
    assert "- mechanism: allowlist, truncate" in card
    assert "Bypass families open:" in card


def test_changing_a_set_field_needs_a_reason_and_leaves_a_revision(controls: ControlStore, store: MapStore):
    _callback_control(controls, store)
    with pytest.raises(ValueError, match="needs --reason"):
        controls.record(name="Widgets callback validator", observation_paths=[], anchors=None,
                        fields={"layer": "sanitizer"}, mechanisms=None, summary=None, reason=None,
                        agent="t", run_id=None)
    path = controls.record(name="Widgets callback validator", observation_paths=[], anchors=None,
                           fields={"layer": "sanitizer", "impact": "high"}, mechanisms=None, summary=None,
                           reason="output shows parens removed, not rejected", agent="t2", run_id="run-2")
    detail = controls.detail("widgets-callback-validator")
    assert detail["layer"] == "sanitizer"
    assert [(row["field"], row["old"], row["new"]) for row in detail["revisions"]] == [
        ("layer", "input-validator", "sanitizer")]
    assert "layer: input-validator -> sanitizer (output shows parens removed" in path.read_text(encoding="utf-8")


def test_evidence_and_anchors_accumulate_across_writers(controls: ControlStore, store: MapStore):
    _callback_control(controls, store)
    second = _observation(store, title="pidgets callback", url="https://widgets.example.com/v3/pins/")
    controls.record(name="Widgets callback validator", observation_paths=[second], anchors=["jsonp"],
                    fields={}, mechanisms=None, summary=None, reason=None, agent="t2", run_id=None)
    detail = controls.detail("widgets-callback-validator")
    assert len(detail["observation_paths"]) == 2 and second in detail["observation_paths"]
    assert detail["anchors"] == ["callback", "jsonp"]
    assert len(store.query_behaviors(kind="control")[0]["urls"]) == 2


def test_matrix_rows_append_and_supersede(controls: ControlStore, store: MapStore):
    _callback_control(controls, store)
    wrong = controls.observe("widgets-callback-validator", input_text="a(b)", outcome="rejected",
                             context="callback", attempt="A-1", agent="t", run_id=None)
    controls.observe("widgets-callback-validator", input_text="cb-x", outcome="rejected",
                     output="Invalid callback", agent="t", run_id=None)
    fixed = controls.observe("widgets-callback-validator", input_text="a(b)", outcome="truncated",
                             output="a({...})", supersedes=wrong["id"], agent="t2", run_id=None)
    matrix = controls.matrix("widgets-callback-validator")
    assert [row["outcome"] for row in matrix] == ["rejected", "truncated"]
    assert fixed["supersedes"] == wrong["id"]
    card = (store.maps_root / "_behaviors" / "widgets-callback-validator" / "index.md").read_text(encoding="utf-8")
    assert wrong["id"] not in card and fixed["id"] in card
    with pytest.raises(ValueError, match="unknown matrix row"):
        controls.observe("widgets-callback-validator", input_text="x", outcome="accepted",
                         supersedes="nope", agent="t", run_id=None)
    with pytest.raises(ValueError, match="unknown control"):
        controls.observe("missing", input_text="x", outcome="accepted", agent="t", run_id=None)


def test_family_state_rules_and_latest_row_wins(controls: ControlStore, store: MapStore):
    _callback_control(controls, store)
    with pytest.raises(ValueError, match="needs --next"):
        controls.family("widgets-callback-validator", name="newline anchoring", state="open",
                        agent="t", run_id=None)
    with pytest.raises(ValueError, match="needs --result"):
        controls.family("widgets-callback-validator", name="newline anchoring", state="walked-negative",
                        agent="t", run_id=None)
    controls.family("widgets-callback-validator", name="newline anchoring", state="open",
                    next_check="send cb%0Aalert(1)", agent="t", run_id=None)
    controls.family("widgets-callback-validator", name="Newline anchoring", state="walked-negative",
                    result="rejected with the charset error", attempt="A-9", agent="t2", run_id=None)
    families = controls.families("widgets-callback-validator")
    assert list(families) == ["newline anchoring"]
    assert families["newline anchoring"]["state"] == "walked-negative"
    card = (store.maps_root / "_behaviors" / "widgets-callback-validator" / "index.md").read_text(encoding="utf-8")
    assert "- Newline anchoring — negative: rejected with the charset error (attempt A-9)" in card


def test_observations_and_leads_link_back_to_the_card(controls: ControlStore, store: MapStore, root: Path):
    _callback_control(controls, store)
    store.write(url=URL, surface="xss", body="Charset allowlist enforced.\n", title="callback defended",
                status="defended", behaviors=["widgets-callback-validator"])
    assert leads_cli.main([
        "create", "--program", "testprog", "--root", str(root), "--class", "xss", "--surface", "xss",
        "--url", URL, "--title", "Break the widgets callback validator",
        "--observed-basis", "control widgets-callback-validator", "--candidate-chain", "bypass -> JSONP -> JS",
        "--exact-unknown", "does newline anchoring pass", "--next-discriminator", "cb%0Aalert(1)",
        "--evidence-ref", "A-1", "--impact", "high", "--control", "widgets-callback-validator"]) == 0
    links = controls.links("widgets-callback-validator")
    assert [entry["title"] for entry in links["observations"]] == ["callback defended"]
    assert [entry["title"] for entry in links["leads"]] == ["Break the widgets callback validator"]


def test_lead_control_link_refuses_a_plain_behavior(controls: ControlStore, store: MapStore, root: Path):
    store.write_behavior(name="Plain renderer", kinds=["renderer"], observation_paths=[_observation(store)],
                         body="renders text\n")
    with pytest.raises(ValueError, match="not a control"):
        leads_cli.main([
            "create", "--program", "testprog", "--root", str(root), "--class", "xss", "--surface", "xss",
            "--title", "x", "--observed-basis", "x", "--candidate-chain", "x", "--exact-unknown", "x",
            "--next-discriminator", "x", "--evidence-ref", "x", "--control", "plain-renderer"])


def test_queue_ranks_payoff_then_visibility_then_customness(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    for name, fields in (
        ("Vendor waf", {"layer": "edge-waf", "origin": "vendor", "visibility": "black-box", "impact": "high"}),
        ("Low custom", {"layer": "sanitizer", "origin": "custom", "visibility": "code", "impact": "low"}),
        ("High custom code", {"layer": "sanitizer", "origin": "custom", "visibility": "code", "impact": "high"}),
        ("Done", {"layer": "sanitizer", "origin": "custom", "visibility": "code", "impact": "high",
                  "status": "bypassed"}),
    ):
        controls.record(name=name, observation_paths=[obs], anchors=None,
                        fields={**fields, "consumer": "c", "payoff": "p"}, mechanisms=None,
                        summary=None, reason=None, agent="t", run_id=None)
    assert [row["id"] for row in controls.queue()] == ["high-custom-code", "vendor-waf", "low-custom"]
    assert "done" in [row["id"] for row in controls.queue(include_closed=True)]


def test_concurrent_row_writers_all_land(controls: ControlStore, store: MapStore):
    _callback_control(controls, store)
    errors: list[Exception] = []

    def add(index: int) -> None:
        try:
            controls.observe("widgets-callback-validator", input_text=f"c{index}", outcome="accepted",
                             agent=f"a{index}", run_id=None)
        except Exception as exc:  # pragma: no cover - surfaced by the assertion
            errors.append(exc)

    threads = [threading.Thread(target=add, args=(i,)) for i in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert sorted(row["input"] for row in controls.matrix("widgets-callback-validator")) == sorted(
        f"c{i}" for i in range(12))


def test_cli_round_trip(store: MapStore, root: Path, capsys: pytest.CaptureFixture[str]):
    obs = _observation(store)
    base = ["--program", "testprog", "--root", str(root)]
    assert controls_cli.main(["record", *base, "--name", "Markdown URL sanitizer", "--observation", obs,
                              "--layer", "sanitizer", "--mechanism", "blocklist", "--mechanism", "strip",
                              "--origin", "library", "--library", "markdown-to-jsx", "--visibility", "code",
                              "--code-ref", "chunk 38263 ez()", "--consumer", "script src", "--payoff",
                              "longer payload budget", "--impact", "medium"]) == 0
    assert controls_cli.main(["observe", *base, "--id", "markdown-url-sanitizer", "--input", "stray %",
                              "--outcome", "rejected", "--note", "decodeURIComponent throws"]) == 0
    assert controls_cli.main(["family", *base, "--id", "markdown-url-sanitizer", "--name", "unanchored match",
                              "--state", "open", "--next", "run failed payloads through ez() offline"]) == 0
    capsys.readouterr()
    assert controls_cli.main(["show", *base, "--id", "markdown-url-sanitizer"]) == 0
    shown = capsys.readouterr().out
    assert "- origin: library (markdown-to-jsx)" in shown and "unanchored match — next:" in shown
    assert controls_cli.main(["queue", *base]) == 0
    assert "markdown-url-sanitizer | sanitizer | impact medium | code | library | walked 0 open 1" in capsys.readouterr().out
    assert controls_cli.main(["record", *base, "--name", "Markdown URL sanitizer", "--layer", "model"]) == 2
    assert "needs --reason" in capsys.readouterr().err


# --- review regressions ---------------------------------------------------------


def _rows_file(store: MapStore, control_id: str) -> Path:
    return store.maps_root / "_behaviors" / control_id / "control_rows.jsonl"


def test_bad_evidence_writes_nothing(controls: ControlStore, store: MapStore):
    fields = {"layer": "sanitizer", "consumer": "c", "payoff": "p"}
    with pytest.raises(ValueError, match="unknown MapStore observation"):
        controls.record(name="Typo", observation_paths=["xss/nope/index.md"], anchors=None, fields=fields,
                        mechanisms=None, summary=None, reason=None, agent="t", run_id=None)
    assert not (store.maps_root / "_behaviors" / "typo").exists()
    app_only = store.write(url="", surface="xss", scope="app", body="CSP header text.\n", title="csp header")
    with pytest.raises(ValueError, match="concrete URL"):
        controls.record(name="App only", observation_paths=[app_only.relative_to(store.maps_root).as_posix()],
                        anchors=None, fields=fields, mechanisms=None, summary=None, reason=None, agent="t", run_id=None)
    _callback_control(controls, store)
    before = (store.maps_root / "_behaviors" / "widgets-callback-validator" / "control.json").read_text()
    with pytest.raises(ValueError, match="unknown MapStore observation"):
        controls.record(name="Widgets callback validator", observation_paths=["xss/typo/index.md"], anchors=None,
                        fields={}, mechanisms=None, summary=None, reason=None, agent="t", run_id=None)
    assert (store.maps_root / "_behaviors" / "widgets-callback-validator" / "control.json").read_text() == before
    controls.observe("widgets-callback-validator", input_text="still writable", outcome="accepted",
                     agent="t", run_id=None)


def test_failed_publish_rolls_back_the_row(controls: ControlStore, store: MapStore, monkeypatch):
    _callback_control(controls, store)
    rows_before = _rows_file(store, "widgets-callback-validator").read_text() if _rows_file(
        store, "widgets-callback-validator").exists() else ""

    def refuse(**_kwargs):
        raise ValueError("refused")

    monkeypatch.setattr(store, "write_behavior", refuse)
    with pytest.raises(ValueError, match="refused"):
        controls.observe("widgets-callback-validator", input_text="x", outcome="accepted", agent="t", run_id=None)
    with pytest.raises(ValueError, match="refused"):
        controls.family("widgets-callback-validator", name="f", state="open", next_check="n", agent="t", run_id=None)
    after = _rows_file(store, "widgets-callback-validator")
    assert (after.read_text() if after.exists() else "") == rows_before


def test_slug_collision_needs_adopt_and_controls_resist_behavior_write(controls: ControlStore, store: MapStore,
                                                                       root: Path):
    obs = _observation(store)
    store.write_behavior(name="Renderer", kinds=["defense"], observation_paths=[obs], body="Prior notes here.\n",
                         anchors=["csp"], tags=["kept-tag"], summary="prior summary")
    fields = {"layer": "csp", "consumer": "c", "payoff": "p"}
    with pytest.raises(ValueError, match="--adopt"):
        controls.record(name="Renderer", observation_paths=[], anchors=None, fields=fields, mechanisms=None,
                        summary=None, reason=None, agent="t", run_id=None)
    controls.record(name="Renderer", observation_paths=[], anchors=None, fields=fields, mechanisms=None,
                    summary=None, reason=None, agent="t", run_id=None, adopt=True)
    detail = controls.detail("renderer")
    assert detail["observation_paths"] == [obs] and detail["anchors"] == ["csp"]
    card = (store.maps_root / "_behaviors" / "renderer" / "index.md").read_text(encoding="utf-8")
    assert "Adopted from behavior kinds defense." in card and "Prior notes here." in card
    entry = store.query_behaviors(kind="control")[0]
    assert "kept-tag" in entry["tags"] and entry["summary"] == "prior summary"
    with pytest.raises(ValueError, match="is a control card"):
        store.write_behavior(name="Renderer", kinds=["renderer"], observation_paths=[obs], body="x\n")
    from agents import map_store as map_store_cli
    assert map_store_cli.main(["behavior", "write", "--program", "testprog", "--root", str(root),
                               "--name", "New thing", "--kind", "control", "--observation", obs,
                               "--body", "x"]) == 2


def test_torn_row_line_is_skipped(controls: ControlStore, store: MapStore):
    _callback_control(controls, store)
    controls.observe("widgets-callback-validator", input_text="kept", outcome="accepted", agent="t", run_id=None)
    with _rows_file(store, "widgets-callback-validator").open("a", encoding="utf-8") as handle:
        handle.write('{"id": "torn", "type": "obs\n')
    assert [row["input"] for row in controls.matrix("widgets-callback-validator")] == ["kept"]
    assert [row["id"] for row in controls.queue()] == ["widgets-callback-validator"]


def test_text_fields_are_one_line_and_cells_escape(controls: ControlStore, store: MapStore):
    _callback_control(controls, store)
    with pytest.raises(ValueError, match="--name must not be empty"):
        controls.family("widgets-callback-validator", name=" ", state="open", next_check="n", agent="t", run_id=None)
    with pytest.raises(ValueError, match="one line"):
        controls.family("widgets-callback-validator", name="f", state="walked-negative", result="a\nb",
                        agent="t", run_id=None)
    with pytest.raises(ValueError, match="one line"):
        controls.observe("widgets-callback-validator", input_text="a\rb", outcome="accepted", agent="t", run_id=None)
    controls.observe("widgets-callback-validator", input_text="a\\|b", outcome="accepted", note="seen twice",
                     agent="t", run_id=None)
    card = (store.maps_root / "_behaviors" / "widgets-callback-validator" / "index.md").read_text(encoding="utf-8")
    assert "| a\\\\\\|b |" in card and "| seen twice |" in card


def test_supersede_accepts_only_matrix_rows(controls: ControlStore, store: MapStore):
    _callback_control(controls, store)
    family = controls.family("widgets-callback-validator", name="f", state="open", next_check="n",
                             agent="t", run_id=None)
    with pytest.raises(ValueError, match="unknown matrix row"):
        controls.observe("widgets-callback-validator", input_text="x", outcome="accepted",
                         supersedes=family["id"], agent="t", run_id=None)


def test_reads_do_not_create_a_program_and_unknown_ids_leave_nothing(controls: ControlStore, store: MapStore,
                                                                     root: Path, capsys):
    assert controls_cli.main(["queue", "--program", "typoprog", "--root", str(root)]) == 2
    assert "no MapStore behaviors" in capsys.readouterr().err
    assert not (root / "web_bounty" / "typoprog").exists()
    with pytest.raises(ValueError, match="unknown control"):
        controls.observe("ghost-control", input_text="x", outcome="accepted", agent="t", run_id=None)
    assert not (store.maps_root / "_behaviors" / "ghost-control").exists()


def test_two_controls_publish_concurrently(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    errors: list[Exception] = []

    def make(name: str) -> None:
        try:
            controls.record(name=name, observation_paths=[obs], anchors=None,
                            fields={"layer": "sanitizer", "consumer": "c", "payoff": "p"}, mechanisms=None,
                            summary=None, reason=None, agent=name, run_id=None)
            for index in range(4):
                controls.observe(name, input_text=f"{name}-{index}", outcome="accepted", agent=name, run_id=None)
        except Exception as exc:  # pragma: no cover - surfaced by the assertion
            errors.append(exc)

    threads = [threading.Thread(target=make, args=(name,)) for name in ("alpha", "beta", "gamma")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert sorted(entry["id"] for entry in store.query_behaviors(kind="control")) == ["alpha", "beta", "gamma"]
    assert all(len(controls.matrix(name)) == 4 for name in ("alpha", "beta", "gamma"))


def test_queue_puts_open_before_not_bypassed(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    for name, status in (("Walked out", "not-bypassed"), ("Fresh", "open")):
        controls.record(name=name, observation_paths=[obs], anchors=None,
                        fields={"layer": "sanitizer", "consumer": "c", "payoff": "p", "impact": "high",
                                "status": status}, mechanisms=None, summary=None, reason=None, agent="t", run_id=None)
    assert [row["id"] for row in controls.queue()] == ["fresh", "walked-out"]
    controls.family("walked-out", name="new idea", state="open", next_check="try it", agent="t", run_id=None)
    detail = controls.detail("walked-out")
    assert detail["status"] == "open"
    assert [(row["old"], row["new"]) for row in detail["revisions"]] == [("not-bypassed", "open")]
    assert controls.queue()[0]["id"] == "walked-out"  # more open families than "fresh" at equal rank
