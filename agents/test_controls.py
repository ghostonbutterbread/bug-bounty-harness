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
    assert "severity-high" in found[0]["tags"]  # `impact` became `severity`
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


def test_lead_control_link_refuses_a_plain_behavior(controls: ControlStore, store: MapStore, root: Path, capsys):
    store.write_behavior(name="Plain renderer", kinds=["renderer"], observation_paths=[_observation(store)],
                         body="renders text\n")
    assert leads_cli.main([
        "create", "--program", "testprog", "--root", str(root), "--class", "xss", "--surface", "xss",
        "--title", "x", "--observed-basis", "x", "--candidate-chain", "x", "--exact-unknown", "x",
        "--next-discriminator", "x", "--evidence-ref", "x", "--control", "plain-renderer"]) == 2
    assert "not a control" in capsys.readouterr().err
    assert not store.query(tags=["lead"])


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
    assert "markdown-url-sanitizer | sanitizer | severity medium | code | library | walked 0 open 1" in capsys.readouterr().out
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


# --- bypass board -------------------------------------------------------------------


def _card(controls: ControlStore, obs: str, name: str, run_id: str | None = None, **fields) -> None:
    base = {"layer": "sanitizer", "consumer": "c", "payoff": "p"}
    mechanisms = fields.pop("mechanisms", None)
    controls.record(name=name, observation_paths=[obs], anchors=None, fields={**base, **fields},
                    mechanisms=mechanisms, summary=None, reason=None, agent="t", run_id=run_id)


def test_board_fields_validate(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    with pytest.raises(ValueError, match="unknown class"):
        _card(controls, obs, "A", vuln_class="clickjacking")
    with pytest.raises(ValueError, match="names a kind of control"):
        _card(controls, obs, "A", description="Custom URL allowlist")
    with pytest.raises(ValueError, match="--gives: unknown word"):
        _card(controls, obs, "A", gives="xss + admin")
    with pytest.raises(ValueError, match="--gives none needs --gives-reason"):
        _card(controls, obs, "A", gives="none")
    with pytest.raises(ValueError, match="invalid severity"):
        _card(controls, obs, "A", severity="p1")
    with pytest.raises(ValueError, match="old name for --severity"):
        _card(controls, obs, "A", severity="high", impact="low")
    with pytest.raises(ValueError, match="pass --difficulty-note with the evidence"):
        _card(controls, obs, "A", origin="library", library="DOMPurify 2.0.8", difficulty="medium")
    assert not (store.maps_root / "_behaviors" / "a").exists()
    _card(controls, obs, "A", vuln_class="Stored_XSS", description="DOMPurify 2.0.8 on comment bodies",
          stops="scripts, event handlers", gives="XSS@app.example.com", severity="critical",
          victim_action="anyone who views the page", origin="library", library="DOMPurify 2.0.8",
          difficulty="medium", difficulty_note="old version with public mutation-XSS bypasses")
    record = controls.detail("a")
    assert (record["vuln_class"], record["gives"], record["severity"]) == ("stored-xss", ["xss@app.example.com"],
                                                                         "critical")
    card = (store.maps_root / "_behaviors" / "a" / "index.md").read_text(encoding="utf-8")
    assert "- control is: DOMPurify 2.0.8 on comment bodies" in card
    assert "- bypass difficulty: medium by seams (card); old version with public mutation-XSS bypasses" in card
    _card(controls, obs, "B", gives="none", gives_reason="every reader escapes after it")
    assert controls.detail("b")["gives"] == ["none"]


def test_old_cards_read_impact_as_severity_and_migrate_on_write(controls: ControlStore, store: MapStore,
                                                                 root: Path):
    _callback_control(controls, store)
    path = store.maps_root / "_behaviors" / "widgets-callback-validator" / "control.json"
    old = json.loads(path.read_text(encoding="utf-8"))
    old["impact"] = old.pop("severity")  # the card as an older controls.py wrote it
    path.write_text(json.dumps(old), encoding="utf-8")
    assert controls.detail("widgets-callback-validator")["severity"] == "high"
    assert controls.queue()[0]["severity"] == "high"
    row = controls.board()["rows"][0]
    assert (row["severity"], row["class"], row["gives"]) == ("high", "", [])
    assert controls_cli.you_get(row) == "unclassified (High, est.; reach unknown; payoff: arbitrary JS)"
    # its rubric still applies: a custom validator reads medium by parser differentials
    assert (row["difficulty"], row["approach"], row["difficulty_source"]) == ("medium", "parser-differential", "rubric")
    controls.observe("widgets-callback-validator", input_text="x", outcome="accepted", agent="t", run_id=None)
    rewritten = json.loads(path.read_text(encoding="utf-8"))
    assert "impact" not in rewritten and rewritten["severity"] == "high"
    assert "severity-high" in store.query_behaviors(kind="control")[0]["tags"]
    assert controls_cli.main(["record", "--program", "testprog", "--root", str(root),
                              "--name", "Widgets callback validator", "--impact", "high"]) == 0  # alias, unchanged


def test_board_sorts_by_severity_then_easiest_with_no_payoff_last(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "Dead end", origin="custom", mechanisms=["strip"], gives="none",
          gives_reason="every reader escapes after it", severity="critical")
    _card(controls, obs, "Library high", origin="library", library="bleach 6", gives="xss", severity="high")
    _card(controls, obs, "Blocklist high", origin="custom", mechanisms=["blocklist"], gives="xss", severity="high")
    _card(controls, obs, "Unrated", origin="custom", gives="xss")
    _card(controls, obs, "Low custom", origin="custom", gives="xss", severity="low")
    _card(controls, obs, "Critical vendor", layer="edge-waf", origin="vendor", gives="xss", severity="critical")
    _card(controls, obs, "Medium encoder", origin="library", mechanisms=["encode"], gives="xss", severity="medium")
    board = controls.board()
    assert [row["id"] for row in board["rows"]] == [
        "critical-vendor", "blocklist-high", "library-high", "medium-encoder", "unrated", "low-custom", "dead-end"]
    assert [row["difficulty"] for row in board["rows"]] == [
        "easy-medium", "easy-medium", "very-hard", "not-by-payload", "medium", "medium", "easy-medium"]
    assert board["suggested"]["id"] == "critical-vendor"
    text = controls_cli.board_markdown(board, program="testprog", filters={})
    assert text.splitlines()[-1].startswith("Severity is an estimate for ranking work, not a rating.")
    assert ("| Nothing: every reader escapes after it | Knowledge (gives none) | Easy-medium: grind payloads,"
            " but buys nothing. Shape: decides by strip." in text)
    assert "**unclassified (Blocklist high)** (custom) `blocklist-high`" in text


def test_board_raises_difficulty_when_every_family_came_back_negative(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "Walked", origin="custom", gives="xss", severity="high", status="not-bypassed")
    controls.family("walked", name="newline anchoring", state="walked-negative", result="rejected",
                    agent="t", run_id=None)
    row = controls.board()["rows"][0]
    assert (row["difficulty"], row["raised"], row["walked"]) == ("hard", True, 1)
    assert "(raised: marked not-bypassed); walked 1, 0 worked" in (
        controls_cli.bypass_cell(row))


def test_board_filters_to_one_run_class_and_host(controls: ControlStore, store: MapStore, root: Path):
    obs = _observation(store)
    other = _observation(store, title="webhook", url="https://hooks.example.com/v1/test")
    _card(controls, obs, "Made in run A", run_id="run-a", vuln_class="stored-xss")
    _card(controls, obs, "Old card", vuln_class="reflected-xss")
    _card(controls, other, "Hook allowlist", vuln_class="ssrf")
    controls.family("old-card", name="f", state="open", next_check="n", agent="t", run_id="run-b")
    assert leads_cli.main([
        "create", "--program", "testprog", "--root", str(root), "--class", "ssrf", "--surface", "ssrf",
        "--title", "Get past the hook allowlist", "--observed-basis", "x", "--candidate-chain", "x",
        "--exact-unknown", "x", "--next-discriminator", "x", "--evidence-ref", "x", "--run-id", "run-c",
        "--control", "hook-allowlist"]) == 0

    def ids(**filters) -> list[str]:
        return sorted(row["id"] for row in controls.board(**filters)["rows"])

    assert ids(run_ids=["run-a"]) == ["made-in-run-a"]
    assert ids(run_ids=["run-b"]) == ["old-card"]
    assert ids(run_ids=["run-c"]) == ["hook-allowlist"]
    assert ids(run_ids=["run-a", "run-c"]) == ["hook-allowlist", "made-in-run-a"]
    assert ids(vuln_class="xss") == ["made-in-run-a", "old-card"]
    assert ids(vuln_class="stored-xss") == ["made-in-run-a"]
    assert ids(host="hooks.example.com") == ["hook-allowlist"]
    assert ids(host="*.example.com") == ["hook-allowlist", "made-in-run-a", "old-card"]
    empty = controls.board(run_ids=["run-z"])
    assert empty["rows"] == [] and (empty["open"], empty["closed"]) == (3, 0)
    assert controls_cli.board_markdown(empty, program="testprog", filters={"run": "run-z"}).startswith(
        "No control cards match run run-z; the program has 3 open.")


def test_board_chain_hint_follows_stored_gadgets_to_a_payout(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    store.write(url="https://app.example.com/settings/email", surface="xss", title="Email change without re-auth",
                body="Capability: script in the app origin changes the account email.\n", tags=["gadget"],
                needs="xss@app.example.com", gives="ato")
    store.write(url="https://app.example.com/api/export", surface="idor", title="Export by object ID",
                body="Capability: the export reads any object whose ID is known.\n", tags=["gadget"],
                needs="victim-session@app.example.com + known-id", gives="cross-account-read")
    store.write(url="https://other.example.net/x", surface="xss", title="Other host only",
                body="Capability: unrelated host.\n", tags=["gadget"], needs="xss@other.example.net", gives="ato")
    _card(controls, obs, "Comment sanitizer", origin="custom", gives="xss@app.example.com", severity="critical",
          victim_action="anyone who views the page")
    _card(controls, obs, "Widget sanitizer", origin="custom", gives="xss@widgets.example.net", severity="medium",
          victim_action="visits a page")
    _card(controls, obs, "Webhook allowlist", origin="custom", gives="internal-read", severity="high",
          victim_action="zero-click")
    rows = {row["id"]: row for row in controls.board()["rows"]}
    comment = rows["comment-sanitizer"]
    assert [hint["title"] for hint in comment["chain"]] == ["Email change without re-auth", "Export by object ID"]
    assert comment["chain"][1]["also_needs"] == ["known-id"]
    assert controls_cli.you_get(comment) == (
        "ATO (Critical, est.; reach unknown): anyone who views the page. Via: Email change without re-auth (+1 more)")
    assert controls_cli.you_get(rows["widget-sanitizer"]) == (
        "XSS on widgets.example.net, no ATO (Medium, est.; reach unknown): visits a page")
    assert controls_cli.you_get(rows["webhook-allowlist"]) == "Internal read (High, est.; reach unknown): zero-click"


def test_board_empty_store_and_cli(store: MapStore, root: Path, capsys: pytest.CaptureFixture[str]):
    base = ["--program", "testprog", "--root", str(root)]
    assert controls_cli.main(["board", *base]) == 0
    assert capsys.readouterr().out.startswith("No control cards for testprog yet. When a control stops a test")
    assert controls_cli.main(["board", "--program", "typoprog", "--root", str(root)]) == 2
    assert "no MapStore behaviors" in capsys.readouterr().err
    obs = _observation(store)
    assert controls_cli.main(["record", *base, "--name", "Comment sanitizer", "--observation", obs, "--layer",
                              "sanitizer", "--origin", "custom", "--visibility", "code", "--consumer", "comment view",
                              "--payoff", "script for every viewer", "--class", "stored-xss", "--description",
                              "Hand-written sanitizer for comment bodies", "--stops", "script tags, on* handlers",
                              "--gives", "xss@app.example.com", "--severity", "high", "--victim-action",
                              "visits a page", "--run-id", "run-1"]) == 0
    capsys.readouterr()
    assert controls_cli.main(["board", *base, "--run-id", "run-1"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("## What can we bypass? testprog (run run-1)\n")
    assert ("| XSS on app.example.com, no ATO (High, est.; reach unknown): visits a page |"
            " Candidate, unknown: reach, behind, decides-by, delivery |"
            " Medium: parser differentials. Shape: decides by unknown. Evidence: none yet. Prior: none yet"
            " (sanitizer, unknown, custom) | Next: lift the code into an offline harness and test candidates against"
            " it | stored-xss: **Hand-written sanitizer for comment bodies** (custom, code in hand)"
            " `comment-sanitizer`. Stops: script tags, on* handlers |") in out
    assert ("Suggested pick: `comment-sanitizer` (candidate; stored-xss; XSS on app.example.com, no ATO (High, est.;"
            " reach unknown): visits a page; Medium: parser differentials). Next: lift the code into an offline"
            " harness") in out
    assert controls_cli.main(["board", *base, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["suggested"]["id"] == "comment-sanitizer" and payload["open"] == 1
    assert controls_cli.main(["board", *base, "--class", "bogus"]) == 2
    assert "unknown class" in capsys.readouterr().err


def test_suggested_pick_prefers_a_reachable_bypass_over_a_hard_one(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "Library critical", origin="library", gives="xss", severity="critical")
    _card(controls, obs, "Custom high", origin="custom", visibility="code", gives="internal-read", severity="high")
    _card(controls, obs, "Unknown payoff", origin="custom", mechanisms=["blocklist"], gives="unknown",
          severity="critical")
    board = controls.board()
    assert [row["id"] for row in board["rows"]] == ["unknown-payoff", "library-critical", "custom-high"]
    assert board["suggested"]["id"] == "custom-high"
    controls.record(name="Custom high", observation_paths=[], anchors=None, fields={"status": "retired"},
                    mechanisms=None, summary=None, reason="removed in a redesign", agent="t", run_id=None)
    assert controls.board()["suggested"]["id"] == "library-critical"


# --- review regressions: bypass board -------------------------------------------------


def test_naming_rule_refuses_kinds_synonyms_and_placeholders(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    for vague in ("whitelist", "allow-list", "custom-allowlist", "XSS filter", "HTML sanitizer", "length limit",
                  "input sanitization", "n/a", "tbd", "?"):
        with pytest.raises(ValueError, match="names a kind of control"):
            _card(controls, obs, "Vague", description=vague)
    with pytest.raises(ValueError, match="names the control"):
        _card(controls, obs, "Vague", vuln_class="filter-bypass")
    _card(controls, obs, "Named", description="Cloudflare custom WAF rule on /api/*")


def test_a_kind_change_cannot_leave_a_stale_rubric_override(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "Followed", origin="custom", difficulty="medium", approach="parser-differential")
    assert "difficulty" not in controls.detail("followed")  # equal to the rubric, so it follows the rubric
    controls.record(name="Followed", observation_paths=[], anchors=None, fields={"origin": "library"},
                    mechanisms=None, summary=None, reason="it is a library", agent="t", run_id=None)
    row = controls.board()["rows"][0]
    assert (row["difficulty"], row["approach"], row["difficulty_source"]) == ("very-hard", "seams", "rubric")
    _card(controls, obs, "Unmatched", difficulty="easy", approach="grind-payloads")  # no rubric match: kept
    with pytest.raises(ValueError, match="pass --difficulty-note"):
        controls.record(name="Unmatched", observation_paths=[], anchors=None, fields={"origin": "library"},
                        mechanisms=None, summary=None, reason="it is a library", agent="t", run_id=None)
    controls.record(name="Unmatched", observation_paths=[], anchors=None,
                    fields={"origin": "library", "difficulty_note": "an old release with known bypasses"},
                    mechanisms=None, summary=None, reason="it is a library", agent="t", run_id=None)
    assert controls.detail("unmatched")["difficulty"] == "easy"


def test_chain_hint_skips_dead_gadgets_and_uses_the_best_needs_group(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    store.write(url="https://app.example.com/a", surface="xss", title="Disproved gadget", status="failed",
                body="Capability: no longer works.\n", tags=["gadget"], needs="xss@app.example.com",
                gives="cross-account-read")
    store.write(url="https://app.example.com/b", surface="xss", title="Two ways in", body="Capability: x.\n",
                tags=["gadget"], needs="xss@app.example.com + known-id | xss@app.example.com", gives="ato")
    _card(controls, obs, "Sanitizer", origin="custom", gives="xss@app.example.com", severity="critical")
    row = controls.board()["rows"][0]
    assert [(hint["title"], hint["also_needs"]) for hint in row["chain"]] == [("Two ways in", [])]
    assert controls_cli.you_get(row) == ("ATO (Critical, est.; reach unknown): victim action unclassified."
                                         " Via: Two ways in")


def test_run_filter_counts_the_run_that_wrote_the_evidence(controls: ControlStore, store: MapStore):
    path = store.write(url=URL, surface="xss", body="blocked\n", title="worker saw it", run_id="run-w1")
    controls.record(name="Worker filed", observation_paths=[path.relative_to(store.maps_root).as_posix()],
                    anchors=None, fields={"layer": "sanitizer", "consumer": "c", "payoff": "p"}, mechanisms=None,
                    summary=None, reason=None, agent="t", run_id=None)
    assert [row["id"] for row in controls.board(run_ids=["run-w1"])["rows"]] == ["worker-filed"]
    assert [row["id"] for row in controls.board(host="https://widgets.example.com/v1/")["rows"]] == ["worker-filed"]


def test_mapped_program_without_behaviors_gets_the_empty_board(root: Path, capsys: pytest.CaptureFixture[str]):
    store = MapStore("testprog", root=str(root), create=True)
    store.write(url=URL, surface="xss", body="seen\n", title="first observation")
    assert not store.behavior_index_path.exists()
    assert controls_cli.main(["board", "--program", "testprog", "--root", str(root)]) == 0
    assert capsys.readouterr().out.startswith("No control cards for testprog yet.")


def test_closed_cards_are_listed_on_request_but_never_suggested(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "Retired one", origin="custom", gives="xss", severity="critical", status="retired")
    assert controls_cli.board_markdown(controls.board(), program="testprog", filters={}) == (
        "No open control cards for testprog: 0 open and 1 closed (--include-closed lists them).\n")
    _card(controls, obs, "Black box check", origin="custom", visibility="black-box", gives="xss", severity="low")
    board = controls.board(include_closed=True)
    assert [row["id"] for row in board["rows"]] == ["retired-one", "black-box-check"]
    assert board["suggested"]["id"] == "black-box-check"
    assert "(custom, retired) `retired-one`" in controls_cli.control_cell(board["rows"][0])
    assert "Next: build its input -> outcome matrix one property at a time" in controls_cli.suggested_line(
        board["suggested"])
    text = controls_cli.board_markdown(board, program="testprog", filters={"including": "closed"})
    assert text.startswith("## What can we bypass? testprog (including closed)")


# --- polish regressions: real-data board output ------------------------------------------


def test_a_hostless_need_is_a_possible_chain_not_a_confirmed_one(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    store.write(url="https://app.example.com/a", surface="xss", title="Session action on the main site",
                body="Capability: x.\n", tags=["gadget"], needs="victim-session", gives="ato")
    _card(controls, obs, "Widget sanitizer", origin="custom", gives="xss@widgets.example.net", severity="medium",
          victim_action="visits a page")
    row = controls.board()["rows"][0]
    assert row["chain"][0]["host_matched"] is False
    assert controls_cli.you_get(row) == ("XSS on widgets.example.net, maybe ATO (Medium, est.; reach unknown):"
                                         " visits a page. Host not recorded: Session action on the main site")
    store.write(url="https://widgets.example.net/b", surface="xss", title="Widget token read",
                body="Capability: y.\n", tags=["gadget"], needs="xss@widgets.example.net", gives="token-theft")
    board = controls.board()
    # Only an open control gives the XSS, so nothing is unlocked yet: the control row carries the chain.
    assert not any(row["state"] == "unlocked" for row in board["rows"])
    row = next(row for row in board["rows"] if row["id"] == "widget-sanitizer")
    assert [hint["host_matched"] for hint in row["chain"]] == [True, False]  # the host-matched chain ranks first
    assert controls_cli.you_get(row).startswith("Token theft (Medium, est.; reach unknown): visits a page."
                                                " Via: Widget token read")


def test_the_chain_shows_once_and_short(controls: ControlStore, store: MapStore, root: Path):
    obs = _observation(store)
    long_title = "Disabling the second factor needs no re-authentication on the settings page at all"
    path = store.write(url="https://app.example.com/settings", surface="xss", title=long_title,
                       body="Capability: x.\n", tags=["gadget"], needs="xss@app.example.com", gives="ato")
    _card(controls, obs, "Comment sanitizer", origin="custom", gives="xss@app.example.com", severity="high",
          victim_action="views the page")
    text = controls_cli.you_get(controls.board()["rows"][0])
    assert text == ("ATO (High, est.; reach unknown): views the page. Via: Disabling the second factor needs no"
                    " re-authentication on…")
    from agents import map_store as map_store_cli
    assert map_store_cli.main(["chain", "--program", "testprog", "--root", str(root), "--path",
                               path.relative_to(store.maps_root).as_posix(), "--headline",
                               "2FA off without re-auth", "--reason", "short board name"]) == 0
    assert controls_cli.you_get(controls.board()["rows"][0]).endswith("Via: 2FA off without re-auth")


def test_a_challenge_is_never_a_target_or_a_pick(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "Edge check", layer="edge-waf", origin="vendor", library="Example CDN",
          description="Example CDN managed challenge on app pages", gives="none", gives_reason="ours to clear",
          mechanisms=["challenge"])
    _card(controls, obs, "Strip filter", origin="custom", mechanisms=["strip"], gives="xss", severity="low")
    # an older card that only describes a CAPTCHA is treated the same way
    _card(controls, obs, "Old card", origin="vendor", gives="xss", severity="critical")
    path = store.maps_root / "_behaviors" / "old-card" / "control.json"
    old = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**old, "description": "hCaptcha on the signup form"}), encoding="utf-8")
    board = controls.board()
    assert [row["id"] for row in board["rows"]] == ["strip-filter", "old-card", "edge-check"]
    assert [controls_cli.bypass_cell(row) for row in board["rows"][1:]] == ["Not a target (captcha-policy)"] * 2
    assert board["suggested"]["id"] == "strip-filter"
    assert "not a target (captcha-policy)" in controls_cli.ControlStore(store).render(
        controls.detail("edge-check"))
    assert [row["id"] for row in controls.queue()] == ["strip-filter"]  # queue leaves challenges out too
    assert controls_cli.suggested_line(None).endswith("buys nothing or is not a target.")


def test_challenge_text_reads_the_description_only_and_never_refuses(controls: ControlStore, store: MapStore,
                                                                     root: Path, capsys: pytest.CaptureFixture[str]):
    obs = _observation(store)
    for name, fields in (
        ("Robot check on avatar URL", {"description": "hand-written avatar URL validator"}),
        ("Contact sanitizer", {"description": "hand-written sanitizer on the CAPTCHA-protected contact form"}),
        ("Payload rule", {"layer": "edge-waf", "origin": "vendor", "description": "Example CDN rule on script tags",
                          "stops": "<script in q; its action is a managed challenge"}),
    ):
        _card(controls, obs, name, **fields)
    assert not any(row["not_target"] for row in controls.board()["rows"])
    assert controls_cli.main(["record", "--program", "testprog", "--root", str(root), "--name", "Signup gate",
                              "--observation", obs, "--layer", "edge-waf", "--consumer", "signup", "--payoff", "none",
                              "--description", "hCaptcha on the signup form"]) == 0
    assert "reads like a CAPTCHA or bot challenge" in capsys.readouterr().err
    assert next(row for row in controls.board()["rows"] if row["id"] == "signup-gate")["not_target"]


def test_the_board_cuts_long_notes_but_show_keeps_them(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    note = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen"
    _card(controls, obs, "Noted", origin="custom", difficulty="hard", difficulty_note=note)
    row = controls.board()["rows"][0]
    assert controls_cli.bypass_cell(row, note_words=12).endswith("; one two three four five six seven eight nine ten"
                                                                 " eleven twelve…")
    assert note in controls_cli.bypass_cell(row)


def test_naming_rule_accepts_features_and_other_scripts(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    for index, fine in enumerate(("coupon validator on checkout", "role check on the admin API", "MFA check",
                                  "Prüfung der Rückruf-URL")):
        _card(controls, obs, f"Fine {index}", description=fine)
    for vague in ("e.g. filter", "regex v2", "Stored XSS filter", "IDOR check", "path traversal filter",
                  "filter_v2", "3.x"):
        with pytest.raises(ValueError, match="names a kind of control"):
            _card(controls, obs, "Vague", description=vague)


def test_a_note_answers_only_the_rule_it_overrode(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "Noted", origin="custom", difficulty="hard", approach="seams",
          difficulty_note="three normalizers in a row")
    with pytest.raises(ValueError, match="pass --difficulty-note"):
        controls.record(name="Noted", observation_paths=[], anchors=None, fields={"origin": "library"},
                        mechanisms=None, summary=None, reason="it is a library", agent="t", run_id=None)
    controls.record(name="Noted", observation_paths=[], anchors=None,
                    fields={"origin": "library", "difficulty_note": "pinned to an old release"},
                    mechanisms=None, summary=None, reason="it is a library", agent="t", run_id=None)
    assert controls.detail("noted")["overrides_rule"] == "maintained library"


def test_host_filter_ignores_port_and_query(controls: ControlStore, store: MapStore):
    _card(controls, _observation(store), "Hosted")
    for host in ("widgets.example.com:443", "widgets.example.com?x=1", "https://widgets.example.com/v1/"):
        assert [row["id"] for row in controls.board(host=host)["rows"]] == ["hosted"]


# -- quick logging: add, bypass kinds, unsure, chains --------------------------------------------------

HELP = "https://help.example.com/en/search"


def _add(controls: ControlStore, **overrides) -> dict:
    kwargs = {"url": HELP, "stops": "script tags and on* handlers in the answer html", "bypass": "chain",
              "name": "help answer sanitizer", "agent": "tester", "run_id": "run-q"}
    kwargs.update(overrides)
    return controls.add(**kwargs)


def test_add_files_a_stub_from_url_stops_and_bypass_alone(controls: ControlStore, store: MapStore):
    result = _add(controls, next_hop="a page script that acts on data-* attributes")
    assert result["filed"] and result["id"] == "help-answer-sanitizer"
    card = controls.require("help-answer-sanitizer")
    assert (card["layer"], card["consumer"], card["payoff"]) == ("unknown", "unknown", "unknown")
    assert (card["bypass"], card["next_hop"]) == ("chain", "a page script that acts on data-* attributes")
    assert card["stops"] == "script tags and on* handlers in the answer html"
    [path] = card["observation_paths"]
    entry = next(item for item in store.query() if str(item.get("path")) == path)
    assert entry["url"] == HELP and "control-log" in entry["tags"]
    assert "getting past it: chain; next hop: a page script" in controls.render(card)


def test_add_joins_the_existing_card_and_only_fills_what_is_empty(controls: ControlStore):
    _add(controls, bypass="unknown")
    again = _add(controls, stops="answer html sanitizer strips handlers", next_hop="a data-* gadget")
    assert not again["filed"] and again["reasons"] == ["same name"]
    assert again["filled"] == ["bypass", "next_hop"]
    card = controls.require("help-answer-sanitizer")
    assert (card["bypass"], card["next_hop"]) == ("chain", "a data-* gadget")
    third = _add(controls, bypass="immediate")
    assert third["kept"] == {"bypass": "chain"} and controls.require("help-answer-sanitizer")["bypass"] == "chain"
    assert len(list(controls._cards(include_closed=True))) == 1


def test_joining_from_another_host_or_run_puts_the_card_on_that_board(controls: ControlStore, store: MapStore):
    _add(controls, run_id="run-1")
    other = _add(controls, url="https://shop.example.com/search", stops="onerror in the answer html", run_id="run-2")
    assert not other["filed"] and other["kept"] == {}
    for filters in ({"run_ids": ["run-2"]}, {"host": "shop.example.com"}, {"run_ids": ["run-1"]}):
        assert [row["id"] for row in controls.board(**filters)["rows"]] == ["help-answer-sanitizer"]
    evidence = controls.require("help-answer-sanitizer")["observation_paths"]
    assert len(evidence) == 2 and "onerror in the answer html" in (store.read_obs(evidence[1]) or "")
    # Every canary of a batch joins this way; one observation per run and URL is enough.
    again = _add(controls, url="https://shop.example.com/search", stops="onload in the answer html", run_id="run-2")
    assert controls.require("help-answer-sanitizer")["observation_paths"] == evidence
    assert "no new observation was written" in controls_cli.add_text(controls, again)


def test_add_joins_only_by_name_and_lists_lookalikes_on_the_same_host(controls: ControlStore):
    _add(controls, layer="sanitizer")
    lookalike = _add(controls, name="answer sanitizer on help", stops="strips script tags from answer html")
    assert lookalike["filed"], "shared words never join a card on their own"
    assert lookalike["similar"] == [{"id": "help-answer-sanitizer", "shared": ["answer", "script", "tags"]}]
    assert "maybe the same control as: help-answer-sanitizer (shared: answer, script, tags)" in (
        controls_cli.add_text(controls, lookalike))
    immediate = _add(controls, name="help csp host list", stops="scripts from hosts outside the list",
                     bypass="immediate")
    row = next(row for row in controls.board()["rows"] if row["id"] == immediate["id"])
    assert controls_cli.you_get(row).startswith("Immediate: unclassified")
    unrelated = _add(controls, name="search query length cap", stops="queries over 256 characters")
    assert unrelated["filed"] and unrelated["similar"] == []
    by_id = _add(controls, name="help-answer-sanitizer", stops="anything")
    assert not by_id["filed"] and by_id["id"] == "help-answer-sanitizer"


def test_add_needs_a_full_url_and_a_known_bypass_kind(controls: ControlStore):
    with pytest.raises(ValueError, match="full URL"):
        _add(controls, url="help.example.com/search")
    with pytest.raises(ValueError, match="invalid bypass"):
        _add(controls, bypass="maybe")
    with pytest.raises(ValueError, match="--stops"):
        _add(controls, stops="  ")


def test_unsure_cards_are_listed_apart_until_confirmed(controls: ControlStore):
    _add(controls, unsure=True, name="odd 406 on search", stops="406 when the query has a backtick")
    board = controls.board()
    assert board["rows"] == [] and [item["id"] for item in board["unsure"]] == ["odd-406-on-search"]
    text = controls_cli.board_markdown(board, program="testprog", filters={})
    assert "Unsure: is this a control?" in text and "`odd-406-on-search`" in text
    with pytest.raises(ValueError, match="needs --reason"):
        controls.record(name="odd 406 on search", observation_paths=[], anchors=None, fields={"unsure": False},
                        mechanisms=None, summary=None, reason=None, agent="t", run_id=None)
    controls.record(name="odd 406 on search", observation_paths=[], anchors=None, fields={"unsure": False},
                    mechanisms=None, summary=None, reason="payload-dependent: a backtick flips it", agent="t",
                    run_id=None)
    board = controls.board()
    assert [row["id"] for row in board["rows"]] == ["odd-406-on-search"] and board["unsure"] == []


def _hop(controls: ControlStore, name: str, **fields) -> None:
    controls.add(url=HELP, stops=f"{name} stops it", bypass=fields.pop("bypass", "chain"), name=name, agent="t",
                 **fields)


def test_cards_link_into_a_multi_hop_chain_the_board_walks_in_order(controls: ControlStore):
    _hop(controls, "csp wildcard host", bypass="immediate")
    _hop(controls, "data attribute gadget", next_control="csp-wildcard-host")
    _hop(controls, "markdown input filter", next_control="data-attribute-gadget")
    [chain] = controls.chains()
    assert [hop["id"] for hop in chain["hops"]] == ["markdown-input-filter", "data-attribute-gadget",
                                                    "csp-wildcard-host"]
    assert (chain["past"], chain["next"]) == (0, "markdown-input-filter")
    controls.record(name="markdown input filter", observation_paths=[], anchors=None, fields={"status": "bypassed"},
                    mechanisms=None, summary=None, reason="escaped < passed", agent="t", run_id=None)
    [chain] = controls.chains()
    assert (chain["past"], chain["next"]) == (1, "data-attribute-gadget")
    assert "next hop is card data-attribute-gadget" in controls.chain_note("markdown-input-filter")
    text = controls_cli.board_markdown(controls.board(), program="testprog", filters={})
    assert "### Multi-tier (multiple edges missing)" in text
    assert "1 of 3 hops closed; 2 remaining edge(s)." in text
    assert "Work next: `data-attribute-gadget`." in text
    gadget = next(row for row in controls.board()["rows"] if row["id"] == "data-attribute-gadget")
    assert "chain: then card csp-wildcard-host" in gadget["needs"]


def _bypass(controls: ControlStore, name: str, reason: str = "bypassed in test") -> None:
    controls.record(name=name, observation_paths=[], anchors=None, fields={"status": "bypassed"},
                    mechanisms=None, summary=None, reason=reason, agent="t", run_id=None)


def test_board_tiers_split_single_and_multi_and_count_only_remaining_edges(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "One left", gives="xss", severity="high")
    _card(controls, obs, "CSP hop", gives="xss", severity="high", next_control="one-left")
    _bypass(controls, "CSP hop")
    _card(controls, obs, "Standalone control", gives="xss", severity="high")
    _card(controls, obs, "Closed tail", gives="xss", severity="high", next_hop="an unfiled page gadget")
    _bypass(controls, "Closed tail")
    _card(controls, obs, "Open tail", gives="xss", severity="high", next_hop="a page script that acts on data-*")
    _card(controls, obs, "Multi last", gives="xss", severity="high")
    _card(controls, obs, "Multi mid", gives="xss", severity="high", next_control="multi-last")
    _card(controls, obs, "Multi head", gives="xss", severity="high", next_control="multi-mid")

    board = controls.board()
    single = {entry["id"]: entry for entry in board["tiers"]["single"]}
    multi = {entry["id"]: entry for entry in board["tiers"]["multi"]}
    assert set(single) == {"csp-hop", "standalone-control", "closed-tail"}
    assert set(multi) == {"open-tail", "multi-head"}
    assert single["csp-hop"]["kind"] == "chain"
    assert single["csp-hop"]["remaining_edges"] == 1
    assert single["csp-hop"]["total_hops"] == 2
    assert single["csp-hop"]["closed_hops"] == 1
    assert single["csp-hop"]["missing"] == ["bypass one-left"]
    assert [hop["status"] for hop in single["csp-hop"]["hops"]] == ["bypassed", "open"]
    assert single["closed-tail"]["remaining_edges"] == 1
    assert single["closed-tail"]["missing"] == ["next hop: an unfiled page gadget"]
    assert single["standalone-control"]["remaining_edges"] == 1
    assert single["standalone-control"]["next"] == next(
        row for row in board["rows"] if row["id"] == "standalone-control")["next"]
    assert multi["open-tail"]["remaining_edges"] == 2
    assert multi["open-tail"]["missing"] == ["bypass open-tail", "next hop: a page script that acts on data-*"]
    assert multi["multi-head"]["remaining_edges"] == 3
    assert multi["multi-head"]["total_hops"] == 3
    assert multi["multi-head"]["hops"][0]["id"] == "multi-head"
    assert "one-left" not in single and "one-left" not in multi
    assert "multi-mid" not in multi and "multi-last" not in multi
    assert board["suggested"]["id"] == "one-left"  # first remaining hop, never the bypassed chain head


def test_a_first_hop_that_buys_nothing_alone_keeps_its_chain(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "Inner sanitizer", gives="xss", severity="high")
    _card(controls, obs, "Outer filter", gives="xss", severity="high", behind="sanitized", next_control="inner-sanitizer")
    _card(controls, obs, "Lone filter", gives="xss", severity="high", behind="sanitized")
    _card(controls, obs, "Inner encoder", gives="xss", severity="high", behind="encoded")
    _card(controls, obs, "Outer rule", gives="xss", severity="high", behind="sanitized", next_control="inner-encoder")
    tiers = controls.board()["tiers"]
    assert tiers["single"] == [], "a second hop is never one edge away while the first still stands"
    assert [(entry["id"], entry["remaining_edges"]) for entry in tiers["multi"]] == [("outer-filter", 2)]


def test_board_tiers_rank_multi_by_payoff_then_remaining_edges_and_keep_all_entries(controls: ControlStore,
                                                                                    store: MapStore):
    obs = _observation(store)
    # Two multi chains at the same severity: two remaining edges must sort before three.
    _card(controls, obs, "Three last", gives="xss", severity="high")
    _card(controls, obs, "Three mid", gives="xss", severity="high", next_control="three-last")
    _card(controls, obs, "Three head", gives="xss", severity="high", next_control="three-mid")
    _card(controls, obs, "Two last", gives="xss", severity="high")
    _card(controls, obs, "Two head", gives="xss", severity="high", next_control="two-last")
    _card(controls, obs, "Critical multi last", gives="xss", severity="critical")
    _card(controls, obs, "Critical multi head", gives="xss", severity="critical", next_control="critical-multi-last")
    [multi] = controls.board()["tiers"]["multi"][:1]
    assert multi["id"] == "critical-multi-head"
    ids = [entry["id"] for entry in controls.board()["tiers"]["multi"]]
    assert set(ids) == {"critical-multi-head", "two-head", "three-head"}
    assert ids.index("two-head") < ids.index("three-head")

    text = controls_cli.board_markdown(controls.board(), program="testprog", filters={})
    assert "### Single-tier (one edge missing)" in text
    assert "### Multi-tier (multiple edges missing)" in text
    assert "Tiers count remaining edges, not total hops" in text


def test_board_tiers_include_unfed_sinks_by_missing_input_count(controls: ControlStore, store: MapStore):
    store.write(url="https://app.example.com/settings/email", surface="xss", title="Email change without re-auth",
                body="Capability: script in the app origin changes the account email.\n", tags=["gadget"],
                needs="xss@app.example.com", gives="internal-read")
    store.write(url="https://app.example.com/api/export", surface="xss", title="Export by object ID",
                body="Capability: the export reads any object whose ID is known.\n", tags=["gadget"],
                needs="xss@app.example.com + known-id", gives="cross-account-read")
    board = controls.board()
    sinks = {entry["id"]: entry for entry in board["tiers"]["single"] + board["tiers"]["multi"]
             if entry["kind"] == "sink"}
    assert len(sinks) == 2
    single_ids = {entry["id"] for entry in board["tiers"]["single"] if entry["kind"] == "sink"}
    multi_ids = {entry["id"] for entry in board["tiers"]["multi"] if entry["kind"] == "sink"}
    assert len(single_ids) == 1 and len(multi_ids) == 1
    assert next(entry for entry in sinks.values() if entry["id"] in multi_ids)["remaining_edges"] == 2
    assert all(not item.startswith("alternative input:") for entry in sinks.values() for item in entry["missing"])


def test_board_tiers_keep_matching_chain_under_run_filter(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    _card(controls, obs, "Filtered tail", gives="xss", severity="high", run_id="r1")
    _card(controls, obs, "Filtered head", gives="xss", severity="high", next_control="filtered-tail",
          run_id="r2")
    board = controls.board(run_ids=["r1"])
    assert [row["id"] for row in board["rows"]] == ["filtered-tail"]
    multi = {entry["id"]: entry for entry in board["tiers"]["multi"]}
    assert "filtered-head" in multi
    assert multi["filtered-head"]["remaining_edges"] == 2
    assert all(entry["id"] != "filtered-tail" for entry in board["tiers"]["single"])


def test_board_tiers_do_not_duplicate_truncated_chain_tail(controls: ControlStore):
    names = [f"hop {index:02d}" for index in range(1, 14)]
    ids = ["hop-%02d" % index for index in range(1, 14)]
    _hop(controls, names[-1], bypass="immediate")
    for name, nxt in reversed(list(zip(names[:-1], ids[1:]))):
        _hop(controls, name, next_control=nxt)
    board = controls.board()
    tier_ids = {entry["id"] for entry in board["tiers"]["single"] + board["tiers"]["multi"]}
    assert "hop-01" in tier_ids
    assert "hop-13" not in tier_ids
    chain = next(entry for entry in board["tiers"]["multi"] if entry["id"] == "hop-01")
    assert chain["truncated"] is True
    assert chain["remaining_edges"] >= 13


def test_next_control_must_exist_and_must_not_loop(controls: ControlStore):
    _hop(controls, "first hop")
    with pytest.raises(ValueError, match="names no control card"):
        _hop(controls, "second hop", next_control="nowhere")
    _hop(controls, "second hop", next_control="first-hop")
    with pytest.raises(ValueError, match="loop back"):
        controls.record(name="first hop", observation_paths=[], anchors=None, fields={"next_control": "second-hop"},
                        mechanisms=None, summary=None, reason=None, agent="t", run_id=None)


def test_a_bypassed_chain_card_with_only_a_description_says_what_to_log_next(controls: ControlStore):
    _add(controls, next_hop="a page script that acts on data-* attributes")
    assert controls.chain_note("help-answer-sanitizer") == ""
    controls.record(name="help answer sanitizer", observation_paths=[], anchors=None, fields={"status": "bypassed"},
                    mechanisms=None, summary=None, reason="data-* survives", agent="t", run_id=None)
    note = controls.chain_note("help-answer-sanitizer")
    assert note.startswith("chain continues: next hop needs a page script") and "--next-control" in note


def test_cli_add_prints_the_card_and_the_attempt_fields_to_use(root: Path, capsys):
    args = ["--program", "testprog", "--root", str(root)]
    assert controls_cli.main(["add", *args, "--url", HELP, "--stops", "script tags in answers", "--bypass", "chain",
                              "--name", "help answer sanitizer", "--run-id", "r1", "--model-id", "m1"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("filed help-answer-sanitizer") and '"control_id": "help-answer-sanitizer"' in out
    assert "chain: say what the next hop needs" in out
    assert controls_cli.main(["add", *args, "--url", HELP, "--stops", "script tags in answers",
                              "--name", "help answer sanitizer"]) == 0
    assert capsys.readouterr().out.startswith("matched help-answer-sanitizer (same name)")
    assert controls_cli.main(["observe", *args, "--id", "help-answer-sanitizer", "--input", "raw <",
                              "--outcome", "stripped", "--model-id", "m1"]) == 0
    assert controls_cli.main(["family", *args, "--id", "help-answer-sanitizer", "--name", "data attributes",
                              "--state", "open", "--next", "send data-* on a button", "--model-id", "m1"]) == 0
    assert controls_cli.main(["record", *args, "--name", "help answer sanitizer", "--status", "bypassed",
                              "--reason", "data-* survives"]) == 0
    assert "next: chain continues" in capsys.readouterr().out


# -- review fixes ----------------------------------------------------------------------------------------

def test_add_keeps_query_tokens_and_secrets_out_of_cards(controls: ControlStore, store: MapStore):
    result = _add(controls, url="https://help.example.com/en/search?q=x&access_token=sekrit123#frag",
                  stops="blocked with Authorization: Bearer sekrit456")
    card = controls.require(result["id"])
    dumped = json.dumps(card) + "".join(path.read_text() for path in store.maps_root.rglob("*") if path.is_file()
                                        and path.suffix in (".md", ".json", ".jsonl"))
    assert "sekrit123" not in dumped and "sekrit456" not in dumped and "frag" not in dumped
    [path] = card["observation_paths"]
    assert next(item for item in store.query() if str(item.get("path")) == path)["url"] == HELP


def test_add_refuses_a_bad_gives_before_writing_anything(controls: ControlStore, store: MapStore):
    before = {str(item.get("path")) for item in store.query(include_archived=True)}
    with pytest.raises(ValueError, match="gives-reason"):
        _add(controls, gives="none")
    with pytest.raises(ValueError):
        _add(controls, gives="not-a-chain-word")
    assert {str(item.get("path")) for item in store.query(include_archived=True)} == before


def test_record_fills_a_stubs_unknown_fields_without_a_reason(controls: ControlStore):
    _add(controls, bypass="unknown")
    controls.record(name="help answer sanitizer", observation_paths=[], anchors=None,
                    fields={"layer": "sanitizer", "consumer": "Interweave Markup", "payoff": "stored XSS",
                            "bypass": "chain", "gives": "xss@help.example.com"},
                    mechanisms=None, summary=None, reason=None, agent="t", run_id=None)
    card = controls.require("help-answer-sanitizer")
    assert (card["layer"], card["bypass"], card["gives"]) == ("sanitizer", "chain", ["xss@help.example.com"])
    with pytest.raises(ValueError, match="needs --reason"):
        controls.record(name="help answer sanitizer", observation_paths=[], anchors=None, fields={"layer": "csp"},
                        mechanisms=None, summary=None, reason=None, agent="t", run_id=None)


def test_unsure_cards_stay_out_of_the_queue(controls: ControlStore):
    _add(controls, unsure=True, name="odd 406", stops="406 on a backtick")
    _add(controls)
    assert [row["id"] for row in controls.queue()] == ["help-answer-sanitizer"]


def test_joining_a_retired_card_says_so(controls: ControlStore):
    _add(controls, unsure=True)
    controls.record(name="help answer sanitizer", observation_paths=[], anchors=None, fields={"status": "retired"},
                    mechanisms=None, summary=None, reason="not a control: a 503", agent="t", run_id=None)
    again = _add(controls)
    assert again["status"] == "retired"
    text = controls_cli.add_text(controls, again)
    assert "this card is retired" in text and "unsure: listed apart" not in text


def test_two_agents_adding_the_same_new_control_at_once_share_one_card(controls: ControlStore, store: MapStore):
    results, errors = [], []

    def log(stops: str) -> None:
        try:
            results.append(_add(controls, stops=stops))
        except Exception as exc:  # pragma: no cover - the assertion below reports it
            errors.append(exc)

    threads = [threading.Thread(target=log, args=(f"script tags variant {n}",)) for n in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors and sorted(result["filed"] for result in results) == [False, True]
    card = controls.require("help-answer-sanitizer")
    live = {str(item.get("path")) for item in store.query()}
    assert card["observation_paths"] and set(card["observation_paths"]) <= live


def test_a_board_with_only_unsure_cards_says_so(controls: ControlStore):
    _add(controls, unsure=True)
    text = controls_cli.board_markdown(controls.board(), program="testprog", filters={})
    assert text.startswith("No ranked control cards for testprog: 1 unsure, listed below.")


def test_control_url_keeps_the_place_and_hash_routes_only():
    assert controls_cli.control_url("https://u:p@a.example.com/s?q=1&token=x#frag") == "https://a.example.com/s"
    assert controls_cli.control_url("https://a.example.com/#/settings?tab=2") == "https://a.example.com/#/settings"
    assert controls_cli.control_url("https://a.example.com") == "https://a.example.com/"


def test_match_finds_a_stub_by_its_place_when_given_a_full_url(controls: ControlStore):
    _add(controls, url="https://help.example.com/en/search?q=first")
    [found] = controls.match(url="https://help.example.com/en/search?q=other&lang=en")
    assert found["id"] == "help-answer-sanitizer" and "same URL" in found["reasons"]


RAW_CSP = (
    "default-src 'self';\r\n"
    "script-src 'nonce-AbC123+/=' 'strict-dynamic';\n"
    "object-src 'none'; ``` <img src=x> `tick`\n"
)


def test_raw_control_is_stored_verbatim_and_rendered_in_a_safe_fence(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    path = controls.record(
        name="Document CSP", observation_paths=[obs], anchors=None,
        fields={"layer": "csp", "consumer": "document", "payoff": "script execution",
                "raw_control": RAW_CSP},
        mechanisms=None, summary=None, reason=None, agent="t", run_id=None,
    )
    card = controls.require("document-csp")
    assert card["raw_control"] == RAW_CSP
    stored = json.loads((path.parent / "control.json").read_text(encoding="utf-8"))
    assert stored["raw_control"] == RAW_CSP
    assert controls.detail("document-csp")["raw_control"] == RAW_CSP
    entry = store.query_behaviors(kind="control")[0]
    assert entry["kinds"] == ["control", "csp"]
    assert entry["tags"] == ["control", "csp"]
    text = path.read_bytes().decode("utf-8")
    assert "Raw control:" in text
    assert "````\n" in text and RAW_CSP in text
    assert "````\n```" not in text  # the inner triple backticks stay inside the longer fence


def test_legacy_cards_without_raw_control_are_unchanged(controls: ControlStore, store: MapStore):
    path = _callback_control(controls, store)
    card = controls.require("widgets-callback-validator")
    assert "raw_control" not in card
    text = path.read_text(encoding="utf-8")
    assert "Raw control:" not in text
    assert "raw_control" not in text


def test_updating_raw_control_needs_a_reason_and_revision_is_kept_exact(controls: ControlStore, store: MapStore):
    obs = _observation(store)
    controls.record(
        name="Document CSP", observation_paths=[obs], anchors=None,
        fields={"layer": "csp", "consumer": "document", "payoff": "script execution",
                "raw_control": RAW_CSP},
        mechanisms=None, summary=None, reason=None, agent="t", run_id=None,
    )
    changed = "script-src 'self'; frame-ancestors 'none'"
    with pytest.raises(ValueError, match="needs --reason"):
        controls.record(name="Document CSP", observation_paths=[], anchors=None,
                        fields={"raw_control": changed}, mechanisms=None, summary=None, reason=None,
                        agent="t", run_id=None)
    path = controls.record(name="Document CSP", observation_paths=[], anchors=None,
                           fields={"raw_control": changed}, mechanisms=None, summary=None,
                           reason="policy rotated after deploy", agent="t2", run_id="run-2")
    card = controls.require("document-csp")
    assert card["raw_control"] == changed
    detail = controls.detail("document-csp")
    revision = next(row for row in detail["revisions"] if row["field"] == "raw_control")
    assert (revision["old"], revision["new"]) == (RAW_CSP, changed)
    rows = [json.loads(line) for line in
            (path.parent / "control_rows.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    raw_row = next(row for row in rows if row.get("type") == "revision" and row.get("field") == "raw_control")
    assert (raw_row["old"], raw_row["new"]) == (RAW_CSP, changed)
    text = path.read_bytes().decode("utf-8")
    assert changed in text and RAW_CSP not in text
    assert "raw_control: changed (raw values kept in control_rows.jsonl)" in text


def test_add_fills_raw_control_only_when_absent_and_reports_differences(controls: ControlStore):
    first = _add(controls, raw_control=RAW_CSP)
    assert first["filed"] and controls.require("help-answer-sanitizer")["raw_control"] == RAW_CSP
    again = _add(controls, raw_control="script-src 'none'")
    assert not again["filed"] and again["kept"] == {"raw_control": RAW_CSP}
    assert controls.require("help-answer-sanitizer")["raw_control"] == RAW_CSP
    _add(controls, name="Other control", stops="other blocked input", bypass="immediate")
    filled = _add(controls, name="Other control", stops="other blocked input", bypass="immediate",
                  raw_control="X-Custom: exact; value")
    assert "raw_control" in filled["filled"]
    assert controls.require("other-control")["raw_control"] == "X-Custom: exact; value"
    with pytest.raises(ValueError, match="must not be empty"):
        _add(controls, name="Empty raw", raw_control="  \n")


def test_cli_raw_control_and_file_are_exact(root: Path, store: MapStore, tmp_path: Path,
                                            capsys: pytest.CaptureFixture[str]):
    obs = _observation(store)
    base = ["--program", "testprog", "--root", str(root)]
    assert controls_cli.main([
        "record", *base, "--name", "Inline CSP", "--observation", obs, "--layer", "csp",
        "--consumer", "document", "--payoff", "script execution", "--raw-control", RAW_CSP,
    ]) == 0
    card_path = store.maps_root / "_behaviors" / "inline-csp" / "control.json"
    assert json.loads(card_path.read_text(encoding="utf-8"))["raw_control"] == RAW_CSP
    capsys.readouterr()
    raw_file = tmp_path / "raw-control.txt"
    file_text = "script-src 'self';\r\nreport-uri https://reports.example.test/csp\n"
    raw_file.write_bytes(file_text.encode("utf-8"))
    assert controls_cli.main([
        "add", *base, "--url", HELP, "--stops", "blocked script tags", "--name", "File CSP",
        "--raw-control-file", str(raw_file),
    ]) == 0
    add_card = store.maps_root / "_behaviors" / "file-csp" / "control.json"
    assert json.loads(add_card.read_text(encoding="utf-8"))["raw_control"] == file_text
    capsys.readouterr()
    empty = tmp_path / "empty.txt"
    empty.write_text("", encoding="utf-8")
    assert controls_cli.main([
        "add", *base, "--url", HELP, "--stops", "blocked script tags", "--name", "Empty file",
        "--raw-control-file", str(empty),
    ]) == 2
    assert "must not be empty" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        controls_cli.main([
            "add", *base, "--url", HELP, "--stops", "blocked script tags", "--name", "Both",
            "--raw-control", "a", "--raw-control-file", str(raw_file),
        ])
    assert exc.value.code == 2


def test_a_mistyped_program_gets_no_tree_from_any_control_command(tmp_path, capsys):
    base = ["--program", "typoprog", "--root", str(tmp_path)]
    for command in (["record", *base, "--name", "x", "--observation", "o"],
                    ["observe", *base, "--id", "x", "--input", "i", "--outcome", "stripped"],
                    ["family", *base, "--id", "x", "--name", "n", "--state", "open", "--next", "t"],
                    ["add", *base, "--url", "not a url", "--stops", "tags"]):
        assert controls_cli.main(command) == 2, command
    assert list(tmp_path.iterdir()) == []
    assert controls_cli.main(["add", *base, "--url", "https://a.example.test/bio", "--stops", "script tags"]) == 0


def test_a_damaged_card_is_named(tmp_path, capsys):
    base = ["--program", "p", "--root", str(tmp_path)]
    assert controls_cli.main(["add", *base, "--url", "https://a.example.test/bio", "--stops", "script tags",
                              "--name", "bio filter"]) == 0
    card = next(tmp_path.rglob("control.json"))
    card.write_text("{", encoding="utf-8")
    capsys.readouterr()
    assert controls_cli.main(["board", *base]) == 2
    assert f"{card} isn't valid JSON" in capsys.readouterr().err


def test_show_points_past_superseded_evidence(tmp_path, capsys):
    store = MapStore("p", root=str(tmp_path))

    def write(body):
        return store.write(url="https://a.example.test/bio", surface="xss", title="Bio filter",
                           body=body).relative_to(store.maps_root).as_posix()

    old = write("one")
    base = ["--program", "p", "--root", str(tmp_path)]
    assert controls_cli.main(["record", *base, "--name", "bio filter", "--observation", old, "--layer", "sanitizer",
                              "--consumer", "unknown", "--payoff", "unknown"]) == 0
    current = write("two")
    capsys.readouterr()
    assert controls_cli.main(["show", *base, "bio-filter"]) == 0
    assert f"- {old} | superseded; read {current}" in capsys.readouterr().out
