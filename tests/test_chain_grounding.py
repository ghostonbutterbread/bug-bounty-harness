"""A chain counts only when it starts from something we really have (agents/gadget_chain.py)."""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from agents.chain_suppliers import finding_suppliers, findings_without_host
from agents.controls import ControlStore
from agents.gadget_chain import (
    ChainResults, chain_states, missing_hosts, opened_by, resolve_chains, suppliers_for, unclear_needs,
    unlocked_chains, write_chain_summary,
)
from agents import map_store
from agents.map_store import MapStore

ROOT = Path(__file__).resolve().parents[1]
WWW = "www.example.test"


def _g(path: str, needs: list[list[str]], gives: list[str], **extra) -> dict:
    return {"path": path, "title": path, "surface": "xss", "tags": ["gadget"], "status": "active",
            "url": f"https://{WWW}/", "timestamp": "2026-12-20T00:00:00Z", "needs": needs, "gives": gives, **extra}


SOURCE = _g("source", [["own-account"]], [f"html-injection@{WWW}"])
CONVERTER = _g("converter", [[f"html-injection@{WWW}"]], [f"xss@{WWW}"])
SINK = _g("sink", [[f"xss@{WWW}"]], ["ato"])


def _paths(rows: list[dict]) -> list[str]:
    return [row["path"] for row in rows]


# --- fix 1: a supplier has to be something we have ---------------------------------------


def test_a_converter_nothing_feeds_is_not_a_supplier() -> None:
    entries = [CONVERTER, SINK]
    assert unlocked_chains(entries) == []
    row = next(row for row in chain_states(entries) if row["path"] == "sink")
    assert row["state"] == "waiting"
    assert _paths(row["converters"]) == ["converter"]  # still named, as something that would supply it


def test_a_fed_converter_supplies_and_the_whole_path_is_shown() -> None:
    rows = {row["path"]: row for row in unlocked_chains([SINK, CONVERTER, SOURCE])}
    assert set(rows) == {"converter", "sink"}
    assert _paths(rows["sink"]["steps"]) == ["source", "converter"]
    assert rows["sink"]["depth"] == 2 and rows["sink"]["host_confirmed"] is True
    assert rows["sink"]["suppliers"][0]["needs"] == [[f"html-injection@{WWW}"]]


def test_two_gadgets_that_only_feed_each_other_unlock_nothing() -> None:
    a = _g("a", [["victim-session"]], ["token-theft"])
    b = _g("b", [["token-theft"]], ["victim-session"])
    assert resolve_chains([a, b]) == {} and unlocked_chains([a, b]) == []


def test_a_chain_that_only_gives_back_what_it_started_with_is_not_shown() -> None:
    have_xss = _g("have-xss", [["one-click"]], [f"xss@{WWW}"])
    assert unlocked_chains([have_xss, CONVERTER]) == []
    # The same step down is a door once it also reaches something new.
    further = _g("further", [[f"html-injection@{WWW}"]], [f"xss@{WWW}", "ato"])
    rows = unlocked_chains([have_xss, CONVERTER, further])
    assert [(row["path"], row["gain"]) for row in rows] == [("further", ["ato"])]


def test_an_easier_way_into_a_gadget_that_stands_alone_the_hard_way_is_a_door() -> None:
    bridge = _g("bridge", [[f"xss@{WWW}"], ["device"]], ["ato"])
    have_xss = _g("have-xss", [["one-click"]], [f"xss@{WWW}"])
    session = _g("session", [["ato"]], ["data-leak"])
    assert _paths(unlocked_chains([bridge, session])) == ["session"]  # the device route is enough to supply
    assert _paths(unlocked_chains([bridge, have_xss])) == ["bridge"]
    door = write_chain_summary([bridge, have_xss], "have-xss")["opens"][0]
    assert (door["path"], door["new"]) == ("bridge", True)


def test_needing_a_capability_or_almost_nothing_does_not_stand_alone() -> None:
    mixed = _g("mixed", [[f"prototype-pollution@{WWW}"], ["anonymous"]], [f"xss@{WWW}"])
    assert unclear_needs({**mixed, "needs": [["xss"], ["role"], ["anonymous"]]})
    assert unclear_needs(mixed) and not unclear_needs(CONVERTER) and not unclear_needs(SOURCE)
    assert unlocked_chains([mixed, SINK]) == []
    pollution = _g("pollution", [["one-click"]], [f"prototype-pollution@{WWW}"])
    assert set(_paths(unlocked_chains([mixed, SINK, pollution]))) == {"mixed", "sink"}


def test_a_hostless_supplier_does_not_hide_a_door_to_another_host() -> None:
    guess = _g("guess", [["one-click"]], ["xss"])
    across = _g("across", [[f"xss@{WWW}"]], ["xss@admin.example.test"])
    assert _paths(unlocked_chains([guess, across])) == ["across"]
    for need in ("xss", "xss@*.example.test"):
        assert _paths(unlocked_chains([guess, {**across, "needs": [[need]]}])) == ["across"]
    both = {**across, "needs": [[f"xss@{WWW}"], ["html-injection@admin.example.test", "file-read"]]}
    assert _paths(unlocked_chains([guess, both])) == ["across"]
    assert unlocked_chains([guess, CONVERTER]) == []  # still just XSS on the same host


def test_a_host_matched_supplier_beats_a_hostless_one_whatever_their_paths() -> None:
    guess = _g("aaa-guess", [["anonymous"]], ["xss"])
    real = _g("zzz-real", [["one-click"]], [f"xss@{WWW}"])
    row = unlocked_chains([guess, real, SINK])[0]
    assert _paths(row["suppliers"]) == ["zzz-real"] and row["host_confirmed"] is True


def test_a_guess_early_in_the_chain_keeps_the_whole_chain_a_guess() -> None:
    hostless = _g("hostless", [["own-account"]], ["html-injection"])
    rows = {row["path"]: row for row in unlocked_chains([hostless, CONVERTER, SINK])}
    assert rows["converter"]["host_confirmed"] is False and rows["sink"]["host_confirmed"] is False
    card = missing_hosts(list(rows.values()))[0]
    assert (card["path"], card["terms"]) == ("hostless", {"gives": ["html-injection"]})
    assert sorted(card["chains"]) == ["converter", "sink"]


def test_one_card_missing_two_hosts_is_named_once() -> None:
    both = _g("both", [["one-click"]], ["xss", "file-write"])
    other = _g("other", [[f"file-write@{WWW}"]], ["rce"])
    cards = missing_hosts(unlocked_chains([both, SINK, other]))
    assert [(card["path"], len(card["chains"])) for card in cards] == [("both", 2)]
    assert sorted(cards[0]["terms"]["gives"]) == ["file-write", "xss"]


# --- fix 2: every door, best payoff first -------------------------------------------------


def test_a_write_lists_every_door_and_marks_the_new_ones() -> None:
    first = _g("first-xss", [["victim-action"]], [f"xss@{WWW}"])
    leak = _g("leak", [[f"xss@{WWW}"]], ["data-leak"])
    admin = _g("admin", [[f"xss@{WWW}", f"file-write@{WWW}"]], ["rce"])
    second = _g("second-xss", [["one-click"]], [f"xss@{WWW}", f"file-write@{WWW}"])
    summary = write_chain_summary([first, leak, SINK, admin, second], "second-xss")
    assert summary["ready"] is True
    assert [(row["path"], row["new"]) for row in summary["opens"]] == [
        ("admin", True), ("sink", False), ("leak", False)]  # rce, ato, data-leak
    assert _paths(summary["newly_unlocked"]) == ["admin"]


def test_doors_behind_doors_are_listed_and_an_unfed_converter_says_so() -> None:
    summary = write_chain_summary([SOURCE, CONVERTER, SINK], "source")
    assert [(row["path"], row["depth"]) for row in summary["opens"]] == [("sink", 2), ("converter", 1)]
    unfed = write_chain_summary([CONVERTER, SINK], "converter")
    assert unfed["ready"] is False and _paths(unfed["opens"]) == ["sink"]


def test_a_fed_converters_doors_never_claim_what_the_chain_already_had() -> None:
    token = _g("token", [[f"xss@{WWW}"]], ["token-theft"])
    back = _g("back", [["token-theft"]], [f"xss@{WWW}"])
    have_xss = _g("have-xss", [["one-click"]], [f"xss@{WWW}"])
    assert opened_by([have_xss, token, back], "token") == []


# --- fix 3: findings and bypassed controls -------------------------------------------------


def _ledger(tmp_path: Path, *findings: dict) -> Path:
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps({"findings": list(findings)}), encoding="utf-8")
    return path


def test_live_findings_supply_what_their_class_names(tmp_path: Path) -> None:
    base = {"class_name": "stored-xss", "status": "active", "url": f"https://{WWW}/p", "title": "Stored XSS"}
    path = _ledger(
        tmp_path, {**base, "fid": "D1", "review_tier": "CONFIRMED"}, {**base, "fid": "D2", "status": "archive"},
        {**base, "fid": "D3", "class_name": "ato"}, {**base, "fid": "D4", "url": "", "file": "main.js"},
        {**base, "fid": "D5", "submission": {"state": "dropped", "result": "informative"}},
        {**base, "fid": "D6", "submission": {"state": "dropped", "result": "duplicate"}},
        {**base, "fid": "D7", "url": "", "asset": WWW}, {**base, "fid": "D8", "review_tier": "DORMANT_REAL"},
        {**base, "fid": "D9", "submission": {"state": "submitted-closed", "outcome": "out-of-scope"}},
        {**base, "fid": "D10", "class_name": "xxe"},
    )
    rows = {row["path"]: row for row in finding_suppliers(path, [WWW])}
    assert set(rows) == {"finding:D1", "finding:D6", "finding:D7"}
    assert rows["finding:D1"]["gives"] == [f"xss@{WWW}"]
    assert unlocked_chains([rows["finding:D1"], SINK])[0]["suppliers"][0]["source"] == "finding"
    assert _paths(findings_without_host(path, [WWW])) == ["finding:D4"]  # named, not silently dropped
    assert finding_suppliers(tmp_path / "absent.json", [WWW]) == []
    path.write_text('{"findings": 3}', encoding="utf-8")
    assert finding_suppliers(path, [WWW]) == []


def _store(root: Path) -> MapStore:
    return MapStore("example", family="web_bounty", lane="web", root=root)


def _write(store: MapStore, title: str, needs: str, gives: str) -> str:
    path = store.write(url=f"https://{WWW}/{title.replace(' ', '-').lower()}", surface="xss", title=title,
                       body="Capability: x.\n", tags=["gadget"], needs=needs, gives=gives)
    return path.relative_to(store.maps_root).as_posix()


def _control(store: MapStore, name: str, **fields) -> None:
    obs = store.write(url=f"https://{WWW}/c", surface="xss", title=f"seen {name}", body="Observed.\n", agent="t")
    ControlStore(store).record(
        name=name, observation_paths=[obs.relative_to(store.maps_root).as_posix()], anchors=None,
        fields={"layer": "sanitizer", "consumer": "page", "payoff": "script execution", "vuln_class": "xss",
                "description": "Strips script", "stops": "script", "gives": f"xss@{WWW}", **fields},
        mechanisms=None, summary=None, reason="test", agent="t", run_id=None)


def test_only_a_control_bypassed_through_to_its_payoff_supplies(tmp_path: Path) -> None:
    store = _store(tmp_path)
    sink = _write(store, "Session action", f"xss@{WWW}", "ato")
    _control(store, "Still open", status="open")
    assert store.unlocked_chains() == []
    _control(store, "Half way", status="bypassed", bypass="chain", next_hop="needs a sibling origin",
             reach="reach-proven", reach_evidence="A-1")
    assert store.unlocked_chains() == []
    _control(store, "All the way", status="bypassed", bypass="immediate", reach="reach-proven", reach_evidence="A-2")
    rows = store.unlocked_chains()
    assert _paths(rows) == [sink] and _paths(rows[0]["suppliers"]) == ["control:all-the-way"]


# --- fix 4: proven and dead pairs ------------------------------------------------------------


def _verdict(result: str, supplier: dict | None, waiter: dict, had: dict | None = None) -> dict:
    return {"timestamp": "2026-12-21T00:00:00Z", "supplier": supplier["path"] if supplier else "any", "waiter": waiter["path"],
            "result": result, "reason": "markup is escaped there", "wake": "a raw sink",
            "waiter_needs": waiter["needs"], **({"supplier_gives": supplier["gives"]} if supplier else {"had": had or {}})}


def test_a_dead_pair_leaves_and_another_supplier_still_counts() -> None:
    other = _g("other-source", [["one-click"]], [f"html-injection@{WWW}"])
    results = ChainResults([_verdict("dead", SOURCE, CONVERTER)])
    assert unlocked_chains([SOURCE, CONVERTER, SINK], results=results) == []  # what stood behind it goes too
    rows = {row["path"]: row for row in unlocked_chains([SOURCE, other, CONVERTER], results=results)}
    assert _paths(rows["converter"]["suppliers"]) == ["other-source"]


def test_a_dead_pair_returns_with_its_old_reason_when_a_card_changes() -> None:
    results = ChainResults([_verdict("dead", SOURCE, CONVERTER)])
    changed = {**SOURCE, "gives": [f"html-injection@{WWW}", "csp-bypass"]}
    row = unlocked_chains([changed, CONVERTER], results=results)[0]
    assert row["ruled_out_before"]["reason"] == "markup is escaped there"
    assert results.closed([SOURCE, CONVERTER])[0]["result"] == "dead" and results.closed([changed, CONVERTER]) == []


def test_nothing_feeds_this_closes_only_what_we_had_then() -> None:
    results = ChainResults([_verdict("dead", None, SINK, had={"weak": [f"xss@{WWW}"]})])
    weak = _g("weak", [["victim-action"]], [f"xss@{WWW}"])
    assert unlocked_chains([weak, SINK], results=results) == []
    # The converter was already logged, but nothing fed it: once something does, we have a new way in.
    rows = {row["path"]: row for row in unlocked_chains([weak, SOURCE, CONVERTER, SINK], results=results)}
    assert _paths(rows["sink"]["suppliers"]) == ["converter"]
    assert rows["sink"]["ruled_out_before"]["wake"] == "a raw sink"


def test_the_newest_verdict_wins_between_a_pair_and_anything_we_had() -> None:
    blanket = _verdict("dead", None, SINK, had={"xss": [f"xss@{WWW}"]})
    xss = _g("xss", [["one-click"]], [f"xss@{WWW}"])
    pair = _verdict("open", xss, SINK)
    assert unlocked_chains([xss, SINK], results=ChainResults([pair, blanket])) == []
    assert _paths(unlocked_chains([xss, SINK], results=ChainResults([blanket, pair]))) == ["sink"]


def test_a_verdict_follows_a_card_that_is_written_again(tmp_path: Path) -> None:
    store = _store(tmp_path)
    supplier = _write(store, "Real XSS", "one-click", f"xss@{WWW}")
    waiter = _write(store, "Session action", f"xss@{WWW}", "ato")
    store.record_chain_result(waiter=waiter, supplier=supplier, result="dead", reason="no", wake="CSP drops")
    again = _write(store, "Session action", f"xss@{WWW}", "ato")
    assert again != waiter and store.unlocked_chains() == []
    changed = _write(store, "Session action", f"xss@{WWW} | csrf@{WWW}", "ato")
    row = store.unlocked_chains()[0]
    assert row["path"] == changed and row["ruled_out_before"]["reason"] == "no"


def test_a_newer_equal_supplier_does_not_bring_a_proven_chain_back() -> None:
    first = _g("first", [["victim-action"]], ["xss"])
    second = _g("second", [["one-click"]], [f"xss@{WWW}"], timestamp="2026-12-22T00:00:00Z")
    results = ChainResults([_verdict("proven", first, SINK)])
    assert unlocked_chains([first, second, SINK], results=results) == []
    assert _paths(write_chain_summary([first, second, SINK], "second", results=results)["opens"]) == ["sink"]
    # Nor does a supplier for another way in.
    either = {**SINK, "needs": [[f"token-theft@{WWW}"], [f"xss@{WWW}"]]}
    token = _g("token", [["one-click"]], [f"token-theft@{WWW}"])
    results = ChainResults([_verdict("proven", second, either)])
    assert unlocked_chains([second, token, either], results=results) == []


def test_a_proven_chain_is_finished_work_but_still_carries_the_next_one() -> None:
    results = ChainResults([_verdict("proven", SOURCE, CONVERTER)])
    entries = [SOURCE, CONVERTER, SINK]
    assert _paths(unlocked_chains(entries, results=results)) == ["sink"]
    assert set(_paths(unlocked_chains(entries, results=results, include_proven=True))) == {"converter", "sink"}


def test_a_verdict_can_be_taken_back_and_bad_ones_are_refused(tmp_path: Path) -> None:
    store = _store(tmp_path)
    supplier = _write(store, "Real XSS", "one-click", f"xss@{WWW}")
    waiter = _write(store, "Session action", f"xss@{WWW}", "ato")
    pair = {"waiter": waiter, "supplier": supplier}
    with pytest.raises(ValueError, match="--wake"):
        store.record_chain_result(**pair, result="dead", reason="no")
    with pytest.raises(ValueError, match="gives nothing"):
        store.record_chain_result(waiter=waiter, supplier=waiter, result="dead", reason="no", wake="x")
    with pytest.raises(ValueError, match="No gadget"):
        store.record_chain_result(waiter=waiter, supplier="missing", result="dead", reason="no", wake="x")
    lonely = _write(store, "Needs a cookie write", f"cookie-write@{WWW}", "ato")
    with pytest.raises(ValueError, match="nothing to close"):
        store.record_chain_result(waiter=lonely, supplier="any", result="dead", reason="no", wake="x")
    with pytest.raises(ValueError, match="name the supplier"):
        store.record_chain_result(waiter=waiter, supplier="any", result="proven", reason="yes")
    store.record_chain_result(**pair, result="dead", reason="blocked by CSP", wake="CSP drops")
    assert store.unlocked_chains() == []
    store.record_chain_result(**pair, result="open", reason="wrong page tested")
    assert _paths(store.unlocked_chains()) == [waiter]
    store.record_chain_result(waiter=waiter, supplier="any", result="dead", reason="CSP again", wake="CSP drops")
    assert store.unlocked_chains() == []
    second = _write(store, "Second XSS", "one-click", f"xss@{WWW}")  # written in the same second as the verdict
    assert _paths(store.unlocked_chains()) == [waiter]

    # Ruling out everything again keeps what was ruled out before, even if it was away at the time.
    store.update_status(path=supplier, status="failed", reason="patched")
    store.record_chain_result(waiter=waiter, supplier="any", result="dead", reason="still no", wake="CSP drops")
    store.update_status(path=supplier, status="active", reason="back")
    assert store.unlocked_chains() == []
    # And it can be taken back while nothing feeds the gadget.
    for path in (supplier, second):
        store.update_status(path=path, status="failed", reason="patched")
    store.record_chain_result(waiter=waiter, supplier="any", result="open", reason="wrong page tested")
    store.update_status(path=second, status="active", reason="back")
    assert _paths(store.unlocked_chains()) == [waiter]


# --- what an agent sees ----------------------------------------------------------------------


def _cmd(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "agents/map_store.py", args[0], "--program", "example", "--root",
                           str(root), *args[1:]], cwd=ROOT, env=os.environ.copy(), text=True, capture_output=True)


def test_what_do_we_have_separates_having_it_from_converting_into_it(tmp_path: Path) -> None:
    store = _store(tmp_path)
    ledger = store.layout.ledgers_root / "ledger.json"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text(json.dumps({"findings": [{
        "fid": "D1", "class_name": "xss", "status": "active", "review_tier": "CONFIRMED",
        "url": f"https://{WWW}/", "title": "Stored XSS"}]}), encoding="utf-8")
    _write(store, "Turns prototype pollution into XSS", f"prototype-pollution@{WWW}", f"xss@{WWW}")
    query = _cmd(tmp_path, "query", "--gives", f"xss@{WWW}", "--intent", "gadget", "--json")
    supply = json.loads(query.stdout)["supply"]
    assert _paths(supply["have"]) == ["finding:D1"] and len(supply["converters"]) == 1
    text = _cmd(tmp_path, "query", "--gives", f"xss@{WWW}", "--intent", "gadget").stdout
    assert f"We have xss@{WWW} now: 1" in text and f"Would give xss@{WWW} once something feeds it: 1" in text
    assert suppliers_for([CONVERTER], f"xss@{WWW}")["have"] == []


def test_guesses_that_hang_on_one_hostless_card_are_shown_as_one(tmp_path: Path) -> None:
    store = _store(tmp_path)
    source = _write(store, "Notification markup", "own-account", "html-injection")
    for number in range(4):
        _write(store, f"Sink {number}", f"html-injection@{WWW}", "ato")
    text = _cmd(tmp_path, "unlocked").stdout
    assert "Unlocked (all classes, all hosts): 4" in text
    assert "4 possible chains hang on one card with no host: Notification markup" in text
    assert "Supplied by:" not in text
    store.update_chain(path=source, gives=f"html-injection@{WWW}", reason="seen there")
    assert "4 host-confirmed, 0 possible" in _cmd(tmp_path, "unlocked").stdout


def test_folded_guesses_stay_out_of_the_json_and_the_goal_plan(tmp_path: Path) -> None:
    store = _store(tmp_path)
    real = _write(store, "Real XSS", "one-click", f"xss@{WWW}")
    sink = _write(store, "Session action", f"xss@{WWW}", "ato")
    source = _write(store, "Notification markup", "own-account", "html-injection")
    leak = _write(store, "Media id leak", "own-account", f"known-id@{WWW}")
    for number in range(4):
        _write(store, f"Markup sink {number}", "html-injection@admin.example.test", "cookie-write")
        _write(store, f"Media read {number}", "known-id", "cross-account-read")
    data = json.loads(_cmd(tmp_path, "unlocked", "--json").stdout)
    assert (data["total"], _paths(data["shown"]), data["has_more"]) == (9, [sink], False)
    assert _paths(data["shown"][0]["suppliers"]) == [real]
    assert {(card["path"], card["why"], len(card["chains"])) for card in data["folded"]} == {
        (source, "no-host", 4), (leak, "wanted-anywhere", 4)}
    plan = subprocess.run([sys.executable, "scripts/goal_router.py", "plan", "--program", "example", "--objective",
                           "Find a new vulnerability", "--root", str(tmp_path)], cwd=ROOT, text=True, capture_output=True)
    again = _cmd(tmp_path, "chain", "--path", source, "--gives", "html-injection + redirect", "--reason", "seen")
    assert "4 possible chains hang on one card with no host" in again.stderr and "possible (host" not in again.stderr
    unlocked = json.loads(plan.stdout)["unlocked_gadgets"]
    assert [row["gadget_path"] for row in unlocked["shown"]] == [sink] and unlocked["total"] == 9
    assert sorted(card["chains"] for card in unlocked["folded"]) == [4, 4]


def test_chain_result_commands_round_trip(tmp_path: Path) -> None:
    store = _store(tmp_path)
    supplier = _write(store, "Real XSS", "one-click", f"xss@{WWW}")
    waiter = _write(store, "Session action", f"xss@{WWW}", "ato")
    pair = ("--supplier", supplier, "--waiter", waiter)
    refused = _cmd(tmp_path, "chain-result", *pair, "--result", "dead", "--reason", "no")
    assert refused.returncode == 2 and "--wake" in refused.stderr
    done = _cmd(tmp_path, "chain-result", *pair, "--result", "dead", "--reason", "blocked by CSP", "--wake", "CSP drops")
    assert done.returncode == 0, done.stderr
    assert json.loads(_cmd(tmp_path, "unlocked", "--json").stdout)["total"] == 0
    listed = _cmd(tmp_path, "chain-results").stdout
    assert "dead: Real XSS -> Session action" in listed and "Reopens when: CSP drops" in listed


def test_a_broken_summary_never_fails_a_saved_write(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _control(store, "Broken card", status="open")
    next(store.maps_root.rglob("control.json")).write_text("{", encoding="utf-8")
    (store.maps_root / "chain_results.jsonl").write_bytes(b"\xff\n")
    args = ("write", "--url", f"https://{WWW}/x", "--surface", "xss", "--title", "Real XSS", "--tags", "gadget",
            "--body", "Capability: x.", "--needs", "one-click", "--gives", f"xss@{WWW}")
    saved = _cmd(tmp_path, *args)
    assert saved.returncode == 0 and "Unlocked by this write: 0" in saved.stderr, saved.stderr


def test_a_summary_that_raises_is_a_warning(tmp_path: Path, monkeypatch, capsys) -> None:
    store = _store(tmp_path)
    monkeypatch.setattr(MapStore, "chain_summary", lambda *a, **k: 1 / 0)
    map_store._show_chain_summary(store, "x", program="example", cls=None)
    assert "the entry is saved" in capsys.readouterr().err


def test_unclear_needs_are_flagged_on_write_and_in_the_list(tmp_path: Path) -> None:
    saved = _cmd(tmp_path, "write", "--url", f"https://{WWW}/x", "--surface", "xss", "--title", "Pollution to XSS",
                 "--tags", "gadget", "--body", "Capability: x.", "--needs", f"prototype-pollution@{WWW} | anonymous",
                 "--gives", f"xss@{WWW}")
    assert saved.returncode == 0 and "CHECK the needs" in saved.stderr and "join them with +" in saved.stderr
    assert "their needs say a capability or almost nothing" in _cmd(tmp_path, "unlocked").stdout


def test_the_printed_fix_for_a_hostless_control_runs(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _control(store, "Reader's filter", status="bypassed", bypass="immediate", reach="reach-proven",
             reach_evidence="A-1", gives="xss")
    for number in range(3):
        _write(store, f"Sink {number}", f"xss@{WWW}", "ato")
    line = next(line for line in _cmd(tmp_path, "unlocked").stdout.splitlines() if "Put its real host" in line)
    tool, *args = shlex.split(line.split(": ", 1)[1])
    args = [f"xss@{WWW}" if args[i - 1] == "--gives" else "seen there" if args[i - 1] == "--reason" else arg
            for i, arg in enumerate(args)]
    done = subprocess.run([sys.executable, f"agents/{tool}", *args, "--program", "example", "--root", str(tmp_path)],
                          cwd=ROOT, text=True, capture_output=True)
    assert done.returncode == 0, done.stderr
    assert "3 host-confirmed, 0 possible" in _cmd(tmp_path, "unlocked").stdout
