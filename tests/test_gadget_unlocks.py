"""Behavior tests for class-aware unlocked gadget chains and default supplier queries."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from agents.controls import ControlStore, board_markdown
from agents.gadget_chain import entry_classes, evaluate_chain, unlocked_chains, write_chain_summary
from agents.map_store import MapStore

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "goal_router.py"
SPEC = importlib.util.spec_from_file_location("goal_router_unlocks", SCRIPT_PATH)
assert SPEC and SPEC.loader
goal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(goal)


def _store(root: Path):  # type: ignore[no-untyped-def]
    store = MapStore("example", family="web_bounty", lane="web", root=root)
    store.init()
    return store


def _gadget(store: MapStore, title: str, surface: str, url: str, *, needs: str, gives: str,
            tags: tuple[str, ...] = ("gadget",), status: str = "active") -> str:
    path = store.write(
        url=url, surface=surface, title=title, body="Capability:\n",
        tags=list(tags), needs=needs, gives=gives, status=status, agent="t",
    )
    return path.relative_to(store.maps_root).as_posix()


def _seed_xss_and_lfi(store: MapStore) -> dict[str, str]:
    lfi_waiter = _gadget(
        store, "LFI to RCE", "lfi", "https://app.example.test/read",
        needs="file-read@app.example.test", gives="rce", tags=("gadget",),
    )
    lfi_supplier = _gadget(
        store, "LFI file read", "lfi", "https://app.example.test/file",
        needs="anonymous", gives="file-read@app.example.test", tags=("gadget",),
    )
    xss_waiter = _gadget(
        store, "OneConnect token theft to ATO", "xss", "https://app.example.test/widget",
        needs="xss@*.example.test + one-click", gives="token-theft + ato", tags=("gadget", "ato"),
    )
    xss_supplier = _gadget(
        store, "PRAS payment widget XSS", "xss", "https://pras.example.test/widget",
        needs="one-click", gives="xss@pras.example.test", tags=("gadget",),
    )
    return {"lfi_waiter": lfi_waiter, "lfi_supplier": lfi_supplier,
            "xss_waiter": xss_waiter, "xss_supplier": xss_supplier}


def _map_cmd(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ROOT / "agents" / "map_store.py"), *args,
         "--program", "example", "--family", "web_bounty", "--lane", "web", "--root", str(root)],
        cwd=ROOT, capture_output=True, text=True,
    )


def test_class_touch_shows_escalations_and_hides_unrelated_chains(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _seed_xss_and_lfi(store)
    entries = store._read_index()

    xss = unlocked_chains(entries, vulnerability_class="xss")
    assert [row["title"] for row in xss] == ["OneConnect token theft to ATO"]
    assert xss[0]["classes"] == ["ato", "xss"]
    assert xss[0]["host_confirmed"] is True
    # An alias resolves to the same class.
    assert [row["title"] for row in unlocked_chains(entries, vulnerability_class="dom-xss")] == [
        "OneConnect token theft to ATO"]
    # The XSS -> ATO chain is also visible when hunting the impact class it gives.
    assert [row["title"] for row in unlocked_chains(entries, vulnerability_class="ato")] == [
        "OneConnect token theft to ATO"]
    # Unrelated LFI chains stay out of the XSS view and vice versa.
    assert [row["title"] for row in unlocked_chains(entries, vulnerability_class="lfi")] == ["LFI to RCE"]


def test_chain_completion_is_host_aware_and_skips_other_or_dead_suppliers() -> None:
    waiter = {
        "path": "w", "title": "waiter", "surface": "xss", "tags": ["gadget"],
        "needs": [["xss@*.example.test", "one-click"]], "gives": ["ato"],
    }
    good = {"path": "g", "title": "good", "surface": "xss", "tags": ["gadget"],
            "needs": [["one-click"]], "gives": ["xss@pras.example.test"], "status": "active"}
    state = evaluate_chain(waiter, [good])
    assert state["state"] == "unlocked" and state["host_confirmed"] is True
    assert state["best_group"]["preconditions"] == ["one-click"]
    assert [item["title"] for item in state["suppliers"]] == ["good"]

    wrong_host = {**good, "path": "bad", "title": "wrong host", "gives": ["xss@other.test"]}
    assert evaluate_chain(waiter, [wrong_host])["state"] == "waiting"

    hostless = {**good, "path": "h", "title": "hostless", "gives": ["xss"]}
    possible = evaluate_chain(waiter, [hostless])
    assert possible["state"] == "unlocked" and possible["host_confirmed"] is False

    archived = {**good, "path": "a", "status": "archived"}
    assert evaluate_chain(waiter, [archived])["state"] == "waiting"

    other_waiter = {**waiter, "needs": [["other@app.example.test"]], "gives": ["ato"]}
    other_supplier = {**good, "gives": ["other@app.example.test"]}
    assert evaluate_chain(other_waiter, [other_supplier])["state"] == "waiting"

    partial_waiter = {**waiter, "needs": [["xss@app.example.test", "host-control@app.example.test"]], "gives": ["ato"]}
    partial = evaluate_chain(partial_waiter, [{**good, "gives": ["xss@app.example.test"]}])
    assert partial["state"] == "partial"
    assert partial["best_group"]["missing"] == ["host-control@app.example.test"]


def test_write_summary_and_default_supplier_query_cli(tmp_path: Path) -> None:
    init = _map_cmd(tmp_path, "init")
    assert init.returncode == 0 and init.stdout.strip()

    first = _map_cmd(
        tmp_path, "write", "--url", "https://app.example.test/widget", "--surface", "xss",
        "--title", "OneConnect token theft to ATO", "--tags", "gadget,ato", "--body", "Capability:\n",
        "--needs", "xss@*.example.test + one-click", "--gives", "token-theft + ato",
    )
    assert first.returncode == 0, first.stderr
    assert first.stdout.strip().endswith("index.md")
    assert "Unlocked by this write: 0" in first.stderr
    assert "missing xss@*.example.test" in first.stderr
    assert "query --program example --gives xss --intent gadget" in first.stderr

    supplier = _map_cmd(
        tmp_path, "write", "--url", "https://pras.example.test/widget", "--surface", "xss",
        "--title", "PRAS payment widget XSS", "--tags", "gadget", "--body", "Capability:\n",
        "--needs", "one-click", "--gives", "xss@pras.example.test",
    )
    assert supplier.returncode == 0, supplier.stderr
    assert "Unlocked by this write: 1" in supplier.stderr
    assert "OneConnect token theft to ATO" in supplier.stderr
    assert "host-confirmed" in supplier.stderr and "PRAS payment widget XSS" in supplier.stderr
    ref = Path(supplier.stdout.strip()).relative_to(MapStore("example", family="web_bounty", lane="web", root=tmp_path).maps_root).as_posix()

    unlocked = _map_cmd(tmp_path, "unlocked", "--class", "xss", "--json")
    assert unlocked.returncode == 0, unlocked.stderr
    payload = json.loads(unlocked.stdout)
    assert payload["total"] == 1 and payload["class"] == "xss"
    row = payload["shown"][0]
    assert row["title"] == "OneConnect token theft to ATO"
    assert row["host_confirmed"] is True
    assert row["suppliers"][0]["title"] == "PRAS payment widget XSS"
    assert row["suppliers"][0]["matched"][0]["have"] == "xss@pras.example.test"

    assert json.loads(_map_cmd(tmp_path, "unlocked", "--class", "lfi", "--json").stdout)["total"] == 0
    assert json.loads(_map_cmd(tmp_path, "unlocked", "--class", "xss", "--host", "pras.example.test", "--json").stdout)["total"] == 1
    assert json.loads(_map_cmd(tmp_path, "unlocked", "--class", "xss", "--host", "other.example.test", "--json").stdout)["total"] == 0
    text = _map_cmd(tmp_path, "unlocked", "--class", "xss")
    assert "Unlocked (class=xss, all hosts): 1" in text.stdout

    query = _map_cmd(tmp_path, "query", "--gives", "xss@pras.example.test", "--class", "xss",
                     "--intent", "gadget", "--json")
    assert query.returncode == 0, query.stderr
    observations = json.loads(query.stdout)["observations"]
    assert [obs["title"] for obs in observations] == ["PRAS payment widget XSS"]
    failed = _map_cmd(
        tmp_path, "write", "--url", "https://failed.example.test/x", "--surface", "xss",
        "--title", "Failed XSS supplier", "--tags", "gadget", "--body", "Capability:\n",
        "--needs", "one-click", "--gives", "xss@pras.example.test", "--status", "failed",
    )
    assert failed.returncode == 0, failed.stderr
    live_query = _map_cmd(tmp_path, "query", "--gives", "xss@pras.example.test", "--class", "xss",
                          "--intent", "gadget", "--json")
    assert [obs["title"] for obs in json.loads(live_query.stdout)["observations"]] == [
        "PRAS payment widget XSS"]
    failed_query = _map_cmd(tmp_path, "query", "--gives", "xss@pras.example.test", "--class", "xss",
                            "--status", "failed", "--intent", "gadget", "--json")
    assert [obs["title"] for obs in json.loads(failed_query.stdout)["observations"]] == [
        "Failed XSS supplier"]
    needs_query = _map_cmd(tmp_path, "query", "--needs", "xss", "--class", "xss",
                           "--intent", "gadget", "--json")
    assert [obs["title"] for obs in json.loads(needs_query.stdout)["observations"]] == [
        "OneConnect token theft to ATO"]

    archived = _map_cmd(tmp_path, "update-status", "--path", ref, "--status", "archived",
                        "--reason", "retested negative")
    assert archived.returncode == 0, archived.stderr
    assert json.loads(_map_cmd(tmp_path, "unlocked", "--class", "xss", "--json").stdout)["total"] == 0

    # A second supplier on the wrong host does not complete the host-scoped need.
    _map_cmd(
        tmp_path, "write", "--url", "https://elsewhere.test/widget", "--surface", "xss",
        "--title", "Other XSS", "--tags", "gadget", "--body", "Capability:\n",
        "--needs", "one-click", "--gives", "xss@elsewhere.test",
    )
    assert json.loads(_map_cmd(tmp_path, "unlocked", "--class", "xss", "--json").stdout)["total"] == 0


def test_chain_update_prints_current_unlock_summary(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _seed_xss_and_lfi(store)
    waiter = _gadget(store, "Needs a redirect", "xss", "https://app.example.test/gate",
                     needs="redirect@app.example.test", gives="ato")
    supplier = _gadget(store, "Open redirect", "api", "https://api.example.test/go",
                       needs="anonymous", gives="redirect@app.example.test")
    result = _map_cmd(tmp_path, "chain", "--path", waiter, "--needs", "redirect@app.example.test",
                      "--reason", "same value; print current unlock summary")
    assert result.returncode == 0, result.stderr
    assert "needs redirect@app.example.test -> gives ato" in result.stdout
    assert "Unlocked by this change: 0" in result.stderr  # the chain was already complete before this edit
    assert "supplied by Open redirect" in result.stderr


def test_goal_plan_puts_unlocked_chains_first_and_filters_class_and_host(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _seed_xss_and_lfi(store)

    plan = goal.build_plan(program="example", objective="Find a new vulnerability", lead_root=tmp_path)
    unlocked = plan["unlocked_gadgets"]
    assert unlocked["applicable"] is True and unlocked["total"] == 2
    assert {row["title"] for row in unlocked["shown"]} == {
        "OneConnect token theft to ATO", "LFI to RCE"}
    contract = plan["opening_contract"]
    assert contract.index(goal.UNLOCKED_GADGET_STEP) < contract.index(goal.CLOSE_GADGET_STEP)
    assert contract.index(goal.CLOSE_GADGET_STEP) < contract.index(goal.LEAD_BACKLOG_STEP)
    assert any("unlocked chains" in line for line in plan["research_contract"])

    by_class = goal.build_plan(program="example", objective="Assess XSS", vulnerability_class="xss",
                               lead_root=tmp_path)["unlocked_gadgets"]
    assert [row["title"] for row in by_class["shown"]] == ["OneConnect token theft to ATO"]
    assert by_class["shown"][0]["suppliers"][0]["title"] == "PRAS payment widget XSS"

    by_host = goal.build_plan(program="example", objective="Assess that host",
                              url="https://pras.example.test/widget", lead_root=tmp_path)["unlocked_gadgets"]
    assert [row["title"] for row in by_host["shown"]] == ["OneConnect token theft to ATO"]

    tech = goal.build_plan(program="example", objective="Understand the sanitizer library",
                           lead_root=tmp_path)
    assert tech["unlocked_gadgets"]["applicable"] is False
    missing = goal.build_plan(program="nothing", objective="Find a new vulnerability",
                              lead_root=tmp_path / "missing")
    assert missing["unlocked_gadgets"]["shown"] == []


def test_controls_board_lists_unlocked_chain_and_ranks_it_first(tmp_path: Path) -> None:
    store = _store(tmp_path)
    waiter = _gadget(store, "OneConnect token theft to ATO", "xss", "https://app.example.test/widget",
                     needs="xss@*.example.test + one-click", gives="token-theft + ato", tags=("gadget", "ato"))
    controls = ControlStore(store)

    before = controls.board(vuln_class="xss")
    assert [row["state"] for row in before["rows"]] == ["sink"]
    assert before["suggested"] is None

    _gadget(store, "PRAS payment widget XSS", "xss", "https://pras.example.test/widget",
            needs="one-click", gives="xss@pras.example.test")
    after = controls.board(vuln_class="xss")
    assert [row["state"] for row in after["rows"]] == ["unlocked"]
    row = after["rows"][0]
    assert row["id"] == waiter and row["rank_state"] == "unlocked"
    assert row["suppliers"][0]["title"] == "PRAS payment widget XSS"
    assert after["suggested"] and after["suggested"]["id"] == waiter
    assert after["unlocked"] == 1 and after["sinks"] == 0
    rendered = board_markdown(after, program="example", filters={"class": "xss"})
    assert "Unlocked chain (input supplied)" in rendered
    assert "unlocked chains 1" in rendered
    assert "Suggested pick: `" + waiter in rendered

    # Class filter uses the chain's classes: XSS->ATO appears under XSS and ATO, not LFI.
    assert [r["id"] for r in controls.board(vuln_class="ato")["rows"]] == [waiter]
    assert controls.board(vuln_class="lfi")["rows"] == []


def test_open_control_gives_hides_sink_and_control_carries_chain(tmp_path: Path) -> None:
    store = _store(tmp_path)
    waiter = _gadget(store, "OneConnect token theft to ATO", "xss", "https://app.example.test/widget",
                     needs="xss@app.example.test", gives="ato", tags=("gadget", "ato"))
    obs = store.write(url="https://app.example.test/login", surface="xss", title="login control",
                      body="Observed control.\n", agent="t")
    controls = ControlStore(store)
    controls.record(
        name="Login sanitizer", observation_paths=[obs.relative_to(store.maps_root).as_posix()],
        anchors=None, fields={
            "layer": "sanitizer", "consumer": "login response", "payoff": "script execution",
            "vuln_class": "xss", "description": "Strips script from login response", "stops": "script",
            "gives": "xss@app.example.test", "status": "open",
        }, mechanisms=None, summary=None, reason=None, agent="t", run_id=None,
    )
    board = controls.board(vuln_class="xss")
    assert waiter not in [row["id"] for row in board["rows"]]
    control_row = next(row for row in board["rows"] if row["id"] == "login-sanitizer")
    assert any(hint.get("gadget") == waiter for hint in control_row["chain"])


def test_role_precondition_does_not_add_access_control_class() -> None:
    entry = {"surface": "xss", "tags": ["gadget"], "needs": [["role", "xss@app.example.test"]], "gives": ["ato"]}
    assert "access-control" not in entry_classes(entry)
    assert {"xss", "ato"} <= entry_classes(entry)


def test_write_summary_reports_group_progress_but_not_duplicate_suppliers() -> None:
    waiter = {"path": "w", "title": "waiter", "surface": "xss", "tags": ["gadget"], "status": "active",
              "needs": [["file-read@app.example.test", "data-leak@app.example.test"],
                        ["token-theft@app.example.test", "cross-account-read@app.example.test"]],
              "gives": ["rce"]}
    file_reader = {"path": "s0", "title": "file reader", "surface": "lfi", "tags": ["gadget"], "status": "active",
                   "needs": [["anonymous"]], "gives": ["file-read@app.example.test"]}
    token_theft = {"path": "s1", "title": "token theft", "surface": "xss", "tags": ["gadget"], "status": "active",
                   "needs": [["one-click"]], "gives": ["token-theft@app.example.test"]}
    summary = write_chain_summary([waiter, file_reader, token_theft], "s1")
    assert [row["path"] for row in summary["advanced"]] == ["w"]  # group 1 improved even though group 0 stays best

    duplicate_waiter = {"path": "w2", "title": "waiter2", "surface": "xss", "tags": ["gadget"], "status": "active",
                        "needs": [["xss@app.example.test", "host-control@app.example.test"]], "gives": ["ato"]}
    first = {"path": "d0", "title": "first xss", "surface": "xss", "tags": ["gadget"], "status": "active",
             "needs": [["one-click"]], "gives": ["xss@app.example.test"]}
    duplicate = {"path": "d1", "title": "duplicate xss", "surface": "xss", "tags": ["gadget"], "status": "active",
                 "needs": [["one-click"]], "gives": ["xss@app.example.test"]}
    dup_summary = write_chain_summary([duplicate_waiter, first, duplicate], "d1")
    assert dup_summary["advanced"] == []  # an alternative supplier for the same term does not advance the waiter


def test_host_filter_rejects_malformed_urls_and_uses_terms_only_without_a_url() -> None:
    malformed_waiter = {"path": "mw", "title": "malformed waiter", "surface": "xss", "url": "https:///settings",
                        "tags": ["gadget"], "status": "active",
                        "needs": [["xss@app.example.test"]], "gives": ["ato"]}
    malformed_supplier = {"path": "ms", "title": "malformed supplier", "surface": "xss", "url": "https:///x",
                          "tags": ["gadget"], "status": "active",
                          "needs": [["one-click"]], "gives": ["xss@app.example.test"]}
    assert unlocked_chains([malformed_waiter, malformed_supplier], host="other.example.test") == []
    assert len(unlocked_chains([malformed_waiter, malformed_supplier], host="app.example.test")) == 1

    no_url_waiter = {**malformed_waiter, "path": "nw", "url": ""}
    no_url_supplier = {**malformed_supplier, "path": "ns", "url": ""}
    assert len(unlocked_chains([no_url_waiter, no_url_supplier], host="app.example.test")) == 1
    assert unlocked_chains([no_url_waiter, no_url_supplier], host="other.example.test") == []

    url_waiter = {**malformed_waiter, "path": "uw", "url": "https://app.example.test/w",
                  "needs": [["xss@*.example.test"]]}
    url_supplier = {**malformed_supplier, "path": "us", "url": "https://pras.example.test/x"}
    assert unlocked_chains([url_waiter, url_supplier], host="other.example.test") == []
    assert len(unlocked_chains([url_waiter, url_supplier], host="pras.example.test")) == 1
