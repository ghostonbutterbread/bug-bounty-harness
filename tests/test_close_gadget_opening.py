"""Behavior tests for the close-to-bug gadgets a goal plan lists and works before its lead backlog."""
from __future__ import annotations

import importlib.util
from pathlib import Path

from agents.map_store import MapStore

REPO = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO / "scripts" / "goal_router.py"
SPEC = importlib.util.spec_from_file_location("goal_router_close_gadgets", SCRIPT_PATH)
assert SPEC and SPEC.loader
goal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(goal)


def _store(root: Path) -> MapStore:
    store = MapStore("example", family="web_bounty", lane="web", root=root)
    store.init()
    return store


def _gadget(store: MapStore, title: str, surface: str, url: str, *, tags=("gadget",), body="Capability:\n") -> str:
    path = store.write(url=url, surface=surface, title=title, tags=list(tags), body=body, agent="t")
    return path.relative_to(store.maps_root).as_posix()


def test_broad_plan_lists_close_gadgets_oldest_first_and_works_them_before_leads(tmp_path: Path) -> None:
    store = _store(tmp_path)
    first = _gadget(store, "signed download", "idor", "https://app.example/media")
    store.update_marker_tags(path=first, add=["close-to-bug"], reason="one link: free user's own design", agent="t")
    store.update_chain(path=first, needs="known-id", gives="cross-account-read", reason="t", agent="t")
    _gadget(store, "image wrapper fetch", "ssrf", "https://img.example/x", tags=("gadget", "close-to-bug"),
            body="Capability:\n- untried: render an internal host through the wrapper\n")
    _gadget(store, "not close", "idor", "https://app.example/other")
    archived = _gadget(store, "old close", "xss", "https://app.example/old", tags=("gadget", "close-to-bug"))
    store.update_status(path=archived, status="archived", reason="tested negative", agent="t")
    entries = store._read_index()  # pin tag times: the wrapper was tagged at write, before the download
    for entry in entries:
        if entry["title"] == "image wrapper fetch":
            entry["timestamp"] = "2026-11-01T00:00:00Z"
        if entry["path"] == first:
            entry["tag_history"][-1]["timestamp"] = "2026-11-20T00:00:00Z"
    store._write_index(entries)

    plan = goal.build_plan(program="example", objective="Find a new vulnerability", lead_root=tmp_path)

    close = plan["close_gadgets"]
    assert close["total"] == 2 and close["not_gadget"] == []
    assert [row["title"] for row in close["shown"]] == ["image wrapper fetch", "signed download"]
    assert close["shown"][0]["remaining_link"] == "render an internal host through the wrapper"
    assert close["shown"][1]["remaining_link"] == "one link: free user's own design"
    assert close["shown"][1]["needs"] == [["known-id"]] and close["shown"][1]["gives"] == ["cross-account-read"]
    assert "needs" not in close["shown"][0]  # unset chain terms are left out, not guessed
    assert close["shown"][1]["gadget_path"] == first and close["shown"][1]["tagged_at"] == "2026-11-20T00:00:00Z"
    assert close["shown"][0]["days_tagged"] > close["shown"][1]["days_tagged"] > 0
    assert "the rewrite drops the tag" in close["how_to_work"]
    contract = plan["opening_contract"]
    assert contract.index(goal.CLOSE_GADGET_STEP) < contract.index(goal.LEAD_BACKLOG_STEP)
    assert any("a gadget is worked by testing its remaining link" in line for line in plan["research_contract"])


def test_focused_plan_keeps_gadgets_on_its_class_or_host(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _gadget(store, "idor by surface", "idor", "https://app.example/a", tags=("gadget", "close-to-bug"))
    _gadget(store, "idor by tag", "api", "https://api.example/b", tags=("gadget", "idor", "close-to-bug"))
    _gadget(store, "ssrf", "ssrf", "https://img.example/c", tags=("gadget", "close-to-bug"))

    by_class = goal.build_plan(program="example", objective="Assess IDOR", vulnerability_class="idor",
                               lead_root=tmp_path)["close_gadgets"]
    assert sorted(row["title"] for row in by_class["shown"]) == ["idor by surface", "idor by tag"]
    by_host = goal.build_plan(program="example", objective="Assess the image wrapper",
                              url="https://img.example/c", lead_root=tmp_path)["close_gadgets"]
    assert [row["title"] for row in by_host["shown"]] == ["ssrf"]


def test_marker_without_gadget_tag_is_reported_as_drift(tmp_path: Path) -> None:
    store = _store(tmp_path)
    rel = _gadget(store, "session-only 2fa", "ato", "https://app.example/2fa", tags=("2fa",))
    entries = store._read_index()  # tagged before MapStore required the gadget tag
    entries[0]["tags"] = ["2fa", "close-to-bug"]
    store._write_index(entries)

    close = goal.build_plan(program="example", objective="Find a new vulnerability",
                            lead_root=tmp_path)["close_gadgets"]
    assert close["shown"] == [] and close["not_gadget"] == [{"path": rel, "title": "session-only 2fa"}]


def test_revalidation_and_missing_store_do_not_break_the_plan(tmp_path: Path) -> None:
    plan = goal.build_plan(program="example", objective="Retest the old issue", lead_root=tmp_path)
    assert plan["close_gadgets"]["applicable"] is False
    missing = goal.build_plan(program="nothing-here", objective="Find a new vulnerability",
                              lead_root=tmp_path / "absent")["close_gadgets"]
    assert missing["shown"] == []


def test_entry_already_promoted_to_a_finding_is_not_listed_as_a_link_from_a_bug(tmp_path: Path) -> None:
    """The tag outlives the gadget it marked: a promotion ends in a report, not a MapStore rewrite."""
    store = _store(tmp_path)
    by_title = _gadget(store, "D18 primitive: signed download of any object by UUID", "idor",
                       "https://app.example/media", tags=("gadget", "close-to-bug"),
                       body="Capability:\n- untried: nothing, this shipped\n")
    by_tag = _gadget(store, "riskScore accepts any urn", "idor", "https://api.example/graphql",
                     tags=("gadget", "close-to-bug", "finding-d01"),
                     body="Capability:\n- untried: nothing, this shipped\n")
    still_open = _gadget(store, "image wrapper fetch", "ssrf", "https://img.example/x",
                         tags=("gadget", "close-to-bug"),
                         body="Capability:\n- untried: render an internal host\n")

    close = goal.build_plan(program="example", objective="Find a new vulnerability",
                            lead_root=tmp_path)["close_gadgets"]

    assert [row["title"] for row in close["shown"]] == ["image wrapper fetch"]
    assert close["total"] == 1, "a promoted entry must not inflate the work count"
    assert sorted(close["promoted"], key=lambda row: row["path"]) == sorted(
        [{"path": by_title, "title": "D18 primitive: signed download of any object by UUID",
          "promoted_by": "title names finding D18"},
         {"path": by_tag, "title": "riskScore accepts any urn", "promoted_by": "tagged finding-d01"}],
        key=lambda row: row["path"])
    assert still_open not in [row["path"] for row in close["promoted"]]
    assert "already became a finding" in close["how_to_work"]


def test_a_finding_shaped_word_in_mid_title_is_not_mistaken_for_a_promotion(tmp_path: Path) -> None:
    """Only a leading finding ID marks a promotion; D-words elsewhere are ordinary prose."""
    store = _store(tmp_path)
    _gadget(store, "DOM sink reached via D3 chart label", "dom-xss", "https://app.example/chart",
            tags=("gadget", "close-to-bug"), body="Capability:\n- untried: a cross-user writer\n")
    _gadget(store, "redirect allows D0M tricks", "redirect", "https://app.example/go",
            tags=("gadget", "close-to-bug"), body="Capability:\n- untried: reach a victim\n")

    close = goal.build_plan(program="example", objective="Find a new vulnerability",
                            lead_root=tmp_path)["close_gadgets"]
    assert close["promoted"] == [] and close["total"] == 2


def test_unavailable_store_still_reports_a_promoted_bucket(tmp_path: Path) -> None:
    missing = goal.build_plan(program="nothing-here", objective="Find a new vulnerability",
                              lead_root=tmp_path / "absent")["close_gadgets"]
    assert missing["promoted"] == [] and missing["not_gadget"] == []
