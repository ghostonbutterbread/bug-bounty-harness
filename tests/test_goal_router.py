"""Behavior tests for the explicit /goal routing helper."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from agents.surface_coverage import SurfaceCoverageStore


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "goal_router.py"
SPEC = importlib.util.spec_from_file_location("goal_router", SCRIPT_PATH)
assert SPEC and SPEC.loader
goal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(goal)


ATTEMPT = {"timestamp": "2026-10-14T00:00:00Z", "tool": "probe", "target": "https://app.example/",
           "outcome": "blocked", "stop_reason": "challenge"}


def test_hunt_stop_routes_to_existing_surface_skills_without_preloading_them() -> None:
    lead = goal.HUNT_DONE_SURFACE[0]
    skill = (Path(__file__).resolve().parents[1] / "skills" / "bug-goals" / "SKILL.md").read_text(encoding="utf-8")
    assert lead in skill
    assert "rather than running a new sweep" in goal.HUNT_DONE_SURFACE[1]
    for name in ("surface-expansion", "live-map", "technology-research", "bypass", "waf", "access-control", "assumption-testing"):
        assert name in goal.HUNT_DONE_SURFACE[1]
        assert name in skill
    focused = goal.build_plan(
        program="example",
        objective="Find XSS in this comment preview",
        url="https://app.example/comments/preview",
        vulnerability_class="xss",
    )
    assert "surface-expansion" not in focused["skills"]
    assert "owning skill named in the completion contract" in focused["checkpoint_contract"]


def test_generic_find_vulnerability_uses_broad_program_mode() -> None:
    plan = goal.build_plan(program="example", objective="Find a new vulnerability")

    assert plan["mode"] == "broad-program"
    assert "hunter-loop" in plan["skills"]
    assert "hunt-orchestration-policy" in plan["skills"]
    assert "recon" in plan["skills"]
    assert "map-store" not in plan["skills"]
    assert "map-store-target-facts" in plan["capabilities"]
    assert "MapStore is available but must not be queried until a concrete current surface and decision question exist." in plan["research_contract"]
    assert plan["completion_contract"][0] == "Before a broad negative or exhaustion conclusion, ask: is there more to map?"
    assert goal.HUNT_DONE_SURFACE[0] in plan["completion_contract"]
    assert "incomplete mapping is not a reason to interrupt it." in plan["opening_contract"][-1]
    assert plan["run_artifact_kind"] == "hunter-loop"


def test_focused_xss_goal_stays_narrow() -> None:
    plan = goal.build_plan(
        program="example",
        objective="Find XSS in this comment preview",
        url="https://app.example/comments/preview",
        vulnerability_class="xss",
    )

    assert plan["mode"] == "focused-surface"
    assert "hunter-loop" not in plan["skills"]
    assert "recon" not in plan["skills"]
    assert "map-store" not in plan["skills"]
    assert "map-store-target-facts" in plan["capabilities"]
    assert "MapStore is available but must not be queried until a concrete current surface and decision question exist." in plan["research_contract"]
    assert "xss" in plan["skills"]
    assert "surface-expansion" not in plan["skills"]
    assert plan["completion_contract"] == goal.HUNT_DONE_SURFACE
    assert plan["run_artifact_kind"] == "attempts"


def test_technology_goal_selects_implementation_analysis() -> None:
    plan = goal.build_plan(
        program="example",
        objective="Understand the DOMPurify render path in this editor",
    )

    assert plan["mode"] == "technology-review"
    assert "js" in plan["skills"]
    assert "map-store" not in plan["skills"]
    assert "map-store-target-facts" in plan["capabilities"]
    assert "MapStore is available but must not be queried until a concrete current surface and decision question exist." in plan["research_contract"]
    assert "research-map" in plan["capabilities"]
    assert "official-docs-and-source" in plan["capabilities"]
    assert "hunt-orchestration-policy" not in plan["skills"]
    assert plan["completion_contract"] == []


def test_continue_goal_preserves_hunter_memory() -> None:
    plan = goal.build_plan(program="example", objective="Continue the warm URL validation lead")

    assert plan["mode"] == "continuation"
    assert "hunter-memory" in plan["skills"]
    assert "map-store" in plan["skills"]
    assert "research-map" in plan["capabilities"]
    assert "hunt-orchestration-policy" not in plan["skills"]
    assert plan["completion_contract"] == goal.HUNT_DONE_SURFACE


def test_revalidation_goal_allows_historical_review() -> None:
    plan = goal.build_plan(program="example", objective="Retest the old account-linking issue")

    assert plan["mode"] == "revalidation"
    assert "map-store" in plan["skills"]
    assert plan["historical_material"] == "primary"
    assert "hunt-orchestration-policy" not in plan["skills"]
    assert plan["completion_contract"] == []


def test_initialize_run_writes_small_routing_state(tmp_path: Path) -> None:
    plan = goal.build_plan(
        program="example",
        objective="Find XSS in this comment preview",
        vulnerability_class="xss",
    )

    state_path = goal.initialize_run(plan, tmp_path / "run")

    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert state_path.name == "goal-state.json"
    assert state["program"] == "example"
    assert state["mode"] == "focused-surface"
    assert state["retrieval_decision"] == "unselected"
    assert state["current_surface"] is None


def test_bound_run_rejects_cross_lane_checkpoint_before_creating_receipt(tmp_path: Path) -> None:
    run = tmp_path / "run"
    plan = goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss")
    goal.initialize_run(plan, run, family="web_bounty", lane="web")
    state_path = run / "goal-state.json"
    original = state_path.read_bytes()
    with pytest.raises(ValueError, match="family/lane"):
        goal.record_checkpoint(run, family="web_bounty", lane="api", root=tmp_path,
                               decision="map", reason="Missing inventory", next_step="Map consumers")
    with pytest.raises(ValueError, match="family/lane"):
        goal.record_checkpoint(run, family="private_program", lane="web", root=tmp_path,
                               decision="map", reason="Missing inventory", next_step="Map consumers")
    assert state_path.read_bytes() == original
    receipt = goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path,
                                     decision="map", reason="Missing inventory", next_step="Map consumers")
    assert receipt["family"] == "web_bounty"
    assert receipt["lane"] == "web"


@pytest.mark.parametrize("family", ["ato", "xss"])
def test_init_refuses_a_vulnerability_class_as_storage_family(tmp_path: Path, family: str) -> None:
    run = tmp_path / "run"
    plan = goal.build_plan(program="sample", objective="Find ATO", vulnerability_class=family)
    with pytest.raises(ValueError, match="unsupported family.*storage coordinates.*--class"):
        goal.initialize_run(plan, run, family=family, lane="web")
    assert not run.exists()


def test_init_stores_normalized_coordinates_that_checkpoint_accepts(tmp_path: Path) -> None:
    run = tmp_path / "run"
    plan = goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss")
    goal.initialize_run(plan, run, family="web", lane="Web")
    state = json.loads((run / "goal-state.json").read_text())
    assert (state["family"], state["lane"]) == ("web_bounty", "web")
    receipt = goal.record_checkpoint(run, family="web", lane="web", root=tmp_path / "data",
                                     decision="map", reason="Missing inventory", next_step="Map consumers")
    assert (receipt["family"], receipt["lane"]) == ("web_bounty", "web")


def test_checkpoint_rebinds_a_run_initialized_with_an_invalid_family(tmp_path: Path) -> None:
    run = tmp_path / "run"
    plan = goal.build_plan(program="sample", objective="Find ATO")
    goal.initialize_run(plan, run, family="web_bounty", lane="web")
    state_path = run / "goal-state.json"
    legacy = json.loads(state_path.read_text())
    legacy.update(family="ato", lane="web")  # what init accepted before it validated
    state_path.write_text(json.dumps(legacy))
    receipt = goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                                     decision="map", reason="Missing inventory", next_step="Map consumers")
    assert receipt["rebound_from"] == {"family": "ato", "lane": "web"}
    state = json.loads(state_path.read_text())
    assert (state["family"], state["lane"]) == ("web_bounty", "web")


def test_init_cli_refuses_relative_or_checkout_run_dirs(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    base = ["init", "--program", "sample", "--objective", "Find XSS", "--family", "web_bounty", "--lane", "web"]
    assert goal.main([*base, "--run-dir", "sample/web/_runs/r1"]) == 2
    assert "must be an absolute path" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []
    inside = goal.REPO_ROOT / "sample" / "web" / "_runs" / "r1"
    assert goal.main([*base, "--run-dir", str(inside)]) == 2
    assert "inside the BBH checkout" in capsys.readouterr().err
    assert not (goal.REPO_ROOT / "sample").exists()
    assert goal.main([*base, "--run-dir", str(tmp_path / "abs" / "r1")]) == 0
    assert (tmp_path / "abs" / "r1" / "goal-state.json").is_file()


def test_init_requires_family_and_lane_together(tmp_path: Path) -> None:
    plan = goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss")
    with pytest.raises(ValueError, match="family and lane"):
        goal.initialize_run(plan, tmp_path / "run", family="web_bounty")
    assert not (tmp_path / "run" / "goal-state.json").exists()


def test_reinitializing_existing_run_does_not_replace_checkpoint_history(tmp_path: Path) -> None:
    run = tmp_path / "run"
    plan = goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss")
    goal.initialize_run(plan, run, family="web_bounty", lane="web")
    goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                           decision="map", reason="Missing inventory", next_step="Map consumers")
    original = (run / "goal-state.json").read_bytes()
    with pytest.raises(ValueError, match="already initialized"):
        goal.initialize_run(plan, run, family="web_bounty", lane="api")
    assert (run / "goal-state.json").read_bytes() == original


def test_failed_init_does_not_strand_exclusive_run(tmp_path: Path, monkeypatch) -> None:
    run = tmp_path / "run"
    plan = goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss")
    with monkeypatch.context() as context:
        context.setattr(goal.json, "dumps", lambda *a, **k: (_ for _ in ()).throw(OSError("serialization failed")))
        with pytest.raises(OSError, match="serialization failed"):
            goal.initialize_run(plan, run, family="web_bounty", lane="web")
    assert not (run / "goal-state.json").exists()
    assert not list(run.glob(".goal-state-*"))
    assert goal.initialize_run(plan, run, family="web_bounty", lane="web").is_file()


def test_failed_atomic_publish_cleans_temp_without_stranding_run(tmp_path: Path, monkeypatch) -> None:
    run = tmp_path / "run"
    plan = goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss")
    with monkeypatch.context() as context:
        context.setattr(goal.os, "link", lambda *a: (_ for _ in ()).throw(OSError("link failed")))
        with pytest.raises(OSError, match="link failed"):
            goal.initialize_run(plan, run, family="web_bounty", lane="web")
    assert not (run / "goal-state.json").exists()
    assert not list(run.glob(".goal-state-*"))
    goal.initialize_run(plan, run, family="web_bounty", lane="web")


def test_cli_bound_goal_run_rejects_wrong_checkpoint_lane(tmp_path: Path) -> None:
    run = tmp_path / "run"
    base = [sys.executable, str(SCRIPT_PATH)]
    initialized = subprocess.run(base + ["init", "--program", "sample", "--objective", "Find XSS",
                                     "--class", "xss", "--run-dir", str(run),
                                     "--family", "web_bounty", "--lane", "web"],
                                 capture_output=True, text=True, check=True)
    assert initialized.stdout.strip() == str(run / "goal-state.json")
    common = ["--run-dir", str(run), "--family", "web_bounty", "--root", str(tmp_path / "data"),
              "--decision", "map", "--reason", "Missing inventory", "--next-step", "Map consumers"]
    rejected = subprocess.run(base + ["checkpoint", *common, "--lane", "api"],
                              capture_output=True, text=True)
    assert rejected.returncode != 0
    assert "family/lane" in rejected.stderr
    assert json.loads((run / "goal-state.json").read_text())["checkpoints"] == []
    accepted = subprocess.run(base + ["checkpoint", *common, "--lane", "web"],
                              capture_output=True, text=True, check=True)
    assert json.loads(accepted.stdout)["inventory_state"] == "missing"


def test_goal_plan_routes_coverage_checkpoint_only_in_explicit_goal_plan() -> None:
    broad = goal.build_plan(program="example", objective="Find a new vulnerability")
    focused = goal.build_plan(program="example", objective="Find XSS", vulnerability_class="xss")
    assert "coverage" in broad["skills"]
    assert "coverage" in focused["skills"]
    assert "before a negative stop" in focused["checkpoint_contract"].lower()


def test_checkpoint_empty_inventory_is_mapping_gap_without_creating_coverage(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss"), run)
    receipt = goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                                     decision="map", reason="No registered XSS paths", next_step="Map preview inputs")
    assert receipt["inventory_state"] == "missing"
    assert receipt["coverage"]["total"] == 0
    assert receipt["goal_outcome"] == "in_progress"
    assert receipt["eligible_goal_complete"] is False
    assert not (tmp_path / "data" / "sample" / "web" / "ledgers" / "surface_coverage.sqlite").exists()
    assert json.loads((run / "goal-state.json").read_text())["last_checkpoint"] == receipt


def test_checkpoint_replays_blocked_and_unassessed_paths_as_bounded_pause(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss"), run)
    store = SurfaceCoverageStore("sample", family="web_bounty", lane="web", root_override=tmp_path / "data")
    blocked = store.discover(kind="route", host="docs.example", surface_key="POST /ask",
                             input_key="prompt", consumer="reply", source_ref="recon/docs/ask.jsonl",
                             run_id="map-1", class_name="xss")
    stream = tmp_path / "data/web_bounty/sample/web/attempts/_runs/docs/attempts.jsonl"
    stream.parent.mkdir(parents=True)
    stream.write_text(json.dumps({**ATTEMPT, "attempt_id": "A-1"}) + "\n")
    store.assess(blocked, class_name="xss", status="blocked", expected_fingerprint="",
                 reason="challenge prevents reply render", reopen_when="owned browser challenge solved",
                 evidence_refs=["attempt:docs:A-1"])
    store.discover(kind="route", host="app.example", surface_key="GET /contexts",
                   input_key="attribute", consumer="list", source_ref="recon/app/contexts.jsonl",
                   run_id="map-1", class_name="xss")
    store.discover(kind="route", host="app.example", surface_key="GET /unrelated",
                   source_ref="recon/app/more.jsonl", run_id="map-1", class_name="idor")
    before = store.path.read_bytes()
    receipt = goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                                     decision="bounded-stop", reason="No safe target action now",
                                     next_step="Retry owned challenge after access returns",
                                     remaining=["docs reply blocked", "app context consumer unrendered"],
                                     inventory_refs=["recon/docs/ask.jsonl", "recon/app/contexts.jsonl"])
    assert receipt["coverage"]["counts"] == {"blocked": 1, "no_assessment": 1}
    assert receipt["coverage"]["total"] == 2
    assert receipt["goal_outcome"] == "paused_bounded"
    assert receipt["eligible_goal_complete"] is False
    assert {item["source_ref"] for item in receipt["coverage"]["items"]} == {
        "recon/docs/ask.jsonl", "recon/app/contexts.jsonl"}
    assert store.path.read_bytes() == before
    assert json.loads((run / "goal-state.json").read_text())["checkpoints"] == [receipt]


def test_checkpoint_rejects_unspecific_bounded_stop_and_mismatched_class(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss"), run)
    with pytest.raises(ValueError, match="remaining|inventory"):
        goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path,
                               decision="bounded-stop", reason="Nothing found", next_step="Resume later")
    with pytest.raises(ValueError, match="class"):
        goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path,
                               vulnerability_class="idor", decision="map", reason="New pass",
                               next_step="Find surface")
    assert "last_checkpoint" not in json.loads((run / "goal-state.json").read_text())


@pytest.mark.parametrize(("objective", "mode"), [
    ("Find a high impact bug, skip anything previously tested", "broad-program"),
    ("Find new vulnerabilities; don't retest old issues", "broad-program"),
    ("Hunt for XSS and retest the old sanitizer bypass along the way", "broad-program"),
    ("Pull all of the JavaScript from Vimeo and then dig through legacy API endpoints and other possible "
     "locations to be able to get ATO post-XSS on Vimeo.", "broad-program"),
    ("Find an IDOR in the GraphQL parser", "broad-program"),
    ("Retest D12, then hunt for siblings", "revalidation"),
    ("Check whether the previously tested redirect is fixed", "revalidation"),
    ("Understand how the parser library handles nested tags", "technology-review"),
    ("Review the framework source code for how sessions are stored", "technology-review"),
])
def test_a_hunt_keeps_its_backlog_and_done_gate_whatever_else_it_mentions(tmp_path: Path, objective: str, mode: str) -> None:
    plan = goal.build_plan(program="example", objective=objective, lead_root=tmp_path)
    assert plan["mode"] == mode
    hunting = mode == "broad-program"
    assert (goal.HUNT_DONE_SURFACE[0] in plan["completion_contract"]) is hunting
    assert plan["leads_backlog"]["applicable"] is hunting


def test_bounded_stop_names_surfaces_nobody_gave_a_class(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find a vulnerability"), run)
    store = SurfaceCoverageStore("sample", family="web_bounty", lane="web", root_override=tmp_path / "data")
    reviewed = store.discover(kind="route", host="app.example", surface_key="GET /search", class_name="xss",
                              source_ref="recon/map.jsonl", run_id="map-1")
    store.assess(reviewed, class_name="xss", status="bounded_review", expected_fingerprint="", evidence_refs=["A-1"],
                 reason="encoded", boundary="search text", axes=["encoding"], reopen_when="a new build")
    for number in range(4):
        store.discover(kind="route", host="app.example", surface_key=f"GET /{number}",
                       source_ref="recon/map.jsonl", run_id="map-1")

    def stop(**kwargs) -> dict:
        return goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                                      decision="bounded-stop", reason="Search is covered", next_step="Resume later",
                                      inventory_refs=["recon/map.jsonl"], **kwargs)

    with pytest.raises(ValueError, match="4 mapped surface") as refused:
        stop()
    command = "brief --program sample --family web_bounty --lane web --unclassified"
    assert command in str(refused.value)
    listed = subprocess.run([sys.executable, str(SCRIPT_PATH.parents[1] / "agents/coverage.py"), *command.split(),
                             "--root", str(tmp_path / "data")], capture_output=True, text=True, check=True)
    assert len(json.loads(listed.stdout)["items"]) == 4
    receipt = stop(remaining=["four help pages have no class question; static content"])
    assert receipt["goal_outcome"] == "paused_bounded"


def test_parallel_checkpoints_all_stay_in_the_history(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find a vulnerability"), run)

    def checkpoint(number: int) -> None:
        goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data", decision="map",
                               reason=f"worker {number}", next_step="Map inputs")

    with ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(checkpoint, range(24)))
    state = json.loads((run / "goal-state.json").read_text())
    assert {row["reason"] for row in state["checkpoints"]} == {f"worker {number}" for number in range(24)}
    assert state["last_checkpoint"] == state["checkpoints"][-1]


def test_bounded_stop_cannot_hide_open_questions_behind_inventory_pointer_or_host(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss"), run)
    store = SurfaceCoverageStore("sample", family="web_bounty", lane="web", root_override=tmp_path / "data")
    store.discover(kind="route", host="docs.example", surface_key="POST /ask",
                   source_ref="recon/docs/ask.jsonl", run_id="map-1", class_name="xss")
    with pytest.raises(ValueError, match="remaining"):
        goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                               decision="bounded-stop", reason="No safe action", next_step="Resume later",
                               inventory_refs=["recon/docs/ask.jsonl"])
    with pytest.raises(ValueError, match="host"):
        goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                               host="app.example", decision="bounded-stop", reason="No action",
                               next_step="Resume later", remaining=["docs not reviewed"])
    assert "last_checkpoint" not in json.loads((run / "goal-state.json").read_text())


def test_focused_url_negative_stop_does_not_accept_unrelated_host_filter(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find XSS",
                                        url="https://app.example/comments", vulnerability_class="xss"), run)
    store = SurfaceCoverageStore("sample", family="web_bounty", lane="web", root_override=tmp_path / "data")
    store.discover(kind="route", host="app.example", surface_key="GET /comments",
                   source_ref="recon/app/comments.jsonl", run_id="map-1", class_name="xss")
    with pytest.raises(ValueError, match="host"):
        goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                               host="unrelated.example", decision="bounded-stop", reason="No safe action",
                               next_step="Resume later", remaining=["Mapping gap"])
    assert "last_checkpoint" not in json.loads((run / "goal-state.json").read_text())


def test_broad_goal_negative_stop_cannot_filter_to_one_class(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find a vulnerability"), run)
    with pytest.raises(ValueError, match="class"):
        goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path,
                               vulnerability_class="xss", decision="bounded-stop",
                               reason="No safe action", next_step="Resume later", remaining=["Other classes"])


def test_checkpoint_distinguishes_empty_ledger_from_no_matching_class(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss"), run)
    store = SurfaceCoverageStore("sample", family="web_bounty", lane="web", root_override=tmp_path / "data")
    store.discover(kind="route", host="app.example", surface_key="GET /object",
                   source_ref="recon/app/object.jsonl", run_id="map-1", class_name="idor")
    receipt = goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                                     decision="map", reason="No XSS question", next_step="Map render consumers")
    assert receipt["inventory_state"] == "no_matching_questions"
    assert receipt["coverage"]["total"] == 0
    assert receipt["coverage"]["unfiltered_total"] == 1


def test_checkpoint_atomic_failure_keeps_prior_state_and_no_second_journal(tmp_path: Path, monkeypatch) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss"), run)
    original = (run / "goal-state.json").read_bytes()

    def fail_replace(*args):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(goal.os, "replace", fail_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path,
                               decision="map", reason="Missing inventory", next_step="Map consumers")
    assert (run / "goal-state.json").read_bytes() == original
    assert not (run / "goal-checkpoints.jsonl").exists()
    assert not list(run.glob(".goal-state-*"))


def test_checkpoint_serialization_failure_cleans_temp_and_keeps_prior_state(tmp_path: Path, monkeypatch) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss"), run)
    original = (run / "goal-state.json").read_bytes()
    with monkeypatch.context() as context:
        context.setattr(goal.json, "dumps", lambda *a, **k: (_ for _ in ()).throw(OSError("serialization failed")))
        with pytest.raises(OSError, match="serialization failed"):
            goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path,
                                   decision="map", reason="Missing inventory", next_step="Map consumers")
    assert (run / "goal-state.json").read_bytes() == original
    assert not list(run.glob(".goal-state-*"))


def test_second_checkpoint_preserves_run_local_history(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find XSS", vulnerability_class="xss"), run)
    first = goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path,
                                   decision="map", reason="Inventory missing", next_step="Map contexts")
    second = goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path,
                                    decision="unblock", reason="Challenge blocks reply", next_step="Resolve owned challenge")
    state = json.loads((run / "goal-state.json").read_text())
    assert state["checkpoints"] == [first, second]
    assert state["last_checkpoint"] == second


def test_broad_goal_receipt_retains_class_for_same_surface_questions(tmp_path: Path) -> None:
    run = tmp_path / "run"
    goal.initialize_run(goal.build_plan(program="sample", objective="Find a vulnerability"), run)
    store = SurfaceCoverageStore("sample", family="web_bounty", lane="web", root_override=tmp_path / "data")
    surface_id = store.discover(kind="route", host="app.example", surface_key="GET /preview",
                                input_key="id", consumer="preview", source_ref="recon/app/preview.jsonl",
                                run_id="map-1", class_name="xss")
    store.discover(kind="route", host="app.example", surface_key="GET /preview",
                   input_key="id", consumer="preview", source_ref="recon/app/preview.jsonl",
                   run_id="map-1", class_name="idor")
    stream = tmp_path / "data/web_bounty/sample/web/attempts/_runs/app/attempts.jsonl"
    stream.parent.mkdir(parents=True)
    stream.write_text(json.dumps({**ATTEMPT, "attempt_id": "A-3"}) + "\n")
    store.assess(surface_id, class_name="idor", status="blocked", expected_fingerprint="",
                 reason="second principal unavailable", reopen_when="owned second principal available",
                 evidence_refs=["attempt:app:A-3"])
    receipt = goal.record_checkpoint(run, family="web_bounty", lane="web", root=tmp_path / "data",
                                     decision="map", reason="More consumers remain", next_step="Map inputs")
    assert {(item["surface_id"], item["class_name"], item["status"])
            for item in receipt["coverage"]["items"]} == {
                (surface_id, "idor", "blocked"), (surface_id, "xss", "no_assessment")}
