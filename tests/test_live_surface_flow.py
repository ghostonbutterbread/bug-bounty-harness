from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = "demo"


def run_json(script: str, *args: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(ROOT / script), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def payload(root_url: bool, label: str, control_name: str) -> dict:
    return {
        "url": "https://www.canva.com/settings/people",
        "title": "People - Canva",
        "observed_at": "2026-12-22T12:00:00Z",
        "controls": [
            {
                "tag": "input",
                "type": "email",
                "role": "textbox",
                "name": control_name,
                "label": label,
                "selector": f'form > input[name="{control_name}"]',
                "frame": "top",
                "shadow_path": [],
                "visible": True,
                "ordinal": 0,
                "constraints": {"required": True, "maxlength": 120},
            },
            {
                "tag": "input",
                "type": "checkbox",
                "role": "checkbox",
                "selector": None,
                "frame": "top",
                "shadow_path": [],
                "visible": True,
                "ordinal": 1,
            },
        ],
        "loaded_js_chunks": [
            f"https://static.canva.com/web/{label.replace(' ', '-').lower()}.js"
        ],
        "frame_gaps": [],
    }


def test_capture_surface_need_fulfill_and_surface_index(tmp_path: Path) -> None:
    family_root = tmp_path / "web_bounty"
    lane = family_root / PROGRAM / "web"
    payload_dir = tmp_path / "payloads"
    payload_dir.mkdir()
    root_file = payload_dir / "root.json"
    child_file = payload_dir / "child.json"
    root_file.write_text(json.dumps(payload(True, "People root", "search")), encoding="utf-8")
    child_file.write_text(json.dumps(payload(False, "Invite dialog", "invite_email")), encoding="utf-8")

    root_capture = run_json(
        "agents/dom_surface.py",
        "capture",
        "--full",
        "--program",
        PROGRAM,
        "--shared-base",
        str(family_root),
        "--payload-file",
        str(root_file),
        "--name",
        "People settings",
        "--kind",
        "route-root",
        "--state-key",
        "root",
        "--auth-state",
        "user:blue",
        "--role",
        "owner",
        "--agent-id",
        "coord",
        "--run-id",
        "run-1",
    )
    root_id = root_capture["surface_node_id"]
    assert root_capture["route_id"] == "R0001"
    assert root_capture["counts"]["surface_nodes"] == 1
    assert root_capture["counts"]["dom_controls"] == 2

    created = run_json(
        "agents/live_needs.py",
        "--root",
        str(tmp_path),
        "create",
        "--program",
        PROGRAM,
        "--kind",
        "dom-state",
        "--title",
        "Capture invite dialog",
        "--question",
        "Which controls are in the invite dialog?",
        "--done-when",
        "The dialog state and controls are captured under the People route.",
        "--target-json",
        json.dumps({"host": "www.canva.com", "route": "/settings/people", "state_key": "invite-dialog"}),
        "--created-by",
        "hunter-a",
        "--run-id",
        "run-1",
    )
    need_id = created["need_id"]
    assert created["status"] == "queued"
    claim = run_json(
        "agents/live_needs.py",
        "--root",
        str(tmp_path),
        "claim",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--agent-id",
        "looker-a",
        "--run-id",
        "run-2",
    )
    assert claim["status"] == "claimed"

    child_capture = run_json(
        "agents/dom_surface.py",
        "capture",
        "--full",
        "--program",
        PROGRAM,
        "--shared-base",
        str(family_root),
        "--payload-file",
        str(child_file),
        "--name",
        "Invite dialog",
        "--kind",
        "subsurface",
        "--parent-id",
        root_id,
        "--state-key",
        "invite-dialog",
        "--trigger",
        "click Invite people",
        "--auth-state",
        "user:blue",
        "--role",
        "owner",
        "--source-need-id",
        need_id,
        "--agent-id",
        "looker",
        "--run-id",
        "run-2",
    )
    child_id = child_capture["surface_node_id"]
    child_control = child_capture["dom_control_ids"][0]
    assert child_id != root_id
    assert child_capture["surface_node"]["parent_id"] == root_id
    assert child_capture["surface_node"]["source_need_id"] == need_id
    assert child_capture["controls"][0]["source_need_id"] == need_id
    assert child_capture["route_id"] == "R0001"
    fulfilled = run_json(
        "agents/live_needs.py",
        "--root",
        str(tmp_path),
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        claim["claim_token"],
        "--outcome",
        "fulfilled",
        "--surface-node",
        child_id,
        "--dom-control",
        child_control,
        "--matched-assertion",
        "Invite dialog captured with its email control",
        "--observed-build",
        "20261222-test",
        "--auth-state",
        "user:blue",
    )
    assert fulfilled["status"] == "fulfilled"
    assert fulfilled["receipt"]["surface_nodes"] == [child_id]
    assert fulfilled["receipt"]["dom_controls"] == [child_control]
    consumed = run_json(
        "agents/live_needs.py",
        "--root",
        str(tmp_path),
        "consume",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--actor",
        "hunter-a",
        "--run-id",
        "run-1",
    )
    assert consumed["status"] == "consumed"

    build = run_json(
        "scripts/surface_index.py",
        "build",
        "--root",
        str(lane),
    )
    assert build["counts"]["fields"] >= 3
    assert build["counts"]["edges"] >= 5
    sources = {
        row["source_id"]: row
        for row in json.loads((Path(build["out_dir"]) / "sources.json").read_text(encoding="utf-8"))
    }
    assert sources["app.surface_nodes"]["loaded"] == 1
    assert sources["app.dom_controls"]["loaded"] == 1

    query = run_json(
        "scripts/surface_index.py",
        "query",
        "--root",
        str(lane),
        "--view",
        "xss",
        "--host",
        "www.canva.com",
        "--limit",
        "50",
        "--json",
    )
    result_ids = {row["location_id"] for row in query["results"]}
    assert f"surface:{child_id}" in result_ids
    assert f"dom_control:{child_control}" in result_ids

    packet = run_json(
        "scripts/surface_index.py",
        "packet",
        "--root",
        str(lane),
        "--seed",
        child_id,
        "--json",
    )
    assert packet["location"]["location_id"] == f"surface:{child_id}"
    related = set(packet["related_location_ids"])
    assert f"surface:{root_id}" in related
    assert f"route:www.canva.com:/settings/people" in related
    assert f"dom_control:{child_control}" in related
    relations = {edge["relation"] for edge in packet["edges"]}
    assert "parent_of" in relations
    assert "contains_control" in relations


def test_surface_with_explicit_port_is_indexed(tmp_path: Path) -> None:
    family_root = tmp_path / "web_bounty"
    lane = family_root / PROGRAM / "web"
    payload_file = tmp_path / "port-payload.json"
    payload_file.write_text(
        json.dumps(
            {
                "url": "http://127.0.0.1:8080/settings/people",
                "title": "Local test page",
                "observed_at": "2026-12-22T12:00:00Z",
                "controls": [
                    {
                        "tag": "input",
                        "type": "search",
                        "name": "q",
                        "label": "Search",
                        "selector": "input[name=\"q\"]",
                        "frame": "top",
                        "visible": True,
                        "ordinal": 0,
                    }
                ],
                "loaded_js_chunks": [],
                "frame_gaps": [],
            }
        ),
        encoding="utf-8",
    )
    capture = run_json(
        "agents/dom_surface.py",
        "capture",
        "--full",
        "--program",
        PROGRAM,
        "--shared-base",
        str(family_root),
        "--payload-file",
        str(payload_file),
        "--name",
        "Local people",
        "--kind",
        "route-root",
        "--state-key",
        "root",
        "--auth-state",
        "user:blue",
        "--agent-id",
        "coord",
        "--run-id",
        "run-port",
    )
    assert capture["surface_node"]["host"] == "127.0.0.1"
    build = run_json("scripts/surface_index.py", "build", "--root", str(lane))
    sources = {
        row["source_id"]: row
        for row in json.loads((Path(build["out_dir"]) / "sources.json").read_text(encoding="utf-8"))
    }
    assert sources["app.surface_nodes"]["loaded"] == 1
    query = run_json(
        "scripts/surface_index.py",
        "query",
        "--root",
        str(lane),
        "--view",
        "xss",
        "--host",
        "127.0.0.1",
        "--limit",
        "50",
        "--json",
    )
    result_ids = {row["location_id"] for row in query["results"]}
    assert f"surface:{capture['surface_node_id']}" in result_ids
