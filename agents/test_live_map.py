from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from agents.live_map import (
    DOM_CONTROL_CONSTRAINT_DEFAULTS,
    build_handoffs,
    dom_control_id,
    ensure_map,
    ingest_observations,
    main,
    map_paths,
    read_jsonl,
    surface_node_id,
    write_surface_bundle,
)


def test_live_map_ingests_routes_and_derives_access_control_handoff(tmp_path: Path) -> None:
    counts = ingest_observations(
        "demo",
        [
            {
                "type": "route",
                "method": "GET",
                "url": "https://target.example/my-account?id=wiener",
                "status": 200,
                "auth_state": "user:wiener",
                "title": "My account",
            }
        ],
        source="browser",
        shared_base=tmp_path,
        run_id="browser-smoke",
    )

    paths = map_paths("demo", shared_base=tmp_path)

    assert counts["routes"] == 1
    routes = read_jsonl(paths.routes)
    assert routes[0]["tags"] == ["object-reference"]
    objects = read_jsonl(paths.objects)
    assert objects[0]["kind"] == "id"
    hypotheses = read_jsonl(paths.hypotheses)
    assert hypotheses[0]["lane"] == "access-control:horizontal"

    packets = build_handoffs("demo", shared_base=tmp_path)

    assert len(packets) == 1
    payload = json.loads(packets[0].read_text(encoding="utf-8"))
    assert payload["skill"] == "access-control"
    assert payload["routes"][0]["url"] == "https://target.example/my-account?id=wiener"
    assert payload["instructions"][0] == "Do not assume the vulnerability class is proven."


def test_live_map_dedupes_same_route_auth_state(tmp_path: Path) -> None:
    observations = [
        {
            "type": "route",
            "method": "GET",
            "url": "https://target.example/projects/123?workspace_id=abc",
            "auth_state": "user:a",
        }
    ]

    ingest_observations("demo", observations, source="proxy", shared_base=tmp_path)
    ingest_observations("demo", observations, source="proxy", shared_base=tmp_path)

    paths = ensure_map("demo", shared_base=tmp_path)
    assert len(read_jsonl(paths.routes)) == 1
    hypotheses = read_jsonl(paths.hypotheses)
    lanes = {row["lane"] for row in hypotheses}
    assert "access-control:horizontal" in lanes
    assert "access-control:tenant" in lanes


def _route(url: str, **extra) -> dict:
    return {"type": "route", "method": "GET", "url": url, "auth_state": "user:a", **extra}


def test_later_sighting_updates_the_known_route(tmp_path: Path) -> None:
    url = "https://target.example/api/profile?userId="
    ingest_observations("demo", [_route(url + "1", status=403, notes="blocked", observed_at="2026-12-01T00:00:00Z")],
                        source="proxy", shared_base=tmp_path)
    counts = ingest_observations(
        "demo", [_route(url + "2", status=200, notes="opens after invite", observed_at="2026-12-02T00:00:00Z")],
        source="proxy", shared_base=tmp_path)

    paths = map_paths("demo", shared_base=tmp_path)
    (route,) = read_jsonl(paths.routes)
    assert counts["routes_updated"] == 1
    assert "demo" in paths.summary.read_text(encoding="utf-8").splitlines()[0]
    assert (route["status"], route["earlier_statuses"]) == (200, [403])
    assert route["notes"] == "blocked\nopens after invite"
    assert (route["observed_at"], route["last_observed_at"]) == ("2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z")
    assert {row["value_hint"] for row in read_jsonl(paths.objects)} == {"1", "2"}
    (packet,) = build_handoffs("demo", shared_base=tmp_path)
    assert {row["value_hint"] for row in json.loads(packet.read_text())["objects"]} == {"1", "2"}

    # An older sighting that arrives late does not replace the current status, and a repeat changes nothing.
    ingest_observations("demo", [_route(url + "2", status=500, observed_at="2026-11-30T00:00:00Z")],
                        source="proxy", shared_base=tmp_path)
    (route,) = read_jsonl(paths.routes)
    assert (route["status"], route["earlier_statuses"]) == (200, [403, 500])
    before = paths.routes.read_text()
    ingest_observations("demo", [_route(url + "2", status=200, observed_at="2026-12-02T00:00:00Z")],
                        source="proxy", shared_base=tmp_path)
    assert paths.routes.read_text() == before


@pytest.mark.parametrize("key,lanes", [
    ("userId", {"access-control:horizontal"}),
    ("accountID", {"access-control:horizontal"}),
    ("workspaceId", {"access-control:horizontal", "access-control:tenant"}),
    ("isAdmin", {"access-control:vertical"}),
    ("valid", set()),
    ("gridSize", set()),
])
def test_camel_case_keys_are_recognised(tmp_path: Path, key: str, lanes: set) -> None:
    ingest_observations("demo", [_route(f"https://target.example/x?{key}=7")], source="proxy", shared_base=tmp_path)
    assert {row["lane"] for row in read_jsonl(map_paths("demo", shared_base=tmp_path).hypotheses)} == lanes


def test_every_candidate_gets_a_packet_unless_limited(tmp_path: Path, capsys) -> None:
    ingest_observations("demo", [_route(f"https://target.example/p{i}?id=1") for i in range(12)],
                        source="proxy", shared_base=tmp_path)
    assert len(build_handoffs("demo", shared_base=tmp_path)) == 12
    assert main(["--shared-base", str(tmp_path), "build-handoffs", "demo", "--limit", "5"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["candidates"] == 12
    assert "wrote 5 of 12" in captured.err


def test_live_map_accepts_manual_flow_records(tmp_path: Path) -> None:
    counts = ingest_observations(
        "demo",
        [
            {
                "type": "flow",
                "name": "login",
                "flow_type": "auth",
                "entry_url": "https://target.example/login",
                "auth_state": "anonymous",
            }
        ],
        source="manual",
        shared_base=tmp_path,
    )

    paths = map_paths("demo", shared_base=tmp_path)

    assert counts["flows"] == 1
    flow = read_jsonl(paths.flows)[0]
    assert flow["id"] == "F0001"
    assert flow["source"] == "manual"


def test_live_map_blind_mode_redacts_route_hints_and_adds_browser_redaction(tmp_path: Path) -> None:
    ingest_observations(
        "demo",
        [
            {
                "type": "route",
                "method": "GET",
                "url": "https://target.example/admin",
                "status": 200,
                "auth_state": "user:wiener",
                "title": "Lab: Multi-step process with no access control on one step",
                "notes": "Top-left lab banner exposed the expected vulnerability.",
            },
            {
                "type": "hypothesis",
                "lane": "access-control:vertical",
                "summary": "Observed an administrator-only route while authenticated as low privilege.",
                "recommended_skill": "access-control",
                "recommended_pack": "vertical",
                "source_route_ids": ["R0001"],
                "source_object_ids": [],
                "status": "candidate",
            },
        ],
        source="browser",
        shared_base=tmp_path,
    )

    packets = build_handoffs("demo", shared_base=tmp_path, blind_mode=True)

    payload = json.loads(packets[0].read_text(encoding="utf-8"))
    route = payload["routes"][0]
    assert payload["blind_mode"]["enabled"] is True
    assert "document.title" in payload["blind_mode"]["browser_redaction_js"]
    assert any("same-origin links only" in rule for rule in payload["blind_mode"]["rules"])
    assert payload["instructions"][0].startswith("Blind mode is active")
    assert route["blind_mode_redacted"] is True
    assert "title" not in route
    assert "notes" not in route


def test_live_map_blind_mode_redacts_stored_map_hints(tmp_path: Path) -> None:
    ingest_observations(
        "demo",
        [
            {
                "type": "route",
                "method": "GET",
                "url": "https://target.example/admin",
                "title": "Lab: Referer-based access control",
                "notes": "Training banner revealed the expected bug.",
            },
            {
                "type": "hypothesis",
                "lane": "access-control:vertical",
                "summary": "Referer-based access control lab title leak.",
                "recommended_skill": "access-control",
                "recommended_pack": "vertical",
                "source_route_ids": ["R0001"],
                "source_object_ids": [],
                "status": "candidate",
            },
        ],
        source="browser",
        shared_base=tmp_path,
        blind_mode=True,
        run_id="blind-ingest",
    )

    paths = map_paths("demo", shared_base=tmp_path)
    route = read_jsonl(paths.routes)[0]
    hypothesis = read_jsonl(paths.hypotheses)[0]
    log_entry = read_jsonl(paths.ingestion_log)[0]

    assert route["blind_mode_redacted"] is True
    assert "title" not in route
    assert "notes" not in route
    assert hypothesis["blind_mode_redacted"] is True
    assert hypothesis["summary"] == "Blind-mode candidate generated from runtime observations."
    assert "Referer" not in json.dumps(hypothesis)
    assert log_entry["blind_mode"] is True


def test_live_map_creates_dom_surface_artifacts(tmp_path: Path) -> None:
    paths = ensure_map("demo", shared_base=tmp_path)

    assert paths.surface_nodes == paths.root / "surface-nodes.jsonl"
    assert paths.dom_controls == paths.root / "dom-controls.jsonl"
    assert paths.surface_nodes.exists()
    assert paths.dom_controls.exists()

    manifest = json.loads(paths.manifest.read_text(encoding="utf-8"))
    assert manifest["version"] == 2
    assert manifest["artifacts"]["surface_nodes"] == "surface-nodes.jsonl"
    assert manifest["artifacts"]["dom_controls"] == "dom-controls.jsonl"

    summary = paths.summary.read_text(encoding="utf-8")
    assert "- surface_nodes: 0" in summary
    assert "- dom_controls: 0" in summary


def test_surface_ids_are_deterministic() -> None:
    expected = "SN-" + hashlib.sha1(
        b"www.example.com|/settings/people|invite-dialog|user:blue"
    ).hexdigest()[:12]
    node_id = surface_node_id(
        "WWW.Example.COM",
        "/settings/people?tab=people",
        "invite-dialog",
        "user:blue",
    )
    assert node_id == expected
    assert node_id.startswith("SN-")
    assert len(node_id) == 15
    assert node_id != surface_node_id(
        "www.example.com", "/settings/people", "invite-dialog", "user:green"
    )
    assert surface_node_id("www.canva.com", "/design/DAGabc123XYZ/edit", "share") == surface_node_id(
        "www.canva.com", "/design/DAFxyz987QRS/edit", "share"
    )

    control_id = dom_control_id(
        node_id,
        tag="INPUT",
        input_type="CHECKBOX",
        role="checkbox",
        name=None,
        dom_id=None,
        data_testid=None,
        selector="form > input:nth-of-type(2)",
    )
    assert control_id == dom_control_id(
        node_id,
        tag="input",
        input_type="checkbox",
        role="checkbox",
        selector="form > input:nth-of-type(2)",
    )
    assert control_id.startswith("DC-")
    assert len(control_id) == 15
    assert control_id != dom_control_id(
        node_id,
        tag="input",
        input_type="checkbox",
        role="checkbox",
        occurrence=1,
        selector="form > input:nth-of-type(2)",
    )
    assert control_id != dom_control_id(
        node_id,
        tag="input",
        input_type="checkbox",
        role="checkbox",
        selector="form > input:nth-of-type(3)",
    )


def test_live_map_ingests_surface_nodes_and_dom_controls(tmp_path: Path) -> None:
    node_id = surface_node_id("www.example.com", "/settings/people", "root", "user:blue")
    node_row = {
        "type": "surface-node",
        "host": "WWW.Example.com",
        "path": "/settings/people?tab=people",
        "url": "https://www.example.com/settings/people",
        "kind": "route-root",
        "state_key": "root",
        "auth_state": "user:blue",
        "observed_at": "2026-12-22T12:00:00Z",
        "loaded_js_chunks": ["https://www.example.com/app.js"],
        "frame_gaps": [],
    }
    control_row = {
        "type": "dom-control",
        "surface_node_id": node_id,
        "kind": "input",
        "tag": "input",
        "input_type": "checkbox",
        "ordinal": 0,
        "selector": "form > input",
    }

    counts = ingest_observations(
        "demo",
        [node_row, control_row],
        source="browser",
        shared_base=tmp_path,
        run_id="run-1",
    )

    paths = map_paths("demo", shared_base=tmp_path)
    assert counts["surface_nodes"] == 1
    assert counts["dom_controls"] == 1
    node = read_jsonl(paths.surface_nodes)[0]
    assert node["id"] == node_id
    assert node["host"] == "www.example.com"
    assert node["path"] == "/settings/people"
    assert node["path_key"] == "/settings/people"
    assert node["state_path"] == ["/settings/people", "root"]
    assert node["route_id"] == "R0001"
    assert node["route_identity"] == "GET www.example.com/settings/people?"
    assert node["loaded_js_chunks"] == ["https://www.example.com/app.js"]
    assert node["parent_id"] is None
    assert node["observed_by"] == {"agent_id": None, "run_id": "run-1"}

    route = read_jsonl(paths.routes)[0]
    assert route["id"] == "R0001"
    assert route["identity"] == node["route_identity"]
    assert route["auth_state"] == "user:blue"

    control = read_jsonl(paths.dom_controls)[0]
    assert control["id"] == dom_control_id(
        node_id,
        tag="input",
        input_type="checkbox",
        selector="form > input",
    )
    assert control["surface_node_id"] == node_id
    assert control["constraints"] == DOM_CONTROL_CONSTRAINT_DEFAULTS
    assert isinstance(control["observed_at"], str) and control["observed_at"]

    summary = paths.summary.read_text(encoding="utf-8")
    assert "- routes: 1" in summary
    assert "- surface_nodes: 1" in summary
    assert "- dom_controls: 1" in summary

    ingest_observations(
        "demo",
        [{**node_row, "observed_at": "2026-12-22T12:05:00Z"}],
        source="browser",
        shared_base=tmp_path,
    )
    nodes = read_jsonl(paths.surface_nodes)
    assert len(nodes) == 2
    assert [row["id"] for row in nodes] == [node_id, node_id]
    assert nodes[-1]["observed_at"] == "2026-12-22T12:05:00Z"
    assert len(read_jsonl(paths.routes)) == 1


def test_live_map_preserves_explicit_surface_ids(tmp_path: Path) -> None:
    node_id = "SN-123456789abc"
    control_id = "DC-123456789abc"
    ingest_observations(
        "demo",
        [
            {
                "type": "surface-node",
                "id": node_id,
                "host": "www.example.com",
                "path": "/settings",
                "url": "https://www.example.com/settings",
                "kind": "route-root",
                "state_key": "root",
                "observed_at": "2026-12-22T12:00:00Z",
            },
            {
                "type": "dom-control",
                "id": control_id,
                "surface_node_id": node_id,
                "kind": "button",
                "tag": "button",
                "ordinal": 0,
            },
        ],
        source="browser",
        shared_base=tmp_path,
    )
    paths = map_paths("demo", shared_base=tmp_path)
    assert read_jsonl(paths.surface_nodes)[0]["id"] == node_id
    assert read_jsonl(paths.dom_controls)[0]["id"] == control_id


def test_live_map_validates_surface_rows_and_parent_ids(tmp_path: Path) -> None:
    parent_id = surface_node_id("www.example.com", "/settings/people", "root", "user:blue")
    parent = {
        "type": "surface-node",
        "host": "www.example.com",
        "path": "/settings/people",
        "url": "https://www.example.com/settings/people",
        "kind": "route-root",
        "state_key": "root",
        "auth_state": "user:blue",
        "observed_at": "2026-12-22T12:00:00Z",
    }
    child = {
        **parent,
        "kind": "subsurface",
        "state_key": "invite-dialog",
        "parent_id": parent_id,
        "observed_at": "2026-12-22T12:01:00Z",
    }

    with pytest.raises(ValueError, match="parent_id"):
        ingest_observations("demo", [child], source="browser", shared_base=tmp_path)

    ingest_observations(
        "demo", [parent, child], source="browser", shared_base=tmp_path
    )
    paths = map_paths("demo", shared_base=tmp_path)
    nodes = read_jsonl(paths.surface_nodes)
    assert len(nodes) == 2
    assert nodes[0]["id"] == parent_id
    assert nodes[1]["parent_id"] == parent_id
    assert nodes[1]["id"] == surface_node_id(
        "www.example.com", "/settings/people", "invite-dialog", "user:blue"
    )

    with pytest.raises(ValueError, match="unsupported observation source"):
        ingest_observations(
            "demo", [parent], source="not-a-source", shared_base=tmp_path
        )
    with pytest.raises(ValueError, match="surface-node requires non-empty url"):
        ingest_observations(
            "demo",
            [{key: value for key, value in parent.items() if key != "url"}],
            source="browser",
            shared_base=tmp_path,
        )
    with pytest.raises(ValueError, match="invalid surface-node kind"):
        ingest_observations(
            "demo",
            [{**parent, "kind": "dialog"}],
            source="browser",
            shared_base=tmp_path,
        )
    with pytest.raises(ValueError, match="observed_at"):
        ingest_observations(
            "demo",
            [{key: value for key, value in parent.items() if key != "observed_at"}],
            source="browser",
            shared_base=tmp_path,
        )
    with pytest.raises(ValueError, match="requires non-empty tag"):
        ingest_observations(
            "demo",
            [
                {
                    "type": "dom-control",
                    "surface_node_id": parent_id,
                    "kind": "input",
                }
            ],
            source="browser",
            shared_base=tmp_path,
        )
    with pytest.raises(ValueError, match="invalid dom-control kind"):
        ingest_observations(
            "demo",
            [
                {
                    "type": "dom-control",
                    "surface_node_id": parent_id,
                    "kind": "widget",
                    "tag": "div",
                }
            ],
            source="browser",
            shared_base=tmp_path,
        )


def _bundle_node(state_key: str, observed_at: str) -> dict:
    return {
        "schema": "bbh.surface-node/1",
        "type": "surface-node",
        "host": "www.example.com",
        "path": "/settings",
        "url": "https://www.example.com/settings",
        "kind": "route-root",
        "name": f"Settings {state_key}",
        "state_key": state_key,
        "observed_at": observed_at,
        "auth_state": "user:blue",
    }


def _bundle_control(surface_node_id_value: str, ordinal: int) -> dict:
    return {
        "surface_node_id": surface_node_id_value,
        "kind": "input",
        "tag": "input",
        "input_type": "text",
        "ordinal": ordinal,
        "selector": f"form > input:nth-of-type({ordinal + 1})",
        "visible": True,
    }


def test_write_surface_bundle_rejects_missing_parent_and_bad_control(tmp_path: Path) -> None:
    missing_parent = {
        **_bundle_node("child", "2026-12-22T12:00:00Z"),
        "kind": "subsurface",
        "parent_id": "SN-000000000000",
    }
    with pytest.raises(ValueError, match="parent_id"):
        write_surface_bundle("demo", missing_parent, [], shared_base=tmp_path)

    node = _bundle_node("root", "2026-12-22T12:00:00Z")
    with pytest.raises(ValueError, match="surface_node_id not found"):
        write_surface_bundle(
            "demo",
            node,
            [{**_bundle_control("SN-000000000000", 0)}],
            shared_base=tmp_path,
        )


def test_write_surface_bundle_locks_concurrent_appends(tmp_path: Path) -> None:
    ensure_map("demo", shared_base=tmp_path)
    seed = _bundle_node("root", "2026-12-22T12:00:00Z")
    seed["id"] = surface_node_id("www.example.com", "/settings", "root", "user:blue")
    seed_result = write_surface_bundle(
        "demo",
        seed,
        [_bundle_control(seed["id"], 0)],
        shared_base=tmp_path,
        run_id="seed",
    )
    assert seed_result["route_id"] == "R0001"
    assert seed_result["route_created"] is True

    def write_one(index: int) -> dict:
        node = _bundle_node(f"state-{index}", f"2026-12-22T12:{index:02d}:00Z")
        node_id = surface_node_id(
            node["host"], node["path"], node["state_key"], node["auth_state"]
        )
        controls = [
            _bundle_control(node_id, 0),
            _bundle_control(node_id, 1),
        ]
        return write_surface_bundle(
            "demo",
            node,
            controls,
            shared_base=tmp_path,
            run_id=f"run-{index}",
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(write_one, range(12)))

    paths = map_paths("demo", shared_base=tmp_path)
    nodes = read_jsonl(paths.surface_nodes)
    controls = read_jsonl(paths.dom_controls)
    routes = read_jsonl(paths.routes)
    assert len(nodes) == 13
    assert len(controls) == 25
    assert all(result["route_id"] == "R0001" for result in results)
    assert all(node["route_id"] == "R0001" for node in nodes)
    assert len(routes) == 1
    assert len({node["id"] for node in nodes}) == 13
    node_ids = {node["id"] for node in nodes}
    assert all(control["surface_node_id"] in node_ids for control in controls)
    lines = paths.surface_nodes.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 13
    assert all(isinstance(json.loads(line), dict) for line in lines)
    control_lines = paths.dom_controls.read_text(encoding="utf-8").splitlines()
    assert len(control_lines) == 25
    assert all(isinstance(json.loads(line), dict) for line in control_lines)
    summary = paths.summary.read_text(encoding="utf-8")
    assert "- surface_nodes: 13" in summary
    assert "- dom_controls: 25" in summary


def test_live_map_blind_mode_redacts_surface_and_dom_control_hints(tmp_path: Path) -> None:
    node_id = surface_node_id("www.example.com", "/settings/people", "root", "user:blue")
    node = {
        "type": "surface-node",
        "host": "www.example.com",
        "path": "/settings/people",
        "url": "https://www.example.com/settings/people",
        "kind": "route-root",
        "name": "Lab: Secret Lab Title",
        "notes": "lab hint solution",
        "title": "Lab: Secret Lab Title",
        "description": "lab hint solution",
        "state_key": "root",
        "trigger": ["click Lab solution"],
        "auth_state": "user:blue",
        "observed_at": "2026-12-22T12:00:00Z",
    }
    control = {
        "type": "dom-control",
        "surface_node_id": node_id,
        "kind": "input",
        "tag": "input",
        "label": "Submit lab answer",
        "placeholder": "lab hint",
        "description": "lab hint",
        "selector": "form > input",
    }
    ingest_observations(
        "demo",
        [node, control],
        source="browser",
        shared_base=tmp_path,
        blind_mode=True,
    )

    paths = map_paths("demo", shared_base=tmp_path)
    stored_node = read_jsonl(paths.surface_nodes)[0]
    stored_control = read_jsonl(paths.dom_controls)[0]
    assert stored_node["blind_mode_redacted"] is True
    assert stored_node["name"] == "root"
    assert stored_node.get("notes") is None
    assert stored_node["trigger"] == []
    assert stored_control["blind_mode_redacted"] is True
    assert stored_control["label"] is None
    assert stored_control["placeholder"] is None
    assert "Secret Lab" not in json.dumps([stored_node, stored_control])
    assert "lab hint" not in json.dumps([stored_node, stored_control])
    assert "Secret Lab" not in read_jsonl(paths.routes)[0].get("title", "")


def test_live_map_ingest_rejects_orphan_dom_control(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="surface_node_id not found"):
        ingest_observations(
            "demo",
            [
                {
                    "type": "dom-control",
                    "surface_node_id": "SN-000000000000",
                    "kind": "input",
                    "tag": "input",
                }
            ],
            source="browser",
            shared_base=tmp_path,
        )


def test_live_map_recovers_from_corrupt_or_non_object_manifest(tmp_path: Path) -> None:
    paths = ensure_map("demo", shared_base=tmp_path)
    for corrupt in ("{truncated", "[]", "null"):
        paths.manifest.write_text(corrupt, encoding="utf-8")
        recovered = ensure_map("demo", shared_base=tmp_path)
        manifest = json.loads(recovered.manifest.read_text(encoding="utf-8"))
        assert isinstance(manifest, dict)
        assert manifest["version"] == 2
        assert manifest["artifacts"]["surface_nodes"] == "surface-nodes.jsonl"
    paths.manifest.write_bytes(b"\xff\xfe")
    recovered = ensure_map("demo", shared_base=tmp_path)
    manifest = json.loads(recovered.manifest.read_text(encoding="utf-8"))
    assert isinstance(manifest, dict)
    assert manifest["version"] == 2


def test_live_map_normalizes_explicit_port_route_host() -> None:
    from agents.live_map import route_record

    route = route_record(
        route_id="R0001",
        url="http://127.0.0.1:8080/settings/people",
        auth_state="user:blue",
    )
    assert route["host"] == "127.0.0.1"
    assert route["identity"] == "GET 127.0.0.1:8080/settings/people?"


def test_write_surface_bundle_concurrent_distinct_routes_keep_unique_ids(tmp_path: Path) -> None:
    def write_route(index: int) -> dict:
        node = {
            "type": "surface-node",
            "host": "www.example.com",
            "path": f"/area-{index}",
            "url": f"https://www.example.com/area-{index}",
            "kind": "route-root",
            "state_key": "root",
            "auth_state": "user:blue",
            "observed_at": f"2026-12-22T12:0{index}:00Z",
        }
        return write_surface_bundle(
            "demo",
            node,
            [],
            shared_base=tmp_path / "shared",
            run_id=f"run-{index}",
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(write_route, range(4)))

    paths = map_paths("demo", shared_base=tmp_path / "shared")
    assert len(results) == 4
    assert len({result["route_id"] for result in results}) == 4
    routes = read_jsonl(paths.routes)
    assert len(routes) == 4
    assert len({route["id"] for route in routes}) == 4


def test_new_js_chunks_credit_the_state_that_loaded_them(tmp_path: Path) -> None:
    def capture(state: str, chunks: list[str], document: str, **extra) -> dict:
        node = {
            **_bundle_node(state, "2026-12-22T12:00:00Z"),
            "loaded_js_chunks": [f"https://static.example/{chunk}.js" for chunk in chunks],
            "document_id": document,
            **extra,
        }
        return write_surface_bundle("demo", node, [], shared_base=tmp_path)["surface_node"]

    dialog_chunk = ["https://static.example/dialog.js"]
    root = capture("root", ["app"], "load-1")
    assert (root["new_js_chunks"], root["chunk_baseline"]) == (None, None)

    dialog = capture("dialog", ["app", "dialog"], "load-1")
    assert (dialog["new_js_chunks"], dialog["chunk_baseline"]) == (dialog_chunk, "page-load")
    # Scripts stay loaded, so the next state still lists the dialog's chunk but did not add it.
    billing = capture("billing", ["app", "dialog", "billing"], "load-1")
    assert billing["new_js_chunks"] == ["https://static.example/billing.js"]
    # Going back to a state must not hand it chunks that another state loaded meanwhile.
    assert capture("dialog", ["app", "dialog", "billing"], "load-1")["new_js_chunks"] == dialog_chunk
    assert capture("root", ["app", "dialog", "billing"], "load-1")["new_js_chunks"] == []

    reloaded = capture("dialog", ["app", "dialog"], "load-2", parent_id=root["id"])
    assert (reloaded["new_js_chunks"], reloaded["chunk_baseline"]) == (dialog_chunk, "parent")
