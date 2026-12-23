"""Offline tests for the bounded surface decision packet."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from agents.attempts import append_attempt, resolve_attempts_path
from agents.controls import ControlStore
from agents.leads import build_lead_body
from agents.map_store import MapStore
from agents.storage_resolver import resolve_storage
from agents.surface_coverage import SurfaceCoverageStore
from agents.surface_packet import build_packet, render_markdown

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "surface_packet.py"
URL = "https://app.example.com/comments/new"


@pytest.fixture
def lane(tmp_path: Path) -> dict:
    shared = tmp_path / "shared"
    resolve_storage("demo", family="web_bounty", lane="web", root_override=shared, create=True)
    store = MapStore("demo", root=str(shared), create=True)
    store.init()

    obs = store.write(
        url=URL, surface="xss", title="composer note",
        body="Observed comment composer renders preview markup.\n", run_id="map-1",
    )
    obs_rel = obs.relative_to(store.maps_root).as_posix()
    store.write_behavior(
        name="Composer preview", kinds=["render", "xss"], observation_paths=[obs_rel],
        body="Preview renders markdown client-side.\n", anchors=["composer-preview"],
        summary="Preview renders markdown", agent="tester", run_id="map-1",
    )

    controls = ControlStore(store)
    controls.record(
        name="Composer sanitizer", observation_paths=[obs_rel], anchors=["composer-preview"],
        fields={
            "layer": "sanitizer", "consumer": "comment view", "payoff": "script execution",
            "origin": "custom", "description": "Strips script tags", "stops": "script payloads",
            "gives": "xss@app.example.com",
        },
        mechanisms=["strip"], summary=None, reason=None, agent="tester", run_id="map-1",
    )
    controls.record(
        name="Retired composer filter", observation_paths=[obs_rel], anchors=["composer-preview"],
        fields={
            "layer": "input-validator", "consumer": "comment view", "payoff": "script execution",
            "origin": "custom", "description": "Old filter", "stops": "old payloads",
            "status": "retired",
        },
        mechanisms=["reject"], summary=None, reason=None, agent="tester", run_id="map-1",
    )

    coverage = SurfaceCoverageStore(
        "demo", family="web_bounty", lane="web", root_override=shared,
    )
    surface_id = coverage.discover(
        kind="route", host="app.example.com", surface_key="GET /comments/new",
        input_key="comment", source_ref="recon/maps/map.jsonl", run_id="map-1",
        class_name="xss", fingerprint="v1",
    )
    coverage.assess(
        surface_id, class_name="xss", status="bounded_review", expected_fingerprint="v1",
        evidence_refs=["A-1"], reason="attribute encoding verified",
        boundary="state attribute", axes=["quote"], reopen_when="a new preview build",
    )

    store.write(
        url=URL, surface="xss", title="Preview lead", scope="url",
        body=build_lead_body(
            observed_basis="comment preview renders markup",
            candidate_chain="markup reaches preview",
            exact_unknown="attribute encoding",
            next_discriminator="probe quote in preview",
            blocker="", wake_condition="", evidence_refs=["map:composer"],
        ),
        tags=["lead", "xss", "impact-high"], agent="tester",
    )

    run_one = resolve_attempts_path(
        "demo", family="web_bounty", lane="web", run_id="run-1", root_override=shared,
    )
    append_attempt(run_one, {
        "timestamp": "2026-12-01T00:00:01Z", "tool": "xss-probe", "target": URL,
        "subject": "composer", "outcome": "encoded", "stop_reason": "marker encoded",
        "payload_family": "html-break",
    })
    append_attempt(run_one, {
        "timestamp": "2026-12-01T00:00:02Z", "tool": "xss-probe",
        "target": "https://elsewhere.example/probe", "subject": "control sighting",
        "outcome": "raw", "stop_reason": "marker raw", "payload_family": "attr-break",
        "control_id": "composer-sanitizer",
    })
    append_attempt(run_one, {
        "timestamp": "2026-12-01T00:00:03Z", "tool": "xss-probe",
        "target": "https://unrelated.example/other", "subject": "unrelated",
        "outcome": "inert", "stop_reason": "unrelated", "payload_family": "other",
    })
    run_two = resolve_attempts_path(
        "demo", family="web_bounty", lane="web", run_id="run-2", root_override=shared,
    )
    append_attempt(run_two, {
        "timestamp": "2026-12-01T00:00:04Z", "tool": "xss-probe", "target": URL,
        "subject": "composer", "outcome": "stripped", "stop_reason": "marker stripped",
        "payload_family": "run-two",
    })
    return {"shared": shared, "store": store, "surface_id": surface_id}


def test_packet_collects_behavior_control_coverage_lead_and_attempts(lane: dict) -> None:
    packet = build_packet(
        program="demo", root=str(lane["shared"]), url=URL,
        location="composer-preview", class_name="xss",
    )

    assert packet["selector"]["host_match"] == "app.example.com"
    behavior_ids = {item["id"] for item in packet["behaviors"]["items"]}
    assert "composer-preview" in behavior_ids
    behavior = next(item for item in packet["behaviors"]["items"] if item["id"] == "composer-preview")
    assert behavior["body"] == "Preview renders markdown client-side."
    assert behavior["urls"] == [URL]

    assert [item["id"] for item in packet["controls"]["items"]] == [
        "composer-sanitizer", "retired-composer-filter",
    ]
    assert {item["status"] for item in packet["controls"]["items"]} == {"open", "retired"}

    coverage = packet["coverage"]
    assert coverage["ledger_exists"] is True
    assert coverage["total"] == 1
    assert coverage["counts"] == {"bounded_review": 1}
    item = coverage["items"][0]
    assert item["surface_id"] == lane["surface_id"]
    assert item["host"] == "app.example.com"
    assert (item["boundary"], item["axes"], item["evidence_refs"]) == (
        "state attribute", ["quote"], ["A-1"],
    )

    lead = packet["leads"]["items"][0]
    assert packet["leads"]["total"] == 1
    assert (lead["title"], lead["impact"], lead["status"]) == ("Preview lead", "high", "active")
    assert "Preview lead" not in lead["body_excerpt"]
    assert lead["body_excerpt"].startswith("Lead:")

    attempts = packet["attempts"]
    assert attempts["total"] == 3
    assert attempts["by_payload_family"] == {
        "attr-break": 1, "html-break": 1, "run-two": 1,
    }
    assert attempts["by_outcome"] == {"encoded": 1, "raw": 1, "stripped": 1}
    assert attempts["latest"][0]["payload_family"] == "run-two"
    assert set(attempts["latest"][0]) == {"id", "outcome", "payload_family", "timestamp"}


def test_limit_and_run_id_and_markdown_counts(lane: dict) -> None:
    packet = build_packet(
        program="demo", root=str(lane["shared"]), host="app.example.com",
        class_name="xss", limit=1, run_id="run-1",
    )
    assert packet["behaviors"]["total"] == 3
    assert len(packet["behaviors"]["items"]) == 1
    assert packet["controls"]["total"] == 2
    assert len(packet["controls"]["items"]) == 1
    assert packet["attempts"]["total"] == 2
    assert "run-two" not in packet["attempts"]["by_payload_family"]

    markdown = render_markdown(packet)
    assert "showing 1 of 3" in markdown
    assert "showing 1 of 2" in markdown
    assert "showing 1 of 1" in markdown
    assert "showing 2 of 2" in markdown
    assert "Preview lead" in markdown
    assert "Composer preview" in markdown


def test_another_port_is_another_host(lane: dict) -> None:
    for selector in ({"host": "app.example.com:8443"}, {"url": "https://app.example.com:8443/comments/new"}):
        packet = build_packet(program="demo", root=str(lane["shared"]), **selector)
        assert packet["selector"]["host_match"] == "app.example.com:8443"
        assert packet["coverage"]["total"] == 0 and packet["leads"]["total"] == 0
    default = build_packet(program="demo", root=str(lane["shared"]), url="https://app.example.com:443/comments/new")
    assert default["selector"]["host_match"] == "app.example.com" and default["coverage"]["total"] == 1


def test_missing_stores_yield_zero_counts(tmp_path: Path) -> None:
    packet = build_packet(program="ghost", root=str(tmp_path), host="none.example")
    assert packet["behaviors"]["total"] == 0 and packet["behaviors"]["items"] == []
    assert packet["controls"]["total"] == 0 and packet["controls"]["items"] == []
    assert packet["coverage"]["ledger_exists"] is False
    assert packet["coverage"]["counts"] == {} and packet["coverage"]["items"] == []
    assert packet["leads"]["total"] == 0 and packet["leads"]["items"] == []
    assert packet["attempts"]["total"] == 0 and packet["attempts"]["latest"] == []


def test_lookalike_hosts_are_excluded_and_markdown_labels_stay_bounded(lane: dict) -> None:
    shared = lane["shared"]
    run_path = resolve_attempts_path(
        "demo", family="web_bounty", lane="web", run_id="run-1", root_override=shared,
    )
    append_attempt(run_path, {
        "timestamp": "2026-12-01T00:00:05Z", "tool": "xss-probe",
        "target": "https://notapp.example.com/comments/new", "subject": "lookalike",
        "outcome": "not counted", "stop_reason": "foreign host", "payload_family": "foreign",
    })
    append_attempt(run_path, {
        "timestamp": "2026-12-01T00:00:06Z", "tool": "xss-probe", "target": URL,
        "subject": "long labels", "outcome": "O" * 500, "stop_reason": "bounded",
        "payload_family": "Z" * 200,
    })
    append_attempt(run_path, {
        "timestamp": "2026-12-01T00:00:07Z", "tool": "xss-probe",
        "target": "http://[bad", "subject": "malformed target",
        "outcome": "ignored", "stop_reason": "malformed host",
        "payload_family": "malformed",
    })

    packet = build_packet(program="demo", root=str(shared), url=URL, class_name="xss", limit=1)
    assert packet["attempts"]["total"] == 4
    assert "foreign" not in packet["attempts"]["by_payload_family"]
    assert "malformed" not in packet["attempts"]["by_payload_family"]

    markdown = render_markdown(packet)
    assert "O" * 200 not in markdown
    assert "Z" * 200 not in markdown

def test_cli_json_markdown_and_missing_selector(lane: dict) -> None:
    base = [sys.executable, str(SCRIPT), "--program", "demo", "--root", str(lane["shared"])]
    json_result = subprocess.run(
        [*base, "--url", URL, "--class", "xss", "--json"],
        capture_output=True, text=True, check=False,
    )
    assert json_result.returncode == 0, json_result.stderr
    packet = json.loads(json_result.stdout)
    assert packet["behaviors"]["total"] >= 1
    assert packet["controls"]["total"] == 2
    assert packet["coverage"]["items"][0]["surface_id"] == lane["surface_id"]
    assert packet["leads"]["total"] == 1
    assert packet["attempts"]["total"] == 3

    markdown_result = subprocess.run(
        [*base, "--host", "app.example.com", "--limit", "1"],
        capture_output=True, text=True, check=False,
    )
    assert markdown_result.returncode == 0, markdown_result.stderr
    assert "showing 1 of 3" in markdown_result.stdout
    assert "showing 1 of 2" in markdown_result.stdout

    missing = subprocess.run(
        [*base], capture_output=True, text=True, check=False,
    )
    assert missing.returncode == 2
    assert "at least one selector is required" in missing.stderr
    assert "Traceback" not in missing.stderr
    assert len(missing.stderr.strip().splitlines()) == 1
