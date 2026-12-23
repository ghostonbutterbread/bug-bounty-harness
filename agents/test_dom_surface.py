from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

from agents import dom_surface
from agents.live_map import (
    DOM_CONTROL_CONSTRAINT_DEFAULTS,
    dom_control_id,
    map_paths,
    read_jsonl,
    surface_node_id,
)

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "agents" / "dom_surface.py"


def invoke_cli(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(CLI),
            "capture",
            "--program",
            "demo",
            "--shared-base",
            str(tmp_path / "shared"),
            "--full",
            *args,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


def write_payload(tmp_path: Path, payload: dict, name: str = "payload.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def sample_payload() -> dict:
    return {
        "url": "https://www.canva.com/settings/people",
        "title": "Invite people",
        "observed_at": "2026-12-22T12:00:00Z",
        "controls": [
            {
                "tag": "input",
                "type": "email",
                "role": "textbox",
                "name": "email",
                "id": None,
                "data_testid": None,
                "label": "Invite people via email",
                "placeholder": "name@example.com",
                "selector": 'form > input[name="email"]',
                "frame": "top",
                "shadow_path": [],
                "visible": True,
                "ordinal": 0,
                "constraints": {
                    "required": True,
                    "readonly": False,
                    "disabled": False,
                    "maxlength": 120,
                    "pattern": None,
                    "autocomplete": "email",
                    "inputmode": "email",
                    "min": None,
                    "max": None,
                    "step": None,
                },
            },
            {
                "tag": "input",
                "type": "checkbox",
                "role": "checkbox",
                "selector": None,
                "frame": "https://frame.example/widget",
                "shadow_path": ["x-widget", "div#inner"],
                "visible": False,
                "ordinal": 1,
            },
            {
                "tag": "div",
                "contenteditable": True,
                "label": "Bio editor",
                "selector": "div[contenteditable]",
                "ordinal": 2,
                "visible": True,
            },
            {
                "tag": "div",
                "role": "button",
                "label": "Invite",
                "selector": 'div[role="button"]',
                "ordinal": 3,
                "visible": True,
            },
        ],
        "loaded_js_chunks": [
            "https://chunk-composing.canva.com/chunk-batch/x.js",
            "https://chunk-composing.canva.com/chunk-batch/x.js",
            "https://chunk-composing.canva.com/chunk-batch/y.js",
        ],
        "frame_gaps": [
            {
                "frame": "https://cross.example/embed",
                "reason": "cross_origin_or_inaccessible",
                "selector": "iframe",
            }
        ],
        "snapshot_html": "<html><body>Invite people</body></html>",
    }


def test_payload_file_capture_writes_canonical_surface_map(tmp_path: Path) -> None:
    payload_path = write_payload(tmp_path, sample_payload())
    snapshot_path = tmp_path / "snapshot.html"
    result = invoke_cli(
        tmp_path,
        "--payload-file",
        str(payload_path),
        "--kind",
        "subsurface",
        "--name",
        "Invite people dialog",
        "--parent-id",
        "",
        "--state-key",
        "invite-dialog",
        "--trigger",
        "click Invite people",
        "--trigger",
        "open modal",
        "--auth-state",
        "user:blue",
        "--role",
        "owner",
        "--build",
        "20261221-22-00ae55b",
        "--source-need-id",
        "LN-123",
        "--agent-id",
        "coord",
        "--run-id",
        "run-1",
        "--method",
        "GET",
        "--snapshot-out",
        str(snapshot_path),
    )

    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    expected_node_id = surface_node_id(
        "www.canva.com", "/settings/people", "invite-dialog", "user:blue"
    )
    node = receipt["surface_node"]
    assert receipt["surface_node_id"] == expected_node_id
    assert node["schema"] == "bbh.surface-node/1"
    assert node["type"] == "surface-node"
    assert node["id"] == expected_node_id
    assert node["parent_id"] is None
    assert node["kind"] == "subsurface"
    assert node["name"] == "Invite people dialog"
    assert node["state_key"] == "invite-dialog"
    assert node["state_path"] == ["/settings/people", "invite-dialog"]
    assert node["host"] == "www.canva.com"
    assert node["path"] == "/settings/people"
    assert node["path_key"] == "/settings/people"
    assert node["route_identity"] == "GET www.canva.com/settings/people?"
    assert node["route_id"] == "R0001"
    assert node["trigger"] == ["click Invite people", "open modal"]
    assert node["auth_state"] == "user:blue"
    assert node["role"] == "owner"
    assert node["build"] == "20261221-22-00ae55b"
    assert node["observed_at"] == "2026-12-22T12:00:00Z"
    assert node["observed_by"] == {"agent_id": "coord", "run_id": "run-1"}
    assert node["source_need_id"] == "LN-123"
    assert node["loaded_js_chunks"] == [
        "https://chunk-composing.canva.com/chunk-batch/x.js",
        "https://chunk-composing.canva.com/chunk-batch/y.js",
    ]
    assert node["frame_gaps"] == [
        {
            "frame": "https://cross.example/embed",
            "reason": "cross_origin_or_inaccessible",
            "selector": "iframe",
        }
    ]
    assert node["snapshot_path"] == str(snapshot_path)
    assert snapshot_path.read_text(encoding="utf-8") == (
        "<html><body>Invite people</body></html>"
    )
    assert receipt["snapshot"]["written"] is True
    assert receipt["snapshot"]["gaps"] == []
    assert receipt["gaps"] == [{"kind": "frame", **node["frame_gaps"][0]}]
    assert "1 frame(s) could not be read" in result.stderr
    assert receipt["route_created"] is True
    assert receipt["route_id"] == "R0001"

    controls = receipt["controls"]
    assert len(controls) == 4
    assert len(receipt["dom_control_ids"]) == 4
    email, checkbox, editable, aria_button = controls

    assert email["schema"] == "bbh.dom-control/1"
    assert email["type"] == "dom-control"
    assert email["id"] == dom_control_id(
        expected_node_id,
        tag="input",
        input_type="email",
        role="textbox",
        name="email",
        selector='form > input[name="email"]',
    )
    assert email["surface_node_id"] == expected_node_id
    assert email["kind"] == "input"
    assert email["tag"] == "input"
    assert email["input_type"] == "email"
    assert email["role"] == "textbox"
    assert email["name"] == "email"
    assert email["label"] == "Invite people via email"
    assert email["placeholder"] == "name@example.com"
    assert email["selector"] == 'form > input[name="email"]'
    assert email["frame"] == "top"
    assert email["shadow_path"] == []
    assert email["visible"] is True
    assert email["ordinal"] == 0
    assert email["constraints"] == {
        "required": True,
        "readonly": False,
        "disabled": False,
        "maxlength": 120,
        "pattern": None,
        "autocomplete": "email",
        "inputmode": "email",
        "min": None,
        "max": None,
        "step": None,
    }

    assert checkbox["kind"] == "input"
    assert checkbox["tag"] == "input"
    assert checkbox["input_type"] == "checkbox"
    assert checkbox["role"] == "checkbox"
    assert checkbox["name"] is None
    assert checkbox["dom_id"] is None
    assert checkbox["data_testid"] is None
    assert checkbox["label"] is None
    assert checkbox["selector"] is None
    assert checkbox["frame"] == "https://frame.example/widget"
    assert checkbox["shadow_path"] == ["x-widget", "div#inner"]
    assert checkbox["visible"] is False
    assert checkbox["ordinal"] == 1
    assert checkbox["constraints"] == DOM_CONTROL_CONSTRAINT_DEFAULTS
    assert checkbox["id"] == dom_control_id(
        expected_node_id,
        tag="input",
        input_type="checkbox",
        role="checkbox",
        selector=None,
        frame="https://frame.example/widget",
        shadow_path=["x-widget", "div#inner"],
    )

    assert editable["kind"] == "contenteditable"
    assert editable["tag"] == "div"
    assert editable["role"] is None
    assert editable["input_type"] is None
    assert aria_button["kind"] == "aria_widget"
    assert aria_button["tag"] == "div"
    assert aria_button["role"] == "button"

    assert len({control["id"] for control in controls}) == 4

    shared_base = tmp_path / "shared"
    paths = map_paths("demo", shared_base=shared_base)
    manifest = json.loads(paths.manifest.read_text(encoding="utf-8"))
    assert manifest["version"] == 2
    assert manifest["artifacts"]["surface_nodes"] == "surface-nodes.jsonl"
    assert manifest["artifacts"]["dom_controls"] == "dom-controls.jsonl"
    summary = paths.summary.read_text(encoding="utf-8")
    assert "- routes: 1" in summary
    assert "- surface_nodes: 1" in summary
    assert "- dom_controls: 4" in summary

    stored_nodes = read_jsonl(paths.surface_nodes)
    stored_controls = read_jsonl(paths.dom_controls)
    assert stored_nodes == [node]
    assert stored_controls == controls
    routes = read_jsonl(paths.routes)
    assert routes[0]["id"] == "R0001"
    assert routes[0]["identity"] == node["route_identity"]
    assert routes[0]["auth_state"] == "user:blue"
    assert routes[0]["source"] == "browser"
    log_rows = read_jsonl(paths.ingestion_log)
    assert log_rows[-1]["source"] == "browser"
    assert log_rows[-1]["surface_node_id"] == expected_node_id


def test_payload_capture_missing_snapshot_returns_gap_without_failing(tmp_path: Path) -> None:
    payload = {
        "url": "https://www.example.com/",
        "title": "Home",
        "observed_at": "2026-12-22T12:00:00Z",
        "controls": [],
    }
    payload_path = write_payload(tmp_path, payload)
    snapshot_path = tmp_path / "snapshot.html"

    result = invoke_cli(
        tmp_path,
        "--payload-file",
        str(payload_path),
        "--snapshot-out",
        str(snapshot_path),
    )

    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    assert receipt["snapshot"]["written"] is False
    assert receipt["snapshot"]["path"] is None
    assert receipt["snapshot"]["gaps"]
    assert receipt["gaps"] == receipt["snapshot"]["gaps"]
    assert receipt["surface_node"]["snapshot_path"] is None
    assert not snapshot_path.exists()


def test_capture_defaults_slug_state_key_and_reuses_or_creates_routes(tmp_path: Path) -> None:
    payload = {
        "url": "https://www.example.com/settings/people",
        "title": "Invite people",
        "observed_at": "2026-12-22T12:00:00Z",
        "controls": [],
    }
    payload_path = write_payload(tmp_path, payload, "people.json")

    first = invoke_cli(tmp_path, "--payload-file", str(payload_path))
    assert first.returncode == 0, first.stderr
    first_receipt = json.loads(first.stdout)
    first_node = first_receipt["surface_node"]
    assert first_node["kind"] == "route-root"
    assert first_node["state_key"] == "root"
    assert first_node["state_path"] == ["/settings/people", "root"]
    assert first_node["name"] == "Invite people"
    assert first_node["auth_state"] == "unknown"
    assert first_node["id"] == surface_node_id(
        "www.example.com", "/settings/people", "root", "unknown"
    )
    assert first_receipt["route_id"] == "R0001"
    assert first_receipt["route_created"] is True

    second = invoke_cli(
        tmp_path,
        "--payload-file",
        str(payload_path),
        "--auth-state",
        "user:blue",
        "--state-key",
        "custom",
    )
    assert second.returncode == 0, second.stderr
    second_receipt = json.loads(second.stdout)
    assert second_receipt["route_id"] == "R0002"
    assert second_receipt["route_created"] is True
    assert second_receipt["surface_node"]["id"] != first_node["id"]

    third = invoke_cli(
        tmp_path,
        "--payload-file",
        str(payload_path),
        "--auth-state",
        "user:blue",
        "--state-key",
        "custom",
        "--trigger",
        "refresh",
    )
    assert third.returncode == 0, third.stderr
    third_receipt = json.loads(third.stdout)
    assert third_receipt["route_id"] == "R0002"
    assert third_receipt["route_created"] is False
    assert third_receipt["surface_node"]["id"] == second_receipt["surface_node"]["id"]

    subsurface = invoke_cli(
        tmp_path,
        "--payload-file",
        str(payload_path),
        "--kind",
        "subsurface",
        "--name",
        "Invite people dialog",
    )
    assert subsurface.returncode == 0, subsurface.stderr
    subsurface_node = json.loads(subsurface.stdout)["surface_node"]
    assert subsurface_node["state_key"] == "invite-people-dialog"
    assert subsurface_node["state_path"] == [
        "/settings/people",
        "invite-people-dialog",
    ]

    paths = map_paths("demo", shared_base=tmp_path / "shared")
    assert len(read_jsonl(paths.routes)) == 2
    nodes = read_jsonl(paths.surface_nodes)
    assert len(nodes) == 4
    assert len({node["id"] for node in nodes}) == 3


def test_payload_file_rejects_malformed_inputs(tmp_path: Path) -> None:
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{nope", encoding="utf-8")
    result = invoke_cli(tmp_path, "--payload-file", str(bad_json))
    assert result.returncode != 0

    no_url = write_payload(tmp_path, {"title": "No URL", "controls": []}, "no-url.json")
    result = invoke_cli(tmp_path, "--payload-file", str(no_url))
    assert result.returncode != 0
    assert "url" in result.stderr

    bad_controls = write_payload(
        tmp_path,
        {"url": "https://www.example.com/", "controls": "nope"},
        "bad-controls.json",
    )
    result = invoke_cli(tmp_path, "--payload-file", str(bad_controls))
    assert result.returncode != 0
    assert "controls" in result.stderr

    missing_tag = write_payload(
        tmp_path,
        {
            "url": "https://www.example.com/",
            "controls": [{"type": "email"}],
        },
        "missing-tag.json",
    )
    result = invoke_cli(tmp_path, "--payload-file", str(missing_tag))
    assert result.returncode != 0
    assert "tag" in result.stderr

    unknown_control = write_payload(
        tmp_path,
        {
            "url": "https://www.example.com/",
            "controls": [{"tag": "div", "selector": "div"}],
        },
        "unknown-control.json",
    )
    result = invoke_cli(tmp_path, "--payload-file", str(unknown_control))
    assert result.returncode != 0
    assert "cannot classify" in result.stderr

    invalid_source = write_payload(
        tmp_path,
        {
            "url": "https://www.example.com/",
            "source": "bogus",
            "controls": [],
        },
        "bad-source.json",
    )
    result = invoke_cli(tmp_path, "--payload-file", str(invalid_source))
    assert result.returncode != 0
    assert "unsupported observation source" in result.stderr

    missing_parent = write_payload(
        tmp_path,
        {
            "url": "https://www.example.com/settings",
            "controls": [],
        },
        "missing-parent.json",
    )
    result = invoke_cli(
        tmp_path,
        "--payload-file",
        str(missing_parent),
        "--kind",
        "subsurface",
        "--parent-id",
        "SN-000000000000",
    )
    assert result.returncode != 0
    assert "parent_id" in result.stderr
    paths = map_paths("demo", shared_base=tmp_path / "shared")
    assert read_jsonl(paths.surface_nodes) == []


def test_normalize_capture_preserves_unnamed_controls_and_shadow_frame_fields() -> None:
    payload = {
        "url": "https://www.example.com/form",
        "observed_at": "2026-12-22T12:00:00Z",
        "controls": [
            {
                "tag": "input",
                "type": "checkbox",
                "role": "checkbox",
                "label": "First label",
                "frame": "https://frame.example/a",
                "shadow_path": ["x-host"],
                "visible": False,
                "ordinal": 0,
            },
            {
                "tag": "input",
                "type": "checkbox",
                "role": "checkbox",
                "label": "Second label",
                "frame": "https://frame.example/a",
                "shadow_path": ["x-host"],
                "visible": False,
                "ordinal": 1,
            },
        ],
    }
    first = dom_surface.normalize_capture(payload)
    node = first["surface_node"]
    first_control, second_control = first["controls"]
    assert first_control["id"] != second_control["id"]
    assert first_control["kind"] == "input"
    assert first_control["input_type"] == "checkbox"
    assert first_control["name"] is None
    assert first_control["dom_id"] is None
    assert first_control["data_testid"] is None
    assert first_control["frame"] == "https://frame.example/a"
    assert first_control["shadow_path"] == ["x-host"]
    assert first_control["visible"] is False
    assert first_control["ordinal"] == 0
    assert first_control["constraints"] == DOM_CONTROL_CONSTRAINT_DEFAULTS

    payload["controls"][0]["label"] = "Different free-form label"
    relabeled = dom_surface.normalize_capture(payload)
    assert relabeled["surface_node"]["id"] == node["id"]
    assert relabeled["controls"][0]["id"] == first_control["id"]
    assert relabeled["controls"][0]["label"] == "Different free-form label"


class _FakePage:
    def __init__(self, url: str, payload: dict | None = None) -> None:
        self.url = url
        self.payload = payload or {}
        self.evaluated: list[tuple[str, object]] = []

    def evaluate(self, script: str, arg: object = None) -> dict:
        self.evaluated.append((script, arg))
        return self.payload


class _FakeContext:
    def __init__(self, pages: list[_FakePage]) -> None:
        self.pages = pages


class _FakeBrowser:
    def __init__(self, pages: list[_FakePage]) -> None:
        self.contexts = [_FakeContext(pages)]
        self.closed = False

    def close(self) -> None:
        self.closed = True


def test_select_page_exact_prefix_and_default() -> None:
    home = _FakePage("https://target.example/home")
    exact = _FakePage("https://target.example/settings/people")
    prefix_first = _FakePage("https://target.example/settings/")
    browser = _FakeBrowser([home, prefix_first, exact])

    assert dom_surface.select_page(browser) is home
    assert dom_surface.select_page(browser, "https://target.example/settings/people") is exact
    assert dom_surface.select_page(browser, "https://target.example/settings") is prefix_first
    with pytest.raises(ValueError, match="no CDP page matches"):
        dom_surface.select_page(browser, "https://other.example/")


class _FakeSession:
    """Replays Debugger.scriptParsed the way V8 does when the debugger is enabled."""

    def __init__(self, scripts: list[dict], fail: bool = False) -> None:
        self.scripts, self.fail, self.sent, self.detached = scripts, fail, [], False

    def on(self, event: str, handler) -> None:
        assert event == "Debugger.scriptParsed"
        self.handler = handler

    def send(self, method: str, params: dict | None = None) -> None:
        self.sent.append(method)
        if method == "Debugger.enable":
            if self.fail:
                raise RuntimeError("debugger unavailable")
            for script in self.scripts:
                self.handler(script)

    def detach(self) -> None:
        self.detached = True


def _attach_fake(monkeypatch, pages: list, session: _FakeSession | None = None) -> _FakeBrowser:
    browser = _FakeBrowser(pages)
    for page in pages:
        page.context = types.SimpleNamespace(new_cdp_session=lambda _page: session)

    @contextlib.contextmanager
    def attach(url: str):
        assert url == "http://127.0.0.1:9222"
        try:
            yield browser
        finally:
            browser.close()

    monkeypatch.setattr(dom_surface, "_attach", attach)
    return browser


def _raw_capture() -> dict:
    return {
        "url": "https://target.example/billing",
        "controls": [],
        "loaded_js_chunks": ["https://static.example/app.js"],
        "document_urls": ["https://target.example/home", "https://target.example/billing"],
        "frame_gaps": [],
    }


def test_capture_from_cdp_adds_lazy_chunks_only_v8_still_knows(monkeypatch) -> None:
    def script(fetched: str, line: int = 0, **extra) -> dict:
        return {"embedderName": fetched, "startLine": line, "startColumn": 0, **extra}

    session = _FakeSession([
        script("https://static.example/app.js"),
        script("https://static.example/invite-dialog.8f3a.js", url="webpack://renamed-by-sourceURL"),
        script("https://target.example/home", line=12),  # inline <script>
        script("https://target.example/home"),  # inline event handler
        script("chrome-extension://abc/content.js"),
        script("https://ext.example/isolated.js", executionContextAuxData={"isDefault": False}),
        script(""),  # eval
    ])
    home = _FakePage("https://target.example/home")
    target = _FakePage("https://target.example/billing", _raw_capture())
    browser = _attach_fake(monkeypatch, [home, target], session)

    result = dom_surface.capture_from_cdp(
        "http://127.0.0.1:9222", url_match="https://target.example/billing", include_snapshot=True
    )

    assert result["loaded_js_chunks"] == [
        "https://static.example/app.js",
        "https://static.example/invite-dialog.8f3a.js",
    ]
    assert "document_urls" not in result and "capture_gaps" not in result
    assert session.sent == ["Debugger.setSkipAllPauses", "Debugger.enable", "Debugger.disable"]
    assert session.detached and browser.closed
    assert target.evaluated == [(dom_surface.CAPTURE_JS, {"include_snapshot": True})]
    assert home.evaluated == []


def test_capture_from_cdp_reports_a_gap_when_the_chunk_list_may_be_short(monkeypatch) -> None:
    session = _FakeSession([], fail=True)
    _attach_fake(monkeypatch, [_FakePage("https://target.example/billing", _raw_capture())], session)
    result = dom_surface.capture_from_cdp("http://127.0.0.1:9222")
    assert result["loaded_js_chunks"] == ["https://static.example/app.js"]
    assert result["capture_gaps"][0]["kind"] == "js-chunks"
    assert session.detached


def test_capture_from_cdp_closes_on_page_selection_failure(monkeypatch) -> None:
    browser = _attach_fake(monkeypatch, [_FakePage("https://target.example/home")])
    with pytest.raises(ValueError, match="no CDP page matches"):
        dom_surface.capture_from_cdp("http://127.0.0.1:9222", url_match="https://missing.example/")
    assert browser.closed is True


def test_capture_from_cdp_hides_the_control_url_in_driver_errors(monkeypatch) -> None:
    secret = "http://127.0.0.1:9222/owner-token"

    def attach(url: str):
        raise RuntimeError(f"Unexpected status 404 when connecting to {url}/json/version/.\nCall log: {url}")

    monkeypatch.setattr(dom_surface, "_attach", attach)
    with pytest.raises(ValueError, match="browser capture failed: Unexpected status 404") as caught:
        dom_surface.capture_from_cdp(secret)
    assert "owner-token" not in str(caught.value)


def test_control_ids_survive_page_reordering_and_stay_unique() -> None:
    def control(selector: str, ordinal: int, **extra) -> dict:
        return {"tag": "input", "type": "text", "selector": selector, "ordinal": ordinal, **extra}

    def ids(controls: list[dict]) -> list[str]:
        capture = dom_surface.normalize_capture({"url": "https://target.example/", "controls": controls})
        return [row["id"] for row in capture["controls"]]

    before = ids([control("form > input", 0), control("form > input", 1), control("form > input", 2, frame="/embed")])
    assert len(set(before)) == 3
    banner = {"tag": "button", "selector": "div > button", "ordinal": 0}
    after = ids([banner, control("form > input", 1), control("form > input", 2),
                 control("form > input", 3, frame="/embed")])
    assert after[1:] == before


def test_default_receipt_is_a_bounded_summary_with_inputs_first(tmp_path: Path) -> None:
    payload = sample_payload()
    payload["controls"] = [
        {"tag": "button", "label": f"Button {index}", "selector": f"button:nth-of-type({index})"}
        for index in range(300)
    ] + [{"tag": "input", "type": "email", "name": "invite_email", "selector": "input"}]
    payload["loaded_js_chunks"] = [f"https://static.example/{index}.js" for index in range(400)]
    result = subprocess.run(
        [sys.executable, str(CLI), "capture", "--program", "demo", "--shared-base", str(tmp_path / "shared"),
         "--payload-file", str(write_payload(tmp_path, payload))],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert len(result.stdout) < 10_000
    receipt = json.loads(result.stdout)
    assert receipt["surface_node_id"].startswith("SN-")
    assert receipt["controls"][0]["name"] == "invite_email"
    assert receipt["control_kinds"] == {"input": 1, "button": 300}
    assert receipt["controls_omitted"] == 301 - len(receipt["controls"])
    assert receipt["loaded_js_chunk_count"] == 400
    stored = read_jsonl(map_paths("demo", shared_base=tmp_path / "shared").dom_controls)
    assert len(stored) == 301
