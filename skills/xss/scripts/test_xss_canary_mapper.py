from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import importlib.util
import argparse
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest


SCRIPT = Path(__file__).with_name("xss_canary_mapper.py")


def load_module():
    spec = importlib.util.spec_from_file_location("xss_canary_mapper", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def run_mapper(*args: str, exit_code: int = 0) -> dict:
    result = run_mapper_raw(*args)
    assert result.returncode == exit_code, result.stderr
    return json.loads(result.stdout)


def run_mapper_raw(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        text=True,
        capture_output=True,
    )


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_plan_parses_url_params_and_writes_mutated_requests(tmp_path: Path) -> None:
    input_path = tmp_path / "urls.txt"
    input_path.write_text(
        "https://example.test/search?q=hat&session_token=secret&sort=asc\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    summary = run_mapper("plan", "--input", str(input_path), "--out-dir", str(out_dir), "--run-id", "unit")

    assert summary["sources"] == 2
    sources = read_jsonl(out_dir / "sources.jsonl")
    assert {source["field"] for source in sources} == {"q", "sort"}
    assert all(source["canary"].startswith("GHOST_XSS_unit_") for source in sources)

    planned = read_jsonl(out_dir / "planned_requests.jsonl")
    q_request = next(record for record in planned if record["field"] == "q")
    assert q_request["status"] == "ready"
    assert q_request["sensitive_replay_required"] is True
    assert "session_token=REDACTED" in q_request["mutated_url"]
    assert all("session_token=secret" not in json.dumps(record) for record in sources + planned)
    assert any(source["url_redacted"] for source in sources)
    private_replay = read_jsonl(out_dir / "private_replay_requests.jsonl")
    assert any("session_token=secret" in record["mutated_url"] for record in private_replay)
    assert oct((out_dir / "private_replay_requests.jsonl").stat().st_mode & 0o777) == "0o600"


def test_map_finds_multiple_contexts_and_writes_packets(tmp_path: Path) -> None:
    input_path = tmp_path / "sources.jsonl"
    input_path.write_text(
        json.dumps({"url": "https://example.test/search?q=hat", "param": "q"}) + "\n"
        + json.dumps({"url": "https://example.test/profile", "method": "POST", "json_fields": {"name": "Ada"}})
        + "\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    plan = run_mapper("plan", "--input", str(input_path), "--out-dir", str(out_dir), "--run-id", "unit")
    assert plan["sources"] == 2
    sources = read_jsonl(out_dir / "sources.jsonl")
    by_field = {source["field"]: source for source in sources}

    response_path = tmp_path / "responses.jsonl"
    response_path.write_text(
        json.dumps(
            {
                "url": "https://example.test/search?q=...",
                "body": f"<h1>{by_field['q']['canary']}</h1>",
            }
        )
        + "\n"
        + json.dumps(
            {
                "url": "https://example.test/account",
                "body": f"<input value=\"{by_field['name']['canary']}\">",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    summary = run_mapper(
        "scan",
        "--sources",
        str(out_dir / "sources.jsonl"),
        "--response",
        str(response_path),
        "--out-dir",
        str(out_dir),
    )

    assert summary["sinks"] == 2
    sinks = read_jsonl(out_dir / "sinks.jsonl")
    assert {sink["context"] for sink in sinks} == {"html_text", "quoted_attribute"}
    edges = read_jsonl(out_dir / "edges.jsonl")
    assert {edge["recommended_lane"] for edge in edges} == {
        "reflected-xss",
        "stored-or-reflected-xss",
    }
    packets = list((out_dir / "agent_packets").glob("*.md"))
    assert len(packets) == 2
    assert "Next Agent Task" in packets[0].read_text(encoding="utf-8")


def test_script_context_routes_to_dom_lane(tmp_path: Path) -> None:
    source_path = tmp_path / "source.json"
    source_path.write_text(
        json.dumps({"url": "https://example.test/app?state=x", "param": "state"}),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    run_mapper("plan", "--input", str(source_path), "--out-dir", str(out_dir), "--run-id", "unit")
    source = read_jsonl(out_dir / "sources.jsonl")[0]

    response_path = tmp_path / "app.html"
    response_path.write_text(
        f"<script>window.boot = \"{source['canary']}\";</script>",
        encoding="utf-8",
    )
    run_mapper(
        "scan",
        "--sources",
        str(out_dir / "sources.jsonl"),
        "--response",
        str(response_path),
        "--out-dir",
        str(out_dir),
    )

    edge = read_jsonl(out_dir / "edges.jsonl")[0]
    sink = read_jsonl(out_dir / "sinks.jsonl")[0]
    assert sink["context"] == "inline_javascript_string"
    assert edge["recommended_lane"] == "dom-xss"


def test_tool_style_records_extract_nested_urls_and_params(tmp_path: Path) -> None:
    input_path = tmp_path / "dalfox.jsonl"
    input_path.write_text(
        json.dumps(
            {
                "scanner": "dalfox",
                "data": {
                    "url": "https://example.test/products?category=shoes",
                    "param": "category",
                },
            }
        )
        + "\n"
        + json.dumps(
            {
                "request": {"endpoint": "https://example.test/app?view=home"},
                "parameters": ["view", "csrf_token"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    summary = run_mapper("plan", "--input", str(input_path), "--out-dir", str(out_dir), "--run-id", "unit")

    assert summary["sources"] == 2
    sources = read_jsonl(out_dir / "sources.jsonl")
    assert {source["field"] for source in sources} == {"category", "view"}


def test_fetch_requires_scope_or_allow_host_for_live_default(tmp_path: Path) -> None:
    planned = tmp_path / "planned_requests.jsonl"
    planned.write_text(
        json.dumps(
            {
                "source_id": "src",
                "run_id": "unit",
                "method": "GET",
                "url": "https://example.test/?q=x",
                "mutated_url": "https://example.test/?q=GHOST_XSS_unit_src",
                "vector": "query",
                "field": "q",
                "canary": "GHOST_XSS_unit_src",
                "status": "ready",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    result = run_mapper_raw("fetch", "--planned", str(planned), "--out-dir", str(tmp_path / "out"))

    assert result.returncode != 0
    assert "requires --program saved scope or at least one --allow-host" in result.stderr


def test_fetch_stores_only_canary_snippets_from_live_response(tmp_path: Path) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            query = parse_qs(urlsplit(self.path).query)
            canary = query.get("q", [""])[0]
            body = f"<html><body>SECRET-ACCOUNT-DATA{'A' * 2000}<h1>{canary}</h1></body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        source = tmp_path / "urls.txt"
        source.write_text(f"http://127.0.0.1:{port}/search?q=seed\n", encoding="utf-8")
        out_dir = tmp_path / "out"
        run_mapper("plan", "--input", str(source), "--out-dir", str(out_dir), "--run-id", "unit")

        result = run_mapper(
            "fetch",
            "--planned",
            str(out_dir / "planned_requests.jsonl"),
            "--out-dir",
            str(out_dir),
            "--allow-host",
            "127.0.0.1",
            "--max-requests",
            "1",
            "--rate-delay",
            "0",
        )

        assert result["responses"] == 1
        response = read_jsonl(out_dir / "responses.jsonl")[0]
        assert "GHOST_XSS_unit_" in response["body"]
        assert "SECRET-ACCOUNT-DATA" not in response["body"]
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_fetch_does_not_follow_cross_host_redirect(tmp_path: Path) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://example.org/offsite")
            self.end_headers()

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        source = tmp_path / "urls.txt"
        source.write_text(f"http://127.0.0.1:{port}/redirect?q=seed\n", encoding="utf-8")
        out_dir = tmp_path / "out"
        run_mapper("plan", "--input", str(source), "--out-dir", str(out_dir), "--run-id", "unit")

        run_mapper(
            "fetch",
            "--planned",
            str(out_dir / "planned_requests.jsonl"),
            "--out-dir",
            str(out_dir),
            "--allow-host",
            "127.0.0.1",
            "--max-requests",
            "1",
            "--rate-delay",
            "0",
        )

        response = read_jsonl(out_dir / "responses.jsonl")[0]
        assert response["status_code"] == 302
        assert response["url"].startswith(f"http://127.0.0.1:{port}/redirect")
        assert "example.org" not in response["url"]
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_fetch_blocked_hosts_count_against_max_requests(tmp_path: Path) -> None:
    planned = tmp_path / "planned_requests.jsonl"
    rows = []
    for index in range(3):
        rows.append(
            {
                "source_id": f"src{index}",
                "run_id": "unit",
                "method": "GET",
                "url": f"https://blocked{index}.test/?q=x",
                "mutated_url": f"https://blocked{index}.test/?q=GHOST_XSS_unit_src{index}",
                "vector": "query",
                "field": "q",
                "canary": f"GHOST_XSS_unit_src{index}",
                "status": "ready",
            }
        )
    planned.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    out_dir = tmp_path / "out"

    run_mapper(
        "fetch",
        "--planned",
        str(planned),
        "--out-dir",
        str(out_dir),
        "--allow-host",
        "allowed.test",
        "--max-requests",
        "1",
        "--rate-delay",
        "0",
        exit_code=1,
    )

    responses = read_jsonl(out_dir / "responses.jsonl")
    assert len(responses) == 1
    assert responses[0]["blocked_reason"] == "host_not_allowlisted"


def test_fetch_budget_preserves_unsent_planned_requests(tmp_path: Path) -> None:
    planned = tmp_path / "planned_requests.jsonl"
    rows = []
    for index in range(4):
        rows.append(
            {
                "source_id": f"src{index}",
                "run_id": "unit",
                "method": "GET",
                "url": f"https://blocked{index}.test/?q=x",
                "mutated_url": f"https://blocked{index}.test/?q=GHOST_XSS_unit_src{index}",
                "vector": "query",
                "field": "q",
                "canary": f"GHOST_XSS_unit_src{index}",
                "status": "ready",
            }
        )
    planned.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    out_dir = tmp_path / "out"

    run_mapper(
        "fetch",
        "--planned",
        str(planned),
        "--out-dir",
        str(out_dir),
        "--allow-host",
        "allowed.test",
        "--max-requests",
        "1",
        "--rate-delay",
        "0",
        exit_code=1,
    )

    # A budget stops the run; it never silently drops the rest of the plan.
    pending = read_jsonl(out_dir / "pending_requests.jsonl")
    assert {row["source_id"]: row["pending_reason"] for row in pending} == {
        "src0": "host_not_allowlisted",
        **dict.fromkeys(["src1", "src2", "src3"], "--max-requests budget reached"),
    }


def test_fetch_without_budget_sends_every_planned_request(tmp_path: Path) -> None:
    module = load_module()
    # The old default was 20, so the row count below must exceed it for this
    # case to tell "no budget" from "the previous default".
    defaults = {
        action.dest: action.default
        for action in module.parser()._subparsers._group_actions[0].choices["fetch"]._actions
    }
    assert defaults["max_requests"] == 0

    planned = tmp_path / "planned_requests.jsonl"
    rows = []
    for index in range(25):
        rows.append(
            {
                "source_id": f"src{index}",
                "run_id": "unit",
                "method": "GET",
                "url": f"https://blocked{index}.test/?q=x",
                "mutated_url": f"https://blocked{index}.test/?q=GHOST_XSS_unit_src{index}",
                "vector": "query",
                "field": "q",
                "canary": f"GHOST_XSS_unit_src{index}",
                "status": "ready",
            }
        )
    planned.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    out_dir = tmp_path / "out"

    run_mapper(
        "fetch",
        "--planned",
        str(planned),
        "--out-dir",
        str(out_dir),
        "--allow-host",
        "allowed.test",
        "--rate-delay",
        "0",
        exit_code=1,
    )

    responses = read_jsonl(out_dir / "responses.jsonl")
    assert len(responses) == 25
    # Nothing was held back for a budget; all 25 are left over because the host was refused.
    assert {row["pending_reason"] for row in read_jsonl(out_dir / "pending_requests.jsonl")} == {"host_not_allowlisted"}


def test_rate_delay_reads_saved_program_policy(tmp_path: Path, monkeypatch) -> None:
    module = load_module()
    scope_dir = tmp_path / "Shared" / "scopes" / "demo"
    scope_dir.mkdir(parents=True)
    (scope_dir / "rules-of-engagement.json").write_text(
        json.dumps({"rate_delay_seconds": 1.25}),
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(tmp_path))

    args = argparse.Namespace(rate_delay=None, program="demo")

    assert module.effective_rate_delay(args) == 1.25


def test_sensitive_replay_requires_explicit_flag_but_keeps_private_artifact(tmp_path: Path) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            query = parse_qs(urlsplit(self.path).query)
            canary = query.get("q", [""])[0]
            assert query.get("session_token") == ["secret"]
            body = f"<p>{canary}</p>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        source = tmp_path / "urls.txt"
        source.write_text(
            f"http://127.0.0.1:{port}/search?q=seed&session_token=secret\n",
            encoding="utf-8",
        )
        out_dir = tmp_path / "out"
        run_mapper("plan", "--input", str(source), "--out-dir", str(out_dir), "--run-id", "unit")

        run_mapper(
            "fetch",
            "--planned",
            str(out_dir / "planned_requests.jsonl"),
            "--out-dir",
            str(out_dir),
            "--allow-host",
            "127.0.0.1",
            "--max-requests",
            "1",
            "--rate-delay",
            "0",
            exit_code=1,
        )
        blocked = read_jsonl(out_dir / "responses.jsonl")[0]
        assert blocked["blocked_reason"] == "sensitive_replay_requires_explicit_flag"
        assert "session_token=secret" not in json.dumps(blocked)

        result = run_mapper(
            "fetch",
            "--planned",
            str(out_dir / "planned_requests.jsonl"),
            "--out-dir",
            str(out_dir),
            "--allow-host",
            "127.0.0.1",
            "--allow-sensitive-replay",
            "--max-requests",
            "1",
            "--rate-delay",
            "0",
        )
        assert result["responses"] == 1
        response = read_jsonl(out_dir / "responses.jsonl")[0]
        assert "GHOST_XSS_unit_" in response["body"]
        assert "session_token=secret" not in json.dumps(response)
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_plan_uses_fresh_canaries_and_cache_busters_when_run_id_reused(tmp_path: Path) -> None:
    source = tmp_path / "urls.txt"
    source.write_text("https://example.test/search?q=seed\n", encoding="utf-8")
    first, second = tmp_path / "first", tmp_path / "second"

    run_mapper("plan", "--input", str(source), "--out-dir", str(first), "--run-id", "repeat")
    run_mapper("plan", "--input", str(source), "--out-dir", str(second), "--run-id", "repeat")

    first_request = read_jsonl(first / "planned_requests.jsonl")[0]
    second_request = read_jsonl(second / "planned_requests.jsonl")[0]
    assert first_request["canary"] != second_request["canary"]
    assert "__ghost_xss_cb=" in first_request["mutated_url"]
    assert "__ghost_xss_cb=" in second_request["mutated_url"]


def test_scan_rejects_unbound_multi_marker_query_echo(tmp_path: Path) -> None:
    source = tmp_path / "urls.txt"
    source.write_text("https://example.test/search?q=seed&sort=asc\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    run_mapper("plan", "--input", str(source), "--out-dir", str(out_dir), "--run-id", "unit")
    sources = read_jsonl(out_dir / "sources.jsonl")
    response = tmp_path / "responses.jsonl"
    response.write_text(
        json.dumps({"url": "https://example.test/search", "body": " ".join(row["canary"] for row in sources)}) + "\n",
        encoding="utf-8",
    )

    result = run_mapper("scan", "--sources", str(out_dir / "sources.jsonl"), "--response", str(response), "--out-dir", str(out_dir), exit_code=1)

    assert result["sinks"] == 0
    assert result["exclusions"] == 1
    exclusion = read_jsonl(out_dir / "scan_exclusions.jsonl")[0]
    assert exclusion["reason"] == "query_echo_ambiguous_multiple_canaries"


def test_scan_rejects_response_marker_not_belonging_to_recorded_request(tmp_path: Path) -> None:
    source = tmp_path / "urls.txt"
    source.write_text("https://example.test/search?q=seed&sort=asc\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    run_mapper("plan", "--input", str(source), "--out-dir", str(out_dir), "--run-id", "unit")
    sources = read_jsonl(out_dir / "sources.jsonl")
    response = tmp_path / "responses.jsonl"
    response.write_text(
        json.dumps({
            "url": "https://example.test/search",
            "body": sources[1]["canary"],
            "request_source_id": sources[0]["source_id"],
        }) + "\n",
        encoding="utf-8",
    )

    result = run_mapper("scan", "--sources", str(out_dir / "sources.jsonl"), "--response", str(response), "--out-dir", str(out_dir), exit_code=1)

    assert result["sinks"] == 0
    assert read_jsonl(out_dir / "scan_exclusions.jsonl")[0]["reason"] == "request_response_marker_mismatch"


def test_scan_marks_imported_403_response_inconclusive(tmp_path: Path) -> None:
    source = tmp_path / "urls.txt"
    source.write_text("https://example.test/search?q=seed\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    run_mapper("plan", "--input", str(source), "--out-dir", str(out_dir), "--run-id", "unit")
    canary = read_jsonl(out_dir / "sources.jsonl")[0]["canary"]
    response = tmp_path / "responses.jsonl"
    response.write_text(
        json.dumps({"url": "https://example.test/search", "body": canary, "status_code": 403}) + "\n",
        encoding="utf-8",
    )

    result = run_mapper("scan", "--sources", str(out_dir / "sources.jsonl"), "--response", str(response), "--out-dir", str(out_dir), exit_code=1)

    assert result["sinks"] == 0
    assert read_jsonl(out_dir / "scan_exclusions.jsonl")[0]["reason"] == "inconclusive_waf_or_access_block"


def test_fetch_403_is_inconclusive_not_a_negative_reflection(tmp_path: Path) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(403)
            self.end_headers()

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        source = tmp_path / "urls.txt"
        source.write_text(f"http://127.0.0.1:{server.server_address[1]}/search?q=seed\n", encoding="utf-8")
        out_dir = tmp_path / "out"
        run_mapper("plan", "--input", str(source), "--out-dir", str(out_dir), "--run-id", "unit")
        run_mapper("fetch", "--planned", str(out_dir / "planned_requests.jsonl"), "--out-dir", str(out_dir), "--allow-host", "127.0.0.1", "--max-requests", "1", "--rate-delay", "0", exit_code=1)
        response = read_jsonl(out_dir / "responses.jsonl")[0]
        assert response["scan_status"] == "inconclusive_waf_or_access_block"
        result = run_mapper("scan", "--sources", str(out_dir / "sources.jsonl"), "--response", str(out_dir / "responses.jsonl"), "--out-dir", str(out_dir), exit_code=1)
        assert result["sinks"] == 0 and result["status"] == "not measured"
        assert read_jsonl(out_dir / "scan_exclusions.jsonl")[0]["reason"] == "inconclusive_waf_or_access_block"
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_allow_host_never_overrides_saved_deny(tmp_path: Path) -> None:
    module = load_module()
    repo_root = Path(__file__).resolve().parents[3]
    sys.path.insert(0, str(repo_root / "agents"))
    from scope_validator import ScopeValidator

    scope_dir = tmp_path / "scopes" / "demo"
    scope_dir.mkdir(parents=True)
    (scope_dir / "in-scope.txt").write_text("*.example.test\n", encoding="utf-8")
    (scope_dir / "out-of-scope.txt").write_text(
        "admin.example.test\nhttps://www.example.test/private/\n", encoding="utf-8"
    )
    validator = ScopeValidator("demo", scopes_base=tmp_path / "scopes", include_legacy=False)
    allow = {"admin.example.test", "www.example.test", "extra.test"}

    # Saved denies (host and path) win over a matching --allow-host.
    assert not module.allowed_by_live_scope("https://admin.example.test/x", allow, validator)
    assert not module.allowed_by_live_scope("https://www.example.test/private/x", allow, validator)
    # --allow-host still adds a host the saved scope does not list.
    assert module.allowed_by_live_scope("https://extra.test/x", allow, validator)
    assert module.allowed_by_live_scope("https://www.example.test/public", allow, validator)
    assert not module.allowed_by_live_scope("https://other.test/x", allow, validator)


def _plan(tmp_path: Path, port: int, paths: list[str]) -> Path:
    planned = tmp_path / "planned_requests.jsonl"
    rows = [
        {"source_id": f"src{i}", "run_id": "unit", "method": "GET", "url": f"http://127.0.0.1:{port}/{path}?q=x",
         "mutated_url": f"http://127.0.0.1:{port}/{path}?q=GHOST_XSS_unit_src{i}", "vector": "query", "field": "q",
         "canary": f"GHOST_XSS_unit_src{i}", "status": "ready"}
        for i, path in enumerate(paths)
    ]
    rows.append({"source_id": "body", "run_id": "unit", "method": "POST", "url": f"http://127.0.0.1:{port}/save",
                 "mutated_url": None, "vector": "json", "field": "name", "canary": "GHOST_XSS_unit_body",
                 "status": "needs_custom_submitter"})
    planned.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    return planned


def _serve(redirect_host: str = "", retry_after: str = ""):
    """Echo ?q= back, hang up on /drop, refuse /deny, send /away to another host, answer /slow with 429."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.startswith("/drop"):
                self.close_connection = True
                return
            self.server.seen.append(time.monotonic())
            if self.path.startswith(("/away", "/slow")):
                self.send_response(302 if self.path.startswith("/away") else 429)
                self.send_header("Location", f"http://{redirect_host}:{self.server.server_address[1]}/one?{urlsplit(self.path).query}")
                self.send_header("Retry-After", retry_after)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = parse_qs(urlsplit(self.path).query).get("q", [""])[0].encode()
            self.send_response(403 if self.path.startswith("/deny") else 200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_fetch_survives_a_dropped_connection_and_lists_everything_left_over(tmp_path: Path) -> None:
    server = _serve()
    try:
        planned = _plan(tmp_path, server.server_address[1], ["one", "drop", "two"])
        out_dir = tmp_path / "out"
        summary = run_mapper("fetch", "--planned", str(planned), "--out-dir", str(out_dir),
                             "--allow-host", "127.0.0.1", "--rate-delay", "0", exit_code=3)
    finally:
        server.shutdown()
        server.server_close()
    assert (summary["status"], summary["answered"], summary["pending"]) == ("incomplete", 2, 2)
    assert [row["status_code"] for row in read_jsonl(out_dir / "responses.jsonl")] == [200, None, 200]
    pending = {row["source_id"]: row["pending_reason"] for row in read_jsonl(out_dir / "pending_requests.jsonl")}
    assert pending == {"body": "needs_custom_submitter", "src1": "request failed (RemoteDisconnected)"}


def test_fetch_keeps_what_it_has_when_the_run_is_stopped(tmp_path: Path, monkeypatch) -> None:
    module = load_module()
    server = _serve()
    try:
        planned = _plan(tmp_path, server.server_address[1], ["one", "two", "three"])
        out_dir = tmp_path / "out"
        calls = []

        def allowed(url, *_):
            calls.append(url)
            if len(calls) == 2:
                raise KeyboardInterrupt
            return True
        monkeypatch.setattr(module, "allowed_by_live_scope", allowed)
        with pytest.raises(KeyboardInterrupt):
            module.main(["fetch", "--planned", str(planned), "--out-dir", str(out_dir),
                         "--allow-host", "127.0.0.1", "--rate-delay", "0"])
    finally:
        server.shutdown()
        server.server_close()
    assert [row["request_source_id"] for row in read_jsonl(out_dir / "responses.jsonl")] == ["src0"]
    assert {row["source_id"] for row in read_jsonl(out_dir / "pending_requests.jsonl")} == {"src1", "src2", "body"}


def test_offline_fetch_leaves_the_whole_plan_pending(tmp_path: Path) -> None:
    planned = _plan(tmp_path, 9, ["one"])
    summary = run_mapper("fetch", "--planned", str(planned), "--out-dir", str(tmp_path / "out"), "--offline")
    assert summary["pending"] == 2 and summary["status"] == "offline, nothing sent"


def test_browser_fetch_survives_a_page_that_will_not_load(tmp_path: Path) -> None:
    pytest.importorskip("playwright")
    server = _serve()
    try:
        planned = _plan(tmp_path, server.server_address[1], ["one", "drop", "deny"])
        out_dir = tmp_path / "out"
        result = run_mapper_raw("browser-fetch", "--planned", str(planned), "--out-dir", str(out_dir),
                                "--allow-host", "127.0.0.1", "--rate-delay", "0")
    finally:
        server.shutdown()
        server.server_close()
    if "Executable doesn't exist" in result.stderr:
        pytest.skip("Chromium is not installed")
    assert result.returncode == 3, result.stderr
    summary = json.loads(result.stdout)
    assert (summary["answered"], summary["refused"], summary["responses"]) == (2, 1, 5)
    failed = [row for row in read_jsonl(out_dir / "responses.jsonl") if row["status_code"] is None]
    assert [row["scan_status"] for row in failed] == ["request failed (net::ERR_EMPTY_RESPONSE)"]


def test_browser_fetch_does_not_read_a_page_it_was_redirected_to_out_of_scope(tmp_path: Path) -> None:
    pytest.importorskip("playwright")
    server = _serve(redirect_host="localhost")
    try:
        planned = _plan(tmp_path, server.server_address[1], ["away", "one"])
        out_dir = tmp_path / "out"
        result = run_mapper_raw("browser-fetch", "--planned", str(planned), "--out-dir", str(out_dir),
                                "--allow-host", "127.0.0.1", "--rate-delay", "0")
    finally:
        server.shutdown()
        server.server_close()
    if "Executable doesn't exist" in result.stderr:
        pytest.skip("Chromium is not installed")
    assert result.returncode == 3, result.stderr
    away, one, _storage = read_jsonl(out_dir / "responses.jsonl")
    assert away["body"] == "" and away["scan_status"] == "redirected out of scope to localhost"
    assert "GHOST_XSS_unit_src1" in one["body"]
    assert read_jsonl(out_dir / "pending_requests.jsonl")[-1]["pending_reason"] == "redirected out of scope to localhost"


def test_fetch_waits_when_the_target_says_so(tmp_path: Path) -> None:
    server = _serve(retry_after="1")
    try:
        planned = _plan(tmp_path, server.server_address[1], ["slow", "one"])
        started = time.monotonic()
        summary = run_mapper("fetch", "--planned", str(planned), "--out-dir", str(tmp_path / "out"),
                             "--allow-host", "127.0.0.1", "--rate-delay", "0", exit_code=3)
    finally:
        server.shutdown()
        server.server_close()
    assert summary["refused"] == 1 and server.seen[1] - server.seen[0] >= 0.95
    assert time.monotonic() - started < 30


def test_unreadable_program_rules_stop_the_run(tmp_path: Path, monkeypatch) -> None:
    module = load_module()
    rules = tmp_path / "Shared" / "scopes" / "demo" / "rules-of-engagement.json"
    rules.parent.mkdir(parents=True)
    rules.write_text('{"rate_delay_seconds": 1')
    monkeypatch.setattr(module.Path, "home", lambda: tmp_path)
    with pytest.raises(SystemExit, match="rate is unknown"):
        module.effective_rate_delay(argparse.Namespace(rate_delay=None, program="demo"))


def test_scan_tells_a_negative_from_a_page_it_never_searched(tmp_path: Path) -> None:
    source = tmp_path / "urls.txt"
    source.write_text("https://example.test/search?q=seed&sort=asc\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    run_mapper("plan", "--input", str(source), "--out-dir", str(out_dir), "--run-id", "unit")
    first, second = read_jsonl(out_dir / "sources.jsonl")
    response = tmp_path / "responses.jsonl"
    clean = {"url": "https://example.test/search", "body": "nothing here", "request_source_id": first["source_id"], "status_code": 200}
    blocked = {**clean, "request_source_id": second["source_id"], "status_code": 429}
    scan = ("scan", "--sources", str(out_dir / "sources.jsonl"), "--response", str(response), "--out-dir", str(out_dir))

    response.write_text(json.dumps(clean) + "\n")
    assert run_mapper(*scan)["status"] == "complete"
    assert read_jsonl(out_dir / "scan_exclusions.jsonl") == []
    response.write_text(json.dumps(clean) + "\n" + json.dumps(blocked) + "\n")
    assert run_mapper(*scan, exit_code=3)["status"] == "incomplete"
    response.write_text("")
    assert run_mapper(*scan, exit_code=1)["status"] == "not measured"
