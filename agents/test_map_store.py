"""Tests for map_store.py"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

# Make the harness agents importable
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents import url_ingest
from agents.map_store import main as map_store_main
from agents.map_store import (
    MapStore,
    iso_now,
    normalize_url,
    ARCHIVED_STATUS,
    DEFENDED_STATUS,
    normalize_status,
    observation_slug,
    parse_time_filter,
    slugify,
    url_to_dirname,
    APP_SCOPE,
    SURFACE_SCOPE,
    URL_SCOPE,
    build_query_intent_summary,
    evaluate_tunnel_vision_guard,
)


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------


class TestNormalizeUrl:
    def test_scheme_normalised(self):
        # normalize_url preserves the scheme; doesn't force https
        assert normalize_url("https://app.com") == "https://app.com/"
        assert normalize_url("http://app.com") == "http://app.com/"

    def test_trailing_slash_stripped(self):
        assert normalize_url("https://app.com/login/") == "https://app.com/login"

    def test_root_path_preserved(self):
        assert normalize_url("https://app.com/") == "https://app.com/"

    def test_query_sorted(self):
        result = normalize_url("https://app.com?a=1&c=3&b=2")
        assert "a=1" in result
        assert "b=2" in result
        assert "c=3" in result
        # Order should be a, b, c
        assert "a=1&b=2&c=3" in result

    def test_host_lowercased(self):
        assert normalize_url("https://App.COM/Login") == "https://app.com/Login"

    def test_no_scheme_defaults_https(self):
        assert normalize_url("app.com/login") == "https://app.com/login"

    def test_empty(self):
        assert normalize_url("") == ""


class TestUrlToDirname:
    def test_simple_url(self):
        # / becomes _s_ in dirname encoding
        result = url_to_dirname("https://app.com/login")
        assert result == "app.com_s_login"

    def test_with_query(self):
        result = url_to_dirname("https://app.com/login?next=/admin")
        assert "login" in result
        assert "next" in result

    def test_empty(self):
        assert url_to_dirname("") == "_root"

    def test_no_scheme(self):
        result = url_to_dirname("app.com/login")
        assert "app.com" in result
        assert "login" in result


class TestSlugify:
    def test_spaces_to_dashes(self):
        assert slugify("hello world") == "hello-world"

    def test_special_chars_removed(self):
        assert slugify("csrf@token!") == "csrf-token"

    def test_fallback(self):
        assert slugify("!!!", fallback="unknown") == "unknown"

    def test_observation_slug_uses_title_and_run(self):
        assert (
            observation_slug(
                surface="recon",
                scope=APP_SCOPE,
                title="Href sweep",
                run_id="run-1",
            )
            == "recon-href-sweep-run-1"
        )


class TestTimeFilters:
    def test_parse_iso_time_filter(self):
        parsed = parse_time_filter("2026-07-08T15:00:00Z")
        assert parsed == datetime(2026, 7, 8, 15, 0, tzinfo=timezone.utc)

    def test_parse_date_time_filter(self):
        parsed = parse_time_filter("2026-07-08")
        assert parsed == datetime(2026, 7, 8, 0, 0, tzinfo=timezone.utc)

    def test_parse_relative_time_filter(self):
        parsed = parse_time_filter("24h")
        assert parsed.tzinfo is not None


# ---------------------------------------------------------------------------
# MapStore integration tests (real temp dir, no real program)
# ---------------------------------------------------------------------------


class TestMapStore:
    """Integration tests using a real MapStore backed by a temp directory."""

    @pytest.fixture
    def store(self, tmp_path: Path):
        """Create a MapStore pointed at a temp shared root."""
        # Create a minimal shared structure
        web_root = tmp_path / "web_bounty" / "testprog" / "web"
        recon = web_root / "recon"
        recon.mkdir(parents=True)
        (web_root / "context").mkdir(parents=True)
        (web_root / "notes").mkdir(parents=True)
        (web_root / "ledgers").mkdir(parents=True)
        (web_root / "reports").mkdir(parents=True)

        # Write minimal target_profile.json so storage_resolver works
        profile = {
            "program": "testprog",
            "family": "web_bounty",
            "lane": "web",
            "root_mode": "shared-default",
            "base_root": str(tmp_path),
            "family_root": str(tmp_path / "web_bounty"),
            "program_root": str(tmp_path / "web_bounty" / "testprog"),
            "canonical_root": str(web_root),
            "reports_root": str(web_root / "reports"),
            "ledger_root": str(web_root / "ledgers"),
            "working_root": str(web_root / "working"),
            "context_root": str(web_root / "context"),
            "notes_root": str(web_root / "notes"),
            "shared_root": str(tmp_path / "web_bounty" / "testprog" / "shared"),
            "recon_root": str(recon),
            "input_root": "",
            "allow_lane_autocreate": True,
        }
        (web_root / "context" / "target_profile.json").write_text(
            json.dumps(profile, indent=2)
        )

        return MapStore("testprog", root=str(tmp_path), create=True)

    def test_init_creates_structure(self, store: MapStore):
        root = store.init()
        assert root.exists()
        assert (root / "map.jsonl").exists()
        assert (root / "_app" / "index.md").exists()
        assert (root / "_crossref").exists()
        assert (root / ".mapstore.lock").exists()

    def test_init_does_not_create_report_or_ledger_layout(self, tmp_path: Path):
        store = MapStore("testprog", root=str(tmp_path), create=True)

        root = store.init()

        assert root == tmp_path / "web_bounty" / "testprog" / "web" / "recon" / "maps"
        assert root.exists()
        assert not (tmp_path / "web_bounty" / "testprog" / "web" / "reports").exists()
        assert not (tmp_path / "web_bounty" / "testprog" / "web" / "ledgers").exists()

    def test_write_url_scope(self, store: MapStore):
        store.init()
        path = store.write(
            url="https://app.com/login",
            surface="xss",
            body="## CSRF Token\n\nFound CSRF token `_csrf` in hidden input.\n",
            tags=["csrf", "xss-reflected"],
            agent="xss-worker",
            title="XSS at /login",
        )
        assert path.exists()
        assert "xss/app.com_s_login/xss-at-login/index.md" in str(path)
        content = path.read_text(encoding="utf-8")
        assert "CSRF Token" in content
        assert "Surface: xss" in content
        assert "URL: https://app.com/login" in content
        assert "#csrf" in content

    def test_long_titles_keep_distinct_bounded_observation_directories(self, store: MapStore):
        store.init()
        common = "Descriptive observation title " + "repeated words " * 30
        titles = [common + "first", common + "second"]
        paths = [
            store.write(
                url="https://app.com/login", surface="xss", body="Observed.\n",
                title=title, run_id="run-1",
            )
            for title in titles
        ]
        assert paths[0] != paths[1]
        assert all(path.exists() and len(path.parent.name.encode("utf-8")) <= 255 for path in paths)
        assert {entry["title"] for entry in store.query(tags=[])} == set(titles)

    def test_write_url_scope_projects_a_receipt_to_url_ingest(self, store: MapStore):
        store.init()
        path = store.write(
            url="https://app.com/search?q=one",
            surface="xss",
            body="Inert marker reflects in a quoted HTML attribute.\n",
            agent="xss-worker",
            run_id="map-run",
            title="quoted attribute reflection",
        )

        with url_ingest.get_conn(store.program, shared_base=store._layout.family_root) as conn:
            row = conn.execute(
                "SELECT lane, skill, test_family, status, evidence_path, run_id "
                "FROM test_runs"
            ).fetchone()
        assert dict(row) == {
            "lane": "xss",
            "skill": "map-store",
            "test_family": "observation-sync",
            "status": "surface_reviewed",
            "evidence_path": str(path),
            "run_id": "map-run",
        }

    def test_mapstore_url_projection_is_idempotent(self, store: MapStore):
        shared_base = store._layout.family_root
        assert url_ingest.sync_mapstore_observation(
            store.program,
            url="https://app.com/search?q=one",
            surface="unknown-surface",
            map_path="maps/recon/app.com_s_search/example/index.md",
            shared_base=shared_base,
        )
        assert not url_ingest.sync_mapstore_observation(
            store.program,
            url="https://app.com/search?q=one",
            surface="unknown-surface",
            map_path="maps/recon/app.com_s_search/example/index.md",
            shared_base=shared_base,
        )
        with url_ingest.get_conn(store.program, shared_base=shared_base) as conn:
            rows = conn.execute(
                "SELECT lane, skill, test_family FROM test_runs ORDER BY id"
            ).fetchall()
        assert [tuple(row) for row in rows] == [("recon", "map-store", "observation-sync")]

    def test_write_application_behavior_is_queryable_without_becoming_an_observation(self, store: MapStore):
        store.init()

        observation = store.write(
            url="https://onlinedoctor.example/api/v2/patientmessages/",
            surface="api",
            body="Upload request accepts user-controlled attachment fields.\n",
            title="attachment request contract",
        )
        path = store.write_behavior(
            name="Online Doctor attachment processing",
            kinds=["upload", "file-transform"],
            observation_paths=[observation.relative_to(store.maps_root).as_posix()],
            body="Client attempts HEIC conversion before upload. Server consumer is unknown.\n",
            tags=["health-data", "attachment"],
            agent="mapper",
            run_id="mapping-1",
        )

        assert path == store.maps_root / "_behaviors" / "online-doctor-attachment-processing" / "index.md"
        content = path.read_text(encoding="utf-8")
        assert "# Online Doctor attachment processing" in content
        assert "Kinds: upload, file-transform" in content
        assert "https://onlinedoctor.example/api/v2/patientmessages" in content

        behaviors = store.query_behaviors(kind="upload")
        assert len(behaviors) == 1
        assert behaviors[0]["id"] == "online-doctor-attachment-processing"
        assert behaviors[0]["urls"] == ["https://onlinedoctor.example/api/v2/patientmessages"]
        assert behaviors[0]["observation_paths"] == [observation.relative_to(store.maps_root).as_posix()]
        assert store.query(url="https://onlinedoctor.example/api/v2/patientmessages") == [store.query()[0]]
        with url_ingest.get_conn(store.program, shared_base=store._layout.family_root) as conn:
            receipts = conn.execute("SELECT evidence_path FROM test_runs ORDER BY id").fetchall()
        assert [row["evidence_path"] for row in receipts] == [str(observation)]

    def test_concurrent_behavior_writes_and_observation_links_preserve_all_records(self, store: MapStore, tmp_path: Path):
        store.init()
        sources = [
            store.write(
                url=f"https://app.com/import/{number}", surface="api",
                body=f"XML import endpoint {number} accepts a document.\n", title=f"XML import {number}",
            )
            for number in ("one", "two")
        ]
        root = str(store._layout.base_root)
        cwd = Path(__file__).resolve().parents[1]
        behavior_commands = []
        for number, source in enumerate(sources, start=1):
            behavior_commands.append([
                sys.executable, "agents/map_store.py", "behavior", "write",
                "--program", "testprog", "--root", root,
                "--name", f"XML import parser {number}", "--kind", "parser",
                "--observation", source.relative_to(store.maps_root).as_posix(),
                "--body", f"Parser {number} is evidenced by the cited observation.",
            ])
        behavior_results = [
            process.communicate() for process in [
                subprocess.Popen(command, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                for command in behavior_commands
            ]
        ]
        assert all(not stderr for _, stderr in behavior_results), behavior_results
        assert {entry["id"] for entry in store.query_behaviors(kind="parser")} == {
            "xml-import-parser-1", "xml-import-parser-2",
        }

        link_commands = []
        for number in ("one", "two"):
            link_commands.append([
                sys.executable, "agents/map_store.py", "write",
                "--program", "testprog", "--root", root,
                "--url", f"https://app.com/import/{number}/validation", "--surface", "api",
                "--body", f"Validation observation for import {number}.",
                "--behavior", "XML import parser 1",
            ])
        link_results = [
            process.communicate() for process in [
                subprocess.Popen(command, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                for command in link_commands
            ]
        ]
        assert all(not stderr for _, stderr in link_results), link_results
        linked = store.query(url="https://app.com/import/one/validation") + store.query(url="https://app.com/import/two/validation")
        assert {entry["behaviors"][0] for entry in linked} == {"xml-import-parser-1"}

    def test_observation_can_link_to_an_existing_application_behavior(self, store: MapStore):
        store.init()
        source = store.write(
            url="https://app.com/stocknotification", surface="api",
            body="XML request body is accepted.\n", title="XML input",
        )
        store.write_behavior(
            name="XML notification parser",
            kinds=["parser", "notification-input"],
            observation_paths=[source.relative_to(store.maps_root).as_posix()],
            body="Unauthenticated XML request body is accepted.\n",
        )

        path = store.write(
            url="https://app.com/stocknotification",
            surface="api",
            body="DOCTYPE behavior has not been characterized.\n",
            title="XML request acceptance",
            behaviors=["XML notification parser"],
        )

        entry = store.query(url="https://app.com/stocknotification")[0]
        assert entry["behaviors"] == ["xml-notification-parser"]
        assert "Application Behaviors: xml-notification-parser" in path.read_text(encoding="utf-8")

    def test_same_second_observation_writes_return_newest_first(self, store: MapStore, monkeypatch):
        store.init()
        monkeypatch.setattr("agents.map_store.iso_now", lambda: "2026-10-19T00:00:00Z")
        first = store.write(url="https://app.example/inbox", surface="js", body="Initial input.\n", title="first")
        second = store.write(url="https://app.example/inbox", surface="js", body="Observed sink.\n", title="second")
        assert first != second
        assert [entry["title"] for entry in store.query(url="https://app.example/inbox")] == ["second", "first"]

    def test_later_behavior_link_requires_explicit_cumulative_path_update(self, store: MapStore):
        store.init()
        first = store.write(url="https://app.com/import", surface="api", body="Upload accepted.\n")
        first_rel = first.relative_to(store.maps_root).as_posix()
        store.write_behavior(
            name="Import pipeline", kinds=["upload"],
            observation_paths=[first_rel], body="Observed upload input.\n",
        )
        later = store.write(
            url="https://app.com/import/preview", surface="api",
            body="Preview of uploaded document observed.\n", behaviors=["Import pipeline"],
        )
        later_rel = later.relative_to(store.maps_root).as_posix()
        assert store.query_behaviors(kind="upload")[0]["observation_paths"] == [first_rel]
        assert store.query(url="https://app.com/import/preview")[0]["behaviors"] == ["import-pipeline"]

        store.write_behavior(
            name="Import pipeline", kinds=["upload"],
            observation_paths=[first_rel, later_rel],
            body="Observed upload and preview; downstream processing unknown.\n",
        )
        assert store.query_behaviors(kind="upload")[0]["observation_paths"] == [first_rel, later_rel]

    def test_cli_behavior_write_and_query(self, store: MapStore, tmp_path: Path):
        body_file = tmp_path / "behavior.md"
        body_file.write_text("XML is accepted without authentication.\n", encoding="utf-8")
        root = str(store._layout.base_root)
        source = store.write(
            url="https://app.com/stocknotification", surface="api",
            body="XML input observed.\n", title="CLI XML input",
        )
        source_path = source.relative_to(store.maps_root).as_posix()
        write = subprocess.run(
            [
                sys.executable, "agents/map_store.py", "behavior", "write",
                "--program", "testprog", "--root", root,
                "--name", "XML notification parser", "--kind", "parser",
                "--observation", source_path, "--body-file", str(body_file),
                "--anchor", "StockNotification", "--summary", "XML input → parser; downstream unknown",
            ],
            cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True,
        )
        assert write.returncode == 0, write.stderr
        query = subprocess.run(
            [
                sys.executable, "agents/map_store.py", "behavior", "query",
                "--program", "testprog", "--root", root, "--kind", "parser", "--json",
            ],
            cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True,
        )
        assert query.returncode == 0, query.stderr
        assert json.loads(query.stdout)[0]["id"] == "xml-notification-parser"
        assert store.query_behaviors(location="StockNotification")[0]["summary"] == "XML input → parser; downstream unknown"
        observation = subprocess.run(
            [
                sys.executable, "agents/map_store.py", "write", "--program", "testprog", "--root", root,
                "--url", "https://app.com/stocknotification", "--surface", "api", "--body", "XML accepted.",
                "--behavior", "XML notification parser",
            ],
            cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True,
        )
        assert observation.returncode == 0, observation.stderr
        assert store.query(url="https://app.com/stocknotification")[0]["behaviors"] == ["xml-notification-parser"]

    def test_location_orientation_and_exact_drilldown(self, store: MapStore):
        store.init()
        source = store.write(
            url="https://app.example/inbox", surface="js",
            title="Observed notification action",
            body="actions[].href reaches location.href. Attempts: runs/a/attempts.jsonl.\n",
        )
        relative = source.relative_to(store.maps_root).as_posix()
        store.write_behavior(
            name="Courier notification navigation", kinds=["navigation-sink"],
            observation_paths=[relative], anchors=["CourierInbox", "actions[].href"],
            summary="actions[].href → location.href; writer unknown",
            body="Observed action navigation; source writer not established.\n",
        )
        unrelated = store.write(url="https://other.example/inbox", surface="js", body="Other inbox.\n")
        store.write_behavior(name="Other inbox", kinds=["navigation-sink"],
                             observation_paths=[unrelated.relative_to(store.maps_root).as_posix()],
                             anchors=["CourierInbox"], body="Other host.\n")
        with pytest.raises(ValueError, match="multiple hosts"):
            store.query_behaviors(location="CourierInbox")
        assert [row["id"] for row in store.query_behaviors(location="CourierInbox", url="https://app.example/inbox")] == ["courier-notification-navigation"]
        assert [row["id"] for row in store.query_behaviors(url="https://app.example/inbox")] == ["courier-notification-navigation"]
        assert store.query_behaviors(url="https://app.example/inbox/other") == []
        detail = store.behavior_detail("courier-notification-navigation")
        assert detail["observations"][0]["path"] == relative
        assert detail["observations"][0]["status"] == "active"
        assert "writer not established" in detail["body"]
        assert "runs/a/attempts.jsonl" not in detail["body"]  # no bulk Attempt ingest

    def test_legacy_behavior_update_keeps_orientation_metadata(self, store: MapStore):
        store.init()
        observation = store.write(url="https://app.example/inbox", surface="js", body="Observed action.\n")
        relative = observation.relative_to(store.maps_root).as_posix()
        store.write_behavior(name="Courier action", kinds=["sink"], observation_paths=[relative],
                             body="Initial observation.\n", anchors=["CourierInbox"],
                             summary="action.href → navigation")
        store.write_behavior(name="Courier action", kinds=["sink"], observation_paths=[relative],
                             body="Updated observation.\n")
        row = store.query_behaviors(location="CourierInbox")[0]
        assert row["summary"] == "action.href → navigation"
        assert "Summary: action.href → navigation" in store.behavior_detail(row["id"])["body"]

    def test_location_cli_is_bounded_and_reports_truncation(self, store: MapStore):
        store.init()
        for name in ("Inbox action A", "Inbox action B"):
            observation = store.write(url="https://app.example/inbox", surface="js", body=name, title=name)
            store.write_behavior(name=name, kinds=["sink"],
                                 observation_paths=[observation.relative_to(store.maps_root).as_posix()],
                                 body=name, anchors=["CourierInbox"], summary=name)
        command = [sys.executable, "agents/map_store.py", "behavior", "query",
                   "--program", "testprog", "--root", str(store._layout.base_root),
                   "--location", "CourierInbox", "--limit", "1", "--json"]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True)
        assert result.returncode == 0, result.stderr
        assert len(json.loads(result.stdout)) == 1
        assert "truncated" in result.stderr
        shown = subprocess.run([sys.executable, "agents/map_store.py", "behavior", "show",
                                "--program", "testprog", "--root", str(store._layout.base_root),
                                "--id", "inbox-action-a", "--json"],
                               cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True)
        assert shown.returncode == 0, shown.stderr
        assert json.loads(shown.stdout)["observations"][0]["status"] == "active"

    def test_cli_documented_observation_path_can_create_behavior(self, store: MapStore, tmp_path: Path):
        observation_body = tmp_path / "request-observation.md"
        observation_body.write_text("Observed attachment input.\n", encoding="utf-8")
        behavior_body = tmp_path / "attachment-behavior.md"
        behavior_body.write_text("Attachment input observed; downstream unknown.\n", encoding="utf-8")
        root = str(store._layout.base_root)
        cwd = Path(__file__).resolve().parents[1]
        observed = subprocess.run(
            [sys.executable, "agents/map_store.py", "write", "--program", "testprog", "--root", root,
             "--url", "https://app.example/api/attachments", "--surface", "api",
             "--title", "request observation", "--body-file", str(observation_body)],
            cwd=cwd, text=True, capture_output=True,
        )
        assert observed.returncode == 0, observed.stderr
        printed = Path(observed.stdout.strip())
        assert printed.is_absolute() and printed.is_file()
        relative = printed.relative_to(store.maps_root).as_posix()
        assert relative == "api/app.example_s_api_s_attachments/request-observation/index.md"
        created = subprocess.run(
            [sys.executable, "agents/map_store.py", "behavior", "write",
             "--program", "testprog", "--root", root, "--family", "web_bounty", "--lane", "web",
             "--name", "Attachment processing", "--kind", "upload", "--kind", "file-transform",
             "--observation", relative, "--body-file", str(behavior_body),
             "--tags", "attachment,user-controlled"],
            cwd=cwd, text=True, capture_output=True,
        )
        assert created.returncode == 0, created.stderr
        assert store.query_behaviors(kind="upload")[0]["observation_paths"] == [relative]

    def test_write_app_scope(self, store: MapStore):
        store.init()
        path = store.write(
            surface="electron",
            body="Renderer is sandboxed. No nodeIntegration.\n",
            scope=APP_SCOPE,
            tags=["sandboxed-renderer"],
        )
        assert "_app/electron-sandboxed-renderer/index.md" in str(path)
        assert (store.maps_root / "_app" / "index.md").exists()

    def test_write_surface_scope(self, store: MapStore):
        store.init()
        path = store.write(
            surface="xss",
            body="All XSS here is sandbox-only.\n",
            scope=SURFACE_SCOPE,
            tags=["sandbox-only"],
        )
        assert "xss/_surface/xss-sandbox-only/index.md" in str(path)
        assert (store.maps_root / "xss" / "_surface").exists()

    def test_app_scope_writes_do_not_overwrite_each_other(self, store: MapStore):
        store.init()
        first = store.write(
            surface="recon",
            body="Href sweep found navigation endpoints.\n",
            scope=APP_SCOPE,
            title="href-sweep",
        )
        second = store.write(
            surface="recon",
            body="Sourcemap gap remains unresolved.\n",
            scope=APP_SCOPE,
            title="sourcemap-gap",
        )

        assert first != second
        assert "Href sweep" in first.read_text(encoding="utf-8")
        assert "Sourcemap gap" in second.read_text(encoding="utf-8")
        entries = store.query(scope=APP_SCOPE)
        assert len(entries) == 2
        assert {entry["title"] for entry in entries} == {"href-sweep", "sourcemap-gap"}

    def test_app_scope_duplicate_titles_get_collision_safe_paths(self, store: MapStore):
        store.init()
        first = store.write(
            surface="recon",
            body="First app-wide note.\n",
            scope=APP_SCOPE,
            title="shared title",
        )
        second = store.write(
            surface="recon",
            body="Second app-wide note.\n",
            scope=APP_SCOPE,
            title="shared title",
        )

        # Never clobbered; the same-identity re-write supersedes the first.
        assert first != second
        assert first.parent.name == "recon-shared-title"
        assert second.parent.name == "recon-shared-title-2"
        assert "First app-wide note" in first.read_text(encoding="utf-8")
        assert [e["path"] for e in store.query(scope=APP_SCOPE)] == [
            second.relative_to(store.maps_root).as_posix()
        ]
        assert len(store.query(scope=APP_SCOPE, include_archived=True)) == 2

    def test_write_updates_index(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/login",
            surface="js",
            body="CSP: unsafe-inline allowed.\n",
            tags=["csp", "xss-relevant"],
            agent="js-worker",
        )
        entries = store._read_index()
        assert len(entries) == 1
        assert entries[0]["url"] == "https://app.com/login"
        assert entries[0]["surface"] == "js"
        assert entries[0]["scope"] == "url"
        assert entries[0]["status"] == "active"
        assert "csp" in entries[0]["tags"]
        assert "xss-relevant" in entries[0]["tags"]

    def test_write_accepts_candidate_status(self, store: MapStore):
        store.init()
        path = store.write(
            url="https://app.com/gadget",
            surface="xss",
            body="Promising render primitive, not proven reusable yet.\n",
            tags=["gadget"],
            status="candidate",
            title="candidate gadget",
        )

        entries = store.query(statuses=["candidate"])
        assert len(entries) == 1
        assert entries[0]["status"] == "candidate"
        assert "Status: candidate" in path.read_text(encoding="utf-8")

    def test_defended_status_is_visible_and_distinct_from_failed(self, store: MapStore):
        store.init()
        path = store.write(
            url="https://app.com/wallet/link",
            surface="idor",
            body="A second owned account is rejected by the ownership check.\n",
            tags=["idor", "ownership-enforced"],
            status=DEFENDED_STATUS,
            title="wallet-link ownership defense",
        )

        entries = store.query(statuses=[DEFENDED_STATUS])
        assert len(entries) == 1
        assert entries[0]["status"] == DEFENDED_STATUS
        assert store.query(tags=["ownership-enforced"])[0]["status"] == DEFENDED_STATUS
        assert "Status: defended" in path.read_text(encoding="utf-8")

    @pytest.mark.parametrize("alias", ["defend", "defense-confirmed", "enforced"])
    def test_defended_status_aliases_normalize(self, alias: str):
        assert normalize_status(alias) == DEFENDED_STATUS

    def test_update_status_archives_with_reason_and_hides_by_default(self, store: MapStore):
        store.init()
        path = store.write(
            url="https://app.com/gadget",
            surface="ssrf",
            body="Webhook import fetches attacker URL.\n",
            tags=["gadget"],
            title="webhook gadget",
        )
        rel_path = path.relative_to(store.maps_root).as_posix()

        updated = store.update_status(
            path=rel_path,
            status=ARCHIVED_STATUS,
            reason="Retested current import flow twice; endpoint no longer performs server fetch.",
            agent="ssrf-worker",
        )

        assert updated["status"] == ARCHIVED_STATUS
        assert updated["status_agent"] == "ssrf-worker"
        assert updated["status_history"][0]["status"] == ARCHIVED_STATUS
        content = path.read_text(encoding="utf-8")
        assert "Status: archived" in content
        assert "endpoint no longer performs server fetch" in content
        assert store.query(tags=["gadget"]) == []
        archived = store.query(tags=["gadget"], include_archived=True)
        assert len(archived) == 1
        assert archived[0]["status"] == ARCHIVED_STATUS

    def test_archived_observation_is_removed_from_pointer_index(self, store: MapStore):
        store.init()
        keep = store.write(
            url="https://app.com/gadget",
            surface="ssrf",
            body="Webhook import still fetches attacker URL.\n",
            tags=["gadget"],
            title="current webhook gadget",
        )
        archived = store.write(
            url="https://app.com/gadget",
            surface="ssrf",
            body="Old webhook import behavior.\n",
            tags=["gadget"],
            title="old webhook gadget",
        )

        store.update_status(
            path=archived.relative_to(store.maps_root).as_posix(),
            status=ARCHIVED_STATUS,
            reason="Retested current import flow twice; old fetch path is gone.",
            agent="ssrf-worker",
        )

        pointer = keep.parent.parent / "index.md"
        content = pointer.read_text(encoding="utf-8")
        assert "current webhook gadget" in content
        assert "old webhook gadget" not in content

    def test_rebuild_crossref_excludes_archived_observations(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/report",
            surface="xss",
            body="Current report title behavior.\n",
            tags=["xss"],
            title="current report behavior",
        )
        archived = store.write(
            url="https://app.com/report",
            surface="ssrf",
            body="Old import fetch behavior.\n",
            tags=["gadget"],
            title="old import gadget",
        )
        store.update_status(
            path=archived.relative_to(store.maps_root).as_posix(),
            status=ARCHIVED_STATUS,
            reason="Retested current report import twice; server fetch no longer happens.",
            agent="ssrf-worker",
        )

        count = store.rebuild_crossref()
        assert count == 1
        crossref_file = (
            store.maps_root
            / "_crossref"
            / url_to_dirname("https://app.com/report")
            / "index.md"
        )
        content = crossref_file.read_text(encoding="utf-8")
        assert "current report behavior" in content
        assert "old import gadget" not in content

    def test_cli_update_status_accepts_defended_alias(self, store: MapStore):
        store.init()
        repo_root = Path(__file__).resolve().parents[1]
        path = store.write(
            url="https://app.com/gadget",
            surface="xss",
            body="Stored title reaches preview.\n",
            tags=["gadget"],
            title="stored preview gadget",
        )
        rel_path = path.relative_to(store.maps_root).as_posix()

        proc = subprocess.run([
            sys.executable,
            "agents/map_store.py",
            "update-status",
            "--program",
            "testprog",
            "--root",
            str(store._layout.base_root),
            "--path",
            rel_path,
            "--status",
            "defense-confirmed",
            "--reason",
            "Current preview enforces the tested ownership boundary.",
            "--agent",
            "xss-worker",
        ], cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        results = store.query(statuses=[DEFENDED_STATUS])
        assert len(results) == 1
        assert results[0]["status_reason"] == "Current preview enforces the tested ownership boundary."
        assert "nothing here says what would reopen this" in proc.stderr

    @pytest.mark.parametrize("status, reason, nudged", [
        ("archived", "Title never reaches the preview.", True),
        ("archived", "Title never reaches the preview; reopen when the preview build changes.", False),
        ("archived", "Superseded by the corrected preview entry.", False),
        ("active", "Title reaches the preview again.", False),
    ])
    def test_closing_status_is_saved_and_nudges_for_a_way_back(self, store: MapStore, capsys, status, reason, nudged):
        store.init()
        path = store.write(url="https://app.com/gadget", surface="xss", body="Stored title.\n", title="stored title")
        code = map_store_main(["update-status", "--program", "testprog", "--root", str(store._layout.base_root),
                               "--path", path.relative_to(store.maps_root).as_posix(),
                               "--status", status, "--reason", reason])
        assert code == 0
        assert ("NOTE: saved" in capsys.readouterr().err) is nudged
        assert store.query(statuses=[status])[0]["status_reason"] == reason

    def test_query_by_url_and_surface(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/login",
            surface="js",
            body="JS observations.\n",
            tags=["csp"],
        )
        store.write(
            url="https://app.com/login",
            surface="xss",
            body="XSS observations.\n",
            tags=["reflected"],
        )
        store.write(
            url="https://app.com/signup",
            surface="xss",
            body="Signup XSS.\n",
            tags=["stored"],
        )

        # Query login, XSS surface only
        results = store.query(url="https://app.com/login", surface="xss")
        assert len(results) == 1
        assert results[0]["surface"] == "xss"
        assert results[0]["url"] == "https://app.com/login"

    def test_dedupe_intent_answers_tested_and_tested_for(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/settings/change_email",
            surface="access-control",
            body="No-password OAuth email change was confirmed by human.\n",
            tags=["auth", "oauth", "email-change", "human-confirmed"],
            title="oauth no-password email change",
            status="needs_recheck",
        )
        store.write(
            url="https://app.com/settings/change_email",
            surface="csrf",
            body="CSRF reachability was not isolated.\n",
            tags=["csrf", "negative"],
            title="csrf not isolated",
            status="failed",
        )

        results = store.query(url="https://app.com/settings/change_email")
        summary = build_query_intent_summary(results, intent="dedupe")

        assert summary["tested"] == "partial"
        assert "auth" in summary["tested_for"]
        assert "csrf" in summary["tested_for"]
        assert "oauth" in summary["tested_for"]
        assert summary["status_counts"]["needs_recheck"] == 1
        assert summary["status_counts"]["failed"] == 1

    def test_cli_query_intent_dedupe_json(self, store: MapStore):
        store.init()
        repo_root = Path(__file__).resolve().parents[1]
        store.write(
            url="https://app.com/login",
            surface="xss",
            body="Login redirect reflected value tested for reflected XSS.\n",
            tags=["xss-reflected", "negative"],
            title="login reflected xss negative",
            status="failed",
        )

        proc = subprocess.run([
            sys.executable,
            "agents/map_store.py",
            "query",
            "--program",
            "testprog",
            "--root",
            str(store._layout.base_root),
            "--url",
            "https://app.com/login",
            "--intent",
            "dedupe",
            "--json",
        ], cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        payload = json.loads(proc.stdout)
        assert payload["intent"] == "dedupe"
        assert payload["tested"] == "partial"
        assert "xss" in payload["tested_for"]

    def test_cli_dedupe_url_excludes_app_and_surface_scoped_observations(self, store: MapStore):
        """A URL dedupe answer must not inflate coverage with broad observations."""
        store.init()
        repo_root = Path(__file__).resolve().parents[1]
        target_url = "https://app.com/projects/alpha"
        store.write(
            url=target_url,
            surface="xss",
            body="Target route was tested for reflected XSS.\n",
            tags=["xss-reflected", "negative"],
            title="target reflected xss negative",
            status="failed",
        )
        store.write(
            url="https://app.com/projects/bravo",
            surface="xss",
            body="Unrelated route was tested for stored XSS.\n",
            tags=["xss-stored", "negative"],
            title="unrelated stored xss negative",
            status="failed",
        )
        store.write(
            surface="xss",
            scope=SURFACE_SCOPE,
            body="Surface-wide XSS guidance.\n",
            tags=["xss"],
            title="surface-wide xss guidance",
        )
        store.write(
            surface="auth",
            scope=APP_SCOPE,
            body="Application-wide authentication guidance.\n",
            tags=["auth"],
            title="app-wide auth guidance",
        )

        proc = subprocess.run([
            sys.executable,
            "agents/map_store.py",
            "query",
            "--program",
            "testprog",
            "--root",
            str(store._layout.base_root),
            "--url",
            target_url,
            "--intent",
            "dedupe",
            "--json",
        ], cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        payload = json.loads(proc.stdout)
        assert payload["observation_count"] == 1
        assert [obs["url"] for obs in payload["observations"]] == [target_url]
        assert {obs["scope"] for obs in payload["observations"]} == {URL_SCOPE}

    def test_goal_tunnel_guard_triggers_on_consecutive_old_leads(self):
        decision = evaluate_tunnel_vision_guard(
            [
                {"source": "current-run", "fresh_observation": True},
                {"source": "mapstore-old-lead"},
                {"source": "mapstore-old-lead"},
            ],
            run_mode="find-vuln",
        )

        assert decision["active"] is True
        assert decision["triggered"] is True
        assert decision["reason"] == "consecutive-mapstore-old-leads"

    def test_tunnel_guard_disabled_for_repass(self):
        decision = evaluate_tunnel_vision_guard(
            [
                {"source": "mapstore-old-lead"},
                {"source": "mapstore-old-lead"},
            ],
            run_mode="repass",
        )

        assert decision["active"] is False
        assert decision["triggered"] is False

    def test_goal_tunnel_guard_allows_fresh_current_run_observations(self):
        decision = evaluate_tunnel_vision_guard(
            [
                {"source": "mapstore-old-lead"},
                {"source": "current-run", "fresh_observation": True},
                {"source": "current-run"},
            ],
            run_mode="goal",
        )

        assert decision["active"] is True
        assert decision["triggered"] is False

    def test_query_url_without_trailing_slash(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/login",
            surface="js",
            body="Test.\n",
        )
        # Query with trailing slash
        results = store.query(url="https://app.com/login/")
        assert len(results) == 1

    def test_query_cross_surface_relevance(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/login",
            surface="js",
            body="CSP: unsafe-inline.\n",
            tags=["csp", "xss-relevant"],
        )
        store.write(
            url="https://app.com/login",
            surface="ssrf",
            body="Webhook candidate.\n",
            tags=["webhook"],
        )

        # XSS agent queries — should see JS entry (tagged xss-relevant)
        # but NOT SSRF entry
        results = store.query(url="https://app.com/login", surface="xss")
        surfaces = {r["surface"] for r in results}
        assert "js" in surfaces  # tagged xss-relevant
        assert "ssrf" not in surfaces  # not relevant

    def test_query_app_wide_always_visible(self, store: MapStore):
        store.init()
        store.write(
            surface="electron",
            body="Renderer sandboxed.\n",
            scope=APP_SCOPE,
            tags=["sandboxed-renderer"],
        )
        store.write(
            url="https://app.com/login",
            surface="ssrf",
            body="SSRF candidate.\n",
            tags=["webhook"],
        )

        # XSS agent querying login — should see app-wide entry even
        # though it's not XSS surface
        results = store.query(url="https://app.com/login", surface="xss")
        assert any(r["scope"] == APP_SCOPE for r in results)

    def test_query_all_surfaces(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/login",
            surface="js",
            body="JS notes.\n",
        )
        store.write(
            url="https://app.com/login",
            surface="xss",
            body="XSS notes.\n",
        )
        store.write(
            url="https://app.com/login",
            surface="auth",
            body="Auth notes.\n",
        )

        # No surface filter → all surfaces for this URL
        results = store.query(url="https://app.com/login")
        surfaces = {r["surface"] for r in results}
        assert surfaces == {"js", "xss", "auth"}

    def test_query_filters_by_required_tags_across_surfaces(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/report",
            surface="xss",
            body="Stored render primitive.\n",
            tags=["gadget", "confirmed", "xss-stored"],
        )
        store.write(
            url="https://app.com/report",
            surface="idor",
            body="Interesting but not confirmed.\n",
            tags=["idor-user-id"],
        )
        store.write(
            url="https://app.com/import",
            surface="ssrf",
            body="Confirmed fetch primitive.\n",
            tags=["gadget", "confirmed", "ssrf-webhook"],
        )

        results = store.query(tags=["gadget"])
        assert {r["surface"] for r in results} == {"xss", "ssrf"}

        confirmed_gadgets = store.query(tags=["gadget", "confirmed"])
        assert {r["surface"] for r in confirmed_gadgets} == {"xss", "ssrf"}

        no_match = store.query(tags=["gadget", "idor-user-id"])
        assert no_match == []

    def test_query_keeps_crossfamily_entry_with_same_relative_path(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/login",
            surface="api",
            body="Web bounty observation.\n",
        )
        local_entry = store._read_index()[0]
        cross_family_entry = {
            **local_entry,
            "body": "Binary observation.",
            "_crossfamily_source": "binaries/exe",
        }

        results = store.query(
            url="https://app.com/login",
            cross_family_entries=[cross_family_entry],
        )

        assert len(results) == 2
        assert {r.get("_crossfamily_source", "local") for r in results} == {
            "local",
            "binaries/exe",
        }

    def test_url_scope_writes_do_not_overwrite_same_endpoint_surface(self, store: MapStore):
        store.init()
        first = store.write(
            url="https://app.com/login",
            surface="js",
            body="First version.\n",
            tags=["v1"],
            title="script inventory",
        )
        second = store.write(
            url="https://app.com/login",
            surface="js",
            body="Updated version.\n",
            tags=["v2"],
            title="sourcemap gap",
        )

        assert first != second
        assert "First version" in first.read_text(encoding="utf-8")
        assert "Updated version" in second.read_text(encoding="utf-8")
        entries = store._read_index()
        assert len(entries) == 2
        assert {entry["title"] for entry in entries} == {"script inventory", "sourcemap gap"}

    def test_url_scope_duplicate_titles_get_collision_safe_paths(self, store: MapStore):
        store.init()
        first = store.write(
            url="https://app.com/upload",
            surface="xss",
            body="Filename marker reflected.\n",
            tags=["xss"],
            title="filename parameter",
        )
        second = store.write(
            url="https://app.com/upload",
            surface="xss",
            body="Filename quote transform tested.\n",
            tags=["xss"],
            title="filename parameter",
        )

        assert first != second
        assert first.parent.name == "filename-parameter"
        assert second.parent.name == "filename-parameter-2"
        assert "Filename marker reflected" in first.read_text(encoding="utf-8")
        results = store.query(url="https://app.com/upload", surface="xss")
        assert [e["path"] for e in results] == [second.relative_to(store.maps_root).as_posix()]
        assert len(store.query(url="https://app.com/upload", include_archived=True)) == 2

    # -- same-identity re-writes (PC-20261006-184250-c75063f4) ---------------

    def _rel(self, store: MapStore, path: Path) -> str:
        return path.relative_to(store.maps_root).as_posix()

    def test_corrected_rewrite_from_later_run_supersedes_stale_entry(self, store: MapStore):
        store.init()
        common: dict[str, Any] = dict(
            url="https://app.com/upload", surface="api", scope=URL_SCOPE,
            title="upload endpoint reachability", tags=["reachability", "api-upload"],
            agent="bunny-worker",
        )
        stale = store.write(body="Surface unreachable.\n", run_id="run-a", **common)
        current = store.write(body="Surface is live: 200 OK.\n", run_id="run-b", **common)
        stale_rel, current_rel = self._rel(store, stale), self._rel(store, current)

        # A later agent sees exactly one current fact for this identity.
        visible = store.query(url="https://app.com/upload")
        assert [e["path"] for e in visible] == [current_rel]
        assert visible[0]["supersedes"] == [stale_rel]

        # History kept: the stale entry is archived, linked, and its body intact.
        archived = next(e for e in store.query(include_archived=True) if e["path"] == stale_rel)
        assert archived["status"] == ARCHIVED_STATUS
        assert archived["superseded_by"] == current_rel
        assert current_rel in archived["status_reason"]
        assert archived["status_history"][-1]["status"] == ARCHIVED_STATUS
        text = stale.read_text(encoding="utf-8")
        assert "Surface unreachable." in text
        assert "Status: archived" in text and f"Superseded by {current_rel}" in text
        pointer = (stale.parent.parent / "index.md").read_text(encoding="utf-8")
        assert current.parent.name in pointer and stale.parent.name not in pointer

    def _gadget(self, store: MapStore, *, tags: list[str], body: str = "Capability:\n- grants: x\n") -> Path:
        return store.write(
            url="https://app.com/api/token", surface="cors", scope=URL_SCOPE,
            title="token read from sibling origin", tags=tags, body=body, agent="audit",
        )

    def test_marker_tag_is_added_and_removed_in_place(self, store: MapStore):
        store.init()
        obs = self._gadget(store, tags=["gadget", "cors"])
        rel = self._rel(store, obs)

        entry = store.update_marker_tags(path=rel, add=["close-to-bug"], reason="one link left: owned subdomain upload", agent="audit")
        assert entry["tags"] == ["close-to-bug", "cors", "gadget"]
        assert [e["path"] for e in store.query(tags=["close-to-bug"])] == [rel]
        text = obs.read_text(encoding="utf-8")
        assert "Tags: #close-to-bug #cors #gadget" in text
        assert "tags +close-to-bug by `audit`" in text and "one link left" in text
        assert entry["tag_history"][-1]["added"] == ["close-to-bug"]

        # Unchanged request is a no-op; removal clears query visibility, same path, one entry.
        store.update_marker_tags(path=rel, add=["close-to-bug"], reason="again", agent="audit")
        assert obs.read_text(encoding="utf-8").count("tags +close-to-bug") == 1
        entry = store.update_marker_tags(path=rel, remove=["close-to-bug"], reason="link tested negative", agent="audit")
        assert entry["tags"] == ["cors", "gadget"]
        assert store.query(tags=["close-to-bug"]) == []
        assert [e["path"] for e in store.query(include_archived=True)] == [rel]
        assert "Tags: #cors #gadget" in obs.read_text(encoding="utf-8")

    def test_marker_tags_stay_out_of_supersede_identity(self, store: MapStore, capsys):
        store.init()
        first = self._gadget(store, tags=["gadget", "cors"])
        store.update_marker_tags(path=self._rel(store, first), add=["close-to-bug"], reason="one link left", agent="audit")
        # A later re-write without the marker still supersedes, and says the marker was dropped.
        second = self._gadget(store, tags=["gadget", "cors"], body="Capability:\n- grants: x\n- tried: link negative\n")
        visible = store.query(url="https://app.com/api/token")
        assert [e["path"] for e in visible] == [self._rel(store, second)]
        assert "carried close-to-bug" in capsys.readouterr().err
        # A re-write that adds the marker supersedes the untagged entry too.
        third = self._gadget(store, tags=["gadget", "cors", "close-to-bug"])
        visible = store.query(url="https://app.com/api/token")
        assert [e["path"] for e in visible] == [self._rel(store, third)]
        assert visible[0]["tags"] == ["close-to-bug", "cors", "gadget"]

    def test_tag_change_refuses_fact_tags_and_bad_input(self, store: MapStore):
        store.init()
        rel = self._rel(store, self._gadget(store, tags=["gadget"]))
        with pytest.raises(ValueError, match="titled re-write"):
            store.update_marker_tags(path=rel, add=["xss"], reason="r")
        with pytest.raises(ValueError, match="--add or --remove"):
            store.update_marker_tags(path=rel, reason="r")
        with pytest.raises(ValueError, match="added and removed"):
            store.update_marker_tags(path=rel, add=["close-to-bug"], remove=["close-to-bug"], reason="r")
        with pytest.raises(ValueError, match="reason is required"):
            store.update_marker_tags(path=rel, add=["close-to-bug"], reason="  ")
        with pytest.raises(ValueError, match="No MapStore entry"):
            store.update_marker_tags(path="cors/nope/index.md", add=["close-to-bug"], reason="r")
        assert store.query()[0]["tags"] == ["gadget"]

    def test_cli_tag_adds_marker(self, store: MapStore):
        store.init()
        rel = self._rel(store, self._gadget(store, tags=["gadget"]))
        cli = [sys.executable, "agents/map_store.py", "tag", "--program", "testprog",
               "--root", str(store._layout.base_root), "--path", rel]
        done = subprocess.run([*cli, "--add", "close-to-bug", "--reason", "one link left"],
                              cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True)
        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == f"{rel} tags: close-to-bug, gadget"
        refused = subprocess.run([*cli, "--add", "xss", "--reason", "r"],
                                 cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True)
        assert refused.returncode != 0 and "titled re-write" in refused.stderr

    def test_close_to_bug_requires_the_gadget_tag(self, store: MapStore):
        store.init()
        with pytest.raises(ValueError, match="close-to-bug marks a gadget"):
            store.write(url="https://app.com/a", surface="ato", title="note", tags=["2fa", "close-to-bug"], body="x\n")
        rel = self._rel(store, store.write(url="https://app.com/a", surface="ato", title="note", tags=["2fa"], body="x\n"))
        with pytest.raises(ValueError, match="close-to-bug marks a gadget"):
            store.update_marker_tags(path=rel, add=["close-to-bug"], reason="one link left")
        # An entry tagged before this rule can still have the marker removed.
        entries = store._read_index()
        entries[0]["tags"] = ["2fa", "close-to-bug"]
        store._write_index(entries)
        entry = store.update_marker_tags(path=rel, remove=["close-to-bug"], reason="not a gadget")
        assert entry["tags"] == ["2fa"]

    def test_gadget_query_marks_close_to_bug(self, store: MapStore):
        store.init()
        rel = self._rel(store, self._gadget(store, tags=["gadget", "cors", "close-to-bug"]))
        done = subprocess.run(
            [sys.executable, "agents/map_store.py", "query", "--program", "testprog",
             "--root", str(store._layout.base_root), "--tags", "gadget", "--intent", "gadget"],
            cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True,
        )
        assert done.returncode == 0, done.stderr
        assert f"token read from sibling origin [close-to-bug] | {rel}" in done.stdout

    def test_chain_is_set_in_place_and_found_by_needs_and_gives(self, store: MapStore):
        store.init()
        obs = self._gadget(store, tags=["gadget", "cors", "close-to-bug"])
        rel = self._rel(store, obs)
        before = next(e for e in store.query() if e["path"] == rel)

        entry = store.update_chain(path=rel, needs="victim-session@app.com | xss@app.com", gives="ato",
                                   headline="Email change skips OTP", reason="backfill", agent="audit")
        assert entry["needs"] == [["victim-session@app.com"], ["xss@app.com"]] and entry["gives"] == ["ato"]
        assert entry["path"] == rel and entry["timestamp"] == before["timestamp"]
        assert "close-to-bug" in entry["tags"] and entry["chain_history"][-1]["agent"] == "audit"
        text = obs.read_text(encoding="utf-8")
        assert "Headline: Email change skips OTP\nNeeds: victim-session@app.com | xss@app.com\nGives: ato\n" in text
        # xss finds a gadget that needs a victim session (script acts in the session); ssrf does not.
        assert [e["path"] for e in store.query(needs="xss")] == [rel]
        assert [e["path"] for e in store.query(gives="ato")] == [rel]
        assert store.query(needs="ssrf") == [] and store.query(gives="xss") == []

        # Changing one field keeps the others; an empty headline clears it; the body lines follow.
        entry = store.update_chain(path=rel, gives="ato + 2fa-control", headline="", reason="fix", agent="audit")
        assert entry["needs"] == [["victim-session@app.com"], ["xss@app.com"]] and "headline" not in entry
        text = obs.read_text(encoding="utf-8")
        assert "Headline:" not in text and text.count("Needs: ") == 1 and "Gives: ato + 2fa-control" in text
        assert len(entry["chain_history"]) == 2
        same = store.update_chain(path=rel, gives="ato + 2fa-control", reason="again")
        assert len(same["chain_history"]) == 2

    def test_chain_refuses_bad_terms_non_gadgets_and_half_set_values(self, store: MapStore):
        store.init()
        rel = self._rel(store, self._gadget(store, tags=["gadget", "cors"]))
        with pytest.raises(ValueError, match="unknown word"):
            store.update_chain(path=rel, needs="magic", gives="ato", reason="r")
        with pytest.raises(ValueError, match="belongs in needs"):
            store.update_chain(path=rel, needs="xss", gives="one-click", reason="r")
        with pytest.raises(ValueError, match="both needs and gives"):
            store.update_chain(path=rel, needs="xss", reason="r")
        with pytest.raises(ValueError, match="reason is required"):
            store.update_chain(path=rel, needs="xss", gives="ato", reason=" ")
        with pytest.raises(ValueError, match="70 characters"):
            store.update_chain(path=rel, needs="xss", gives="ato", headline="x" * 71, reason="r")
        plain = self._rel(store, store.write(url="https://app.com/a", surface="api", title="plain fact",
                                             tags=["api"], body="Seen.\n"))
        with pytest.raises(ValueError, match="no gadget tag"):
            store.update_chain(path=plain, needs="xss", gives="ato", reason="r")
        with pytest.raises(ValueError, match="gadget tag"):
            store.write(url="https://app.com/b", surface="api", title="not a gadget", tags=["api"],
                        body="Seen.\n", needs="anonymous", gives="oracle")
        assert "needs" not in next(e for e in store.query() if e["path"] == rel)

    def test_cli_gadget_write_requires_chain_and_query_prints_it(self, store: MapStore):
        store.init()
        repo = Path(__file__).resolve().parents[1]
        base = [sys.executable, "agents/map_store.py"]
        common = ["--program", "testprog", "--root", str(store._layout.base_root)]
        write = base + ["write", *common, "--url", "https://app.com/settings", "--surface", "auth",
                        "--title", "Email change skips OTP", "--tags", "gadget,auth", "--agent", "audit",
                        "--body", "Capability:\n- grants: email change without OTP\n"]
        refused = subprocess.run(write, cwd=repo, text=True, capture_output=True)
        assert refused.returncode == 2 and "needs --needs and --gives" in refused.stderr
        bad = subprocess.run(write + ["--needs", "xss", "--gives", "nonsense"], cwd=repo, text=True, capture_output=True)
        assert bad.returncode == 2 and "--gives: unknown word 'nonsense'" in bad.stderr
        done = subprocess.run(write + ["--needs", "xss@app.com", "--gives", "ato"], cwd=repo, text=True, capture_output=True)
        assert done.returncode == 0, done.stderr
        rel = Path(done.stdout.strip()).relative_to(store.maps_root).as_posix()
        query = subprocess.run(base + ["query", *common, "--needs", "xss", "--intent", "gadget"],
                               cwd=repo, text=True, capture_output=True)
        assert query.returncode == 0, query.stderr
        assert f"Email change skips OTP | needs xss@app.com -> gives ato | {rel}" in query.stdout
        unknown = subprocess.run(base + ["query", *common, "--gives", "magic"], cwd=repo, text=True, capture_output=True)
        assert unknown.returncode == 2 and "unknown chain word 'magic'" in unknown.stderr
        chain = subprocess.run(base + ["chain", *common, "--path", rel, "--needs", "xss@app.com | victim-session@app.com",
                                       "--reason", "session also works"], cwd=repo, text=True, capture_output=True)
        assert chain.returncode == 0, chain.stderr
        assert "needs xss@app.com | victim-session@app.com -> gives ato" in chain.stdout

    def test_cli_payout_query_shows_only_known_impact_best_first(self, store: MapStore):
        """An agent holding an XSS asks what impact we already have, without the ways to get an XSS mixed in."""
        store.init()
        repo = Path(__file__).resolve().parents[1]
        common = ["--program", "testprog", "--root", str(store._layout.base_root)]
        for title, needs, gives in (
            ("Profile page leaks invoices", "xss@app.com", "cross-account-read@app.com"),
            ("Email change skips OTP", "victim-session@app.com", "ato@app.com"),
            ("Loader turns markup into script", "html-injection@app.com", "xss@app.com"),
            ("Upload API reads server files", "own-account", "file-read@api.app.com"),
        ):
            store.write(url="https://app.com/x", surface="xss", title=title, body="Capability", tags=["gadget"],
                        agent="t", needs=needs, gives=gives)

        def ask(*extra):
            return subprocess.run([sys.executable, "agents/map_store.py", "query", *common, "--intent", "gadget", *extra],
                                  cwd=repo, text=True, capture_output=True)

        known = ask("--needs", "xss", "--gives", "payout")
        assert known.returncode == 0, known.stderr
        rows = [line.split(" | ")[2] for line in known.stdout.splitlines() if line.startswith("- ")]
        assert rows == ["Email change skips OTP", "Profile page leaks invoices"]
        on_host = ask("--gives", "payout@api.app.com").stdout
        assert "Upload API reads server files" in on_host and "Email change" not in on_host
        none = ask("--needs", "ssrf", "--gives", "payout")
        assert none.returncode == 0 and "doesn't mean there is none" in none.stdout
        # Both answers end by saying where the leads are that nobody has made a gadget from.
        assert "--class ato --intent app-facts" in known.stdout.splitlines()[-1]
        assert "map_store.py show --program testprog" in known.stdout.splitlines()[-2]
        assert "--class ssrf --intent app-facts" in none.stdout.splitlines()[-1]
        # Role bugs are filed under access-control; no note has the class "privilege".
        role = ask("--needs", "privilege", "--gives", "payout")
        assert "--class access-control --intent app-facts" in role.stdout.splitlines()[-1]
        assert ask("--gives", "payout@not a host").returncode == 2
        assert ask("--needs", "payout").returncode == 2

    def test_cli_close_to_bug_write_requires_the_remaining_link(self, store: MapStore):
        """Without it the goal board lists the gadget with no statement of what is left to run."""
        store.init()
        repo = Path(__file__).resolve().parents[1]
        base = [sys.executable, "agents/map_store.py"]
        common = ["--program", "testprog", "--root", str(store._layout.base_root)]
        write = base + ["write", *common, "--surface", "idor", "--agent", "audit",
                        "--title", "comment stream takes any id",
                        "--needs", "own-account", "--gives", "cross-account-read"]
        refused = subprocess.run(
            write + ["--url", "https://app.com/stream", "--tags", "gadget,close-to-bug",
                     "--body", "Capability:\n- grants: any id\n"],
            cwd=repo, text=True, capture_output=True)
        assert refused.returncode == 2 and "close-to-bug write needs the remaining link" in refused.stderr
        done = subprocess.run(
            write + ["--url", "https://app.com/stream", "--tags", "gadget,close-to-bug",
                     "--body", "Capability:\n- grants: any id\n- untried: a second owned account\n"],
            cwd=repo, text=True, capture_output=True)
        assert done.returncode == 0, done.stderr
        plain = subprocess.run(
            write + ["--url", "https://app.com/other", "--tags", "gadget,idor",
                     "--body", "Capability:\n- grants: any id\n"],
            cwd=repo, text=True, capture_output=True)
        assert plain.returncode == 0, "the guard applies only to close-to-bug writes"

    def test_identity_ignores_case_whitespace_and_tag_order(self, store: MapStore):
        store.init()
        first = store.write(
            url="https://App.com/upload/", surface="API", title="  Upload  Endpoint Reachability",
            tags=["Reachability", "api-upload"], body="One.\n",
        )
        second = store.write(
            url="https://app.com/upload", surface="api", title="upload endpoint reachability",
            tags=["api-upload", "reachability"], body="Two.\n",
        )
        assert [e["path"] for e in store.query()] == [self._rel(store, second)]
        assert store.query(include_archived=True, statuses=[ARCHIVED_STATUS])[0]["path"] == self._rel(store, first)

    @pytest.mark.parametrize(
        "first,second",
        [
            # Untitled writes never supersede: their derived title cannot tell
            # facts apart (host/param usually lives only in the body).
            ({"scope": APP_SCOPE, "surface": "electron", "body": "Node integration on."},
             {"scope": APP_SCOPE, "surface": "electron", "body": "Context isolation off."}),
            ({"scope": SURFACE_SCOPE, "surface": "waf", "tags": ["waf", "cloudflare"], "body": "a.example blocks."},
             {"scope": SURFACE_SCOPE, "surface": "waf", "tags": ["waf", "cloudflare"], "body": "b.example passes."}),
            ({"url": "https://app.com/search", "surface": "xss", "tags": ["xss-reflected", "negative"], "body": "q encoded."},
             {"url": "https://app.com/search", "surface": "xss", "tags": ["xss-reflected", "negative"], "body": "sort encoded."}),
            ({"url": "https://app.com/api/attachments", "surface": "api", "body": "Upload accepted."},
             {"url": "https://app.com/api/attachments", "surface": "api", "body": "MIME sniffed."}),
            ({"url": "https://app.com/x", "surface": "api", "title": "   ", "body": "Blank title one."},
             {"url": "https://app.com/x", "surface": "api", "title": "   ", "body": "Blank title two."}),
            # Distinct non-ASCII titles (both slugify to the same fallback) and
            # punctuation-only differences are different facts.
            ({"url": "https://app.com/x", "surface": "api", "title": "日本語の検索", "body": "One."},
             {"url": "https://app.com/x", "surface": "api", "title": "中文搜索", "body": "Two."}),
            ({"url": "https://app.com/x", "surface": "api", "title": "a+b", "body": "Plus."},
             {"url": "https://app.com/x", "surface": "api", "title": "a-b", "body": "Minus."}),
        ],
        ids=["app-untitled", "surface-untitled-tagged", "url-untitled-tagged", "url-untitled-untagged",
             "blank-title", "non-ascii-titles", "punctuation-titles"],
    )
    def test_writes_that_cannot_prove_same_fact_stay_separate(self, store: MapStore, first, second):
        store.init()
        paths = {self._rel(store, store.write(**first)), self._rel(store, store.write(**second))}
        current = store.query()
        assert len(paths) == 2 and {e["path"] for e in current} == paths
        assert not any("supersedes" in e or "superseded_by" in e for e in current)

    def test_same_non_ascii_title_supersedes(self, store: MapStore):
        store.init()
        first = store.write(url="https://app.com/x", surface="api", title="日本語の検索", body="Old.")
        second = store.write(url="https://app.com/x", surface="api", title="日本語の検索", body="New.")
        assert [e["path"] for e in store.query()] == [self._rel(store, second)]
        assert store.query()[0]["supersedes"] == [self._rel(store, first)]

    def test_archive_failure_keeps_new_fact_and_leaves_index_consistent(self, store: MapStore, monkeypatch, capsys):
        from agents import map_store

        store.init()
        common: dict[str, Any] = dict(url="https://app.com/x", surface="api", title="fact", tags=["a"])
        old_rel = self._rel(store, store.write(body="Old.", **common))
        capsys.readouterr()
        real_write = map_store._atomic_write_text

        def failing_write(path, text):
            if Path(path) == store.maps_root / old_rel:
                raise OSError("disk full")
            real_write(path, text)

        monkeypatch.setattr(map_store, "_atomic_write_text", failing_write)
        new = store.write(body="New.", **common)
        new_rel, err = self._rel(store, new), capsys.readouterr().err

        assert new.is_file() and "New." in new.read_text(encoding="utf-8")
        assert f"MapStore wrote {new_rel}" in err and old_rel in err and "disk full" in err
        by_path = {e["path"]: e for e in store.query(include_archived=True)}
        # File is rewritten before the index, so the failed archive changed nothing.
        assert by_path[old_rel]["status"] == "active" and "superseded_by" not in by_path[old_rel]
        assert "supersedes" not in by_path[new_rel]
        assert "Status: active" in (store.maps_root / old_rel).read_text(encoding="utf-8")

    def test_archive_index_failure_reports_and_cli_still_prints_new_path(self, store: MapStore, monkeypatch, capsys):
        from agents import map_store

        store.init()
        root = str(store._layout.base_root)
        argv = ["write", "--program", "testprog", "--root", root, "--url", "https://app.com/x",
                "--surface", "api", "--title", "fact", "--tags", "a"]
        assert map_store.main([*argv, "--body", "Old."]) == 0
        old_rel = Path(capsys.readouterr().out.strip()).relative_to(store.maps_root).as_posix()
        real_write_index, calls = MapStore._write_index, []

        def flaky_write_index(self, entries):
            calls.append(1)
            if len(calls) == 2:  # 1st: new entry upsert; 2nd: the archive step
                raise OSError("index write failed")
            real_write_index(self, entries)

        monkeypatch.setattr(MapStore, "_write_index", flaky_write_index)
        assert map_store.main([*argv, "--body", "New."]) == 0
        captured = capsys.readouterr()
        new_rel = Path(captured.out.strip()).relative_to(store.maps_root).as_posix()
        assert "WARNING" in captured.err and old_rel in captured.err and new_rel in captured.err
        by_path = {e["path"]: e for e in store.query(include_archived=True)}
        assert by_path[old_rel]["status"] == "active" and "supersedes" not in by_path[new_rel]

    def test_distinct_identities_remain_separate_current_entries(self, store: MapStore):
        store.init()
        base: dict[str, Any] = dict(url="https://app.com/upload", surface="api", scope=URL_SCOPE,
                                    title="upload check", tags=["upload", "xss"])
        variants: list[dict[str, Any]] = [
            {},
            {"title": "upload content-type check"},
            {"tags": ["upload"]},
            {"tags": ["upload", "xss", "investigated"]},
            {"url": "https://app.com/upload/v2"},
            {"surface": "xss"},
            {"scope": SURFACE_SCOPE, "url": ""},
            {"scope": APP_SCOPE, "url": ""},
        ]
        paths = {self._rel(store, store.write(body="Observed.\n", **{**base, **change}))
                 for change in variants}
        current = store.query()
        assert len(paths) == len(variants)
        assert {e["path"] for e in current} == paths
        assert not any("supersedes" in e or "superseded_by" in e for e in current)

    def test_rewrite_ignores_archived_entries_and_collapses_legacy_duplicates(self, store: MapStore):
        store.init()
        common: dict[str, Any] = dict(url="https://app.com/a", surface="js", title="bundle", tags=["js"])
        manual = store.write(body="Manually archived.\n", **common)
        store.update_status(path=self._rel(store, manual), status="archived", reason="Hand-archived duplicate.")
        legacy_a = store.write(body="Legacy A.\n", **common)
        legacy_b = store.write(body="Legacy B.\n", **common)
        # Simulate pre-fix sibling duplicates by re-activating the superseded one.
        store.update_status(path=self._rel(store, legacy_a), status="active", reason="pre-fix duplicate fixture")

        newest = store.write(body="Current.\n", **common)

        newest_entry = store.query()[0]
        assert [e["path"] for e in store.query()] == [self._rel(store, newest)]
        assert set(newest_entry["supersedes"]) == {self._rel(store, legacy_a), self._rel(store, legacy_b)}
        by_path = {e["path"]: e for e in store.query(include_archived=True)}
        assert by_path[self._rel(store, manual)]["status_reason"] == "Hand-archived duplicate."
        assert "superseded_by" not in by_path[self._rel(store, manual)]

    def test_concurrent_same_identity_cli_writes_leave_one_current_entry(self, store: MapStore):
        store.init()
        root = str(store._layout.base_root)
        cwd = Path(__file__).resolve().parents[1]
        commands = [
            [sys.executable, "agents/map_store.py", "write", "--program", "testprog", "--root", root,
             "--url", "https://app.com/race", "--surface", "api", "--title", "race fact",
             "--tags", "race,api", "--run-id", f"run-{number}", "--body", f"Writer {number}."]
            for number in range(4)
        ]
        processes = [subprocess.Popen(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) for command in commands]
        results = [(process.communicate(), process.returncode) for process in processes]
        assert all(code == 0 for _, code in results), results

        everything = store.query(include_archived=True)
        current = store.query()
        assert len(everything) == 4 and len(current) == 1
        by_path = {e["path"]: e for e in everything}
        for entry in everything:
            seen, path = set(), entry["path"]
            while by_path[path].get("superseded_by"):
                assert path not in seen
                seen.add(path)
                path = by_path[path]["superseded_by"]
            assert path == current[0]["path"]
            assert (store.maps_root / entry["path"]).is_file()

    def test_cli_write_prints_only_the_new_path_and_reports_supersede(self, store: MapStore, capsys):
        from agents import map_store

        store.init()
        root = str(store._layout.base_root)
        argv = ["write", "--program", "testprog", "--root", root, "--url", "https://app.com/x",
                "--surface", "api", "--title", "fact", "--tags", "a,b"]
        assert map_store.main([*argv, "--body", "Old."]) == 0
        old = capsys.readouterr().out.strip()
        assert map_store.main([*argv, "--body", "New."]) == 0
        captured = capsys.readouterr()
        new = captured.out.strip()
        assert new != old and "\n" not in new and Path(new).is_file()
        assert Path(old).relative_to(store.maps_root).as_posix() in captured.err
        assert "superseded_by" in captured.err
        new_rel = Path(new).relative_to(store.maps_root).as_posix()
        old_rel = Path(old).relative_to(store.maps_root).as_posix()
        query = ["query", "--program", "testprog", "--root", root, "--include-archived"]
        assert map_store.main(query) == 0
        out = capsys.readouterr().out
        assert f"Superseded by: {new_rel}" in out and f"Supersedes: {old_rel}" in out
        assert map_store.main([*query, "--url", "https://app.com/x", "--intent", "dedupe"]) == 0
        assert f"{old_rel} | superseded by {new_rel}" in capsys.readouterr().out

    def test_behavior_detail_links_superseded_evidence_to_current_entry(self, store: MapStore):
        store.init()
        common: dict[str, Any] = dict(url="https://app.com/import", surface="api", title="xml import", tags=["xml"])
        old = store.write(body="Accepted XML.\n", **common)
        store.write_behavior(name="XML import", kinds=["parser"],
                             observation_paths=[self._rel(store, old)], body="Parses XML.\n")
        new = store.write(body="Accepted XML; DOCTYPE stripped.\n", **common)
        linked = store.behavior_detail("xml-import")["observations"]
        assert linked == [{**linked[0], "status": ARCHIVED_STATUS, "superseded_by": self._rel(store, new)}]

    def test_write_updates_parent_pointer_index(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/upload",
            surface="xss",
            body="Filename marker reflected.\n",
            tags=["xss"],
            title="filename baseline",
        )
        store.write(
            url="https://app.com/upload",
            surface="xss",
            body="Quote transform tested.\n",
            tags=["xss"],
            title="quote transform",
        )

        pointer = store.maps_root / "xss" / url_to_dirname("https://app.com/upload") / "index.md"
        content = pointer.read_text(encoding="utf-8")
        assert "Observations: https://app.com/upload" in content
        assert "[filename baseline](filename-baseline/index.md)" in content
        assert "[quote transform](quote-transform/index.md)" in content

    def test_parallel_cli_writes_preserve_all_observations(self, store: MapStore):
        store.init()
        repo_root = Path(__file__).resolve().parents[1]
        root = str(store._layout.base_root)
        procs = []
        for idx in range(4):
            procs.append(subprocess.Popen([
                sys.executable,
                "agents/map_store.py",
                "write",
                "--program",
                "testprog",
                "--root",
                root,
                "--url",
                "https://app.com/upload",
                "--surface",
                "xss",
                "--title",
                f"parallel note {idx}",
                "--tags",
                "xss,parallel",
                "--body",
                f"Parallel body {idx}",
            ], cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))

        for proc in procs:
            stdout, stderr = proc.communicate(timeout=20)
            assert proc.returncode == 0, f"stdout={stdout}\nstderr={stderr}"

        results = store.query(url="https://app.com/upload", surface="xss")
        assert len(results) == 4
        assert {entry["title"] for entry in results} == {
            "parallel note 0",
            "parallel note 1",
            "parallel note 2",
            "parallel note 3",
        }

    def test_cli_write_body_file_does_not_require_inline_body(self, store: MapStore, tmp_path):
        store.init()
        repo_root = Path(__file__).resolve().parents[1]
        body_file = tmp_path / "body.md"
        body_file.write_text("Token `_csrf` preserved from file.\n", encoding="utf-8")

        proc = subprocess.run([
            sys.executable,
            "agents/map_store.py",
            "write",
            "--program",
            "testprog",
            "--root",
            str(store._layout.base_root),
            "--url",
            "https://app.com/login",
            "--surface",
            "xss",
            "--title",
            "body file",
            "--body-file",
            str(body_file),
        ], cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        results = store.query(url="https://app.com/login", surface="xss")
        assert len(results) == 1
        assert "Token `_csrf` preserved from file." in (store.maps_root / results[0]["path"]).read_text(encoding="utf-8")

    def test_cli_write_body_stdin_preserves_backticks(self, store: MapStore):
        store.init()
        repo_root = Path(__file__).resolve().parents[1]

        proc = subprocess.run([
            sys.executable,
            "agents/map_store.py",
            "write",
            "--program",
            "testprog",
            "--root",
            str(store._layout.base_root),
            "--url",
            "https://app.com/login",
            "--surface",
            "xss",
            "--title",
            "stdin body",
            "--body-stdin",
        ], input="Header preserves `inline-code` safely.\n", cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        results = store.query(url="https://app.com/login", surface="xss")
        assert len(results) == 1
        assert "Header preserves `inline-code` safely." in (store.maps_root / results[0]["path"]).read_text(encoding="utf-8")

    def test_read_obs(self, store: MapStore):
        store.init()
        path = store.write(
            url="https://app.com/login",
            surface="js",
            body="Test content.\n",
        )
        rel_path = path.relative_to(store.maps_root).as_posix()
        content = store.read_obs(rel_path)
        assert content is not None
        assert "Test content" in content

    def test_read_obs_missing(self, store: MapStore):
        store.init()
        assert store.read_obs("nonexistent/path.md") is None

    def test_rebuild_crossref(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/login",
            surface="js",
            body="JS at login.\n",
            tags=["csp"],
        )
        store.write(
            url="https://app.com/login",
            surface="xss",
            body="XSS at login.\n",
            tags=["reflected"],
        )
        store.write(
            surface="electron",
            body="App-wide: sandboxed.\n",
            scope=APP_SCOPE,
        )

        count = store.rebuild_crossref()
        assert count >= 1

        crossref_file = (
            store.maps_root
            / "_crossref"
            / url_to_dirname("https://app.com/login")
            / "index.md"
        )
        assert crossref_file.exists()

        content = crossref_file.read_text(encoding="utf-8")
        assert "js" in content
        assert "xss" in content
        assert "App-Wide" in content

    def test_crossfamily_tagging(self, store: MapStore):
        store.init()
        store.write(
            surface="electron",
            body="Renderer sandboxed.\n",
            scope=APP_SCOPE,
            crossfamily=["web_bounty/canva/web"],
        )
        entries = store._read_index()
        assert "web_bounty/canva/web" in entries[0]["crossfamily"]

    def test_write_invalid_scope_raises(self, store: MapStore):
        store.init()
        with pytest.raises(ValueError, match="Invalid scope"):
            store.write(
                url="https://app.com/",
                surface="js",
                body="test",
                scope="invalid",
            )

    def test_multiple_writes_different_urls(self, store: MapStore):
        store.init()
        store.write(url="https://app.com/a", surface="js", body="A")
        store.write(url="https://app.com/b", surface="js", body="B")
        store.write(url="https://app.com/c", surface="js", body="C")

        entries = store._read_index()
        assert len(entries) == 3

        # Query for just one
        results = store.query(url="https://app.com/b")
        assert len(results) == 1
        assert results[0]["url"] == "https://app.com/b"

    def test_query_empty_store(self, store: MapStore):
        store.init()
        results = store.query(url="https://app.com/login")
        assert results == []

    def test_query_filters_to_exact_agent_and_run_provenance(self, store: MapStore):
        store.init()
        store.write(
            url="https://app.com/one",
            surface="xss",
            body="Current run fact.",
            agent="xss-worker",
            run_id="run-current",
            title="current run",
        )
        store.write(
            url="https://app.com/two",
            surface="xss",
            body="Same agent, older run.",
            agent="xss-worker",
            run_id="run-older",
            title="older run",
        )
        store.write(
            url="https://app.com/three",
            surface="xss",
            body="Different agent, matching run label.",
            agent="other-worker",
            run_id="run-current",
            title="peer run",
        )

        results = store.query(agent_id="xss-worker", run_id="run-current")

        assert [entry["title"] for entry in results] == ["current run"]
        assert results[0]["agent"] == "xss-worker"
        assert results[0]["run_id"] == "run-current"

    def test_cli_query_filters_to_agent_and_run_provenance(self, store: MapStore):
        store.init()
        repo_root = Path(__file__).resolve().parents[1]
        store.write(
            url="https://app.com/current",
            surface="xss",
            body="Current run fact.",
            agent="xss-worker",
            run_id="run-current",
            title="current run",
        )
        store.write(
            url="https://app.com/other",
            surface="xss",
            body="Other run fact.",
            agent="xss-worker",
            run_id="run-other",
            title="other run",
        )

        proc = subprocess.run([
            sys.executable,
            "agents/map_store.py",
            "query",
            "--program", "testprog",
            "--root", str(store._layout.base_root),
            "--agent-id", "xss-worker",
            "--run-id", "run-current",
            "--json",
        ], cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        payload = json.loads(proc.stdout)
        assert [entry["title"] for entry in payload] == ["current run"]

    def test_query_filters_by_since_until_and_limit(self, store: MapStore):
        store.init()
        store.write(url="https://app.com/old", surface="xss", body="Old", title="old")
        store.write(url="https://app.com/new", surface="xss", body="New", title="new")
        entries = store._read_index()
        for entry in entries:
            if entry["title"] == "old":
                entry["timestamp"] = "2026-07-07T12:00:00Z"
            elif entry["title"] == "new":
                entry["timestamp"] = "2026-07-08T12:00:00Z"
        store._write_index(entries)

        recent = store.query(since=parse_time_filter("2026-07-08"))
        assert [entry["title"] for entry in recent] == ["new"]

        older = store.query(until=parse_time_filter("2026-07-07T23:59:59Z"))
        assert [entry["title"] for entry in older] == ["old"]

        limited = store.query(limit=1)
        assert len(limited) == 1
        assert limited[0]["title"] == "new"

    def test_index_sorted_newest_first(self, store: MapStore):
        store.init()
        store.write(url="https://app.com/1", surface="js", body="1")
        store.write(url="https://app.com/2", surface="js", body="2")
        store.write(url="https://app.com/3", surface="js", body="3")

        entries = store._read_index()
        timestamps = [e["timestamp"] for e in entries]
        assert timestamps == sorted(timestamps, reverse=True)


# ---------------------------------------------------------------------------
# What a query tells an agent
# ---------------------------------------------------------------------------


@pytest.fixture
def cli(tmp_path: Path, capsys):
    """Run map_store.py on a temporary program; returns (exit code, stdout, stderr)."""
    def run(command: str, *args: str) -> tuple[int, str, str]:
        code = map_store_main([command, "--program", "testprog", "--root", str(tmp_path), *args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return run


def _note(cli, title: str, url: str = "https://app.com/x", surface: str = "xss", tags: str = "", status: str = "active"):
    assert cli("write", "--url", url, "--surface", surface, "--title", title, "--tags", tags, "--status", status,
               "--body", f"{title}; reopen on a new build")[0] == 0


def _dedupe(cli, *args: str) -> dict:
    return json.loads(cli("query", "--url", "https://app.com/x", "--intent", "dedupe", "--json", *args)[1])


@pytest.mark.parametrize("surface, tags, status", [
    ("idor", "lead,idor", "candidate"),
    ("idor", "lead,idor", "needs_recheck"),
    ("recon", "nginx", "active"),
    ("xss", "xss,app-facts", "active"),
    ("api", "graphql", "active"),
    ("xss", "xss,untested", "active"),
])
def test_dedupe_says_no_test_recorded_for_a_lead_or_a_recon_fact(cli, surface, tags, status):
    _note(cli, "seen", surface=surface, tags=tags, status=status)
    answer = _dedupe(cli)
    assert (answer["tested"], answer["tested_for"], answer["observation_count"]) == ("no test recorded", [], 1)
    _note(cli, "quote is encoded", tags="xss,negative")
    assert _dedupe(cli)["tested_for"] == ["xss"] and _dedupe(cli)["tested"] in ("yes", "partial")


@pytest.mark.parametrize("tags, status", [
    ("xss,app-facts,control-tested", "active"), ("lead,xss", "failed"), ("xss", "defended"), ("auth", "active"),
    ("control-log", "active"),
])
def test_dedupe_still_counts_a_recorded_test(cli, tags, status):
    _note(cli, "tried", surface="controls", tags=tags, status=status)
    assert _dedupe(cli)["tested"] in ("yes", "partial")


def test_dedupe_shows_an_archived_dead_end_but_not_superseded_copies(cli):
    _note(cli, "dead end", tags="xss,dead-end", status="archived")
    _, out, _ = cli("query", "--url", "https://app.com/x", "--intent", "dedupe")
    assert "Tested: yes" in out and "- archived | xss | dead end" in out
    assert cli("query", "--url", "https://app.com/x")[1].strip() == "(no observations found)"
    _note(cli, "encoder", tags="xss,negative")
    _note(cli, "encoder", tags="xss,negative")
    assert [row["title"] for row in _dedupe(cli)["observations"]] == ["encoder", "dead end"]
    assert len(_dedupe(cli, "--include-archived")["observations"]) == 3


def test_limit_cuts_the_list_and_not_the_verdict(cli):
    _note(cli, "old miss", tags="xss", status="failed")
    for index in range(3):
        _note(cli, f"encoded {index}", tags="xss,negative")
    answer = _dedupe(cli, "--limit", "2")
    assert answer == {**_dedupe(cli), "observations": answer["observations"]} and answer["tested"] == "partial"
    assert len(answer["observations"]) == 2 and answer["observation_count"] == 4
    query = ("query", "--url", "https://app.com/x", "--limit", "2")
    assert "(showing 2 of 4: " in cli(*query, "--intent", "dedupe")[1]
    _, out, err = cli(*query, "--json")
    assert len(json.loads(out)) == 2 and "showing 2 of 4 observations" in err
    assert "showing" not in cli("query", "--url", "https://app.com/x", "--limit", "4")[2]


def test_old_leads_limit_counts_leads_only(cli):
    _note(cli, "open question", tags="lead,xss", status="candidate")
    for index in range(3):
        _note(cli, f"fact {index}", tags="xss,negative")
    answer = json.loads(cli("query", "--intent", "old-leads", "--limit", "2", "--json")[1])
    assert [row["title"] for row in answer["observations"]] == ["open question"] and answer["observation_count"] == 1


def test_surface_filter_takes_the_plain_tag_and_any_spelling(cli):
    _note(cli, "object ids", surface="api", tags="idor")
    _note(cli, "pin renderer", surface="rich_pins")
    titles = {surface: [entry["title"] for entry in json.loads(cli("query", "--surface", surface, "--json")[1])]
              for surface in ("idor", "IDOR", "rich_pins", "rich-pins", "ssrf")}
    assert titles == {"idor": ["object ids"], "IDOR": ["object ids"], "rich_pins": ["pin renderer"],
                      "rich-pins": ["pin renderer"], "ssrf": []}


def test_tags_repeat_and_split_and_a_second_url_is_refused(cli, capsys):
    write = ("write", "--surface", "xss", "--title", "envelope", "--body", "zebra in the body", "--url", "https://app.com/x")
    assert cli(*write, "--tag", "one", "--tag", "two,three", "--tags", "four")[0] == 0
    [entry] = json.loads(cli("query", "--json")[1])
    assert entry["tags"] == ["four", "one", "three", "two"]

    def found(*args: str) -> int:
        return len(json.loads(cli("query", "--json", *args)[1]))

    assert found("--tag", "one", "--tag", "two", "--text", "zebra") == 1
    assert found("--tag", "one", "--tag", "two", "--text", "giraffe") == 0
    assert found("--tag", "missing", "--tag", "two") == 0
    with pytest.raises(SystemExit):
        cli(*write, "--url", "https://app.com/y")
    assert "--url: takes one value and was given twice" in capsys.readouterr().err


def test_a_lead_created_again_with_another_impact_replaces_the_first(cli):
    _note(cli, "maybe idor", surface="idor", tags="lead,idor,impact-low", status="candidate")
    _note(cli, "maybe idor", surface="idor", tags="lead,idor,impact-high", status="candidate")
    _note(cli, "maybe idor", surface="idor", tags="lead,idor,impact-waiver", status="candidate")
    current = json.loads(cli("query", "--tags", "lead", "--json")[1])
    assert sorted(entry["tags"] for entry in current) == [["idor", "impact-high", "lead"], ["idor", "impact-waiver", "lead"]]


class TestNothingIsLostOrInvented:
    """A typo makes no tree, a re-write drops nothing, and a card points at the current evidence."""

    URL = "https://a.example.test/upload"

    @pytest.fixture
    def store(self, tmp_path: Path) -> MapStore:
        return MapStore("testprog", root=str(tmp_path))

    def _write(self, store: MapStore, body: str, title: str = "Upload form") -> str:
        path = store.write(url=self.URL, surface="web", title=title, body=body)
        return path.relative_to(store.maps_root).as_posix()

    @pytest.mark.parametrize("command", [
        ["update-status", "--path", "x", "--status", "archived", "--reason", "r"],
        ["tag", "--path", "x", "--add", "close-to-bug", "--reason", "r"],
        ["chain", "--path", "x", "--gives", "ato", "--reason", "r"],
        ["rebuild-crossref"],
    ])
    def test_changing_a_program_that_has_no_store_fails_and_creates_nothing(self, tmp_path, capsys, command):
        assert map_store_main([command[0], "--program", "typo", "--root", str(tmp_path), *command[1:]]) == 2
        assert "no MapStore at" in capsys.readouterr().err
        assert list(tmp_path.iterdir()) == []

    def test_an_empty_query_says_when_there_is_no_store(self, tmp_path, capsys):
        assert map_store_main(["query", "--program", "typo", "--root", str(tmp_path)]) == 0
        assert "no MapStore at" in capsys.readouterr().err
        MapStore("testprog", root=str(tmp_path)).init()
        assert map_store_main(["query", "--program", "testprog", "--root", str(tmp_path)]) == 0
        assert capsys.readouterr().err == ""

    @pytest.mark.parametrize("tail", ["authorize?state=" + "a" * 400, "/".join(f"segment-{n}" for n in range(60))])
    def test_a_url_longer_than_a_folder_name_is_stored(self, store, tail):
        first, second = (f"https://login.example.test/{tail}{end}" for end in ("x", "y"))
        paths = [store.write(url=url, surface="auth", title="t", body="b") for url in (first, second)]
        assert paths[0].parent.parent != paths[1].parent.parent
        assert [entry["path"] for entry in store.query(url=first)] == [
            paths[0].relative_to(store.maps_root).as_posix()]
        assert store.rebuild_crossref() == 2

    def test_a_row_that_cannot_be_read_is_named_and_kept(self, store, capsys):
        self._write(store, "one")
        broken = '{"path": "web/hand/index.md", "title": "by hand",}'
        with store.index_path.open("a", encoding="utf-8") as index:
            index.write(broken + "\n")
        self._write(store, "two", title="Another fact")
        self._write(store, "three", title="A third fact")
        assert store.index_path.read_text(encoding="utf-8").count(broken) == 1
        assert len(store.query()) == 3
        assert capsys.readouterr().err.count("isn't a JSON object") == 1

    def test_a_card_edited_by_hand_is_kept_when_an_agent_rewrites_it(self, store, capsys):
        evidence = self._write(store, "one")
        card = {"name": "Upload", "kinds": ["upload"], "observation_paths": [evidence]}
        path = store.write_behavior(**card, body="first")
        store.write_behavior(**card, body="second")
        assert not list(path.parent.glob("edited-*"))
        path.write_text(path.read_text(encoding="utf-8") + "Only PNG is allowed\n", encoding="utf-8")
        later = path.stat().st_mtime + 120
        os.utime(path, (later, later))
        store.write_behavior(**card, body="third")
        kept, = path.parent.glob("edited-*.md")
        assert "Only PNG is allowed" in kept.read_text(encoding="utf-8")
        assert "third" in path.read_text(encoding="utf-8")
        assert str(kept) in capsys.readouterr().err

    def test_a_behavior_lookup_points_past_superseded_evidence(self, store, tmp_path, capsys):
        old = self._write(store, "one")
        store.write_behavior(name="Upload", kinds=["upload"], observation_paths=[old], body="b")
        assert "superseded_observations" not in store.query_behaviors(kind="upload")[0]
        self._write(store, "two")
        current = self._write(store, "three")
        found = store.query_behaviors(kind="upload")[0]
        assert found["observation_paths"] == [old]  # the stored link isn't rewritten
        assert found["superseded_observations"] == {old: current}
        assert store.behavior_detail("upload")["observations"][0]["current_path"] == current
        assert "superseded_observations" not in store.behavior_index_path.read_text(encoding="utf-8")
        capsys.readouterr()
        for command in (["query"], ["show", "--id", "upload"]):
            assert map_store_main(["behavior", *command, "--program", "testprog", "--root", str(tmp_path)]) == 0
            assert f"read {current}" in capsys.readouterr().out

    def test_a_supersede_loop_ends(self, store):
        rows = {"a": {"path": "a", "superseded_by": "b"}, "b": {"path": "b", "superseded_by": "a"}}
        assert store.current_path("a", rows) == "b"

    def test_a_workspace_folder_named_after_a_bug_class_is_not_filed_under_canva(self, tmp_path, capsys):
        (tmp_path / "work" / "idor-orders").mkdir(parents=True)
        (tmp_path / "work" / "idor-orders" / "notes.md").write_text("https://a.example.test/orders\n")
        assert map_store_main(["migrate-workspace", "--source-dir", str(tmp_path / "work"),
                               "--root", str(tmp_path / "shared")]) == 0
        assert "pass --program" in capsys.readouterr().out
        assert not (tmp_path / "shared").exists()
        assert (tmp_path / "work" / "idor-orders").is_dir()
