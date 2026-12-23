from __future__ import annotations

from pathlib import Path
from unittest.mock import patch
import hashlib
import io
import json
import os
import socket
import sqlite3
import time
from argparse import Namespace
from datetime import datetime, timedelta, timezone

import pytest

# Live-only inventory fixtures explicitly disable archive recovery; automatic
# fallback and its off controls are exercised in test_js_analyzer_wayback.py.

from agents import js_analyzer as J


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    """A bundle without its map makes inventory ask web.archive.org; a test must not, nor wait for it."""
    def refuse(host, *args, **kwargs):
        raise OSError(f"test tried to reach {host}")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def test_fresh_cache_reprocessing_preserves_fetch_time_in_ledger_and_index(tmp_path: Path):
    url = "https://app.example.com/app.js"
    body = b"const cached = true;"
    sha = hashlib.sha256(body).hexdigest()
    fetched = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
    library = tmp_path / "library"
    (library / "downloads").mkdir(parents=True)
    (library / "downloads" / f"{sha}.js").write_bytes(body)
    (library / "ledger.json").write_text(json.dumps({"urls": {url: {
        "sha256": sha, "status": 200, "last_seen": fetched, "last_fetched_at": fetched
    }}, "files": {sha: {"last_seen": fetched}}}))
    source = tmp_path / "urls.txt"
    source.write_text(url + "\n")
    args = ["inventory", "demo", "--input", str(source), "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(library),
            "--integration-index-root", str(tmp_path / "integration"), "--source-maps", "off",
            "--disk-free-floor-gib", "0"]
    with patch.object(J, "http_get", side_effect=AssertionError("unexpected fetch")):
        assert J.main(args) == 0
    ledger = json.loads((library / "ledger.json").read_text())
    assert ledger["urls"][url]["last_seen"] == fetched
    assert ledger["files"][sha]["last_seen"] == fetched
    with sqlite3.connect(library / "js_info.sqlite") as db:
        assert db.execute("SELECT last_fetched_at FROM js_url_aliases WHERE js_url=?", (url,)).fetchone()[0] == fetched


@pytest.mark.parametrize("skip", [False, True])
def test_legacy_cache_with_untrusted_last_seen_is_refetched(tmp_path: Path, skip: bool):
    url = "https://app.example.com/app.js"
    body = b"const old = true;"
    sha = hashlib.sha256(body).hexdigest()
    library = tmp_path / "library"
    (library / "downloads").mkdir(parents=True)
    (library / "downloads" / f"{sha}.js").write_bytes(body)
    (library / "ledger.json").write_text(json.dumps({"urls": {url: {
        "sha256": sha, "status": 200, "last_seen": "2999-01-01T00:00:00Z"
    }}, "files": {}}))
    source = tmp_path / "urls.txt"
    source.write_text(url + "\n")
    args = ["inventory", "demo", "--input", str(source), "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(library),
            "--integration-index-root", str(tmp_path / "integration"), "--source-maps", "off",
            "--disk-free-floor-gib", "0"]
    if skip:
        args.append("--skip-cached-processing")
    with patch.object(J, "http_get", return_value=(b"const fresh = true;", 200, "application/javascript")) as fetch:
        assert J.main(args) == 0
    assert fetch.call_count == 1
    entry = json.loads((library / "ledger.json").read_text())["urls"][url]
    assert entry["sha256"] == hashlib.sha256(b"const fresh = true;").hexdigest()
    assert entry["last_fetched_at"] == entry["last_seen"]


@pytest.mark.parametrize("time_value,status,expected", [
    ("recent", 200, True), ("old", 200, False), ("future", 200, False),
    (None, 200, False), ("invalid", 200, False), ("naive", 200, False),
    ("recent", None, False), ("recent", 403, False),
])
def test_cache_freshness_requires_real_recent_success(time_value, status, expected):
    now = datetime.now(timezone.utc)
    values = {
        "recent": (now - timedelta(days=6)).isoformat(),
        "old": (now - timedelta(days=8)).isoformat(),
        "future": (now + timedelta(days=1)).isoformat(),
        "invalid": "not-a-date", "naive": "2026-01-01T00:00:00",
    }
    assert J.cache_is_fresh({"urls": {"u": {"status": status, "last_fetched_at": values.get(time_value)}}}, "u") is expected


@pytest.mark.parametrize("extra,expected_calls", [([], 0), (["--skip-cached-processing"], 0),
                                                 (["--refresh"], 1), (["--refresh", "--skip-cached-processing"], 1)])
def test_fresh_cache_flags_and_successful_refetch(tmp_path: Path, extra, expected_calls):
    url = "https://app.example.com/app.js"
    body = b"const cache = true;"
    sha = hashlib.sha256(body).hexdigest()
    fetched = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
    library = tmp_path / "library"
    (library / "downloads").mkdir(parents=True)
    (library / "downloads" / f"{sha}.js").write_bytes(body)
    (library / "ledger.json").write_text(json.dumps({"urls": {url: {
        "sha256": sha, "status": 200, "last_seen": fetched, "last_fetched_at": fetched
    }}, "files": {sha: {"last_seen": fetched}}}))
    source = tmp_path / "urls.txt"
    source.write_text(url + "\n")
    args = ["inventory", "demo", "--input", str(source), "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(library),
            "--integration-index-root", str(tmp_path / "integration"), "--source-maps", "off",
            "--disk-free-floor-gib", "0"] + extra
    with patch.object(J, "http_get", return_value=(body, 200, "application/javascript")) as fetch:
        assert J.main(args) == 0
    assert fetch.call_count == expected_calls
    entry = json.loads((library / "ledger.json").read_text())["urls"][url]
    assert (entry["last_fetched_at"] != fetched) == bool(expected_calls)
    assert entry["last_seen"] == entry["last_fetched_at"]


@pytest.mark.parametrize("skip", [False, True])
def test_unknown_status_failed_refresh_never_fabricates_status_or_fetch_time(tmp_path: Path, skip: bool):
    url = "https://app.example.com/app.js"
    body = b"const historical = true;"
    sha = hashlib.sha256(body).hexdigest()
    library = tmp_path / "library"
    (library / "downloads").mkdir(parents=True)
    (library / "downloads" / f"{sha}.js").write_bytes(body)
    original = {"sha256": sha, "last_seen": "2020-01-01T00:00:00Z"}
    (library / "ledger.json").write_text(json.dumps({"urls": {url: original}, "files": {}}))
    source = tmp_path / "urls.txt"
    source.write_text(url + "\n")
    args = ["inventory", "demo", "--input", str(source), "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(library),
            "--integration-index-root", str(tmp_path / "integration"), "--source-maps", "off",
            "--disk-free-floor-gib", "0"] + (["--skip-cached-processing"] if skip else [])
    with patch.object(J, "http_get", return_value=(b"", None, "")) as fetch:
        J.main(args)
    assert fetch.call_count == 1
    assert json.loads((library / "ledger.json").read_text())["urls"][url] == original
    checkpoint = json.loads((tmp_path / "out" / "checkpoint.json").read_text())
    assert url in checkpoint["retryable_failed"]


@pytest.fixture(autouse=True)
def isolated_artifact_root(monkeypatch, tmp_path: Path):
    # Tests without an explicit integration/output root must never use the host mount.
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(tmp_path / "artifact-root"))
    monkeypatch.delenv("JS_ANALYZER_CONFIG", raising=False)
    monkeypatch.setattr(J, "DEFAULT_CONFIG_PATHS", ())


@pytest.mark.parametrize("shared_map_body", [False, True])
def test_identical_bundles_at_distinct_urls_preserve_source_map_packets(tmp_path: Path, shared_map_body: bool):
    urls = ["https://app.example.com/one/app.js", "https://app.example.com/two/app.js"]
    source = tmp_path / "urls.txt"
    source.write_text("\n".join(urls) + "\n")
    maps = {url + ".map": json.dumps({"version": 3, "sources": ["src/app.ts"],
             "sourcesContent": [f"export const origin = '{urls[0] if shared_map_body else url}';"]}).encode() for url in urls}

    def fetch_map(url: str, *, timeout: int, max_bytes: int):
        return maps[url], 200, "application/json", False

    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(J, "http_get_limited", side_effect=fetch_map):
        assert J.main(["inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--target-host", "example.com", "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "lib"), "--integration-index-root", str(tmp_path / "integrations")]) == 0
    rows = J.read_jsonl(tmp_path / "out" / "source_map_modules.jsonl")
    metadata = J.read_jsonl(tmp_path / "out" / "metadata.jsonl")
    packets = J.read_jsonl(tmp_path / "out" / "packets.jsonl")
    assert len(rows) == 2
    assert len({row["packet_paths"][0] for row in rows}) == 2
    for row in rows:
        packet = Path(row["packet_paths"][0]).read_text()
        assert f"- Bundle URL: {row['bundle_url']}\n" in packet
        assert f"export const origin = '{urls[0] if shared_map_body else row['bundle_url']}';" in packet
        own = next(item for item in metadata if item["url"] == row["bundle_url"])
        assert row["packet_paths"][0] in own["packet_paths"]
        assert row["packet_paths"][0] in own["artifact_links"]["packets"]
        assert all(other["bundle_url"] == own["url"] or other["packet_paths"][0] not in own["packet_paths"] for other in rows)
        assert any(item["url"] == own["url"] and item["packet_path"] == row["packet_paths"][0] for item in packets)


def test_identical_bundles_keep_bundle_packets_and_metadata_url_specific(tmp_path: Path):
    urls = ["https://app.example.com/one/app.js", "https://app.example.com/two/app.js"]
    source = tmp_path / "urls.txt"
    source.write_text("\n".join(urls) + "\n")
    with patch.object(J, "http_get", return_value=(b"const same = true;", 200, "application/javascript")):
        assert J.main(["inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--target-host", "example.com", "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "lib"), "--integration-index-root", str(tmp_path / "integrations")]) == 0
    metadata = J.read_jsonl(tmp_path / "out" / "metadata.jsonl")
    packets = J.read_jsonl(tmp_path / "out" / "packets.jsonl")
    assert [row["url"] for row in metadata] == urls
    assert metadata[0]["sha256"] == metadata[1]["sha256"]
    assert len({packet["packet_path"] for packet in packets}) == len(packets)
    for row in metadata:
        own = [packet["packet_path"] for packet in packets if packet["url"] == row["url"]]
        assert row["packet_paths"] == own
        assert f"- URL: {row['url']}\n" in Path(own[0]).read_text()


def test_identical_bundles_keep_metadata_provenance_url_specific(tmp_path: Path):
    urls = ["https://app.example.com/one/app.js", "https://app.example.com/two/app.js"]
    source = tmp_path / "urls.txt"
    source.write_text("\n".join(urls) + "\n")
    hints = tmp_path / "hints.jsonl"
    hints.write_text("\n".join(json.dumps({"js_url": url, "page_url": f"https://app.example.com/page-{i}", "proxy_request_id": f"req-{i}"}) for i, url in enumerate(urls)) + "\n")
    with patch.object(J, "http_get", return_value=(b"const same = true;", 200, "application/javascript")):
        assert J.main(["inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--target-host", "example.com", "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "lib"), "--integration-index-root", str(tmp_path / "integrations"), "--provenance-input", str(hints)]) == 0
    metadata = J.read_jsonl(tmp_path / "out" / "metadata.jsonl")
    assert len(J.read_jsonl(tmp_path / "out" / "js_provenance.jsonl")) == 2
    for i, row in enumerate(metadata):
        assert row["provenance"]["row_count"] == 1
        assert row["provenance"]["page_urls"] == [f"https://app.example.com/page-{i}"]
        assert row["provenance"]["proxy_request_ids"] == [f"req-{i}"]


def test_cached_source_map_obeys_lowered_byte_cap_without_refetch(tmp_path: Path):
    source = tmp_path / "urls.txt"
    source.write_text("https://app.example.com/app.js\n")
    body = json.dumps({"version": 3, "sources": ["src/app.ts"], "sourcesContent": ["export const long = '" + "x" * 100 + "';"]}).encode()
    common = ["inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--target-host", "example.com", "--library-root", str(tmp_path / "lib"), "--integration-index-root", str(tmp_path / "integrations")]
    map_reads = []
    real_open = Path.open

    class TrackedMapFile:
        def __init__(self, file):
            self.file = file

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.file.__exit__(*args)

        def read(self, size=-1):
            map_reads.append(size)
            return self.file.read(size)

    def track_map_open(path, *args, **kwargs):
        file = real_open(path, *args, **kwargs)
        return TrackedMapFile(file) if path.suffix == ".map" else file

    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(J, "http_get_limited", return_value=(body, 200, "application/json", False)) as fetch:
        assert J.main(common + ["--output-root", str(tmp_path / "first"), "--run-id", "first"]) == 0
        with patch.object(Path, "open", track_map_open), patch.object(J, "is_source_map_body", wraps=J.is_source_map_body) as validate_map:
            assert J.main(common + ["--output-root", str(tmp_path / "second"), "--run-id", "second", "--source-map-max-bytes", "10"]) == 3
        validate_map.assert_not_called()
    assert map_reads == [11]
    assert fetch.call_count == 1
    metadata = J.read_jsonl(tmp_path / "second" / "metadata.jsonl")[0]
    manifest = json.loads((tmp_path / "second" / "manifest.json").read_text())
    assert metadata["source_map_status"] == "too_large"
    assert metadata["source_map_sha256"] == ""
    assert metadata["source_map_artifact_path"] == ""
    assert metadata["source_map_module_count"] == 0
    assert J.read_jsonl(tmp_path / "second" / "source_map_modules.jsonl") == []
    assert manifest["source_maps_reused"] == 0
    assert manifest["source_maps_too_large"] == 1


def test_artifact_root_env_routes_inventory_and_observe(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(tmp_path / "artifacts"))
    monkeypatch.setattr(J, "DEFAULT_CONFIG_PATHS", ())
    args = Namespace(program="demo", config=None, output_root=None, library_root=None, integration_index_root=None)

    output, library, integrations, _ = J.resolve_inventory_paths(args, "run-1")
    observed_library, _ = J.resolve_library_root(args)
    program_root = tmp_path / "artifacts" / "demo" / "web"
    assert output == program_root / "recon" / "js" / "run-1"
    assert library == observed_library == program_root / "recon" / "js" / "_library"
    assert integrations == program_root / "intel" / "integrations"


def test_inventory_refuses_nested_content_symlink_before_derived_write(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(os.path, "ismount", lambda path: False)
    body = b"const nested = true;"
    digest = hashlib.sha256(body).hexdigest()
    chunks = tmp_path / "lib" / "chunks"
    chunks.mkdir(parents=True)
    (chunks / digest).symlink_to("/mnt/bounty/unavailable")
    source = tmp_path / "urls.txt"
    source.write_text("https://example.com/app.js\n")
    with patch.object(J, "http_get", return_value=(body, 200, "application/javascript")):
        with pytest.raises(SystemExit, match="/mnt/bounty.*mount"):
            J.main(["inventory", "demo", "--source-maps", "off", "--input", str(source),
                    "--target-host", "example.com", "--output-root", str(tmp_path / "out"),
                    "--library-root", str(tmp_path / "lib"), "--integration-index-root", str(tmp_path / "intel")])


def test_inventory_reports_configured_shared_bulk_conflict_before_writes(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    selected = tmp_path / "local"
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(selected))
    shared = tmp_path / "home" / "Shared" / "demo"
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"programs": {"demo": {"program_root": str(shared)}}}))
    monkeypatch.setattr(J, "DEFAULT_CONFIG_PATHS", (config,))
    with patch.object(J, "collect_from_page") as fetch:
        with pytest.raises(SystemExit) as error:
            J.main(["inventory", "demo", "--page", "https://example.com", "--target-host", "example.com"])
    assert str(selected) in str(error.value)
    assert str(shared) in str(error.value)
    assert str(config) in str(error.value)
    fetch.assert_not_called()
    assert not shared.exists() and not selected.exists()


@pytest.mark.parametrize("setting", ["shared_web_base", "program_root", "js_root", "output_base", "library_root"])
def test_shared_config_conflict_checks_each_implicit_bulk_destination(monkeypatch, tmp_path: Path, setting: str):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    shared = tmp_path / "home" / "Shared" / "old"
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"defaults": {setting: str(shared)}}))
    monkeypatch.setattr(J, "DEFAULT_CONFIG_PATHS", (config,))
    args = Namespace(program="demo", config=None, output_root=None, library_root=None,
                     integration_index_root=str(tmp_path / "intel"))
    with pytest.raises(SystemExit, match="conflicts with configured Shared bulk"):
        J.resolve_inventory_paths(args, "run")
    args.output_root, args.library_root = str(tmp_path / "out"), str(shared / "existing-library")
    assert J.resolve_inventory_paths(args, "run")[:2] == (Path(args.output_root), Path(args.library_root))
    assert J.resolve_library_root(args)[0] == Path(args.library_root)


def test_shared_config_observe_keeps_existing_ledger_and_unset_env_keeps_precedence(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    shared = tmp_path / "home" / "Shared" / "old"
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"defaults": {"program_root": str(shared)}}))
    args = Namespace(program="demo", config=str(config), output_root=None, library_root=None, integration_index_root=None)
    assert J.resolve_library_root(args)[0] == shared / "web/recon/js/_library"
    monkeypatch.delenv("BOUNTY_ARTIFACT_ROOT")
    assert J.resolve_inventory_paths(args, "run")[1] == shared / "web/recon/js/_library"


def test_shared_alias_conflict_is_per_destination_and_does_not_relocate_index(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    shared = tmp_path / "home" / "Shared"
    shared.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(shared, target_is_directory=True)
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"defaults": {"program_root": str(alias / "demo")}}))
    monkeypatch.setattr(J, "DEFAULT_CONFIG_PATHS", (config,))
    args = Namespace(program="demo", config=None, output_root=str(tmp_path / "out"), library_root=None, integration_index_root=None)
    with pytest.raises(SystemExit, match="--library-root"):
        J.resolve_inventory_paths(args, "run")
    args.library_root = str(tmp_path / "library")
    assert J.resolve_inventory_paths(args, "run")[2] == alias / "demo/web/intel/integrations"
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(shared / "explicit"))
    args.output_root = args.library_root = None
    assert J.resolve_inventory_paths(args, "run")[1] == alias / "demo/web/recon/js/_library"


def test_inventory_stops_on_mount_loss_and_resumes_without_duplicate_rows(monkeypatch, tmp_path: Path):
    from agents import artifact_root
    mount = tmp_path / "mount"
    mount.mkdir()
    monkeypatch.setattr(artifact_root, "LEGACY_ARTIFACT_ROOT", mount)
    available = [True]
    monkeypatch.setattr(os.path, "ismount", lambda path: available[0])
    source = tmp_path / "urls.txt"
    source.write_text("https://example.com/app.js\n")
    root, library = mount / "out", mount / "lib"
    argv = ["inventory", "demo", "--source-maps", "off", "--input", str(source), "--target-host", "example.com",
            "--output-root", str(root), "--library-root", str(library), "--integration-index-root", str(tmp_path / "intel"), "--run-id", "run"]

    def lose_mount(*args, **kwargs):
        available[0] = False
        return b"const safe = true;", 200, "application/javascript"

    with patch.object(J, "http_get", side_effect=lose_mount):
        with pytest.raises(SystemExit, match="not mounted"):
            J.main(argv)
    assert not list((library / "downloads").iterdir())
    assert json.loads((root / "checkpoint.json").read_text())["succeeded"] == []
    available[0] = True
    with patch.object(J, "http_get", return_value=(b"const safe = true;", 200, "application/javascript")):
        assert J.main(argv + ["--resume"]) == 0
        assert J.main(argv + ["--resume"]) == 0
    assert len(J.read_jsonl(library / "metadata.jsonl")) == 1
    assert len(J.read_jsonl(library / "provenance.jsonl")) == 1


def test_inventory_accepts_real_safe_nested_content_symlink(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(os.path, "ismount", lambda path: False)
    body = b"const safe = true;"
    digest = hashlib.sha256(body).hexdigest()
    chunks = tmp_path / "lib" / "chunks"
    chunks.mkdir(parents=True)
    target = tmp_path / "local-chunks"
    target.mkdir()
    (chunks / digest).symlink_to(target, target_is_directory=True)
    source = tmp_path / "urls.txt"
    source.write_text("https://example.com/app.js\n")
    with patch.object(J, "http_get", return_value=(body, 200, "application/javascript")):
        assert J.main(["inventory", "demo", "--source-maps", "off", "--input", str(source), "--target-host", "example.com",
                       "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "lib"),
                       "--integration-index-root", str(tmp_path / "intel")]) == 0
    assert list(target.rglob("*.js"))


@pytest.mark.parametrize("writer", ["bytes", "text", "jsonl", "append", "ledger", "sqlite"])
def test_concrete_leaf_symlink_is_checked_before_any_writer_mutation(monkeypatch, tmp_path: Path, writer: str):
    from agents import artifact_root
    mount = tmp_path / "mount"
    mount.mkdir()
    monkeypatch.setattr(artifact_root, "LEGACY_ARTIFACT_ROOT", mount)
    monkeypatch.setattr(os.path, "ismount", lambda path: False)
    victim = mount / "victim"
    victim.write_text("preserve me\n")
    destination = tmp_path / "destination"
    destination.symlink_to(victim)
    operations = {
        "bytes": lambda: J.write_bytes_checked(destination, b"new"),
        "text": lambda: J.write_text_atomic(destination, "new"),
        "jsonl": lambda: J.write_jsonl(destination, [{"new": True}]),
        "append": lambda: J.append_jsonl(destination, [{"new": True}]),
        "ledger": lambda: J.save_ledger(destination, {}),
        "sqlite": lambda: J.write_observations_table(destination, []),
    }
    with pytest.raises(SystemExit, match="not mounted"):
        operations[writer]()
    assert victim.read_text() == "preserve me\n"


@pytest.mark.parametrize("unsafe_flag", ["--output-root", "--library-root", "--integration-index-root"])
def test_inventory_rejects_each_unmounted_destination_before_any_write_or_network(monkeypatch, tmp_path: Path, unsafe_flag: str):
    monkeypatch.delenv("BOUNTY_ARTIFACT_ROOT", raising=False)
    monkeypatch.setattr(J, "DEFAULT_CONFIG_PATHS", ())
    monkeypatch.setattr(os.path, "ismount", lambda path: False)
    roots = {flag: str(tmp_path / flag[2:]) for flag in ("--output-root", "--library-root", "--integration-index-root")}
    roots[unsafe_flag] = "/mnt/bounty/example"
    argv = ["inventory", "demo", "--page", "https://example.com", "--target-host", "example.com"]
    for flag, value in roots.items():
        argv.extend([flag, value])
    with patch.object(Path, "mkdir") as mkdir, patch.object(J, "collect_from_page") as fetch:
        with pytest.raises(SystemExit, match="/mnt/bounty.*mount"):
            J.main(argv)
        mkdir.assert_not_called()
        fetch.assert_not_called()
    assert not any(tmp_path.iterdir())


@pytest.mark.parametrize("subpath", [
    "lib/downloads", "lib/sourcemaps", "lib/chunks", "lib/ledger.json", "lib/ledger.json.tmp",
    "lib/metadata.jsonl", "lib/provenance.jsonl", "lib/observations.jsonl", "lib/js_info.sqlite",
    "lib/js_info.sqlite-journal", "lib/js_info.sqlite-wal", "lib/js_info.sqlite-shm",
    "lib/profile.json", "lib/profile.json.tmp",
    "out/packets", "out/source_map_packets", "out/checkpoint.json", "out/manifest.json",
    "out/metadata.jsonl", "out/packets.jsonl", "out/source_map_modules.jsonl", "out/page_context.jsonl",
    "out/js_provenance.jsonl", "out/external_integrations.jsonl", "out/pending_urls.txt",
    "out/diff.jsonl", "out/evidence_ledger.jsonl",
    "integrations/external_urls.jsonl", "integrations/external_hosts.json",
])
def test_inventory_preflights_nested_symlinks_before_any_write_or_network(monkeypatch, tmp_path: Path, subpath: str):
    monkeypatch.setattr(os.path, "ismount", lambda path: False)
    target = tmp_path / subpath
    target.parent.mkdir(parents=True, exist_ok=True)
    target.symlink_to("/mnt/bounty/symlink-destination")
    argv = ["inventory", "demo", "--page", "https://example.com", "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "lib"),
            "--integration-index-root", str(tmp_path / "integrations")]
    with patch.object(Path, "mkdir") as mkdir, patch.object(J, "collect_from_page") as fetch:
        with pytest.raises(SystemExit, match="/mnt/bounty.*mount"):
            J.main(argv)
        mkdir.assert_not_called()
        fetch.assert_not_called()


@pytest.mark.parametrize("name", ["observations.jsonl", "js_info.sqlite", "js_info.sqlite-journal",
                                  "js_info.sqlite-wal", "js_info.sqlite-shm"])
def test_observe_preflights_nested_symlinks_before_any_write(monkeypatch, tmp_path: Path, name: str):
    monkeypatch.setattr(os.path, "ismount", lambda path: False)
    library = tmp_path / "lib"
    library.mkdir()
    (library / name).symlink_to("/mnt/bounty/symlink-destination")
    with patch.object(Path, "mkdir") as mkdir:
        with pytest.raises(SystemExit, match="/mnt/bounty.*mount"):
            J.main(["observe", "demo", "--input", str(tmp_path / "unused"), "--library-root", str(library)])
        mkdir.assert_not_called()


def test_observe_rejects_unmounted_config_path_before_any_write(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("BOUNTY_ARTIFACT_ROOT", raising=False)
    monkeypatch.setattr(os.path, "ismount", lambda path: False)
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"defaults": {"library_root": "/mnt/bounty/demo/library"}}))
    with patch.object(Path, "mkdir") as mkdir:
        with pytest.raises(SystemExit, match="/mnt/bounty.*mount"):
            J.main(["observe", "demo", "--input", str(tmp_path / "not-read"), "--config", str(config)])
        mkdir.assert_not_called()


@pytest.mark.parametrize("missing", ["output_root", "library_root", "integration_index_root"])
def test_empty_artifact_root_rejected_if_any_inventory_destination_depends_on_it(monkeypatch, tmp_path: Path, missing: str):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", "  ")
    roots: dict[str, str | None] = {name: str(tmp_path / name) for name in ("output_root", "library_root", "integration_index_root")}
    roots[missing] = None
    args = Namespace(program="demo", config=None, **roots)
    with pytest.raises(SystemExit, match="BOUNTY_ARTIFACT_ROOT is empty"):
        J.resolve_inventory_paths(args, "run")


def test_empty_env_with_configured_inventory_destinations_and_flag_overrides(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", "")
    config = tmp_path / "config.json"
    settings = {name: str(tmp_path / name) for name in ("output_base", "library_root", "integration_index_root")}
    config.write_text(json.dumps({"defaults": settings}))
    args = Namespace(program="demo", config=str(config), output_root=None, library_root=None, integration_index_root=None)
    output, library, integrations, summary = J.resolve_inventory_paths(args, "run")
    assert (output, library, integrations) == (Path(settings["output_base"]) / "run", Path(settings["library_root"]), Path(settings["integration_index_root"]))
    assert summary == {"config_path": str(config), "shared_web_base": "", "program_root": "", "js_root": ""}
    assert J.resolve_library_root(args)[0] == library
    args.output_root = str(tmp_path / "flag-output")
    args.library_root = str(tmp_path / "flag-library")
    args.integration_index_root = str(tmp_path / "flag-integrations")
    assert J.resolve_inventory_paths(args, "run")[:3] == tuple(Path(getattr(args, name)) for name in ("output_root", "library_root", "integration_index_root"))
    assert J.resolve_library_root(args)[0] == Path(args.library_root)


@pytest.mark.parametrize("configured_root", ["program_root", "js_root"])
def test_empty_env_respects_configured_ancestor_roots(monkeypatch, tmp_path: Path, configured_root: str):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", "")
    config = tmp_path / "config.json"
    root = tmp_path / "configured"
    config.write_text(json.dumps({"defaults": {configured_root: str(root)}}))
    args = Namespace(program="demo", config=str(config), output_root=None, library_root=None,
                     integration_index_root=str(tmp_path / "integrations"))
    output, library, integrations, summary = J.resolve_inventory_paths(args, "run")
    js_root = root / "web" / "recon" / "js" if configured_root == "program_root" else root
    assert (output, library, integrations) == (js_root / "run", js_root / "_library", tmp_path / "integrations")
    assert J.resolve_library_root(args)[0] == library
    assert summary["shared_web_base"] == ""
    assert summary["program_root"] == (str(root) if configured_root == "program_root" else "")
    assert summary["js_root"] == str(js_root)


def test_configuration_summary_preserves_valid_env_and_config_ancestors(monkeypatch, tmp_path: Path):
    env_root = tmp_path / "env"
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(env_root))
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"defaults": {"program_root": str(tmp_path / "configured")}}))
    args = Namespace(program="demo", config=str(config), output_root=str(tmp_path / "out"),
                     library_root=str(tmp_path / "lib"), integration_index_root=str(tmp_path / "integrations"))
    summary = {"config_path": str(config), "shared_web_base": str(env_root),
               "program_root": str(tmp_path / "configured"),
               "js_root": str(tmp_path / "configured" / "web" / "recon" / "js")}
    assert J.resolve_inventory_paths(args, "run")[3] == summary
    assert J.resolve_library_root(args)[1] == summary


def test_analyzer_root_flags_and_config_take_precedence_over_env(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(tmp_path / "env"))
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"defaults": {"program_root": str(tmp_path / "configured"),
                                                   "library_root": str(tmp_path / "configured-library")}}))
    args = Namespace(program="demo", config=str(config), output_root=str(tmp_path / "explicit-output"),
                     library_root=str(tmp_path / "explicit-library"), integration_index_root=None)
    output, library, integrations, _ = J.resolve_inventory_paths(args, "run-1")
    observed_library, _ = J.resolve_library_root(args)
    assert output == tmp_path / "explicit-output"
    assert library == observed_library == tmp_path / "explicit-library"
    assert integrations == tmp_path / "configured" / "web" / "intel" / "integrations"
    args.library_root = None
    assert J.resolve_library_root(args)[0] == tmp_path / "configured-library"
    assert J.resolve_inventory_paths(args, "run-1")[1] == tmp_path / "configured-library"


def test_custom_env_inventory_and_observe_share_real_library(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(tmp_path / "artifacts"))
    monkeypatch.setattr(J, "DEFAULT_CONFIG_PATHS", ())
    source = tmp_path / "urls.txt"
    source.write_text("")
    observations = tmp_path / "observations.jsonl"
    observations.write_text(json.dumps({"sha256": "abc123", "title": "Test observation"}) + "\n")
    with patch.object(J, "http_get", side_effect=AssertionError("unexpected network")):
        assert J.main(["inventory", "demo", "--input", str(source), "--run-id", "test", "--source-map-wayback", "off"]) == 1
        assert J.main(["observe", "demo", "--input", str(observations)]) == 0
    library = tmp_path / "artifacts" / "demo" / "web" / "recon" / "js" / "_library"
    assert (library / "ledger.json").is_file()
    assert J.read_jsonl(library / "observations.jsonl")[0]["title"] == "Test observation"
    with sqlite3.connect(library / "js_info.sqlite") as db:
        assert db.execute("SELECT count(*) FROM js_observations").fetchone()[0] == 1


@pytest.mark.parametrize("command", ["inventory", "observe"])
def test_empty_artifact_root_env_fails_before_writes(monkeypatch, tmp_path: Path, command: str):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", "")
    monkeypatch.setattr(J, "DEFAULT_CONFIG_PATHS", ())
    with patch.object(Path, "mkdir") as mkdir:
        with pytest.raises(SystemExit, match="BOUNTY_ARTIFACT_ROOT is empty"):
            J.main([command, "demo", "--input", str(tmp_path / "unused")])
        mkdir.assert_not_called()


@pytest.mark.parametrize("command", ["inventory", "observe"])
def test_default_unmounted_root_fails_before_writes_or_network(monkeypatch, tmp_path: Path, command: str):
    monkeypatch.delenv("BOUNTY_ARTIFACT_ROOT", raising=False)
    monkeypatch.setattr(os.path, "ismount", lambda path: False)
    with patch.object(Path, "mkdir") as mkdir, patch.object(J, "http_get") as fetch:
        with pytest.raises(SystemExit, match="/mnt/bounty.*mount"):
            J.main([command, "demo", "--input", str(tmp_path / "unused")])
        mkdir.assert_not_called()
        fetch.assert_not_called()


def test_inventory_explicit_destinations_override_empty_artifact_root(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", "")
    source = tmp_path / "urls.txt"
    source.write_text("")
    output, library, integrations = (tmp_path / name for name in ("out", "lib", "integrations"))
    assert J.main(["inventory", "demo", "--input", str(source), "--output-root", str(output),
                   "--library-root", str(library), "--integration-index-root", str(integrations)]) == 1
    summary = json.loads((output / "manifest.json").read_text())["config"]
    assert summary == {"config_path": "", "shared_web_base": "", "program_root": "", "js_root": ""}
    assert (library / "ledger.json").is_file()


def test_observe_explicit_library_overrides_empty_artifact_root(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", "")
    source = tmp_path / "observations.jsonl"
    source.write_text(json.dumps({"sha256": "abc", "title": "explicit library"}) + "\n")
    library = tmp_path / "library"
    assert J.main(["observe", "demo", "--input", str(source), "--library-root", str(library)]) == 0
    assert J.read_jsonl(library / "observations.jsonl")[0]["title"] == "explicit library"


def test_observe_explicit_local_root_overrides_unmounted_env(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", "/mnt/bounty")
    monkeypatch.setattr(os.path, "ismount", lambda path: False)
    source = tmp_path / "observations.jsonl"
    source.write_text(json.dumps({"sha256": "abc", "title": "safe override"}) + "\n")
    library = tmp_path / "local-library"
    assert J.main(["observe", "demo", "--input", str(source), "--library-root", str(library)]) == 0
    assert J.read_jsonl(library / "observations.jsonl")[0]["title"] == "safe override"


def test_default_inventory_paths_use_mounted_bounty_program_js_root(monkeypatch):
    monkeypatch.delenv("BOUNTY_ARTIFACT_ROOT", raising=False)
    monkeypatch.delenv("JS_ANALYZER_CONFIG", raising=False)
    monkeypatch.setattr(J, "DEFAULT_CONFIG_PATHS", ())
    root, library, integrations, summary = J.resolve_inventory_paths(Namespace(program="demo", config=None, output_root=None, library_root=None, integration_index_root=None), "run-1")

    assert root == Path("/mnt/bounty/demo/web/recon/js/run-1")
    assert library == Path("/mnt/bounty/demo/web/recon/js/_library")
    assert integrations == Path("/mnt/bounty/demo/web/intel/integrations")
    assert summary["program_root"] == "/mnt/bounty/demo"


def test_write_text_atomic_publishes_complete_packet_without_temp_file(tmp_path: Path):
    packet_path = tmp_path / "packets" / "packet.md"

    J.write_text_atomic(packet_path, "complete packet\n")

    assert packet_path.read_text(encoding="utf-8") == "complete packet\n"
    assert os.stat(packet_path).st_mode & 0o777 == 0o644
    assert list(packet_path.parent.glob(".*.tmp")) == []


def test_write_text_atomic_removes_temp_file_when_write_fails(tmp_path: Path):
    packet_path = tmp_path / "packets" / "packet.md"

    with pytest.raises(TypeError):
        J.write_text_atomic(packet_path, object())  # type: ignore[arg-type]

    assert not packet_path.exists()
    assert list(packet_path.parent.glob(".*.tmp")) == []


def test_write_text_atomic_respects_restrictive_umask(tmp_path: Path):
    packet_path = tmp_path / "packets" / "packet.md"
    previous_umask = os.umask(0o077)
    try:
        J.write_text_atomic(packet_path, "sensitive packet\n")
    finally:
        os.umask(previous_umask)

    assert os.stat(packet_path).st_mode & 0o777 == 0o600


def test_extract_signals_finds_endpoints_params_and_sinks():
    text = """
    const url = "/api/v1/login?return_to=/home";
    fetch(url, {body: JSON.stringify({user_id: localStorage.uid})});
    document.querySelector('#out').innerHTML = location.hash;
    //# sourceMappingURL=app.js.map
    """
    signals = J.extract_signals(text, "https://app.example.com/static/app.js")

    assert "https://app.example.com/api/v1/login?return_to=/home" in signals["endpoints"]
    assert "return_to" in signals["params"]
    assert signals["source_map"] == "https://app.example.com/static/app.js.map"
    assert "storage" in signals["sources"]
    assert "location" in signals["sources"]
    assert "request" in signals["sinks"]
    assert "dom_write" in signals["sinks"]
    assert "auth" in signals["flow_hints"]
    assert "user_id" in signals["interesting_keys"]


@pytest.mark.parametrize(
    ("snippet", "bucket"),
    [
        ("node.innerHTML = value", "dom_write"),
        ("node['outerHTML'] += value", "dom_write"),
        ("node.insertAdjacentHTML('beforeend', value)", "dom_write"),
        ("document.writeln(value)", "dom_write"),
        ("node.setHTMLUnsafe(value)", "html_parse"),
        ("Document.parseHTMLUnsafe(value)", "html_parse"),
        ("range.createContextualFragment(value)", "html_parse"),
        ("new DOMParser().parseFromString(value, 'text/html')", "html_parse"),
        ("iframe.srcdoc = value", "iframe_srcdoc"),
        ("iframe.setAttribute('srcdoc', value)", "iframe_srcdoc"),
        ("iframe.attributes.srcdoc.nodeValue = value", "iframe_srcdoc"),
        ("iframe.attributes['srcdoc'].textContent = value", "iframe_srcdoc"),
        ("document['write'](value)", "dom_write"),
        ("el['insertAdjacentHTML']('beforeend', value)", "dom_write"),
        ("el.setAttribute('onerror', value)", "event_handler"),
        ("el.setAttributeNS(null, 'onload', value)", "event_handler"),
        ("el.onclick = value", "event_handler"),
        ("el.oncustom = value", "event_handler_candidate"),
        ("$(el).html(value)", "jquery_html"),
        ("jQuery.parseHTML(value)", "jquery_parse"),
        ("$.parseHTML(value)", "jquery_parse"),
        ("jQuery(location.hash)", "jquery_selector_candidate"),
        ("const html = location.hash.slice(1); $(html)", "jquery_selector_candidate"),
        ("const $out = $('#out'); $out.html(input)", "jquery_alias_candidate"),
        ("$(el).attr('href', value)", "jquery_attribute"),
        ("$(el).prop('action', value)", "jquery_attribute"),
        ("$(el).find('.x').attr('href', value)", "jquery_attribute"),
        ("$(el).wrap(value)", "jquery_html"),
        ("$(el).appendTo(target)", "jquery_html"),
        ("jQuery(el).prependTo(target)", "jquery_html"),
        ("$(el).prop('innerHTML', value)", "jquery_html_property"),
        ("jQuery(el).prop('outerHTML', value)", "jquery_html_property"),
        ("$(el).find('.target').append(value)", "jquery_html"),
        ("angular.element(el).html(value)", "jquery_html"),
        ("$(el).animate(value)", "jquery_legacy_candidate"),
        ("jQuery.globalEval(value)", "eval"),
        ("<div dangerouslySetInnerHTML={{__html: value}} />", "framework_raw_html"),
        ("<div v-html=\"value\" />", "framework_raw_html"),
        ("<div x-html=\"value\" />", "framework_raw_html"),
        ("<div set:html={value} />", "framework_raw_html"),
        ("<div innerHTML={value} />", "framework_raw_html"),
        ("<div [innerHTML]=\"value\" />", "framework_raw_html"),
        ("{@html value}", "framework_raw_html"),
        ("unsafeHTML(value)", "framework_raw_html"),
        ("unsafeSVG(value)", "framework_raw_html"),
        ("renderer.setProperty(host, 'innerHTML', value)", "framework_raw_html"),
        ("Vue.createApp({template: userTemplate}).mount('#app')", "framework_template_candidate"),
        ("Vue.compile(userTemplate)", "framework_template_candidate"),
        ('Vue.createApp({template: "<div>" + userTemplate + "</div>"}).mount("#app")', "framework_template_candidate"),
        ("Vue.compile(`<div>${userTemplate}</div>`)", "framework_template_candidate"),
        ("Vue.createApp({template: `<div>` + userTemplate + `</div>`})", "framework_template_candidate"),
        ("Vue.compile(/* dynamic */ userTemplate)", "framework_template_candidate"),
        ("$sce.trustAsJs(value)", "framework_trust_bypass"),
        ("createNodesFromMarkup(value, callback)", "html_parse"),
        ("sanitizer.bypassSecurityTrustResourceUrl(value)", "framework_trust_bypass"),
        ("$sce.trustAsHtml(value)", "framework_trust_bypass"),
        ("new Handlebars.SafeString(value)", "framework_trust_bypass"),
        ("trustedTypes.createPolicy('default', callbacks)", "trusted_types_policy_candidate"),
        ("policy.createHTML(value)", "trusted_types_policy_candidate"),
        ("document.createElement('script')", "script_create"),
        ("script.src = value", "script_content"),
        ("script['textContent'] = value", "script_content"),
        ("script.innerHTML = value", "script_content"),
        ("jQuery.getScript(url)", "script_import"),
        ("$.getScript(url)", "script_import"),
        ("$.ajax({url: userUrl, dataType: 'script'})", "script_import_candidate"),
        ("const n = document.createElement('script'); n.textContent = code; document.head.appendChild(n)", "script_alias_candidate"),
        ("const $s = document.createElement('script'); $s.textContent = code;", "script_alias_candidate"),
        ("const s = document.createElement('script'); s.appendChild(document.createTextNode(input)); document.head.appendChild(s)", "script_alias_candidate"),
        ("importScripts(value)", "script_import"),
        ("import(moduleName)", "script_import"),
        ("a.href = value", "url_attribute"),
        ("el.setAttribute('xlink:href', value)", "url_attribute"),
        ("location.replace(value)", "navigation"),
        ("location.href = value", "navigation"),
        ("document.location = value", "navigation"),
        ("window['location']['href'] = value", "navigation"),
        ("location['href'] = value", "navigation"),
        ("window.open(value)", "navigation"),
        ("open(value)", "unqualified_open_candidate"),
        ("object.data = value", "url_attribute"),
        ("new Function(value)", "eval"),
        ("window.eval(value)", "eval"),
        ("globalThis.eval(value)", "eval"),
        ("self.eval(value)", "eval"),
        ("setTimeout(value, 1)", "string_timer_candidate"),
        ("setInterval('render()', 1)", "string_timer_candidate"),
    ],
)
def test_xss_sink_inventory_recognizes_distinct_families(snippet: str, bucket: str):
    assert bucket in J.extract_signals(snippet, "https://app.example/static/app.js")["sinks"]


# The coarse category list is computed over the whole artifact, so the same
# minifier normalizations that hide individual sites also hide whole families.
@pytest.mark.parametrize(
    ("snippet", "bucket"),
    [
        ("document[`write`](value)", "dom_write"),
        ("el[`innerHTML`] = value", "dom_write"),
        ("el[`insertAdjacentHTML`](`beforeend`, value)", "dom_write"),
        ("document.execCommand(`insertHTML`, false, value)", "html_parse"),
        ("iframe[`srcdoc`] = value", "iframe_srcdoc"),
        ("iframe.setAttribute(`srcdoc`, value)", "iframe_srcdoc"),
        ("el.setAttribute(`onerror`, value)", "event_handler"),
        ("document.createElement(`script`)", "script_create"),
        ("script[`src`] = url", "script_content"),
        ("$(el).prop(`innerHTML`, value)", "jquery_html_property"),
        ("$(el).attr(`href`, value)", "jquery_attribute"),
        ("el.setAttribute(`href`, value)", "url_attribute"),
        ("location[`href`] = value", "navigation"),
        ("$.ajax({url, dataType: `script`})", "script_import_candidate"),
        # build-compiled Vue/JSX vnode props, where no `=` assignment exists
        ("createVNode(`div`, {innerHTML: o.content})", "framework_raw_html"),
        ("f(`div`, {class: `t`, outerHTML: raw}, null)", "framework_raw_html"),
        ("createVNode(`iframe`, {srcdoc: raw})", "iframe_srcdoc"),
    ],
)
def test_xss_sink_inventory_recognizes_minified_and_compiled_families(snippet: str, bucket: str):
    assert bucket in J.extract_signals(snippet, "https://app.example/static/app.js")["sinks"]


def test_sink_keyword_patterns_accept_every_string_delimiter():
    """Guard against a new coarse pattern re-introducing the quote-only class.

    ``SOURCE_KEYWORDS`` is listed too: it matches bare identifiers only, so it
    needs no delimiter and must not grow one by accident.
    """
    assert [name for name, pattern in J.SINK_KEYWORDS.items() if "['\\\"]" in pattern.pattern] == []
    assert [name for name, pattern in J.SOURCE_KEYWORDS.items() if "'" in pattern.pattern] == []


@pytest.mark.parametrize(
    ("snippet", "absent_bucket"),
    [
        ("node.textContent = value", "dom_write"),
        ("node.setHTML(value)", "html_parse"),
        ("document.parseHTML(value)", "html_parse"),
        ("storage.write(value)", "dom_write"),
        ("document.createElement('div')", "script_create"),
        ("element.addEventListener('click', callback)", "event_handler"),
        ("logger.write(value)", "dom_write"),
        ("logger['write'](value)", "dom_write"),
        ("img.attributes.alt.nodeValue = value", "iframe_srcdoc"),
        ("iframe.attributes.srcdoc.nodeValue === expected", "iframe_srcdoc"),
        ("el['insertAdjacentText']('beforeend', value)", "dom_write"),
        ("renderer.setProperty(host, 'textContent', value)", "framework_raw_html"),
        ("Vue.createApp({template: '<p>Fixed</p>'})", "framework_template_candidate"),
        ("Vue.compile('<p>Fixed</p>')", "framework_template_candidate"),
        ("Vue.compile(/* static */ '<p>Fixed</p>')", "framework_template_candidate"),
        ("Vue.createApp({template: /* static */ '<p>Fixed</p>'})", "framework_template_candidate"),
        ("Vue.compile()", "framework_template_candidate"),
        ("Vue.createApp({template: null})", "framework_template_candidate"),
        ("$sce.getTrustedJs(value)", "framework_trust_bypass"),
        ("createNodesFromMarkup('<b>Fixed</b>', callback)", "html_parse"),
        ("$.ajax({url: userUrl, dataType: 'json'})", "script_import_candidate"),
        ("const n = document.createElement('div'); n.textContent = code; document.body.appendChild(n)", "script_alias_candidate"),
        ("element.insertAdjacentText('beforeend', value)", "dom_write"),
        ("element.append(value)", "jquery_html"),
        ("element.before(value)", "jquery_html"),
        ("element.wrap(value)", "jquery_html"),
        ("$(el).html()", "jquery_html"),
        ("$(el).html( )", "jquery_html"),
        ("const html = location.hash.slice(1); $('#results')", "jquery_selector_candidate"),
        ("const $out = $('#out'); $out.text(input)", "jquery_alias_candidate"),
        ("const $out = $('#out'); $out.html()", "jquery_alias_candidate"),
        ("const out = 3; out.html(input)", "jquery_alias_candidate"),
        ("angular.element(el).html()", "jquery_html"),
        ("$(el).attr('href')", "jquery_attribute"),
        ("$(el).prop('action')", "jquery_attribute"),
        ("node.attr('href', value)", "jquery_attribute"),
        ("$(el).prop('innerHTML')", "jquery_html_property"),
        ("node.prop('innerHTML', value)", "jquery_html_property"),
        ('$(el).attr("innerHTML", value)', "jquery_html_property"),
        ("nativeNode.appendTo(target)", "jquery_html"),
        ("logger.getScript(url)", "script_import"),
        ("script['textContent'] === expected", "script_content"),
        ("setTimeout(() => render(), 1)", "string_timer_candidate"),
        ("setInterval(function tick() {}, 1)", "string_timer_candidate"),
        ("element.innerHTML == value", "dom_write"),
        ("obj.eval(value)", "eval"),
        ("obj.one = fn", "event_handler"),
        ("obj.once = callback", "event_handler"),
        ("obj.only = true", "event_handler"),
        ("el.onclick === fn", "event_handler"),
        ("el.oncustom === fn", "event_handler_candidate"),
        ("iframe.srcdoc === expected", "iframe_srcdoc"),
        ("iframe['srcdoc'] === expected", "iframe_srcdoc"),
        ("script.textContent === text", "script_content"),
        ("element.href === nextUrl", "url_attribute"),
        ("object.data === nextUrl", "url_attribute"),
        ("location.href === nextUrl", "navigation"),
        ("window['location']['href'] === nextUrl", "navigation"),
        ("location['href'] === nextUrl", "navigation"),
        ("element.innerHTML.length", "dom_write"),
    ],
)
def test_xss_sink_inventory_does_not_conflate_safe_or_unrelated_apis(snippet: str, absent_bucket: str):
    assert absent_bucket not in J.extract_signals(snippet, "https://app.example/static/app.js")["sinks"]


def test_xss_sink_inventory_safe_unrelated_methods_emit_no_sink_buckets():
    text = """
    node.append(value);
    node.prepend(value);
    node.before(value);
    $(el).html();
    const html = location.hash.slice(1); $('#results');
    const $out = $('#out'); $out.text(input);
    const other = 3; other.html(input);
    angular.element(el).html();
    $(el).attr('href');
    $(el).prop('action');
    node.attr('href', value);
    $(el).prop('innerHTML');
    node.prop('innerHTML', value);
    $(el).attr('innerHTML', value);
    nativeNode.appendTo(target);
    logger.getScript(url);
    logger['write'](value);
    img.attributes.alt.nodeValue = value;
    if (iframe.attributes.srcdoc.nodeValue === expected) {}
    renderer.setProperty(host, 'textContent', value);
    Vue.createApp({template: '<p>Fixed</p>'});
    Vue.compile('<p>Fixed</p>');
    createNodesFromMarkup('<b>Fixed</b>', callback);
    $.ajax({url: userUrl, dataType: 'json'});
    if (script['textContent'] === expected) {}
    items.index(value);
    Set.add(value);
    graph.data = rows;
    obj.one = fn;
    obj.once = callback;
    obj.only = true;
    obj.eval(value);
    if (el.onclick === fn) {}
    if (el.oncustom === fn) {}
    if (iframe.srcdoc === expected) {}
    if (iframe['srcdoc'] === expected) {}
    if (script.textContent === text) {}
    if (element.href === nextUrl) {}
    if (object.data === nextUrl) {}
    if (location.href === nextUrl) {}
    xhr.open('GET', url);
    setTimeout(() => render(), 1);
    """
    assert J.extract_signals(text, "https://app.example/static/app.js")["sinks"] == []


def test_extract_signals_accepts_legacy_source_map_directive():
    signals = J.extract_signals("//@ sourceMappingURL=legacy.js.map", "https://app.example.com/static/app.js")

    assert signals["source_map"] == "https://app.example.com/static/legacy.js.map"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("const value = 1;\n/*# sourceMappingURL=block.js.map */", "block.js.map"),
        ("//# sourceMappingURL=first.js.map\n//# sourceMappingURL=last.js.map", "last.js.map"),
        ("//# sourceMappingURL=first.js.map\n/*# sourceMappingURL=last.js.map */", "last.js.map"),
        ("if (ready) /[//]/.test(value); //# sourceMappingURL=regex.js.map", "regex.js.map"),
        ("if (ready) /[//# sourceMappingURL=decoy.js.map]/.test(value); //# sourceMappingURL=real.js.map", "real.js.map"),
        ("if (ready) work(); else /[//]/.test(value); //# sourceMappingURL=real.js.map", "real.js.map"),
        ("if (ready) work(); else /[//# sourceMappingURL=fake.js.map]/.test(value); //# sourceMappingURL=real.js.map", "real.js.map"),
    ],
)
def test_extract_signals_uses_last_applicable_source_map_directive(body: str, expected: str):
    signals = J.extract_signals(body, "https://app.example.com/static/app.js")
    assert signals["source_map"] == f"https://app.example.com/static/{expected}"


@pytest.mark.parametrize("decoy", [
    "const text = '//# sourceMappingURL=fake.js.map';",
    "const text = `/*# sourceMappingURL=fake.js.map */`;",
    "if (ready) /[//# sourceMappingURL=fake.js.map]/.test(value);",
    "if (ready) work(); else /[//# sourceMappingURL=fake.js.map]/.test(value);",
    "if (ready) /[//]/.test(value); const text = '/*# sourceMappingURL=fake.js.map */';",
])
def test_extract_signals_ignores_source_map_directive_decoys(decoy: str):
    assert J.extract_signals(decoy, "https://app.example.com/app.js")["source_map"] == ""


def test_extract_signals_does_not_select_quoted_later_directive():
    body = "//# sourceMappingURL=real.js.map\nconst text = '//# sourceMappingURL=fake.js.map';"
    assert J.extract_signals(body, "https://app.example.com/app.js")["source_map"] == "https://app.example.com/real.js.map"


def test_extract_signals_splits_in_scope_and_external_endpoints():
    text = """
    const internal = "https://static.canva.com/app.js";
    const route = "/api/apps/install?appId=abc";
    const external = "https://slack.com/apps/A06GQJFDUP9";
    """
    signals = J.extract_signals(text, "https://www.canva.com/apps", ["canva.com"])

    assert "https://static.canva.com/app.js" in signals["in_scope_endpoints"]
    assert "https://www.canva.com/api/apps/install?appId=abc" in signals["in_scope_endpoints"]
    assert "https://slack.com/apps/A06GQJFDUP9" in signals["external_endpoints"]


def test_extract_signals_uses_target_host_url_as_scope_hint():
    text = """
    const cdn = "https://assets.canva-apps.com/app.js";
    const api = "https://api.canva.com/v1/designs";
    const third = "https://slack.com/apps/A06GQJFDUP9";
    """
    signals = J.extract_signals(
        text,
        "https://www.canva.com/apps",
        ["canva.com"],
    )

    assert "https://assets.canva-apps.com/app.js" in signals["external_endpoints"]
    assert "https://api.canva.com/v1/designs" in signals["in_scope_endpoints"]
    assert "https://slack.com/apps/A06GQJFDUP9" in signals["external_endpoints"]


def test_external_url_classification_and_policy():
    assert J.classify_external_url("https://slack.com/apps/A06GQJFDUP9") == "integration_reference"
    assert J.classify_external_url("https://docs.example.com/help/canva") == "public_reference"
    assert J.classify_external_url("https://cdn.example.com/file?token=abc") == "possible_sensitive_reference"
    assert J.external_action_policy("integration_reference") == "context-only-find-scoped-integration-flow"
    assert "open_public_page_read_only" in J.allowed_context_actions("integration_reference")
    assert "do_not_open_without_approval" in J.allowed_context_actions("possible_sensitive_reference")


def test_extract_signals_prioritizes_flow_and_route_hints():
    text = """
    mutation UpdateInvoice($invoiceId: ID!) { updateInvoice(id: $invoiceId) { id } }
    const route = { path: "/api/billing/invoices/:invoice_id/refund" };
    const payload = { tenant_id: tenantId, redirect_uri: nextUrl, featureFlag: "new_checkout" };
    imagePreview({ remoteUrl: image_url, importPath: file_path });
    """
    signals = J.extract_signals(text, "https://app.example.com/static/billing.js")

    assert "UpdateInvoice" in signals["graphql_operations"]
    assert "/api/billing/invoices/:invoice_id/refund" in signals["route_hints"]
    assert "invoice_id" in signals["interesting_keys"]
    assert "tenant_id" in signals["interesting_keys"]
    assert "redirect_uri" in signals["interesting_keys"]
    assert "payment" in signals["flow_hints"]
    assert "access_control" in signals["flow_hints"]
    assert "server_fetch" in signals["flow_hints"]


def test_extract_signals_finds_hidden_bootstrap_state_hints():
    text = """
    const csrf = document.querySelector('input[type="hidden"][name="csrf_token"]');
    const orgId = document.body.dataset.orgId;
    const boot = JSON.parse(document.getElementById('__NEXT_DATA__').textContent);
    window.__INITIAL_STATE__ = { featureFlag: 'new_editor' };
    """
    signals = J.extract_signals(text, "https://app.example.com/static/app.js")

    hints = set(signals["hidden_state_hints"])
    assert "querySelector(" in hints
    assert "dataset" in hints
    assert "document.getElementById" in hints
    assert "__NEXT_DATA__" in hints
    assert "__INITIAL_STATE__" in hints


def test_extract_signals_ignores_malformed_urlish_strings():
    signals = J.extract_signals(
        'const noisy = "https://[not-an-ipv6]/bad"; const ok = "/api/v1/me?user_id=1";',
        "https://app.example.com/static/app.js",
    )

    assert "https://app.example.com/api/v1/me?user_id=1" in signals["endpoints"]
    assert "user_id" in signals["params"]


def test_limited_source_map_fetch_uses_no_redirect_handler():
    class Response:
        headers = {"content-type": "application/json"}
        status = 200

        def __init__(self):
            self.body = io.BytesIO(b"{}")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, size: int):
            return self.body.read(size)

    class Opener:
        def open(self, _request, timeout: int):
            assert timeout == 7
            return Response()

    with patch.object(J.urllib.request, "build_opener", return_value=Opener()) as build_opener:
        assert J.http_get_limited("https://app.example.com/app.js.map", timeout=7, max_bytes=100) == (b"{}", 200, "application/json", False)

    assert isinstance(build_opener.call_args.args[0], J.NoRedirectHandler)


def test_inventory_writes_metadata_and_packets(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    provenance_file = tmp_path / "provenance-input.jsonl"
    provenance_file.write_text(json.dumps({
        "js_url": "https://app.example.com/static/app.js",
        "source": "unit-proxy",
        "page_url": "https://app.example.com/login",
        "page_context": "login/auth",
        "proxy_request_id": "req-1",
        "initiator": "script",
        "referrer": "https://app.example.com/login",
        "status": 200,
        "content_type": "application/javascript",
        "related_requests": ["req-2"],
    }) + "\n", encoding="utf-8")
    output_root = tmp_path / "out"
    library_root = tmp_path / "library"

    def fake_get(url: str, timeout: int = 20):
        return (
            b"const endpoint='/api/auth/login?next=/dashboard'; const external='https://slack.com/apps/A06GQJFDUP9'; fetch(endpoint);",
            200,
            "application/javascript",
        )

    with patch.object(J, "http_get", side_effect=fake_get):
        rc = J.main([
            "inventory", "--source-map-wayback", "off",
            "demo",
            "--input",
            str(input_file),
            "--target-host",
            "example.com",
            "--output-root",
            str(output_root),
            "--library-root",
            str(library_root),
            "--run-id",
            "unit",
            "--integration-index-root",
            str(tmp_path / "integrations"),
            "--provenance-input",
            str(provenance_file),
            "--chunk-size",
            "30",
            "--chunk-overlap",
            "5",
        ])

    assert rc == 0
    assert (output_root / "manifest.json").exists()
    metadata_text = (output_root / "metadata.jsonl").read_text(encoding="utf-8")
    metadata_rows = [json.loads(line) for line in metadata_text.splitlines()]
    assert metadata_rows[0]["url"] == "https://app.example.com/static/app.js"
    assert "https://app.example.com/api/auth/login?next=/dashboard" in metadata_text
    assert metadata_rows[0]["metadata_schema_version"] == 2
    assert metadata_rows[0]["signal_coverage"] == {
        "method": "deterministic_seed_patterns",
        "exhaustive": False,
        "interpretation": "starting_points_for_agent_review",
    }
    assert metadata_rows[0]["provenance"]["page_urls"] == ["https://app.example.com/login"]
    assert metadata_rows[0]["provenance"]["proxy_request_ids"] == ["req-1"]
    assert metadata_rows[0]["artifact_links"]["packets"]
    assert (library_root / "metadata.jsonl").exists()
    external_rows = (output_root / "external_integrations.jsonl").read_text(encoding="utf-8")
    assert "https://slack.com/apps/A06GQJFDUP9" in external_rows
    assert "open_public_page_read_only" in external_rows
    provenance_rows = (output_root / "js_provenance.jsonl").read_text(encoding="utf-8")
    assert "unit-proxy" in provenance_rows
    assert "https://app.example.com/login" in provenance_rows
    assert "req-1" in provenance_rows
    assert "application/javascript" in provenance_rows
    assert (library_root / "provenance.jsonl").exists()
    assert (library_root / "js_info.sqlite").exists()
    with sqlite3.connect(library_root / "js_info.sqlite") as db:
        count = db.execute(
            "SELECT count(*) FROM js_provenance WHERE js_url = ? AND page_context = ?",
            ("https://app.example.com/static/app.js", "login/auth"),
        ).fetchone()[0]
        file_count = db.execute(
            "SELECT count(*) FROM js_files WHERE latest_run_id = ? AND target_host = ?",
            ("unit", "example.com"),
        ).fetchone()[0]
        alias_count = db.execute(
            "SELECT count(*) FROM js_url_aliases WHERE js_url = ?",
            ("https://app.example.com/static/app.js",),
        ).fetchone()[0]
        artifact_count = db.execute(
            "SELECT count(*) FROM js_artifacts WHERE artifact_type = 'packet'",
        ).fetchone()[0]
        observation_count = db.execute("SELECT count(*) FROM js_observations").fetchone()[0]
    assert count == 1
    assert file_count == 1
    assert alias_count == 1
    assert artifact_count > 0
    assert observation_count == 0
    host_index = json.loads((tmp_path / "integrations" / "external_hosts.json").read_text(encoding="utf-8"))
    assert any(host["host"] == "slack.com" for host in host_index["hosts"])
    packets = list((output_root / "packets").glob("*.md"))
    assert packets
    packet = packets[0].read_text(encoding="utf-8")
    assert "JS Deep Review Packet" in packet
    assert "Deterministic seed coverage: non-exhaustive starting points for agent review" in packet
    assert "Zero hits do not mean the bundle or technology was fully searched" in packet
    assert "Nearby In-Scope Extracted Endpoints" in packet
    assert "Trace:" in packet
    assert "Hidden/bootstrap state hints" in packet


def test_inventory_page_includes_inline_executable_script_in_packets(tmp_path: Path):
    page = "https://app.example.com/account"
    html = b'''<html><script src="/static/app.js"></script>
    <script type="application/json">{"url":"/api/ignored"}</script>
    <script>const endpoint = "/api/account?owner_id=7";
    document.querySelector('#target').innerHTML = location.hash;</script></html>'''
    requested = []

    def fake_get(url: str, timeout: int = 20):
        requested.append(url)
        if url == page:
            return html, 200, "text/html"
        if url == "https://app.example.com/static/app.js":
            return b"console.log('external')", 200, "application/javascript"
        raise AssertionError(f"unexpected fetch: {url}")

    with patch.object(J, "http_get", side_effect=fake_get):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--page", page, "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 0

    rows = [json.loads(line) for line in (tmp_path / "out" / "metadata.jsonl").read_text().splitlines()]
    inline = [row for row in rows if "inline-script" in row["url"]]
    assert len(inline) == 1
    assert inline[0]["in_scope_endpoints"] == ["https://app.example.com/api/account?owner_id=7"]
    assert inline[0]["sink_sites"]
    assert inline[0]["artifact_links"]["packets"]
    page_row = json.loads((tmp_path / "out" / "page_context.jsonl").read_text().splitlines()[0])
    assert page_row["inline_script_count"] == 1
    assert page_row["inline_scripts_truncated"] == 0
    provenance = [json.loads(line) for line in (tmp_path / "out" / "js_provenance.jsonl").read_text().splitlines()]
    assert any(row["js_url"] == inline[0]["url"] and row["page_url"] == page for row in provenance)
    assert requested == [page, "https://app.example.com/static/app.js"]


def test_inline_parser_caps_bodies_and_counts_omissions():
    parser = J.ScriptSrcParser()
    parser.feed('<script>' + 'x' * (2 * 1024 * 1024 + 1) + '</script>')
    parser.feed('<script type="application/ld+json">{"@context":"https://example.com"}</script>')
    parser.feed('<script type="module">fetch("/api/safe")</script>')
    assert len(parser.inline_scripts) == 2
    assert len(parser.inline_scripts[0][1]) == 2 * 1024 * 1024
    assert parser.inline_truncated == 1
    assert parser.inline_scripts[1][1] == 'fetch("/api/safe")'


def test_inventory_keeps_extensionless_page_script_src(tmp_path: Path):
    page = "https://app.example.com/account"
    seen = []

    def fake_get(url: str, timeout: int = 20):
        seen.append(url)
        if url == page:
            return b'<script src="/assets/runtime"></script>', 200, "text/html"
        if url == "https://app.example.com/assets/runtime":
            return b'fetch("/api/account")', 200, "application/javascript"
        raise AssertionError(f"unexpected fetch: {url}")

    with patch.object(J, "http_get", side_effect=fake_get):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--page", page, "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 0
    assert seen == [page, "https://app.example.com/assets/runtime"]


def test_inventory_rejects_out_of_scope_page_before_fetch(tmp_path: Path):
    with patch.object(J, "http_get") as get:
        with pytest.raises(SystemExit, match="outside --target-host scope"):
            J.main([
                "inventory", "demo", "--source-map-wayback", "off", "--page", "https://other.example.net/account",
                "--target-host", "example.com", "--output-root", str(tmp_path / "out"),
                "--library-root", str(tmp_path / "library"),
            ])
    get.assert_not_called()


def test_http_get_does_not_follow_redirects():
    from email.message import Message
    from urllib.error import HTTPError

    headers = Message()
    headers["Location"] = "https://other.example.net/account"
    with patch.object(J.urllib.request, "build_opener") as build_opener:
        build_opener.return_value.open.side_effect = HTTPError(
            "https://app.example.com/account", 302, "Found", headers, None
        )
        body, status, _ = J.http_get("https://app.example.com/account")
    assert body == b""
    assert status == 302
    assert isinstance(build_opener.call_args.args[0], J.NoRedirectHandler)


def test_inventory_ignores_redirect_page_body(tmp_path: Path):
    with patch.object(J, "http_get", return_value=(b'<script>fetch("/api/private")</script>', 302, "text/html")):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--page", "https://app.example.com/account",
            "--target-host", "example.com", "--output-root", str(tmp_path / "out"),
            "--library-root", str(tmp_path / "library"),
        ]) == 1
    assert (tmp_path / "out" / "metadata.jsonl").read_text() == ""


def test_limit_bounds_inline_script_inventory(tmp_path: Path):
    html = b'<script>fetch("/api/one")</script><script>fetch("/api/two")</script>'
    with patch.object(J, "http_get", return_value=(html, 200, "text/html")):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--page", "https://app.example.com/account",
            "--target-host", "example.com", "--limit", "1",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 3
    rows = (tmp_path / "out" / "metadata.jsonl").read_text().splitlines()
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert len(rows) == 1
    assert manifest["js_urls_seen"] == 2
    assert manifest["coverage_state"]["status"] == "incomplete"
    assert manifest["coverage_state"]["pause_reason"] == "url_limit"
    assert len(manifest["coverage_state"]["pending"]) == 1


def test_inventory_accepts_extensionless_explicit_js_input(tmp_path: Path):
    source = tmp_path / "jsfiles.txt"
    source.write_text("https://app.example.com/assets/runtime\n")
    seen = []

    def fake_get(url: str, timeout: int = 20):
        seen.append(url)
        return b'fetch("/api/account")', 200, "application/javascript"

    with patch.object(J, "http_get", side_effect=fake_get):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 0
    assert seen == ["https://app.example.com/assets/runtime"]


@pytest.mark.parametrize("initiator", ["script", "parser"])
def test_inventory_accepts_browser_observed_php_script_with_js_response(tmp_path: Path, initiator: str):
    script = "https://app.example.com/assets/chunk.php?bundle=editor"
    source = tmp_path / "scripts.txt"
    source.write_text(script + "\n")
    hints = tmp_path / "observed.jsonl"
    hints.write_text(json.dumps({
        "js_url": script,
        "page_url": "https://app.example.com/editor",
        "proxy_request_id": "req-17",
        "initiator": initiator,
        "status": 200,
        "content_type": "application/javascript; charset=utf-8",
    }) + "\n")
    bundle = b"document.querySelector('#out').innerHTML = new URLSearchParams(location.search).get('q');"
    with patch.object(J, "http_get", return_value=(bundle, 200, "text/javascript; charset=utf-8")) as get:
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--provenance-input", str(hints),
            "--target-host", "example.com", "--output-root", str(tmp_path / "out"),
            "--library-root", str(tmp_path / "lib"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 0
    get.assert_called_once()
    rows = J.read_jsonl(tmp_path / "out" / "metadata.jsonl")
    assert len(rows) == 1
    assert rows[0]["url"] == script
    assert rows[0]["source_sites"] and rows[0]["sink_sites"]
    assert rows[0]["provenance"]["proxy_request_ids"] == ["req-17"]


@pytest.mark.parametrize("hint", [
    None,
    {"initiator": "xhr", "status": 200, "content_type": "application/javascript"},
    {"initiator": "script", "status": 200, "content_type": "text/html"},
    {"initiator": "script", "status": 404, "content_type": "application/javascript"},
    {"initiator": "script", "status": 200, "content_type": "application/javascript", "method": "POST"},
    {"initiator": "script", "status": 200, "content_type": "application/javascript", "proxy_request_id": ""},
])
def test_inventory_does_not_fetch_arbitrary_php_input_without_script_evidence(tmp_path: Path, hint: dict | None):
    script = "https://app.example.com/api/action.php?perform=update"
    source = tmp_path / "scripts.txt"
    source.write_text(script + "\n")
    hints = tmp_path / "observed.jsonl"
    if hint is not None:
        hints.write_text(json.dumps({
            "js_url": script, "page_url": "https://app.example.com/editor",
            "proxy_request_id": "req-17", **hint,
        }) + "\n")
    else:
        hints.write_text("")
    with patch.object(J, "http_get") as get:
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--provenance-input", str(hints),
            "--target-host", "example.com", "--output-root", str(tmp_path / "out"),
            "--library-root", str(tmp_path / "lib"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 1
    get.assert_not_called()
    assert J.read_jsonl(tmp_path / "out" / "metadata.jsonl") == []


def test_browser_observed_php_script_requires_target_host_for_input(tmp_path: Path):
    script = "https://app.example.com/assets/chunk.php"
    source = tmp_path / "scripts.txt"
    source.write_text(script + "\n")
    hints = tmp_path / "observed.jsonl"
    hints.write_text(json.dumps({
        "js_url": script, "page_url": "https://app.example.com/editor",
        "proxy_request_id": "req-17", "initiator": "script",
        "status": 200, "content_type": "application/javascript",
    }) + "\n")
    with patch.object(J, "http_get", return_value=(b"const x = 1;", 200, "application/javascript")) as get, \
         pytest.raises(SystemExit, match="needs --target-host"):
        J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--provenance-input", str(hints),
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "lib"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ])
    get.assert_not_called()
    assert J.read_jsonl(tmp_path / "out" / "metadata.jsonl") == []


@pytest.mark.parametrize("response", [
    (b"<html>Sign in</html>", 200, "text/html"),
    (b"console.log('unauthorized')", 401, "application/javascript"),
])
def test_inventory_does_not_archive_non_script_response_from_php_url(tmp_path: Path, response: tuple):
    script = "https://app.example.com/assets/chunk.php"
    source = tmp_path / "scripts.txt"
    source.write_text(script + "\n")
    hints = tmp_path / "observed.jsonl"
    hints.write_text(json.dumps({
        "js_url": script, "page_url": "https://app.example.com/editor",
        "proxy_request_id": "req-17", "initiator": "script",
        "status": 200, "content_type": "application/javascript",
    }) + "\n")
    with patch.object(J, "http_get", return_value=response) as get:
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--provenance-input", str(hints),
            "--target-host", "example.com", "--output-root", str(tmp_path / "out"),
            "--library-root", str(tmp_path / "lib"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 1
    get.assert_called_once()
    assert J.read_jsonl(tmp_path / "out" / "metadata.jsonl") == []
    assert not list((tmp_path / "lib" / "downloads").iterdir())


def test_browser_observed_php_script_reuses_validated_cached_body(tmp_path: Path):
    script = "https://app.example.com/assets/chunk.php"
    source = tmp_path / "scripts.txt"
    source.write_text(script + "\n")
    hints = tmp_path / "observed.jsonl"
    hints.write_text(json.dumps({
        "js_url": script, "page_url": "https://app.example.com/editor",
        "proxy_request_id": "req-17", "initiator": "script",
        "status": 200, "content_type": "application/javascript",
    }) + "\n")
    common = ["inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--provenance-input", str(hints),
              "--target-host", "example.com", "--library-root", str(tmp_path / "lib"),
              "--integration-index-root", str(tmp_path / "integrations")]
    with patch.object(J, "http_get", return_value=(b"document.body.innerHTML = location.hash;", 200, "text/javascript")):
        assert J.main(common + ["--output-root", str(tmp_path / "first")]) == 0
    with patch.object(J, "http_get") as get:
        assert J.main(common + ["--output-root", str(tmp_path / "second")]) == 0
    get.assert_not_called()
    rows = J.read_jsonl(tmp_path / "second" / "metadata.jsonl")
    assert len(rows) == 1 and rows[0]["url"] == script and rows[0]["sink_sites"]
    with patch.object(J, "http_get") as get:
        assert J.main(common + ["--output-root", str(tmp_path / "third")]) == 0
    get.assert_not_called()
    third_rows = J.read_jsonl(tmp_path / "third" / "metadata.jsonl")
    assert len(third_rows) == 1 and third_rows[0]["url"] == script and third_rows[0]["sink_sites"]
    assert third_rows[0]["status"] == 200
    assert third_rows[0]["content_type"] == "text/javascript"


def test_browser_observed_php_script_does_not_reuse_cached_html(tmp_path: Path):
    page = "https://app.example.com/editor"
    script = "https://app.example.com/assets/chunk.php"
    source = tmp_path / "scripts.txt"
    source.write_text(script + "\n")
    hints = tmp_path / "observed.jsonl"
    hints.write_text(json.dumps({
        "js_url": script, "page_url": page, "proxy_request_id": "req-17",
        "initiator": "script", "status": 200, "content_type": "application/javascript",
    }) + "\n")
    def fake_get(url: str, timeout: int = 20):
        if url == page:
            return b'<script src="/assets/chunk.php"></script>', 200, "text/html"
        assert url == script
        return b"<html>Sign in</html>", 200, "text/html"
    common = ["inventory", "demo", "--source-map-wayback", "off", "--target-host", "example.com",
              "--library-root", str(tmp_path / "lib"),
              "--integration-index-root", str(tmp_path / "integrations")]
    with patch.object(J, "http_get", side_effect=fake_get):
        assert J.main(common + ["--page", page, "--output-root", str(tmp_path / "page")]) == 0
    with patch.object(J, "http_get") as get:
        assert J.main(common + ["--input", str(source), "--provenance-input", str(hints),
                         "--output-root", str(tmp_path / "observed")]) == 1
    get.assert_not_called()
    assert J.read_jsonl(tmp_path / "observed" / "metadata.jsonl") == []
    assert json.loads((tmp_path / "observed" / "manifest.json").read_text())["downloads_reused"] == 0


def test_inline_provenance_hint_retains_synthetic_script_identity(tmp_path: Path):
    hint_path = tmp_path / "provenance.jsonl"
    identity = "https://app.example.com/account#inline-script-1"
    hint_path.write_text(json.dumps({"js_url": identity, "proxy_request_id": "req-1"}) + "\n")
    assert J.load_provenance_hints(hint_path)[identity][0]["proxy_request_id"] == "req-1"


def test_inventory_reuses_ledger_download_and_chunk_set(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    library_root = tmp_path / "library"
    calls = {"count": 0}

    def fake_get(url: str, timeout: int = 20):
        calls["count"] += 1
        return (
            b"const endpoint='/api/auth/login?next=/dashboard'; fetch(endpoint);",
            200,
            "application/javascript",
        )

    args = [
        "inventory", "--source-map-wayback", "off",
        "demo",
        "--input",
        str(input_file),
        "--target-host",
        "example.com",
        "--library-root",
        str(library_root),
        "--chunk-size",
        "30",
        "--chunk-overlap",
        "5",
    ]
    with patch.object(J, "http_get", side_effect=fake_get):
        assert J.main(args + ["--output-root", str(tmp_path / "run1"), "--run-id", "unit1"]) == 0
        assert J.main(args + ["--output-root", str(tmp_path / "run2"), "--run-id", "unit2"]) == 0

    assert calls["count"] == 1
    ledger = J.load_ledger(library_root / "ledger.json")
    sha = J.ledger_lookup_url(ledger, "https://app.example.com/static/app.js")
    assert sha
    assert (library_root / "downloads" / f"{sha}.js").exists()
    metadata = (tmp_path / "run2" / "metadata.jsonl").read_text(encoding="utf-8")
    assert '"reused_download": true' in metadata
    assert '"reused_chunks": true' in metadata


def test_inventory_unpacks_in_scope_source_map_into_module_packets(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    source_map = {
        "version": 3,
        "sources": ["src/auth.ts", "src/no-content.ts"],
        "sourcesContent": ["export const login = () => fetch('/api/login');", None],
    }

    def fake_get(url: str, timeout: int = 20):
        return (b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")

    def fake_limited(url: str, *, timeout: int, max_bytes: int):
        assert url == "https://app.example.com/static/app.js.map"
        return json.dumps(source_map).encode(), 200, "application/json", False

    with patch.object(J, "http_get", side_effect=fake_get), patch.object(J, "http_get_limited", side_effect=fake_limited):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--run-id", "source-map-unit", "--chunk-size", "30", "--chunk-overlap", "5",
        ]) == 0

    metadata = [json.loads(line) for line in (tmp_path / "out" / "metadata.jsonl").read_text().splitlines()]
    assert metadata[0]["source_map_status"] == "downloaded"
    assert metadata[0]["source_map_module_count"] == 2
    assert metadata[0]["source_map_modules_with_content"] == 1
    assert metadata[0]["source_map_packet_count"] > 0
    module_rows = [json.loads(line) for line in (tmp_path / "out" / "source_map_modules.jsonl").read_text().splitlines()]
    assert [row["source_label"] for row in module_rows] == ["src/auth.ts", "src/no-content.ts"]
    assert module_rows[0]["packet_paths"]
    assert not module_rows[1]["packet_paths"]
    packet = Path(module_rows[0]["packet_paths"][0]).read_text(encoding="utf-8")
    assert "Source-Map Module Review Packet" in packet
    assert "src/auth.ts" in packet
    with sqlite3.connect(tmp_path / "library" / "js_info.sqlite") as db:
        source_map_artifacts = db.execute("SELECT count(*) FROM js_artifacts WHERE artifact_type = 'source_map'").fetchone()[0]
    assert source_map_artifacts == 1


def test_identical_bundle_bodies_with_distinct_maps_keep_distinct_packets(tmp_path: Path):
    urls = ["https://app.example.com/one/app.js", "https://app.example.com/two/app.js"]
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("\n".join(urls) + "\n", encoding="utf-8")
    bundle = b"//# sourceMappingURL=app.js.map\n"
    map_bodies = {
        "https://app.example.com/one/app.js.map": json.dumps({
            "version": 3, "sources": ["src/one.ts"], "sourcesContent": ["export const one = 1;"]
        }).encode(),
        "https://app.example.com/two/app.js.map": json.dumps({
            "version": 3, "sources": ["src/two.ts"], "sourcesContent": ["export const two = 2;"]
        }).encode(),
    }

    def fake_limited(url: str, *, timeout: int, max_bytes: int):
        return map_bodies[url], 200, "application/json", False

    with patch.object(J, "http_get", return_value=(bundle, 200, "application/javascript")), patch.object(
        J, "http_get_limited", side_effect=fake_limited
    ):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--run-id", "same-bundle-distinct-maps",
        ]) == 0

    modules = [json.loads(line) for line in (tmp_path / "out" / "source_map_modules.jsonl").read_text().splitlines()]
    assert len(modules) == 2
    assert {row["bundle_url"]: row["source_label"] for row in modules} == {
        urls[0]: "src/one.ts", urls[1]: "src/two.ts"
    }
    packet_paths = [Path(row["packet_paths"][0]) for row in modules]
    assert packet_paths[0] != packet_paths[1], "distinct maps must not claim the same packet path"
    for row, packet_path in zip(modules, packet_paths):
        packet = packet_path.read_text(encoding="utf-8")
        assert row["bundle_url"] in packet
        assert row["source_label"] in packet


def test_inventory_does_not_store_or_count_source_map_error_body(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    body = b"<Error><Code>AccessDenied</Code></Error>"
    common = ["inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com",
              "--library-root", str(tmp_path / "library")]
    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(
        J, "http_get_limited", return_value=(body, 403, "application/xml", False)
    ):
        assert J.main(common + ["--output-root", str(tmp_path / "run1"), "--run-id", "map-error-1"]) == 3
        assert J.main(common + ["--output-root", str(tmp_path / "run2"), "--run-id", "map-error-2"]) == 3
    for name in ("run1", "run2"):
        metadata = [json.loads(line) for line in (tmp_path / name / "metadata.jsonl").read_text().splitlines()]
        manifest = json.loads((tmp_path / name / "manifest.json").read_text())
        assert metadata[0]["source_map_status"] == "fetch_failed"
        assert manifest["source_maps_downloaded"] == 0
        assert manifest["source_maps_reused"] == 0
    assert list((tmp_path / "library" / "sourcemaps").glob("*.map")) == []
    assert json.loads((tmp_path / "library" / "ledger.json").read_text()).get("source_maps", {}) == {}


def test_inventory_rejects_successful_non_map_body(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(
        J, "http_get_limited", return_value=(b"{\"message\":\"AccessDenied\"}", 200, "application/json", False)
    ):
        assert J.main(["inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com",
                       "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
                       "--run-id", "invalid-map"]) == 3
    metadata = [json.loads(line) for line in (tmp_path / "out" / "metadata.jsonl").read_text().splitlines()]
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert metadata[0]["source_map_status"] == "invalid"
    assert manifest["source_maps_downloaded"] == 0
    assert list((tmp_path / "library" / "sourcemaps").glob("*.map")) == []



def test_inventory_accepts_empty_source_map_and_reuses_it(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    map_body = json.dumps({"version": 3, "sources": []}).encode()
    common = ["inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com",
              "--library-root", str(tmp_path / "library")]
    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(
        J, "http_get_limited", return_value=(map_body, 200, "application/json", False)
    ) as limited:
        assert J.main(common + ["--output-root", str(tmp_path / "run1"), "--run-id", "empty-map-1"]) == 0
        assert J.main(common + ["--output-root", str(tmp_path / "run2"), "--run-id", "empty-map-2"]) == 0
    assert limited.call_count == 1
    for name, expected_status, downloaded, reused in (("run1", "downloaded", 1, 0), ("run2", "cached", 0, 1)):
        metadata = [json.loads(line) for line in (tmp_path / name / "metadata.jsonl").read_text().splitlines()]
        manifest = json.loads((tmp_path / name / "manifest.json").read_text())
        assert metadata[0]["source_map_status"] == expected_status
        assert metadata[0]["source_map_module_count"] == 0
        assert manifest["source_maps_downloaded"] == downloaded
        assert manifest["source_maps_reused"] == reused


def test_inventory_records_too_large_source_map_without_reading_it(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")

    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(
        J, "http_get_limited", return_value=(b"", 200, "application/json", True)
    ):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--run-id", "source-map-limit-unit",
        ]) == 3

    metadata = [json.loads(line) for line in (tmp_path / "out" / "metadata.jsonl").read_text().splitlines()]
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert metadata[0]["source_map_status"] == "too_large"
    assert manifest["source_maps_too_large"] == 1


def test_inventory_records_source_map_packet_budget_truncation(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    source_map = {"version": 3, "sources": ["src/large.ts"], "sourcesContent": ["x" * 100]}
    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(J, "http_get_limited", return_value=(json.dumps(source_map).encode(), 200, "application/json", False)):
        assert J.main(["inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com", "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"), "--source-map-max-expanded-bytes", "10"]) == 3

    modules = [json.loads(line) for line in (tmp_path / "out" / "source_map_modules.jsonl").read_text().splitlines()]
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert modules[0]["packet_status"] == "truncated_by_budget"
    assert manifest["source_map_packet_budgets"][0]["truncated_modules"] == 1


def test_inventory_reuses_cached_source_map(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    source_map_calls = {"count": 0}

    def fake_limited(url: str, *, timeout: int, max_bytes: int):
        source_map_calls["count"] += 1
        return json.dumps({"version": 3, "sources": ["src/app.ts"], "sourcesContent": ["export const app = 1;"]}).encode(), 200, "application/json", False

    common = ["inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com", "--library-root", str(tmp_path / "library")]
    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(J, "http_get_limited", side_effect=fake_limited):
        assert J.main(common + ["--output-root", str(tmp_path / "run1"), "--run-id", "source-map-cache-1"]) == 0
        assert J.main(common + ["--output-root", str(tmp_path / "run2"), "--run-id", "source-map-cache-2"]) == 0

    assert source_map_calls["count"] == 1
    metadata = [json.loads(line) for line in (tmp_path / "run2" / "metadata.jsonl").read_text().splitlines()]
    manifest = json.loads((tmp_path / "run2" / "manifest.json").read_text())
    assert metadata[0]["source_map_status"] == "cached"
    assert manifest["source_maps_reused"] == 1


def test_inventory_rejects_cached_source_map_after_byte_cap_is_lowered(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    map_body = json.dumps({
        "version": 3, "sources": ["src/app.ts"], "sourcesContent": ["export const app = 1;"]
    }).encode()
    common = ["inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com",
              "--library-root", str(tmp_path / "library")]
    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(
        J, "http_get_limited", return_value=(map_body, 200, "application/json", False)
    ) as limited:
        assert J.main(common + ["--output-root", str(tmp_path / "first"), "--run-id", "seed-map"]) == 0
        assert J.main(common + ["--output-root", str(tmp_path / "second"), "--run-id", "lower-cap",
                                "--source-map-max-bytes", "10"]) == 3
    assert limited.call_count == 1, "cached over-limit map must not be fetched again"
    metadata = [json.loads(line) for line in (tmp_path / "second" / "metadata.jsonl").read_text().splitlines()]
    manifest = json.loads((tmp_path / "second" / "manifest.json").read_text())
    assert metadata[0]["source_map_status"] == "too_large"
    assert metadata[0]["source_map_packet_count"] == 0
    assert manifest["source_maps_too_large"] == 1
    assert manifest["source_maps_reused"] == 0
    assert not (tmp_path / "second" / "source_map_packets").exists()


def test_inventory_refetches_legacy_cached_error_body(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    map_url = "https://app.example.com/static/app.js.map"
    valid_map = json.dumps({"version": 3, "sources": ["src/app.ts"]}).encode()
    common = ["inventory", "demo", "--source-map-wayback", "off", "--input", str(input_file), "--target-host", "example.com",
              "--library-root", str(tmp_path / "library")]
    with patch.object(J, "http_get", return_value=(b"//# sourceMappingURL=app.js.map\n", 200, "application/javascript")), patch.object(
        J, "http_get_limited", return_value=(valid_map, 200, "application/json", False)
    ) as limited:
        assert J.main(common + ["--output-root", str(tmp_path / "run1"), "--run-id", "cache-seed"]) == 0
        error_body = b"<Error>AccessDenied</Error>"
        error_sha = hashlib.sha256(error_body).hexdigest()
        (tmp_path / "library" / "sourcemaps" / f"{error_sha}.map").write_bytes(error_body)
        ledger_path = tmp_path / "library" / "ledger.json"
        ledger = json.loads(ledger_path.read_text())
        ledger["source_maps"][map_url]["sha256"] = error_sha
        ledger["source_maps"][map_url]["status"] = 403
        ledger_path.write_text(json.dumps(ledger))
        assert J.main(common + ["--output-root", str(tmp_path / "run2"), "--run-id", "cache-refetch"]) == 0
    assert limited.call_count == 2
    metadata = [json.loads(line) for line in (tmp_path / "run2" / "metadata.jsonl").read_text().splitlines()]
    manifest = json.loads((tmp_path / "run2" / "manifest.json").read_text())
    assert metadata[0]["source_map_status"] == "downloaded"
    assert metadata[0]["source_map_module_count"] == 1
    assert manifest["source_maps_reused"] == 0
    assert manifest["source_maps_downloaded"] == 1


def test_inventory_can_skip_cached_url_processing(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    library_root = tmp_path / "library"
    calls = {"count": 0}

    def fake_get(url: str, timeout: int = 20):
        calls["count"] += 1
        return (
            b"const endpoint='/api/auth/login?next=/dashboard'; fetch(endpoint);",
            200,
            "application/javascript",
        )

    args = [
        "inventory", "--source-map-wayback", "off",
        "demo",
        "--input",
        str(input_file),
        "--target-host",
        "example.com",
        "--library-root",
        str(library_root),
        "--chunk-size",
        "30",
        "--chunk-overlap",
        "5",
    ]
    with patch.object(J, "http_get", side_effect=fake_get):
        assert J.main(args + ["--output-root", str(tmp_path / "run1"), "--run-id", "unit1"]) == 0
        assert J.main(args + [
            "--output-root",
            str(tmp_path / "run2"),
            "--run-id",
            "unit2",
            "--skip-cached-processing",
        ]) == 0

    assert calls["count"] == 1
    manifest = json.loads((tmp_path / "run2" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["js_urls_seen"] == 1
    assert manifest["cached_urls_skipped"] == 1
    assert manifest["js_downloaded"] == 0
    assert manifest["packets"] == 0
    assert (tmp_path / "run2" / "metadata.jsonl").read_text(encoding="utf-8") == ""
    assert not list((tmp_path / "run2" / "packets").glob("*.md"))


def test_inventory_uses_configured_program_roots(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://static.example.com/static/app.js\n", encoding="utf-8")
    config_path = tmp_path / "js_analyzer.json"
    configured_program_root = tmp_path / "bounty" / "canva"
    config_path.write_text(json.dumps({
        "programs": {
            "canva": {
                "program_root": str(configured_program_root)
            }
        }
    }) + "\n", encoding="utf-8")

    def fake_get(url: str, timeout: int = 20):
        return (b"fetch('/api/config?design_id=1')", 200, "application/javascript")

    with patch.object(J, "http_get", side_effect=fake_get):
        assert J.main([
            "inventory", "--source-map-wayback", "off",
            "canva",
            "--input",
            str(input_file),
            "--target-host",
            "example.com",
            "--config",
            str(config_path),
            "--run-id",
            "configured-unit",
        ]) == 0

    js_root = configured_program_root / "web" / "recon" / "js"
    run_root = js_root / "configured-unit"
    library_root = js_root / "_library"
    manifest = json.loads((run_root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["root"] == str(run_root)
    assert manifest["config"]["program_root"] == str(configured_program_root)
    assert manifest["outputs"]["library"] == str(library_root)
    assert (library_root / "ledger.json").exists()


def test_inventory_target_host_accepts_url_and_keeps_external_artifacts(tmp_path: Path):
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text("https://static.example.com/static/app.js\n", encoding="utf-8")
    output_root = tmp_path / "out"
    library_root = tmp_path / "library"
    calls = {"count": 0}

    def fake_get(url: str, timeout: int = 20):
        calls["count"] += 1
        return (b"fetch('https://api.example.com/v1/me')", 200, "application/javascript")

    with patch.object(J, "http_get", side_effect=fake_get):
        rc = J.main([
            "inventory", "--source-map-wayback", "off",
            "demo",
            "--input",
            str(input_file),
            "--target-host",
            "https://example.com/dashboard",
            "--output-root",
            str(output_root),
            "--library-root",
            str(library_root),
            "--run-id",
            "scope-unit",
        ])

    assert rc == 0
    assert calls["count"] == 1
    metadata = [json.loads(line) for line in (output_root / "metadata.jsonl").read_text(encoding="utf-8").splitlines()]
    assert metadata[0]["url"] == "https://static.example.com/static/app.js"
    assert metadata[0]["target_host"] == "example.com"
    assert "https://api.example.com/v1/me" in metadata[0]["in_scope_endpoints"]


def test_observe_appends_observations_jsonl_and_sqlite_rows(tmp_path: Path):
    library_root = tmp_path / "library"
    observations_input = tmp_path / "observations.jsonl"
    observations_input.write_text(json.dumps({
        "sha256": "abc123",
        "js_url": "https://static.example.com/app.js",
        "packet_path": "/tmp/packet.md",
        "lens": "access-control",
        "run_id": "worker-run",
        "agent_id": "agent-1",
        "title": "Potential owner id request field",
        "summary": "Worker saw owner_id flow into a request body but did not prove controllability.",
        "confidence": "medium",
        "evidence": ["owner_id", "fetch('/api/projects')"],
        "next_action": "Compare owned-account request contract.",
    }) + "\n", encoding="utf-8")

    rc = J.main([
        "observe",
        "demo",
        "--input",
        str(observations_input),
        "--library-root",
        str(library_root),
    ])

    assert rc == 0
    assert (library_root / "observations.jsonl").exists()
    with sqlite3.connect(library_root / "js_info.sqlite") as db:
        row = db.execute(
            "SELECT lens, run_id, title, evidence_json FROM js_observations WHERE sha256 = ?",
            ("abc123",),
        ).fetchone()
    assert row[0] == "access-control"
    assert row[1] == "worker-run"
    assert row[2] == "Potential owner id request field"
    assert "owner_id" in row[3]


def test_iter_jsonl_streams_without_reading_whole_file(tmp_path: Path):
    """The library metadata file can reach gigabytes; a whole-file read gets OOM-killed."""
    path = tmp_path / "rows.jsonl"
    path.write_text(
        json.dumps({"sha256": "a"}) + "\n"
        + "\n"
        + "{not json}\n"
        + json.dumps({"sha256": "b"}) + "\n",
        encoding="utf-8",
    )

    def explode(*args, **kwargs):
        raise AssertionError("iter_jsonl must not load the whole file into memory")

    with patch.object(Path, "read_text", explode):
        rows = list(J.iter_jsonl(path))

    assert [row["sha256"] for row in rows] == ["a", "b"]
    assert list(J.iter_jsonl(tmp_path / "missing.jsonl")) == []


def test_write_metadata_db_accepts_single_pass_iterator(tmp_path: Path):
    """metadata_rows is a generator over the library file, so it may only be traversed once."""
    db_path = tmp_path / "js_info.sqlite"
    rows = [{
        "sha256": "abc123",
        "url": "https://app.example.com/static/app.js",
        "artifact_path": str(tmp_path / "abc123.js"),
        "byte_count": 12,
        "content_type": "application/javascript",
        "generated_at": "2026-01-01T00:00:00Z",
        "run_id": "unit",
        "target_host": "example.com",
        "chunk_count": 1,
        "status": 200,
        "chunk_paths": [str(tmp_path / "chunk-001.js")],
    }]

    J.write_metadata_db(db_path, iter(rows), [])

    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT count(*) FROM js_files").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM js_url_aliases").fetchone()[0] == 1
        assert db.execute(
            "SELECT count(*) FROM js_artifacts WHERE artifact_type = 'chunk'"
        ).fetchone()[0] == 1


def test_inventory_collects_mjs_and_cjs_modules(tmp_path: Path):
    """ES/CommonJS modules are real app code; a bare '.js' suffix test drops them silently."""
    input_file = tmp_path / "jsfiles.txt"
    input_file.write_text(
        "https://app.example.com/navigation.mjs\n"
        "https://app.example.com/legacy.cjs\n"
        "https://app.example.com/styles.css\n",
        encoding="utf-8",
    )
    output_root = tmp_path / "out"
    library_root = tmp_path / "library"

    def fake_get(url: str, timeout: int = 20):
        return (b"export const ping = () => fetch('/api/ping');", 200, "text/javascript")

    with patch.object(J, "http_get", side_effect=fake_get):
        rc = J.main([
            "inventory", "demo", "--source-map-wayback", "off",
            "--input", str(input_file),
            "--target-host", "example.com",
            "--output-root", str(output_root),
            "--library-root", str(library_root),
            "--run-id", "unit-mjs",
            "--integration-index-root", str(tmp_path / "integrations"),
        ])

    assert rc == 0
    urls = {json.loads(line)["url"] for line in
            (output_root / "metadata.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()}
    assert "https://app.example.com/navigation.mjs" in urls
    assert "https://app.example.com/legacy.cjs" in urls
    assert "https://app.example.com/styles.css" not in urls

def test_param_name_boundary_rejects_delimiter_qualified_duplicate():
    """PARAM_NAME_RE anchors at a token boundary: the bare key is kept, the
    `:`-delimited `this.`-qualified duplicate is not."""
    snippet = 'switch(k){case"validation":this.validation=o[k];break;}'
    keys = J.extract_signals(snippet, "https://app.example/app.js")["interesting_keys"]
    assert "validation" in keys
    assert "this.validation" not in keys


def test_param_name_does_not_backtrack_on_inline_base64_source_map():
    """Regression: the greedy prefix class also matches base64, so an unanchored
    start backtracked quadratically inside an inline data: source map. Pre-fix this
    took ~13s at 8KB and ~85min at the 157KB runs seen in real bundles."""
    import time

    blob = "QUFBQmlk" * (8000 // 8)
    snippet = "var a=1;\n//# sourceMappingURL=data:application/json;charset=utf-8;base64," + blob + "\n"
    start = time.monotonic()
    J.extract_signals(snippet, "https://app.example/app.js")
    assert time.monotonic() - start < 5.0


def test_large_bundle_comment_scan_uses_full_input_and_ignores_decoy():
    body = 'const decoy="//# sourceMappingURL=fake.map";\n' + '/*' + 'x' * (8 * 1024 * 1024) + '*/\n//# sourceMappingURL=real.map\n'
    assert J.last_source_map_directive(body) == 'real.map'


def test_inventory_resume_after_url_limit_keeps_intended_boundary(tmp_path: Path):
    urls = [f'https://app.example.com/{i}.js' for i in range(2)]
    source = tmp_path / 'urls.txt'
    source.write_text('\n'.join(urls) + '\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'stable', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations')]
    with patch.object(J, 'http_get', return_value=(b'const ok = 1;', 200, 'application/javascript')) as fetch:
        assert J.main(base + ['--limit', '1']) == 3
        first = json.loads((tmp_path / 'out' / 'manifest.json').read_text())
        assert first['coverage_state']['pending'] == [urls[1]]
        assert J.main(base + ['--resume']) == 0
        assert fetch.call_count == 2
    final = json.loads((tmp_path / 'out' / 'manifest.json').read_text())
    assert final['coverage_state']['status'] == 'complete'
    assert len(J.read_jsonl(tmp_path / 'out' / 'metadata.jsonl')) == 2
    assert len(J.read_jsonl(tmp_path / 'lib' / 'metadata.jsonl')) == 2
    assert (tmp_path / 'out' / 'pending_urls.txt').read_text() == ''


def test_inventory_disk_floor_pause_then_resume(tmp_path: Path):
    source = tmp_path / 'urls.txt'
    source.write_text('https://app.example.com/a.js\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'stable', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations')]
    with patch.object(J, 'http_get', return_value=(b'const ok = 1;', 200, 'application/javascript')) as fetch:
        assert J.main(base + ['--disk-free-floor-gib', '999999']) == 2
        assert not (tmp_path / 'out' / 'manifest.json').exists()
        assert not (tmp_path / 'out' / 'checkpoint.json').exists()
        fetch.assert_not_called()
        assert J.main(base) == 0
    assert json.loads((tmp_path / 'out' / 'manifest.json').read_text())['coverage_state']['status'] == 'complete'


def test_inventory_failed_fetch_remains_partial_and_retryable(tmp_path: Path):
    source = tmp_path / 'urls.txt'
    source.write_text('https://app.example.com/a.js\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'stable', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations')]
    with patch.object(J, 'http_get', side_effect=[(b'', None, ''), (b'const ok = 1;', 200, 'application/javascript')]) as fetch:
        assert J.main(base) == 1
        state = json.loads((tmp_path / 'out' / 'manifest.json').read_text())['coverage_state']
        assert state['status'] == 'incomplete' and len(state['retryable_failed']) == 1
        assert J.main(base + ['--resume']) == 0
        assert fetch.call_count == 2
    assert json.loads((tmp_path / 'out' / 'manifest.json').read_text())['coverage_state']['status'] == 'complete'


def test_inventory_limit_bounds_failed_attempts(tmp_path: Path):
    urls = [f'https://app.example.com/{i}.js' for i in range(3)]
    source = tmp_path / 'urls.txt'
    source.write_text('\n'.join(urls) + '\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'stable', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations')]
    with patch.object(J, 'http_get', return_value=(b'', None, '')) as fetch:
        assert J.main(base + ['--limit', '1']) == 1
        assert fetch.call_count == 1
    state = json.loads((tmp_path / 'out' / 'manifest.json').read_text())['coverage_state']
    assert state['status'] == 'incomplete' and state['pause_reason'] == 'url_limit'
    assert state['pending'] == urls and state['retryable_failed'][urls[0]] == 'bundle_unavailable'


def test_checkpoint_after_artifact_before_commit_retries_url(tmp_path: Path):
    source = tmp_path / 'urls.txt'
    source.write_text('https://app.example.com/a.js\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'stable', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations')]
    real = J.write_text_atomic
    def interrupt(path, text):
        if path.name == 'checkpoint.json' and '"succeeded": ["https://app.example.com/a.js"]' in text:
            raise RuntimeError('interrupted before checkpoint commit')
        return real(path, text)
    with patch.object(J, 'http_get', return_value=(b'const ok = 1;', 200, 'application/javascript')) as fetch:
        with patch.object(J, 'write_text_atomic', side_effect=interrupt), pytest.raises(RuntimeError):
            J.main(base)
        assert J.main(base + ['--resume']) == 0
        assert fetch.call_count == 1  # replay uses the saved content-addressed download
    assert json.loads((tmp_path / 'out' / 'manifest.json').read_text())['coverage_state']['status'] == 'complete'


def test_comment_scan_isolated_even_below_threshold_and_waits_for_completion():
    body = 'const x="//# sourceMappingURL=decoy.map";\n//# sourceMappingURL=real.map'
    with patch.object(J, 'SOURCE_MAP_ISOLATE_BYTES', 10**9):
        assert J.last_source_map_directive(body) == 'real.map'


def test_failed_resume_does_not_reappend_library_rows(tmp_path: Path):
    url = 'https://app.example.com/a.js'
    source = tmp_path / 'urls.txt'
    source.write_text(url + '\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'stable', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations')]
    with (patch.object(J, 'http_get', return_value=(b'//# sourceMappingURL=bad.map', 200, 'application/javascript')),
          patch.object(J, 'http_get_limited', return_value=(b'', 404, '', False))):
        assert J.main(base) == 3
        time.sleep(1.1)  # provenance times are whole seconds; a retry must reuse the first one
        assert J.main(base + ['--resume']) == 3
    # The bundle itself is in the library once, though its source map keeps failing.
    assert [row['url'] for row in J.read_jsonl(tmp_path / 'lib' / 'metadata.jsonl')] == [url]
    assert len(J.read_jsonl(tmp_path / 'lib' / 'provenance.jsonl')) == 1


def test_resume_reconciles_torn_multirow_provenance_and_sqlite(tmp_path: Path):
    url = 'https://app.example.com/a.js'
    source = tmp_path / 'urls.txt'
    source.write_text(url + '\n')
    hints = tmp_path / 'hints.jsonl'
    hints.write_text(''.join(json.dumps({'url': url, 'page_url': f'https://app.example.com/page-{i}',
                                        'proxy_request_id': f'req-{i}', 'timestamp': '2026-01-01T00:00:00Z'}) + '\n'
                             for i in range(2)))
    base = ['inventory', 'demo', '--input', str(source), '--provenance-input', str(hints),
            '--target-host', 'example.com', '--run-id', 'torn', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations')]
    real_append = J.append_jsonl
    def interrupt(path, rows):
        if path.name == 'provenance.jsonl':
            def partial():
                yield next(iter(rows))
                raise RuntimeError('interrupted shared append')
            return real_append(path, partial())
        return real_append(path, rows)
    with patch.object(J, 'http_get', return_value=(b'const ok=1;', 200, 'application/javascript')):
        with patch.object(J, 'append_jsonl', side_effect=interrupt), pytest.raises(RuntimeError):
            J.main(base)
        assert len(J.read_jsonl(tmp_path / 'lib' / 'provenance.jsonl')) == 1
        assert J.main(base + ['--resume']) == 0
        assert J.main(base + ['--resume']) == 0
    assert len(J.read_jsonl(tmp_path / 'out' / 'js_provenance.jsonl')) == 2
    assert len(J.read_jsonl(tmp_path / 'lib' / 'provenance.jsonl')) == 2
    with sqlite3.connect(tmp_path / 'lib' / 'js_info.sqlite') as db:
        assert db.execute('SELECT count(*) FROM js_provenance WHERE run_id = ?', ('torn',)).fetchone()[0] == 2


def test_resume_rebuilds_sqlite_when_shared_provenance_was_fully_appended(tmp_path: Path):
    url = 'https://app.example.com/a.js'
    source = tmp_path / 'urls.txt'
    source.write_text(url + '\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'sqlite-torn', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations')]
    with patch.object(J, 'http_get', return_value=(b'const ok=1;', 200, 'application/javascript')):
        with patch.object(J, 'write_provenance_table', side_effect=RuntimeError('interrupted index')), pytest.raises(RuntimeError):
            J.main(base)
        assert len(J.read_jsonl(tmp_path / 'lib' / 'provenance.jsonl')) == 1
        assert J.main(base + ['--resume']) == 0
    with sqlite3.connect(tmp_path / 'lib' / 'js_info.sqlite') as db:
        assert db.execute('SELECT count(*) FROM js_provenance').fetchone()[0] == 1


def test_disk_floor_mid_finalization_never_publishes_complete(tmp_path: Path):
    url = 'https://app.example.com/a.js'
    source = tmp_path / 'urls.txt'
    source.write_text(url + '\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'pressure', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations'),
            '--disk-free-floor-gib', str(90 / 1024 ** 3)]
    real_usage = J.shutil.disk_usage
    pressure = {'on': False}
    def usage(path):
        if pressure['on']:
            return Namespace(free=91)
        return real_usage(path)
    real_write = J.write_jsonl
    def write(path, rows):
        result = real_write(path, rows)
        if path.name == 'metadata.jsonl' and path.parent == tmp_path / 'out':
            pressure['on'] = True
        return result
    with (patch.object(J, 'http_get', return_value=(b'const ok=1;', 200, 'application/javascript')),
          patch.object(J.shutil, 'disk_usage', side_effect=usage),
          patch.object(J, 'write_jsonl', side_effect=write)):
        assert J.main(base) != 0
    manifest = tmp_path / 'out' / 'manifest.json'
    assert not manifest.exists() or json.loads(manifest.read_text())['coverage_state']['status'] != 'complete'
    pressure['on'] = False
    with patch.object(J, 'http_get', return_value=(b'const ok=1;', 200, 'application/javascript')):
        assert J.main(base + ['--resume']) == 0
    assert json.loads(manifest.read_text())['coverage_state']['status'] == 'complete'


def test_write_floor_checks_actual_output_size(tmp_path: Path):
    destination = tmp_path / 'artifact.js'
    with patch.object(J.shutil, 'disk_usage', return_value=Namespace(free=100)):
        with pytest.raises(J.DiskFloorPause):
            J.write_bytes_checked(destination, b'x' * 11, floor=90)
    assert not destination.exists()


def test_unchanged_module_budget_pauses_with_action(tmp_path: Path):
    url = 'https://app.example.com/a.js'
    source = tmp_path / 'urls.txt'
    source.write_text(url + '\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'stable', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations'),
            '--source-map-module-limit', '0']
    map_body = json.dumps({'version': 3, 'sources': ['one.js'], 'sourcesContent': ['const x=1;']}).encode()
    with (patch.object(J, 'http_get', return_value=(b'//# sourceMappingURL=a.js.map', 200, 'application/javascript')),
          patch.object(J, 'http_get_limited', return_value=(map_body, 200, 'application/json', False))):
        assert J.main(base) == 3
        assert J.main(base + ['--resume']) == 3
    state = json.loads((tmp_path / 'out' / 'manifest.json').read_text())['coverage_state']
    assert state['status'] == 'incomplete' and state['pause_reason'] == 'module_budget'
    assert '--source-map-module-limit' in state['action']


def test_bundle_stream_read_pauses_without_materializing_oversized_body():
    class Response:
        status = 200
        headers = {'content-type': 'application/javascript'}
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, amount):
            assert amount <= 64 * 1024
            return b'x' * amount
    with patch.object(J.urllib.request, 'build_opener') as opener:
        opener.return_value.open.return_value = Response()
        token = J.BUNDLE_MEMORY_LIMIT.set(256)
        try:
            result = J.http_get('https://app.example.com/a.js')
        finally:
            J.BUNDLE_MEMORY_LIMIT.reset(token)
    assert result.reason == 'bundle_memory' and result[0] == b''


def test_disk_floor_during_bundle_write_pauses_with_pending_url(tmp_path: Path):
    source = tmp_path / 'urls.txt'
    source.write_text('https://app.example.com/a.js\n')
    base = ['inventory', 'demo', '--input', str(source), '--target-host', 'example.com',
            '--run-id', 'stable', '--output-root', str(tmp_path / 'out'),
            '--library-root', str(tmp_path / 'lib'), '--integration-index-root', str(tmp_path / 'integrations')]
    real_check = J.check_output_space
    def block_bundle(path, size, **kwargs):
        if path.suffix == '.js':
            raise J.DiskFloorPause('pressure')
        return real_check(path, size, **kwargs)
    with (patch.object(J, 'http_get', return_value=(b'const ok=1;', 200, 'application/javascript')),
          patch.object(J, 'check_output_space', side_effect=block_bundle)):
        assert J.main(base) == 1
    state = json.loads((tmp_path / 'out' / 'manifest.json').read_text())['coverage_state']
    assert state['pause_reason'] == 'disk_floor' and state['pending'] == ['https://app.example.com/a.js']


def test_endpoint_param_seed_lists_are_not_silently_capped():
    text = '\n'.join(f'const n{i}="/api/path{i}?field{i}=1";' for i in range(510))
    result = J.extract_signals(text, 'https://app.example.com/a.js')
    assert len(result['endpoints']) == 510
    assert len(result['params']) == 510


def test_oversized_page_is_partial_not_empty_complete(tmp_path: Path):
    page = 'https://app.example.com/page'
    response = J.HttpResult((b'', 200, 'text/html'), reason='bundle_memory')
    with patch.object(J, 'http_get', return_value=response):
        assert J.main(['inventory', 'demo', '--page', page, '--target-host', 'example.com',
                       '--output-root', str(tmp_path / 'out'), '--library-root', str(tmp_path / 'lib'),
                       '--integration-index-root', str(tmp_path / 'integration')]) == 1
    state = json.loads((tmp_path / 'out' / 'manifest.json').read_text())['coverage_state']
    assert state['status'] == 'incomplete'
    assert state['pending_pages'] == [page]
    assert state['partial_seed_counts']['pages_oversized'] == 1


def test_inventory_page_analyzes_vendor_script_executed_on_scoped_origin(tmp_path: Path):
    page = "https://app.example.com/invite"
    vendor = "https://cdn.vendor.test/widget.js"
    html = f'<html><script src="/static/app.js"></script><script src="{vendor}"></script></html>'.encode()
    requested = []

    def fake_get(url: str, timeout: int = 20, **kwargs):
        requested.append(url)
        if url == page:
            return html, 200, "text/html"
        if url == "https://app.example.com/static/app.js":
            return b"console.log('app')", 200, "application/javascript"
        if url == vendor:
            return (b"window.addEventListener('message', e => { document.body.innerHTML = e.data; });\n"
                    b"//# sourceMappingURL=https://cdn.vendor.test/widget.js.map"), 200, "application/javascript"
        raise AssertionError(f"unexpected fetch: {url}")

    with patch.object(J, "http_get", side_effect=fake_get), patch.object(J, "http_get_limited") as map_get:
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--page", page, "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 0
    map_get.assert_not_called()  # the vendor host's source map is never retrieved
    assert requested == [page, "https://app.example.com/static/app.js", vendor]
    rows = {row["url"]: row for row in J.read_jsonl(tmp_path / "out" / "metadata.jsonl")}
    assert rows[vendor]["vendor_on_scoped_origin"] is True
    assert rows[vendor]["sink_sites"]
    assert rows[vendor]["source_map_status"] == "external_not_fetched"
    assert rows["https://app.example.com/static/app.js"]["vendor_on_scoped_origin"] is False
    page_row = J.read_jsonl(tmp_path / "out" / "page_context.jsonl")[0]
    assert page_row["script_count"] == 1 and page_row["vendor_script_count"] == 1
    packet_paths = rows[vendor]["artifact_links"]["packets"]
    assert "Script host: outside the scope hosts (cdn.vendor.test)" in Path(packet_paths[0]).read_text(encoding="utf-8")


def _vendor_input_run(tmp_path: Path, hint: dict | None, *, target_host: bool = True):
    vendor = "https://cdn.vendor.test/loader.js"
    source = tmp_path / "scripts.txt"
    source.write_text(vendor + "\n")
    hints = tmp_path / "observed.jsonl"
    hints.write_text(json.dumps({"js_url": vendor, **hint}) + "\n" if hint is not None else "")
    argv = [
        "inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--provenance-input", str(hints),
        "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "lib"),
        "--integration-index-root", str(tmp_path / "integrations"),
    ] + (["--target-host", "example.com"] if target_host else ["--page", "https://app.example.com/home"])
    page_html = (b"<html></html>", 200, "text/html")
    with patch.object(J, "http_get", side_effect=lambda url, timeout=20, **kw: page_html if url.startswith("https://app.")
                      else (b"document.write(location.hash)", 200, "application/javascript")) as get:
        result = J.main(argv)
    fetched = [call.args[0] for call in get.call_args_list]
    rows = J.read_jsonl(tmp_path / "out" / "metadata.jsonl")
    assert result == (0 if rows else 1)
    return vendor, fetched, rows


SCOPED_LOAD = {"page_url": "https://app.example.com/checkout", "proxy_request_id": "req-9",
               "initiator": "script", "status": 200, "content_type": "application/javascript"}


def test_inventory_input_accepts_vendor_script_a_scoped_page_executed(tmp_path: Path):
    vendor, fetched, rows = _vendor_input_run(tmp_path, SCOPED_LOAD)
    assert fetched == [vendor]
    assert rows[0]["url"] == vendor and rows[0]["vendor_on_scoped_origin"] is True


@pytest.mark.parametrize("hint", [
    None,  # a crawled vendor URL with no evidence an in-scope page ran it
    {**SCOPED_LOAD, "page_url": "https://other.test/page"},  # loaded by an off-scope page
    {**SCOPED_LOAD, "frame_url": "https://cdn.vendor.test/frame.html"},  # ran inside the vendor's own frame
    {**SCOPED_LOAD, "proxy_request_id": ""},  # no saved browser request
    {**SCOPED_LOAD, "content_type": "text/html"},
])
def test_inventory_input_rejects_vendor_script_without_scoped_execution(tmp_path: Path, hint: dict | None):
    vendor, fetched, rows = _vendor_input_run(tmp_path, hint)
    assert vendor not in fetched
    assert rows == []


def test_inventory_input_vendor_provenance_requires_target_host(tmp_path: Path):
    vendor, fetched, rows = _vendor_input_run(tmp_path, SCOPED_LOAD, target_host=False)
    assert vendor not in fetched
    assert all(row["url"] != vendor for row in rows)


def _vendor_page_run(tmp_path: Path, html: bytes, scripts: dict[str, tuple[bytes, str]], extra: list[str] | None = None):
    page = "https://app.example.com/invite"
    calls = []

    def fake_get(url: str, timeout: int = 20, **kwargs):
        calls.append((url, kwargs))
        if url == page:
            return html, 200, "text/html"
        if url in scripts:
            return scripts[url][0], 200, scripts[url][1]
        raise AssertionError(f"unexpected fetch: {url}")

    with patch.object(J, "http_get", side_effect=fake_get):
        result = J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--page", page, "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--integration-index-root", str(tmp_path / "integrations"), *(extra or []),
        ])
    rows = {row["url"]: row for row in J.read_jsonl(tmp_path / "out" / "metadata.jsonl")}
    assert result == (0 if rows else 1)
    return calls, rows, J.read_jsonl(tmp_path / "out" / "page_context.jsonl")[0]


def test_vendor_script_fetch_omits_program_headers(tmp_path: Path):
    vendor = "https://cdn.vendor.test/w.js"
    html = f'<script src="/a.js"></script><script src="{vendor}"></script>'.encode()
    scripts = {"https://app.example.com/a.js": (b"1", "application/javascript"), vendor: (b"2", "application/javascript")}
    with patch.dict(J.EXTRA_HTTP_HEADERS, {}, clear=True):
        calls, rows, _ = _vendor_page_run(tmp_path, html, scripts, ["--header", "Cookie: session=secret"])
    kwargs = dict(calls)
    assert kwargs[vendor] == {"include_program_headers": False}
    assert kwargs["https://app.example.com/a.js"] == {}
    with patch.dict(J.EXTRA_HTTP_HEADERS, {"Cookie": "session=secret"}, clear=True):
        assert "Cookie" not in J._request_headers("*/*", include_program_headers=False)
        assert J._request_headers("*/*")["Cookie"] == "session=secret"


def test_http_get_without_program_headers_sends_none(tmp_path: Path):
    sent = {}

    class Opener:
        def open(self, req, timeout):
            sent.update(req.header_items())
            raise OSError("no network in tests")

    with patch.dict(J.EXTRA_HTTP_HEADERS, {"Cookie": "session=secret", "X-Bug-Bounty": "me"}, clear=True), \
            patch.object(J.urllib.request, "build_opener", return_value=Opener()):
        J.http_get("https://cdn.vendor.test/w.js", include_program_headers=False)
    assert sent and not {"Cookie", "X-bug-bounty"} & set(sent)


@pytest.mark.parametrize("src", [
    "http://localhost:3000/static/js/bundle.js", "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1:9222/json/list", "http://10.0.0.5/app.js", "http://[::1]/x.js",
    "http://intranet/app.js", "https://build.internal/app.js", "https://printer.local/x.js",
])
def test_page_never_fetches_non_public_off_host_script(tmp_path: Path, src: str):
    calls, rows, page_row = _vendor_page_run(tmp_path, f'<script src="{src}"></script>'.encode(), {})
    assert [url for url, _ in calls] == ["https://app.example.com/invite"]
    assert rows == {} and page_row["vendor_script_count"] == 0


def test_page_skips_non_executing_vendor_script_types_but_keeps_consent_gated(tmp_path: Path):
    data, gated = "https://cdn.vendor.test/data.json", "https://cdn.vendor.test/consent.js"
    html = f'<script type="application/ld+json" src="{data}"></script><script type="text/plain" src="{gated}"></script>'
    calls, rows, _ = _vendor_page_run(tmp_path, html.encode(), {gated: (b"x()", "application/javascript")})
    assert data not in [url for url, _ in calls]
    assert rows[gated]["vendor_on_scoped_origin"] is True


def test_vendor_script_with_non_js_response_is_not_packetized(tmp_path: Path):
    vendor = "https://cdn.vendor.test/w.js"
    calls, rows, _ = _vendor_page_run(tmp_path, f'<script src="{vendor}"></script>'.encode(),
                                      {vendor: (b"<html>login</html>", "text/html")})
    assert vendor in [url for url, _ in calls]
    assert vendor not in rows


def test_vendor_relative_request_paths_resolve_against_executing_page(tmp_path: Path):
    vendor = "https://cdn.vendor.test/w.js"
    body = b"fetch('/api/v1/account/settings'); fetch('https://api.vendor.test/v2/track');"
    _, rows, _ = _vendor_page_run(tmp_path, f'<script src="{vendor}"></script>'.encode(),
                                  {vendor: (body, "application/javascript")})
    assert "https://app.example.com/api/v1/account/settings" in rows[vendor]["in_scope_endpoints"]
    assert "https://api.vendor.test/v2/track" in rows[vendor]["external_endpoints"]
    assert not any(url.startswith("https://cdn.vendor.test/api/") for url in rows[vendor]["endpoints"])


def test_inventory_input_accepts_vendor_script_run_in_scoped_frame_of_offscope_page(tmp_path: Path):
    hint = {**SCOPED_LOAD, "page_url": "https://partner.test/embed", "frame_url": "https://app.example.com/widget"}
    vendor, fetched, rows = _vendor_input_run(tmp_path, hint)
    assert fetched == [vendor] and rows[0]["vendor_on_scoped_origin"] is True


def test_inventory_input_rejects_non_public_vendor_host_even_with_provenance(tmp_path: Path):
    source = tmp_path / "scripts.txt"
    source.write_text("http://127.0.0.1:9222/x.js\n")
    hints = tmp_path / "observed.jsonl"
    hints.write_text(json.dumps({"js_url": "http://127.0.0.1:9222/x.js", **SCOPED_LOAD}) + "\n")
    with patch.object(J, "http_get") as get:
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(source), "--provenance-input", str(hints),
            "--target-host", "example.com", "--output-root", str(tmp_path / "out"),
            "--library-root", str(tmp_path / "lib"), "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 1
    get.assert_not_called()


def test_repeated_target_host_and_off_scope_drops_are_counted(tmp_path: Path, capsys):
    source = tmp_path / "urls.txt"
    source.write_text("\n".join([
        "https://app.example.com/a.js",
        "https://cdn.other.test/b.js",
        "https://third.test/c.js",
        "https://third.test/d.js",
    ]) + "\n")
    fetched = []

    def fake_get(url, *a, **k):
        fetched.append(url)
        return (b"const ok = true;", 200, "application/javascript")

    args = ["inventory", "demo", "--input", str(source), "--target-host", "example.com",
            "--target-host", "other.test", "--output-root", str(tmp_path / "out"),
            "--library-root", str(tmp_path / "lib"), "--integration-index-root", str(tmp_path / "integration"),
            "--source-maps", "off", "--source-map-wayback", "off", "--disk-free-floor-gib", "0"]
    with patch.object(J, "http_get", side_effect=fake_get):
        assert J.main(args) == 0
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert manifest["scope_hosts"] == ["example.com", "other.test"]
    assert manifest["excluded_off_scope"] == {"total": 2, "by_host": {"third.test": 2}}
    assert sorted(fetched) == ["https://app.example.com/a.js", "https://cdn.other.test/b.js"]
    assert "excluded 2 input URL(s)" in capsys.readouterr().err


def test_inventory_page_collects_preloaded_chunks_and_records_limitation(tmp_path: Path):
    page = "https://app.example.com/"
    seen = []
    html = (
        b'<script src="/_next/static/main.js"></script>'
        b'<link rel="modulepreload" href="/_next/static/chunk-a.js">'
        b'<link rel="preload" as="script" href="/_next/static/chunk-b.js">'
        b'<link rel="preload" as="style" href="/site.css">'
        b'<link rel="modulepreload" href="https://cdn.vendor.test/v.js">'
    )

    def fake_get(url: str, timeout: int = 20):
        seen.append(url)
        if url == page:
            return html, 200, "text/html"
        if url.startswith("https://app.example.com/_next/static/"):
            return b"const chunk = 1;", 200, "application/javascript"
        raise AssertionError(f"unexpected fetch: {url}")

    with patch.object(J, "http_get", side_effect=fake_get):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--page", page, "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--integration-index-root", str(tmp_path / "integrations"),
        ]) == 0
    assert sorted(seen[1:]) == [
        "https://app.example.com/_next/static/chunk-a.js",
        "https://app.example.com/_next/static/chunk-b.js",
        "https://app.example.com/_next/static/main.js",
    ]
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert manifest["coverage_state"]["page_mode_limitation"].startswith("page_mode_initial_scripts_only")


def _run_args(tmp_path: Path, *extra: str, run_id: str = 'one') -> list[str]:
    return ['inventory', 'demo', '--source-map-wayback', 'off', '--target-host', 'example.com', '--run-id', run_id,
            '--output-root', str(tmp_path / f'out-{run_id}'), '--library-root', str(tmp_path / 'lib'),
            '--integration-index-root', str(tmp_path / 'integrations'), *extra]


def _state(tmp_path: Path, run_id: str = 'one') -> dict:
    return json.loads((tmp_path / f'out-{run_id}' / 'manifest.json').read_text())['coverage_state']


def _site(files: dict[str, bytes]):
    """Serve bundles and maps from a dict; anything else is a 404."""
    return (patch.object(J, 'http_get', side_effect=lambda url, **_: (
                (files[url], 200, 'application/javascript') if url in files else (b'', 404, ''))),
            patch.object(J, 'http_get_limited', side_effect=lambda url, **_: J.HttpResult(
                (files[url], 200, 'application/json', False) if url in files else (b'', 404, '', False))))


def test_bundle_with_unavailable_map_is_indexed_and_updated_when_the_map_arrives(tmp_path: Path):
    url = 'https://app.example.com/a.js'
    source = tmp_path / 'urls.txt'
    source.write_text(url + '\n')
    files = {url: b'fetch("/api/a");\n//# sourceMappingURL=a.js.map'}
    get, get_map = _site(files)
    with get, get_map:
        assert J.main(_run_args(tmp_path, '--input', str(source))) == 3
        assert _state(tmp_path)['retryable_failed'] == {url: 'source_map_fetch_failed'}
        database = tmp_path / 'lib' / 'js_info.sqlite'
        with sqlite3.connect(database) as db:
            assert db.execute('SELECT js_url FROM js_url_aliases').fetchall() == [(url,)]
        files[url + '.map'] = json.dumps({'version': 3, 'sources': ['a.ts'], 'sourcesContent': ['let a']}).encode()
        assert J.main(_run_args(tmp_path, '--input', str(source), '--resume')) == 0
    assert _state(tmp_path)['status'] == 'complete'
    with sqlite3.connect(database) as db:
        rows = db.execute('SELECT metadata_json FROM js_files').fetchall()
    assert [json.loads(row[0])['source_map_status'] for row in rows] == ['downloaded']


def test_skip_cached_still_indexes_a_bundle_the_library_never_listed(tmp_path: Path):
    url = 'https://app.example.com/a.js'
    source = tmp_path / 'urls.txt'
    source.write_text(url + '\n')
    get, get_map = _site({url: b'fetch("/api/a")'})
    with get, get_map:
        assert J.main(_run_args(tmp_path, '--input', str(source))) == 0
        (tmp_path / 'lib' / 'metadata.jsonl').unlink()
        (tmp_path / 'lib' / 'js_info.sqlite').unlink()
        assert J.main(_run_args(tmp_path, '--input', str(source), '--skip-cached-processing', run_id='two')) == 0
        assert [row['url'] for row in J.read_jsonl(tmp_path / 'lib' / 'metadata.jsonl')] == [url]
        assert J.main(_run_args(tmp_path, '--input', str(source), '--skip-cached-processing', run_id='three')) == 0
    assert json.loads((tmp_path / 'out-three' / 'manifest.json').read_text())['cached_urls_skipped'] == 1


def test_changed_bundle_at_the_same_url_gets_its_own_source_map(tmp_path: Path):
    url = 'https://app.example.com/app.js'
    source = tmp_path / 'urls.txt'
    source.write_text(url + '\n')
    files = {}

    def build(name: str) -> None:
        files[url] = f'console.log("{name}");\n//# sourceMappingURL=app.js.map'.encode()
        files[url + '.map'] = json.dumps({'version': 3, 'sources': [f'src/{name}.ts'], 'sourcesContent': [name]}).encode()

    def modules(run_id: str) -> list[str]:
        return [row['source'] for row in J.read_jsonl(tmp_path / f'out-{run_id}' / 'source_map_modules.jsonl')]

    get, get_map = _site(files)
    with get, get_map as fetched_map:
        build('old')
        assert J.main(_run_args(tmp_path, '--input', str(source))) == 0
        build('new')
        ledger_path = tmp_path / 'lib' / 'ledger.json'
        ledger = json.loads(ledger_path.read_text())
        ledger['urls'][url]['last_fetched_at'] = '2020-01-01T00:00:00Z'
        ledger_path.write_text(json.dumps(ledger))
        assert J.main(_run_args(tmp_path, '--input', str(source), run_id='two')) == 0
        assert fetched_map.call_count == 2
        assert J.main(_run_args(tmp_path, '--input', str(source), run_id='three')) == 0
        assert fetched_map.call_count == 2  # same bundle again: the cached map is its own
    assert (modules('one'), modules('two'), modules('three')) == (['src/old.ts'], ['src/new.ts'], ['src/new.ts'])


def test_bundle_over_its_module_budget_is_parked_and_the_rest_go_on(tmp_path: Path):
    urls = [f'https://app.example.com/{name}.js' for name in ('big', 'one', 'two')]
    source = tmp_path / 'urls.txt'
    source.write_text('\n'.join(urls) + '\n')
    files = {url: b'const ok=1;' for url in urls}
    files[urls[0]] = b'const big=1;\n//# sourceMappingURL=big.js.map'
    files[urls[0] + '.map'] = json.dumps({'version': 3, 'sources': ['a', 'b'], 'sourcesContent': ['a', 'b']}).encode()
    get, get_map = _site(files)
    with get, get_map:
        for resume in ((), ('--resume',)):
            assert J.main(_run_args(tmp_path, '--input', str(source), '--source-map-module-limit', '1', *resume)) == 3
            state = _state(tmp_path)
            assert state['pending'] == [urls[0]] and state['succeeded'] == urls[1:]
            assert state['pause_reason'] == 'module_budget' and state['collected_count'] == 3
        assert J.main(_run_args(tmp_path, '--input', str(source), '--source-map-module-limit', '2', '--resume')) == 0
    assert _state(tmp_path)['status'] == 'complete'


def test_missing_input_file_is_an_error(tmp_path: Path):
    with pytest.raises(SystemExit, match='--input file not found'):
        J.main(_run_args(tmp_path, '--input', str(tmp_path / 'absent.txt')))
    assert not (tmp_path / 'out-one' / 'manifest.json').exists()


def test_unreadable_page_is_pending_and_not_complete(tmp_path: Path, capsys):
    page = 'https://app.example.com/app'
    with patch.object(J, 'http_get', return_value=(b'denied', 403, 'text/html')):
        assert J.main(_run_args(tmp_path, '--page', page)) == 1
    state = _state(tmp_path)
    assert state['status'] == 'incomplete' and state['pending_pages'] == [page]
    assert f'page not read: {page} (http_403)' in capsys.readouterr().err


def test_input_with_nothing_to_collect_is_empty_and_counts_what_it_dropped(tmp_path: Path):
    source = tmp_path / 'urls.txt'
    source.write_text('not a url\nhttps://app.example.com/load.php\nhttps://elsewhere.test/a.js\n')
    with patch.object(J, 'http_get', side_effect=AssertionError('nothing should be fetched')):
        assert J.main(_run_args(tmp_path, '--input', str(source))) == 1
    manifest = json.loads((tmp_path / 'out-one' / 'manifest.json').read_text())
    assert manifest['coverage_state']['status'] == 'empty'
    assert manifest['skipped_input'] == {'not_a_url': 1, 'not_script': 1}
    assert manifest['excluded_off_scope']['total'] == 1


def test_signal_lists_are_stored_in_full_and_packets_say_what_they_show(tmp_path: Path):
    url = 'https://app.example.com/a.js'
    source = tmp_path / 'urls.txt'
    source.write_text(url + '\n')
    body = '\n'.join([*(f'query Op{i:03d} {{ a }}' for i in range(120)),
                      *(f'const r{i}=1;const o{i}={{path:"/api/route{i:03d}"}};' for i in range(320))]).encode()
    get, get_map = _site({url: body})
    with get, get_map:
        assert J.main(_run_args(tmp_path, '--input', str(source))) == 0
    row = J.read_jsonl(tmp_path / 'out-one' / 'metadata.jsonl')[0]
    assert len(row['graphql_operations']) == row['signal_counts']['graphql_operations'] == 120
    assert len(row['route_hints']) == 320
    packet = Path(row['packet_paths'][0]).read_text()
    assert '(showing 20 of 120; all in metadata.jsonl)' in packet
    assert '- showing 80 of 320; all in metadata.jsonl' in packet


def test_a_run_that_missed_a_script_or_a_map_does_not_exit_clean(tmp_path: Path, capsys):
    good, gone, mapless = (f'https://app.example.com/{name}.js' for name in ('good', 'gone', 'mapless'))
    files = {good: b'let a=1;', mapless: b'let b=1;\n//# sourceMappingURL=mapless.js.map'}

    def run(run_id: str, *urls: str) -> tuple[int, str]:
        source = tmp_path / f'{run_id}.txt'
        source.write_text(''.join(url + '\n' for url in urls))
        page, asset = _site(files)
        with page, asset:
            return J.main(_run_args(tmp_path, '--input', str(source), run_id=run_id)), capsys.readouterr().err

    assert run('all', good)[0] == 0
    assert run('none', gone)[0] == 1
    code, said = run('part', good, gone, mapless)
    assert code == 3
    assert '2 pending; 1 bundle_unavailable; 1 source_map_fetch_failed' in said


def test_manifest_names_the_files_the_ranking_leaves_out(tmp_path: Path):
    files = {'https://app.example.com/angular.js': b'p("innerHTML", i.label, s);',
             'https://app.example.com/write.js': b'el.innerHTML = store.note; el.innerHTML = b;',
             'https://app.example.com/ranked.js': b'el.innerHTML = location.hash;',
             'https://app.example.com/plain.js': b'let a = 1;'}
    source = tmp_path / 'urls.txt'
    source.write_text(''.join(url + '\n' for url in files))
    page, asset = _site(files)
    with page, asset:
        assert J.main(_run_args(tmp_path, '--input', str(source))) == 0
    manifest = json.loads((tmp_path / 'out-one' / 'manifest.json').read_text())
    assert [row['url'].rsplit('/')[-1] for row in manifest['top_source_sink_artifacts']] == ['ranked.js']
    assert manifest['sinks_without_named_input_total'] == 2
    assert [(row['url'].rsplit('/')[-1], row['strongest_sink'], row['sink_sites'])
            for row in manifest['sinks_without_named_input']] == [
        ('write.js', 'Element.innerHTML', 2), ('angular.js', 'Angular.compiledBinding(innerHTML)', 1)]


def test_packets_speak_of_this_program_and_state_what_a_zero_leaves_open(tmp_path: Path):
    record = J.JsRecord(url='https://app.example.com/a.js', status=200, content_type='application/javascript',
                        byte_count=10, sha256='a' * 64, artifact_path='', chunk_count=1)
    packet = J.build_packet(record, 0, 0, 10, 'let a = 1;')
    assert 'Canva' not in packet and "this program's in-scope hosts" in packet
    assert all(spot in packet for spot in J.XSS_CENSUS_BLIND_SPOTS)


def test_a_url_list_without_a_scope_host_is_not_fetched(tmp_path: Path):
    source = tmp_path / 'urls.txt'
    source.write_text('https://app.example.com/a.js\nhttps://other.test/b.js\n')
    argv = [arg for arg in _run_args(tmp_path, '--input', str(source)) if arg not in ('--target-host', 'example.com')]
    with patch.object(J, 'http_get', side_effect=AssertionError('unexpected fetch')), \
         pytest.raises(SystemExit, match='needs --target-host'):
        J.main(argv)


def test_target_requests_share_one_pace_and_a_429_is_heard(tmp_path: Path):
    events = []

    class Limiter:
        def wait_for_host(self, host):
            events.append(('wait', host))

        def adapt_to_response(self, response):
            events.append((response.status_code, response.headers.get('Retry-After')))

    source = tmp_path / 'urls.txt'
    source.write_text('https://app.example.com/a.js\nhttps://app.example.com/b.js\n')
    answers = {'https://app.example.com/a.js': J.HttpResult((b'', 429, ''), headers={'Retry-After': '9'}),
               'https://app.example.com/b.js': (b'let b;\n//# sourceMappingURL=b.js.map', 200, 'application/javascript')}
    with patch.object(J, 'create_http_limiter', return_value=Limiter()) as create, \
         patch.object(J, 'http_get', side_effect=lambda url, **_: answers[url]), \
         patch.object(J, 'http_get_limited', return_value=J.HttpResult((b'', 404, '', False))):
        assert J.main(_run_args(tmp_path, '--input', str(source))) == 3
    create.assert_called_once_with('demo')
    wait = ('wait', 'app.example.com')
    assert events == [wait, (429, '9'), wait, (200, None), wait, (404, None)]


@pytest.mark.parametrize('damaged', ['{"urls": {"https://app.example.com/old.js": {', '[]'])
def test_a_damaged_ledger_stops_the_run_and_is_kept(tmp_path: Path, damaged: str):
    (tmp_path / 'lib').mkdir()
    ledger = tmp_path / 'lib' / 'ledger.json'
    ledger.write_text(damaged)
    source = tmp_path / 'urls.txt'
    source.write_text('https://app.example.com/a.js\n')
    with patch.object(J, 'http_get', side_effect=AssertionError('unexpected fetch')), \
         pytest.raises(SystemExit, match='download ledger'):
        J.main(_run_args(tmp_path, '--input', str(source)))
    assert ledger.read_text() == damaged
