from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from agents.recon.asset_intelligence import (
    AssetIntelligenceConfig,
    AssetIntelligenceGraph,
    EvidenceSource,
    IngestStats,
    default_input_paths,
    ingest_local_path,
    record_from_value,
    run_asset_intelligence,
)


def test_record_normalization_keeps_full_urls() -> None:
    record = record_from_value(
        "HTTPS://Api.Example.COM/login?q=1#frag",
        source=EvidenceSource(name="fixture"),
    )

    assert record is not None
    assert record.kind == "url"
    assert record.value == "HTTPS://Api.Example.COM/login?q=1#frag"
    assert record.normalized_value == "https://api.example.com/login?q=1"


def test_dedupe_merges_sources_and_scope_status() -> None:
    graph = AssetIntelligenceGraph("demo", "example.com")
    graph.add_scope_pattern("*.example.com", in_scope=True)
    first = graph.add_value("https://api.example.com/login", source=EvidenceSource(name="urls.txt"))
    second = graph.add_value("https://api.example.com/login", source=EvidenceSource(name="alive.txt"))

    assert first is second
    assert first is not None
    assert first.scope_status == "in-scope"
    assert sorted(source.name for source in first.sources) == ["alive.txt", "urls.txt"]


def test_scope_status_labels_unknown_related_and_out_of_scope() -> None:
    graph = AssetIntelligenceGraph("demo", "example.com")
    graph.add_scope_pattern("*.example.com", in_scope=True)
    graph.add_scope_pattern("blocked.example.com", in_scope=False)

    in_scope = graph.add_value("https://api.example.com", source=EvidenceSource(name="fixture"))
    blocked = graph.add_value("https://blocked.example.com", source=EvidenceSource(name="fixture"))
    related = graph.add_value("https://cdn.example.com", source=EvidenceSource(name="fixture"))
    unknown = graph.add_value("https://other.test", source=EvidenceSource(name="fixture"))

    assert in_scope is not None and in_scope.scope_status == "in-scope"
    assert blocked is not None and blocked.scope_status == "out-of-scope"
    assert related is not None and related.scope_status == "in-scope"
    assert unknown is not None and unknown.scope_status == "unknown"


def test_related_target_without_scope_needs_human_review() -> None:
    graph = AssetIntelligenceGraph("demo", "example.com")

    record = graph.add_value("https://cdn.example.com", source=EvidenceSource(name="fixture"))

    assert record is not None
    assert record.scope_status == "needs-human-review"


def test_local_artifact_parsing_text_json_and_jsonl(tmp_path: Path) -> None:
    root = tmp_path / "input"
    root.mkdir()
    (root / "urls.txt").write_text("https://api.example.com/login\n", encoding="utf-8")
    (root / "assets.json").write_text(
        json.dumps({"out_of_scope": ["blocked.example.com"], "ips": ["203.0.113.10"]}),
        encoding="utf-8",
    )
    (root / "records.jsonl").write_text(
        json.dumps({"domain": "blocked.example.com"}) + "\n",
        encoding="utf-8",
    )

    graph = AssetIntelligenceGraph("demo", "example.com")
    graph.add_scope_pattern("*.example.com", in_scope=True)
    stats = IngestStats()
    ingest_local_path(root, graph, stats)
    records = {record.normalized_value: record for record in graph.sorted_records()}

    assert "https://api.example.com/login" in records
    assert records["https://api.example.com/login"].scope_status == "in-scope"
    assert records["blocked.example.com"].scope_status == "out-of-scope"
    assert records["203.0.113.10"].kind == "ip"
    assert stats.files_parsed == 3


def run_records(tmp_path: Path, input_dir: Path) -> tuple[dict[str, dict], dict]:
    manifest = json.loads(run_asset_intelligence(AssetIntelligenceConfig(
        program="demo", target="example.com", root=tmp_path / "shared", input_paths=[input_dir], run_id="r",
    )).read_text(encoding="utf-8"))
    rows = Path(manifest["next_builder_contract"]["jsonl"]).read_text(encoding="utf-8").splitlines()
    return {row["normalized_value"]: row for row in map(json.loads, rows)}, manifest


def test_only_the_saved_scope_grants(tmp_path: Path) -> None:
    root = tmp_path / "input"
    root.mkdir()
    for name in ("in-scope.txt", "scope.txt", "wild.txt"):
        (root / name).write_text("other.test\n", encoding="utf-8")
    (root / "tool.json").write_text(json.dumps({"in_scope": ["*.third.test"]}), encoding="utf-8")
    (root / "urls.txt").write_text(
        "https://other.test/\nhttps://a.third.test/\nhttps://api.example.com/login\n", encoding="utf-8")
    saved = tmp_path / "shared" / "scopes" / "demo"
    saved.mkdir(parents=True)
    (saved / "in-scope.txt").write_text("*.example.com\n", encoding="utf-8")
    (saved / "out-of-scope.txt").write_text("blocked.example.com\n", encoding="utf-8")
    (root / "alive.txt").write_text("https://blocked.example.com/\n", encoding="utf-8")

    records, _manifest = run_records(tmp_path, root)

    assert {value: row["scope_status"] for value, row in records.items() if value.startswith("http")} == {
        "https://other.test/": "unknown",
        "https://a.third.test/": "unknown",
        "https://api.example.com/login": "in-scope",
        "https://blocked.example.com/": "out-of-scope",
    }
    assert records["other.test"]["scope_status"] == "unknown"


def test_large_line_files_are_read_and_large_json_is_named(tmp_path: Path, capsys) -> None:
    root = tmp_path / "input"
    root.mkdir()
    filler = "#" + "x" * 1_100_000 + "\n"
    (root / "urls.txt").write_text(filler + "https://api.example.com/last\n", encoding="utf-8")
    (root / "records.jsonl").write_text(filler + '{"url": "https://api.example.com/jsonl"}\n', encoding="utf-8")
    (root / "tool.json").write_text(json.dumps({"url": "https://x.test/", "pad": "x" * 1_100_000}), encoding="utf-8")

    records, manifest = run_records(tmp_path, root)

    assert {"https://api.example.com/last", "https://api.example.com/jsonl"} <= set(records)
    assert manifest["files_not_read"] == [f"{root / 'tool.json'} (over 1000000 bytes)"]
    assert str(root / "tool.json") in capsys.readouterr().err


def test_batches_give_the_same_graph_as_one_pass(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "input"
    root.mkdir()
    urls = [f"https://h{number % 7}.example.com/{number}" for number in range(40)]
    (root / "alive.txt").write_text("\n".join(urls[::3]) + "\n", encoding="utf-8")
    (root / "records.jsonl").write_text(
        "".join(json.dumps({"url": url, "ip": f"203.0.113.{at % 5}"}) + "\n" for at, url in enumerate(urls[::2])), encoding="utf-8")
    (root / "urls.txt").write_text("\n".join(urls + urls[:5]) + "\n", encoding="utf-8")
    monkeypatch.setattr("agents.recon.asset_intelligence.utc_now", lambda: "now")

    whole, manifest = run_records(tmp_path, root)
    monkeypatch.setattr("agents.recon.record_store.BATCH_RECORDS", 4)
    batched, batched_manifest = run_records(tmp_path, root)

    assert batched == whole and list(batched) == list(whole)
    assert len(whole) == 40 + 7 + 5
    assert batched_manifest["counts"] == manifest["counts"]
    assert manifest["counts"]["asset_graph_records"] == 52
    twice = whole["https://h0.example.com/0"]
    assert [source["name"] for source in twice["sources"]] == ["alive.txt", "records.jsonl", "urls.txt"]
    assert [edge["target_id"] for edge in twice["edges"]] == ["domain:h0.example.com"]


def test_no_more_than_one_batch_stays_in_memory(monkeypatch) -> None:
    monkeypatch.setattr("agents.recon.record_store.BATCH_RECORDS", 10)
    monkeypatch.setattr("agents.recon.asset_intelligence.BATCH_RECORDS", 10)
    graph = AssetIntelligenceGraph("demo", "example.com")
    for number in range(200):
        graph.add_value(f"https://h{number}.example.com/", source=EvidenceSource(name="urls.txt"))
        assert len(graph.records._batch) <= 10 and len(graph._hosts_added) <= 10

    assert sum(1 for _record in graph.iter_records()) == 400
    assert sum(1 for _record in graph.iter_records()) == 400  # read twice: once per output file


def test_host_record_does_not_collect_every_url(tmp_path: Path) -> None:
    root = tmp_path / "input"
    root.mkdir()
    (root / "urls.txt").write_text("".join(f"https://a.example.com/{n}\n" for n in range(50)), encoding="utf-8")

    records, _manifest = run_records(tmp_path, root)

    host = records["a.example.com"]
    assert host["labels"] == ["derived-from-url"]
    assert len(json.dumps(host)) < 1000


def test_a_broken_line_is_counted_and_the_rest_is_read(tmp_path: Path, capsys) -> None:
    root = tmp_path / "input"
    root.mkdir()
    (root / "urls.txt").write_text(
        "http://[broken/x\nHTTPS://App.Example.com/ok\nnot a host\n", encoding="utf-8")
    (root / "records.jsonl").write_text('{"url": "http://[broken/y"}\n{"url": \n{"url": "https://b.example.com/"}\n', encoding="utf-8")
    (root / "tool.json").write_text("{", encoding="utf-8")

    records, manifest = run_records(tmp_path, root)

    assert set(records) == {"https://app.example.com/ok", "app.example.com", "https://b.example.com/", "b.example.com"}
    assert manifest["counts"]["lines_not_read"] == 3
    assert manifest["files_not_read"] == [f"{root / 'tool.json'} (not valid JSON)"]
    assert "3 line(s)" in capsys.readouterr().err


def test_a_line_without_end_is_passed_over_and_counted(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "input"
    root.mkdir()
    monkeypatch.setattr("agents.recon.asset_intelligence.MAX_LINE_CHARS", 40)
    (root / "urls.txt").write_text(f"https://a.example.com/{'x' * 200}\nhttps://b.example.com/\n", encoding="utf-8")

    records, manifest = run_records(tmp_path, root)

    assert set(records) == {"https://b.example.com/", "b.example.com"}
    assert manifest["counts"]["lines_not_read"] == 1


def test_an_exclusion_found_later_holds_for_earlier_records(tmp_path: Path) -> None:
    root = tmp_path / "input"
    root.mkdir()
    saved = tmp_path / "shared" / "scopes" / "demo"
    saved.mkdir(parents=True)
    (saved / "in-scope.txt").write_text("*.example.com\nold.example.com\n", encoding="utf-8")
    (saved / "out-of-scope.txt").write_text("old.example.com\n", encoding="utf-8")
    (root / "alive.txt").write_text("https://dev.example.com/a\nhttps://app.example.com/a\n", encoding="utf-8")
    (root / "out-of-scope.txt").write_text("dev.example.com\n", encoding="utf-8")

    records, _manifest = run_records(tmp_path, root)

    assert {value: row["scope_status"] for value, row in records.items()} == {
        "https://dev.example.com/a": "out-of-scope", "dev.example.com": "out-of-scope",
        "https://app.example.com/a": "in-scope", "app.example.com": "in-scope",
        "old.example.com": "out-of-scope", "example.com": "in-scope",
    }


def test_a_path_that_is_missing_or_a_pipe_is_named(tmp_path: Path, capsys) -> None:
    os.mkfifo(tmp_path / "pipe")
    _records, manifest = run_records(tmp_path, tmp_path / "pipe")
    assert manifest["files_not_read"] == [f"{tmp_path / 'pipe'} (Not a directory)"]

    _records, manifest = run_records(tmp_path, tmp_path / "typo")
    assert manifest["files_not_read"] == [f"{tmp_path / 'typo'} (No such file or directory)"]
    assert "typo" in capsys.readouterr().err


def test_a_folder_that_cannot_be_opened_is_named(tmp_path: Path) -> None:
    root = tmp_path / "input"
    closed = root / "closed"
    closed.mkdir(parents=True)
    (root / "urls.txt").write_text("https://a.example.com/\n", encoding="utf-8")
    closed.chmod(0)
    try:
        records, manifest = run_records(tmp_path, root)
    finally:
        closed.chmod(0o700)

    assert "a.example.com" in records
    assert manifest["files_not_read"] == [f"{closed} (Permission denied)"]


def test_an_earlier_runs_output_is_not_evidence(tmp_path: Path) -> None:
    recon = tmp_path / "shared/web_bounty/demo/web/recon"
    old = recon / "asset-intel/example.com/runs/2026-01-01/old"
    old.mkdir(parents=True)
    (old / "asset_graph.jsonl").write_text(json.dumps({"kind": "domain", "value": "gone.example.com"}) + "\n", encoding="utf-8")
    (recon / "hosts.txt").write_text("app.example.com\n", encoding="utf-8")

    records, _manifest = run_records(tmp_path, recon)

    assert set(records) == {"app.example.com"}


def test_discovered_domains_file_does_not_promote_scope(tmp_path: Path) -> None:
    root = tmp_path / "input"
    root.mkdir()
    (root / "domains.txt").write_text("related.example.com\n", encoding="utf-8")

    graph = AssetIntelligenceGraph("demo", "example.com")
    stats = IngestStats()
    ingest_local_path(root, graph, stats)
    records = {record.normalized_value: record for record in graph.sorted_records()}

    assert records["related.example.com"].scope_status == "needs-human-review"


def test_root_override_isolates_default_input_discovery(tmp_path: Path) -> None:
    config = AssetIntelligenceConfig(program="demo", target="example.com", root=tmp_path / "shared")

    paths = default_input_paths(config)

    assert paths
    assert all(str(path).startswith(str(tmp_path / "shared")) for path in paths)


def test_out_of_scope_cidr_classifies_provider_style_ip() -> None:
    graph = AssetIntelligenceGraph("demo", "example.com")
    graph.add_scope_pattern("203.0.113.0/24", in_scope=False)

    record = graph.add_value(
        "203.0.113.10",
        source=EvidenceSource(name="dns-stdlib", source_type="passive-network"),
        kind_hint="ip",
    )

    assert record is not None
    assert record.scope_status == "out-of-scope"


def test_offline_cli_writes_canonical_outputs(tmp_path: Path) -> None:
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    (input_dir / "in-scope.txt").write_text("*.example.com\n", encoding="utf-8")
    (input_dir / "alive.txt").write_text("https://api.example.com/login\n", encoding="utf-8")

    manifest_path = run_asset_intelligence(
        AssetIntelligenceConfig(
            program="demo",
            target="example.com",
            root=tmp_path / "shared",
            input_paths=[input_dir],
            run_id="test-run",
            offline=True,
        )
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert manifest["tool"] == "asset-intel"
    assert manifest["counts"]["promoted_findings"] == 0
    assert manifest_path.parent == (
        tmp_path
        / "shared"
        / "web_bounty"
        / "demo"
        / "web"
        / "recon"
        / "asset-intel"
        / "example.com"
        / "runs"
        / manifest["date"]
        / "test-run"
    )
    assert (manifest_path.parent / "asset_graph.jsonl").exists()
    assert (manifest_path.parent / "asset_graph.md").exists()


def test_cli_wrapper_json_output(tmp_path: Path) -> None:
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    (input_dir / "urls.txt").write_text("https://app.example.com/\n", encoding="utf-8")
    cmd = [
        sys.executable,
        "agents/recon_asset_intel.py",
        "demo",
        "--target",
        "example.com",
        "--offline",
        "--root",
        str(tmp_path / "shared"),
        "--input",
        str(input_dir),
        "--run-id",
        "cli-run",
        "--json",
    ]

    result = subprocess.run(cmd, cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True, check=True)
    manifest = json.loads(result.stdout)

    assert manifest["run_id"] == "cli-run"
    assert manifest["allow_network"] is False
    assert Path(manifest["run_dir"], "asset_graph.jsonl").exists()


def test_url_path_exclusion_labels_match_scope_validator() -> None:
    graph = AssetIntelligenceGraph("demo", "example.test")
    graph.add_scope_pattern("*.example.test", in_scope=True)
    graph.add_scope_pattern("http://www.example.test/blog", in_scope=False)
    for value in (
        "https://www.example.test/blog/x",
        "http://www.example.test/blog?x=1",
        "http://www.example.test/blogpost",
        "www.example.test",
    ):
        assert graph.classify_scope(value) == "out-of-scope", value
    assert graph.classify_scope("https://www.example.test/") == "in-scope"
    assert graph.classify_scope("https://api.example.test/blog") == "in-scope"
    # Non-host records are not swept up by an exclusion rule.
    assert graph.classify_scope("Example Corp") == "unknown"
