from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from agents import js_analyzer as J
from agents.js_profiles import detect_chunked_signals, read_profile


def _invoke(root: Path, library: Path, source: Path, extra: list[str] | None = None) -> dict:
    argv = [
        "inventory", "demo", "--source-map-wayback", "off",
        "--input", str(source), "--target-host", "example.com",
        "--output-root", str(root), "--library-root", str(library),
        "--integration-index-root", str(root.parent / "integrations"),
        "--disk-free-floor-gib", "0",
    ]
    if extra:
        argv.extend(extra)
    code = J.main(argv)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert code == {"complete": 0, "incomplete": 3}[manifest["coverage_state"]["status"]]
    return manifest


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_inventory_diff_and_offset_ledger_across_builds(tmp_path: Path):
    url = "https://app.example.com/static/app.js"
    source = tmp_path / "urls.txt"
    source.write_text(url + "\n", encoding="utf-8")
    library = tmp_path / "library"
    body1 = b"const first = 1;\nconst h = location.hash;\ndocument.body.innerHTML = h;\n"
    body2 = b"const first = 1;\nconst second = 2;\nconst h = location.hash;\ndocument.body.innerHTML = h;\n"

    with patch.object(J, "http_get", return_value=(body1, 200, "application/javascript")):
        first = _invoke(tmp_path / "out1", library, source, ["--source-maps", "off"])
    assert first["diff"]["new"] == 1 and first["diff"]["changed"] == 0
    first_diff = _rows(tmp_path / "out1" / "diff.jsonl")
    assert [(row["kind"], row["artifact_kind"], row["previous_sha256"], row["sha256"]) for row in first_diff] == [
        ("new", "script", "", hashlib.sha256(body1).hexdigest())
    ]
    assert first_diff[0]["byte_count"] == len(body1)
    assert first_diff[0]["signal_counts"]["source_sites"] >= 1
    assert first_diff[0]["signal_counts"]["sink_sites"] >= 1

    metadata = _rows(tmp_path / "out1" / "metadata.jsonl")[0]
    source_site = metadata["source_sites"][0]
    sink_site = metadata["sink_sites"][0]
    ledger = _rows(tmp_path / "out1" / "evidence_ledger.jsonl")
    assert first["evidence_ledger"]["rows"] == len(ledger)
    source_rows = [row for row in ledger if row["kind"] == "source_site"]
    sink_rows = [row for row in ledger if row["kind"] == "sink_site"]
    assert len(source_rows) == len(metadata["source_sites"])
    assert len(sink_rows) == len(metadata["sink_sites"])
    for row, site in ((source_rows[0], source_site), (sink_rows[0], sink_site)):
        assert row["offset"] == site["start"] == body1.index(b"location.hash" if row["kind"] == "source_site" else b".innerHTML")
        assert row["end"] == site["end"]
        assert row["offset_basis"] == "bundle"
        assert row["artifact_path"] == metadata["artifact_path"]
        assert row["sha256"] == hashlib.sha256(body1).hexdigest()
        assert row["line"] == (2 if row["kind"] == "source_site" else 3)
        assert row["column"] == (body1.split(b"\n")[1].index(b"location.hash") + 1 if row["kind"] == "source_site"
                                 else body1.split(b"\n")[2].index(b".innerHTML") + 1)

    with patch.object(J, "http_get", return_value=(body2, 200, "application/javascript")):
        second = _invoke(tmp_path / "out2", library, source, ["--source-maps", "off", "--refresh"])
    assert (second["diff"]["new"], second["diff"]["changed"]) == (0, 1)
    changed = _rows(tmp_path / "out2" / "diff.jsonl")[0]
    assert (changed["kind"], changed["artifact_kind"], changed["previous_sha256"], changed["sha256"]) == (
        "changed", "script", hashlib.sha256(body1).hexdigest(), hashlib.sha256(body2).hexdigest())
    assert (changed["previous_byte_count"], changed["byte_count"]) == (len(body1), len(body2))

    with patch.object(J, "http_get", return_value=(body2, 200, "application/javascript")):
        third = _invoke(tmp_path / "out3", library, source, ["--source-maps", "off", "--refresh"])
    assert (third["diff"]["new"], third["diff"]["changed"], third["diff"]["unchanged"]) == (0, 0, 1)
    assert (tmp_path / "out3" / "diff.jsonl").read_text(encoding="utf-8") == ""


def test_inventory_diff_resume_and_inline_scripts(tmp_path: Path):
    urls = ["https://app.example.com/a.js", "https://app.example.com/b.js"]
    source = tmp_path / "urls.txt"
    source.write_text("\n".join(urls) + "\n", encoding="utf-8")
    library = tmp_path / "library"
    bodies = {urls[0]: b"console.log('a')", urls[1]: b"console.log('b')"}

    with patch.object(J, "http_get", side_effect=lambda url, timeout=20: (
            bodies[url], 200, "application/javascript")):
        out = tmp_path / "out"
        first = _invoke(out, library, source, ["--source-maps", "off", "--limit", "1", "--run-id", "resume-run"])
        assert first["diff"]["new"] == 1
        assert first["coverage_state"]["status"] == "incomplete"
        resumed = _invoke(out, library, source, ["--source-maps", "off", "--limit", "1", "--run-id", "resume-run", "--resume"])
    assert resumed["diff"]["new"] == 2
    diff = _rows(out / "diff.jsonl")
    assert sorted(row["url"] for row in diff) == urls
    assert all(row["kind"] == "new" for row in diff)

    page = "https://app.example.com/account"
    def page_get(url: str, timeout: int = 20):
        if url == page:
            return (b"<html><script>const h = location.hash; document.body.innerHTML = h;</script></html>",
                    200, "text/html")
        raise AssertionError(url)

    with patch.object(J, "http_get", side_effect=page_get):
        argv = ["inventory", "demo", "--source-map-wayback", "off", "--page", page, "--target-host", "example.com",
                "--output-root", str(tmp_path / "page1"), "--library-root", str(tmp_path / "page-lib"),
                "--integration-index-root", str(tmp_path / "integrations"), "--disk-free-floor-gib", "0",
                "--source-maps", "off"]
        assert J.main(argv) == 0
    page_diff = _rows(tmp_path / "page1" / "diff.jsonl")
    inline = [row for row in page_diff if row["artifact_kind"] == "inline_script"]
    assert len(inline) == 1 and inline[0]["url"].endswith("#inline-script-1")

    def page_get_changed(url: str, timeout: int = 20):
        if url == page:
            return (b"<html><script>const h = location.hash; document.body.innerHTML = h; /* changed */</script></html>",
                    200, "text/html")
        raise AssertionError(url)

    with patch.object(J, "http_get", side_effect=page_get_changed):
        argv[argv.index("--output-root") + 1] = str(tmp_path / "page2")
        argv.append("--refresh")
        assert J.main(argv) == 0
    changed = [row for row in _rows(tmp_path / "page2" / "diff.jsonl") if row["artifact_kind"] == "inline_script"]
    assert len(changed) == 1 and changed[0]["kind"] == "changed"
    assert changed[0]["previous_sha256"] == inline[0]["sha256"]


def test_inventory_source_map_diff_and_module_ledger_offsets(tmp_path: Path):
    url = "https://app.example.com/static/app.js"
    source = tmp_path / "urls.txt"
    source.write_text(url + "\n", encoding="utf-8")
    library = tmp_path / "library"
    module_text = "const h = location.hash;\ndocument.body.innerHTML = h;\n"
    map1 = json.dumps({"version": 3, "sources": ["src/app.ts"], "sourcesContent": [module_text]}).encode()
    map2 = json.dumps({"version": 3, "sources": ["src/app.ts"], "sourcesContent": [module_text + "// changed\n"]}).encode()
    bundle = b"//# sourceMappingURL=app.js.map\n"

    with patch.object(J, "http_get", return_value=(bundle, 200, "application/javascript")), \
            patch.object(J, "http_get_limited", return_value=(map1, 200, "application/json", False)):
        first = _invoke(tmp_path / "out1", library, source, ["--source-map-wayback", "off"])
    assert first["diff"]["by_artifact_kind"]["source_map"]["new"] == 1
    assert first["diff"]["by_artifact_kind"]["script"]["new"] == 1
    module_rows = _rows(tmp_path / "out1" / "source_map_modules.jsonl")
    module = module_rows[0]
    module_path = Path(module["module_path"])
    assert module_path.is_file()
    ledger = _rows(tmp_path / "out1" / "evidence_ledger.jsonl")
    module_ledger = [row for row in ledger if row["artifact_kind"] == "source_map_module"]
    assert module_ledger
    assert all(row["offset_basis"] == "source_map_module" for row in module_ledger)
    source_row = next(row for row in module_ledger if row["kind"] == "source_site")
    sink_row = next(row for row in module_ledger if row["kind"] == "sink_site")
    assert source_row["offset"] == module["source_sites"][0]["start"]
    assert source_row["line"] == 1 and source_row["column"] == module_text.index("location.hash") + 1
    assert sink_row["line"] == 2 and sink_row["column"] == module_text.splitlines()[1].index(".innerHTML") + 1
    assert source_row["source_map_sha256"] == module["source_map_sha256"]

    with patch.object(J, "http_get", return_value=(bundle, 200, "application/javascript")), \
            patch.object(J, "http_get_limited", return_value=(map2, 200, "application/json", False)):
        second = _invoke(tmp_path / "out2", library, source, ["--source-map-wayback", "off", "--refresh"])
    assert second["diff"]["by_artifact_kind"]["source_map"]["changed"] == 1
    assert second["diff"]["by_artifact_kind"]["script"]["unchanged"] == 1
    map_diff = [row for row in _rows(tmp_path / "out2" / "diff.jsonl") if row["artifact_kind"] == "source_map"]
    assert len(map_diff) == 1 and map_diff[0]["kind"] == "changed"
    assert map_diff[0]["previous_sha256"] == hashlib.sha256(map1).hexdigest()
    assert map_diff[0]["sha256"] == hashlib.sha256(map2).hexdigest()


def test_inventory_profile_detection_persistence_and_override(tmp_path: Path):
    url = "https://app.example.com/static/runtime.js"
    source = tmp_path / "urls.txt"
    source.write_text(url + "\n", encoding="utf-8")
    library = tmp_path / "library"
    chunk_body = b"self.webpackChunkwebpack = self.webpackChunkwebpack || []; __webpack_require__.u = function(id){return id+'.js'}"

    with patch.object(J, "http_get", return_value=(chunk_body, 200, "application/javascript")):
        first = _invoke(tmp_path / "out1", library, source, ["--source-maps", "off"])
    assert first["js_profile"]["profile"] == "chunked"
    assert first["js_profile"]["source"] == "auto"
    assert "webpackChunk" in first["js_profile"]["signals"]
    persisted = json.loads((library / "profile.json").read_text(encoding="utf-8"))
    assert persisted["profile"] == "chunked"
    assert first["outputs"]["profile"] == str(library / "profile.json")

    with patch.object(J, "http_get", return_value=(b"console.log('plain');", 200, "application/javascript")):
        preserved = _invoke(tmp_path / "out2", library, source, ["--source-maps", "off", "--refresh"])
    assert preserved["js_profile"]["profile"] == "chunked"
    assert preserved["js_profile"]["source"] == "persisted"

    with patch.object(J, "http_get", return_value=(b"console.log('plain');", 200, "application/javascript")):
        overridden = _invoke(tmp_path / "out3", library, source,
                             ["--source-maps", "off", "--refresh", "--js-profile", "standard"])
    assert (overridden["js_profile"]["profile"], overridden["js_profile"]["source"]) == ("standard", "manual")
    assert json.loads((library / "profile.json").read_text(encoding="utf-8"))["profile"] == "standard"


def test_inventory_retry_resume_reports_first_build_as_new(tmp_path: Path):
    url = "https://app.example.com/static/app.js"
    source = tmp_path / "urls.txt"
    source.write_text(url + "\n", encoding="utf-8")
    library = tmp_path / "library"
    bundle = b"//# sourceMappingURL=app.js.map\n"
    map_body = json.dumps({
        "version": 3, "sources": ["src/app.ts"],
        "sourcesContent": ["const h = location.hash;\ndocument.body.innerHTML = h;"],
    }).encode()
    args = ["--source-map-wayback", "off", "--source-map-module-limit", "0"]
    with patch.object(J, "http_get", return_value=(bundle, 200, "application/javascript")), \
            patch.object(J, "http_get_limited", return_value=(map_body, 200, "application/json", False)):
        first = _invoke(tmp_path / "out", library, source, args + ["--run-id", "retry-run"])
        assert first["diff"]["new"] == 2
        resumed = _invoke(tmp_path / "out", library, source,
                          ["--source-map-wayback", "off", "--source-map-module-limit", "1",
                           "--run-id", "retry-run", "--resume"])
    assert resumed["diff"]["new"] == 2
    assert resumed["diff"]["changed"] == 0
    assert resumed["diff"]["unchanged"] == 0
    assert sorted(row["artifact_kind"] for row in _rows(tmp_path / "out" / "diff.jsonl")) == [
        "script", "source_map"]


def test_inline_identities_do_not_select_chunked_profile_or_mark_ledger_as_script(tmp_path: Path):
    assert detect_chunked_signals(
        "console.log(1)", "https://app.example.com/static/chunks/editor#inline-script-1") == []
    page = "https://app.example.com/account"
    html = b"<html><script>const h = location.hash; document.body.innerHTML = h;</script></html>"

    def page_get(url: str, timeout: int = 20):
        assert url == page
        return html, 200, "text/html"

    with patch.object(J, "http_get", side_effect=page_get):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--page", page, "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--integration-index-root", str(tmp_path / "integrations"), "--disk-free-floor-gib", "0",
            "--source-maps", "off",
        ]) == 0
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["js_profile"]["profile"] == "standard"
    ledger = _rows(tmp_path / "out" / "evidence_ledger.jsonl")
    assert ledger and all(row["artifact_kind"] == "inline_script" for row in ledger)


def test_read_profile_ignores_malformed_bytes(tmp_path: Path):
    profile = tmp_path / "profile.json"
    profile.write_bytes(b"\xff\xfe{not json")
    assert read_profile(profile) is None
