from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from agents.hunt_pipeline.map_cache import (
    DEFAULT_STALE_AFTER_DAYS,
    build_map_cache_metadata,
    ensure_map_cache_metadata,
    find_latest_prior_map,
    resolve_appmap_run,
    write_map_diff,
)


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")


def _write_appmap_run(root: Path, *, target_path: Path, mapped_at: str, surfaces: list[dict], run_id: str = "run-1") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "manifest.json").write_text(
        json.dumps({"run_id": run_id, "created_at": mapped_at, "target_path": str(target_path), "target_kind": "electron"}) + "\n",
        encoding="utf-8",
    )
    (root / "target_profile.json").write_text(
        json.dumps({"program": "demo", "target_kind": "electron", "target_path": str(target_path)}) + "\n",
        encoding="utf-8",
    )
    _write_jsonl(root / "surfaces.jsonl", surfaces)
    _write_jsonl(root / "flows.jsonl", [])
    return root


def _write_plan(root: Path, *, target_path: Path, appmap_root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    metadata = build_map_cache_metadata(
        appmap_root,
        target_path=target_path,
        target_kind="electron",
        program="demo",
        stale_after_days=DEFAULT_STALE_AFTER_DAYS,
        mapped_at=json.loads((appmap_root / "manifest.json").read_text(encoding="utf-8"))["created_at"],
    )
    payload = {
        "program": "demo",
        "target_path": str(target_path),
        "appmap_source": {
            "mode": "generated-neutral",
            "run_root": str(appmap_root),
            "map_cache_metadata": metadata,
        },
    }
    plan_path = root / "pipeline_plan.json"
    plan_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return plan_path


def test_resolve_appmap_run_reuses_fresh_matching_prior_map(tmp_path: Path) -> None:
    target = tmp_path / "target.js"
    target.write_text("console.log('v1')\n", encoding="utf-8")
    prior_output = tmp_path / "hunt_pipeline_out" / "run-old"
    prior_appmap = _write_appmap_run(
        prior_output / "appmap" / "run-old",
        target_path=target,
        mapped_at="2099-05-15T22:00:00Z",
        surfaces=[{"id": "S1", "kind": "ipc", "file": "src/main.js", "line": 10}],
        run_id="run-old",
    )
    _write_plan(prior_output, target_path=target, appmap_root=prior_appmap)

    resolution = resolve_appmap_run(
        appmap_run=None,
        program="demo",
        target_path=target,
        target_kind="electron",
        output_root=tmp_path / "hunt_pipeline_out" / "run-new",
        run_id="run-new",
        cache_search_root=tmp_path / "hunt_pipeline_out",
    )

    assert resolution.source_mode == "reused-cache"
    assert resolution.decision.action == "reuse"
    assert resolution.decision.reason == "reused prior fresh map"
    assert resolution.appmap_root == prior_appmap


def test_resolve_appmap_run_remaps_when_target_fingerprint_changes(tmp_path: Path) -> None:
    target = tmp_path / "target.js"
    target.write_text("console.log('v1')\n", encoding="utf-8")
    prior_output = tmp_path / "hunt_pipeline_out" / "run-old"
    prior_appmap = _write_appmap_run(
        prior_output / "appmap" / "run-old",
        target_path=target,
        mapped_at="2099-05-15T22:00:00Z",
        surfaces=[{"id": "S1", "kind": "ipc", "file": "src/main.js", "line": 10}],
        run_id="run-old",
    )
    _write_plan(prior_output, target_path=target, appmap_root=prior_appmap)
    target.write_text("console.log('v2')\n", encoding="utf-8")

    resolution = resolve_appmap_run(
        appmap_run=None,
        program="demo",
        target_path=target,
        target_kind="electron",
        output_root=tmp_path / "hunt_pipeline_out" / "run-new",
        run_id="run-new",
        cache_search_root=tmp_path / "hunt_pipeline_out",
    )

    assert resolution.source_mode == "generated-neutral"
    assert resolution.decision.action == "remap"
    assert resolution.decision.app_version_changed is True
    assert resolution.decision.reason == "target fingerprint changed"


def test_resolve_appmap_run_remaps_when_stale(tmp_path: Path) -> None:
    target = tmp_path / "target.js"
    target.write_text("console.log('v1')\n", encoding="utf-8")
    prior_output = tmp_path / "hunt_pipeline_out" / "run-old"
    prior_appmap = _write_appmap_run(
        prior_output / "appmap" / "run-old",
        target_path=target,
        mapped_at="2000-05-15T22:00:00Z",
        surfaces=[{"id": "S1", "kind": "ipc", "file": "src/main.js", "line": 10}],
        run_id="run-old",
    )
    metadata = build_map_cache_metadata(
        prior_appmap,
        target_path=target,
        target_kind="electron",
        program="demo",
        stale_after_days=DEFAULT_STALE_AFTER_DAYS,
        mapped_at="2000-05-15T22:00:00Z",
    )
    (prior_appmap / "map_cache.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _write_plan(prior_output, target_path=target, appmap_root=prior_appmap)

    resolution = resolve_appmap_run(
        appmap_run=None,
        program="demo",
        target_path=target,
        target_kind="electron",
        output_root=tmp_path / "hunt_pipeline_out" / "run-new",
        run_id="run-new",
        cache_search_root=tmp_path / "hunt_pipeline_out",
    )

    assert resolution.decision.action == "remap"
    assert resolution.decision.stale is True
    assert resolution.decision.reason == "stale map"


def _mapped_folder(tmp_path: Path) -> tuple[Path, Path]:
    """A target folder in a git repo, and the AppMap run made from it."""
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    (target / "src" / "main.js").write_text("one()\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(target)], check=True)
    subprocess.run(["git", "-C", str(target), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(target), "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "one"],
        check=True,
    )
    output = tmp_path / "hunt_pipeline_out" / "run-old"
    appmap = _write_appmap_run(
        output / "appmap" / "run-old", target_path=target, mapped_at="2099-05-15T22:00:00Z", surfaces=[]
    )
    _write_plan(output, target_path=target, appmap_root=appmap)
    return target, appmap


def _resolve(tmp_path: Path, target: Path, **overrides):
    return resolve_appmap_run(
        **{
            "appmap_run": None,
            "program": "demo",
            "target_path": target,
            "target_kind": "electron",
            "output_root": tmp_path / "hunt_pipeline_out" / "run-new",
            "run_id": "run-new",
            **overrides,
        }
    )


def test_uncommitted_source_change_is_not_served_from_the_old_map(tmp_path: Path) -> None:
    target, _ = _mapped_folder(tmp_path)
    assert _resolve(tmp_path, target).decision.action == "reuse"
    assert _resolve(tmp_path, target, target_kind="apk").decision.reason == "prior map used target kind electron"

    (target / "src" / "main.js").write_text("one(); addedLater()\n", encoding="utf-8")

    decision = _resolve(tmp_path, target).decision
    assert (decision.action, decision.reason) == ("remap", "target fingerprint changed")


def test_map_without_a_usable_fingerprint_is_not_reused(tmp_path: Path) -> None:
    target, appmap = _mapped_folder(tmp_path)
    plan_path = tmp_path / "hunt_pipeline_out" / "run-old" / "pipeline_plan.json"
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    for metadata in ({**plan["appmap_source"]["map_cache_metadata"], "source_fingerprint": "git:abc"}, None):
        plan["appmap_source"]["map_cache_metadata"] = metadata
        plan_path.write_text(json.dumps(plan), encoding="utf-8")

        decision = _resolve(tmp_path, target).decision
        assert decision.action == "remap"
        assert decision.reason == "can't tell if the target changed since the prior map"
    assert json.loads((appmap / "map_cache.json").read_text(encoding="utf-8"))["source_fingerprint"] == ""


def test_explicit_map_says_when_it_does_not_fit_the_target(tmp_path: Path) -> None:
    target, appmap = _mapped_folder(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    old = _write_appmap_run(tmp_path / "old-map", target_path=target, mapped_at="2000-01-01T00:00:00Z", surfaces=[])

    unknown = _resolve(tmp_path, target, appmap_run=appmap).decision
    assert unknown.reason == "explicit appmap run supplied; can't tell if the target changed since"
    assert f"it maps {target}, not this target" in _resolve(tmp_path, other, appmap_run=appmap).decision.reason
    stale = _resolve(tmp_path, target, appmap_run=old).decision
    assert stale.stale is True and "mapped 2000-01-01T00:00:00Z, which is stale" in stale.reason


def test_explicit_map_path_with_no_map_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="no surfaces.jsonl"):
        _resolve(tmp_path, tmp_path, appmap_run=tmp_path / "typo")
    assert not (tmp_path / "typo").exists()


def test_write_map_diff_reports_new_changed_removed_surfaces(tmp_path: Path) -> None:
    target = tmp_path / "target.js"
    target.write_text("console.log('v1')\n", encoding="utf-8")
    previous_root = _write_appmap_run(
        tmp_path / "previous",
        target_path=target,
        mapped_at="2099-05-15T22:00:00Z",
        surfaces=[
            {"id": "S1", "kind": "ipc", "file": "src/main.js", "line": 10, "snippet": "old"},
            {"id": "S2", "kind": "rendering", "file": "src/view.js", "line": 20},
        ],
    )
    current_root = _write_appmap_run(
        tmp_path / "current",
        target_path=target,
        mapped_at="2099-05-15T23:00:00Z",
        surfaces=[
            {"id": "SX", "kind": "ipc", "file": "src/main.js", "line": 10, "snippet": "new"},
            {"id": "S3", "kind": "storage", "file": "src/store.js", "line": 30},
        ],
        run_id="run-2",
    )

    diff_path = write_map_diff(
        previous_appmap_root=previous_root,
        current_appmap_root=current_root,
        output_path=tmp_path / "map_diff.json",
        previous_metadata=ensure_map_cache_metadata(previous_root, target_path=target),
        current_metadata=ensure_map_cache_metadata(current_root, target_path=target),
    )
    payload = json.loads(diff_path.read_text(encoding="utf-8"))

    assert payload["counts"] == {"new": 1, "changed": 1, "removed": 1, "unchanged": 0}
    assert payload["new_surfaces"][0]["kind"] == "storage"
    assert payload["changed_surfaces"][0]["identity"].startswith("ipc|src/main.js|10")
    assert payload["removed_surfaces"][0]["kind"] == "rendering"


def test_find_latest_prior_map_ignores_current_output_root(tmp_path: Path) -> None:
    target = tmp_path / "target.js"
    target.write_text("console.log('v1')\n", encoding="utf-8")
    old_output = tmp_path / "hunt_pipeline_out" / "run-old"
    new_output = tmp_path / "hunt_pipeline_out" / "run-new"
    old_appmap = _write_appmap_run(old_output / "appmap" / "run-old", target_path=target, mapped_at="2099-05-15T22:00:00Z", surfaces=[])
    new_appmap = _write_appmap_run(new_output / "appmap" / "run-new", target_path=target, mapped_at="2099-05-15T23:00:00Z", surfaces=[], run_id="run-new")
    _write_plan(old_output, target_path=target, appmap_root=old_appmap)
    _write_plan(new_output, target_path=target, appmap_root=new_appmap)

    prior = find_latest_prior_map(tmp_path / "hunt_pipeline_out", target_path=target, exclude_output_root=new_output)

    assert prior is not None
    assert prior["output_root"] == old_output
