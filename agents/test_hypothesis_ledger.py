from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "agents" / "hypothesis_ledger.py"


def run_cli(tmp_path: Path, *args: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(CLI), "--root", str(tmp_path), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": ""},
        check=True,
    )
    return json.loads(result.stdout)


def run_cli_result(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), "--root", str(tmp_path), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": ""},
    )


def prepare_mapstore_root(tmp_path: Path, program: str) -> None:
    lane_root = tmp_path / "web_bounty" / program / "web"
    recon_root = lane_root / "recon"
    recon_root.mkdir(parents=True)
    for name in ("context", "notes", "ledgers", "reports"):
        (lane_root / name).mkdir(parents=True, exist_ok=True)
    profile = {
        "program": program,
        "family": "web_bounty",
        "lane": "web",
        "root_mode": "shared-default",
        "base_root": str(tmp_path),
        "family_root": str(tmp_path / "web_bounty"),
        "program_root": str(tmp_path / "web_bounty" / program),
        "canonical_root": str(lane_root),
        "reports_root": str(lane_root / "reports"),
        "ledger_root": str(lane_root / "ledgers"),
        "working_root": str(lane_root / "working"),
        "context_root": str(lane_root / "context"),
        "notes_root": str(lane_root / "notes"),
        "shared_root": str(tmp_path / "web_bounty" / program / "shared"),
        "recon_root": str(recon_root),
        "input_root": "",
        "allow_lane_autocreate": True,
    }
    (lane_root / "context" / "target_profile.json").write_text(json.dumps(profile), encoding="utf-8")


def test_cli_captures_private_hypothesis_and_exposes_only_owner_view(tmp_path):
    created = run_cli(
        tmp_path,
        "create", "demo",
        "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Signed URL export worker", "--surface", "export",
        "--url", "https://app.example/export", "--tag", "worker", "--tag", "pdf",
    )

    owner_view = run_cli(tmp_path, "list", "demo", "--agent-id", "agent-a", "--run-id", "run-a", "--surface", "export")
    other_view = run_cli(tmp_path, "list", "demo", "--agent-id", "agent-b", "--run-id", "run-b")
    checkpoint = run_cli(tmp_path, "continuation", "demo", "--agent-id", "agent-a", "--run-id", "run-a", "--surface", "export")

    assert owner_view["hypotheses"][0]["id"] == created["id"]
    assert other_view == {"hypotheses": []}
    assert checkpoint == {"private_unresolved_count": 1, "active_count": 0, "surface": "export"}


def test_cli_model_less_hypothesis_omits_optional_reviewer_tag(tmp_path):
    created = run_cli(
        tmp_path, "create", "demo", "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Model-less export question", "--surface", "export",
    )
    owner_view = run_cli(
        tmp_path, "list", "demo", "--agent-id", "agent-a", "--run-id", "run-a", "--surface", "export",
    )

    assert "ai_reviewed_by" not in created
    assert "ai_reviewed_by" not in owner_view["hypotheses"][0]


def test_cli_can_transition_an_owned_hypothesis_to_active(tmp_path):
    created = run_cli(
        tmp_path, "create", "demo", "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Signed URL export worker", "--surface", "export",
    )

    active = run_cli(
        tmp_path, "transition", "demo", created["id"], "--agent-id", "agent-a", "--run-id", "run-a", "--status", "active",
    )
    checkpoint = run_cli(tmp_path, "continuation", "demo", "--agent-id", "agent-a", "--run-id", "run-a", "--surface", "export")

    assert active["status"] == "active"
    assert checkpoint == {"private_unresolved_count": 1, "active_count": 1, "surface": "export"}


def test_cli_lead_followup_returns_released_context_without_broadening_list(tmp_path):
    created = run_cli(
        tmp_path, "create", "demo", "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Export worker authorization seam", "--surface", "export",
        "--lead-id", "lead-export-worker",
    )

    released = run_cli(
        tmp_path, "release", "demo", created["id"],
        "--agent-id", "agent-a", "--run-id", "run-a",
    )
    ordinary_list = run_cli(tmp_path, "list", "demo", "--agent-id", "agent-b", "--run-id", "run-b")
    result = subprocess.run(
        [
            sys.executable, str(CLI), "--root", str(tmp_path), "lead-followup", "demo",
            "--agent-id", "agent-b", "--run-id", "run-b", "--lead-id", "lead-export-worker",
        ],
        cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""},
    )

    assert released["context_state"] == "released"
    assert ordinary_list == {"hypotheses": []}
    assert result.returncode != 0
    assert "exact public MapStore lead ID/path" in json.loads(result.stdout)["error"]
    assert "Traceback" not in result.stderr


def test_cli_lead_followup_requires_a_public_lead_and_returns_its_card(tmp_path):
    program = "demo"
    prepare_mapstore_root(tmp_path, program)
    lead_result = subprocess.run(
        [
            sys.executable, str(ROOT / "agents" / "leads.py"), "create",
            "--program", program, "--root", str(tmp_path), "--relative-id",
            "--class", "authz", "--surface", "export", "--title", "Export authorization seam",
            "--observed-basis", "Owned export starts a worker.",
            "--candidate-chain", "export -> worker -> authorization boundary",
            "--exact-unknown", "Whether the worker rechecks authorization.",
            "--next-discriminator", "Owned two-account export comparison.",
            "--evidence-ref", "mapstore:export-worker",
        ],
        cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}, check=True,
    )
    lead_id = lead_result.stdout.strip()
    created = run_cli(
        tmp_path, "create", program, "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Worker authorization branch", "--surface", "export", "--lead-id", lead_id,
    )
    run_cli(tmp_path, "release", program, created["id"], "--agent-id", "agent-a", "--run-id", "run-a")

    followup = run_cli(
        tmp_path, "lead-followup", program, "--agent-id", "agent-b", "--run-id", "run-b", "--lead-id", lead_id,
    )

    assert followup["lead"]["path"] == lead_id
    assert followup["lead"]["title"] == "Export authorization seam"
    assert [item["id"] for item in followup["hypotheses"]] == [created["id"]]


def test_cli_lead_followup_follows_a_lead_that_was_created_again(tmp_path):
    program = "demo"
    prepare_mapstore_root(tmp_path, program)

    def create_lead(basis: str) -> str:
        return subprocess.run(
            [
                sys.executable, str(ROOT / "agents" / "leads.py"), "create", "--program", program,
                "--root", str(tmp_path), "--relative-id", "--class", "authz", "--surface", "export",
                "--title", "Export authorization seam", "--observed-basis", basis, "--candidate-chain", "c",
                "--exact-unknown", "q", "--next-discriminator", "n", "--evidence-ref", "e",
            ],
            cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}, check=True,
        ).stdout.strip()

    owner = ("--agent-id", "agent-a", "--run-id", "run-a")
    lead_ids, expected = [], []
    for basis in ("first", "second", "third"):
        lead_ids.append(create_lead(basis))
        created = run_cli(tmp_path, "create", program, *owner, "--title", basis, "--surface", "export",
                          "--lead-id", lead_ids[-1])
        run_cli(tmp_path, "release", program, created["id"], *owner)
        expected.append(created["id"])

    for asked in (lead_ids[-1], lead_ids[0]):
        followup = run_cli(tmp_path, "lead-followup", program, "--agent-id", "agent-b", "--run-id", "run-b",
                           "--lead-id", asked)
        assert followup["lead"]["path"] == lead_ids[-1]
        assert sorted(item["id"] for item in followup["hypotheses"]) == sorted(expected)


def test_cli_lead_followup_canonicalizes_relative_storage_for_legacy_absolute_lookup(tmp_path):
    program = "demo"
    prepare_mapstore_root(tmp_path, program)
    lead_result = subprocess.run(
        [
            sys.executable, str(ROOT / "agents" / "leads.py"), "create",
            "--program", program, "--root", str(tmp_path), "--relative-id",
            "--class", "authz", "--surface", "export", "--title", "Export authorization seam",
            "--observed-basis", "Owned export starts a worker.",
            "--candidate-chain", "export -> worker -> authorization boundary",
            "--exact-unknown", "Whether the worker rechecks authorization.",
            "--next-discriminator", "Owned two-account export comparison.",
            "--evidence-ref", "mapstore:export-worker",
        ],
        cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}, check=True,
    )
    relative_lead_id = lead_result.stdout.strip()
    absolute_lead_id = str(tmp_path / "web_bounty" / program / "web" / "recon" / "maps" / relative_lead_id)
    legacy_created = run_cli(
        tmp_path, "create", program, "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Legacy worker authorization branch", "--surface", "export", "--lead-id", absolute_lead_id,
    )
    run_cli(tmp_path, "release", program, legacy_created["id"], "--agent-id", "agent-a", "--run-id", "run-a")
    created = run_cli(
        tmp_path, "create", program, "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Worker authorization branch", "--surface", "export", "--lead-id", relative_lead_id,
    )
    run_cli(tmp_path, "release", program, created["id"], "--agent-id", "agent-a", "--run-id", "run-a")

    absolute_followup = run_cli(
        tmp_path, "lead-followup", program, "--agent-id", "agent-b", "--run-id", "run-b", "--lead-id", absolute_lead_id,
    )
    relative_followup = run_cli(
        tmp_path, "lead-followup", program, "--agent-id", "agent-b", "--run-id", "run-b", "--lead-id", relative_lead_id,
    )

    assert absolute_followup["lead"]["path"] == relative_lead_id
    expected_ids = [legacy_created["id"], created["id"]]
    assert [item["id"] for item in absolute_followup["hypotheses"]] == expected_ids
    assert [item["id"] for item in relative_followup["hypotheses"]] == expected_ids


def test_leads_create_preserves_legacy_absolute_path_output(tmp_path):
    program = "demo"
    prepare_mapstore_root(tmp_path, program)

    result = subprocess.run(
        [
            sys.executable, str(ROOT / "agents" / "leads.py"), "create",
            "--program", program, "--root", str(tmp_path),
            "--class", "authz", "--surface", "export", "--title", "Export authorization seam",
            "--observed-basis", "Owned export starts a worker.",
            "--candidate-chain", "export -> worker -> authorization boundary",
            "--exact-unknown", "Whether the worker rechecks authorization.",
            "--next-discriminator", "Owned two-account export comparison.",
            "--evidence-ref", "mapstore:export-worker",
        ],
        cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}, check=True,
    )

    absolute_path = result.stdout.strip()
    assert Path(absolute_path).is_absolute()

    updated = subprocess.run(
        [
            sys.executable, str(ROOT / "agents" / "leads.py"), "update-status",
            "--program", program, "--root", str(tmp_path), "--path", absolute_path,
            "--status", "needs_recheck", "--reason", "fixture pending",
        ],
        cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}, check=True,
    )

    assert not Path(updated.stdout.strip()).is_absolute()


def test_cli_lead_followup_accepts_legacy_absolute_lead_path(tmp_path):
    program = "demo"
    prepare_mapstore_root(tmp_path, program)
    lead_result = subprocess.run(
        [
            sys.executable, str(ROOT / "agents" / "leads.py"), "create",
            "--program", program, "--root", str(tmp_path), "--relative-id",
            "--class", "authz", "--surface", "export", "--title", "Export authorization seam",
            "--observed-basis", "Owned export starts a worker.",
            "--candidate-chain", "export -> worker -> authorization boundary",
            "--exact-unknown", "Whether the worker rechecks authorization.",
            "--next-discriminator", "Owned two-account export comparison.",
            "--evidence-ref", "mapstore:export-worker",
        ],
        cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}, check=True,
    )
    relative_lead_id = lead_result.stdout.strip()
    legacy_absolute_lead_id = str(tmp_path / "web_bounty" / program / "web" / "recon" / "maps" / relative_lead_id)
    created = run_cli(
        tmp_path, "create", program, "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Worker authorization branch", "--surface", "export", "--lead-id", legacy_absolute_lead_id,
    )
    run_cli(tmp_path, "release", program, created["id"], "--agent-id", "agent-a", "--run-id", "run-a")

    followup = run_cli(
        tmp_path, "lead-followup", program, "--agent-id", "agent-b", "--run-id", "run-b", "--lead-id", legacy_absolute_lead_id,
    )

    assert followup["lead"]["path"] == relative_lead_id
    assert [item["id"] for item in followup["hypotheses"]] == [created["id"]]


def test_cli_peer_surface_review_is_explicit_and_limited_to_the_exact_surface_url(tmp_path):
    program = "demo"
    peer_match = run_cli(
        tmp_path, "create", program, "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Matching export peer", "--surface", "export",
        "--url", "https://app.example/export", "--tag", "worker",
    )
    run_cli(
        tmp_path, "create", program, "--agent-id", "agent-b", "--run-id", "run-b",
        "--title", "Different export URL", "--surface", "export",
        "--url", "https://app.example/other", "--tag", "worker",
    )
    run_cli(
        tmp_path, "create", program, "--agent-id", "agent-c", "--run-id", "run-c",
        "--title", "Different surface", "--surface", "billing",
        "--url", "https://app.example/export", "--tag", "worker",
    )

    private_list = run_cli(tmp_path, "list", program, "--agent-id", "agent-d", "--run-id", "run-d")
    missing_scope = run_cli_result(
        tmp_path, "peer-surface-review", program, "--agent-id", "agent-d", "--run-id", "run-d",
    )
    wrong_intent = run_cli_result(
        tmp_path, "peer-surface-review", program, "--agent-id", "agent-d", "--run-id", "run-d",
        "--surface", "export", "--url", "https://app.example/export", "--review-intent", "wrong",
    )
    invalid_limit = run_cli_result(
        tmp_path, "peer-surface-review", program, "--agent-id", "agent-d", "--run-id", "run-d",
        "--surface", "export", "--url", "https://app.example/export",
        "--review-intent", "current-surface-peer-history", "--limit", "51",
    )
    reviewed = run_cli(
        tmp_path, "peer-surface-review", program, "--agent-id", "agent-d", "--run-id", "run-d",
        "--surface", "export", "--url", "https://app.example/export",
        "--review-intent", "current-surface-peer-history", "--tag", "worker", "--limit", "1",
    )

    assert private_list == {"hypotheses": []}
    assert missing_scope.returncode != 0
    assert wrong_intent.returncode != 0
    assert invalid_limit.returncode != 0
    assert reviewed["review_scope"] == "peer-current-surface"
    assert reviewed["review_intent"] == "current-surface-peer-history"
    assert reviewed["query"] == {
        "surface": "export", "url": "https://app.example/export", "tags": ["worker"],
        "statuses": ["active", "blocked", "candidate", "deferred", "queued"],
    }
    assert reviewed["limit"] == 1
    assert reviewed["returned_count"] == 1
    assert reviewed["total_matching_count"] == 1
    assert [item["id"] for item in reviewed["results"]] == [peer_match["id"]]
    assert reviewed["has_more"] is False
    assert reviewed["cursor"] is None


def test_cli_operator_app_review_requires_explicit_operator_request_and_intent(tmp_path):
    program = "demo"
    first = run_cli(
        tmp_path, "create", program, "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Export peer", "--surface", "export", "--url", "https://app.example/export",
    )
    second = run_cli(
        tmp_path, "create", program, "--agent-id", "agent-b", "--run-id", "run-b",
        "--title", "Billing peer", "--surface", "billing", "--url", "https://app.example/billing",
    )

    missing_request = run_cli_result(
        tmp_path, "operator-app-review", program, "--agent-id", "operator", "--run-id", "review-1",
        "--operator-intent", "application-thinking-review",
    )
    wrong_intent = run_cli_result(
        tmp_path, "operator-app-review", program, "--agent-id", "operator", "--run-id", "review-1",
        "--operator-request-id", "operator-request-7", "--operator-intent", "wrong",
    )
    invalid_limit = run_cli_result(
        tmp_path, "operator-app-review", program, "--agent-id", "operator", "--run-id", "review-1",
        "--operator-request-id", "operator-request-7", "--operator-intent", "application-thinking-review",
        "--limit", "101",
    )
    reviewed = run_cli(
        tmp_path, "operator-app-review", program, "--agent-id", "operator", "--run-id", "review-1",
        "--operator-request-id", "operator-request-7", "--operator-intent", "application-thinking-review",
        "--limit", "2",
    )

    assert missing_request.returncode != 0
    assert wrong_intent.returncode != 0
    assert invalid_limit.returncode != 0
    assert reviewed["review_scope"] == "operator-app-wide"
    assert reviewed["operator_request_id"] == "operator-request-7"
    assert reviewed["operator_intent"] == "application-thinking-review"
    assert reviewed["query"] == {"statuses": ["active", "blocked", "candidate", "deferred", "queued"]}
    assert reviewed["limit"] == 2
    assert reviewed["returned_count"] == 2
    assert reviewed["total_matching_count"] == 2
    assert {item["id"] for item in reviewed["results"]} == {first["id"], second["id"]}
    assert reviewed["surface_counts"] == {"billing": 1, "export": 1}
    assert reviewed["has_more"] is False
    assert reviewed["cursor"] is None


def test_cli_link_lead_lets_the_owner_release_an_unlinked_branch(tmp_path):
    # PC-20261126-202305-e26c1d89 (needs bounty-core with HypothesisLedger.link_lead)
    import pytest

    core = os.environ.get("BOUNTY_CORE_TEST_SOURCE", "")
    env = {**os.environ, "PYTHONPATH": core}
    probe = "import bounty_core.hypothesis_ledger as h; print(hasattr(h.HypothesisLedger, 'link_lead'))"
    if subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, env=env).stdout.strip() != "True":
        pytest.skip("installed bounty-core predates link_lead; set BOUNTY_CORE_TEST_SOURCE to verify")

    def cli(*args: str) -> dict:
        result = subprocess.run([sys.executable, str(CLI), "--root", str(tmp_path), *args], cwd=ROOT,
                                capture_output=True, text=True, env=env, check=True)
        return json.loads(result.stdout)

    program = "demo"
    prepare_mapstore_root(tmp_path, program)
    lead_id = subprocess.run(
        [
            sys.executable, str(ROOT / "agents" / "leads.py"), "create",
            "--program", program, "--root", str(tmp_path), "--relative-id",
            "--class", "authz", "--surface", "export", "--title", "Export authorization seam",
            "--observed-basis", "Owned export starts a worker.",
            "--candidate-chain", "export -> worker -> authorization boundary",
            "--exact-unknown", "Whether the worker rechecks authorization.",
            "--next-discriminator", "Owned two-account export comparison.",
            "--evidence-ref", "mapstore:export-worker",
        ],
        cwd=ROOT, capture_output=True, text=True, env=env, check=True,
    ).stdout.strip()
    created = cli("create", program, "--agent-id", "agent-a", "--run-id", "run-a",
                  "--title", "Unlinked branch", "--surface", "export")
    linked = cli("link-lead", program, created["id"], "--agent-id", "agent-a", "--run-id", "run-a", "--lead-id", lead_id)
    assert linked["lead_id"] == lead_id
    cli("release", program, created["id"], "--agent-id", "agent-a", "--run-id", "run-a")
    followup = cli("lead-followup", program, "--agent-id", "agent-b", "--run-id", "run-b", "--lead-id", lead_id)
    assert [item["id"] for item in followup["hypotheses"]] == [created["id"]]


def test_cli_ownership_refusal_is_json_with_a_remedy_not_a_traceback(tmp_path):
    program = "demo"
    parent = run_cli(
        tmp_path, "create", program, "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Parent", "--surface", "export", "--url", "https://app.example/export",
    )
    child = run_cli_result(
        tmp_path, "create", program, "--agent-id", "agent-b", "--run-id", "run-b",
        "--title", "Child", "--surface", "export", "--url", "https://app.example/export",
        "--parent-id", parent["id"],
    )
    assert child.returncode == 3
    assert "Traceback" not in child.stderr
    payload = json.loads(child.stdout)
    assert payload["error_type"] == "PermissionError"
    assert "only a live parent owner may create a child" in payload["error"]
    assert "omit --parent-id" in payload["remedy"]

    missing = run_cli_result(
        tmp_path, "complete", program, "H-000000000000", "--agent-id", "agent-a", "--run-id", "run-a",
    )
    assert missing.returncode == 1
    assert "Traceback" not in missing.stderr
    assert json.loads(missing.stdout) == {
        "error": "hypothesis not found: H-000000000000", "error_type": "KeyError",
    }


def test_cli_stale_owner_refusal_names_heartbeat(tmp_path):
    program = "demo"
    created = run_cli(
        tmp_path, "create", program, "--ttl-seconds", "1", "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Stale", "--surface", "export", "--url", "https://app.example/export",
    )
    import time
    time.sleep(1.2)
    stale = run_cli_result(
        tmp_path, "complete", program, created["id"],
        "--agent-id", "agent-a", "--run-id", "run-a",
    )
    assert stale.returncode == 3
    payload = json.loads(stale.stdout)
    assert payload["error"].startswith("stale owners cannot complete")
    assert "heartbeat" in payload["remedy"]


def test_cli_accepts_store_options_after_the_subcommand(tmp_path):
    # run_cli puts --root first; --family/--lane here follow the subcommand.
    created = run_cli(
        tmp_path, "create", "demo", "--family", "web_bounty", "--lane", "api",
        "--agent-id", "agent-a", "--run-id", "run-a",
        "--title", "Placement", "--surface", "export", "--url", "https://app.example/export",
    )
    assert (tmp_path / "web_bounty" / "demo" / "api" / "hypotheses" / "hypothesis_ledger.sqlite").is_file()
    listed = subprocess.run(
        [sys.executable, str(CLI), "list", "demo", "--root", str(tmp_path), "--lane", "api",
         "--agent-id", "agent-a", "--run-id", "run-a"],
        cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}, check=True,
    )
    assert [item["id"] for item in json.loads(listed.stdout)["hypotheses"]] == [created["id"]]
    # a global value given before the subcommand is not reset by the subcommand's defaults
    before = run_cli(
        tmp_path, "--lane", "api", "list", "demo", "--agent-id", "agent-a", "--run-id", "run-a",
    )
    assert [item["id"] for item in before["hypotheses"]] == [created["id"]]
