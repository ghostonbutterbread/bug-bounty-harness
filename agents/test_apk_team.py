"""Focused tests for APK team orchestration."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from agents import apk_team
from agents.base_team.apk_compat import load_findings, run_agent_session
from agents.base_team.findings import extract_findings_from_log


class FakeProcess:
    returncode = 0

    def wait(self, timeout=None) -> int:
        return 0


class ApkTeamOutputRootTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.tmp = Path(self.tempdir.name)

    def test_explicit_output_root_is_forwarded_to_storage_and_review(self) -> None:
        explicit_root = self.tmp / "explicit-root"
        expected_root = explicit_root.expanduser().resolve(strict=False)
        storage = SimpleNamespace(
            family="binaries",
            lane="apk",
            lane_root=self.tmp / "storage" / "lane",
            reports_root=self.tmp / "storage" / "reports",
            ledgers_root=self.tmp / "storage" / "ledgers",
            context_root=self.tmp / "storage" / "context",
            working_root=self.tmp / "storage" / "work",
        )
        registry = SimpleNamespace(
            extracted_root=self.tmp / "extracted-apk",
            registry_path=self.tmp / "surface_registry.json",
            payload={"package_name": "com.example.app", "version_name": "1.2.3", "stats": {}},
            record_progressive_finding=Mock(),
        )
        ledger = SimpleNamespace(
            path=storage.ledgers_root / "ledger.json",
            get_class_context=Mock(return_value=""),
            update=Mock(),
            run_id="run-1",
        )
        finding = {
            "fid": "D01",
            "type": "exec-sink-reachability",
            "file": "src/Main.java",
            "description": "Reviewed finding.",
        }
        original_finding = dict(finding)

        with (
            patch.object(apk_team, "SubagentLogger", None),
            patch.object(apk_team, "BountyMemory", None),
            patch.object(apk_team, "resolve_team_storage", return_value=storage) as resolve_mock,
            patch.object(
                apk_team,
                "build_surface_registry",
                return_value={"surface_registry_path": str(registry.registry_path)},
            ),
            patch.object(apk_team.ApkSurfaceRegistry, "load", return_value=registry),
            patch.object(
                apk_team,
                "get_snapshot_identity",
                return_value={"snapshot_id": "snap-1", "version_label": "1.2.3"},
            ),
            patch.object(apk_team, "create_team_ledger_from_storage", return_value=ledger),
            patch.object(apk_team, "DynamicAgentBuilder") as builder_cls,
            patch.object(apk_team, "_select_profiles", return_value=[]),
            patch.object(apk_team, "load_findings", return_value=[finding]),
            patch.object(apk_team, "stage2_ghost_review", return_value=([finding], [], [])) as review_mock,
            patch.object(apk_team, "update_team_finding", return_value=finding) as update_mock,
            patch.object(apk_team, "pretty_print_findings"),
        ):
            builder_cls.return_value.run.return_value = []

            apk_team.orchestrate_apk_team(
                "Example Program",
                str(self.tmp / "example.apk"),
                output_root=explicit_root,
            )

        self.assertEqual(resolve_mock.call_args.kwargs["output_root"], expected_root)
        self.assertIsNone(resolve_mock.call_args.kwargs["target_kind"])
        self.assertEqual(resolve_mock.call_args.kwargs["target_path"], str(self.tmp / "example.apk"))
        self.assertEqual(review_mock.call_args.kwargs["output_root"], expected_root)
        update_mock.assert_called_once()
        self.assertEqual(update_mock.call_args.args[0], "Example_Program")
        updated_finding = update_mock.call_args.args[1]
        for key, value in original_finding.items():
            self.assertEqual(updated_finding[key], value)
        self.assertEqual(update_mock.call_args.kwargs["root_override"], expected_root)
        self.assertEqual(update_mock.call_args.kwargs["family"], "binaries")
        self.assertEqual(update_mock.call_args.kwargs["lane"], "apk")
        self.assertFalse(update_mock.call_args.kwargs["write_report"])
        self.assertTrue(update_mock.call_args.kwargs["refresh"])
        ledger.update.assert_not_called()

    def test_apk_load_findings_preserves_reserved_fid(self) -> None:
        findings_path = self.tmp / "findings.jsonl"
        findings_path.write_text(
            '{"agent":"provider-agent","class_name":"provider","description":"Reviewed finding.",'
            '"fid":"D01","file":"AndroidManifest.xml","severity":"HIGH","type":"exported-provider"}\n',
            encoding="utf-8",
        )

        self.assertEqual(load_findings(findings_path)[0]["fid"], "D01")

    def test_apk_agent_session_reserves_before_queueing_raw_jsonl(self) -> None:
        findings_path = self.tmp / "findings.jsonl"
        raw = {"type": "exported-provider", "file": "AndroidManifest.xml", "severity": "HIGH"}
        reserved = {**raw, "fid": "D01", "snapshot_id": "snap-1"}
        ledger = SimpleNamespace(check=Mock(return_value=(False, "D01", reserved)))
        session = SimpleNamespace(
            process=FakeProcess(),
            log_path=self.tmp / "agent.log",
            profile=SimpleNamespace(key="provider-agent"),
            workspace=self.tmp / "workspace",
            skip_ledger=False,
        )
        session.log_path.write_text("{}\n", encoding="utf-8")
        session.workspace.mkdir()

        exit_code = run_agent_session(
            session,
            findings_path,
            ledger,
            extract_findings_from_log=Mock(return_value=[raw]),
        )

        self.assertEqual(exit_code, 0)
        ledger.check.assert_called_once_with(raw)
        queued = findings_path.read_text(encoding="utf-8")
        self.assertIn('"fid": "D01"', queued)
        self.assertFalse(hasattr(ledger, "add_or_update"))

    def test_apk_agent_session_accepts_shared_extract_findings_callback(self) -> None:
        findings_path = self.tmp / "findings.jsonl"
        raw = {
            "class_name": "provider",
            "description": "Reviewed finding.",
            "file": "AndroidManifest.xml",
            "severity": "HIGH",
            "type": "exported-provider",
        }
        reserved = {**raw, "fid": "D01", "snapshot_id": "snap-1"}
        ledger = SimpleNamespace(check=Mock(return_value=(False, "D01", reserved)))
        session = SimpleNamespace(
            process=FakeProcess(),
            log_path=self.tmp / "agent.log",
            profile=SimpleNamespace(key="provider-agent"),
            workspace=self.tmp / "workspace",
            skip_ledger=False,
        )
        session.log_path.write_text(json.dumps(raw) + "\n", encoding="utf-8")
        session.workspace.mkdir()

        exit_code = run_agent_session(
            session,
            findings_path,
            ledger,
            extract_findings_from_log=extract_findings_from_log,
        )

        self.assertEqual(exit_code, 0)
        ledger.check.assert_called_once()
        queued = load_findings(findings_path)
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]["agent"], "provider-agent")
        self.assertEqual(queued[0]["fid"], "D01")

    def test_chainer_invocation_uses_canonical_reports_output(self) -> None:
        storage = SimpleNamespace(
            family="binaries",
            lane="apk",
            lane_root=self.tmp / "storage" / "lane",
            reports_root=self.tmp / "storage" / "reports",
            ledgers_root=self.tmp / "storage" / "ledgers",
            context_root=self.tmp / "storage" / "context",
            working_root=self.tmp / "storage" / "work",
        )
        registry = SimpleNamespace(
            extracted_root=self.tmp / "extracted-apk",
            registry_path=self.tmp / "surface_registry.json",
            payload={"package_name": "com.example.app", "version_name": "1.2.3", "stats": {}},
            record_progressive_finding=Mock(),
        )
        ledger = SimpleNamespace(
            path=storage.ledgers_root / "ledger.json",
            get_class_context=Mock(return_value=""),
            update=Mock(),
            run_id="run-1",
        )
        finding = {
            "fid": "D01",
            "type": "exec-sink-reachability",
            "file": "src/Main.java",
            "description": "Requires prior XSS to reach a command sink.",
        }
        run_chainer = Mock(return_value={"findings": 1, "developed": 1, "failed": {}})

        with (
            patch.object(apk_team, "SubagentLogger", None),
            patch.object(apk_team, "BountyMemory", None),
            patch.object(apk_team, "resolve_team_storage", return_value=storage),
            patch.object(
                apk_team,
                "build_surface_registry",
                return_value={"surface_registry_path": str(registry.registry_path)},
            ),
            patch.object(apk_team.ApkSurfaceRegistry, "load", return_value=registry),
            patch.object(
                apk_team,
                "get_snapshot_identity",
                return_value={"snapshot_id": "snap-1", "version_label": "1.2.3"},
            ),
            patch.object(apk_team, "create_team_ledger_from_storage", return_value=ledger),
            patch.object(apk_team, "DynamicAgentBuilder") as builder_cls,
            patch.object(apk_team, "_select_profiles", return_value=[]),
            patch.object(apk_team, "load_findings", return_value=[finding]),
            patch.object(apk_team, "stage2_ghost_review", return_value=([finding], [], [])),
            patch.object(apk_team, "update_team_finding", return_value=finding),
            patch.object(apk_team, "build_chain_graph", return_value={"nodes": [], "edges": []}),
            patch.object(apk_team, "get_chainable_findings", return_value=[finding]),
            patch.object(apk_team.chainer, "run_chainer", run_chainer),
            patch.object(apk_team, "pretty_print_findings"),
        ):
            builder_cls.return_value.run.return_value = []

            apk_team.orchestrate_apk_team("Example Program", str(self.tmp / "example.apk"), chain=True)

        chainer_args = run_chainer.call_args.args[0]
        self.assertEqual(
            chainer_args[chainer_args.index("--output-dir") + 1],
            str(storage.reports_root / "chained"),
        )

    def test_raw_jsonl_findings_are_review_input_only(self) -> None:
        explicit_root = self.tmp / "explicit-root"
        expected_root = explicit_root.expanduser().resolve(strict=False)
        storage = SimpleNamespace(
            family="binaries",
            lane="apk",
            lane_root=self.tmp / "storage" / "lane",
            reports_root=self.tmp / "storage" / "reports",
            ledgers_root=self.tmp / "storage" / "ledgers",
            context_root=self.tmp / "storage" / "context",
            working_root=self.tmp / "storage" / "work",
        )
        registry = SimpleNamespace(
            extracted_root=self.tmp / "extracted-apk",
            registry_path=self.tmp / "surface_registry.json",
            payload={"package_name": "com.example.app", "version_name": "1.2.3", "stats": {}},
            record_progressive_finding=Mock(),
        )
        ledger = SimpleNamespace(
            path=storage.ledgers_root / "ledger.json",
            get_class_context=Mock(return_value=""),
            update=Mock(),
            run_id="run-1",
            root_override=expected_root,
        )
        raw_finding = {
            "fid": "RAW01",
            "type": "unreviewed-apk-jsonl-candidate",
            "file": "smali/com/example/MainActivity.smali",
            "description": "Loaded from raw findings.jsonl and rejected before persistence.",
        }

        with (
            patch.object(apk_team, "SubagentLogger", None),
            patch.object(apk_team, "BountyMemory", None),
            patch.object(apk_team, "resolve_team_storage", return_value=storage),
            patch.object(
                apk_team,
                "build_surface_registry",
                return_value={"surface_registry_path": str(registry.registry_path)},
            ),
            patch.object(apk_team.ApkSurfaceRegistry, "load", return_value=registry),
            patch.object(
                apk_team,
                "get_snapshot_identity",
                return_value={"snapshot_id": "snap-1", "version_label": "1.2.3"},
            ),
            patch.object(apk_team, "create_team_ledger_from_storage", return_value=ledger),
            patch.object(apk_team, "DynamicAgentBuilder") as builder_cls,
            patch.object(apk_team, "_select_profiles", return_value=[]),
            patch.object(apk_team, "load_findings", return_value=[raw_finding]) as load_mock,
            patch.object(apk_team, "stage2_ghost_review", return_value=([], [], [])) as review_mock,
            patch.object(apk_team, "update_team_finding") as update_mock,
            patch.object(apk_team, "pretty_print_findings"),
            patch("bounty_core.ledger.add_finding") as add_finding_mock,
        ):
            builder_cls.return_value.run.return_value = []

            apk_team.orchestrate_apk_team(
                "Example Program",
                str(self.tmp / "example.apk"),
                output_root=explicit_root,
            )

        load_mock.assert_called_once()
        self.assertEqual(review_mock.call_args.args[0], [raw_finding])
        self.assertEqual(review_mock.call_args.kwargs["output_root"], expected_root)
        update_mock.assert_not_called()
        ledger.update.assert_not_called()
        add_finding_mock.assert_not_called()
        registry.record_progressive_finding.assert_not_called()

    def test_canonical_lane_root_output_root_does_not_nest_storage(self) -> None:
        lane_root = self.tmp / "Shared" / "binaries" / "Example_Program" / "apk"
        apk_path = lane_root / "input" / "example.apk"
        apk_path.parent.mkdir(parents=True)
        apk_path.write_text("placeholder\n", encoding="utf-8")
        registry = SimpleNamespace(
            extracted_root=self.tmp / "extracted-apk",
            registry_path=self.tmp / "surface_registry.json",
            payload={"package_name": "com.example.app", "version_name": "1.2.3", "stats": {}},
            record_progressive_finding=Mock(),
        )
        ledger = SimpleNamespace(
            path=lane_root / "ledgers" / "ledger.json",
            get_class_context=Mock(return_value=""),
            update=Mock(),
            run_id="run-1",
        )

        with (
            patch.object(Path, "home", return_value=self.tmp),
            patch.object(apk_team, "SubagentLogger", None),
            patch.object(apk_team, "BountyMemory", None),
            patch.object(
                apk_team,
                "build_surface_registry",
                return_value={"surface_registry_path": str(registry.registry_path)},
            ) as registry_mock,
            patch.object(apk_team.ApkSurfaceRegistry, "load", return_value=registry),
            patch.object(
                apk_team,
                "get_snapshot_identity",
                return_value={"snapshot_id": "snap-1", "version_label": "1.2.3"},
            ),
            patch.object(apk_team, "create_team_ledger_from_storage", return_value=ledger) as ledger_mock,
            patch.object(apk_team, "DynamicAgentBuilder") as builder_cls,
            patch.object(apk_team, "_select_profiles", return_value=[]),
            patch.object(apk_team, "load_findings", return_value=[]),
            patch.object(apk_team, "stage2_ghost_review", return_value=([], [], [])) as review_mock,
            patch.object(apk_team, "pretty_print_findings"),
        ):
            builder_cls.return_value.run.return_value = []

            apk_team.orchestrate_apk_team(
                "Example Program",
                str(apk_path),
                output_root=lane_root,
            )

        storage = ledger_mock.call_args.kwargs["storage"]
        self.assertEqual(storage.lane_root, lane_root)
        self.assertEqual(registry_mock.call_args.kwargs["output_root"], lane_root)
        self.assertEqual(review_mock.call_args.kwargs["output_root"], lane_root)
        self.assertFalse((lane_root / "binaries" / "Example_Program" / "apk").exists())

    def test_cli_accepts_target_identity_routing_flags(self) -> None:
        args = apk_team._parse_cli_args(
            [
                "Example Program",
                str(self.tmp / "example.apk"),
                "--target-kind",
                "apk",
                "--intent-text",
                "Android APK review",
                "--family",
                "binaries",
                "--lane",
                "apk",
            ]
        )

        self.assertEqual(args.target_kind, "apk")
        self.assertEqual(args.intent_text, "Android APK review")
        self.assertEqual(args.family, "binaries")
        self.assertEqual(args.lane, "apk")


    def _brainstorm_spec_text(self) -> str:
        return """# Brainstorm Spec: Example APK

## Metadata
- Program: Example Program
- Family: binaries
- Lane: apk
- Target kind: apk
- Target path: example.apk
- Created: 2026-05-01
- Status: active

## Target mental model
Example APK has exported components, WebViews, and content providers.

## Impact primitives
### P001 — Exported provider read primitive
- Source: `content://com.example.provider`
- Impact: exported provider can expose private app data
- Evidence: https://example.test/provider
- Status: active

## Hypotheses
### H001 — Exported provider reaches private files
- Status: untested
- Priority: high
- Surface: exported content provider
- Entry point: attacker calls content provider URI
- Expected chain: exported provider -> path confusion -> private file read
- Suggested agents:
  - apk-provider-private-file-read
- Tags: idor, content-provider, android
- Evidence:
  - https://example.test/provider

### H002 — WebView bridge reaches privileged action
- Status: untested
- Priority: medium
- Surface: WebView JavaScript bridge
- Entry point: attacker-controlled web content
- Expected chain: web content -> JavaScript bridge -> privileged Android action
- Suggested agents:
  - apk-webview-bridge-action
- Tags: xss, webview, android

## Coverage log
| Hypothesis | Agent | Status | Result | Linked FIDs | Run ID | Notes |
|---|---|---|---|---|---|---|
"""

    def _write_brainstorm_spec(self) -> Path:
        path = self.tmp / "brainstorm" / "spec.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self._brainstorm_spec_text(), encoding="utf-8")
        return path

    def _basic_apk_orchestrator_fixtures(self):
        storage = SimpleNamespace(
            family="binaries",
            lane="apk",
            lane_root=self.tmp / "storage" / "lane",
            reports_root=self.tmp / "storage" / "reports",
            ledgers_root=self.tmp / "storage" / "ledgers",
            context_root=self.tmp / "storage" / "context",
            working_root=self.tmp / "storage" / "work",
        )
        registry = SimpleNamespace(
            extracted_root=self.tmp / "extracted-apk",
            registry_path=self.tmp / "surface_registry.json",
            payload={"package_name": "com.example.app", "version_name": "1.2.3", "stats": {}},
            record_progressive_finding=Mock(),
        )
        ledger = SimpleNamespace(
            path=storage.ledgers_root / "ledger.json",
            get_class_context=Mock(return_value=""),
            update=Mock(),
            run_id="run-1",
        )
        return storage, registry, ledger

    def test_apk_brainstorm_only_selects_generated_profiles_and_summary(self) -> None:
        spec_path = self._write_brainstorm_spec()
        storage, registry, ledger = self._basic_apk_orchestrator_fixtures()
        ran_profiles: list[str] = []

        def fake_run(profile, **_kwargs):
            ran_profiles.append(profile.key)
            return profile, 0

        with (
            patch.object(apk_team, "SubagentLogger", None),
            patch.object(apk_team, "BountyMemory", None),
            patch.object(apk_team, "resolve_team_storage", return_value=storage),
            patch.object(apk_team, "build_surface_registry", return_value={"surface_registry_path": str(registry.registry_path)}),
            patch.object(apk_team.ApkSurfaceRegistry, "load", return_value=registry),
            patch.object(apk_team, "get_snapshot_identity", return_value={"snapshot_id": "snap-1", "version_label": "1.2.3"}),
            patch.object(apk_team, "create_team_ledger_from_storage", return_value=ledger),
            patch.object(apk_team, "DynamicAgentBuilder") as builder_cls,
            patch.object(apk_team, "_prepare_profile_bundle", return_value=({}, [], {})),
            patch.object(apk_team, "_run_single_profile", side_effect=fake_run),
            patch.object(apk_team, "load_findings", return_value=[]),
            patch.object(apk_team, "stage2_ghost_review", return_value=([], [], [])),
            patch.object(apk_team, "pretty_print_findings"),
        ):
            builder_cls.return_value.run.return_value = []
            summary = apk_team.orchestrate_apk_team(
                "Example Program",
                str(self.tmp / "example.apk"),
                brainstorm_spec=str(spec_path),
                brainstorm_only=True,
                brainstorm_hypothesis="H001",
            )

        self.assertEqual(ran_profiles, ["apk-provider-private-file-read"])
        self.assertEqual(summary["profiles_run"], ["apk-provider-private-file-read"])
        self.assertEqual(summary["brainstorm"]["hypotheses"], ["H001"])
        self.assertTrue(summary["brainstorm"]["only"])
        coverage_events = [
            json.loads(line)["event"]
            for line in (storage.lane_root / "brainstorm" / "coverage.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(coverage_events, ["hypothesis_loaded", "agent_queued"])


    def test_apk_brainstorm_only_selected_profile_filters_generated_profiles(self) -> None:
        spec_path = self._write_brainstorm_spec()
        storage, registry, ledger = self._basic_apk_orchestrator_fixtures()
        ran_profiles: list[str] = []

        def fake_run(profile, **_kwargs):
            ran_profiles.append(profile.key)
            return profile, 0

        with (
            patch.object(apk_team, "SubagentLogger", None),
            patch.object(apk_team, "BountyMemory", None),
            patch.object(apk_team, "resolve_team_storage", return_value=storage),
            patch.object(apk_team, "build_surface_registry", return_value={"surface_registry_path": str(registry.registry_path)}),
            patch.object(apk_team.ApkSurfaceRegistry, "load", return_value=registry),
            patch.object(apk_team, "get_snapshot_identity", return_value={"snapshot_id": "snap-1", "version_label": "1.2.3"}),
            patch.object(apk_team, "create_team_ledger_from_storage", return_value=ledger),
            patch.object(apk_team, "DynamicAgentBuilder") as builder_cls,
            patch.object(apk_team, "_prepare_profile_bundle", return_value=({}, [], {})),
            patch.object(apk_team, "_run_single_profile", side_effect=fake_run),
            patch.object(apk_team, "load_findings", return_value=[]),
            patch.object(apk_team, "stage2_ghost_review", return_value=([], [], [])),
            patch.object(apk_team, "pretty_print_findings"),
        ):
            builder_cls.return_value.run.return_value = []
            summary = apk_team.orchestrate_apk_team(
                "Example Program",
                str(self.tmp / "example.apk"),
                selected_profile="apk-webview-bridge-action",
                brainstorm_spec=str(spec_path),
                brainstorm_only=True,
            )

        self.assertEqual(ran_profiles, ["apk-webview-bridge-action"])
        self.assertEqual(summary["profiles_run"], ["apk-webview-bridge-action"])

    def test_apk_brainstorm_only_invalid_selected_profile_fails_closed(self) -> None:
        spec_path = self._write_brainstorm_spec()
        storage, registry, ledger = self._basic_apk_orchestrator_fixtures()

        with (
            patch.object(apk_team, "SubagentLogger", None),
            patch.object(apk_team, "BountyMemory", None),
            patch.object(apk_team, "resolve_team_storage", return_value=storage),
            patch.object(apk_team, "build_surface_registry", return_value={"surface_registry_path": str(registry.registry_path)}),
            patch.object(apk_team.ApkSurfaceRegistry, "load", return_value=registry),
            patch.object(apk_team, "get_snapshot_identity", return_value={"snapshot_id": "snap-1", "version_label": "1.2.3"}),
            patch.object(apk_team, "create_team_ledger_from_storage", return_value=ledger),
            patch.object(apk_team, "DynamicAgentBuilder") as builder_cls,
        ):
            builder_cls.return_value.run.return_value = []
            with self.assertRaisesRegex(ValueError, "unknown APK profile"):
                apk_team.orchestrate_apk_team(
                    "Example Program",
                    str(self.tmp / "example.apk"),
                    selected_profile="typo-profile",
                    brainstorm_spec=str(spec_path),
                    brainstorm_only=True,
                )

    def test_apk_brainstorm_profile_key_collision_fails_closed(self) -> None:
        builtin = apk_team.BUILTIN_PROFILES[0]
        profile = apk_team.ApkHuntProfile(
            key=builtin.key,
            title="Duplicate brainstorm profile",
            description="Collision regression test.",
            surface_types=("content-provider",),
            entry_questions=("Can provider data be read?",),
            cross_questions=("Does the provider cross a trust boundary?",),
            sink_categories=("openFile",),
            reasoning="collision regression test",
            brainstorm_metadata={
                "hypothesis_id": "H001",
                "brainstorm_agent_key": builtin.key,
            },
        )

        with self.assertRaisesRegex(ValueError, "conflicts with existing profile"):
            apk_team._reject_brainstorm_profile_collisions([profile], apk_team.BUILTIN_PROFILES)

    def test_apk_brainstorm_completion_and_review_coverage_events(self) -> None:
        coverage_path = self.tmp / "brainstorm" / "coverage.jsonl"
        profile = apk_team.ApkHuntProfile(
            key="apk-provider-private-file-read",
            title="Provider private file read",
            description="Completion coverage regression test.",
            surface_types=("content-provider",),
            entry_questions=("Can provider data be read?",),
            cross_questions=("Does the provider cross a trust boundary?",),
            sink_categories=("openFile",),
            reasoning="coverage regression test",
            brainstorm_metadata={
                "brainstorm_spec": str(self.tmp / "brainstorm" / "spec.md"),
                "source_spec_path": str(self.tmp / "brainstorm" / "spec.md"),
                "hypothesis_id": "H001",
                "hypothesis_title": "Exported provider reaches private files",
                "brainstorm_agent_key": "apk-provider-private-file-read",
                "expected_chain": "exported provider -> private file read",
            },
        )
        raw_finding = {
            **profile.brainstorm_metadata,
            "agent": "apk-provider-private-file-read",
            "category": "class",
            "class_name": "content-provider",
            "type": "exported provider private file read",
            "file": "smali/com/example/Provider.smali",
            "line": 42,
            "description": "Exported provider opens private files.",
            "severity": "HIGH",
            "source": "content URI",
            "sink": "openFile",
        }
        session = SimpleNamespace(
            profile=profile,
            workspace=self.tmp / "workspace",
            log_path=self.tmp / "agent.log",
            process=FakeProcess(),
            skip_ledger=False,
        )
        session.workspace.mkdir()
        session.log_path.write_text(json.dumps(raw_finding) + "\n", encoding="utf-8")
        ledger = SimpleNamespace(
            check=Mock(return_value=(False, "D01", {**raw_finding, "fid": "D01"})),
            get_class_context=Mock(return_value=""),
        )

        with patch.object(apk_team, "_spawn_apk_agent", return_value=session):
            apk_team._run_single_profile(
                profile,
                program="Example_Program",
                extracted_root=self.tmp,
                findings_path=self.tmp / "findings.jsonl",
                agents_root=self.tmp / "agents",
                ledger=ledger,
                fresh=False,
                prepared_bundle=({}, [], {}),
                registry=SimpleNamespace(registry_path=self.tmp / "surface_registry.json"),
                coverage_path=coverage_path,
            )
        reviewed = {**raw_finding, "fid": "D01", "review_tier": "CONFIRMED"}
        apk_team._append_brainstorm_review_coverage(
            coverage_path,
            raw_findings=[{**raw_finding, "fid": "D01"}],
            reviewed_findings=[reviewed],
            profiles=[profile],
        )

        events = [json.loads(line)["event"] for line in coverage_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(events, ["agent_spawned", "agent_completed_with_raw_findings", "review_promoted"])

    def test_apk_cli_accepts_brainstorm_spec_flags(self) -> None:
        args = apk_team._parse_cli_args(
            [
                "Example Program",
                str(self.tmp / "example.apk"),
                "--brainstorm-spec",
                str(self.tmp / "brainstorm" / "spec.md"),
                "--brainstorm-only",
                "--brainstorm-hypothesis",
                "H001",
            ]
        )

        self.assertEqual(args.brainstorm_spec, str(self.tmp / "brainstorm" / "spec.md"))
        self.assertTrue(args.brainstorm_only)
        self.assertEqual(args.brainstorm_hypothesis, "H001")



# --- whole runs, with stand-ins for the codex and claude commands

FAKE_CODEX = """#!/bin/bash
prompt=$(cat)
printf '%s' "$prompt" > "$FAKE_DIR/prompt.txt"
case "$(cat "$FAKE_DIR/mode")" in
  fail) echo "not logged in" >&2; exit 7 ;;
  silent) exit 0 ;;
  empty) echo '{}' ;;
  slow) for _ in $(seq 40); do echo tick >> "$FAKE_DIR/ticks"; sleep 0.1; done ;;
  finding|appended)
    [ -f "$FAKE_DIR/append_to" ] && cat "$FAKE_DIR/finding.json" >> "$(cat "$FAKE_DIR/append_to")"
    cat "$FAKE_DIR/finding.json" ;;
esac
"""
FAKE_REVIEW = """#!/bin/bash
cat > /dev/null
echo '{"tier":"CONFIRMED","safety_assumption":"only the app calls it","assumption_break":"it is exported",\
"intended_behavior_analysis":"unintended","exploit_path":"send an intent","impact":"code runs","review_notes":"ok"}'
"""
FINDING = {
    "agent": "deep-link-hunter", "category": "class", "class_name": "deep-link-hunter",
    "type": "deep link reaches exec", "file": "smali/com/ex/Main.smali", "line": 3,
    "description": "A deep link parameter reaches Runtime.exec.", "severity": "HIGH",
    "source": "deep link parameter", "sink": "Runtime.exec",
}


@pytest.fixture
def team_run(tmp_path, monkeypatch, capsys):
    """Run the real command line over a small decoded app; returns (exit code, summary, stderr)."""
    app = tmp_path / "app"
    (app / "smali/com/ex").mkdir(parents=True)
    (app / "AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.ex"><application>'
        '<activity android:exported="true" android:name="com.ex.Main"/></application></manifest>', encoding="utf-8")
    (app / "smali/com/ex/Main.smali").write_text(".class Lcom/ex/Main;\n", encoding="utf-8")
    fakes = tmp_path / "fakes"
    fakes.mkdir()
    for name, text in (("codex", FAKE_CODEX), ("claude", FAKE_REVIEW.replace("\\\n", ""))):
        (fakes / name).write_text(text, encoding="utf-8")
        (fakes / name).chmod(0o755)
    (fakes / "finding.json").write_text(json.dumps(FINDING) + "\n", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    # The agents start in a login shell, which sets PATH again from the profile.
    (home / ".profile").write_text(f'export PATH="{fakes}:$PATH"\n', encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"{fakes}:{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_DIR", str(fakes))
    monkeypatch.delenv("HUNTER_MEMORY_LOOP_ROOT", raising=False)
    monkeypatch.setattr(apk_team, "SubagentLogger", None)
    monkeypatch.setattr(apk_team, "BountyMemory", None)
    monkeypatch.setattr(apk_team, "DynamicAgentBuilder", Mock(return_value=Mock(run=Mock(return_value=[]))))

    def run(mode, *flags, target=app):
        (fakes / "mode").write_text(mode, encoding="utf-8")
        code = apk_team.main(["demo", str(target), "--output-root", str(tmp_path / "out"),
                              "--profile", "deep-link-hunter", *flags])
        output = capsys.readouterr()
        start = output.out.rfind("\n{\n")
        return code, json.loads(output.out[start:]) if start >= 0 else {}, output.err

    run.fakes = fakes
    run.root = tmp_path
    return run


@pytest.mark.parametrize("flags", [(), ("--parallel",)])
@pytest.mark.parametrize("mode, reason", [("fail", "exit code 7"), ("silent", "without a finding or an empty result")])
def test_an_agent_that_gave_nothing_is_not_a_clean_run(team_run, monkeypatch, mode, reason, flags):
    memory = Mock()
    monkeypatch.setattr(apk_team, "BountyMemory", Mock(return_value=memory))
    code, summary, error = team_run(mode, *flags)
    assert code == 1 and summary["profiles_run"] == []
    assert reason in summary["profiles_failed"]["deep-link-hunter"] and reason in error
    memory.claim_tested.assert_not_called()


@pytest.mark.parametrize("flags", [(), ("--parallel",)])
def test_an_agent_that_answered_empty_is_a_clean_run(team_run, monkeypatch, flags):
    memory = Mock()
    memory.claim_tested.side_effect = OSError("store is down")
    monkeypatch.setattr(apk_team, "BountyMemory", Mock(return_value=memory))
    code, summary, error = team_run("empty", *flags)
    assert (code, summary["profiles_run"], summary["incomplete"]) == (0, ["deep-link-hunter"], [])
    assert "ran but was not recorded as tested" in error, "a memory failure is not an agent failure"


def test_an_agent_past_the_time_limit_is_stopped_and_named(team_run, monkeypatch):
    monkeypatch.setattr("agents.base_team.apk_compat.AGENT_TIMEOUT_SECONDS", 1)
    code, summary, _ = team_run("slow")
    assert code == 1 and summary["profiles_failed"] == {"deep-link-hunter": "stopped at the time limit"}
    ticks = (team_run.fakes / "ticks").stat().st_size
    time.sleep(0.5)
    assert (team_run.fakes / "ticks").stat().st_size == ticks, "codex must stop, not only its launcher"


def test_findings_that_could_not_be_written_are_named(team_run, monkeypatch):
    team_run("empty")
    [findings] = (team_run.root / "out").rglob("findings.jsonl")
    findings.chmod(0o444)
    monkeypatch.setattr(apk_team, "reset_findings_store", lambda _path: None)
    code, summary, error = team_run("finding")
    assert code == 1 and summary["profiles_failed"] == {"deep-link-hunter": "its findings could not be saved"}
    assert "Permission denied" in error and "they are only in" in error


def test_a_cut_off_line_in_the_findings_file_is_named(team_run):
    team_run("empty")
    [findings] = (team_run.root / "out").rglob("findings.jsonl")
    (team_run.fakes / "append_to").write_text(str(findings), encoding="utf-8")
    (team_run.fakes / "finding.json").write_text('{"type": "cut o\n' + json.dumps(FINDING) + "\n", encoding="utf-8")
    code, _, error = team_run("appended")
    assert code == 3 and "1 line(s) in" in error


def test_chain_runs_the_real_chainer(team_run, capsys, monkeypatch):
    monkeypatch.setattr(apk_team, "get_chainable_findings", lambda findings: findings)
    monkeypatch.setattr(apk_team.chainer, "_codex_develop_chain", lambda *_: apk_team.chainer._empty_chain("no login"))
    code, _, error = team_run("finding", "--chain")
    assert code == 3 and "D01 was not chained: no login" in error


def test_one_crashed_profile_does_not_lose_the_others(team_run, monkeypatch):
    real = apk_team._run_single_profile

    def crash_one(profile, **kwargs):
        if profile.key == "webview-rce-hunter":
            raise OSError("disk full")
        return real(profile, **kwargs)

    monkeypatch.setattr(apk_team, "_run_single_profile", crash_one)
    monkeypatch.setattr(apk_team, "_select_profiles", lambda *_: [
        apk_team.PROFILE_BY_KEY["webview-rce-hunter"], apk_team.PROFILE_BY_KEY["deep-link-hunter"]])
    code, summary, _ = team_run("finding")
    assert code == 3 and summary["total_findings"] == 1
    assert summary["profiles_failed"] == {"webview-rce-hunter": "OSError: disk full"}


def test_fresh_keeps_what_the_agents_find(team_run):
    for flags in ((), ("--fresh",)):
        code, summary, _ = team_run("finding", *flags)
        assert (code, summary["total_findings"], summary["by_tier"]["confirmed"]) == (0, 1, 1), flags


def test_a_finding_both_appended_and_printed_is_reviewed_once(team_run):
    storage = apk_team.resolve_team_storage("demo", team_type="apk", output_root=team_run.root / "out")
    (team_run.fakes / "append_to").write_text(str(storage.ledgers_root / "findings.jsonl"), encoding="utf-8")
    code, summary, _ = team_run("appended")
    assert (code, summary["raw_findings"], summary["total_findings"]) == (0, 2, 1)
    assert (summary["by_tier"]["duplicate"], summary["by_tier"]["rejected"]) == (1, 0)
    code, summary, _ = team_run("appended")
    assert (summary["total_findings"], summary["by_tier"]["duplicate"], summary["by_tier"]["rejected"]) == (0, 1, 0)


def test_a_finding_that_was_not_saved_is_not_called_rejected(team_run, monkeypatch):
    monkeypatch.setattr(apk_team, "update_team_finding", Mock(side_effect=OSError("ledger locked")))
    code, summary, error = team_run("finding")
    assert code == 3 and "1 reviewed finding(s) not saved" in error
    assert (summary["by_tier"]["rejected"], summary["by_tier"]["not_saved"]) == (0, 1)


def test_a_prompt_over_the_kernel_argument_limit_still_reaches_the_agent(team_run, monkeypatch):
    real = apk_team._prepare_profile_bundle

    def large(registry, profile):
        context, files, java = real(registry, profile)
        context["recent_expansions"] = ["smali/com/ex/Main.smali"] * 8000
        return context, files, java

    monkeypatch.setattr(apk_team, "_prepare_profile_bundle", large)
    code, _, _ = team_run("empty")
    prompt = (team_run.fakes / "prompt.txt").read_text(encoding="utf-8")
    assert code == 0 and len(prompt) > 200_000
    assert 'focused on "deep-link-hunter"' in prompt and "Agent log file: " in prompt


def test_an_apk_that_cannot_be_decoded_keeps_the_last_runs_findings(team_run, monkeypatch):
    team_run("finding")
    raw = next((team_run.root / "out").rglob("findings.jsonl"))
    before = raw.read_text(encoding="utf-8")
    assert before
    code, _, error = team_run("finding", target=team_run.root / "missing.apk")
    assert code == 1 and "APK not found" in error
    assert raw.read_text(encoding="utf-8") == before


def test_hunter_memory_that_is_not_installed_is_reported(team_run):
    code, summary, error = team_run("empty", "--hunter-memory")
    assert code == 3 and "HUNTER_MEMORY_LOOP_ROOT" in error and summary["hunter_memory"]["enabled"] is False


def test_app_code_with_braces_does_not_break_a_dynamic_prompt():
    team = apk_team.APKTeam.__new__(apk_team.APKTeam)
    team.program = "demo"
    spec = team.generate_dynamic_from_surfaces([{
        "surface_type": "webview", "patterns": ["a.js:3 function go(){ location = u }"],
        "description": "uses {url}", "agent_prompt_template": "start at { here }"}], snapshot_id="s")[0]
    text = spec.prompt_template.format(program="demo", target_path="t", shared_brain_index="i", findings_path="f",
                                       ledger_path="l", snapshot_id="s", focus_globs="*")
    assert "function go(){ location = u }" in text and "uses {url}" in text and "start at { here }" in text
    assert "print exactly {}." in text


if __name__ == "__main__":
    unittest.main()
