from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

from agents.base_team import AgentSpec, BaseTeam
from agents.hunt_pipeline.program_ledger import add_wave_findings, describe_findings
from agents.hunt_pipeline.promotion_decision import evaluate_runtime_promotion_decision
from agents.hunt_pipeline.run_state import (
    SIMULATED_STATUS,
    initialize_run_state,
    load_pipeline_plan,
    load_control_flags,
    load_run_state,
    next_wave_records,
    pipeline_runtime_lock,
    recover_running_agents,
    requeue_failed_agents,
    requeue_simulated_agents,
    run_state_path_for_plan,
    save_run_state,
    summarize_run,
    update_agent_statuses,
)
from agents.hunt_pipeline.efficiency_logging import finalize_efficiency_logging, initialize_efficiency_logging
from agents.hunt_pipeline.operator_approval_schema import evaluate_runtime_operator_approval_schema
from agents.hunt_pipeline.promotion_request_packet import evaluate_runtime_promotion_request_packet
from agents.hunt_pipeline.runtime_contract import (
    evaluate_runtime_handoff_contract,
    evaluate_runtime_promotion_protocol,
    evaluate_runtime_promotion_readiness,
    failed_required_gates,
)
from agents.hunt_pipeline.runtime_adapter import grouped_decisions_to_base_team_agent_specs


# LiveBaseTeamAdapter sends the same source-only prompt in live mode and does not
# pass on the approved environment, so a live wave must not read as live testing.
LIVE_WAVE_NOTE = (
    "agents were given source-only instructions and no approved environment; "
    "count this wave as source review, not as live testing"
)


class PipelineRuntimeAdapter(Protocol):
    def execute(self, specs: Sequence[AgentSpec]) -> dict[str, str]:
        ...


class DryRunBaseTeamAdapter:
    """Mockable execution boundary that never spawns Codex or touches live targets."""

    def __init__(self) -> None:
        self.last_execution_details: dict[str, dict[str, Any]] = {}

    def execute(self, specs: Sequence[AgentSpec]) -> dict[str, str]:
        self.last_execution_details = {spec.key: {"cwd": "", "prompt_marker": _prompt_marker(spec)} for spec in specs}
        return {spec.key: "completed" for spec in specs}


class _HuntPipelineBaseTeam(BaseTeam):
    def get_static_profiles(self) -> list[AgentSpec]:
        return []

    def generate_dynamic_from_surfaces(
        self,
        surfaces: Sequence[dict[str, Any]],
        *,
        snapshot_id: str,
    ) -> list[AgentSpec]:
        return []


class LiveBaseTeamAdapter:
    """Source-hunting execution boundary for selected dynamic pipeline waves.

    This adapter deliberately executes only the already-selected bounded wave it is
    handed. It renders prompts and spawns through BaseTeam methods. The target
    source remains read-only by convention; generated PoCs/notes should be written
    under the scoped pipeline artifacts directory.
    """

    def __init__(
        self,
        *,
        program: str,
        target_path: str | Path,
        output_root: str | Path,
        max_agents: int,
        target_kind: str | None = None,
        no_ledger: bool = False,
    ) -> None:
        self.no_ledger = bool(no_ledger)
        self.artifacts_dir = Path(output_root) / "agent_artifacts"
        self.team = _HuntPipelineBaseTeam(
            program,
            "0day_team",
            Path(target_path),
            output_root=Path(output_root),
            max_agents=max(1, int(max_agents)),
            target_kind=target_kind,
        )
        self.team.agent_sandbox_mode = "artifact-write"
        self.team.writable_artifact_dir = self.artifacts_dir
        self.last_execution_details: dict[str, dict[str, Any]] = {}
        self.last_promising_entry_ids: tuple[str, ...] = ()
        self.last_review_error = ""
        self.last_findings: dict[str, Any] = {}

    def execute(self, specs: Sequence[AgentSpec]) -> dict[str, str]:
        handles = {}
        log_paths: dict[str, Path] = {}
        artifact_dirs: dict[str, Path] = {}
        prompts: dict[str, str] = {}
        specs_by_key = {spec.key: spec for spec in specs}
        self.last_execution_details = {}
        try:
            for spec in specs:
                prompt = self._render_source_hunt_prompt(spec)
                prompts[spec.key] = prompt
                # Runs of the same program share agents_dir and logs are appended to, so a
                # name without the run id would hand this agent an earlier run's findings.
                log_path = self.team.agents_dir / f"{_safe_name(spec.key)}_{self.team.run_id}.log"
                artifact_dir = self.artifacts_dir / _safe_name(spec.key)
                artifact_dirs[spec.key] = artifact_dir
                log_paths[spec.key] = log_path
                handles[spec.key] = self.team.spawn_agent(prompt, spec.key, log_path)
        except Exception:
            _terminate_live_handles(self.team, handles, write_traces=not self.no_ledger)
            raise
        completed = self.team.wait_for_agents(handles, self.team.agent_timeout)
        self.last_execution_details = {
            key: {
                "log_path": str(log_paths.get(key) or ""),
                "prompt_path": str(getattr(handles.get(key), "_bbh_prompt_path", "") or ""),
                "artifact_dir": str(artifact_dirs.get(key) or ""),
                "prompt_marker": _prompt_marker(specs_by_key[key]),
                "cwd": str(self.artifacts_dir),  # spawn_agent starts Codex here, not in artifact_dir
            }
            for key in specs_by_key
        }
        statuses = {
            spec.key: "completed" if completed.get(spec.key, ("", 1))[1] == 0 else "failed" for spec in specs
        }
        if not self.no_ledger:
            try:
                self._persist_findings(specs_by_key, log_paths, statuses)
            except Exception as exc:
                raise RuntimeError(
                    f"the agents ran, but saving their findings failed ({type(exc).__name__}: {exc}); "
                    "their output is in the agent logs"
                ) from exc
        return statuses

    def _render_source_hunt_prompt(self, spec: AgentSpec) -> str:
        prompt = self.team._render_prompt(spec)
        artifact_dir = self.artifacts_dir / _safe_name(spec.key)
        artifact_dir.mkdir(parents=True, exist_ok=True)
        marker = _prompt_marker(spec)
        return (
            f"{prompt}\n\n"
            f"{marker}\n"
            f"Category pack id: {spec.metadata.get('category_pack_id') or spec.key}\n"
            f"Agent key: {spec.key}\n\n"
            "Hunt-pipeline source-only execution rules:\n"
            "- Treat the target source tree as read-only. Do not modify vendor/source files.\n"
            f"- You may write PoCs, repro notes, scratch files, and evidence only under: {artifact_dir}\n"
            "- Do not launch the target app, browse live vendor services, send network traffic to the target's services, "
            "or perform VM/live-testing actions unless a separate live-testing approval is present.\n"
            "- If you produce a PoC, keep it benign and local/source-backed, and include a short README or notes file.\n"
        )

    def _persist_findings(
        self,
        specs_by_key: Mapping[str, AgentSpec],
        log_paths: Mapping[str, Path],
        statuses: Mapping[str, str],
    ) -> None:
        raw_findings: list[dict[str, Any]] = []
        findings_by_agent: dict[str, list[dict[str, Any]]] = {}
        for key, spec in specs_by_key.items():
            agent_findings = self.team._collect_agent_findings(spec, log_paths.get(key))
            findings_by_agent[key] = agent_findings
            raw_findings.extend(agent_findings)
        self.last_promising_entry_ids = _promising_entry_trigger_ids(raw_findings)
        amplifier_findings, review_findings = _split_amplifier_hold_findings(raw_findings)
        if amplifier_findings:
            _append_run_amplifier_findings(self.team.storage.reports_root, amplifier_findings)
        ledger = self.team.load_ledger()
        new_findings = self.team.deduplicate_findings(review_findings, ledger)
        confirmed, dormant, novel = self.team.stage2_review(new_findings, self.team.target_path)
        self.last_review_error = review_error_summary(confirmed + dormant + novel)
        reviewed = self.team.update_reviewed_findings(confirmed + dormant + novel)
        self.last_findings = {
            "saved": len(reviewed),
            "held_for_chain": len(amplifier_findings),
            "held_for_chain_folder": str(self.team.storage.reports_root / "findings"),
            "ledger": str(self.team.ledger_path),
            "family": self.team.family,
            "lane": self.team.lane,
        }
        for key, spec in specs_by_key.items():
            if statuses.get(key) != "completed":
                continue  # a crashed or timed-out agent did not cover its surface
            self.team.update_coverage(
                agent_name=key,
                surface=spec.surface,
                finding_count=len(findings_by_agent.get(key, [])),
            )
        self.team.write_traces(
            [
                {
                    "event": "hunt_pipeline_live_review_complete",
                    "raw_findings": len(raw_findings),
                    "amplifier_hold_findings": len(amplifier_findings),
                    "new_findings": len(new_findings),
                    "confirmed": len(confirmed),
                    "dormant": len(dormant),
                    "novel": len(novel),
                    "persisted": len(reviewed),
                }
            ]
        )



def review_error_summary(findings: Sequence[Mapping[str, Any]]) -> str:
    """BaseTeam files a finding its reviewer failed on under dormant; say how many those are."""
    failed = sum(1 for finding in findings if finding.get("review_error"))
    if not failed:
        return ""
    return f"the reviewer failed on {failed} of {len(findings)} findings; they are saved as INCONCLUSIVE, not reviewed"


def _terminate_live_handles(team: BaseTeam, handles: Mapping[str, Any], *, write_traces: bool = True) -> None:
    for key, handle in handles.items():
        try:
            if handle.poll() is None:
                handle.terminate()
                handle.wait(timeout=5)
        except Exception:
            try:
                handle.kill()
                handle.wait(timeout=5)
            except Exception:
                pass
        finally:
            try:
                team._cleanup_handle(handle)
            except Exception:
                pass
            if write_traces:
                try:
                    team.write_traces([{"event": "spawn_cleanup", "agent_name": str(key)}])
                except Exception:
                    pass


def _split_amplifier_hold_findings(findings: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    amplifier: list[dict[str, Any]] = []
    reviewable: list[dict[str, Any]] = []
    for finding in findings:
        record = dict(finding)
        role = str(record.get("finding_role") or "").strip().lower()
        entry_status = str(record.get("entry_status") or "").strip().lower()
        reportability = str(record.get("reportability") or "").strip().lower()
        if role in {"amplifier", "chain"} and (
            entry_status in {"", "missing", "plausible"} or reportability == "hold_for_chain"
        ):
            record["reportability"] = reportability or "hold_for_chain"
            record["entry_status"] = entry_status or "missing"
            record["finding_role"] = role
            amplifier.append(record)
            continue
        reviewable.append(record)
    return amplifier, reviewable


def _append_run_amplifier_findings(reports_root: Path, findings: Sequence[Mapping[str, Any]]) -> Path:
    path = reports_root / "findings" / "amplifier.md"
    jsonl_path = reports_root / "findings" / "amplifier_findings.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_rows, unreadable = _read_jsonl_records(jsonl_path)
    rows_by_key = {_amplifier_finding_key(row): dict(row) for row in existing_rows}
    for finding in findings:
        row = dict(finding)
        row["reportability"] = str(row.get("reportability") or "hold_for_chain").strip() or "hold_for_chain"
        row["entry_status"] = str(row.get("entry_status") or "missing").strip() or "missing"
        rows_by_key[_amplifier_finding_key(row)] = row
    rows = list(rows_by_key.values())
    _write_jsonl_records(jsonl_path, rows, unreadable)
    report = _render_amplifier_findings_report(rows)
    if unreadable:
        report += f"\n{len(unreadable)} unreadable lines were kept in `{jsonl_path.name}` and are not shown here.\n"
    path.write_text(report, encoding="utf-8")
    return path


def _render_amplifier_findings_report(findings: Sequence[Mapping[str, Any]]) -> str:
    blocks = ["# Amplifier Findings", ""]
    if not findings:
        blocks.extend(["No held amplifier findings have been recorded.", ""])
        return "\n".join(blocks)
    for finding in findings:
        title = str(finding.get("description") or finding.get("type") or finding.get("class_name") or "Untitled amplifier").strip()
        blocks.extend(
            [
                f"## {_markdown_text(title)}",
                "",
                f"- Role: `{_markdown_inline(finding.get('finding_role'))}`",
                f"- Entry status: `{_markdown_inline(finding.get('entry_status'))}`",
                f"- Reportability: `{_markdown_inline(finding.get('reportability'))}`",
                f"- File: `{_markdown_inline(finding.get('file'))}`",
                f"- Required entry primitives: {_markdown_list(finding.get('required_entry_primitives'))}",
                f"- Chain handles: {_markdown_list(finding.get('chain_handles'))}",
                f"- Unlocked amplifiers: {_markdown_list(finding.get('unlocked_amplifiers'))}",
                "",
            ]
        )
    return "\n".join(blocks).rstrip() + "\n"


def _amplifier_finding_key(finding: Mapping[str, Any]) -> str:
    parts = (
        finding.get("hypothesis_id"),
        finding.get("agent"),
        finding.get("type"),
        finding.get("file"),
        finding.get("line"),
        finding.get("sink"),
    )
    return hashlib.sha256(
        "\x1f".join(str(part or "").strip().lower() for part in parts).encode("utf-8")
    ).hexdigest()


def _read_jsonl_records(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Return the records, and the lines that are not one, so a rewrite can keep them."""

    rows: list[dict[str, Any]] = []
    unreadable: list[str] = []
    if not path.exists():
        return rows, unreadable
    for line in path.read_text(encoding="utf-8", errors="surrogateescape").splitlines():
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            rows.append(payload)
        else:
            unreadable.append(line)
    return rows, unreadable


def _write_jsonl_records(path: Path, rows: Sequence[Mapping[str, Any]], unreadable: Sequence[str]) -> None:
    lines = [*unreadable, *(json.dumps(dict(row), sort_keys=True) for row in rows)]
    tmp_path = path.with_name(f".{path.name}.tmp")
    tmp_path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8", errors="surrogateescape")
    tmp_path.replace(path)


def _promising_entry_trigger_ids(findings: Sequence[Mapping[str, Any]]) -> tuple[str, ...]:
    values: list[str] = []
    for finding in findings:
        role = str(finding.get("finding_role") or "").strip().lower()
        entry_status = str(finding.get("entry_status") or "").strip().lower()
        reportability = str(finding.get("reportability") or "").strip().lower()
        if role != "entry":
            continue
        if entry_status not in {"proven", "plausible"}:
            continue
        if reportability not in {"submit", "validate_entry"}:
            continue
        for key in ("hypothesis_id", "hypothesis_key", "brainstorm_agent_key", "agent"):
            cleaned = str(finding.get(key) or "").strip()
            if cleaned and cleaned not in values:
                values.append(cleaned)
    return tuple(values)


def _markdown_list(value: Any) -> str:
    if isinstance(value, str):
        return f"`{_markdown_inline(value)}`" if value.strip() else "none"
    if not isinstance(value, Sequence):
        return "none"
    rendered = [f"`{_markdown_inline(item)}`" for item in value if str(item or "").strip()]
    return ", ".join(rendered) if rendered else "none"


def _markdown_inline(value: Any) -> str:
    return str(value or "").replace("`", "'").strip()


def _markdown_text(value: Any) -> str:
    return str(value or "").replace("\r", " ").replace("\n", " ").strip()


def execute_next_wave(
    plan_path: str | Path,
    *,
    max_agents: int | None = None,
    concurrent_agents: int | None = None,
    skip_chain: bool = False,
    trigger_entry_ids: Sequence[str] = (),
    execute_live: bool = False,
    live_testing_enabled: bool | None = None,
    no_ledger: bool | None = None,
    retry_failed: bool = False,
    adapter: PipelineRuntimeAdapter | None = None,
) -> dict[str, Any]:
    resolved_plan_path = Path(plan_path).expanduser().resolve(strict=False)
    plan = load_pipeline_plan(resolved_plan_path)
    live_testing_requested = bool(live_testing_enabled)
    if execute_live and live_testing_requested:
        decision = evaluate_runtime_promotion_decision(plan, plan_path=resolved_plan_path)
        if decision.get("promoted") is not True:
            return _blocked_live_execution_result(plan, resolved_plan_path, decision)

    with pipeline_runtime_lock(resolved_plan_path):
        plan = load_pipeline_plan(resolved_plan_path)
        execution_mode = "live" if execute_live and live_testing_requested else ("source-hunt" if execute_live else "dry-run")
        promotion_decision = evaluate_runtime_promotion_decision(plan, plan_path=resolved_plan_path)
        if execute_live and live_testing_requested and promotion_decision.get("promoted") is not True:
            return _blocked_live_execution_result(plan, resolved_plan_path, promotion_decision)
        state = recover_running_agents(initialize_run_state(resolved_plan_path, plan))
        if execute_live:
            state = requeue_simulated_agents(state)
            if retry_failed:
                state = requeue_failed_agents(state)
        state["run_config"] = _resolved_run_config(
            state,
            live_testing_enabled=live_testing_enabled,
            no_ledger=no_ledger,
            skip_chain=skip_chain,
        )
        save_run_state(state, run_state_path_for_plan(resolved_plan_path))
        pending_trigger_entry_ids = tuple(
            str(item).strip()
            for item in state.get("pending_trigger_entry_ids", ())
            if str(item).strip()
        )
        effective_trigger_entry_ids = tuple(trigger_entry_ids) or pending_trigger_entry_ids
        using_pending_trigger_ids = bool(pending_trigger_entry_ids and not trigger_entry_ids)
        triggered_hypothesis_ids = _triggered_hypothesis_ids(
            plan,
            resolved_plan_path,
            trigger_entry_ids=effective_trigger_entry_ids,
        )
        wave = next_wave_records(
            plan,
            state,
            max_agents=max_agents,
            concurrent_agents=concurrent_agents,
            skip_chain=False if effective_trigger_entry_ids else bool(state["run_config"].get("skip_chain", False)),
            only_hypothesis_ids=triggered_hypothesis_ids if effective_trigger_entry_ids else None,
        )
        held = bool(state.get("pause_requested") or state.get("stopped") or max_agents == 0)
        if not wave and using_pending_trigger_ids and not held:
            # No waiting amplifier matches the queued entries. Left in place, they
            # would keep every later wave empty while other agents still wait.
            using_pending_trigger_ids = False
            pending_trigger_entry_ids = ()
            triggered_hypothesis_ids = frozenset()
            if execute_live:
                state["pending_trigger_entry_ids"] = []
            wave = next_wave_records(
                plan,
                state,
                max_agents=max_agents,
                concurrent_agents=concurrent_agents,
                skip_chain=bool(state["run_config"].get("skip_chain", False)),
            )
        if not wave:
            save_run_state(state, run_state_path_for_plan(resolved_plan_path))
            summary = summarize_run(
                resolved_plan_path,
                max_agents=max_agents,
                concurrent_agents=concurrent_agents,
                skip_chain=bool(state["run_config"].get("skip_chain", False)),
                dry_run=not execute_live,
            )
            ok, reason = _empty_wave_reason(summary, trigger_entry_ids=trigger_entry_ids, max_agents=max_agents)
            return {
                "ok": ok,
                "reason" if ok else "error": reason,
                "executed": 0,
                "agent_keys": [],
                "execution_mode": execution_mode,
                "runtime_promotion_decision": promotion_decision,
                "skip_chain": bool(state["run_config"].get("skip_chain", False)),
                "trigger_entry_ids": list(trigger_entry_ids),
                "auto_trigger_entry_ids": list(pending_trigger_entry_ids),
                "triggered_hypothesis_ids": sorted(triggered_hypothesis_ids),
                "summary": summary,
            }

        state = update_agent_statuses(state, wave, status="running")
        if using_pending_trigger_ids and execute_live:
            state["pending_trigger_entry_ids"] = []
        save_run_state(state, run_state_path_for_plan(resolved_plan_path))

        specs_path: Path | None = None
        specs: Sequence[AgentSpec] = ()
        runtime_adapter: PipelineRuntimeAdapter | None = None
        try:
            specs, spec_metrics = grouped_decisions_to_base_team_agent_specs(
                [record["decision"] for record in wave],
                plan.get("hypotheses") or (),
                program=str(plan.get("program") or "").strip(),
                snapshot_id=_snapshot_id(plan, resolved_plan_path),
                max_agents=len(wave),
                include_candidate_packets=False,
            )
            specs = _annotate_runtime_specs(
                specs,
                run_id=str(state.get("run_id") or "").strip() or resolved_plan_path.parent.name,
                plan_path=resolved_plan_path,
            )
            specs_path = _append_runtime_specs(resolved_plan_path.parent / "runtime_agent_specs.jsonl", specs)
            efficiency_dir = initialize_efficiency_logging(
                resolved_plan_path,
                plan,
                specs=specs,
                wave=wave,
                spec_metrics=spec_metrics,
                execution_mode=execution_mode,
                selected_wave=_selected_wave_number(state),
            )
            runtime_adapter = adapter or _default_adapter(
                execute_live=execute_live,
                plan=plan,
                plan_path=resolved_plan_path,
                wave_size=len(wave),
                no_ledger=bool(state["run_config"].get("no_ledger", False)),
            )
            result = runtime_adapter.execute(specs)
        except Exception as exc:  # keep durable state resumable after adapter/conversion failures
            log_paths = _log_paths_by_record_key(specs, runtime_adapter)
            for record in wave:
                state = update_agent_statuses(
                    state,
                    [record],
                    status="failed",
                    details={
                        "adapter": execution_mode,
                        "error": f"{type(exc).__name__}: {exc}",
                        "log_path": log_paths.get(record["agent_key"], ""),
                    },
                )
            state = _preserve_control_flags(state, run_state_path_for_plan(resolved_plan_path))
            save_run_state(state, run_state_path_for_plan(resolved_plan_path))
            return {
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "executed": len(wave) if log_paths else 0,
                "agent_keys": [record["agent_key"] for record in wave],
                "failed_agents": {
                    record["agent_key"]: log_paths.get(record["agent_key"], "") for record in wave
                },
                "execution_mode": execution_mode,
                "runtime_promotion_decision": promotion_decision,
                "skip_chain": bool(state["run_config"].get("skip_chain", False)),
                "trigger_entry_ids": list(trigger_entry_ids),
                "auto_trigger_entry_ids": list(pending_trigger_entry_ids),
                "triggered_hypothesis_ids": sorted(triggered_hypothesis_ids),
                "summary": summarize_run(
                    resolved_plan_path,
                    max_agents=max_agents,
                    concurrent_agents=concurrent_agents,
                    skip_chain=bool(state["run_config"].get("skip_chain", False)),
                    dry_run=not execute_live,
                ),
            }

        record_statuses = _record_statuses_from_grouped_specs(wave, specs, result)
        completed = [record for record in wave if record_statuses.get(record["agent_key"]) == "completed"]
        failed = [record for record in wave if record_statuses.get(record["agent_key"]) != "completed"]
        if completed:
            state = update_agent_statuses(
                state,
                completed,
                status="completed" if execute_live else SIMULATED_STATUS,
                details={"adapter": execution_mode, "specs_path": str(specs_path)},
            )
        log_paths = _log_paths_by_record_key(specs, runtime_adapter)
        for record in failed:
            state = update_agent_statuses(
                state,
                [record],
                status="failed",
                details={
                    "adapter": execution_mode,
                    "specs_path": str(specs_path),
                    "adapter_status": record_statuses.get(record["agent_key"], "missing"),
                    "log_path": log_paths.get(record["agent_key"], ""),
                },
            )
        execution_details = getattr(runtime_adapter, "last_execution_details", {})
        new_trigger_entry_ids = _adapter_promising_entry_ids(runtime_adapter)
        if new_trigger_entry_ids:
            state["pending_trigger_entry_ids"] = _merge_trigger_ids(
                state.get("pending_trigger_entry_ids", ()),
                new_trigger_entry_ids,
            )
        efficiency_error = ""
        try:
            efficiency_dir = finalize_efficiency_logging(
                resolved_plan_path,
                plan,
                specs=specs,
                result=result,
                execution_details=execution_details if isinstance(execution_details, Mapping) else {},
            )
        except Exception as exc:  # the agents already ran; losing their status would run them all again
            efficiency_error = f"usage was not recorded for this wave: {type(exc).__name__}: {exc}"
        review_error = str(getattr(runtime_adapter, "last_review_error", "") or "")
        wave_findings = getattr(runtime_adapter, "last_findings", None)
        if wave_findings:
            state["findings"] = add_wave_findings(
                state["findings"], wave_findings, program=str(plan.get("program") or "").strip()
            )
        findings = describe_findings(state["findings"], plan=plan, plan_path=resolved_plan_path)
        state["last_wave"] = {
            "agent_keys": [record["agent_key"] for record in wave],
            "specs_path": str(specs_path),
            "efficiency_dir": str(efficiency_dir),
            "source_hunt_execution": bool(execute_live),
            "live_execution": bool(execute_live and live_testing_requested),
            "live_testing_enabled": bool(state["run_config"].get("live_testing_enabled", False)),
            "no_ledger": bool(state["run_config"].get("no_ledger", False)),
            "skip_chain": bool(state["run_config"].get("skip_chain", False)),
            "trigger_entry_ids": list(trigger_entry_ids),
            "auto_trigger_entry_ids": list(pending_trigger_entry_ids),
            "queued_trigger_entry_ids": list(new_trigger_entry_ids),
            "triggered_hypothesis_ids": sorted(triggered_hypothesis_ids),
            "execution_mode": execution_mode,
            **({"note": LIVE_WAVE_NOTE} if execution_mode == "live" else {}),
            **({"review_error": review_error} if review_error else {}),
            "spec_metrics": spec_metrics,
            "selected_wave": _selected_wave_number(state),
        }
        state = _preserve_control_flags(state, run_state_path_for_plan(resolved_plan_path))
        save_run_state(state, run_state_path_for_plan(resolved_plan_path))
        return {
            "ok": not failed,
            **({"error": f"{len(failed)} of {len(wave)} agents failed"} if failed else {}),
            "executed": len(wave) if execute_live else 0,
            "simulated": 0 if execute_live else len(completed),
            "agent_keys": [record["agent_key"] for record in wave],
            "failed_agents": {record["agent_key"]: log_paths.get(record["agent_key"], "") for record in failed},
            "specs_path": str(specs_path),
            "execution_mode": execution_mode,
            **({"note": LIVE_WAVE_NOTE} if execution_mode == "live" else {}),
            "runtime_promotion_decision": promotion_decision,
            "skip_chain": bool(state["run_config"].get("skip_chain", False)),
            "trigger_entry_ids": list(trigger_entry_ids),
            "auto_trigger_entry_ids": list(pending_trigger_entry_ids),
            "queued_trigger_entry_ids": list(new_trigger_entry_ids),
            "triggered_hypothesis_ids": sorted(triggered_hypothesis_ids),
            "summary": summarize_run(
                resolved_plan_path,
                max_agents=max_agents,
                concurrent_agents=concurrent_agents,
                skip_chain=bool(state["run_config"].get("skip_chain", False)),
                dry_run=not execute_live,
            ),
            "efficiency_dir": str(efficiency_dir),
            **({"efficiency_error": efficiency_error} if efficiency_error else {}),
            **({"review_error": review_error} if review_error else {}),
            "findings": findings,
        }


def _empty_wave_reason(
    summary: Mapping[str, Any],
    *,
    trigger_entry_ids: Sequence[str],
    max_agents: int | None,
) -> tuple[bool, str]:
    """Say why a wave ran nothing, and whether that means the run is done."""

    unrun, failed = summary["unrun"], summary["failed"]
    if summary["stopped_requested"]:
        return False, (
            f"nothing ran: this run was stopped with {unrun} agents not run. "
            "A stop is permanent; use clone-plan to start a new run from this plan"
        )
    if summary["pause_requested"]:
        return False, f"nothing ran: this run is paused with {unrun} agents not run. Use resume to continue"
    if summary["total"] == 0:
        return False, "nothing ran: this plan has no agents"
    if max_agents == 0:
        return False, f"nothing ran: the agent cap is 0 and {unrun} agents are not run"
    if trigger_entry_ids:
        return False, f"nothing ran: no waiting agent matches --trigger-entry-id {', '.join(trigger_entry_ids)}"
    if failed:
        return False, f"nothing ran: {failed} agents failed and {unrun} are not run. Use --retry-failed to run the failed ones"
    if unrun and summary["skip_chain"]:
        return True, f"nothing ran: only {unrun} chain or amplifier agents are left, and --skip-chain leaves them out"
    if summary["simulated"]:
        return True, f"nothing left to simulate; {summary['simulated']} agents were only simulated and still need a real run"
    return True, f"nothing left to run: {summary['completed']} agents completed, {summary['skipped']} skipped by the plan"


def _blocked_live_execution_result(
    plan: Mapping[str, Any],
    plan_path: Path,
    decision: Mapping[str, Any],
) -> dict[str, Any]:
    contract = evaluate_runtime_handoff_contract(plan)
    return {
        "ok": False,
        "error": "live AppMap hunt execution is blocked by the runtime handoff contract: requires a valid runtime promotion decision record",
        "executed": 0,
        "promotion_allowed": False,
        "execution_mode": "blocked",
        "runtime_execution": {
            "mode": "blocked",
            "default_mode": "blocked",
            "dry_run": False,
            "live": False,
            "promotion_required": True,
            "runtime_promotion_decision": dict(decision),
        },
        "runtime_promotion_decision": dict(decision),
        "runtime_handoff_contract": contract,
        "runtime_promotion_protocol": evaluate_runtime_promotion_protocol(plan),
        "runtime_promotion_readiness": evaluate_runtime_promotion_readiness(plan),
        "runtime_operator_approval_schema": evaluate_runtime_operator_approval_schema(plan),
        "runtime_promotion_request_packet": evaluate_runtime_promotion_request_packet(plan),
        "failed_gates": failed_required_gates(contract),
    }


def _default_adapter(
    *,
    execute_live: bool,
    plan: Mapping[str, Any],
    plan_path: Path,
    wave_size: int,
    no_ledger: bool = False,
) -> PipelineRuntimeAdapter:
    if not execute_live:
        return DryRunBaseTeamAdapter()
    return LiveBaseTeamAdapter(
        program=str(plan.get("program") or "").strip(),
        target_path=str(plan.get("target_path") or "").strip(),
        output_root=plan_path.parent,
        max_agents=wave_size,
        target_kind=str(plan.get("target_kind") or "").strip() or None,
        no_ledger=no_ledger,
    )


def _triggered_hypothesis_ids(
    plan: Mapping[str, Any],
    plan_path: Path,
    *,
    trigger_entry_ids: Sequence[str],
) -> frozenset[str]:
    requested = {str(item).strip() for item in trigger_entry_ids if str(item).strip()}
    if not requested:
        return frozenset()
    activation_index = _load_chain_activation_index(plan, plan_path)
    matched: set[str] = set()
    for activation in activation_index.get("activations") or ():
        if not isinstance(activation, Mapping):
            continue
        activation_keys = {
            str(activation.get("id") or "").strip(),
            str(activation.get("key") or "").strip(),
        }
        if not requested.intersection(activation_keys):
            continue
        for amplifier in activation.get("unlocked_amplifiers") or ():
            if not isinstance(amplifier, Mapping):
                continue
            hypothesis_id = str(amplifier.get("id") or "").strip()
            if hypothesis_id:
                matched.add(hypothesis_id)
    return frozenset(matched)


def _adapter_promising_entry_ids(adapter: PipelineRuntimeAdapter) -> tuple[str, ...]:
    return tuple(
        str(item).strip()
        for item in getattr(adapter, "last_promising_entry_ids", ()) or ()
        if str(item).strip()
    )


def _merge_trigger_ids(existing: Any, new_values: Sequence[str]) -> list[str]:
    merged: list[str] = []
    existing_values = [existing] if isinstance(existing, str) else list(existing or ())
    for item in [*existing_values, *new_values]:
        cleaned = str(item).strip()
        if cleaned and cleaned not in merged:
            merged.append(cleaned)
    return merged


def _load_chain_activation_index(plan: Mapping[str, Any], plan_path: Path) -> dict[str, Any]:
    metadata = plan.get("artifact_metadata") if isinstance(plan.get("artifact_metadata"), Mapping) else {}
    artifact = metadata.get("chain_activation_index") if isinstance(metadata.get("chain_activation_index"), Mapping) else {}
    path = Path(str(artifact.get("path") or plan_path.parent / "chain_activation_index.json")).expanduser().resolve(strict=False)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _safe_name(value: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in str(value or "").strip())
    return cleaned or "agent"



def _prompt_marker(spec: AgentSpec) -> str:
    tracking = spec.metadata.get("runtime_tracking") if isinstance(spec.metadata, Mapping) else {}
    run_id = str(tracking.get("run_id") or "").strip() or "unknown"
    agent_key = str(tracking.get("agent_key") or spec.key).strip() or spec.key
    return f"Hunt pipeline run id: {run_id} | agent key: {agent_key}"



def _annotate_runtime_specs(
    specs: Sequence[AgentSpec],
    *,
    run_id: str,
    plan_path: Path,
) -> list[AgentSpec]:
    annotated: list[AgentSpec] = []
    for spec in specs:
        metadata = dict(spec.metadata or {})
        metadata["runtime_tracking"] = {
            "run_id": run_id,
            "pipeline_plan": str(plan_path),
            "category_pack_id": str(metadata.get("category_pack_id") or spec.key).strip(),
            "agent_key": spec.key,
        }
        spec.metadata = metadata
        annotated.append(spec)
    return annotated



def _selected_wave_number(state: Mapping[str, Any]) -> int | None:
    last_wave = state.get("last_wave") if isinstance(state.get("last_wave"), Mapping) else {}
    try:
        previous = int(last_wave.get("selected_wave") or 0)
    except (TypeError, ValueError):
        previous = 0
    return previous + 1 if previous else 1



def _preserve_control_flags(state: Mapping[str, Any], state_path: Path) -> dict[str, Any]:
    latest = load_run_state(state_path)
    control = load_control_flags(state_path.parent / "pipeline_plan.json")
    updated = dict(state)
    updated["pause_requested"] = bool(
        updated.get("pause_requested", False)
        or latest.get("pause_requested", False)
        or control.get("pause_requested", False)
    )
    updated["stopped"] = bool(
        updated.get("stopped", False)
        or latest.get("stopped", False)
        or control.get("stopped", False)
    )
    return updated


def _append_runtime_specs(path: Path, specs: Sequence[AgentSpec]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for spec in specs:
            handle.write(json.dumps(asdict(spec), sort_keys=True) + "\n")
    return path


def _log_paths_by_record_key(
    specs: Sequence[AgentSpec],
    adapter: PipelineRuntimeAdapter | None,
) -> dict[str, str]:
    """Agent logs of the wave that just ran. Empty when no agent was started."""

    details = getattr(adapter, "last_execution_details", None) or {}
    return {
        record_key: str(details[spec_key]["log_path"])
        for record_key, spec_key in _spec_keys_by_record_key(specs).items()
        if (details.get(spec_key) or {}).get("log_path")
    }


def _spec_keys_by_record_key(specs: Sequence[AgentSpec]) -> dict[str, str]:
    spec_key_by_record_key: dict[str, str] = {}
    for spec in specs:
        source_group = spec.metadata.get("source_group") if isinstance(spec.metadata, Mapping) else {}
        decision_agent_keys = source_group.get("decision_agent_keys") if isinstance(source_group, Mapping) else []
        for agent_key in decision_agent_keys or ():
            cleaned = str(agent_key or "").strip()
            if cleaned:
                spec_key_by_record_key[cleaned] = spec.key
        spec_key_by_record_key.setdefault(spec.key, spec.key)
    return spec_key_by_record_key


def _record_statuses_from_grouped_specs(
    wave: Sequence[Mapping[str, Any]],
    specs: Sequence[AgentSpec],
    result: Mapping[str, str],
) -> dict[str, str]:
    spec_key_by_record_key = _spec_keys_by_record_key(specs)
    statuses: dict[str, str] = {}
    for record in wave:
        agent_key = str(record.get("agent_key") or "").strip()
        spec_key = spec_key_by_record_key.get(agent_key, agent_key)
        statuses[agent_key] = result.get(spec_key, result.get(agent_key, "missing"))
    return statuses


def _snapshot_id(plan: Mapping[str, Any], plan_path: Path) -> str:
    source = plan.get("appmap_source") if isinstance(plan.get("appmap_source"), dict) else {}
    run_root = str(source.get("run_root") or "").strip()
    if run_root:
        return Path(run_root).name
    return plan_path.parent.name


def _resolved_run_config(
    state: Mapping[str, Any],
    *,
    live_testing_enabled: bool | None,
    no_ledger: bool | None,
    skip_chain: bool | None,
) -> dict[str, Any]:
    current = state.get("run_config") if isinstance(state.get("run_config"), Mapping) else {}
    return {
        "live_testing_enabled": (
            bool(live_testing_enabled)
            if live_testing_enabled is not None
            else bool(current.get("live_testing_enabled", False))
        ),
        "no_ledger": (
            bool(no_ledger)
            if no_ledger is not None
            else bool(current.get("no_ledger", False))
        ),
        "skip_chain": (
            bool(skip_chain)
            if skip_chain is not None
            else bool(current.get("skip_chain", False))
        ),
    }
