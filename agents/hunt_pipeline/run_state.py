from __future__ import annotations

import json
import os
import re
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

import fcntl

from agents.hunt_pipeline.preflight_report import build_runtime_preflight_report
from agents.hunt_pipeline.operator_approval_schema import build_runtime_operator_approval_schema
from agents.hunt_pipeline.promotion_readiness import build_runtime_promotion_readiness_checklist
from agents.hunt_pipeline.promotion_request_packet import build_runtime_promotion_request_packet
from agents.hunt_pipeline.promotion_decision import (
    evaluate_runtime_promotion_decision,
    runtime_execution_mode,
)
from agents.hunt_pipeline.runtime_action_policy import evaluate_runtime_action_policy
from agents.hunt_pipeline.runtime_environment_approval import evaluate_runtime_environment_approval
from agents.hunt_pipeline.runtime_contract import evaluate_runtime_handoff_contract, evaluate_runtime_promotion_protocol

RUN_STATE_SCHEMA_VERSION = 1
RUN_STATE_FILENAME = "run_state.json"
CONTROL_FILENAME = "run_control.json"
PLAN_FILENAME = "pipeline_plan.json"
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

RUNNABLE_STATUSES = {"selected", "deferred"}
# Set by --dry-run waves. No agent ran, so a real wave still has to run these.
SIMULATED_STATUS = "simulated"
TERMINAL_STATUSES = {"completed", "failed", "skipped"}


def resolve_pipeline_plan_path(*, output_dir: str | Path | None = None, pipeline_plan: str | Path | None = None) -> Path:
    if pipeline_plan is not None:
        path = Path(pipeline_plan).expanduser().resolve(strict=False)
        if path.is_dir():
            return path / PLAN_FILENAME
        return path
    if output_dir is None:
        raise ValueError("either output_dir or pipeline_plan is required")
    return Path(output_dir).expanduser().resolve(strict=False) / PLAN_FILENAME


def validate_run_id(run_id: str) -> str:
    safe = str(run_id or "").strip()
    if not safe or safe in {".", ".."} or not RUN_ID_RE.fullmatch(safe):
        raise ValueError(
            "run_id must be 1-128 ASCII letters, digits, dots, underscores, or hyphens; "
            "it must start with a letter or digit and must not contain path separators"
        )
    return safe


def discover_durable_runs(
    base_output_root: str | Path,
    *,
    limit: int | None = None,
    unreadable: list[str] | None = None,
) -> list[dict[str, Any]]:
    """List runs, newest first. Paths of runs that can't be read go to ``unreadable``."""

    root = Path(base_output_root).expanduser().resolve(strict=False)
    if not root.exists() or not root.is_dir():
        return []
    runs: list[dict[str, Any]] = []
    for plan_path in root.rglob(PLAN_FILENAME):
        if not plan_path.is_file():
            continue
        try:
            plan = load_pipeline_plan(plan_path)
            if is_tmp_output_plan(plan):
                continue
            summary = summarize_run(plan_path)
        except (OSError, ValueError) as exc:
            if unreadable is not None:
                unreadable.append(f"{plan_path.parent}: {exc}")
            continue
        runs.append(
            {
                "run_id": _stored_run_id(plan, plan_path),
                "program": str(plan.get("program") or ""),
                "target_kind": str(plan.get("target_kind") or ""),
                "selected": int(summary.get("selected") or 0),
                "completed": int(summary.get("completed") or 0),
                "simulated": int(summary.get("simulated") or 0),
                "failed": int(summary.get("failed") or 0),
                "unrun": int(summary.get("unrun") or 0),
                "next_wave": int(summary.get("next_wave_count") or 0),
                "path": str(plan_path.parent),
                "pipeline_plan": str(plan_path),
                "updated_at": _run_updated_at(plan_path, summary=summary, plan=plan),
            }
        )
    runs.sort(key=_run_listing_sort_key, reverse=True)
    if limit is not None:
        return runs[: max(0, int(limit))]
    return runs


def resolve_durable_run_plan(
    base_output_root: str | Path,
    *,
    run_id: str | None = None,
    most_recent: bool = False,
) -> Path:
    root = Path(base_output_root).expanduser().resolve(strict=False)
    if run_id:
        safe_run_id = validate_run_id(run_id)
        direct = root / safe_run_id / PLAN_FILENAME
        if direct.is_file():
            return direct.resolve(strict=False)
        matches = [item for item in discover_durable_runs(root) if item.get("run_id") == safe_run_id]
        if matches:
            return Path(matches[0]["pipeline_plan"]).expanduser().resolve(strict=False)
        raise FileNotFoundError(f"no durable hunt-pipeline run {safe_run_id!r} found under {root}")
    if most_recent:
        recent = discover_durable_runs(root, limit=1)
        if recent:
            return Path(recent[0]["pipeline_plan"]).expanduser().resolve(strict=False)
        raise FileNotFoundError(f"no durable hunt-pipeline runs found under {root}")
    raise ValueError("either run_id or most_recent=True is required")


def load_pipeline_plan(path: str | Path) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"pipeline plan must be a JSON object: {path}")
    return payload


def run_state_path_for_plan(plan_path: str | Path) -> Path:
    return Path(plan_path).expanduser().resolve(strict=False).parent / RUN_STATE_FILENAME


def control_state_path_for_plan(plan_path: str | Path) -> Path:
    return Path(plan_path).expanduser().resolve(strict=False).parent / CONTROL_FILENAME


def load_run_state(path: str | Path) -> dict[str, Any]:
    state_path = Path(path)
    if not state_path.exists():
        return {}
    payload = json.loads(state_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"run state must be a JSON object: {path}")
    return payload


def initialize_run_state(plan_path: str | Path, plan: Mapping[str, Any] | None = None) -> dict[str, Any]:
    resolved_plan_path = Path(plan_path).expanduser().resolve(strict=False)
    plan_payload = dict(plan or load_pipeline_plan(resolved_plan_path))
    existing = load_run_state(run_state_path_for_plan(resolved_plan_path))
    control_flags = load_control_flags(resolved_plan_path)
    run_config = _normalized_run_config(existing.get("run_config"))
    agents = _merge_agent_records(plan_payload, existing.get("agents") if isinstance(existing.get("agents"), dict) else {})
    return {
        "schema_version": RUN_STATE_SCHEMA_VERSION,
        "run_id": _stored_run_id(plan_payload, resolved_plan_path)
        or str(plan_payload.get("appmap_source", {}).get("run_root") or plan_payload.get("program") or "hunt-pipeline"),
        "pipeline_plan": str(resolved_plan_path),
        "pause_requested": bool(existing.get("pause_requested", False) or control_flags.get("pause_requested", False)),
        "stopped": bool(existing.get("stopped", False) or control_flags.get("stopped", False)),
        "updated_at": _timestamp_iso(),
        "agents": agents,
        "run_config": run_config,
        "pending_trigger_entry_ids": _normalized_string_list(existing.get("pending_trigger_entry_ids")),
        "last_wave": existing.get("last_wave") if isinstance(existing.get("last_wave"), dict) else {},
        "findings": existing.get("findings") if isinstance(existing.get("findings"), dict) else {},
    }


def load_control_flags(plan_path: str | Path) -> dict[str, bool]:
    path = control_state_path_for_plan(plan_path)
    if not path.exists():
        return {"pause_requested": False, "stopped": False}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"pause_requested": False, "stopped": False}
    if not isinstance(payload, dict):
        return {"pause_requested": False, "stopped": False}
    return {
        "pause_requested": bool(payload.get("pause_requested", False)),
        "stopped": bool(payload.get("stopped", False)),
    }


def save_control_flags(plan_path: str | Path, flags: Mapping[str, Any]) -> Path:
    path = control_state_path_for_plan(plan_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.parent / ".hunt_pipeline_control.lock"
    with lock_path.open("w", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            existing = load_control_flags(plan_path)
            payload = {
                "schema_version": RUN_STATE_SCHEMA_VERSION,
                "pause_requested": bool(flags.get("pause_requested", existing.get("pause_requested", False))),
                "stopped": bool(flags.get("stopped", existing.get("stopped", False))),
                "updated_at": _timestamp_iso(),
            }
            tmp_path = path.with_name(f".{path.name}.{os.getpid()}.tmp")
            tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            tmp_path.replace(path)
            return path
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _try_persist_control_flags_to_run_state(plan_path: str | Path) -> dict[str, Any]:
    resolved_plan_path = Path(plan_path).expanduser().resolve(strict=False)
    state_path = run_state_path_for_plan(resolved_plan_path)
    lock_path = state_path.parent / ".hunt_pipeline_runtime.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("w", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return initialize_run_state(resolved_plan_path)
        try:
            state = initialize_run_state(resolved_plan_path)
            save_run_state(state, state_path)
            return state
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def save_run_state(state: Mapping[str, Any], path: str | Path) -> Path:
    state_path = Path(path)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(state)
    payload["updated_at"] = _timestamp_iso()
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    tmp_path = state_path.with_name(f".{state_path.name}.{os.getpid()}.tmp")
    tmp_path.write_text(text, encoding="utf-8")
    tmp_path.replace(state_path)
    return state_path


@contextmanager
def pipeline_runtime_lock(plan_path: str | Path) -> Iterator[None]:
    resolved_plan_path = Path(plan_path).expanduser().resolve(strict=False)
    state_path = run_state_path_for_plan(resolved_plan_path)
    lock_path = state_path.parent / ".hunt_pipeline_runtime.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("w", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def request_pause(plan_path: str | Path) -> dict[str, Any]:
    save_control_flags(plan_path, {"pause_requested": True})
    return _try_persist_control_flags_to_run_state(plan_path)


def request_stop(plan_path: str | Path) -> dict[str, Any]:
    save_control_flags(plan_path, {"stopped": True})
    return _try_persist_control_flags_to_run_state(plan_path)


def clear_pause(plan_path: str | Path) -> dict[str, Any]:
    """Clear a previously requested pause while preserving all agent state."""

    save_control_flags(plan_path, {"pause_requested": False})
    with pipeline_runtime_lock(plan_path):
        state = initialize_run_state(plan_path)
        state["pause_requested"] = False
        save_run_state(state, run_state_path_for_plan(plan_path))
        return state


def summarize_run(
    plan_path: str | Path,
    *,
    max_agents: int | None = None,
    concurrent_agents: int | None = None,
    skip_chain: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Summarize a run. ``dry_run`` reports the wave the next dry run would simulate."""

    plan = load_pipeline_plan(plan_path)
    state = initialize_run_state(plan_path, plan)
    run_config = _normalized_run_config(state.get("run_config"))
    agents = _agent_list(state)
    simulated = sum(1 for item in agents if _is_simulated(item))
    counts = {
        "total": len(agents),
        "selected": _count_status(agents, "selected"),
        "completed": sum(1 for item in agents if item.get("status") == "completed" and not _is_simulated(item)),
        "simulated": simulated,
        "running": _count_status(agents, "running"),
        "failed": _count_status(agents, "failed"),
        "paused": _count_status(agents, "paused"),
        "stopped": _count_status(agents, "stopped"),
        "deferred": _count_status(agents, "deferred"),
        "skipped": _count_status(agents, "skipped"),
    }
    counts["unrun"] = simulated + sum(1 for item in agents if item.get("status") in RUNNABLE_STATUSES)
    next_wave = next_wave_records(
        plan,
        state if dry_run else requeue_simulated_agents(state),
        max_agents=max_agents,
        concurrent_agents=concurrent_agents,
        skip_chain=skip_chain,
    )
    status_snapshot = {
        **counts,
        "pause_requested": bool(state.get("pause_requested", False)),
        "stopped_requested": bool(state.get("stopped", False)),
        "next_wave_count": len(next_wave),
    }
    environment_approval = evaluate_runtime_environment_approval(plan, plan_path=plan_path)
    action_policy = evaluate_runtime_action_policy(plan, plan_path=plan_path)
    from agents.hunt_pipeline.program_ledger import describe_findings  # it imports this module

    return {
        **counts,
        "findings": describe_findings(state["findings"], plan=plan, plan_path=plan_path),
        "run_id": str(state.get("run_id") or _stored_run_id(plan, plan_path)),
        "updated_at": _run_updated_at(plan_path, state=state, plan=plan),
        "pause_requested": bool(state.get("pause_requested", False)),
        "stopped_requested": bool(state.get("stopped", False)),
        "run_config": run_config,
        "live_testing_enabled": bool(run_config.get("live_testing_enabled", False)),
        "skip_chain": bool(skip_chain),
        "pending_trigger_entry_ids": _normalized_string_list(state.get("pending_trigger_entry_ids")),
        "next_wave_count": len(next_wave),
        "next_wave_agent_keys": [item["agent_key"] for item in next_wave],
        "runtime_handoff_contract": evaluate_runtime_handoff_contract(plan),
        "runtime_promotion_protocol": evaluate_runtime_promotion_protocol(plan),
        "runtime_preflight_report": build_runtime_preflight_report(plan_path, plan=plan),
        "runtime_promotion_readiness": build_runtime_promotion_readiness_checklist(
            plan_path,
            plan=plan,
            status_summary=status_snapshot,
        ).to_dict(),
        "runtime_environment_approval": environment_approval,
        "runtime_action_policy": action_policy,
        "runtime_operator_approval_schema": build_runtime_operator_approval_schema(plan_path, plan=plan).to_dict(),
        "runtime_promotion_request_packet": build_runtime_promotion_request_packet(
            plan_path,
            plan=plan,
            status_summary=status_snapshot,
        ).to_dict(),
        "runtime_promotion_decision": evaluate_runtime_promotion_decision(plan, plan_path=plan_path),
        "runtime_execution": runtime_execution_mode(plan, plan_path=plan_path),
        "pipeline_plan": str(Path(plan_path).expanduser().resolve(strict=False)),
        "run_state": str(run_state_path_for_plan(plan_path)),
        "hypotheses_dropped": dropped_hypotheses_count(plan),
        "map_reuse_decision": (
            plan.get("appmap_source", {}).get("map_reuse_decision")
            if isinstance(plan.get("appmap_source"), dict)
            else {}
        ),
    }


def dropped_hypotheses_count(plan: Mapping[str, Any]) -> int:
    """How many hypotheses --max-hypotheses left out of this plan."""

    metadata = plan.get("artifact_metadata") if isinstance(plan.get("artifact_metadata"), Mapping) else {}
    dropped = metadata.get("dropped_hypotheses") if isinstance(metadata.get("dropped_hypotheses"), Mapping) else {}
    return int(dropped.get("count") or 0)


def next_wave_records(
    plan: Mapping[str, Any],
    state: Mapping[str, Any],
    *,
    max_agents: int | None = None,
    concurrent_agents: int | None = None,
    skip_chain: bool = False,
    only_hypothesis_ids: set[str] | frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    if state.get("pause_requested") or state.get("stopped"):
        return []
    agents_by_key = state.get("agents") if isinstance(state.get("agents"), dict) else {}
    selected_pending = [
        record
        for record in _ordered_selected_records(plan)
        # clone-plan selects agents that _recovered_runnable_status puts back as deferred
        if _state_status(agents_by_key, record["agent_key"]) in RUNNABLE_STATUSES
    ]
    deferred_pending = [
        record
        for record in _ordered_unrun_records(plan)
        if _state_status(agents_by_key, record["agent_key"]) in RUNNABLE_STATUSES
    ]
    if skip_chain:
        selected_pending = _filter_chain_records(plan, selected_pending)
        deferred_pending = _filter_chain_records(plan, deferred_pending)
    if only_hypothesis_ids is not None:
        selected_pending = _filter_hypothesis_records(selected_pending, only_hypothesis_ids)
        deferred_pending = _filter_hypothesis_records(deferred_pending, only_hypothesis_ids)
    candidates = selected_pending or deferred_pending
    if not candidates:
        return []
    limit = _wave_limit(plan, max_agents=max_agents, concurrent_agents=concurrent_agents)
    return candidates[:limit]


def _filter_hypothesis_records(
    records: Sequence[Mapping[str, Any]],
    hypothesis_ids: set[str] | frozenset[str],
) -> list[dict[str, Any]]:
    wanted = {str(item).strip() for item in hypothesis_ids if str(item).strip()}
    if not wanted:
        return []
    return [dict(record) for record in records if wanted.intersection(_hypothesis_ids(record))]


def _filter_chain_records(plan: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    roles_by_id = _hypothesis_roles_by_id(plan)
    filtered: list[dict[str, Any]] = []
    for record in records:
        roles = {
            roles_by_id.get(hypothesis_id, "")
            for hypothesis_id in _hypothesis_ids(record)
            if hypothesis_id
        }
        # Keep mixed entry+amplifier groups runnable. They are entry validation
        # waves with chain context, not pure second-wave chain expansion.
        if roles and roles.issubset({"amplifier", "chain"}):
            continue
        filtered.append(dict(record))
    return filtered


def _hypothesis_roles_by_id(plan: Mapping[str, Any]) -> dict[str, str]:
    roles: dict[str, str] = {}
    for item in plan.get("hypotheses") or ():
        if not isinstance(item, Mapping):
            continue
        hypothesis_id = str(item.get("id") or item.get("hypothesis_id") or "").strip()
        role = str(item.get("role") or "").strip().lower()
        if hypothesis_id and role:
            roles[hypothesis_id] = role
    return roles




def recover_running_agents(state: Mapping[str, Any]) -> dict[str, Any]:
    """Treat persisted running records as stale after the runtime lock is acquired."""

    return _requeue_agents(state, lambda item: item.get("status") == "running", "recovered_from_running")


def requeue_simulated_agents(state: Mapping[str, Any]) -> dict[str, Any]:
    """Put agents that only a dry run went through back in the queue."""

    return _requeue_agents(state, _is_simulated, "requeued_after_dry_run")


def requeue_failed_agents(state: Mapping[str, Any]) -> dict[str, Any]:
    """Put failed agents back in the queue."""

    return _requeue_agents(state, lambda item: item.get("status") == "failed", "requeued_after_failure")


def _is_simulated(record: Mapping[str, Any]) -> bool:
    # Dry runs saved before the simulated status existed were stored as completed.
    details = record.get("details") if isinstance(record.get("details"), Mapping) else {}
    return record.get("status") == SIMULATED_STATUS or (
        record.get("status") == "completed" and details.get("adapter") == "dry-run"
    )


def _requeue_agents(
    state: Mapping[str, Any],
    should_requeue: Callable[[Mapping[str, Any]], bool],
    marker: str,
) -> dict[str, Any]:
    updated = dict(state)
    agents = dict(updated.get("agents") or {})
    for key, value in list(agents.items()):
        if not isinstance(value, dict) or not should_requeue(value):
            continue
        agents[key] = {
            **value,
            "status": _recovered_runnable_status(value),
            "updated_at": _timestamp_iso(),
            marker: True,
        }
    updated["agents"] = agents
    return updated


def update_agent_statuses(
    state: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
    *,
    status: str,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    updated = dict(state)
    agents = dict(updated.get("agents") or {})
    for record in records:
        key = str(record.get("agent_key") or "").strip()
        if not key:
            continue
        current = dict(agents.get(key) or _agent_state_record(record, str(record.get("status") or "selected")))
        current["status"] = status
        current["updated_at"] = _timestamp_iso()
        if details:
            current["details"] = dict(details)
        agents[key] = current
    updated["agents"] = agents
    return updated


def _recovered_runnable_status(record: Mapping[str, Any]) -> str:
    decision = record.get("decision") if isinstance(record.get("decision"), Mapping) else {}
    if str(decision.get("decision") or "").strip() == "defer":
        return "deferred"
    if str(record.get("reason") or "").strip() == "max agents cap reached":
        return "deferred"
    return "selected"


def _merge_agent_records(plan: Mapping[str, Any], existing_agents: Mapping[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for status, record in _plan_agent_records(plan):
        key = record["agent_key"]
        current = existing_agents.get(key) if isinstance(existing_agents, Mapping) else None
        if isinstance(current, dict):
            merged[key] = {**_agent_state_record(record, status), **current}
        else:
            merged[key] = _agent_state_record(record, status)
    return merged


def _plan_agent_records(plan: Mapping[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    records: list[tuple[str, dict[str, Any]]] = []
    for status, key, artifact_key in (
        ("selected", "selected", "selected_agents"),
        ("deferred", "deferred", "deferred_agents"),
        ("skipped", "skipped", "skipped_agents"),
    ):
        for item in _scheduler_items(plan, key, artifact_key):
            records.append((status, _runtime_record(item, status)))
    return records


def _runtime_record(decision: Mapping[str, Any], status: str) -> dict[str, Any]:
    agent_key = str(decision.get("agent_key") or "").strip()
    hypothesis_ids = _hypothesis_ids(decision)
    return {
        "agent_key": agent_key,
        "hypothesis_id": str(decision.get("hypothesis_id") or "").strip(),
        "hypothesis_ids": hypothesis_ids,
        "status": status,
        "decision": dict(decision),
        "reason": decision.get("reason"),
    }


def _agent_state_record(record: Mapping[str, Any], status: str) -> dict[str, Any]:
    return {
        "agent_key": str(record.get("agent_key") or "").strip(),
        "hypothesis_id": str(record.get("hypothesis_id") or "").strip(),
        "hypothesis_ids": list(record.get("hypothesis_ids") or _hypothesis_ids(record)),
        "status": status,
        "decision": dict(record.get("decision") or record),
        "reason": record.get("reason"),
        "updated_at": _timestamp_iso(),
    }


def _ordered_selected_records(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    scheduler_plan = plan.get("scheduler_plan") if isinstance(plan.get("scheduler_plan"), dict) else {}
    decisions_by_key = {
        str(item.get("agent_key") or "").strip(): _runtime_record(item, "selected")
        for item in _scheduler_items(plan, "selected", "selected_agents")
    }
    ordered: dict[str, dict[str, Any]] = {}
    for batch in scheduler_plan.get("selected_batches") or ():
        if not isinstance(batch, dict):
            continue
        for agent in batch.get("agents") or ():
            if not isinstance(agent, dict):
                continue
            key = str(agent.get("agent_key") or "").strip()
            if key and key in decisions_by_key:
                ordered.setdefault(key, decisions_by_key[key])
    for key, record in decisions_by_key.items():
        ordered.setdefault(key, record)
    return list(ordered.values())


def _ordered_unrun_records(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    deferred = _scheduler_items(plan, "deferred", "deferred_agents")
    if not deferred:
        deferred = [
            item
            for item in _scheduler_items(plan, "unrun", "unrun_agents")
            if str(item.get("status") or "deferred").strip() == "deferred"
        ]
    for item in deferred:
        records.append(_runtime_record(item, "deferred"))
    return records


def _scheduler_items(plan: Mapping[str, Any], key: str, artifact_key: str) -> list[dict[str, Any]]:
    scheduler_plan = plan.get("scheduler_plan") if isinstance(plan.get("scheduler_plan"), dict) else {}
    inline = [dict(item) for item in scheduler_plan.get(key) or () if isinstance(item, dict)]
    if inline:
        return inline
    artifacts = scheduler_plan.get("decision_artifacts") if isinstance(scheduler_plan.get("decision_artifacts"), dict) else {}
    artifact = artifacts.get(artifact_key) if isinstance(artifacts.get(artifact_key), dict) else {}
    path = str(artifact.get("path") or "").strip()
    if not path:
        return []
    return _read_jsonl(Path(path))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    rows: list[dict[str, Any]] = []
    for line in lines:
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            rows.append(payload)
    return rows


def _wave_limit(plan: Mapping[str, Any], *, max_agents: int | None, concurrent_agents: int | None) -> int:
    scheduler_plan = plan.get("scheduler_plan") if isinstance(plan.get("scheduler_plan"), dict) else {}
    config = scheduler_plan.get("config") if isinstance(scheduler_plan.get("config"), dict) else {}
    configured_concurrent = concurrent_agents or config.get("concurrent_agents")
    selected_batches = scheduler_plan.get("selected_batches") or ()
    if configured_concurrent:
        limit = max(1, int(configured_concurrent))
    elif selected_batches and isinstance(selected_batches[0], dict) and selected_batches[0].get("max_concurrent"):
        limit = max(1, int(selected_batches[0]["max_concurrent"]))
    else:
        limit = 1
    if max_agents is not None:
        limit = min(limit, max(0, int(max_agents)))
    return max(0, limit)


def _state_status(agents_by_key: Any, agent_key: str) -> str:
    if isinstance(agents_by_key, Mapping) and isinstance(agents_by_key.get(agent_key), dict):
        return str(agents_by_key[agent_key].get("status") or "").strip()
    return ""


def _agent_list(state: Mapping[str, Any]) -> list[dict[str, Any]]:
    agents = state.get("agents") if isinstance(state.get("agents"), dict) else {}
    return [dict(item) for item in agents.values() if isinstance(item, dict)]


def _count_status(agents: Sequence[Mapping[str, Any]], status: str) -> int:
    return sum(1 for item in agents if item.get("status") == status)


def _hypothesis_ids(record: Mapping[str, Any]) -> list[str]:
    values: list[str] = []
    hypothesis_id = str(record.get("hypothesis_id") or "").strip()
    if hypothesis_id:
        values.append(hypothesis_id)
    for item in record.get("member_hypothesis_ids") or ():
        cleaned = str(item).strip()
        if cleaned and cleaned not in values:
            values.append(cleaned)
    for item in record.get("hypothesis_ids") or ():
        cleaned = str(item).strip()
        if cleaned and cleaned not in values:
            values.append(cleaned)
    return values


def _timestamp_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalized_run_config(config: Any) -> dict[str, Any]:
    payload = config if isinstance(config, Mapping) else {}
    return {
        "live_testing_enabled": bool(payload.get("live_testing_enabled", False)),
        "no_ledger": bool(payload.get("no_ledger", False)),
        "skip_chain": bool(payload.get("skip_chain", False)),
    }


def _normalized_string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, Sequence):
        items = list(value)
    else:
        items = []
    normalized: list[str] = []
    for item in items:
        cleaned = str(item).strip()
        if cleaned and cleaned not in normalized:
            normalized.append(cleaned)
    return normalized


def _plan_run_metadata(plan: Mapping[str, Any]) -> Mapping[str, Any]:
    # Plans from before run ids existed have artifact_metadata without a "run" entry.
    metadata = plan.get("artifact_metadata")
    run = metadata.get("run") if isinstance(metadata, Mapping) else None
    return run if isinstance(run, Mapping) else {}


def _stored_run_id(plan: Mapping[str, Any], plan_path: str | Path | None = None) -> str:
    candidates = [
        plan.get("run_id"),
        _plan_run_metadata(plan).get("run_id"),
    ]
    if plan_path is not None:
        candidates.append(Path(plan_path).expanduser().resolve(strict=False).parent.name)
    for candidate in candidates:
        try:
            return validate_run_id(str(candidate or "").strip())
        except ValueError:
            continue
    return ""


def is_tmp_output_plan(plan: Mapping[str, Any]) -> bool:
    metadata = plan.get("artifact_metadata") if isinstance(plan.get("artifact_metadata"), Mapping) else {}
    tmp_output = metadata.get("tmp_output") if isinstance(metadata.get("tmp_output"), Mapping) else {}
    return bool(tmp_output.get("enabled", False))


def _run_updated_at(
    plan_path: str | Path,
    *,
    state: Mapping[str, Any] | None = None,
    summary: Mapping[str, Any] | None = None,
    plan: Mapping[str, Any] | None = None,
) -> str:
    state_payload = load_run_state(run_state_path_for_plan(plan_path))
    updated_at = str(state_payload.get("updated_at") or "").strip()
    if updated_at:
        return updated_at
    plan_payload = plan if isinstance(plan, Mapping) else load_pipeline_plan(plan_path)
    metadata = plan_payload.get("artifact_metadata") if isinstance(plan_payload.get("artifact_metadata"), Mapping) else {}
    run_metadata = metadata.get("run") if isinstance(metadata.get("run"), Mapping) else {}
    created_at = str(run_metadata.get("created_at") or "").strip()
    if created_at:
        return created_at
    for payload in (summary, state):
        if isinstance(payload, Mapping):
            updated_at = str(payload.get("updated_at") or "").strip()
            if updated_at:
                return updated_at
    stat = Path(plan_path).expanduser().resolve(strict=False).stat()
    return datetime.fromtimestamp(stat.st_mtime, tz=UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _run_listing_sort_key(item: Mapping[str, Any]) -> tuple[float, str]:
    updated_at = str(item.get("updated_at") or "").strip()
    try:
        stamp = datetime.fromisoformat(updated_at.replace("Z", "+00:00")).timestamp()
    except ValueError:
        stamp = 0.0
    return (stamp, str(item.get("pipeline_plan") or item.get("path") or ""))
