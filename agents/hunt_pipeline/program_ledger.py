"""Say which ledger a run saved its findings to, and add them to the program's own ledger on request."""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any, Mapping

from agents.hunt_pipeline.run_state import (
    initialize_run_state,
    is_tmp_output_plan,
    load_pipeline_plan,
    pipeline_runtime_lock,
    run_state_path_for_plan,
    save_run_state,
)
from agents.storage_resolver import StorageLayout, resolve

# Set by the run's own ledger. The program's ledger gives a finding its own values.
_LEDGER_OWNED_FIELDS = {
    "asset",
    "current",
    "evidence_path",
    "fid",
    "first_seen",
    "first_snapshot",
    "harness_fid",
    "identity",
    "last_seen",
    "last_snapshot",
    "report_dir",
    "report_path",
    "sightings",
}


def _program_storage(program: str, *, family: str, lane: str) -> tuple[StorageLayout, Path]:
    storage = resolve(program, family=family, lane=lane)
    return storage, (storage.ledgers_root / "ledger.json").resolve(strict=False)


def add_wave_findings(previous: Mapping[str, Any], wave: Mapping[str, Any], *, program: str) -> dict[str, Any]:
    """Add one wave's saved findings to the run's totals and note which ledger holds them."""

    _, program_ledger = _program_storage(program, family=wave["family"], lane=wave["lane"])
    return {
        **wave,
        "saved": int(previous.get("saved") or 0) + int(wave["saved"]),
        "held_for_chain": int(previous.get("held_for_chain") or 0) + int(wave["held_for_chain"]),
        "in_program_ledger": Path(wave["ledger"]).resolve(strict=False) == program_ledger,
    }


def describe_findings(findings: Mapping[str, Any], *, plan: Mapping[str, Any], plan_path: str | Path) -> dict[str, Any]:
    """The stored totals plus, when other agents can't see the findings, how to change that."""

    described = dict(findings)
    if not findings.get("saved") or findings.get("in_program_ledger"):
        return described
    described["note"] = f"this run saved {findings['saved']} findings to its own ledger, not to the program's"
    if is_tmp_output_plan(plan):
        described["note"] += "; it is a --tmp run, so they are not copied there"
    else:
        described["save_command"] = f"bbh agents/hunt_pipeline/cli.py save-findings {shlex.quote(str(plan_path))}"
    return described


def save_findings_to_program_ledger(plan_path: str | Path) -> dict[str, Any]:
    """Add the findings in a run's own ledger to the program's ledger, the way a BaseTeam run does."""

    from agents.hunt_pipeline.runtime import _HuntPipelineBaseTeam

    with pipeline_runtime_lock(plan_path):
        plan = load_pipeline_plan(plan_path)
        state = initialize_run_state(plan_path, plan)
        findings = state["findings"]
        if not findings.get("saved"):
            raise ValueError("this run has not saved any findings")
        if findings["in_program_ledger"]:
            return {"ok": True, "added": [], "already_there": findings["saved"], "ledger": findings["ledger"]}
        if is_tmp_output_plan(plan):
            raise ValueError("this is a --tmp run; its findings are not copied to a real ledger")
        rows = json.loads(Path(findings["ledger"]).read_text(encoding="utf-8"))["findings"]
        storage, program_ledger = _program_storage(
            str(plan["program"]), family=findings["family"], lane=findings["lane"]
        )
        team = _HuntPipelineBaseTeam(
            storage.program,
            "0day_team",
            Path(plan["target_path"]),
            output_root=storage.lane_root,
            family=storage.family,
            lane=storage.lane,
        )
        if team.ledger_path.resolve(strict=False) != program_ledger:
            raise ValueError(f"expected the program's ledger at {program_ledger}, got {team.ledger_path}")
        team.run_id = str(state["run_id"])
        added: list[str] = []
        try:
            for row in rows:
                details = {key: value for key, value in row.items() if key not in _LEDGER_OWNED_FIELDS}
                for reserved in team.deduplicate_findings([details], {}):
                    team.update_reviewed_findings([{**reserved, **details}])
                    added.append(str(reserved["fid"]))
        except Exception as exc:
            raise RuntimeError(
                f"stopped after adding {len(added)} of {len(rows)} findings to {program_ledger} "
                f"({type(exc).__name__}: {exc}); run it again to add the rest"
            ) from exc
        state["findings"] = {**findings, "ledger": str(program_ledger), "in_program_ledger": True}
        save_run_state(state, run_state_path_for_plan(plan_path))
    return {
        "ok": True,
        "added": added,
        "already_there": len(rows) - len(added),
        "ledger": str(program_ledger),
    }
