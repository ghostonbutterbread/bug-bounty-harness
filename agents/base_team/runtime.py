"""Shared runtime, tracing, and orchestration helpers for BaseTeam-backed teams."""

from __future__ import annotations

import json
import os
import shlex
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .findings import log_has_empty_result

AGENT_TIMEOUT_SECONDS = 1800
EXIT_TIMED_OUT = -9
# Stand-ins for an exit code, outside the range Popen uses for signals.
EXIT_NOT_STARTED = -101
EXIT_NO_ANSWER = -102
EXIT_NOT_SAVED = -103
_EXIT_REASONS = {
    EXIT_TIMED_OUT: "stopped at the time limit",
    EXIT_NOT_STARTED: "could not be started",
    EXIT_NO_ANSWER: "ended without a finding or an empty result",
    EXIT_NOT_SAVED: "its findings could not be saved",
}

# For a launcher script, after starting codex in the background: wait for it and pass a stop on to it.
# Without this, codex keeps running and writing findings after its launcher was stopped.
WAIT_FOR_CHILD = """child=$!
trap 'kill "$child" 2>/dev/null' TERM INT
wait "$child"
status=$?"""

SpawnFn = Callable[[str, str, Path], subprocess.Popen[Any]]
WaitFn = Callable[[dict[str, subprocess.Popen[Any]], int], dict[str, tuple[str, int]]]
CollectFindingsFn = Callable[[Any, Path | None], list[dict[str, Any]]]
DedupFn = Callable[[list[dict[str, Any]], dict[str, Any]], list[dict[str, Any]]]
ReviewFn = Callable[[list[dict[str, Any]], Path], tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]]
CoverageFn = Callable[[str, str, int], None]
WriteTracesFn = Callable[[list[dict[str, Any]]], None]
CleanupHandleFn = Callable[[subprocess.Popen[Any]], None]
ReadLogFn = Callable[[subprocess.Popen[Any]], str]
PersistPartialFn = Callable[[], None]
SelectSpecsFn = Callable[[Sequence[Any], Sequence[Any]], list[Any]]
GenerateDynamicFn = Callable[[Path, bool], list[Any]]
LoadSharedBrainFn = Callable[[], dict[str, Any]]
LoadLedgerFn = Callable[[], dict[str, Any]]
UpdateReviewedFn = Callable[[list[dict[str, Any]]], list[dict[str, Any]]]
RenderPromptFn = Callable[[Any], str]
AmplifierRouteFn = Callable[[list[dict[str, Any]]], None]
TimestampIsoFn = Callable[[], str]
TraceTimestampFn = Callable[[], str]
SlugFn = Callable[[str], str]
EnsureParentFn = Callable[[Path], None]


def exit_reason(exit_code: int) -> str:
    """Say in words why an agent counts as failed."""
    return _EXIT_REASONS.get(exit_code, f"exit code {exit_code}")


def wait_for_process(process: subprocess.Popen[Any], log_path: Path, timeout: int) -> int:
    """Return the exit code, or EXIT_TIMED_OUT after stopping an agent that ran past the limit."""
    try:
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(f"Timed out after {timeout} seconds\n")
    return EXIT_TIMED_OUT


def _codex_subprocess_env() -> dict[str, str]:
    """Run spawned Codex agents with the user's normal CLI auth store.

    OpenClaw sessions may set CODEX_HOME to an isolated agent directory. Raw
    `codex exec` subprocesses should not inherit that value because it makes
    them ignore the user's normal ~/.codex login.
    """

    env = os.environ.copy()
    env.pop("CODEX_HOME", None)
    return env


def spawn_agent(
    prompt: str,
    agent_name: str,
    log_path: Path,
    *,
    ensure_parent: EnsureParentFn,
    team_dir: Path,
    workdir: Path,
    target_path: Path,
    active_handles: dict[str, subprocess.Popen[Any]],
    write_traces: WriteTracesFn,
    slug: SlugFn,
    sandbox_mode: str = "read-only",
    writable_artifact_dir: Path | None = None,
) -> subprocess.Popen[Any]:
    """Spawn a codex subprocess and capture its output to the provided log.

    Default BaseTeam agents are read-only. Pipeline source-hunting waves may opt
    into a scoped artifact-write mode so agents can save PoCs/notes under the
    team artifact directory while still treating the target source as read-only.
    """
    ensure_parent(log_path)

    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=team_dir,
        prefix=f".prompt_{slug(agent_name)}_",
        suffix=".txt",
        delete=False,
    ) as handle:
        handle.write(prompt)
        handle.write("\n")
        prompt_file = Path(handle.name)

    if sandbox_mode == "read-only":
        command = (
            "exec codex exec -s read-only --skip-git-repo-check "
            f"--cd {shlex.quote(str(workdir))} < {shlex.quote(str(prompt_file))}"
        )
    elif sandbox_mode == "artifact-write":
        artifact_dir = Path(writable_artifact_dir or team_dir).expanduser().resolve(strict=False)
        artifact_dir.mkdir(parents=True, exist_ok=True)
        command = (
            "exec codex exec -s workspace-write --skip-git-repo-check "
            f"--cd {shlex.quote(str(artifact_dir))} < {shlex.quote(str(prompt_file))}"
        )
    else:
        raise ValueError("sandbox_mode must be read-only or artifact-write")

    log_handle = log_path.open("ab")
    process = subprocess.Popen(
        ["bash", "-lc", command],
        cwd=str(workdir),
        env=_codex_subprocess_env(),
        stdin=subprocess.DEVNULL,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
    )
    setattr(process, "_bbh_log_path", str(log_path))
    setattr(process, "_bbh_prompt_path", str(prompt_file))
    setattr(process, "_bbh_agent_name", str(agent_name))
    setattr(process, "_bbh_log_handle", log_handle)
    active_handles[agent_name] = process

    write_traces(
        [
            {
                "event": "spawn",
                "agent_name": agent_name,
                "log_path": str(log_path),
                "prompt_path": str(prompt_file),
                "pid": process.pid,
                "command": command,
                "target_path": str(target_path),
            }
        ]
    )
    return process


def wait_for_agents(
    handles: dict[str, subprocess.Popen[Any]],
    timeout: int,
    *,
    sigterm_received: Callable[[], bool],
    read_log_for_handle: ReadLogFn,
    cleanup_handle: CleanupHandleFn,
    write_traces: WriteTracesFn,
) -> dict[str, tuple[str, int]]:
    """Wait for spawned agents, respecting a global timeout."""
    deadline = time.monotonic() + max(1, int(timeout))
    pending = dict(handles)
    completed: dict[str, tuple[str, int]] = {}

    while pending:
        if sigterm_received():
            break

        for agent_name, handle in list(pending.items()):
            returncode = handle.poll()
            if returncode is None:
                continue
            completed[agent_name] = (read_log_for_handle(handle), returncode)
            cleanup_handle(handle)
            pending.pop(agent_name, None)

        if not pending:
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(0.2)

    for agent_name, handle in pending.items():
        try:
            handle.terminate()
            handle.wait(timeout=5)
        except subprocess.TimeoutExpired:
            handle.kill()
            handle.wait(timeout=5)
        except OSError:
            pass
        completed[agent_name] = (read_log_for_handle(handle), EXIT_TIMED_OUT)
        cleanup_handle(handle)
        write_traces(
            [
                {
                    "event": "timeout",
                    "agent_name": agent_name,
                    "pid": handle.pid,
                    "timeout_seconds": int(timeout),
                }
            ]
        )

    return completed


def write_traces(
    events: list[dict[str, Any]],
    *,
    traces_dir: Path,
    ensure_parent: EnsureParentFn,
    trace_timestamp: TraceTimestampFn,
    timestamp_iso: TimestampIsoFn,
    program: str,
    team_type: str,
) -> None:
    """Append JSONL trace events to a timestamped trace file."""
    if not events:
        return
    trace_path = traces_dir / f"{trace_timestamp()}.jsonl"
    ensure_parent(trace_path)
    with trace_path.open("a", encoding="utf-8") as handle:
        for event in events:
            payload = dict(event)
            payload.setdefault("timestamp", timestamp_iso())
            payload.setdefault("program", program)
            payload.setdefault("team_type", team_type)
            handle.write(json.dumps(payload, sort_keys=True))
            handle.write("\n")


def install_signal_handlers(
    *,
    signal_handlers_installed: Callable[[], bool],
    set_sigterm_received: Callable[[bool], None],
    persist_partial_results: PersistPartialFn,
    set_signal_handlers_installed: Callable[[bool], None],
    write_traces: WriteTracesFn | None = None,
) -> None:
    if signal_handlers_installed():
        return

    def _handle_sigterm(signum: int, _frame: Any) -> None:
        set_sigterm_received(True)
        if write_traces is not None:
            write_traces([{"event": "signal", "signal": signum}])
        try:
            persist_partial_results()
        finally:
            raise SystemExit(128 + int(signum))

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)
    set_signal_handlers_installed(True)


def orchestrate(
    *,
    parallel: bool,
    agents_mode: str,
    install_signal_handlers: Callable[[], None],
    set_partial_findings: Callable[[list[dict[str, Any]]], None],
    get_static_profiles: Callable[[], list[Any]],
    generate_dynamic_agents: GenerateDynamicFn,
    target_path: Path,
    force_preflight: bool,
    select_specs: SelectSpecsFn,
    load_shared_brain: LoadSharedBrainFn,
    load_ledger: LoadLedgerFn,
    set_last_loaded_ledger: Callable[[dict[str, Any]], None],
    findings_path: Path,
    write_traces: WriteTracesFn,
    snapshot_id: Callable[[], str | None],
    spawn_agent: SpawnFn,
    agents_dir: Path,
    slug: SlugFn,
    trace_timestamp: TraceTimestampFn,
    sigterm_received: Callable[[], bool],
    read_log_for_handle: ReadLogFn,
    cleanup_handle: CleanupHandleFn,
    collect_agent_findings: CollectFindingsFn,
    agent_timeout: int,
    deduplicate_findings: DedupFn,
    stage2_review: ReviewFn,
    update_reviewed_findings: UpdateReviewedFn,
    update_coverage: CoverageFn,
    get_last_review_error: Callable[[], str | None],
    active_handles: dict[str, subprocess.Popen[Any]],
    persist_partial_results: PersistPartialFn,
    render_prompt: RenderPromptFn,
    route_amplifier_findings: AmplifierRouteFn | None = None,
    record_agent_result: Callable[[str, str], None] | None = None,
    asks_for_empty_result: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Run the full team lifecycle.

    `record_agent_result` gets each agent's key and why it failed, or "" when it answered.
    `asks_for_empty_result`: the prompts say to print `{}` for no finding, so an agent that prints neither failed.
    """
    if agents_mode not in {"static", "dynamic", "all"}:
        raise ValueError("agents_mode must be one of: static, dynamic, all")

    install_signal_handlers()
    set_partial_findings([])

    static_specs = get_static_profiles() if agents_mode in {"static", "all"} else []
    dynamic_specs = generate_dynamic_agents(target_path, force_preflight) if agents_mode in {"dynamic", "all"} else []
    selected_specs = select_specs(static_specs, dynamic_specs)
    shared_brain = load_shared_brain()
    ledger = load_ledger()
    set_last_loaded_ledger(ledger)
    findings_path.write_text("", encoding="utf-8")

    write_traces(
        [
            {
                "event": "preflight",
                "agents_mode": agents_mode,
                "parallel": bool(parallel),
                "static_count": len(static_specs),
                "dynamic_count": len(dynamic_specs),
                "selected_count": len(selected_specs),
                "snapshot_id": snapshot_id(),
                "shared_brain_files": len((shared_brain.get("files") or {})),
            }
        ]
    )

    raw_findings: list[dict[str, Any]] = []
    findings_by_agent: dict[str, list[dict[str, Any]]] = {}
    answered: set[str] = set()

    def finish_agent(spec: Any, log_path: Path, returncode: int, event: dict[str, Any]) -> None:
        agent_findings = collect_agent_findings(spec, log_path)
        findings_by_agent[spec.key] = agent_findings
        raw_findings.extend(agent_findings)
        set_partial_findings(list(raw_findings))
        if asks_for_empty_result and returncode == 0 and not agent_findings and not log_has_empty_result(log_path):
            returncode = EXIT_NO_ANSWER
        failure = exit_reason(returncode) if returncode != 0 else ""
        if not failure:
            answered.add(spec.key)
        if record_agent_result is not None:
            record_agent_result(spec.key, failure)
        write_traces(
            [
                {
                    "agent_name": spec.key,
                    "surface": spec.surface,
                    "finding_count": len(agent_findings),
                    **({"failure": failure} if failure else {}),
                    **event,
                }
            ]
        )

    try:
        if parallel:
            handles: dict[str, subprocess.Popen[Any]] = {}
            log_paths: dict[str, Path] = {}
            for spec in selected_specs:
                rendered = render_prompt(spec)
                timestamp = trace_timestamp()
                log_path = agents_dir / f"agent_{slug(spec.key)}_{timestamp}.log"
                log_paths[spec.key] = log_path
                handles[spec.key] = spawn_agent(rendered, spec.key, log_path)

            pending = dict(handles)
            deadline = time.monotonic() + max(1, int(agent_timeout))

            while pending:
                if sigterm_received():
                    break

                for agent_name, handle in list(pending.items()):
                    returncode = handle.poll()
                    if returncode is None:
                        continue
                    _ = read_log_for_handle(handle)
                    cleanup_handle(handle)
                    pending.pop(agent_name, None)

                    spec = next((s for s in selected_specs if s.key == agent_name), None)
                    if spec is not None:
                        finish_agent(
                            spec,
                            log_paths[agent_name],
                            returncode,
                            {"event": "agent_complete", "returncode": returncode},
                        )

                if not pending:
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.2)

            for agent_name, handle in pending.items():
                try:
                    handle.terminate()
                    handle.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    handle.kill()
                    handle.wait(timeout=5)
                except OSError:
                    pass
                _ = read_log_for_handle(handle)
                cleanup_handle(handle)

                spec = next((s for s in selected_specs if s.key == agent_name), None)
                if spec is not None:
                    finish_agent(
                        spec,
                        log_paths[agent_name],
                        EXIT_TIMED_OUT,
                        {"event": "timeout", "pid": handle.pid, "timeout_seconds": int(agent_timeout)},
                    )
        else:
            for spec in selected_specs:
                if sigterm_received():
                    break
                rendered = render_prompt(spec)
                timestamp = trace_timestamp()
                log_path = agents_dir / f"agent_{slug(spec.key)}_{timestamp}.log"
                handle = spawn_agent(rendered, spec.key, log_path)
                completed = wait_for_agents(
                    {spec.key: handle},
                    agent_timeout,
                    sigterm_received=sigterm_received,
                    read_log_for_handle=read_log_for_handle,
                    cleanup_handle=cleanup_handle,
                    write_traces=write_traces,
                )
                returncode = completed[spec.key][1]
                finish_agent(spec, log_path, returncode, {"event": "agent_complete", "returncode": returncode})

        set_partial_findings(list(raw_findings))
        amplifier_findings, reviewable_findings = _split_amplifier_hold_findings(raw_findings)
        if amplifier_findings and route_amplifier_findings is not None:
            route_amplifier_findings(amplifier_findings)
        new_findings = deduplicate_findings(reviewable_findings, ledger)
        confirmed, dormant, novel = stage2_review(new_findings, target_path)
        reviewed_findings = confirmed + dormant + novel
        reviewed_findings = update_reviewed_findings(reviewed_findings)

        for spec in selected_specs:
            if spec.key not in answered:
                continue  # a crashed, timed-out or silent agent did not cover its surface
            update_coverage(
                agent_name=spec.key,
                surface=spec.surface,
                finding_count=len(findings_by_agent.get(spec.key, [])),
            )

        write_traces(
            [
                {
                    "event": "review_complete",
                    "amplifier_hold_findings": len(amplifier_findings),
                    "confirmed": len(confirmed),
                    "dormant": len(dormant),
                    "novel": len(novel),
                    "review_error": get_last_review_error(),
                }
            ]
        )
        return confirmed, dormant, novel
    except SystemExit:
        raise
    except BaseException:
        persist_partial_results()
        raise
    finally:
        for handle in list(active_handles.values()):
            if handle.poll() is None:
                try:
                    handle.terminate()
                except OSError:
                    pass
            cleanup_handle(handle)
        active_handles.clear()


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
            record["finding_role"] = role
            record["entry_status"] = entry_status or "missing"
            record["reportability"] = reportability or "hold_for_chain"
            amplifier.append(record)
            continue
        reviewable.append(record)
    return amplifier, reviewable
