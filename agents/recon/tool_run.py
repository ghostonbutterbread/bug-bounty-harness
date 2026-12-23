#!/usr/bin/env python3
"""Minimal tool-run wrapper for recon tool artifacts."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Sequence
from urllib.parse import urlsplit

try:
    from agents.storage_resolver import canonical_program
except ImportError:  # run as a script: agents/recon/ is sys.path[0], not the repo root
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from agents.storage_resolver import canonical_program


SHARED_BASE = Path.home() / "Shared" / "web_bounty"
WATCHDOG_POLL_SECONDS = 0.5
WATCHDOG_KILL_GRACE_SECONDS = 5.0
STALLED_EXIT_CODE = 124  # timeout(1) convention
LOCK_BUSY_EXIT_CODE = 75  # EX_TEMPFAIL: another run holds the host/area lock


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_stamp() -> str:
    return utc_now().strftime("%Y%m%dT%H%M%S%fZ")


def safe_slug(value: str, *, default: str = "run") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "").strip()).strip("._-")
    return cleaned or default


def infer_tool(command: Sequence[str]) -> str:
    if not command:
        raise SystemExit("missing command; use: tool-run <program> -- <command>")
    first = Path(command[0]).name
    return safe_slug(first, default="tool")


def tool_root(shared_base: Path, program: str, tool: str) -> Path:
    return shared_base / program / "web" / "recon" / "tools" / tool


def allocate_run_dir(shared_base: Path, program: str, tool: str, run_id: str | None = None) -> tuple[str, Path]:
    day = utc_now().strftime("%Y-%m-%d")
    base = tool_root(shared_base, program, tool) / "runs" / day
    base.mkdir(parents=True, exist_ok=True)

    requested = safe_slug(run_id, default="") if run_id else ""
    stem = requested or f"{tool}-{utc_stamp()}"
    candidate = base / stem
    if not candidate.exists():
        candidate.mkdir()
        return stem, candidate

    for index in range(2, 1000):
        suffixed = f"{stem}-{index}"
        candidate = base / suffixed
        if not candidate.exists():
            candidate.mkdir()
            return suffixed, candidate
    raise SystemExit(f"unable to allocate unique run directory under {base}")


def write_command(path: Path, command: Sequence[str]) -> None:
    path.write_text(" ".join(subprocess.list2cmdline([part]) for part in command) + "\n", encoding="utf-8")


def discover_files(run_dir: Path, known: set[Path]) -> list[str]:
    files: list[str] = []
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file() or path in known:
            continue
        files.append(str(path.relative_to(run_dir)))
    return files


def _has_text(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(65536):
                if chunk.strip():
                    return True
    except OSError:
        return False
    return False


def _empty_results_json(path: Path) -> bool:
    """True for a JSON object whose results list is empty (ffuf -of json)."""
    if path.suffix.lower() != ".json":
        return False
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(payload, dict) and payload.get("results") == []


def output_check(run_dir: Path, stdout_path: Path, generated_files: Sequence[str]) -> dict[str, object]:
    """Flag an exit-0 run that produced no result rows instead of reading it as negative."""
    if _has_text(stdout_path):
        return {"verdict": "has-output"}
    for name in generated_files:
        path = run_dir / name
        if _has_text(path) and not _empty_results_json(path):
            return {"verdict": "has-output"}
    return {
        "verdict": "suspect-empty",
        "reason": (
            "exit 0 with no output rows (blank stdout, no non-empty generated file). "
            "Silent resolver, provider, or filter failures look identical to a true "
            "negative: rerun with a known-live control before recording one."
        ),
    }


def _output_seen(run_dir: Path, stdout_path: Path, known: set[Path]) -> bool:
    # Result rows only: banners and progress on stderr would mask a hang.
    if _has_text(stdout_path):
        return True
    return any(path.is_file() and path not in known and _has_text(path) for path in run_dir.rglob("*"))


_CLEANUP_SIGNALS = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}


def _stop_child(process: subprocess.Popen) -> None:
    """Terminate the child's whole session (it always has one) and wait until it is gone.

    Repeat interrupts are held off until cleanup ends, so a second Ctrl-C or
    SIGTERM cannot leave a scanner running against the target.
    """
    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, _CLEANUP_SIGNALS)
    try:
        for sig, grace in ((signal.SIGTERM, WATCHDOG_KILL_GRACE_SECONDS), (signal.SIGKILL, None)):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                break
            try:
                process.wait(timeout=grace)
                break
            except subprocess.TimeoutExpired:
                continue
        try:  # anything the scanner spawned into its session
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, blocked)


def run_command(
    command: Sequence[str],
    run_dir: Path,
    stdout_path: Path,
    stderr_path: Path,
    known: set[Path],
    *,
    first_output_timeout: float = 0.0,
    pass_fds: Sequence[int] = (),
    on_spawn: Callable[[int], None] | None = None,
) -> tuple[int, dict[str, object] | None]:
    """Run command with output streamed to files; optionally stop a silent run.

    Returns (exit_code, watchdog) where watchdog is set only when the
    first-output watchdog stopped the run. If tool-run is interrupted
    (KeyboardInterrupt, or SystemExit from main's SIGTERM/SIGHUP handler), the
    child is stopped before the exception propagates. ``pass_fds`` lets the
    child inherit the run lock so the lock outlives tool-run if the child does.
    """
    with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
        # Always its own session, so cleanup can stop a scanner that a wrapper
        # (sh -c, a script) started as a grandchild, not just the direct child.
        process = subprocess.Popen(
            list(command),
            cwd=str(run_dir),
            stdout=out,
            stderr=err,
            env=os.environ.copy(),
            start_new_session=True,
            pass_fds=tuple(pass_fds),
        )
        try:
            if on_spawn is not None:
                on_spawn(process.pid)
            if first_output_timeout <= 0:
                return process.wait(), None
            started = time.monotonic()
            while process.poll() is None:
                if _output_seen(run_dir, stdout_path, known):
                    return process.wait(), None
                if time.monotonic() - started >= first_output_timeout:
                    _stop_child(process)
                    return process.returncode, {
                        "stopped": True,
                        "first_output_timeout_seconds": first_output_timeout,
                        "reason": (
                            f"no stdout row or non-empty output file within {first_output_timeout:g}s; "
                            "stopped instead of waiting on a silent run (see the bounty-tools "
                            "scanner pitfalls for resolver and flag causes)"
                        ),
                    }
                time.sleep(WATCHDOG_POLL_SECONDS)
            return process.returncode, None
        except BaseException:
            _stop_child(process)
            raise


def _coerce_path_list(value: object) -> list[str]:
    if not value:
        return []
    if isinstance(value, (str, Path)):
        return [str(value)]
    if isinstance(value, dict):
        paths: list[str] = []
        for item in value.values():
            paths.extend(_coerce_path_list(item))
        return paths
    if isinstance(value, Iterable):
        return [str(item) for item in value if item]
    return []


def promotion_counts(result: dict[str, object]) -> dict[str, object]:
    appends = result.get("appends")
    if not isinstance(appends, dict):
        return {}
    counts: dict[str, object] = {}
    for kind, append_result in appends.items():
        if not isinstance(append_result, dict):
            continue
        kind_counts = {
            key: value
            for key, value in append_result.items()
            if isinstance(value, dict) and key not in {"mirrors"}
        }
        if kind_counts:
            counts[str(kind)] = kind_counts
    return counts


def promotion_paths(result: dict[str, object]) -> list[str]:
    paths: list[str] = []
    appends = result.get("appends")
    if isinstance(appends, dict):
        for append_result in appends.values():
            if not isinstance(append_result, dict):
                continue
            for key in ("manifest", "incoming", "indexed", "mirrors"):
                paths.extend(_coerce_path_list(append_result.get(key)))
    return sorted(dict.fromkeys(paths))


def maybe_promote(
    program: str,
    run_dir: Path,
    *,
    enabled: bool,
    promote_bin: str | None = None,
    shared_base: Path | None = None,
    no_index: bool = False,
    probe_urls: bool = True,
    httpx_bin: str | None = None,
) -> dict[str, object]:
    if not enabled:
        return {"enabled": False, "status": "disabled"}
    if not promote_bin:
        from agents.recon.promote_run import promote_run

        promote_args = argparse.Namespace(
            program=program,
            run_root=str(run_dir),
            shared_base=str(shared_base) if shared_base else None,
            no_index=no_index,
            probe_urls=probe_urls,
            httpx_bin=httpx_bin,
        )
        try:
            result = promote_run(promote_args)
        except (Exception, SystemExit) as exc:
            if isinstance(exc, SystemExit) and isinstance(exc.code, int):
                raise  # a stop signal, not a refusal
            return {"enabled": True, "status": "failed", "mode": "in-process", "error": str(exc)}
        return {"enabled": True, "status": "ok", "mode": "in-process", "result": result}

    result = subprocess.run(
        [
            promote_bin,
            "promote-run",
            program,
            "--run-root",
            str(run_dir),
            *(["--shared-base", str(shared_base)] if shared_base else []),
            *(["--no-index"] if no_index else []),
            *(["--no-probe"] if not probe_urls else []),
            *(["--httpx-bin", httpx_bin] if httpx_bin else []),
        ],
        cwd=str(run_dir),
        capture_output=True,
        check=False,
    )
    return {
        "enabled": True,
        "status": "ok" if result.returncode == 0 else "failed",
        "mode": "subprocess",
        "command": [
            promote_bin,
            "promote-run",
            program,
            "--run-root",
            str(run_dir),
            *(["--shared-base", str(shared_base)] if shared_base else []),
            *(["--no-index"] if no_index else []),
            *(["--no-probe"] if not probe_urls else []),
            *(["--httpx-bin", httpx_bin] if httpx_bin else []),
        ],
        "exit_code": result.returncode,
        "stdout": result.stdout.decode("utf-8", errors="replace"),
        "stderr": result.stderr.decode("utf-8", errors="replace"),
    }


class RunLockBusy(Exception):
    """Another live run holds the requested host/area lock."""


def normalize_lock_area(area: str) -> str:
    """One lock per host: ``API.example.com``, ``https://api.example.com:443/x`` -> ``api.example.com``."""
    value = str(area or "").strip()
    try:
        host = urlsplit(value if "://" in value else f"//{value}").hostname
    except ValueError:
        host = None
    return (host or value).lower().rstrip(".")


def _pid_alive(pid: object) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        # An exited process nobody has collected yet (a zombie) still takes signal
        # 0, but it holds no lock any more.
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    except (OSError, IndexError):
        return True


class RunLock:
    """flock on recon/tools/.locks/<area>.lock, held for the whole run.

    The child inherits the lock, so it stays held until both tool-run and
    the scanner are gone; the kernel then drops it, so no stale lock remains.
    The file records the live holder and is cleared on release.
    """

    def __init__(self, shared_base: Path, program: str, area: str):
        self.area = normalize_lock_area(area)
        # Same directory bounty-tools documents: recon/tools/.locks/
        self.path = tool_root(shared_base, program, ".locks") / f"{safe_slug(self.area, default='area')}.lock"
        self._handle = None
        self._holder: dict[str, object] = {}
        self.waited_seconds = 0.0

    def holder(self) -> str:
        try:
            text = self.path.read_text(encoding="utf-8").strip()
        except OSError:
            text = ""
        if not text:
            return "a run that has not recorded its holder yet"
        try:
            record = json.loads(text)
        except ValueError:
            return "an unreadable holder record"
        if not isinstance(record, dict):
            return f"an unreadable holder record; check which process holds it with `fuser {self.path}`"
        if not any(_pid_alive(record.get(key)) for key in ("pid", "child_pid")):
            # The lock is held (acquire just failed), so a descendant of that
            # run inherited it and is still running.
            return (
                f"a descendant of pid {record.get('pid')} (tool {record.get('tool')}, run "
                f"{record.get('run_dir')}); the recorded processes exited but a process they "
                f"started still holds it. Check with `fuser {self.path}` and stop that process; "
                "the kernel frees the lock when it exits"
            )
        return text

    def fileno(self) -> int:
        if self._handle is None:
            raise ValueError("run lock is not held")
        return self._handle.fileno()

    def acquire(self, *, wait: bool) -> "RunLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open("a+", encoding="utf-8")
        started = time.monotonic()
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            handle.close()
            raise RunLockBusy(
                f"run lock {self.path} for {self.area!r} is held by: {self.holder()}; "
                "queue this run (or pass --lock-wait) instead of running two noisy tools at once"
            ) from None
        self.waited_seconds = round(time.monotonic() - started, 3)
        self._handle = handle
        return self

    def record_holder(self, **fields: object) -> None:
        if self._handle is None:
            return
        self._holder.update({"pid": os.getpid(), **fields})
        self._handle.seek(0)
        self._handle.truncate()
        self._handle.write(json.dumps(self._holder, sort_keys=True) + "\n")
        self._handle.flush()

    def release(self) -> None:
        if self._handle is not None:
            self._handle.seek(0)
            self._handle.truncate()
            self._handle.flush()
            fcntl.flock(self._handle, fcntl.LOCK_UN)
            self._handle.close()
            self._handle = None


def run_tool(args: argparse.Namespace) -> dict[str, object]:
    shared_base = Path(args.shared_base).expanduser() if args.shared_base else SHARED_BASE
    program = safe_slug(
        canonical_program(args.program, scopes_base=shared_base.parent / "scopes", family_root=shared_base),
        default="program",
    )
    tool = safe_slug(args.tool, default="tool") if args.tool else infer_tool(args.command)
    area = getattr(args, "lock", None)
    if not area:
        return _run_tool(args, shared_base, program, tool, None)
    lock = RunLock(shared_base, program, area).acquire(wait=bool(getattr(args, "lock_wait", False)))
    try:
        return _run_tool(args, shared_base, program, tool, lock)
    finally:
        lock.release()


def _run_tool(
    args: argparse.Namespace, shared_base: Path, program: str, tool: str, lock: RunLock | None
) -> dict[str, object]:
    run_id, run_dir = allocate_run_dir(shared_base, program, tool, args.run_id)
    if lock is not None:
        lock.record_holder(tool=tool, run_dir=str(run_dir), started_at=utc_now().isoformat(timespec="seconds"))

    command_path = run_dir / "command.txt"
    stdout_path = run_dir / "stdout.txt"
    stderr_path = run_dir / "stderr.txt"
    manifest_path = run_dir / "manifest.json"

    write_command(command_path, args.command)
    known_files = {command_path, stdout_path, stderr_path, manifest_path}
    started_at = utc_now()
    exit_code, watchdog = run_command(
        args.command,
        run_dir,
        stdout_path,
        stderr_path,
        known_files,
        first_output_timeout=float(getattr(args, "first_output_timeout", 0) or 0),
        pass_fds=(lock.fileno(),) if lock is not None else (),
        on_spawn=(lambda pid: lock.record_holder(child_pid=pid)) if lock is not None else None,
    )
    finished_at = utc_now()

    if watchdog:
        status = "stalled-no-output"
    else:
        status = "ok" if exit_code == 0 else "failed"
    generated_files = discover_files(run_dir, known_files)
    manifest: dict[str, object] = {
        "program": program,
        "tool": tool,
        "run_id": run_id,
        "run_dir": str(run_dir),
        "command": list(args.command),
        "command_file": str(command_path),
        "stdout": str(stdout_path),
        "stderr": str(stderr_path),
        "exit_code": exit_code,
        "status": status,
        "started_at": started_at.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "finished_at": finished_at.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "duration_seconds": round((finished_at - started_at).total_seconds(), 3),
        "generated_files": generated_files,
    }
    if lock is not None:
        manifest["lock"] = {"area": lock.area, "path": str(lock.path), "waited_seconds": lock.waited_seconds}
    if watchdog:
        manifest["watchdog"] = watchdog
        print(f"tool-run: {tool} stalled: {watchdog['reason']}", file=sys.stderr)
    elif exit_code == 0:
        manifest["output_check"] = output_check(run_dir, stdout_path, generated_files)
        if manifest["output_check"]["verdict"] == "suspect-empty":
            print(f"tool-run: {tool} suspect-empty: {manifest['output_check']['reason']}", file=sys.stderr)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest["promotion"] = maybe_promote(
        program,
        run_dir,
        enabled=not args.no_promote and exit_code == 0 and not watchdog,
        promote_bin=args.promote_bin,
        shared_base=shared_base,
        no_index=args.no_index,
        probe_urls=args.probe_urls,
        httpx_bin=args.httpx_bin,
    )
    if not args.no_promote and (exit_code != 0 or watchdog):
        manifest["promotion"] = {
            "enabled": True,
            "status": "skipped",
            "reason": "command-stalled" if watchdog else "command-failed",
        }
    promotion = manifest.get("promotion")
    promotion_result = promotion.get("result") if isinstance(promotion, dict) else None
    if (
        isinstance(promotion, dict)
        and promotion.get("status") == "ok"
        and isinstance(promotion_result, dict)
        and promotion_result.get("status") == "ok"
    ):
        manifest["promoted"] = True
        manifest["promoted_at"] = utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")
        manifest["promoted_counts"] = promotion_counts(promotion_result)
        manifest["promoted_paths_touched"] = promotion_paths(promotion_result)
    else:
        manifest["promoted"] = False
        if isinstance(promotion_result, dict) and promotion_result.get("status") == "nothing_to_promote":
            print(
                f"tool-run: {tool} output was NOT promoted: the run wrote no file with a known name "
                "(urls.txt, params_raw.txt, jsfiles.txt, hosts.txt, ...). stdout is kept but never promoted; send "
                f"it on with: bbh scripts/recon_bus.py append {program} --kind <kind> --input {stdout_path}",
                file=sys.stderr,
            )
        elif isinstance(promotion, dict) and promotion.get("status") in {"ok", "failed"}:
            detail = promotion.get("error") or promotion.get("stderr") or (promotion_result or {}).get("failed_appends")
            print(f"tool-run: {tool} output was NOT promoted: {detail}", file=sys.stderr)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest["manifest"] = str(manifest_path)
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run a recon tool into a canonical per-tool artifact directory.")
    parser.add_argument("program", help="Program slug, for example flourish.")
    parser.add_argument("--tool", help="Override inferred tool name. Defaults to the first command token basename.")
    parser.add_argument("--run-id", help="Optional run id. A unique suffix is added if it already exists.")
    parser.add_argument("--shared-base", help="Override ~/Shared/web_bounty for tests or controlled runs.")
    parser.add_argument("--no-promote", action="store_true", help="Do not call promote-run even if it is available.")
    parser.add_argument("--no-index", action="store_true", help="Pass --no-index to promote-run.")
    parser.add_argument("--no-probe", dest="probe_urls", action="store_false", help="Do not httpx-probe newly promoted URLs.")
    parser.add_argument("--httpx-bin", help="Override httpx binary for automatic URL-delta probing.")
    parser.add_argument("--promote-bin", help="Override promote-run binary path.")
    parser.add_argument(
        "--first-output-timeout",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help=(
            "Stop the command (whole process group) and record status stalled-no-output if it "
            "writes no stdout row or non-empty file within SECONDS (stderr banners and progress "
            "do not count). Default 0 disables the watchdog."
        ),
    )
    parser.add_argument(
        "--lock",
        metavar="HOST_OR_AREA",
        help=(
            "Hold recon/tools/.locks/<HOST_OR_AREA>.lock for the run. If another run holds it, "
            f"refuse with the holder (exit {LOCK_BUSY_EXIT_CODE}) unless --lock-wait. Use for noisy live tools."
        ),
    )
    parser.add_argument("--lock-wait", action="store_true", help="Wait for --lock instead of refusing.")
    parser.set_defaults(probe_urls=True)
    return parser


def split_argv(argv: Iterable[str] | None) -> tuple[list[str], list[str]]:
    values = list(sys.argv[1:] if argv is None else argv)
    if any(value in {"-h", "--help"} for value in values):
        return values, []
    if "--" not in values:
        raise SystemExit("missing command separator; use: tool-run <program> -- <command>")
    separator = values.index("--")
    return values[:separator], values[separator + 1 :]


def _raise_exit(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


def _install_exit_on_signal() -> dict[int, object]:
    """Turn SIGTERM/SIGHUP into SystemExit so run_command stops the child first."""
    if threading.current_thread() is not threading.main_thread():
        return {}
    return {sig: signal.signal(sig, _raise_exit) for sig in (signal.SIGTERM, signal.SIGHUP)}


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    wrapper_argv, command = split_argv(argv)
    args = parser.parse_args(wrapper_argv)
    args.command = command
    if not command:
        parser.error("missing command; use: tool-run <program> -- <command>")
    if args.lock_wait and not args.lock:
        parser.error("--lock-wait requires --lock")
    previous = _install_exit_on_signal()
    try:
        result = run_tool(args)
    except RunLockBusy as exc:
        print(f"tool-run: {exc}", file=sys.stderr)
        return LOCK_BUSY_EXIT_CODE
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    print(json.dumps(result, indent=2, sort_keys=True))
    if result.get("status") == "stalled-no-output":
        return STALLED_EXIT_CODE
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
