#!/usr/bin/env python3
"""Pace how much memory scripts use, so they can finish any job without taking the machine down.

It works like a rate limit: how much a script can hold at once is limited, how
much work it can do isn't. `bbh` gives every script its own memory group:

  - up to its RAM budget (a quarter of the machine) it runs at full speed
  - over that, the extra goes to disk; it gets slower and still finishes
  - only a script that also fills that extra room (half the budget) is stopped,
    alone and with the reason; the agent sessions aren't in its group

All scripts share one pool, half of the machine's memory. While the pool is
nearly full, a new script waits up to a minute for room.

`BBH_MEMORY_LIMIT_MB=8000` gives one run another RAM budget; `0` gives it the
whole pool. Python started directly from `.venv` has no group of its own and
gets a MemoryError at the RAM budget, so start scripts with `bbh`.

  show      print the budget, the pool, and what is running in it
  report    list the scripts that used more than 1 GB, biggest first
  install   make every Python in this environment apply a limit (setup.sh does this)
"""

from __future__ import annotations

import os
import resource
import sys

LIMIT_ENV = "BBH_MEMORY_LIMIT_MB"
MINIMUM_MB = 2048
POOL = "bbh.slice"
PANES = "agent-panes.slice"
NEARLY_FULL = 0.75
WAIT_SECONDS = 60
WORTH_NOTING_MB = 1024
STARTUP_FILE = "bbh_memory_limit.pth"
# Runs in every Python of the environment, so it must never fail when the file is
# gone. realpath: a worktree that links .venv uses the checkout that owns it.
STARTUP_LINE = (
    "import os, sys; _bbh_limit = {'__name__': 'bbh_memory_limit', '__file__': os.path.join("
    "os.path.dirname(os.path.realpath(sys.prefix)), 'scripts', 'memory_limit.py')}; "
    "os.path.isfile(_bbh_limit['__file__']) and (exec(compile(open(_bbh_limit['__file__'], "
    "encoding='utf-8').read(), _bbh_limit['__file__'], 'exec'), _bbh_limit), _bbh_limit['start']())\n"
)


def machine_mb() -> int:
    return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") >> 20


def default_limit_mb() -> int:
    return max(MINIMUM_MB, machine_mb() // 4)


def _read(path: str) -> str:
    try:
        with open(path, encoding="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def _group() -> str:
    """The folder of the group this process is in, or "" where there are none."""
    for line in _read("/proc/self/cgroup").splitlines():
        if line.startswith("0::/"):
            return "/sys/fs/cgroup" + line[3:]
    return ""


def _pool() -> str:
    uid = os.getuid()
    return f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/{POOL}"


def in_pool() -> bool:
    return f"/{POOL}/" in _group()


def pool_mb() -> tuple[int, int]:
    """RAM and disk (swap) that all scripts together may use."""
    swap = next((int(line.split()[1]) >> 10 for line in _read("/proc/meminfo").splitlines()
                 if line.startswith("SwapTotal:")), 0)
    return max(MINIMUM_MB, machine_mb() // 2), swap // 2


def pool_used_mb() -> int:
    """What the scripts hold. Cached files don't count: the kernel drops those by itself."""
    for line in _read(_pool() + "/memory.stat").splitlines():
        if line.startswith("anon "):
            return int(line.split()[1]) >> 20
    return 0


def _wait_for_room() -> None:
    import time

    full = pool_mb()[0] * NEARLY_FULL
    if pool_used_mb() <= full:
        return
    print(f"memory: other scripts are using {pool_used_mb()} of {pool_mb()[0]} MB; waiting up to {WAIT_SECONDS} "
          "seconds for room", file=sys.stderr, flush=True)
    until = time.monotonic() + WAIT_SECONDS
    while pool_used_mb() > full and time.monotonic() < until:
        time.sleep(1)


def join_pool(name: str) -> str:
    """Move this process into its own group in the pool. Returns "" or why it has none.

    The group is what the kernel stops when it is full, so a runaway script never
    counts against the service that holds the agent sessions.
    """
    import re
    import subprocess
    import time

    here = _group()
    if not here:
        return "this machine has no memory groups (cgroup v2)"
    if in_pool():
        return ""  # started by a script that is in the pool: they share its group
    # A terminal pane's group is a wall around one agent session, not a budget for one script.
    if _read(here + "/memory.max").isdigit() and f"/{PANES}/" not in here:
        return "the group it was started in already has a limit"
    if os.environ.get("SYSTEMD_EXEC_PID", "") in {str(os.getpid()), str(os.getppid())}:
        return "it runs as a service, which keeps its own group"
    runtime = f"/run/user/{os.getuid()}"
    environment = {**os.environ, "XDG_RUNTIME_DIR": os.environ.get("XDG_RUNTIME_DIR") or runtime}

    def call(*command: str) -> str:
        try:
            done = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"{command[0]}: {exc}"
        return "" if done.returncode == 0 else (done.stderr.strip().splitlines() or [f"{command[0]} failed"])[-1]

    pool, pool_swap = (value << 20 for value in pool_mb())
    if _read(_pool() + "/memory.max") != str(pool):
        problem = call("systemctl", "--user", "set-property", "--runtime", POOL,
                       f"MemoryMax={pool}", f"MemorySwapMax={pool_swap}")
        if problem:
            return problem
    _wait_for_room()
    requested = requested_limit_mb()
    budget = (default_limit_mb() if requested is None else requested) << 20
    limits = ["MemoryMax", "t", str(budget), "MemorySwapMax", "t", str(budget // 2)] if budget else []
    label = re.sub(r"[^A-Za-z0-9_.]+", "_", os.path.basename(name)) or "script"
    unit = f"bbh-{label}-{os.getpid()}-{time.monotonic_ns()}.scope"
    problem = call("busctl", "--user", "--quiet", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                   "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))", unit, "fail",
                   str(4 + len(limits) // 3), "Slice", "s", POOL, "PIDs", "au", "1", str(os.getpid()),
                   "OOMPolicy", "s", "continue", "CollectMode", "s", "inactive-or-failed", *limits, "0")
    until = time.monotonic() + 2
    while not problem and not in_pool() and time.monotonic() < until:
        time.sleep(0.002)
    return problem or ("" if in_pool() else "systemd did not move it in time")


def requested_limit_mb() -> int | None:
    """What BBH_MEMORY_LIMIT_MB asks for, or None when it is unset or unusable."""
    value = os.environ.get(LIMIT_ENV, "").strip()
    if not value:
        return None
    if value.isdigit():
        return int(value)
    print(f"memory limit: {LIMIT_ENV}={value!r} is not a whole number of MB; using the default", file=sys.stderr)
    return None


def apply() -> int | None:
    """Limit this process and what it starts. Returns the limit in MB, or None when there is none."""
    soft, hard = resource.getrlimit(resource.RLIMIT_DATA)
    requested = requested_limit_mb()
    wanted = (default_limit_mb() if requested is None else requested) << 20
    if in_pool():
        # The group slows it down past its budget. This one stops it just before the
        # kernel would, because a MemoryError can say why and a kill can't.
        wanted = wanted * 3 // 2 * 95 // 100
    if requested == 0:
        wanted = hard
    elif requested is None and soft != resource.RLIM_INFINITY:
        wanted = min(wanted, soft)  # a stricter limit from the caller stays
    if hard != resource.RLIM_INFINITY and (wanted == resource.RLIM_INFINITY or wanted > hard):
        wanted = hard
    resource.setrlimit(resource.RLIMIT_DATA, (wanted, hard))
    _die_before_the_sessions()
    return None if wanted == resource.RLIM_INFINITY else wanted >> 20


def _die_before_the_sessions() -> None:
    """If the machine still runs out, let the kernel pick a script over an agent session."""
    try:
        with open("/proc/self/oom_score_adj", "r+", encoding="ascii") as handle:
            if int(handle.read()) < 1000:
                handle.seek(0)
                handle.write("1000")
    except OSError:
        pass  # not Linux, or not allowed; the limit itself is already set


def lift() -> None:
    """For `preexec_fn` when a script starts `claude`: one session reserves more than the limit."""
    _, hard = resource.getrlimit(resource.RLIMIT_DATA)
    resource.setrlimit(resource.RLIMIT_DATA, (hard, hard))


def start() -> None:
    """Apply the limit and explain it when an uncaught MemoryError ends the script."""
    limit = apply()
    previous = sys.excepthook
    # Python can read the startup file twice, through lib and lib64; explain once.
    if getattr(previous, "explains_memory_limit", False):
        return
    import atexit

    atexit.register(_note_peak)

    def explain(kind, error, trace):
        previous(kind, error, trace)
        if issubclass(kind, MemoryError) and limit is not None:
            more = (f"If it really needs more at once, rerun with {LIMIT_ENV}=<MB>." if in_pool() else
                    "Started with `bbh` it gets half as much again, on disk.")
            print(
                f"memory limit: this process reached BBH's limit of {limit} MB and was stopped; its result is "
                f"incomplete.\nRead the input in pieces instead of loading it whole. {more}",
                file=sys.stderr,
            )

    explain.explains_memory_limit = True
    sys.excepthook = explain
    _pace_requests()


def _pace_requests() -> None:
    """The other thing every Python here does by itself: its requests take turns (pace_requests.py)."""
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "pace_requests.py")
    try:
        import types

        module = types.ModuleType("bbh_pace_requests")
        module.__file__ = path
        with open(path, encoding="utf-8") as handle:
            code = compile(handle.read(), path, "exec")
        sys.modules[module.__name__] = module
        exec(code, module.__dict__)
        module.install()
    except Exception as exc:  # a script that can't be paced still runs, and says so
        print(f"bbh pacing: off, requests are not paced: {type(exc).__name__}: {exc}", file=sys.stderr)


def _peaks_file() -> str:
    state = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(state, "ghost", "memory-peaks.jsonl")


def _note_peak() -> None:
    """Say when a script of this checkout held a lot, while it's still only slow and not yet a crash."""
    import json
    import time

    peak = next((int(line.split()[1]) >> 10 for line in _read("/proc/self/status").splitlines()
                 if line.startswith("VmHWM:")), 0)
    # realpath: a worktree that links .venv notes its scripts by their own path.
    script = os.path.realpath(sys.argv[0]) if getattr(sys, "argv", None) and sys.argv[0] else ""
    if peak < WORTH_NOTING_MB or not script.endswith(".py") or "/site-packages/" in script:
        return
    print(f"memory: {os.path.basename(script)} held {peak} MB at its peak. If that grows with its input, make it "
          "read in pieces (SCRIPT_POLICY.md).", file=sys.stderr)
    try:
        os.makedirs(os.path.dirname(_peaks_file()), exist_ok=True)
        with open(_peaks_file(), "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"script": script, "peak_mb": peak, "at": int(time.time())}) + "\n")
    except OSError as exc:
        print(f"memory: could not save that in {_peaks_file()}: {exc}", file=sys.stderr)


def report() -> int:
    import json
    import time

    worst: dict[str, tuple[int, int, int]] = {}
    damaged = 0
    try:
        with open(_peaks_file(), encoding="utf-8") as handle:
            for line in handle:
                try:
                    row = json.loads(line)
                    peak, runs, last = worst.get(row["script"], (0, 0, 0))
                    worst[row["script"]] = (max(peak, row["peak_mb"]), runs + 1, max(last, row["at"]))
                except (ValueError, KeyError, TypeError):
                    damaged += 1
    except FileNotFoundError:
        print(f"no script has gone over {WORTH_NOTING_MB} MB since this was first recorded ({_peaks_file()})")
        return 0
    for script, (peak, runs, last) in sorted(worst.items(), key=lambda item: -item[1][0]):
        print(f"{peak:6d} MB  {runs:4d} runs  last {time.strftime('%Y-%m-%d', time.localtime(last))}  {script}")
    if damaged:
        print(f"{damaged} damaged lines skipped in {_peaks_file()}", file=sys.stderr)
    return 0


def show() -> int:
    limit = apply()
    if not in_pool():
        print("memory limit: off" if limit is None else f"memory limit: {limit} MB for this process, then a MemoryError")
        print("no group of its own; " + (join_pool("show") or "one is made when it's started with bbh"))
        return 0
    ram, swap = pool_mb()
    own = _read(_group() + "/memory.max")
    print(f"this script: {int(own) >> 20} MB of RAM, then {int(own) >> 21} MB on disk (slower), then it's stopped"
          if own.isdigit() else "this script: the whole pool")
    print(f"all scripts together: {ram} MB of RAM and {swap} MB on disk; {pool_used_mb()} MB in use")
    for name in sorted(os.listdir(_pool())):
        used = _read(f"{_pool()}/{name}/memory.current")
        if name.endswith(".scope") and used.isdigit():
            print(f"  {int(used) >> 20:6d} MB  {name}")
    return 0


def install() -> str:
    """Write the startup file into the environment that runs this script."""
    import sysconfig

    if sys.prefix == sys.base_prefix:
        raise SystemExit("memory limit: run install with the checkout's .venv/bin/python, not the system Python")
    path = os.path.join(sysconfig.get_path("purelib"), STARTUP_FILE)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(STARTUP_LINE)
    return path


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("show", "report", "install"))
    action = parser.parse_args().action
    if action == "install":
        print(f"memory limit: every Python in this environment now applies it ({install()})")
        return 0
    return report() if action == "report" else show()


if __name__ == "__main__":
    sys.exit(main())
