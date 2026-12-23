#!/usr/bin/env python3
"""Stop one runaway script at a memory limit, before it takes the whole machine down.

`bbh`, pytest and every Python started from this checkout's `.venv` apply it by
themselves. A script that reaches the limit gets a MemoryError; other programs
keep running. The limit is per process: a quarter of the machine's memory, at
least 2048 MB. `BBH_MEMORY_LIMIT_MB=8000` sets another one, `0` turns it off.

  show      print the limit that applies here
  install   make every Python in this environment apply it (setup.sh does this)
"""

from __future__ import annotations

import os
import resource
import sys

LIMIT_ENV = "BBH_MEMORY_LIMIT_MB"
MINIMUM_MB = 2048
STARTUP_FILE = "bbh_memory_limit.pth"
# Runs in every Python of the environment, so it must never fail when the file is
# gone. realpath: a worktree that links .venv uses the checkout that owns it.
STARTUP_LINE = (
    "import os, sys; _bbh_limit = {'__name__': 'bbh_memory_limit', '__file__': os.path.join("
    "os.path.dirname(os.path.realpath(sys.prefix)), 'scripts', 'memory_limit.py')}; "
    "os.path.isfile(_bbh_limit['__file__']) and (exec(compile(open(_bbh_limit['__file__'], "
    "encoding='utf-8').read(), _bbh_limit['__file__'], 'exec'), _bbh_limit), _bbh_limit['start']())\n"
)


def default_limit_mb() -> int:
    total = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    return max(MINIMUM_MB, total // 4 // (1 << 20))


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
    if limit is None or getattr(previous, "explains_memory_limit", False):
        return

    def explain(kind, error, trace):
        previous(kind, error, trace)
        if issubclass(kind, MemoryError):
            print(
                f"memory limit: this process reached BBH's limit of {limit} MB and was stopped; its result is "
                "incomplete.\nRead the input in pieces instead of loading it whole. If it really needs more, "
                f"check `bbh scripts/memory_guard.py check` and rerun with {LIMIT_ENV}=<MB>.",
                file=sys.stderr,
            )

    explain.explains_memory_limit = True
    sys.excepthook = explain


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
    parser.add_argument("action", choices=("show", "install"))
    if parser.parse_args().action == "install":
        print(f"memory limit: every Python in this environment now applies it ({install()})")
        return 0
    limit = apply()
    print("memory limit: off" if limit is None else f"memory limit: {limit} MB per process")
    return 0


if __name__ == "__main__":
    sys.exit(main())
