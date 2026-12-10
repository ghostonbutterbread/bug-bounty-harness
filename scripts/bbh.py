#!/usr/bin/env python3
"""Lane-safe dispatcher for repository-owned BBH tools.

The command resolves this file's physical location, so a symlinked launcher
runs tools from the same checkout that supplied the launcher. It deliberately
does not read HARNESS_ROOT.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import Final

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
# setup.sh --install-python-deps writes the manifest's sha256 here after a
# successful install, so the drift check can compare content instead of mtimes.
REQUIREMENTS_STAMP: Final = ".bbh-requirements.sha256"


def sibling_candidates(value: str) -> list[str]:
    """Return existing repository scripts that share the requested file name.

    Agents often guess the wrong directory (agents/ for scripts/) or give a
    bare tool name; both deserve a pointer instead of a bare "missing" error.
    """
    name = Path(value).name
    if not name or name in {".", ".."}:
        return []
    names = [name] if "." in name else [name, f"{name}.py"]
    directories = [REPO_ROOT / "agents", REPO_ROOT / "scripts", *sorted(REPO_ROOT.glob("skills/*/scripts"))]
    found = []
    for directory in directories:
        for candidate_name in names:
            candidate = directory / candidate_name
            if candidate.is_file():
                relative = candidate.relative_to(REPO_ROOT).as_posix()
                if relative != Path(value).as_posix() and relative not in found:
                    found.append(relative)
    return found


def script_path(value: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute():
        raise ValueError(
            "BBH script path must be relative to the repository root. "
            "To run a script outside the checkout (for example a scratchpad helper) with this "
            f"checkout's dependencies, use: PYTHONPATH={REPO_ROOT} {REPO_ROOT / '.venv' / 'bin' / 'python'} {value}"
        )
    path = (REPO_ROOT / candidate).resolve()
    if REPO_ROOT not in path.parents:
        raise ValueError("BBH script path escapes the repository root")
    if not path.is_file():
        message = f"BBH script is missing from this checkout: {value}"
        siblings = sibling_candidates(value)
        if siblings:
            message += "; did you mean " + " or ".join(f"bbh {sibling}" for sibling in siblings) + "?"
        else:
            message += " (give a repository-relative path such as agents/<tool>.py or scripts/<tool>.py)"
        raise RuntimeError(message)
    return path


def venv_site_packages(venv: Path) -> Path | None:
    """Return the site-packages directory of the venv's own interpreter.

    A venv can hold leftovers for another Python version (lib/python3.12 next
    to the active lib/python3.11); pyvenv.cfg names the version actually in use.
    """
    try:
        config = (venv / "pyvenv.cfg").read_text(encoding="utf-8")
    except OSError:
        config = ""
    for line in config.splitlines():
        key, _, value = line.partition("=")
        if key.strip() in {"version_info", "version"}:
            parts = value.strip().split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                site_packages = venv / "lib" / f"python{parts[0]}.{parts[1]}" / "site-packages"
                return site_packages if site_packages.is_dir() else None
    found = [path for path in (venv / "lib").glob("python*/site-packages") if path.is_dir()]
    return found[0] if len(found) == 1 else None


def dependency_drift_warning() -> str | None:
    """Return a warning when the manifest is newer than the installed environment.

    A manifest change does not reach an already-provisioned environment: the
    checkout moves with git, the .venv only moves when someone reinstalls. That
    gap is invisible in normal use, because the package still imports and every
    entry point that predates the change keeps working.

    When setup.sh has recorded the manifest hash of its last install, compare
    that hash: exact. Without the record, fall back to a cheap screen that is
    not proof: the manifest mtime against the interpreter's own site-packages.
    Git rewrites a file only when its content differs, so the manifest mtime
    tracks the last real dependency edit rather than tree movement; a fresh
    clone or a restored .venv can still mislead.
    """
    if os.environ.get("BBH_SKIP_DEP_CHECK"):
        return None
    venv = REPO_ROOT / ".venv"
    try:
        manifest = REPO_ROOT / "requirements.txt"
        if not manifest.is_file():
            return None
        linked = venv.is_symlink()
        stamp = venv / REQUIREMENTS_STAMP
        if stamp.is_file():
            # Recorded by setup.sh after a verified install: exact, not a heuristic.
            recorded = stamp.read_text(encoding="utf-8").strip()
            if recorded == hashlib.sha256(manifest.read_bytes()).hexdigest():
                return None
            if linked:
                return linked_venv_warning(venv)
            return (
                "bbh: warning: requirements.txt changed since this checkout's .venv was last "
                "installed; run (cd \"$(bbh --root)\" && ./setup.sh --install-python-deps) "
                "(silence with BBH_SKIP_DEP_CHECK=1)"
            )
        if linked:
            # A linked worktree shares the target checkout's environment, so the
            # question is whether the two manifests agree; mtimes say nothing here.
            source = venv.resolve().parent / "requirements.txt"
            if source.is_file() and source.read_bytes() == manifest.read_bytes():
                return None
            return linked_venv_warning(venv)
        site_packages = venv_site_packages(venv)
        if site_packages is None:
            return None
        if manifest.stat().st_mtime <= site_packages.stat().st_mtime:
            return None
    except OSError:
        return None
    return (
        "bbh: warning: requirements.txt is newer than this checkout's .venv; "
        "mtime is only a heuristic. Compare installed dependencies, including "
        "VCS revisions, with requirements.txt; the warning persists until setup.sh "
        "records an install. "
        "For guidance: bbh --print-command docs/bbh-launcher.md; if mismatched, run "
        "(cd \"$(bbh --root)\" && ./setup.sh --install-python-deps) "
        "(silence with BBH_SKIP_DEP_CHECK=1)"
    )


def linked_venv_warning(venv: Path) -> str:
    """Warn about drift without pointing the installer at a shared environment."""
    return (
        "bbh: warning: requirements.txt differs from what this checkout's .venv provides. "
        f"That .venv is a link to the shared environment {venv.resolve()}: do not install "
        "through it (setup.sh refuses). If this branch changes requirements.txt, replace the "
        f"link with a worktree-local venv: unlink {venv} && "
        f"(cd {REPO_ROOT} && ./setup.sh --install-python-deps) "
        "(silence with BBH_SKIP_DEP_CHECK=1)"
    )


def main_checkout() -> Path | None:
    """Return the main checkout when this checkout is a linked git worktree."""
    marker = REPO_ROOT / ".git"
    try:
        if not marker.is_file():
            return None
        gitdir = Path(marker.read_text(encoding="utf-8").partition("gitdir:")[2].strip())
        if not gitdir.is_absolute():
            gitdir = REPO_ROOT / gitdir
        common = (gitdir / (gitdir / "commondir").read_text(encoding="utf-8").strip()).resolve()
    except OSError:
        return None
    return common.parent if common.name == ".git" else None


def runtime_python() -> Path:
    """Return this checkout's dependency interpreter or explain how to create it."""
    interpreter = REPO_ROOT / ".venv" / "bin" / "python"
    if not interpreter.is_file() or not os.access(interpreter, os.X_OK):
        message = "BBH virtual environment is missing; run ./setup.sh --install-python-deps from this checkout"
        main = main_checkout()
        if main is not None and (main / ".venv" / "bin" / "python").is_file():
            message += (
                ". In this linked worktree you can instead reuse the main checkout's environment: "
                f"ln -s {main / '.venv'} {REPO_ROOT / '.venv'} "
                "(never install packages through that link; see AGENTS.md)"
            )
        raise RuntimeError(message)
    warning = dependency_drift_warning()
    if warning:
        # stderr only: these tools emit machine-readable JSON on stdout.
        print(warning, file=sys.stderr)
    return interpreter


def command_for(path: Path, args: list[str]) -> list[str]:
    if path.suffix == ".py":
        python = runtime_python()
        return [str(python), str(path), *args]
    if os.access(path, os.X_OK):
        return [str(path), *args]
    raise ValueError("BBH target must be a Python file or an executable script")


def usage() -> str:
    return "Usage: bbh [--root | --print-command PATH | REPO_RELATIVE_SCRIPT [ARG ...]]"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help"}:
        print(usage())
        return 0
    if args == ["--root"]:
        print(REPO_ROOT)
        return 0
    if args[0] == "--print-command":
        if len(args) != 2:
            print("--print-command requires exactly one repository-relative path", file=sys.stderr)
            return 2
        try:
            print(script_path(args[1]))
        except (ValueError, RuntimeError) as exc:
            print(f"bbh: {exc}", file=sys.stderr)
            return 2
        return 0
    if args[0].startswith("-"):
        print(f"bbh: unknown option {args[0]!r}", file=sys.stderr)
        print(usage(), file=sys.stderr)
        return 2

    try:
        path = script_path(args[0])
        command = command_for(path, args[1:])
    except (ValueError, RuntimeError) as exc:
        print(f"bbh: {exc}", file=sys.stderr)
        return 2
    environment = os.environ.copy()
    # Package-style BBH imports must resolve from the same physical checkout as
    # the selected launcher; inherited PYTHONPATH must not select another tree.
    environment["PYTHONPATH"] = str(REPO_ROOT)
    os.execvpe(command[0], command, environment)
    raise AssertionError("os.execvpe returned unexpectedly")


if __name__ == "__main__":
    raise SystemExit(main())
