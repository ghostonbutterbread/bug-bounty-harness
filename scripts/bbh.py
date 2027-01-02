#!/usr/bin/env python3
"""Lane-safe dispatcher for repository-owned BBH tools.

The command resolves this file's physical location, so a symlinked launcher
runs tools from the same checkout that supplied the launcher. It deliberately
does not read HARNESS_ROOT.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from typing import Final

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
# setup.sh --install-python-deps writes the manifest's sha256 here after a
# successful install, so the drift check can compare content instead of mtimes.
REQUIREMENTS_STAMP: Final = ".bbh-requirements.sha256"
REPAIR_ENV: Final = "BBH_AUTO_REPAIR"
REPAIR_DISABLED: Final = {"0", "false", "no", "off"}
REPAIR_TIMEOUT_SECONDS: Final = 600
JS_RUNTIME_MODULES: Final = ("tree_sitter", "tree_sitter_javascript")
CORE_RUNTIME_MODULES: Final = ("bounty_core", "tree_sitter", "tree_sitter_javascript")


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


def load_sibling(name: str):
    """Import a module next to this file from this checkout, not from sys.path."""
    spec = importlib.util.spec_from_file_location(f"bbh_{name}", REPO_ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def catalog_candidates(value: str, limit: int = 3) -> list[str]:
    """Return tools whose own name matches a guessed one (agents/accounts.py)."""
    try:
        catalog = load_sibling("script_catalog")
        guess = catalog.words(Path(value).stem)
        hits = catalog.find(catalog.build(REPO_ROOT), " ".join(guess))
    except (OSError, ImportError, AttributeError):
        return []
    named = [tool.path for tool in hits if set(guess) & set(catalog.name_words(tool.path))]
    return named[:limit]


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
        if not siblings and not path.is_dir():  # a folder isn't a misspelled tool
            siblings = catalog_candidates(value)
        if siblings:
            message += "; did you mean " + " or ".join(f"bbh {sibling}" for sibling in siblings) + "?"
        else:
            message += " (give a repository-relative path such as agents/<tool>.py or scripts/<tool>.py)"
        message += " Search by job with: bbh --find <words>"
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


def auto_repair_enabled() -> bool:
    """Return whether this invocation may repair its checkout venv automatically."""
    if os.environ.get("BBH_SKIP_DEP_CHECK"):
        return False
    return os.environ.get(REPAIR_ENV, "1").strip().lower() not in REPAIR_DISABLED


def installer_path() -> Path | None:
    installer = REPO_ROOT / "setup.sh"
    return installer if installer.is_file() else None


def _tail(text: str, limit: int = 1600) -> str:
    lines = [line for line in str(text or "").strip().splitlines() if line.strip()]
    return "\n".join(lines[-12:])[-limit:]


def repair_runtime(reason: str) -> bool:
    """Run this checkout's installer once when its venv is missing or stale.

    stdout stays untouched for the dispatched tool's JSON; progress and any
    failure detail go to stderr. Linked shared environments are never written
    through (setup.sh refuses too).
    """
    installer = installer_path()
    if installer is None:
        return False
    print(f"bbh: repairing this checkout's virtual environment ({reason})", file=sys.stderr)
    try:
        completed = subprocess.run(
            ["bash", str(installer), "--install-python-deps"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=REPAIR_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"bbh: virtual-environment repair failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return False
    if completed.returncode != 0:
        print(f"bbh: virtual-environment repair failed (exit {completed.returncode})", file=sys.stderr)
        detail = _tail(completed.stderr or completed.stdout)
        if detail:
            print(detail, file=sys.stderr)
        return False
    print("bbh: virtual environment repaired", file=sys.stderr)
    return True


def missing_modules(interpreter: Path, modules: tuple[str, ...]) -> list[str]:
    """Probe modules without importing them; return any that find_spec cannot resolve."""
    if not modules:
        return []
    code = (
        "import importlib.util, sys\n"
        "print(','.join(name for name in sys.argv[1:] if importlib.util.find_spec(name) is None))\n"
    )
    try:
        completed = subprocess.run(
            [str(interpreter), "-c", code, *modules],
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return list(modules)
    found_missing = [name for name in completed.stdout.strip().split(",") if name]
    if completed.returncode != 0 and not found_missing:
        return list(modules)
    return found_missing


def required_modules_for(target: Path | None, venv: Path | None = None) -> tuple[str, ...]:
    if target is not None and target.name == "js_analyzer.py":
        return JS_RUNTIME_MODULES
    if venv is not None:
        site_packages = venv_site_packages(venv)
        try:
            if site_packages is not None and any(site_packages.iterdir()):
                return CORE_RUNTIME_MODULES
        except OSError:
            pass
    return ()


def runtime_python(target: Path | None = None) -> Path:
    """Return this checkout's dependency interpreter, repairing a broken venv quickly."""
    interpreter = REPO_ROOT / ".venv" / "bin" / "python"
    venv = REPO_ROOT / ".venv"
    linked = venv.is_symlink()
    setup = installer_path()

    def usable() -> bool:
        return interpreter.is_file() and os.access(interpreter, os.X_OK)

    def can_repair() -> bool:
        return setup is not None and not linked and auto_repair_enabled()

    if not usable():
        if can_repair() and repair_runtime("virtual environment interpreter is missing or not executable"):
            pass
        if not usable():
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
    if warning and can_repair():
        if repair_runtime("installed dependencies differ from requirements.txt"):
            warning = dependency_drift_warning()
    if warning:
        # stderr only: these tools emit machine-readable JSON on stdout.
        print(warning, file=sys.stderr)

    if not os.environ.get("BBH_SKIP_DEP_CHECK"):
        needed = required_modules_for(target, venv)
        missing = missing_modules(interpreter, needed)
        if missing and can_repair():
            if repair_runtime("missing runtime modules: " + ", ".join(missing)):
                missing = missing_modules(interpreter, needed)
        if missing:
            print(
                "bbh: warning: this checkout's .venv is missing runtime module(s) "
                + ", ".join(missing)
                + "; run (cd \"$(bbh --root)\" && ./setup.sh --install-python-deps)",
                file=sys.stderr,
            )
    return interpreter


def command_for(path: Path, args: list[str]) -> list[str]:
    if path.suffix == ".py":
        python = runtime_python(path)
        return [str(python), str(path), *args]
    if os.access(path, os.X_OK):
        return [str(path), *args]
    raise ValueError("BBH target must be a Python file or an executable script")


# What an agent comes here asking, and the command that answers it. Keep it to one screen:
# the skills own the detail, and tests/test_bbh_launcher.py checks that every command still exists.
QUESTIONS: Final = (
    ("I'm stuck. What do we have that gives me X?",
     "agents/map_store.py query --program P --gives html-injection --intent gadget"),
    ("What can we chain right now?", "agents/map_store.py unlocked --program P"),
    ("Is this host in scope?", "agents/scope_validator.py check --program P HOST_OR_URL"),
    ("What do we know about this URL?", "agents/map_store.py query --program P --url URL"),
    ("What have we already tried on this host?", "scripts/read_attempts.py --program P --lane web --host HOST"),
    ("Save a gadget and see what it opens",
     "agents/map_store.py write --program P --url URL --surface CLASS --tags gadget --needs ... --gives ... --body ..."),
    ("Record a finding a verifier reproduced", "agents/me_ledger.py add --help"),
    ("Which controls are left to beat?", "agents/controls.py board --program P"),
    ("Which leads are open?", "agents/leads.py search --program P"),
    ("What's covered so far?", "agents/coverage.py brief --program P --family web_bounty --lane web"),
    ("Log a deliberate test", "scripts/append_attempt.py --help"),
)


def usage() -> str:
    return (
        "Usage: bbh [--class CLASS [--program P] [--url URL] | --find WORDS... | --list | --root | --print-command PATH | REPO_RELATIVE_SCRIPT [ARG ...]]\n"
        "  bbh --class xss --program P    which scripts help with this class, P's own too, and how to start each\n"
        "  bbh --find record attempt      which script does this job?\n"
        "  bbh --list                     every script, one line each\n"
        "  bbh agents/leads.py --help     one script's commands and options\n"
        "  bbh curl URL ...               curl, after its turn: the program's rate limit is kept for you"
    )


def questions() -> str:
    lines = [f"  {asked}\n    bbh {command}" for asked, command in QUESTIONS]
    return "\n".join(["Start here (P is the program):", *lines,
                      "How to use them well: the skill of the same name (map-store, ledger, ...)."])


def show_queue_notices(args: list[str]) -> None:
    """Pass on what the request queue wants this agent to know (off scope, a 429 hold)."""
    try:
        folder = Path(os.environ.get("BBH_QUEUE_DIR") or f"/run/user/{os.getuid()}/bbh-queue") / "notices"
        if not folder.is_dir():
            folder = Path.home() / ".local/state/ghost/request-queue/notices"
        if not any(entry.stat().st_size for entry in os.scandir(folder)):
            return
        spec = importlib.util.spec_from_file_location(
            "bbh_request_queue", REPO_ROOT / "skills/chromium-test/scripts/request_queue.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        for text in module.pending_notices(args):
            print(f"bbh notice: {text}", file=sys.stderr)
    except FileNotFoundError:
        return  # no proxy has had anything to say
    except Exception as exc:  # a notice must never stop the command it rides on
        print(f"bbh: queue notices could not be read: {type(exc).__name__}: {exc}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help"}:
        print(usage())
        print(questions())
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
    if args[0] in {"--list", "--find"}:
        return load_sibling("script_catalog").main(REPO_ROOT, args)
    if args[0] == "--class" or args[0].startswith("--class="):
        args = ["scripts/legwork.py", "table", *args]  # it owns the table of which script fits which class
    if args[0] == "curl":
        args = ["scripts/pace_requests.py", *args]  # curl, after its turn in the request queue
    if args[0].startswith("-"):
        print(f"bbh: unknown option {args[0]!r}", file=sys.stderr)
        print(usage(), file=sys.stderr)
        return 2

    try:
        path = script_path(args[0])
        command = command_for(path, args[1:])
    except (ValueError, RuntimeError) as exc:
        print(f"bbh: {exc}", file=sys.stderr)
        if not Path(args[0]).suffix and not sibling_candidates(args[0]):
            print(questions(), file=sys.stderr)  # `bbh agents/` or `bbh search`: they're looking for a tool
        return 2
    show_queue_notices(args)
    environment = os.environ.copy()
    # Package-style BBH imports must resolve from the same physical checkout as
    # the selected launcher; inherited PYTHONPATH must not select another tree.
    environment["PYTHONPATH"] = str(REPO_ROOT)
    memory = load_sibling("memory_limit")
    memory.join_pool(path.name)  # without a group, the plain limit below still holds
    memory.apply()
    os.execvpe(command[0], command, environment)
    raise AssertionError("os.execvpe returned unexpectedly")


if __name__ == "__main__":
    raise SystemExit(main())
