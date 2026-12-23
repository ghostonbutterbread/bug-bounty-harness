"""Print where a program's files live: the resolved lane, recon, ledger and report paths.

A compatibility facade over :mod:`bounty_core.storage`. This module also owns BBH's side of the ``HARNESS_SHARED_BASE`` contract.
``bounty_core`` is a pinned library that takes an explicit root and reads no
environment; the variable is documented in this repository's README, so the
root is resolved here and passed down. Take ``resolve_storage`` from this module,
never from ``bounty_core``, and pass ``default_root()`` to a Core function that
resolves its own path; otherwise that store ignores the variable.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

try:
    from bounty_core.storage import (  # noqa: E402
        BINARIES_FAMILY,
        DEFAULT_LANES,
        NOTE_BUCKETS,
        REPORT_STATES,
        VALID_FAMILIES,
        WEB_FAMILY,
        StorageLayout,
        build_me_context,
        ensure_layout,
        infer_family_from_lane,
        normalize_family,
        resolve_family_lane,
    )
    from bounty_core.storage import normalize_lane as _core_normalize_lane  # noqa: E402
    from bounty_core.storage import normalize_program as _core_normalize_program  # noqa: E402
    from bounty_core.storage import resolve_storage as _core_resolve_storage  # noqa: E402
    from bounty_core.target_identity import (  # noqa: E402
        TargetIdentity,
        TargetIdentityEvidence,
        resolve_target_identity,
    )
except ModuleNotFoundError as exc:
    if exc.name == "bounty_core":
        # A tool started with a bare python3 lacks the checkout's .venv, which
        # holds the pinned bounty-core; say how to run it instead.
        hint = ("BBH tools need this checkout's .venv, which has the pinned bounty-core: run "
                "them as 'bbh <repo-relative-path> ...' (docs/bbh-launcher.md), not with a bare python3.")
    elif (exc.name or "").startswith("bounty_core."):
        # bounty_core imports but lacks a module this checkout needs: the venv is
        # older than requirements.txt, or another bounty-core copy shadows it.
        hint = ("The installed bounty-core is older than this checkout's pin, or another copy on "
                "PYTHONPATH shadows it: re-sync the venv with ./setup.sh --install-python-deps "
                "from this checkout (see docs/bbh-launcher.md if .venv is a shared link).")
    else:
        raise
    raise ModuleNotFoundError(f"{exc.msg}. {hint}", name=exc.name) from exc


#: Documented in README.md -- canonical shared bounty root. The default is a
#: portable home-derived anchor, never one machine's absolute path.
HARNESS_SHARED_BASE = "HARNESS_SHARED_BASE"
SHARED_BASE_DEFAULT = "~/Shared/web_bounty"


def shared_base() -> Path:
    """The configured shared bounty root, or the documented default."""
    return Path(os.environ.get(HARNESS_SHARED_BASE) or SHARED_BASE_DEFAULT).expanduser()


#: Documented in README.md -- wordlists directory.
HARNESS_WORDLISTS = "HARNESS_WORDLISTS"
WORDLISTS_DEFAULT = "/usr/share/wordlists"


def wordlists_root() -> Path:
    """The configured wordlists directory, or the documented default."""
    return Path(os.environ.get(HARNESS_WORDLISTS) or WORDLISTS_DEFAULT).expanduser()


def _above_family(base: Path) -> Path:
    """The variable names the root including its family; Core wants the folder above that."""
    return base.parent if base.name in VALID_FAMILIES else base


def default_root(root_override: str | Path | None = None) -> str | Path | None:
    """The root to hand Bounty Core: the caller's, else ``HARNESS_SHARED_BASE``'s, else None for ``~/Shared``."""
    if root_override is not None or not os.environ.get(HARNESS_SHARED_BASE):
        return root_override
    base = _above_family(shared_base())
    return None if base.resolve(strict=False) == (Path.home() / "Shared").resolve(strict=False) else base


def default_scopes_base() -> Path:
    """``<shared root>/scopes``: the sibling of the family root (``~/Shared/scopes``)."""
    return _above_family(shared_base()) / "scopes"


def _named(kind: str, value: str, name: str) -> str:
    # Core keeps dots, so "." and ".." would land a store outside the program's own folder.
    if name in {".", ".."}:
        raise ValueError(f"{kind} {value!r} is a folder shortcut, not a name; pass the {kind}'s own name")
    return name


def normalize_program(value: str) -> str:
    return _named("program", value, _core_normalize_program(value))


def normalize_lane(value: str) -> str:
    return _named("lane", value, _core_normalize_lane(value))


#: Second trees already named in this process, so a command that opens four stores says it once.
_NAMED_TREES: set[Path] = set()


def warn_second_tree(layout: StorageLayout) -> None:
    """Say on stderr when this program also has a tree under its other name.

    ``scopes/<alias>`` symlinks give one program two names, and stores written
    under each name sit in separate trees. A store opens exactly the name it was
    given: switching names here would hide whatever sits in the tree it stopped
    reading. So the answer stays, and the reader is told what it leaves out.
    """
    scopes = layout.base_root / "scopes"
    canonical = _alias_target(layout.program, scopes) or layout.program
    names = {canonical}
    try:
        names |= {entry.name for entry in scopes.iterdir()
                  if entry.is_symlink() and _alias_target(entry.name, scopes) == canonical}
    except OSError:
        return  # no saved scope here, so no alias to know about
    for name in sorted(names - {layout.program}):
        other = layout.family_root / name
        if other in _NAMED_TREES or other.is_symlink() or not other.is_dir():
            continue
        _NAMED_TREES.add(other)
        print(f"[storage] {layout.program!r} and {name!r} are the same program, and {other} holds a separate tree. "
              f"This command used only {layout.program!r}; run it again as {name!r} to cover both", file=sys.stderr)


def resolve_storage(
    program: str,
    *,
    lane: str,
    root_override: str | Path | None = None,
    **kwargs: Any,
) -> StorageLayout:
    """Bounty Core's ``resolve_storage`` with ``HARNESS_SHARED_BASE`` applied and folder shortcuts refused."""
    layout = _core_resolve_storage(normalize_program(program), lane=normalize_lane(lane),
                                   root_override=default_root(root_override), **kwargs)
    warn_second_tree(layout)
    return layout


def canonical_program(program: str, *, scopes_base: Path | None = None, family_root: Path | None = None) -> str:
    """Resolve a program alias through its ``scopes/<name>`` symlink.

    ``scopes/anduril -> anduril_industries`` names one program twice; using the
    spelling literally splits its artifacts into two trees. Returns ``program``
    unchanged unless ``scopes/<program>`` is a symlink to a sibling program
    directory, and says so on stderr when it resolves one.
    """
    name = str(program or "").strip()
    base = scopes_base if scopes_base is not None else default_scopes_base()
    if not name or "/" in name or name in {".", ".."}:
        return name
    target = _alias_target(name, base)
    if target is None:
        return name
    print(f"[storage] program alias {name!r} resolves to {target!r} via {base / name}; using {target!r}",
          file=sys.stderr)
    legacy = (family_root if family_root is not None else shared_base()) / name
    if legacy.is_dir() and not legacy.is_symlink():
        _NAMED_TREES.add(legacy)
        print(f"[storage] a separate tree still exists at {legacy}; merge it into "
              f"{legacy.with_name(target)} (operator step) so nothing is read from two places",
              file=sys.stderr)
    return target


def _alias_target(name: str, scopes: Path) -> str | None:
    """The program ``scopes/<name>`` points at when it is a symlink to a sibling program folder."""
    entry = scopes / name
    if not entry.is_symlink():
        return None
    try:
        target = entry.resolve(strict=True)
        if not target.is_dir() or target.parent != scopes.resolve(strict=True) or target.name == name:
            return None
    except OSError:
        return None
    return target.name


def resolve(
    program: str,
    *,
    lane: str,
    family: str | None = None,
    root_override: str | Path | None = None,
    create: bool = False,
) -> StorageLayout:
    """``resolve_storage()`` under this repository's documented env contract.

    Also follows a program alias, unless the caller names an explicit ``root_override``.
    """
    if root_override is None:
        program = canonical_program(program)
    return resolve_storage(program, family=family, lane=lane, root_override=root_override, create=create)


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bbh agents/storage_resolver.py",
        description="Print the concrete canonical paths for a program lane, so "
        "guidance can cite this command instead of one machine's absolute path.",
    )
    parser.add_argument("program", nargs="?", help="program slug")
    parser.add_argument("--lane", help="lane, e.g. web, api, apk, exe, mac")
    parser.add_argument("--family", help="override the family inferred from the lane")
    parser.add_argument("--key", help="print only this path, e.g. lane_root, recon_root")
    parser.add_argument("--json", action="store_true", help="emit the full layout as JSON")
    parser.add_argument("--create", action="store_true", help="create the directories")
    parser.add_argument("--shared-base", action="store_true",
                        help="print the resolved shared root and exit")
    parser.add_argument("--wordlists", action="store_true",
                        help="print the resolved wordlists root and exit")
    args = parser.parse_args(argv)

    if args.shared_base:
        print(shared_base())
        return 0
    if args.wordlists:
        print(wordlists_root())
        return 0
    if not args.program or not args.lane:
        parser.error("program and --lane are required unless --shared-base is used")

    layout = resolve(args.program, lane=args.lane, family=args.family, create=args.create)
    payload = {k: v for k, v in layout.to_dict().items() if v is not None}
    if args.key:
        if args.key not in payload:
            parser.error(f"unknown key {args.key!r}; available: {', '.join(sorted(payload))}")
        print(payload[args.key])
        return 0
    if args.json:
        print(json.dumps(payload, indent=2, default=str))
        return 0
    for key in sorted(payload):
        value = payload[key]
        if isinstance(value, (str, Path)) and str(value).startswith("/"):
            print(f"{key}\t{value}")
    return 0


def write_context_files(
    layout: StorageLayout,
    *,
    handoff_text: str | None = None,
    overwrite_handoff: bool = False,
) -> dict[str, Path]:
    """Preserve the harness helper while using bounty-core layout creation."""
    ensure_layout(layout)

    profile_path = layout.context_root / "target_profile.json"
    me_context_path = layout.context_root / "me_context.md"
    handoff_path = layout.context_root / "session_handoff.md"

    profile_path.write_text(json.dumps(layout.to_dict(), indent=2) + "\n", encoding="utf-8")
    if not me_context_path.exists():  # ensure_layout keeps an edited one, so this must too
        me_context_path.write_text(build_me_context(layout), encoding="utf-8")

    if handoff_text:
        handoff_path.write_text(handoff_text.rstrip() + "\n", encoding="utf-8")
    elif overwrite_handoff or not handoff_path.exists():
        handoff_path.write_text(
            f"# Session Handoff\n\n"
            f"Program: {layout.program}\n"
            f"Family: {layout.family}\n"
            f"Lane: {layout.lane}\n\n"
            f"Canonical root: {layout.lane_root}\n",
            encoding="utf-8",
        )

    return {
        "target_profile": profile_path,
        "me_context": me_context_path,
        "session_handoff": handoff_path,
    }


__all__ = [
    "BINARIES_FAMILY",
    "HARNESS_SHARED_BASE",
    "HARNESS_WORDLISTS",
    "SHARED_BASE_DEFAULT",
    "WORDLISTS_DEFAULT",
    "DEFAULT_LANES",
    "NOTE_BUCKETS",
    "REPORT_STATES",
    "StorageLayout",
    "TargetIdentity",
    "TargetIdentityEvidence",
    "VALID_FAMILIES",
    "WEB_FAMILY",
    "build_me_context",
    "default_root",
    "ensure_layout",
    "infer_family_from_lane",
    "normalize_family",
    "normalize_lane",
    "normalize_program",
    "resolve",
    "resolve_family_lane",
    "resolve_storage",
    "shared_base",
    "wordlists_root",
    "resolve_target_identity",
    "write_context_files",
]


if __name__ == "__main__":  # pragma: no cover - thin CLI wrapper
    sys.exit(_main())
