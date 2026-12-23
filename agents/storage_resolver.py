"""Print where a program's files live: the resolved lane, recon, ledger and report paths.

A compatibility facade over :mod:`bounty_core.storage`. This module also owns BBH's side of the ``HARNESS_SHARED_BASE`` contract.
``bounty_core`` is a pinned library that takes an explicit root and reads no
environment; the variable is documented in this repository's README, so the
root is resolved here and passed down. Without that, ``resolve_storage()`` and
the env-reading callers (``agents/recon/bus.py``, ``agents/live_map.py``,
``agents/hybrid_runner.py``) would disagree whenever the variable is set.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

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
        normalize_lane,
        normalize_program,
        resolve_family_lane,
        resolve_storage,
    )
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


def default_scopes_base() -> Path:
    """``<shared root>/scopes``: the sibling of the family root (``~/Shared/scopes``)."""
    base = shared_base()
    return (base.parent if base.name in VALID_FAMILIES else base) / "scopes"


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
    entry = base / name
    if not entry.is_symlink():
        return name
    try:
        target = entry.resolve(strict=True)
        base_dir = base.resolve(strict=True)
    except OSError:
        return name
    if not target.is_dir() or target.parent != base_dir or target.name == name:
        return name
    print(f"[storage] program alias {name!r} resolves to {target.name!r} via {entry}; using {target.name!r}",
          file=sys.stderr)
    legacy = (family_root if family_root is not None else shared_base()) / name
    if legacy.is_dir() and not legacy.is_symlink():
        print(f"[storage] a separate tree still exists at {legacy}; merge it into "
              f"{legacy.with_name(target.name)} (operator step) so nothing is read from two places",
              file=sys.stderr)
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

    ``HARNESS_SHARED_BASE`` names the root *including* its family segment
    (default ``~/Shared/web_bounty``), while ``resolve_storage`` wants the base
    above the family and appends the family itself. Strip a trailing known
    family so a configured root is not doubled into ``.../web_bounty/web_bounty``.
    An explicit ``root_override`` wins over the environment.
    """
    if root_override is not None:
        return resolve_storage(program, family=family, lane=lane, root_override=root_override, create=create)
    base = shared_base()
    override = base.parent if base.name in VALID_FAMILIES else base
    return resolve_storage(
        canonical_program(program), family=family, lane=lane, root_override=override, create=create
    )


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
