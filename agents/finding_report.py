#!/usr/bin/env python3
"""Attach an existing written report to its finding (FID) in the ledger.

Registration updates navigation, not readiness or external submission state.
The standalone reporting skill creates and reviews the file; this command never
writes report content or runs a target-facing action.

It then checks that Ryushe can see the result: every file the report tells the
reader to use is a real file in the finding's folder, and Bounty Board, when it's
running, lists it. Run it again after any later change to the report or its PoC.
Exit 0: registered and complete. Exit 3: registered, but something is missing.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from bounty_core.ledger import record_final_finding_report


def register(
    program: str, fid: str, report: Path, *, lane: str,
    family: str | None = None, storage_root: Path | None = None,
) -> dict:
    # abspath, not resolve(): the packet check has to see a symlink to refuse it.
    report = Path(os.path.abspath(report.expanduser()))
    finding = record_final_finding_report(
        program, fid, report, family=family, lane=lane,
        root_override=storage_root,
    )
    if finding is None:
        raise ValueError(f"no finding found for {program}/{lane}/{fid}")
    submission = finding.get("submission") or {}
    state = submission.get("state") if isinstance(submission, dict) else None
    return {"fid": finding["fid"], "report_path": finding["report_path"],
            "evidence_path": finding.get("evidence_path"),
            "submission_state": state}


# A file the report tells the reader to run (`python3 poc.py`) or names as its PoC (`attacker.html`).
# Other script names are left out: reports quote the target's own scripts too.
RUN = re.compile(r"\b(?:python3?|node|bash|sh)\s+((?:\./|[\w-]+/)*[\w.-]+\.(?:py|js|mjs|sh))\b")
POC = re.compile(r"`((?:\./|[\w-]+/)*[\w.-]*(?:poc|attacker|exploit)[\w.-]*\.(?:py|js|mjs|sh|html|zip))`", re.I)


def named_files(text: str) -> set[str]:
    return {Path(name).name for name in RUN.findall(text) + POC.findall(text)}


def packet_files(packet: Path) -> tuple[set[str], set[str]]:
    """Real files and links in the finding's folder, as the Board walks it: no dot, ``_`` or bytecode folders."""
    real, links = set(), set()
    for folder, folders, names in os.walk(packet, onerror=_raise):
        folders[:] = [name for name in folders if not name.startswith((".", "_"))]
        for name in names:
            if name.startswith(".") or name.endswith(".pyc"):
                continue
            path = Path(folder, name)
            (links if path.is_symlink() else real).add(path.relative_to(packet).as_posix())
    return real, links


def _raise(exc: OSError) -> None:
    raise exc


def packet_problems(report: Path) -> list[str]:
    """What the report's reader, or the Board, would be missing."""
    real, links = packet_files(report.parent)
    text = report.read_text(encoding="utf-8")
    problems = [f"{name} is a link, which Bounty Board doesn't show. Copy the real file into {report.parent}."
                for name in sorted(links)]
    have = {Path(name).name for name in real | links}
    for name in sorted(named_files(text) - have):
        # The report may have the reader make the file: "save this as `attacker.html`".
        if re.search(rf"\b(?:save|create|write|put|name|call)\b[^\n]{{0,80}}{re.escape(name)}", text, re.I):
            continue
        problems.append(f"the report uses {name}, but it isn't in {report.parent}. Copy it there, or take it out of the report.")
    return problems


def board_view(report: Path) -> tuple[str, list[str]]:
    """Ask a running Bounty Board what it shows for this report: a one-line state, and what's wrong."""
    base = os.environ.get("BOUNTY_BOARD_URL", "http://127.0.0.1:9001").rstrip("/")
    family, program, lane = report.parts[-6:-3]
    query = urllib.parse.urlencode({"family": family, "program": program, "lane": lane,
                                    "path": "/".join(report.parts[-2:])})
    try:
        with urllib.request.urlopen(f"{base}/api/report-artifacts?{query}", timeout=10) as answer:
            shown = {Path(item["relative"]).name for item in json.load(answer)["artifacts"]}
    except urllib.error.HTTPError as exc:
        return f"running at {base}, but it can't open this report (HTTP {exc.code})", [
            f"Bounty Board at {base} can't open {report} (HTTP {exc.code}). Check it serves this data folder."]
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        return f"not checked, no answer at {base}: {getattr(exc, 'reason', exc)}", []
    except (ValueError, KeyError, TypeError) as exc:
        return f"not checked, {base} gave an answer this tool can't read: {exc!r}", []
    used = named_files(report.read_text(encoding="utf-8")) & {Path(name).name for name in packet_files(report.parent)[0]}
    return f"shows the report and {len(shown)} files", [f"Bounty Board doesn't list {name}, which the report uses." for name in sorted(used - shown)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program")
    parser.add_argument("fid", help="exact existing ledger FID")
    parser.add_argument("--lane", required=True, choices=("web", "api", "apk", "exe", "mac"))
    parser.add_argument("--family", choices=("web_bounty", "binaries"))
    parser.add_argument("--report", type=Path, required=True, help="existing FID-named Bunny report")
    parser.add_argument("--storage-root", type=Path, help="explicit test/local storage root")
    args = parser.parse_args(argv)
    try:
        result = register(
            args.program, args.fid, args.report, lane=args.lane,
            family=args.family, storage_root=args.storage_root,
        )
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    report = Path(result["report_path"])
    try:
        problems = packet_problems(report)
        # A --storage-root is a test or local tree, which a running Board doesn't serve.
        result["board"], unseen = ("not checked, --storage-root is set", []) if args.storage_root else board_view(report)
        problems += unseen
    except (OSError, UnicodeDecodeError) as exc:
        result["board"] = "not checked"
        problems = [f"couldn't check the finding's folder: {exc}"]
    result["problems"] = problems
    print(json.dumps(result, indent=2))
    for problem in problems:
        print(f"registered, but: {problem}", file=sys.stderr)
    return 3 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
