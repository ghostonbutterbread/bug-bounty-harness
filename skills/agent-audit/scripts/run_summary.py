#!/usr/bin/env python3
"""Summarize every security agent run since a time, grouped by skill-change period.

    bbh skills/agent-audit/scripts/run_summary.py --since "2026-12-03 00:00" [--markers ...] [--out FILE]

Finds Claude Code transcripts (``~/.claude/projects/*/*.jsonl`` and
``*/*/subagents/agent-*.jsonl``) and omp transcripts (``~/.omp/agent/sessions/*/*.jsonl``
and ``*/*/*.jsonl``, never ``changes*``) modified since a local time. It keeps
security runs (loaded ``general-security-testing-policy``, recorded a vuln_class,
spawned a Bunny worker, or is one) and prints one Markdown row per run plus totals
per period. Periods split at change markers: commit times on BBH ``beta`` and AI
Policies ``beta/grant-policies`` that touched ``skills/`` (``--markers`` overrides).

Read-only and redacted like run_timeline.py, whose parser it uses: no command,
tool input, or tool result is printed, and printed text passes through the same
``clean()``. Detection is pattern-based (``exhaustive: false``).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_timeline as rt  # noqa: E402  (puts the BBH checkout on sys.path too)

PROG = "bbh skills/agent-audit/scripts/run_summary.py"
TIME_FORMAT = "%Y-%m-%d %H:%M"
RUNNING_SECONDS = 600
SECURITY_SKILL = "general-security-testing-policy"
BBH_BRANCH = "beta"
AI_POLICIES_BRANCH = "beta/grant-policies"
AI_POLICIES_ANCHOR = Path(".claude") / "skills" / SECURITY_SKILL  # under $HOME; resolves into the checkout
GIT_TIMEOUT = 30
AGENT_CHARS = 60
MISSING_SHOWN = 4


@dataclass
class Marker:
    at: float
    source: str
    label: str


@dataclass
class Row:
    run: rt.Run
    start: float
    end: float
    project: str
    agent: str
    running: bool
    verdicts: dict[str, int]
    packet: dict | None


# ---------------------------------------------------------------- discovery


def transcripts(home: Path, since: float) -> list[Path]:
    roots = (
        (home / ".claude" / "projects", ("*/*.jsonl", "*/*/subagents/agent-*.jsonl")),
        (home / ".omp" / "agent" / "sessions", ("*/*.jsonl", "*/*/*.jsonl")),
    )
    found: set[Path] = set()
    for root, patterns in roots:
        for pattern in patterns:
            for path in root.glob(pattern):
                if path.name.startswith(("changes", ".")):
                    continue
                try:
                    if path.stat().st_mtime < since:
                        continue
                except OSError:
                    continue
                found.add(path)
    return sorted(found)


def epoch(stamp: str, fallback: float) -> float:
    try:
        return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError):
        return fallback


def project(path: Path, home: Path) -> str:
    for root in (home / ".claude" / "projects", home / ".omp" / "agent" / "sessions"):
        try:
            slug = path.relative_to(root).parts[0]
        except ValueError:
            continue
        home_slug = re.sub(r"[^A-Za-z0-9]", "-", str(home))  # Claude encodes the cwd this way
        if slug.startswith(home_slug):
            slug = slug[len(home_slug):]
        return slug.strip("-") or "~"
    return "?"


def agent_type(run: rt.Run) -> str:
    if run.runtime == "claude" and run.agent_label and not run.agent_label.startswith("unknown"):
        return run.agent_label.split(" — ", 1)[0]
    return run.parent_spawn.agent_type if run.parent_spawn else ""


def agent_label(run: rt.Run) -> str:
    if run.runtime == "claude" and run.agent_label:
        label = run.agent_label
    elif run.subagent:
        label = " — ".join(part for part in (agent_type(run), run.path.stem) if part)
    elif run.title:
        label = run.title
    else:
        label = "main: " + rt.first_prompt(run.path, run.runtime)
    label = " ".join(rt.clean(label).split())
    return label if len(label) <= AGENT_CHARS else label[:AGENT_CHARS].rstrip() + "…"


def is_security(run: rt.Run) -> bool:
    return (SECURITY_SKILL in run.skill_first or bool(run.class_first)
            or agent_type(run).startswith("bunny")
            or any(spawn.agent_type.startswith("bunny") for spawn in run.spawns))


def verdict_counts(run: rt.Run) -> dict[str, int]:
    counts = {"before": 0, "late": 0, "never": 0}
    for *_, verdict in rt.class_rows(run):
        if verdict.startswith("✓"):
            counts["before"] += 1
        elif verdict.startswith("late"):
            counts["late"] += 1
        elif verdict == "never":
            counts["never"] += 1
    return counts


def collect(paths: list[Path], home: Path, now: float) -> tuple[list[Row], list[str]]:
    parsed: dict[Path, rt.Run] = {}
    unreadable: list[str] = []
    for path in paths:
        try:
            parsed[path.resolve()] = rt.parse(path, full=False)
        except (rt.UsageError, OSError) as exc:
            unreadable.append(f"{path.name}: {exc.__class__.__name__}")
    rows = []
    for run in list(parsed.values()):
        rt.link_parent_spawn(run, None, parsed)
        if not is_security(run):
            continue
        try:
            mtime = run.path.stat().st_mtime
        except OSError:
            mtime = now
        rows.append(Row(
            run=run, start=epoch(run.first_ts, mtime), end=epoch(run.last_ts, mtime),
            project=rt.clean(project(run.path, home)), agent=agent_label(run),
            running=now - mtime < RUNNING_SECONDS, verdicts=verdict_counts(run),
            packet=rt.packet_compliance(run),
        ))
    rows.sort(key=lambda row: (row.start, str(row.run.path)))
    return rows, unreadable


# ---------------------------------------------------------------- change markers


def git(repo: Path, *args: str) -> str | None:
    try:
        result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                                timeout=GIT_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def git_markers(repo: Path, branch: str, since: float, source: str) -> tuple[list[Marker], str]:
    """First-parent commits on ``branch`` (or origin/``branch``) since ``since`` that touched skills/."""
    ref = next((name for name in (branch, f"origin/{branch}")
                if git(repo, "rev-parse", "--verify", "--quiet", f"{name}^{{commit}}") is not None), None)
    if ref is None:
        return [], f"{source}: branch {branch} not found in {rt.display_path(repo)}"
    out = git(repo, "log", "--first-parent", f"--since=@{int(since)}", "--format=%ct%x09%s", ref, "--", "skills/")
    if out is None:
        return [], f"{source}: git log failed in {rt.display_path(repo)}"
    markers = []
    for line in out.splitlines():
        stamp, _, subject = line.partition("\t")
        if stamp.isdigit() and int(stamp) >= since:
            markers.append(Marker(float(stamp), source, subject))
    return markers, ""


def ai_policies_root(home: Path) -> Path | None:
    anchor = home / AI_POLICIES_ANCHOR
    if not anchor.exists():
        return None
    top = git(anchor.resolve(), "rev-parse", "--show-toplevel")
    return Path(top.strip()) if top and top.strip() else None


def discover_markers(home: Path, since: float) -> tuple[list[Marker], list[str]]:
    markers, notes = [], []
    found, note = git_markers(rt.PROJECT_ROOT, BBH_BRANCH, since, "BBH")
    markers += found
    notes += [note] if note else []
    root = ai_policies_root(home)
    if root is None:
        notes.append(f"AI Policies: ~/{AI_POLICIES_ANCHOR} does not resolve into a git checkout")
    else:
        found, note = git_markers(root, AI_POLICIES_BRANCH, since, "AI Policies")
        markers += found
        notes += [note] if note else []
    return sorted(markers, key=lambda m: m.at), notes


def parse_markers(text: str) -> list[Marker]:
    markers = []
    for item in (part.strip() for part in text.split(",")):
        if not item:
            continue
        when, _, label = item.partition("=")
        try:
            at = datetime.strptime(when.strip(), TIME_FORMAT).timestamp()
        except ValueError:
            raise rt.UsageError(f"--markers entry {item!r} is not 'YYYY-MM-DD HH:MM[=label]'") from None
        markers.append(Marker(at, "--markers", label.strip() or "marker"))
    return sorted(markers, key=lambda m: m.at)


def periods(markers: list[Marker], since: float, now: float) -> list[tuple[float, float, str]]:
    """(start, end, change that opens the period); runs that started before ``since`` fall in the first."""
    edges = [m for m in markers if since < m.at <= now]
    starts = [(since, "window start")] + [(m.at, f"{m.source}: {m.label}") for m in edges]
    return [(start, starts[i + 1][0] if i + 1 < len(starts) else now, label)
            for i, (start, label) in enumerate(starts)]


# ---------------------------------------------------------------- rendering


def local(moment: float) -> str:
    return datetime.fromtimestamp(moment).strftime("%m-%d %H:%M")


def duration(seconds: float) -> str:
    minutes = int(max(seconds, 0) // 60)
    return f"{minutes // 60}h{minutes % 60:02d}m" if minutes >= 60 else f"{minutes}m"


def packet_cell(row: Row) -> str:
    if not row.run.subagent:
        return "—"
    if row.run.parent_spawn is None:
        return "not checked"
    if row.packet is None:
        return "none named"
    named, loaded, missing = len(row.packet["named"]), len(row.packet["loaded"]), row.packet["missing"]
    if not missing:
        return f"{loaded}/{named}"
    shown = ", ".join(f"`{name}`" for name in missing[:MISSING_SHOWN])
    more = f" +{len(missing) - MISSING_SHOWN}" if len(missing) > MISSING_SHOWN else ""
    return f"{loaded}/{named} (missing {shown}{more})"


def share(part: int, whole: int) -> str:
    return f"{part} ({100 * part // whole}%)" if whole else str(part)


def render(rows: list[Row], *, since_text: str, since: float, now: float, scanned: list[Path],
           unreadable: list[str], markers: list[Marker], notes: list[str]) -> str:
    claude = sum(1 for p in scanned if ".claude" in p.parts)
    subagents = sum(1 for row in rows if row.run.subagent)
    out = [f"# Agent runs since {rt.md(since_text)}", "",
           f"- **Transcripts modified since then:** {len(scanned)} (Claude {claude}, omp {len(scanned) - claude}); "
           f"**security runs:** {len(rows)} ({subagents} subagents); **unreadable:** {len(unreadable)}",
           f"- **Generated:** {local(now)} local. *running* = transcript changed in the last "
           f"{RUNNING_SECONDS // 60} minutes.", "",
           "_Read-only summary: commands, tool inputs and tool results are never printed and text is redacted. "
           "Detection is pattern-based (exhaustive: false): a missing load or class is unknown, not proof of "
           "absence. Classes count each recorded class whose policy or technique was loaded before it (✓), "
           "after it (late), or not at all (never). Packet = skills the parent's spawn prompt named that the "
           "subagent loaded._", ""]

    out += ["## Change markers", ""]
    visible = [m for m in markers if since < m.at <= now]
    if visible:
        out += ["| Time | Source | Change |", "|---|---|---|"]
        out += [f"| {local(m.at)} | {rt.cell(m.source)} | {rt.cell(rt.clean(m.label))} |" for m in visible]
    else:
        out.append("No change markers in this window.")
    out += [f"- {rt.md(rt.clean(note))}" for note in notes]
    out.append("")

    out += ["## Runs", ""]
    if rows:
        out += ["| Start | End | Runtime | Harness | Project | Agent | Calls | Skills | Classes ✓/late/never "
                "| Packet loaded/named | Running |",
                "|---|---|---|---|---|---|---:|---:|---|---|---|"]
        for row in rows:
            v = row.verdicts
            out.append(
                f"| {local(row.start)} | {local(row.end)} | {duration(row.end - row.start)} | {row.run.runtime} "
                f"| {rt.cell(row.project)} | {rt.cell(row.agent)} | {len(row.run.calls)} "
                f"| {len(row.run.skill_first)} | {v['before']}/{v['late']}/{v['never']} "
                f"| {rt.cell(packet_cell(row))} | {'running' if row.running else ''} |")
    else:
        out.append("No security runs found.")
    out.append("")

    out += ["## Totals by period", ""]
    spans = periods(markers, since, now)
    groups: list[list[Row]] = [[] for _ in spans]
    for row in rows:
        index = max([i for i, (start, _, _) in enumerate(spans) if start <= row.start] or [0])
        groups[index].append(row)
    out += ["| From | To | Opened by | Runs | Subagents | Calls | Classes | ✓ before | Late | Never "
            "| Packet loaded/named | Packets naming no skills |",
            "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|"]
    for (start, end, label), group in [*zip(spans, groups), ((since, now, "all periods"), rows)]:
        if not group and label != "all periods":
            continue
        before = sum(r.verdicts["before"] for r in group)
        late = sum(r.verdicts["late"] for r in group)
        never = sum(r.verdicts["never"] for r in group)
        total = before + late + never
        named = sum(len(r.packet["named"]) for r in group if r.packet)
        loaded = sum(len(r.packet["loaded"]) for r in group if r.packet)
        unnamed = sum(1 for r in group if r.run.subagent and r.run.parent_spawn and r.packet is None)
        packets = f"{loaded}/{named} ({100 * loaded // named}%)" if named else "—"
        out.append(
            f"| {local(start)} | {local(end)} | {rt.cell(rt.clean(label))} | {len(group)} "
            f"| {sum(1 for r in group if r.run.subagent)} | {sum(len(r.run.calls) for r in group)} | {total} "
            f"| {share(before, total)} | {share(late, total)} | {share(never, total)} | {packets} | {unnamed} |")
    out.append("")
    if unreadable:
        out += ["## Unreadable transcripts", ""] + [f"- {rt.md(rt.clean(name))}" for name in unreadable] + [""]
    return "\n".join(out)


# ---------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Summarize every Claude Code and omp security run modified since a local time: one Markdown row per "
            "run (times, project, agent, calls, skills, class verdicts, subagent packet compliance) and totals per "
            "period between skill-change markers. Read-only; commands and tool results are never printed."
        ),
        epilog="Audit one run in depth with run_timeline.py <transcript> --children.",
    )
    parser.add_argument("--since", required=True, metavar="'YYYY-MM-DD HH:MM'",
                        help="local time; transcripts modified at or after it are scanned")
    parser.add_argument("--markers", metavar="'YYYY-MM-DD HH:MM[=label],...'",
                        help="change markers to split periods at, instead of BBH beta and AI Policies "
                             "beta/grant-policies commits that touched skills/; pass '' for one period")
    parser.add_argument("--out", help="write Markdown to this file instead of stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        try:
            since = datetime.strptime(args.since.strip(), TIME_FORMAT).timestamp()
        except ValueError:
            raise rt.UsageError(f"--since {args.since!r} is not 'YYYY-MM-DD HH:MM' (local time)") from None
        home, now = Path.home(), time.time()
        if args.markers is not None:
            markers, notes = parse_markers(args.markers), []
        else:
            markers, notes = discover_markers(home, since)
        scanned = transcripts(home, since)
        rows, unreadable = collect(scanned, home, now)
        text = render(rows, since_text=args.since.strip(), since=since, now=now, scanned=scanned,
                      unreadable=unreadable, markers=markers, notes=notes)
        rt.write_output(text + "\n", args.out, scanned)
    except rt.UsageError as exc:
        print(f"run_summary: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"run_summary: could not read or write: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
