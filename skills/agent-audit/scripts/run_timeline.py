#!/usr/bin/env python3
"""Render one agent transcript as a read-only audit timeline.

    bbh skills/agent-audit/scripts/run_timeline.py <transcript.jsonl> [--children] [--full] [--out FILE]
    bbh skills/agent-audit/scripts/run_timeline.py --recent 10

Reads a Claude Code transcript (``~/.claude/projects/<cwd>/<session>.jsonl`` or
``<session>/subagents/agent-<id>.jsonl``) or an omp transcript
(``~/.omp/agent/sessions/<cwd>/<ts>_<id>.jsonl``), detected per file, one line at
a time. It numbers every tool call, prints each call's stated intent and the
reasoning that followed it, and lists skill loads, the vulnerability classes the
agent recorded through ``append_attempt.py``, whether the skills expected for
each class were loaded first (``agents/class-skills.json``), and the subagents it
spawned. A subagent's header compares the skills its parent's spawn prompt named
(its ``Load first`` block when present) with the skills it actually loaded.

Read-only and redacted: shell commands, tool inputs beyond a stated intent or
file path, and tool results are never printed; every printed string passes
through ``agents.attempts.redact_attempt_value`` plus a bare-JWT scrub.
Detection is pattern-based (``exhaustive: false``): a miss is unknown, not proof
that a skill was never read or a class never tested.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import re
import shlex
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterator

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    from agents.attempts import redact_attempt_value
except ImportError as exc:  # agents.attempts carries the actionable guidance.
    raise SystemExit(f"run_timeline: {exc}") from None

PROG = "bbh skills/agent-audit/scripts/run_timeline.py"
CLASS_SKILLS = PROJECT_ROOT / "agents" / "class-skills.json"
SKILLS_DIR = PROJECT_ROOT / "skills"
INSTALLED_SKILL_DIRS = (Path(".claude") / "skills", Path(".omp") / "agent" / "skills")  # under $HOME
TRUNCATE = 300
PROMPT_PREVIEW = 100
DETECT_LINES = 200  # lines to inspect when detecting the runtime
PROMPT_SCAN_LINES = 2000  # lines to inspect for a first user prompt in --recent

JWT_RE = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*")
SKILL_PATH_RE = re.compile(r"skills/(?:[\w.-]+/)*?([\w.-]+)/SKILL\.md")
SKILL_BRACE_RE = re.compile(r"skills/\{([\w.,-]+)\}/SKILL\.md")
SKILL_URI_RE = re.compile(r"skill://([\w.-]+)")
FOR_LOOP_RE = re.compile(r"\bfor\s+([A-Za-z_]\w*)\s+in\s+(.*?)\s*[;\n]\s*do\b(.*?)\bdone\b", re.S)
LOOP_READER_RE = re.compile(r"\b(?:cat|sed|head|tail|grep|less)\b")
SKILL_NAME_RE = re.compile(r"[\w.-]+\Z")
VULN_CLASS_RE = re.compile(r'\\?"vuln_class\\?"\s*:\s*\\?"([^"\\]*)')
# A file that an append_attempt-running command writes with cat or tee
# (``cat > $S/att <<EOF``) is a wrapper; later commands that invoke it record Attempts too.
WRITE_TARGET_RE = re.compile(
    r"\bcat\b[^\n;|]*?>>?\s*[\"']?([^\s\"';|&<>()]+)|\btee(?:\s+-a)?\s+[\"']?([^\s\"';|&<>()]+)"
)
RECORDER = "append_attempt"
COMMAND_NAME_RE = re.compile(r"<command-name>(.*?)</command-name>", re.S)
COMMAND_ARGS_RE = re.compile(r"<command-args>(.*?)</command-args>", re.S)
# Spawn prompts: a skill name, backticked (optionally /name or plugin:name) or bare
# but not part of a path or longer word; and a "Load first" block as a heading
# (## Load first) or a label (**Load first:**).
PACKET_SKILL_RE = re.compile(
    r"`/?(?:[\w-]+:)?([a-z0-9][a-z0-9-]*[a-z0-9])`"
    r"|(?<![\w/.:`-])([a-z0-9][a-z0-9-]*[a-z0-9])(?![\w/`-])"
)
LOAD_WORD_RE = re.compile(r"\bload\b", re.I)
SENTENCE_END_RE = re.compile(r"[.;!?](?=\s|$)")
LOAD_FIRST_RE = re.compile(
    r"^[ \t>*-]*(?:(#{1,6})[ \t]*\**[ \t]*load[ -]first\b[^\n]*"
    r"|\**[ \t]*load[ -]first[ \t]*\**[ \t]*:[ \t]*\**)",
    re.I | re.M,
)
HEADING_LINE_RE = re.compile(r"^[ \t>]*#{1,6}\s")
LABEL_LINE_RE = re.compile(r"^[ \t>*-]*(?:\*\*[^*\n]{1,60}\*\*|[A-Z][A-Za-z /'-]{1,40}:(?:\s|$))")

READ_TOOLS = {"Read", "read", "Grep", "grep"}
SHELL_TOOLS = {"Bash", "bash"}
WRITE_TOOLS = {"Write", "write"}
CLAUDE_SPAWN_TOOLS = {"Agent", "Task"}
OMP_SPAWN_TOOLS = {"task"}
PATH_KEYS = ("file_path", "notebook_path", "path")


class UsageError(Exception):
    """A caller-correctable problem; reported without a traceback."""


# ---------------------------------------------------------------- text safety


def clean(text: object) -> str:
    """Redact secrets from text that is about to be printed."""
    value = redact_attempt_value(str(text or ""))
    return JWT_RE.sub("REDACTED", str(value))


def shorten(text: str, full: bool) -> str:
    """Redact first (so a cut cannot split a token past the scrubber), then truncate."""
    text = clean(text).strip()
    if full:
        return text
    text = " ".join(text.split())
    return text if len(text) <= TRUNCATE else text[:TRUNCATE].rstrip() + "…"


def md(text: str) -> str:
    """Neutralise raw HTML so a rendered report cannot execute recorded payloads."""
    return text.replace("<", "\\<")


def cell(text: str) -> str:
    return md(" ".join(text.split())).replace("|", "\\|")


# ---------------------------------------------------------------- data model


@dataclass
class Spawn:
    call: int
    description: str
    agent_type: str
    call_id: str = ""
    file: Path | None = None
    packet: list[str] = field(default_factory=list)  # skill names the spawn prompt named
    packet_source: str = ""  # "Load first", "prompt", or "" when the prompt names none


@dataclass
class Call:
    number: int
    tool: str
    intent: str
    timestamp: str
    call_id: str
    skills: list[str] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)
    reasoning: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class Run:
    path: Path
    runtime: str
    calls: list[Call] = field(default_factory=list)
    preamble: list[tuple[str, str]] = field(default_factory=list)
    models: list[str] = field(default_factory=list)
    first_ts: str = ""
    last_ts: str = ""
    session_id: str = ""
    title: str = ""
    parent: str = ""
    agent_label: str = ""
    skipped_lines: int = 0
    skill_first: dict[str, int] = field(default_factory=dict)
    class_first: dict[str, int] = field(default_factory=dict)
    spawns: list[Spawn] = field(default_factory=list)
    wrappers: set[str] = field(default_factory=set)
    subagent: bool = False
    parent_spawn: Spawn | None = None  # the parent's call that started this subagent, when found
    packet_note: str = ""  # why parent_spawn is missing


# ---------------------------------------------------------------- input


def iter_json_lines(path: Path) -> Iterator[dict | None]:
    """Yield each line's JSON object, or None for a line that is not one."""
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                yield None
                continue
            yield row if isinstance(row, dict) else None


def detect_runtime(path: Path) -> str:
    if path.name.startswith("changes"):
        raise UsageError(f"{path.name} is an omp change log, not a transcript")
    for index, row in enumerate(iter_json_lines(path)):
        if index >= DETECT_LINES:
            break
        if not row:
            continue
        if "sessionId" in row and row.get("type") in {"user", "assistant", "attachment", "summary", "system"}:
            return "claude"
        if row.get("type") == "session" and "version" in row:
            return "omp"
        if row.get("type") == "message" and isinstance(row.get("message"), dict):
            return "omp"
    raise UsageError(f"{path} is not a recognised Claude Code or omp transcript")


# ---------------------------------------------------------------- detection


def strip_plugin(name: str) -> str:
    return name.rsplit(":", 1)[-1].strip()


def skills_in_text(text: str) -> list[str]:
    found = [m.group(1) for m in SKILL_PATH_RE.finditer(text)]
    for m in SKILL_BRACE_RE.finditer(text):
        found.extend(part for part in m.group(1).split(",") if part)
    for m in FOR_LOOP_RE.finditer(text):
        var, items, body = m.groups()
        if not (re.search(rf"skills/[\"']?\$\{{?{var}\}}?(?!\w)", body) and LOOP_READER_RE.search(body)):
            continue
        try:
            words = shlex.split(items)
        except ValueError:
            words = items.split()
        found.extend(word for word in words if SKILL_NAME_RE.match(word))
    return [name for name in found if name.strip(".")]


def skill_loads(tool: str, args: dict) -> list[str]:
    names: list[str] = []
    if tool == "Skill" and isinstance(args.get("skill"), str):
        names.append(strip_plugin(args["skill"]))
    if tool in READ_TOOLS:
        for key in PATH_KEYS:
            value = args.get(key)
            if isinstance(value, str):
                uri = SKILL_URI_RE.match(value)
                names.extend([uri.group(1)] if uri else skills_in_text(value))
    if tool in SHELL_TOOLS and isinstance(args.get("command"), str):
        names.extend(skills_in_text(args["command"]))
    unique: list[str] = []
    for name in names:
        if name and name not in unique:
            unique.append(name)
    return unique


def learn_wrappers(run: Run, tool: str, args: dict) -> None:
    if tool in SHELL_TOOLS:
        command = args.get("command")
        if isinstance(command, str) and RECORDER in command:
            for target in (a or b for a, b in WRITE_TARGET_RE.findall(command)):
                if target.startswith(("&", "/dev/")):
                    continue
                base = target.rsplit("/", 1)[-1]
                if base and "$" not in base:
                    run.wrappers.add(base)
    elif tool in WRITE_TOOLS and RECORDER in str(args.get("content", "")):
        target = next((args[key] for key in PATH_KEYS if isinstance(args.get(key), str)), "")
        base = target.rsplit("/", 1)[-1]
        if base:
            run.wrappers.add(base)


def recorded_classes(run: Run, tool: str, args: dict) -> list[str]:
    if tool not in SHELL_TOOLS or not isinstance(args.get("command"), str):
        return []
    command = args["command"]
    if "vuln_class" not in command:
        return []
    records = RECORDER in command or any(
        re.search(rf"(?:^|[\s;&|(`/]){re.escape(name)}(?=[\s;|&)<]|$)", command, re.M) for name in run.wrappers
    )
    if not records:
        return []
    labels: list[str] = []
    for raw in VULN_CLASS_RE.findall(command):
        label = normalise(raw)
        if label and label not in labels:
            labels.append(label)
    return labels


def normalise(label: str) -> str:
    return re.sub(r"-{2,}", "-", re.sub(r"[_\s]+", "-", label.strip().lower())).strip("-")


def claude_intent(tool: str, args: dict) -> str:
    if tool == "Skill":
        return str(args.get("skill", ""))
    if isinstance(args.get("description"), str):
        return args["description"]
    return next((args[key] for key in PATH_KEYS if isinstance(args.get(key), str)), "")


def omp_intent(args: dict) -> str:
    if isinstance(args.get("i"), str):
        return args["i"]
    return next((args[key] for key in PATH_KEYS if isinstance(args.get(key), str)), "")


# ---------------------------------------------------------------- spawn packets


def unique(items: list) -> list:
    """Drop empty and repeated items, keeping first-seen order."""
    return list(dict.fromkeys(item for item in items if item))


@functools.lru_cache(maxsize=1)
def known_skills() -> frozenset[str]:
    """Skill names a spawn prompt may cite outside a Load first block."""
    names = {path.parent.name for path in SKILLS_DIR.glob("*/SKILL.md")}
    for spec in class_table().values():
        for key in ("policy", "technique", "lanes", "situational", "escalation"):
            names.update(spec.get(key) or [])
    for relative in INSTALLED_SKILL_DIRS:
        directory = Path.home() / relative
        if directory.is_dir():
            names.update(path.name for path in directory.iterdir() if (path / "SKILL.md").is_file())
    return frozenset(names)


def skill_names(text: str, *, any_backticked: bool, bare_spans: list[tuple[int, int]] | None = None) -> list[str]:
    """Skill names in text, in order.

    A backticked name counts when ``any_backticked`` or it is a known skill (or ends
    in -policy); a bare name counts when known and inside ``bare_spans`` (None: anywhere).
    """
    known = known_skills()
    names = []
    for match in PACKET_SKILL_RE.finditer(text):
        ticked, plain = match.groups()
        name = ticked or plain
        if not (name in known or name.endswith("-policy") or (ticked and any_backticked)):
            continue
        if plain and bare_spans is not None and not any(a <= match.start() < b for a, b in bare_spans):
            continue
        names.append(name)
    return names


def load_clauses(line: str) -> list[tuple[int, int]]:
    """Spans from each "load" in a line to the end of its sentence."""
    spans = []
    for match in LOAD_WORD_RE.finditer(line):
        end = SENTENCE_END_RE.search(line, match.end())
        spans.append((match.end(), end.start() if end else len(line)))
    return spans


def load_first_names(text: str) -> list[str] | None:
    """Skill names under every Load first block, or None when the prompt has no such block.

    A heading block (``## Load first``) runs to the next heading; a label block
    (``**Load first:** ...``) runs to the next label line, heading, or blank line.
    A blank line ends either block once it has named a skill. Every backticked
    name counts; a bare word counts when it is a known skill or ends in -policy.
    """
    blocks = list(LOAD_FIRST_RE.finditer(text))
    if not blocks:
        return None
    names: list[str] = []
    for match in blocks:
        heading = bool(match.group(1))
        lines = text[match.end():].split("\n")
        section = [] if heading else [lines[0]]
        for line in lines[1:]:
            if not line.strip():
                if skill_names("\n".join(section), any_backticked=True):
                    break
                continue
            if HEADING_LINE_RE.match(line) or (not heading and LABEL_LINE_RE.match(line)):
                break
            section.append(line)
        names.extend(skill_names("\n".join(section), any_backticked=True))
    return unique(names)


def packet_skills(prompt: str) -> tuple[list[str], str]:
    """(skill names a spawn prompt asks the worker to load, where they came from).

    Without a Load first block: known skill names in backticks anywhere, plus bare
    known names in the clause after a "load" (to the end of that sentence).
    """
    named = load_first_names(prompt)
    if named is not None:
        return named, "Load first" if named else ""
    cited: list[str] = []
    for line in prompt.splitlines():
        cited.extend(skill_names(line, any_backticked=False, bare_spans=load_clauses(line)))
    cited = unique(cited)
    return cited, "prompt" if cited else ""


def with_packet(spawn: Spawn, *texts: object) -> Spawn:
    spawn.packet, spawn.packet_source = packet_skills("\n\n".join(t for t in texts if isinstance(t, str)))
    return spawn


# ---------------------------------------------------------------- parsing


def parse(path: Path, *, full: bool, meta_dir: Path | None = None) -> Run:
    run = Run(path=path, runtime=detect_runtime(path))
    omp_spawn_counts: dict[str, int] = {}
    for row in iter_json_lines(path):
        if row is None:
            run.skipped_lines += 1
            continue
        stamp = row.get("timestamp")
        if isinstance(stamp, str) and stamp:
            run.first_ts = run.first_ts or stamp
            run.last_ts = stamp
        message = row.get("message") if isinstance(row.get("message"), dict) else {}
        if run.runtime == "claude":
            run.session_id = run.session_id or str(row.get("sessionId") or "")
            if row.get("type") != "assistant" or message.get("role") != "assistant":
                continue
        else:
            if row.get("type") == "session":
                run.session_id = str(row.get("id") or "")
                run.parent = str(row.get("parentSession") or "")
            elif row.get("type") == "title" and row.get("title"):
                run.title = str(row["title"])
            if row.get("type") != "message" or message.get("role") != "assistant":
                continue
        model = message.get("model")
        if isinstance(model, str) and model and not model.startswith("<") and model not in run.models:
            run.models.append(model)
        content = message.get("content")
        if not isinstance(content, list):
            continue
        for item in content:
            if not isinstance(item, dict):
                continue
            kind = item.get("type")
            if kind in {"thinking", "text"}:
                text = item.get(kind)
                if isinstance(text, str) and text.strip():
                    target = run.calls[-1].reasoning if run.calls else run.preamble
                    target.append((kind, shorten(text, full)))
                continue
            if run.runtime == "claude" and kind == "tool_use":
                tool, args = str(item.get("name", "")), item.get("input")
            elif run.runtime == "omp" and kind == "toolCall":
                tool, args = str(item.get("name", "")), item.get("arguments")
            else:
                continue
            args = args if isinstance(args, dict) else {}
            intent = claude_intent(tool, args) if run.runtime == "claude" else omp_intent(args)
            call = Call(
                number=len(run.calls) + 1, tool=tool, intent=" ".join(shorten(intent, full).split()),
                timestamp=stamp if isinstance(stamp, str) else "", call_id=str(item.get("id", "")),
            )
            run.calls.append(call)
            call.classes = recorded_classes(run, tool, args)
            learn_wrappers(run, tool, args)
            call.skills = skill_loads(tool, args)
            for name in call.skills:
                run.skill_first.setdefault(name, call.number)
            for label in call.classes:
                run.class_first.setdefault(label, call.number)
            run.spawns.extend(spawns_for(run, call, tool, args, omp_spawn_counts))
    attach_metadata(run, meta_dir)
    return run


def spawns_for(run: Run, call: Call, tool: str, args: dict, counts: dict[str, int]) -> list[Spawn]:
    if run.runtime == "claude" and tool in CLAUDE_SPAWN_TOOLS:
        spawn = Spawn(call.number, str(args.get("description", "")), str(args.get("subagent_type", "")), call.call_id)
        return [with_packet(spawn, args.get("prompt"))]
    if run.runtime == "omp" and tool in OMP_SPAWN_TOOLS:
        tasks = args.get("tasks") if isinstance(args.get("tasks"), list) else [args]
        spawned = []
        for task in tasks:
            if not isinstance(task, dict):
                continue
            name = str(task.get("name") or "")
            spawn = Spawn(call.number, name or str(task.get("description", "")), str(task.get("agent", "")))
            with_packet(spawn, args.get("context"), task.get("task"))
            if name:
                counts[name] = counts.get(name, 0) + 1
                stem = name if counts[name] == 1 else f"{name}-{counts[name]}"
                candidate = run.path.with_suffix("") / f"{stem}.jsonl"
                spawn.file = candidate if candidate.is_file() else None
            spawned.append(spawn)
        return spawned
    return []


# ---------------------------------------------------------------- Claude metadata and children


def read_meta(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def claude_layout(path: Path, meta_dir: Path | None) -> tuple[str, list[Path], Path | None]:
    """Return (own agent id or '', directories holding child transcripts, metadata dir)."""
    if path.stem.startswith("agent-"):
        return path.stem[len("agent-"):], [path.parent], meta_dir or path.parent
    subagents = path.with_suffix("") / "subagents"
    return "", [subagents], meta_dir or (subagents if subagents.is_dir() else None)


def claude_children(path: Path, meta_dir: Path | None) -> list[tuple[str, dict, Path | None]]:
    own_id, search_dirs, metas = claude_layout(path, meta_dir)
    if metas is None or not metas.is_dir():
        return []
    children = []
    for meta_path in sorted(metas.glob("agent-*.meta.json")):
        meta = read_meta(meta_path)
        parent = meta.get("parentAgentId") or ""
        if parent != own_id:
            continue
        child_id = meta_path.name[len("agent-"):-len(".meta.json")]
        file = next((d / f"agent-{child_id}.jsonl" for d in [*search_dirs, metas]
                     if (d / f"agent-{child_id}.jsonl").is_file()), None)
        children.append((child_id, meta, file))
    return children


def attach_metadata(run: Run, meta_dir: Path | None) -> None:
    if run.runtime == "omp":
        run.subagent = bool(run.parent)
    if run.runtime == "claude":
        own_id, _, metas = claude_layout(run.path, meta_dir)
        run.subagent = bool(own_id)
        if own_id:
            meta = read_meta(metas / f"agent-{own_id}.meta.json") if metas else {}
            if meta:
                run.agent_label = " — ".join(x for x in (str(meta.get("agentType") or ""), str(meta.get("description") or "")) if x)
                parent = meta.get("parentAgentId")
                run.parent = f"agent-{parent}" if parent else f"main session {run.session_id}".strip()
            else:
                run.agent_label = "unknown (no agent meta file found; pass --meta-dir)"
        by_call_id = {meta.get("toolUseId"): file for _, meta, file in claude_children(run.path, meta_dir)}
        for spawn in run.spawns:
            spawn.file = by_call_id.get(spawn.call_id)


def parent_transcript(run: Run, meta_dir: Path | None) -> tuple[Path | None, str, str]:
    """(parent transcript, Claude toolUseId of the spawn call, reason when not found)."""
    if run.runtime == "omp":
        recorded = Path(run.parent)
        sibling = run.path.parent.parent / f"{run.path.parent.name}.jsonl"
        found = next((p for p in (recorded, sibling) if p.suffix == ".jsonl" and p.is_file()), None)
        return found, "", "" if found else "parent session transcript not found"
    own_id, _, metas = claude_layout(run.path, meta_dir)
    meta = read_meta(metas / f"agent-{own_id}.meta.json") if metas else {}
    if not meta:
        return None, "", "no agent meta file found; pass --meta-dir"
    dirs = unique([run.path.parent, *([metas] if metas else [])])
    parent_id = meta.get("parentAgentId")
    if parent_id:
        candidates = [d / f"agent-{parent_id}.jsonl" for d in dirs]
    else:  # spawned by the main session: <session>/subagents/ -> <session>.jsonl
        candidates = [d.parent.parent / f"{d.parent.name}.jsonl" for d in dirs if d.name == "subagents"]
    found = next((p for p in candidates if p.is_file()), None)
    return found, str(meta.get("toolUseId") or ""), "" if found else "parent transcript not found"


def link_parent_spawn(run: Run, meta_dir: Path | None, cache: dict[Path, Run]) -> None:
    """Find the parent call that spawned this subagent, so its packet can be compared with its loads.

    ``cache`` maps resolved transcript paths to parsed runs and is filled as parents are parsed.
    """
    if not run.subagent:
        return
    parent_path, call_id, reason = parent_transcript(run, meta_dir)
    if parent_path is None:
        run.packet_note = reason
        return
    key = parent_path.resolve()
    if key not in cache:
        try:
            cache[key] = parse(parent_path, full=False, meta_dir=meta_dir)
        except (UsageError, OSError) as exc:
            run.packet_note = f"parent transcript unreadable: {exc}"
            return
    me = run.path.resolve()
    for spawn in cache[key].spawns:
        if (call_id and spawn.call_id == call_id) or (spawn.file is not None and spawn.file.resolve() == me):
            run.parent_spawn = spawn
            return
    run.packet_note = "spawn call not found in the parent transcript"


def packet_compliance(run: Run) -> dict | None:
    """Named, loaded (with first call), and missing packet skills; None when no packet was found."""
    spawn = run.parent_spawn
    if spawn is None or not spawn.packet:
        return None
    loaded = [(name, run.skill_first[name]) for name in spawn.packet if name in run.skill_first]
    missing = [name for name in spawn.packet if name not in run.skill_first]
    return {"source": spawn.packet_source, "named": list(spawn.packet), "loaded": loaded, "missing": missing}


def packet_line(run: Run) -> str:
    if not run.subagent:
        return ""
    if run.parent_spawn is None:
        return f"not checked ({run.packet_note or 'spawn call not found'})"
    result = packet_compliance(run)
    if result is None:
        return "the parent's spawn prompt names no skills"
    source = "Load first" if result["source"] == "Load first" else "skills cited in the prompt; no Load first block"
    named = ", ".join(f"`{name}`" for name in result["named"])
    loaded = ", ".join(f"`{name}` @{call}" for name, call in result["loaded"]) or "none"
    missing = ", ".join(f"`{name}`" for name in result["missing"]) or "none"
    return f"packet named ({source}): {named}; loaded: {loaded}; not loaded: {missing}"


def child_transcripts(run: Run, meta_dir: Path | None) -> list[Path]:
    if run.runtime == "claude":
        files = [file for _, _, file in claude_children(run.path, meta_dir) if file]
    else:
        directory = run.path.with_suffix("")
        files = sorted(p for p in directory.glob("*.jsonl")
                       if not p.name.startswith(("changes", ".")) and p.is_file()) if directory.is_dir() else []
    order = {spawn.file: spawn.call for spawn in run.spawns if spawn.file}
    return sorted(files, key=lambda p: (order.get(p, 10**9), p.name))


# ---------------------------------------------------------------- class expectations


@functools.lru_cache(maxsize=1)
def class_table() -> dict[str, dict]:
    """The canonical class table's ``classes`` mapping (agents/class-skills.json)."""
    try:
        data = json.loads(CLASS_SKILLS.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UsageError(f"cannot read {CLASS_SKILLS}: {exc}") from None
    classes = data.get("classes") if isinstance(data, dict) else None
    return classes if isinstance(classes, dict) else {}


def load_expectations() -> dict[str, dict]:
    """Label or alias -> expected policy and technique alternatives (technique, lane, or situational skill)."""
    lookup: dict[str, dict] = {}
    for name, spec in class_table().items():
        technique = unique([*(spec.get("technique") or []), *(spec.get("lanes") or {}), *(spec.get("situational") or {})])
        entry = {"class": name, "policy": list(spec.get("policy") or []), "technique": technique}
        for label in [name, *(spec.get("aliases") or [])]:
            lookup[normalise(label)] = entry
    return lookup


def group_status(alternatives: list[str], loads: dict[str, int], at: int) -> tuple[str, int, str]:
    """('none'|'before'|'late'|'never', call, skill) for one expected skill group."""
    if not alternatives:
        return "none", 0, ""
    loaded = sorted((loads[name], name) for name in alternatives if name in loads)
    before = [pair for pair in loaded if pair[0] <= at]
    if before:
        return "before", *before[0]
    if loaded:
        return "late", *loaded[0]
    return "never", 0, ""


def group_cell(alternatives: list[str], status: tuple[str, int, str]) -> str:
    kind, call, name = status
    if kind == "none":
        return "(none expected)"
    names = " \\| ".join(f"`{n}`" for n in alternatives[:3])
    if len(alternatives) > 3:
        names += f" \\| +{len(alternatives) - 3} more"
    which = f"`{name}` " if len(alternatives) > 1 else ""
    detail = {"before": f"✓ {which}@{call}", "late": f"late: {which}@{call}", "never": "never"}[kind]
    return f"{names} — {detail}"


def class_rows(run: Run) -> list[tuple[int, str, str, str, str]]:
    expectations = load_expectations()
    groups: dict[str, dict] = {}
    for label, first in run.class_first.items():
        for part in [p for p in label.split("/") if p] or [label]:
            entry = expectations.get(normalise(part))
            key = entry["class"] if entry else normalise(part)
            group = groups.setdefault(key, {"first": first, "labels": [], "entry": entry})
            group["first"] = min(group["first"], first)
            if label not in group["labels"]:
                group["labels"].append(label)
    rows = []
    for key, group in sorted(groups.items(), key=lambda kv: (kv[1]["first"], kv[0])):
        labels = [label for label in group["labels"] if label != key]
        name = f"{key} (as {', '.join(labels)})" if labels else key
        entry, first = group["entry"], group["first"]
        if not entry:
            rows.append((first, name, "—", "—", "no expectation"))
            continue
        statuses = [group_status(entry[g], run.skill_first, first) for g in ("policy", "technique")]
        kinds = [s[0] for s in statuses if s[0] != "none"]
        if "never" in kinds:
            verdict = "never"
        elif "late" in kinds:
            verdict = f"late @{max(s[1] for s in statuses if s[0] == 'late')}"
        elif kinds:
            verdict = "✓ before"
        else:
            verdict = "no expectation"
        rows.append((first, name, group_cell(entry["policy"], statuses[0]),
                     group_cell(entry["technique"], statuses[1]), verdict))
    return rows


# ---------------------------------------------------------------- rendering


def display_path(path: Path | None) -> str:
    if path is None:
        return "not found"
    home = str(Path.home())
    text = str(path)
    return "~" + text[len(home):] if text.startswith(home + os.sep) else text


def clock(stamp: str, previous_day: str) -> tuple[str, str]:
    """Show HH:MM:SS, adding the date whenever it changes."""
    match = re.match(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", stamp or "")
    if not match:
        return "", previous_day
    day, time = match.groups()
    return (time if day == previous_day else f"{day} {time}"), day


def reasoning_lines(blocks: list[tuple[str, str]], full: bool) -> list[str]:
    lines = []
    for kind, text in blocks:
        label = kind
        if full and "\n" in text:
            body = "\n".join("    " + md(line) for line in text.splitlines())
            lines.append(f"  - _{label}:_\n{body}")
        else:
            lines.append(f"  - _{label}:_ {md(text)}")
    return lines


def render(run: Run, *, full: bool, heading: str = "Run timeline") -> str:
    out = [f"# {heading}: {md(clean(run.path.name))}", ""]
    header = [
        ("Source", display_path(run.path)),
        ("Runtime", run.runtime),
        ("Agent", run.agent_label),
        ("Title", clean(run.title)),
        ("Parent", display_path(Path(run.parent)) if run.parent.endswith(".jsonl") else run.parent),
        ("Model(s)", ", ".join(run.models) or "unknown"),
        ("Packet compliance", packet_line(run)),
        ("Calls", str(len(run.calls))),
        ("First / last", f"{run.first_ts or '?'} → {run.last_ts or '?'}"),
        ("Unparsed lines skipped", str(run.skipped_lines) if run.skipped_lines else ""),
    ]
    out += [f"- **{label}:** {md(clean(value))}" for label, value in header if value]
    out += ["", "_Read-only render: shell commands, tool inputs and tool results are omitted and printed text is "
            "redacted. Detection is pattern-based (exhaustive: false): a missing load or class is unknown, not "
            "proof of absence." + ("" if full else f" Reasoning is cut to {TRUNCATE} characters; use --full.") + "_", ""]

    out += ["## Skill loads", ""]
    if run.skill_first:
        out += ["| Call | Skill |", "|---:|---|"]
        out += [f"| {call} | {cell(clean(name))} |" for name, call in sorted(run.skill_first.items(), key=lambda kv: kv[1])]
    else:
        out.append("No skill loads detected.")
    out.append("")

    out += ["## Recorded classes vs skills", ""]
    rows = class_rows(run)
    if rows:
        out += ["| Class | First recorded | Expected policy | Expected technique | Verdict |", "|---|---:|---|---|---|"]
        out += [f"| {cell(clean(name))} | {first} | {pol} | {tech} | {verdict} |" for first, name, pol, tech, verdict in rows]
    else:
        out.append("No vulnerability classes recorded through append_attempt.")
    out.append("")

    out += ["## Subagents", ""]
    if run.spawns:
        for spawn in run.spawns:
            kind = f" ({cell(clean(spawn.agent_type))})" if spawn.agent_type else ""
            out.append(f"- #{spawn.call} {cell(clean(spawn.description)) or '(no description)'}{kind} — "
                       f"file: {md(display_path(spawn.file))}")
    else:
        out.append("No subagents spawned.")
    out.append("")

    out += ["## Timeline", ""]
    if run.preamble:
        out.append("- (before the first call)")
        out += reasoning_lines(run.preamble, full)
    day = ""
    for call in run.calls:
        when, day = clock(call.timestamp, day)
        marks = []
        if call.skills:
            marks.append("loads " + ", ".join(
                f"`{clean(name)}`" + ("" if run.skill_first.get(name) == call.number else " (again)")
                for name in call.skills))
        if call.classes:
            marks.append("records " + ", ".join(f"`{clean(label)}`" for label in call.classes))
        when = f" {when}" if when else ""
        intent = f" — {md(call.intent)}" if call.intent else ""
        suffix = f" · {md(' · '.join(marks))}" if marks else ""
        out.append(f"- `#{call.number}`{when} **{md(clean(call.tool))}**{intent}{suffix}")
        out += reasoning_lines(call.reasoning, full)
    if not run.calls and not run.preamble:
        out.append("No assistant activity found.")
    out.append("")
    return "\n".join(out)


def render_tree(path: Path, *, full: bool, children: bool, meta_dir: Path | None) -> str:
    parts: list[str] = []
    seen: set[Path] = set()
    parsed: dict[Path, Run] = {}  # parents parsed so far, for packet compliance

    def visit(current: Path, heading: str) -> None:
        resolved = current.resolve()
        if resolved in seen:
            return
        seen.add(resolved)
        run = parse(current, full=full, meta_dir=meta_dir)
        parsed[resolved] = run
        link_parent_spawn(run, meta_dir, parsed)
        parts.append(render(run, full=full, heading=heading))
        if children:
            for child in child_transcripts(run, meta_dir):
                visit(child, "Subagent timeline")

    visit(path, "Run timeline")
    return "\n---\n\n".join(parts)


# ---------------------------------------------------------------- --recent


def first_prompt(path: Path, runtime: str) -> str:
    try:
        for index, row in enumerate(iter_json_lines(path)):
            if index >= PROMPT_SCAN_LINES:
                break
            if not row:
                continue
            message = row.get("message") if isinstance(row.get("message"), dict) else {}
            if runtime == "claude" and (row.get("type") != "user" or row.get("isMeta")):
                continue
            if runtime == "omp" and row.get("type") != "message":
                continue
            if message.get("role") != "user":
                continue
            content = message.get("content")
            if isinstance(content, str):
                text = content
            elif isinstance(content, list):
                text = " ".join(str(item.get("text", "")) for item in content
                                if isinstance(item, dict) and item.get("type") == "text")
            else:
                continue
            command = COMMAND_NAME_RE.search(text)
            if command:  # a Claude slash command: show "/name args", not its XML wrapper
                arguments = COMMAND_ARGS_RE.search(text)
                text = f"{command.group(1)} {arguments.group(1) if arguments else ''}"
            text = " ".join(clean(text).split())
            if text:
                return text if len(text) <= PROMPT_PREVIEW else text[:PROMPT_PREVIEW].rstrip() + "…"
    except OSError:
        return "(unreadable)"
    return ""


def recent(count: int) -> str:
    home = Path.home()
    candidates = [(p, "claude") for p in (home / ".claude" / "projects").glob("*/*.jsonl")]
    candidates += [(p, "omp") for p in (home / ".omp" / "agent" / "sessions").glob("*/*.jsonl")
                   if not p.name.startswith("changes")]
    stamped = []
    for path, runtime in candidates:
        try:
            stamped.append((path.stat().st_mtime, path, runtime))
        except OSError:
            continue
    stamped.sort(key=lambda item: item[0], reverse=True)
    out = [f"# {min(count, len(stamped))} most recent main sessions", ""]
    if not stamped:
        out.append("No Claude Code or omp sessions found under ~/.claude/projects or ~/.omp/agent/sessions.")
        return "\n".join(out) + "\n"
    out += ["| Modified | Runtime | Transcript | First prompt |", "|---|---|---|---|"]
    for mtime, path, runtime in stamped[:count]:
        when = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")
        out.append(f"| {when} | {runtime} | {cell(display_path(path))} | {cell(first_prompt(path, runtime))} |")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Render one Claude Code or omp transcript as a Markdown audit timeline: numbered tool calls "
            "with stated intent and following reasoning, skill loads, append_attempt vuln classes versus "
            "the skills expected for them, and spawned subagents. Read-only; commands and tool results are "
            "never printed and all text is redacted."
        ),
        epilog="Find a run first with --recent N; audit it with <transcript> --children.",
    )
    parser.add_argument("transcript", nargs="?", help="transcript .jsonl (Claude Code session/subagent or omp session)")
    parser.add_argument("--children", action="store_true", help="also render every subagent transcript after the parent")
    parser.add_argument("--full", action="store_true", help="do not truncate reasoning blocks")
    parser.add_argument("--out", help="write Markdown to this file instead of stdout")
    parser.add_argument("--meta-dir", help="Claude subagents/ directory holding agent-<id>.meta.json, for a copied transcript")
    parser.add_argument("--recent", type=int, metavar="N", help="list the N most recent main sessions of both runtimes")
    return parser


def write_output(text: str, out: str | None, inputs: list[Path]) -> None:
    if not out:
        sys.stdout.write(text)
        return
    target = Path(out).expanduser()
    if target.suffix == ".jsonl" or any(target.resolve() == p.resolve() for p in inputs):
        raise UsageError("--out must not name a transcript or any .jsonl file; this tool never modifies transcripts")
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.recent is not None:
            if args.transcript:
                raise UsageError("--recent lists sessions; do not also pass a transcript")
            if args.recent < 1:
                raise UsageError("--recent needs a positive count")
            write_output(recent(args.recent), args.out, [])
            return 0
        if not args.transcript:
            raise UsageError("pass a transcript .jsonl, or --recent N to find one")
        path = Path(args.transcript).expanduser()
        if not path.is_file():
            raise UsageError(f"no such transcript file: {path}")
        meta_dir = Path(args.meta_dir).expanduser() if args.meta_dir else None
        if meta_dir is not None and not meta_dir.is_dir():
            raise UsageError(f"--meta-dir is not a directory: {meta_dir}")
        text = render_tree(path, full=args.full, children=args.children, meta_dir=meta_dir)
        write_output(text, args.out, [path])
    except UsageError as exc:
        print(f"run_timeline: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"run_timeline: could not read or write: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
