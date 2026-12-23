#!/usr/bin/env python3
"""Add your own findings: ingest a written finding note, or import a file, into the ledger and reports."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.agent_session import current_agent_session
from agents.chain_matrix import build_chain_graph, get_chainable_findings
from agents.coverage_store import CoverageStore
from agents.finding_visibility import SUBMISSION_OUTCOMES, SUBMISSION_RESULTS, normalize_submission
from agents.ledger import (
    create_team_ledger_from_storage,
    ledger_get,
    patch_finding_by_fid,
    read_team_findings,
    update_team_finding,
)
from agents.ledger_report_dirs import repair_report_dirs
from agents.ledger_review_errors import CompactAborted, compact_review_errors
from agents.ledger_tombstones import (
    EXIT_OK,
    EXIT_PARTIAL,
    EXIT_REFUSED,
    TOMBSTONE_FILENAME,
    LedgerDeleteError,
    _live_fids,
    active_tombstones,
    delete_finding_by_fid,
)
from agents.map_store import finding_headline
from agents.report_checker import (
    FindingRecord,
    _load_ledger_findings,
    _load_markdown_findings,
    _merge_findings,
)
from agents.shared_brain import load_index
from agents.snapshot_identity import _normalize_version_label, default_manifest_cache_dir, get_snapshot_identity
from agents.source_roots import resolve_source_root
from agents.storage_resolver import StorageLayout, resolve_family_lane, resolve_storage, write_context_files
from agents import duplicate_risk
from agents.verbosity import clamp_verbosity
from agents.web_finding_identity import finding_web_route


from bounty_core.finding import VALID_STATUSES, normalize_severity  # noqa: E402
from bounty_core.reports import EVIDENCE_ONLY  # noqa: E402


SEVERITIES = {"EXCEPTIONAL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}
EDITABLE_FINDING_FIELDS = {
    "title", "type", "file", "line", "class_name", "category",
    "severity", "description", "impact", "poc", "remediation", "source", "sink",
    "trust_boundary", "flow_path", "exploitability", "blocked_reason",
    "chain_requirements", "review_notes", "review_reason", "scoring_authority",
    "severity_rationale", "program_constraint", "context", "url", "endpoint", "asset",
    "review_tier", "status", *duplicate_risk.FIELDS,
}
REVIEW_TIERS = {"CONFIRMED", "DORMANT_ACTIVE", "DORMANT_HYPOTHETICAL"}
# Core's lifecycle values plus the two that core and ingest use before review.
EDITABLE_STATUSES = VALID_STATUSES | {"active", "pending-review"}
KNOWN_CLASSES = {
    "dom-xss",
    "exec-sink-reachability",
    "ipc-trust-boundary",
    "memory-unsafe-parser",
    "native-module-abuse",
    "node-integration",
    "path-traversal",
    "prototype-pollution",
    "ssrf",
    "unsafe-deserialization",
    "novel",
}
FIELD_ALIASES = {
    "title": "title",
    "finding": "title",
    "type": "type",
    "class": "class_name",
    "category": "category",
    "severity": "severity",
    "file": "file",
    "path": "file",
    "url": "url",
    "endpoint": "endpoint",
    "line": "line",
    "source": "source",
    "sink": "sink",
    "trust boundary": "trust_boundary",
    "trust_boundary": "trust_boundary",
    "flow": "flow_path",
    "flow path": "flow_path",
    "flow_path": "flow_path",
    "description": "description",
    "impact": "impact",
    "attacker gets": "impact",
    "exploitability": "exploitability",
    "attacker needs": "exploitability",
    "blocked reason": "blocked_reason",
    "blocked_reason": "blocked_reason",
    "chain requirements": "chain_requirements",
    "chain_requirements": "chain_requirements",
    "remediation": "remediation",
    "review notes": "review_notes",
    "review_notes": "review_notes",
    "poc": "poc",
    "proof": "poc",
    "proof of concept": "poc",
    "scoring authority": "scoring_authority",
    "scoring_authority": "scoring_authority",
    "severity rationale": "severity_rationale",
    "severity_rationale": "severity_rationale",
    "duplicate risk": "duplicate_risk",
    "duplicate_risk": "duplicate_risk",
    "duplicate risk reason": "duplicate_risk_reason",
    "duplicate_risk_reason": "duplicate_risk_reason",
    "program constraint": "program_constraint",
    "program_constraint": "program_constraint",
    "tier": "review_tier",
    "review tier": "review_tier",
    "review_tier": "review_tier",
    "status": "review_tier",
}
# Labels agents use to state the vulnerability class in report-style notes. They
# supply the class only when no explicit Class field exists, so a stated class is
# never replaced by keyword inference.
VULN_CLASS_LABELS = {
    "vulnerability",
    "vulnerability class",
    "vulnerability type",
    "vuln class",
    "vuln type",
}
VULN_PLACEHOLDERS = {"n/a", "na", "tbd", "unknown", "none", "-", "\u2013", "\u2014", "?"}
MULTILINE_FIELDS = {
    "description",
    "impact",
    "exploitability",
    "blocked_reason",
    "chain_requirements",
    "remediation",
    "review_notes",
    "poc",
}
FIELD_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:\*\*)?(?P<label>[A-Za-z][A-Za-z0-9 _-]*?)(?:\*\*)?\s*:\s*(?P<value>.*)$"
)
# Unlabelled file inference is intentionally conservative. A hostname can share
# any extension (for example, www.example.go), while an explicit `File:` field
# is authoritative and remains able to carry more unusual filenames.
FILE_HINT_RE = re.compile(
    r"(?<![\w.-])"
    r"(?P<path>(?:\.?[\w-]+/)*[\w-]+\.(?:js|jsx|ts|tsx|py|rb|java|go|rs|php|c|cc|cpp|h|hpp|swift|kt|mjs|cjs|json|html|md))"
    r"(?![A-Za-z0-9_])"
    r"(?:[:#](?P<line>\d+))?"
)
CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_$.]*\([^()\n]{0,160}\))")
FIELD_URL_RE = re.compile(r"https?://(?:\[[0-9a-f:.]+\])?[^\s<>\"'`\[\]]+", re.IGNORECASE)
SCOPE_NOTE_RE = re.compile(r"\((?:in|out[ -]of)[ -]scope\)", re.IGNORECASE)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _today_iso() -> str:
    return _utc_now().date().isoformat()


def _timestamp_iso() -> str:
    return _utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


def _default_run_id() -> str:
    return _utc_now().strftime("%Y%m%dT%H%M%SZ")


def _sanitize_program_name(program: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(program).strip())
    return cleaned or "default_program"


def _default_source_root(program: str) -> Path:
    return (Path.home() / "source" / _sanitize_program_name(program)).resolve(strict=False)


def _display_path(path: Path) -> str:
    resolved = path.expanduser().resolve(strict=False)
    home = Path.home().resolve(strict=False)
    with contextlib.suppress(ValueError):
        return f"~/{resolved.relative_to(home).as_posix()}"
    return str(resolved)


def _group_surface_entries(entries: list[dict[str, Any]]) -> list[tuple[str, list[str]]]:
    grouped: dict[str, set[str]] = {}
    for entry in entries:
        relpath = _normalize_text(entry.get("file"))
        class_name = _normalize_text(entry.get("class_name")).lower()
        if not relpath or not class_name:
            continue
        grouped.setdefault(relpath, set()).add(class_name)
    return [
        (relpath, sorted(class_names))
        for relpath, class_names in sorted(grouped.items())
    ]


def _append_grouped_surface_section(
    context_parts: list[str],
    heading: str,
    grouped_entries: list[tuple[str, list[str]]],
    *,
    trailing: str = "",
    max_items: int = 40,
) -> None:
    context_parts.append(heading)
    if not grouped_entries:
        context_parts.append("- None.")
        context_parts.append("")
        return

    for relpath, class_names in grouped_entries[:max_items]:
        classes = ", ".join(class_names)
        suffix = f" {trailing}".rstrip()
        context_parts.append(f"- {relpath} ({classes}){suffix}")
    if len(grouped_entries) > max_items:
        context_parts.append(
            f"- ... truncated {len(grouped_entries) - max_items} additional surface entries"
        )
    context_parts.append("")


def _coordination_briefing(program: str, reports_dir: Path, *, family: str, lane: str) -> list[str]:
    ledger_script = (REPO_ROOT / "agents" / "me_ledger.py").resolve(strict=False)
    target = f"--program {program} --family {family} --lane {lane}"
    return [
        "## Coordination:",
        "Use the findings ledger for candidate/confirmed finding dedupe and reports.",
        "Before adding a finding, check if it already exists:",
        f"  python3 {ledger_script} check {target} --file <file> --class-name <class>",
        "If it is not a duplicate and a fresh verifier reproduced it, add it to the ledger (refused without --verification):",
        f"  python3 {ledger_script} add {target} --file <file> --class-name <class> --type \"<type>\" --severity <SEVERITY> --verification attempt:<run-id>:<attempt-id>",
        "For mapped live surfaces and indexed source-file review, load skills/coverage/SKILL.md; a finding or Attempt is not a live coverage assessment.",
        f"Write one markdown report per finding to {_display_path(reports_dir)}/<fid>_<title>.md.",
        "",
    ]


def _build_hunt_context(
    program: str,
    source_root: str | Path | None = None,
    *,
    family: str | None = None,
    lane: str | None = None,
    hunt_type: str | None = None,
    fresh: bool = False,
    version_label: str | None = None,
    reports_dir: str | Path | None = None,
    storage_root: str | Path | None = None,
) -> str:
    """Build a hunt context using the caller's resolved storage identity."""
    program_slug = _sanitize_program_name(program)
    if not lane:
        raise ValueError("lane is required to build a hunt context")
    resolved_family, resolved_lane = resolve_family_lane(
        family=family,
        lane=lane,
        hunt_type=hunt_type,
    )
    resolved_storage_root = (
        Path(storage_root).expanduser().resolve(strict=False) if storage_root else None
    )
    target_root = resolve_source_root(
        program_slug,
        explicit=source_root,
        hunt_type=hunt_type or resolved_lane,
        family=resolved_family,
        lane=resolved_lane,
        root_override=resolved_storage_root,
        fallback=lambda: _default_source_root(program_slug),
    ) or _default_source_root(program_slug)
    storage = resolve_storage(
        program_slug,
        family=resolved_family,
        lane=resolved_lane,
        root_override=resolved_storage_root,
        create=True,
    )
    resolved_reports_dir = (
        Path(reports_dir).expanduser().resolve(strict=False)
        if reports_dir is not None
        else (storage.reports_root / "raw").resolve(strict=False)
    )
    hunt_subject = {
        "web": "web application",
        "api": "API surface",
        "apk": "Android application",
        "exe": "desktop application",
        "mac": "macOS application",
    }.get(resolved_lane, "target")
    snapshot_identity = get_snapshot_identity(
        target_root, version_label=version_label, manifest_cache_dir=default_manifest_cache_dir(),
    )
    examined_rows: list[dict[str, Any]] = []
    unexplored_rows: list[dict[str, Any]] = []
    legacy_auto_marks = False
    coverage_note = ""
    try:
        coverage = CoverageStore(
            program_slug,
            target_root,
            lane=resolved_lane,
            family=resolved_family,
            root_override=resolved_storage_root,
        )
        coverage_snapshot = _normalize_text(snapshot_identity.get("snapshot_id"))
        examined = coverage.get_all_examined(snapshot_id=coverage_snapshot)
        # get_all_examined excludes legacy marks; inspect raw current-snapshot coverage
        # only to preserve the explanatory warning for old finding-import rows.
        legacy_auto_marks = any(
            row.get("method") in {"manual-hunter", "sync-reports"}
            for class_name in coverage.list_classes(coverage_snapshot)
            for row in coverage.get_coverage(class_name, coverage_snapshot).values()
        )
        candidates = coverage.get_candidates()
        unexplored = {
            key: value
            for key, value in candidates.items()
            if key not in examined
        }
        examined_rows = list(examined.values())
        unexplored_rows = list(unexplored.values())
    except Exception as exc:
        coverage_note = f"Coverage unavailable: {exc}"

    context_parts = [
        f"Program: {program_slug}",
        f"Target: {_display_path(target_root)}",
        f"Output: {_display_path(resolved_reports_dir)}",
        f"Snapshot: {snapshot_identity.get('snapshot_id')}",
        f"Version: {snapshot_identity.get('version_label') or '(unspecified)'}",
        "",
    ]

    if fresh:
        context_parts.extend(
            [
                "Fresh context — you don't know what other agents have found. Hunt freely, but findings will be coordinated with other agents via the shared ledger.",
                "Historical findings are never a success condition for this run; the current hunt must produce new evidence, document exhausted lanes, or hit a current-run proof threshold.",
                "",
            ]
        )
        context_parts.extend(
            _coordination_briefing(program_slug, resolved_reports_dir, family=resolved_family, lane=resolved_lane)
        )
        return "\n".join(context_parts)

    context_parts.append("## Prior findings lookup:")
    context_parts.extend(
        [
            "Do not read or summarize the full findings ledger as the opening move.",
            "- Use prior findings only for targeted duplicate checks, status/report tasks, revalidation, or extending an existing FID with fresh evidence.",
            "- Confirmed, submitted, and dropped findings are closed to default work selection. Use them only for targeted dedupe or exact FID lookup unless the task explicitly asks for status, duplicate triage, report cleanup, revalidation, or a similar-vulnerability review.",
            "- If you need prior context, query the exact file, URL, surface, class, or FID after you have selected the live surface.",
            "- A current hunt is complete only after new evidence is produced, the requested lanes are exhausted or blocked, or a current-run finding is ready for report import.",
            "",
        ]
    )

    if legacy_auto_marks:
        context_parts.append(
            "Legacy manual-hunter/sync-reports auto-marks are not evidence of review; "
            "indexed candidates remain eligible, and unindexed rows are not treated as examined."
        )
        context_parts.append("")

    _append_grouped_surface_section(
        context_parts,
        "## Already examined indexed source-file/class pairs:",
        _group_surface_entries(examined_rows),
        trailing="✅",
    )

    if coverage_note:
        context_parts.append("## Unexplored indexed source-file/class pairs:")
        context_parts.append(f"- {coverage_note}")
        context_parts.append("")
    else:
        _append_grouped_surface_section(
            context_parts,
            "## Unexplored indexed source-file/class pairs:",
            _group_surface_entries(unexplored_rows),
        )

    context_parts.extend(
        _coordination_briefing(program_slug, resolved_reports_dir, family=resolved_family, lane=resolved_lane)
    )

    context_parts.extend(
        [
            "## Task:",
            f"Hunt for vulnerabilities in this {hunt_subject}.",
            "These indexed file/class rows are not live application coverage; use /coverage for mapped routes and scoped live assessments.",
            "Prioritize relevant unexplored file/class pairs when indexed; a reviewed pair does not close other classes or live paths.",
            f"When you find a vulnerability, write a markdown report to {_display_path(resolved_reports_dir)}.",
            "Use this format for each report:",
            "  # [Vulnerability Title]",
            "  **Type:** [short type]",
            "  **Class:** [vuln class]",
            "  **Severity:** [severity]",
            "  **Scoring Authority:** [program rule / platform rubric / CVSS]",
            "  **Severity Rationale:** [one evidence-based line naming demonstrated impact]",
            "  **Program Constraint:** [scope rule or cap, or omit]",
            "  **File:** [file:line]",
            "  ## Description",
            "  [what you found]",
            "After writing all reports, exit.",
        ]
    )
    return "\n".join(context_parts)


def _build_subagent_handoff_bundle(
    layout: StorageLayout,
    *,
    program: str,
    source_root: Path,
    hunt_prompt: str,
) -> str:
    paths = {
        "target_profile": layout.context_root / "target_profile.json",
        "me_context": layout.context_root / "me_context.md",
        "session_handoff": layout.context_root / "session_handoff.md",
    }
    existing_paths = {name: path for name, path in paths.items() if path.exists()}

    bundle = {
        "program": program,
        "source_root": str(source_root),
        "family": layout.family,
        "lane": layout.lane,
        "canonical_root": str(layout.lane_root),
        "reports_raw": str(layout.reports_root / "raw"),
        "ledger_root": str(layout.ledgers_root),
        "context_root": str(layout.context_root),
        "notes_root": str(layout.notes_root),
        "working_root": str(layout.working_root),
        "context_files": {name: str(path) for name, path in existing_paths.items()},
        "hunt_prompt": hunt_prompt,
    }

    preview_parts = [
        "# /ledger context handoff bundle",
        "",
        "This bundle should be forwarded to any spawned child agent so it inherits the exact resolved ledger context.",
        "Child agents should read the referenced context files first and use these resolved paths instead of guessing storage.",
        "",
        "```json",
        json.dumps(bundle, indent=2),
        "```",
    ]

    for name, path in existing_paths.items():
        try:
            contents = path.read_text(encoding="utf-8").rstrip()
        except OSError as exc:
            contents = f"[unreadable: {exc}]"
        preview_parts.extend(
            [
                "",
                f"## {name}: {path}",
                "```",
                contents,
                "```",
            ]
        )

    preview_parts.extend(
        [
            "",
            "## Child-agent rules",
            "- Treat this /ledger bundle as authoritative for storage and coordination.",
            "- If you spawn another child, forward this same bundle unchanged unless you intentionally update the canonical context.",
            "- Do not assume cwd is canonical storage.",
        ]
    )
    return "\n".join(preview_parts) + "\n"


def _run_codex_hunt(
    context: str,
    workdir: Path,
    *,
    timeout: int = 1800,
    extra_instructions: str | None = None,
) -> subprocess.CompletedProcess[str]:
    workdir.mkdir(parents=True, exist_ok=True)
    final_input = context if not extra_instructions else f"{context.rstrip()}\n\n{extra_instructions.rstrip()}\n"
    return subprocess.run(
        [
            "codex",
            "exec",
            "-s",
            "danger-full-access",
            "-a",
            "never",
            "--skip-git-repo-check",
            "-C",
            str(workdir),
        ],
        cwd=str(workdir),
        input=final_input,
        text=True,
        timeout=timeout,
        check=False,
    )


def _safe_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _split_file_reference(value: str) -> tuple[str, int]:
    raw = str(value or "").strip()
    if not raw:
        return "", 0
    match = re.match(r"^(?P<path>.+?)(?::(?P<line>\d+))(?::\d+)?$", raw)
    if not match:
        return raw, 0
    return match.group("path").strip(), _safe_int(match.group("line"))


def _normalize_text(value: Any) -> str:
    return str(value or "").strip()


def _normalize_severity(value: Any) -> str:
    return normalize_severity(value)


def _plain_value(value: Any) -> str:
    """Remove Markdown bold, inline-code, and autolink wrappers from a scalar value."""
    text = _normalize_text(value)
    changed = True
    while changed:
        changed = False
        for start, end in (("**", "**"), ("`", "`"), ("<", ">")):
            if len(text) > len(start) + len(end) and text.startswith(start) and text.endswith(end):
                text = text[len(start):-len(end)].strip()
                changed = True
    return text


def _without_open_parenthesis(url: str) -> str:
    """Cut a URL at its first unpaired parenthesis: that one belongs to the text or Markdown link around it."""
    opened: list[int] = []
    for index, character in enumerate(url):
        if character == "(":
            opened.append(index)
        elif character == ")":
            if not opened:
                return url[:index]
            opened.pop()
    return url[:opened[0]] if opened else url


def _declared_url(value: Any) -> str:
    """Return the single http(s) URL a URL/Endpoint/Asset field declares, else ''."""
    text = SCOPE_NOTE_RE.sub(" ", _plain_value(value))
    urls = {_without_open_parenthesis(match.group()).rstrip(".,;:") for match in FIELD_URL_RE.finditer(text)}
    return next(iter(urls)) if len(urls) == 1 else ""


def _note_severity(value: Any) -> str:
    """Normalize a note severity, accepting a leading level such as 'High (CVSS 7.1)'."""
    raw = _normalize_text(value)
    text = re.sub(r"[*`]", "", raw).strip()
    severity = _normalize_severity(text)
    if severity == "UNKNOWN" and text:
        # A dash separates a rationale only when spaced: 'Medium-High' stays unknown.
        lead = re.match(r"([A-Za-z]+\d?)(?:$|\s*[(\[,;:.]|\s+[-\u2013\u2014])", text)
        if lead:
            severity = _normalize_severity(lead.group(1))
            # 'High - Medium' names two levels; keep it unknown rather than pick one.
            others = {_normalize_severity(word) for word in re.findall(r"[A-Za-z]+\d?", text[lead.end():])}
            if others - {"UNKNOWN", severity}:
                severity = "UNKNOWN"
    if severity == "UNKNOWN" and text and text.upper() != "UNKNOWN":
        print(
            f"warning: Severity {raw!r} is not a recognized level; stored UNKNOWN. "
            "Use EXCEPTIONAL, CRITICAL, HIGH, MEDIUM, LOW, INFO, or P0-P5.",
            file=sys.stderr,
        )
    return severity


def _normalize_class(value: Any) -> str:
    text = _normalize_text(value).lower().replace("_", "-").replace(" ", "-")
    return text


def _bool_prompt(question: str) -> bool:
    try:
        answer = input(f"{question} [y/N]: ").strip().lower()
    except EOFError:
        return False
    return answer in {"y", "yes"}


def _read_multiline_input(prompt: str) -> str:
    print(prompt)
    lines: list[str] = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if not line.strip() and lines:
            break
        if not line.strip() and not lines:
            return ""
        lines.append(line)
    return "\n".join(lines).strip()


def _derive_title(
    description: str,
    fallback: str = "Untitled finding",
    *,
    first_line_only: bool = False,
) -> str:
    """Summarise ``description`` in <=140 chars.

    ``first_line_only`` scopes the result to the first meaningful line and strips
    markdown heading/bold markers. Callers deriving a *title* want that: joining
    every line first lets a markdown note's heading and its following paragraph
    merge into one blob. It is opt-in because ``sync_reports`` calls this to build
    a *description*, where the joined-sentence form is the intended behaviour.
    """
    if first_line_only:
        for raw_line in description.splitlines():
            line = re.sub(r"^#{1,6}\s*", "", raw_line.strip()).replace("**", "").strip()
            if not line:
                continue
            sentence = re.split(r"(?<=[.!?])\s+", line, maxsplit=1)[0].strip()
            return (sentence or line)[:140]
        return fallback
    text = " ".join(part.strip() for part in description.splitlines() if part.strip())
    if not text:
        return fallback
    sentence = re.split(r"(?<=[.!?])\s+", text, maxsplit=1)[0].strip()
    return sentence[:140] if sentence else fallback


# These also sit inside ordinary words ("source", "force", "PowerShell", "stackoverflow.com").
EXEC_WORD_RE = re.compile(r"child_process|exec\(|spawn\(|(?<![a-z0-9])(?:(?:web|reverse)?shell|rce(?![a-z0-9]))")
MEMORY_WORD_RE = re.compile(r"(?<![a-z0-9])overflow|use-after-free|out-of-bounds|unsafe\.pointer")


def _infer_class(text_blob: str) -> str:
    text = text_blob.lower()
    if any(token in text for token in ("better-sqlite3", "sqlite", "native module", "preload bridge")):
        return "native-module-abuse"
    if any(token in text for token in ("contextbridge", "ipcrenderer", "ipcmain", "postmessage", "ipc port", "preload")):
        return "ipc-trust-boundary"
    if any(token in text for token in ("innerhtml", "outerhtml", "document.write", "dom xss", "xss")):
        return "dom-xss"
    if any(token in text for token in ("prototype pollution", "__proto__", "constructor.prototype")):
        return "prototype-pollution"
    if any(token in text for token in ("path traversal", "../", "..\\", "readfile", "writefile")):
        return "path-traversal"
    if any(token in text for token in ("ssrf", "fetch internal", "169.254.169.254")):
        return "ssrf"
    if any(token in text for token in ("deserialize", "pickle", "yaml.load", "marshal.load")):
        return "unsafe-deserialization"
    if any(token in text for token in ("nodeintegration", "contextisolation", "remote module")):
        return "node-integration"
    if EXEC_WORD_RE.search(text):
        return "exec-sink-reachability"
    if MEMORY_WORD_RE.search(text):
        return "memory-unsafe-parser"
    return "unknown"


def _infer_sink(note: dict[str, Any]) -> str:
    explicit = _normalize_text(note.get("sink"))
    if explicit:
        return explicit

    text = "\n".join(
        _normalize_text(note.get(key))
        for key in ("description", "type", "title", "exploitability", "review_notes")
    ).strip()
    call_match = CALL_RE.search(text)
    if call_match:
        return call_match.group(1).strip()

    title = _normalize_text(note.get("type")) or _normalize_text(note.get("title"))
    if title:
        return title
    return _derive_title(text, fallback="manual finding")


class ClassConflictError(ValueError):
    """Explicit class values disagree or a heading value is ambiguous."""


def _fenced_lines(text: str) -> set[int]:
    """Identify fenced and indented code, including list and quote fences."""
    result: set[int] = set()
    fence: tuple[str, int, int, int] | None = None
    list_indents: list[int] = []
    list_quote_depth = 0
    for index, line in enumerate(text.splitlines()):
        expanded = line.expandtabs(4)
        quote_depth = 0
        while match := re.match(r"^ {0,3}> ?", expanded):
            quote_depth += 1
            expanded = expanded[match.end():]
        if fence and quote_depth < fence[3]:
            fence = None  # An unclosed fence ends with its quote container.
        if not fence and quote_depth != list_quote_depth:
            list_indents.clear()
            list_quote_depth = quote_depth
        indent = len(expanded) - len(expanded.lstrip(" "))
        if fence and fence[2] and expanded.strip() and indent < fence[2]:
            fence = None  # An unclosed fence ends with its list container.
        list_item = None
        if not fence:
            if expanded.strip():
                while list_indents and indent < list_indents[-1]:
                    list_indents.pop()
            base = list_indents[-1] if list_indents else 0
            candidate = re.match(r"^ *(?:[-+*]|\d{1,9}[.)]) +", expanded)
            if candidate and indent - base <= 3:
                list_item = candidate
                list_indents.append(candidate.end())
        content_indent = list_indents[-1] if list_indents else 0
        marker_offset = list_item.end() if list_item else indent
        marker = re.match(r"^(`{3,}|~{3,})", expanded[marker_offset:])
        valid_indent = marker_offset - content_indent <= 3
        if fence:
            result.add(index)
            if (
                marker and quote_depth == fence[3] and fence[2] <= indent <= fence[2] + 3
                and marker.group(1)[0] == fence[0]
                and len(marker.group(1)) >= fence[1]
                and not expanded[indent + marker.end():].strip()
            ):
                fence = None
        elif marker and valid_indent and (marker.group(1)[0] != "`" or "`" not in expanded[marker_offset + marker.end():]):
            result.add(index)
            fence = (marker.group(1)[0], len(marker.group(1)), content_indent, quote_depth)
        elif indent - content_indent >= 4:
            result.add(index)
    return result


def _explicit_class(
    text: str, *, decision_start: int = 0, report_labels: bool = False,
) -> tuple[str | None, set[int]]:
    """Extract class declarations outside fences; return consumed line indexes.

    ``report_labels`` (manual note ingest only) also reads Vulnerability labels
    and inline-code values. sync_reports leaves it off so re-syncing an imported
    report keeps the class identity it was stored under.
    """
    found: str | None = None
    consumed: set[int] = set()
    stated: list[tuple[int, str]] = []
    awaiting = False
    fenced = _fenced_lines(text)
    class_labels = {"class", "discovered during class pass", *(VULN_CLASS_LABELS if report_labels else ())}

    def add(value: str, *, heading_value: bool = False) -> None:
        nonlocal found
        value = value.strip()
        marked = bool(re.match(r"^[-*+]\s+", value)) or (value.startswith("**") and value.endswith("**"))
        value = re.sub(r"^[-*+]\s+", "", value)
        if value.startswith("**") and value.endswith("**") and len(value) >= 4:
            value = value[2:-2].strip()
        if report_labels and re.fullmatch(r"`[^`]+`", value):
            value = value[1:-1].strip()
        elif heading_value and re.fullmatch(r"`[\w][\w./+-]*`", value):
            value = value[1:-1]
        if not value:
            return
        pattern = r"[\w][\w./+-]*(?:\s+[\w][\w./+-]*)*" if marked else r"[\w][\w./+-]*"
        if heading_value and not re.fullmatch(pattern, value):
            raise ClassConflictError("Ambiguous Class heading value; use an explicit 'Class: <value>' field.")
        candidate = _normalize_class(value)
        if found and candidate != found:
            raise ClassConflictError("Conflicting Class values; supply one consistent explicit Class.")
        found = candidate

    for index, line in enumerate(text.splitlines()):
        if index == decision_start:
            awaiting = False
        if index in fenced:
            awaiting = False
            continue
        heading = re.match(r"^ {0,3}#{1,6}\s+(?:\*\*)?class(?:\*\*)?(?:\s*:\s*(.*?))?\s*#*\s*$", line, re.I)
        if heading:
            consumed.add(index)
            value = heading.group(1)
            awaiting = not value
            if value and index >= decision_start:
                add(value, heading_value=True)
            continue
        field_line = line
        field = FIELD_RE.match(field_line)
        if not field:
            # Broaden only class declarations; other fields retain their parser contract.
            field_line = re.sub(r"^(\s*)(?:\+|\d{1,9}[.)])\s+", r"\1- ", line)
            alternate = FIELD_RE.match(field_line)
            if alternate and alternate.group("label").strip().lower().replace("-", " ") in class_labels:
                field = alternate
        if awaiting:
            if not line.strip():
                consumed.add(index)
                continue
            awaiting = False
            if not field and not re.match(r"^\s*#{1,6}\s", line):
                consumed.add(index)
                if index >= decision_start:
                    add(line, heading_value=True)
                continue
        if field:
            label = field.group("label").strip().lower().replace("-", " ")
            if label in class_labels:
                value = field.group("value").strip()
                if value.startswith("**") and re.match(r"^\s*(?:[-*]\s+)?\*\*[^*]+:\s*\*\*", field_line):
                    value = value[2:].lstrip()
                elif value.endswith("**") and re.match(r"^\s*(?:[-*]\s+)?\*\*[^*]+:\s*[^*]", field_line):
                    value = value[:-2].rstrip()
                if label in VULN_CLASS_LABELS:
                    if index >= decision_start:
                        stated.append((index, value))
                    continue
                if index >= decision_start:
                    add(value)
                consumed.add(index)
    if found is None:
        # A stated vulnerability is the class only when it reads as a class name;
        # a title-like sentence is refused rather than guessed from keywords.
        for index, value in stated:
            value = re.sub(r"\s*\([^()]*\)\s*$", "", _plain_value(value))
            if value.lower().rstrip(".") in VULN_PLACEHOLDERS:
                continue  # A placeholder states no class; leave it as narrative.
            if value and not re.fullmatch(r"[\w][\w./+-]*(?:\s+[\w][\w./+-]*){0,3}", value):
                raise ClassConflictError(
                    f"Vulnerability value {value!r} is not a class name; add an explicit 'Class: <value>' field."
                )
            add(value)
            consumed.add(index)
    return found, consumed


class ReviewTierDecisionRequired(ValueError):
    """A note must explicitly select a tier before it can be imported."""


class InvalidReviewTierError(ReviewTierDecisionRequired):
    """A supplied tier is not one of the supported values."""


def _tier_field_value(value: str) -> str:
    """Remove Markdown bold markers adjoining a tier field's colon/value."""
    text = value.strip()
    if text.startswith("**"):
        text = text[2:].strip()
    if text.endswith("**"):
        text = text[:-2].strip()
    return text


NEUTRAL_PRECONDITIONS = {
    "", "none", "n/a", "na", "not applicable", "unknown", "no",
    "no blocker", "no blockers", "no additional preconditions",
}


def _precondition_text(value: Any) -> str:
    text = _normalize_text(value)
    return "" if text.lower().rstrip(".") in NEUTRAL_PRECONDITIONS else text


# Wording that means the attacker first needs another vulnerability.
CHAIN_PREREQUISITES = (
    "needs prior", "requires prior", "needs xss", "requires xss", "renderer compromise", "local foothold",
)
# Ordinary preconditions. A manual note states these under 'Attacker needs', so there they aren't blockers.
ORDINARY_PRECONDITIONS = ("depends on", "user interaction", "admin role", "authenticated access")
# Whole words, so "impossible" and a date such as "May 2026" aren't hedges.
HEDGE_RE = re.compile(
    r"\b(?:inconclusive|not confirmed|needs more research|unclear|possible|potential(?:ly)?|might|appears? to|"
    r"theoretical(?:ly)?)\b|\bmay\b(?![\s,-]+\d)"
)
DENIED_BEFORE_RE = re.compile(
    r"(?:\b(?:no|not|without|never|zero)|n't)\s+"
    r"(?:(?:need|require|involve|any|a|an|the|further|additional|prior|extra|special|victim|or|nor|and"
    r"|[\w-]+,|[\w-]+(?=\s+(?:or|nor|and)\s))\s+)*$"
)
# "Not exploitable without user interaction" asks for it after all.
NEEDED_AFTER_ALL_RE = re.compile(r"(?:\b(?:not|cannot|only|never|nor)\b|n't)[^.;\n]{0,80}\bwithout\s[^.;\n]*$")
DENIED_AFTER_RE = re.compile(r"\s+(?:is|are|was|were)(?:\s+not|n't)\s+(?:required|needed|necessary)\b")


def _states_any(text: str, phrases: tuple[str, ...]) -> bool:
    """Whether the text says one of these is needed, not that it isn't ("no user interaction")."""
    for phrase in phrases:
        for match in re.finditer(rf"\b{re.escape(phrase)}s?\b", text):
            before = text[:match.start()][-200:]
            denied = DENIED_BEFORE_RE.search(before) and not NEEDED_AFTER_ALL_RE.search(before)
            if not denied and not DENIED_AFTER_RE.match(text[match.end():]):
                return True
    return False


def _infer_review_tier(parsed: dict[str, Any], *, read_exploitability: bool = True) -> str:
    """Return the note's tier, explicit or inferred from hedging and blocker wording.

    A manual note's ``exploitability`` is its ``Attacker needs`` answer, which
    names ordinary preconditions ("authenticated access", "user interaction",
    "the victim may be anyone"); those are what the gate asks for, not blockers
    or hedges. Manual ingest reads it only for needing another vulnerability.
    """
    explicit = _normalize_text(parsed.get("review_tier")).upper()
    if explicit:
        if explicit not in REVIEW_TIERS:
            raise InvalidReviewTierError(
                "Invalid Review Tier; use CONFIRMED, DORMANT_ACTIVE, or DORMANT_HYPOTHETICAL."
            )
        return explicit

    blob = " ".join(
        _precondition_text(parsed.get(key))
        if key in {"blocked_reason", "chain_requirements", "exploitability"}
        else _normalize_text(parsed.get(key))
        for key in ("blocked_reason", "chain_requirements", "exploitability", "description", "review_notes")
        if read_exploitability or key != "exploitability"
    ).lower()
    blocked = CHAIN_PREREQUISITES + (ORDINARY_PRECONDITIONS if read_exploitability else ())
    needs = "" if read_exploitability else _precondition_text(parsed.get("exploitability")).lower()
    if HEDGE_RE.search(blob):
        return "DORMANT_HYPOTHETICAL"
    if (_states_any(blob, blocked) or _states_any(needs, CHAIN_PREREQUISITES)
            or _precondition_text(parsed.get("chain_requirements"))):
        return "DORMANT_ACTIVE"
    if _precondition_text(parsed.get("blocked_reason")):
        return "DORMANT_HYPOTHETICAL"
    return "CONFIRMED"


@dataclass(slots=True)
class ParsedFinding:
    finding: dict[str, Any]
    raw_text: str
    source_label: str
    source_path: Path | None = None


class ManualStateStore:
    def __init__(
        self,
        program: str,
        *,
        family: str,
        lane: str,
        root_override: str | Path | None = None,
    ) -> None:
        storage = resolve_storage(
            _sanitize_program_name(program),
            family=family,
            lane=lane,
            root_override=root_override,
            create=False,
        )
        self.path = storage.context_root / "manual_hunter_state.json"

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "files": {}}
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {"version": 1, "files": {}}
        if not isinstance(payload, dict):
            return {"version": 1, "files": {}}
        payload.setdefault("files", {})
        return payload

    def save(self, payload: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class DuplicateCommentStore:
    def __init__(
        self,
        program: str,
        *,
        family: str,
        lane: str,
        root_override: str | Path | None = None,
    ) -> None:
        storage = resolve_storage(
            _sanitize_program_name(program),
            family=family,
            lane=lane,
            root_override=root_override,
            create=False,
        )
        self.path = storage.ledgers_root / "manual_comments.jsonl"

    def append(
        self,
        *,
        fid: str,
        source_label: str,
        source_path: Path | None,
        raw_text: str,
        parsed_finding: dict[str, Any],
    ) -> str | None:
        """Append one duplicate note; return None, or why it was skipped.

        Runs under the lane ledger lock and re-checks that the FID is still live
        and not tombstoned, so a note cannot be re-attached to a finding that
        --delete-finding removed between the dedupe check and this append.
        """
        payload = {
            "fid": fid,
            "recorded_at": _timestamp_iso(),
            "source_label": source_label,
            "source_path": str(source_path) if source_path is not None else "",
            "raw_note": raw_text,
            "title": _normalize_text(parsed_finding.get("title") or parsed_finding.get("type")),
            "file": _normalize_text(parsed_finding.get("file")),
            "class_name": _normalize_text(parsed_finding.get("class_name")),
            "sink": _normalize_text(parsed_finding.get("sink")),
        }
        # Hold the lane ledger lock so --delete-finding's atomic rewrite of this
        # file (done under the same lock) cannot drop a concurrent append.
        lock_path = self.path.parent / "ledger.lock"
        with lock_path.open("a+", encoding="utf-8") as lock_handle:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            try:
                target = str(fid).strip().upper()
                live = _live_fids(self.path.parent / "ledger.json")
                if live is None or target not in live:
                    return f"{fid} is no longer in the ledger"
                if target in active_tombstones(self.path.parent / TOMBSTONE_FILENAME):
                    return f"{fid} was permanently deleted from this lane"
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(payload, sort_keys=True) + "\n")
            finally:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
        return None


class MissingNoteFieldError(ValueError):
    """A note lacks a field required to identify or describe the finding."""


class NotYetExploitableError(MissingNoteFieldError):
    """A CONFIRMED note does not show what an attacker obtains, needs, and how."""


# A CONFIRMED manual finding must name the attacker's outcome, what the attacker
# must already have or do, and the observation proving it. Without them the
# ledger fills with primitives that cannot be exploited on their own.
CONFIRMED_GATE_FIELDS = (
    ("impact", "Attacker gets"),
    ("exploitability", "Attacker needs"),
    ("poc", "Proof"),
)


def _require_exploit_fields(parsed: dict[str, Any]) -> None:
    missing = [label for key, label in CONFIRMED_GATE_FIELDS if not _normalize_text(parsed.get(key))]
    if missing:
        raise NotYetExploitableError(
            "a CONFIRMED finding needs " + ", ".join(f"'{label}:'" for label in missing)
            + " (what the attacker obtains, what they must already have or make the victim do, and the"
            " observation that shows it). If the attacker cannot reach that outcome on their own yet, it is"
            " a primitive, not a finding: load impact-escalation and its class overlay and work the missing"
            " links now; if it stays a primitive, record it as a MapStore gadget"
            " (bbh agents/map_store.py write ... --tags gadget, with the Capability block and promotion record"
            " from /map-store)."
        )


def _is_proof_text(key: str | None, value: str, parsed: dict[str, str]) -> bool:
    """Whether a label directly under ``Proof:`` is part of the evidence, such as ``URL:`` or ``Status: 200``."""
    if key == "review_tier":
        return _tier_field_value(value).upper() not in REVIEW_TIERS
    return key in {"title", "type", "file", "url", "endpoint", "line"} and any(
        _normalize_text(parsed.get(name)) for name in ("file", "url", "endpoint")
    )


def parse_finding_text(
    raw_text: str, *, source_label: str, family: str, lane: str,
    source_path: Path | None = None, class_decision_start: int = 0,
    manual_note: bool = False,
) -> ParsedFinding:
    """Parse and validate a note without initializing storage or a ledger.

    ``manual_note`` enables the report-style note handling used by manual
    ingest: Vulnerability class labels, markup-free identity values, declared
    web routes, leading-level severity, and ``unknown`` for unclassified web
    notes. sync_reports leaves it off so already-imported reports keep their
    stored identity on re-sync.
    """
    text = raw_text.replace("\r\n", "\n").strip("\n")
    if not text.strip():
        raise MissingNoteFieldError("finding note is empty")

    explicit_class, consumed = _explicit_class(
        text, decision_start=class_decision_start, report_labels=manual_note,
    )
    parsed: dict[str, str] = {"class_name": explicit_class} if explicit_class is not None else {}
    narrative_lines: list[str] = []
    current_key: str | None = None
    heading = ""
    fenced = _fenced_lines(text)

    for index, raw_line in enumerate(text.splitlines()):
        line = raw_line.rstrip()
        if index in fenced:
            if current_key:
                parsed[current_key] = (parsed.get(current_key, "") + "\n" + line).strip()
            else:
                narrative_lines.append(line)
            continue
        if index in consumed:
            current_key = None
            continue
        if not heading and not current_key and re.match(r"^\s*#\s+\S", line):
            heading = _derive_title(line, first_line_only=True)
        match = FIELD_RE.match(line)
        if match:
            label = match.group("label").strip().lower().replace("-", " ")
            key = FIELD_ALIASES.get(label)
            value = match.group("value").strip()
            # In **Label:** value, the label's closing bold marker is
            # captured as part of the value; leave value formatting intact.
            if value.startswith("**") and re.match(r"^\s*(?:[-*]\s+)?\*\*[^*]+:\s*\*\*", line):
                value = value[2:].lstrip()
            if label == "asset":
                # A URL-valued Asset can declare the web route; the line stays
                # narrative context because a bare hostname is not an identity.
                parsed.setdefault("asset", value)
            elif manual_note and current_key == "poc" and _is_proof_text(key, value, parsed):
                print(f"warning: kept {line.strip()!r} as Proof text; if it describes the finding, put it above "
                      "'Proof:' or after a blank line.", file=sys.stderr)
            elif key:
                if key == "review_tier":
                    value = _tier_field_value(value)
                    candidate = _infer_review_tier({"review_tier": value}) if value else None
                    previous = parsed.get("review_tier")
                    if previous and candidate != _infer_review_tier({"review_tier": previous}):
                        raise ReviewTierDecisionRequired(
                            "Conflicting Review Tier fields; supply one explicit decision."
                        )
                if manual_note and key in MULTILINE_FIELDS and parsed.get(key):
                    # 'Impact:' and 'Attacker gets:' share a field; keep what both say.
                    value = parsed[key] if value in parsed[key] else f"{parsed[key]}\n{value}"
                parsed[key] = value
                current_key = key if key in MULTILINE_FIELDS else None
                continue
        if current_key and line.strip():
            parsed[current_key] = (parsed.get(current_key, "") + "\n" + line.strip()).strip()
            continue
        if line.strip():
            narrative_lines.append(line.strip())
        current_key = None

    narrative = "\n".join(narrative_lines).strip()
    if not parsed.get("description"):
        parsed["description"] = narrative
    elif narrative:
        parsed["review_notes"] = (
            (parsed.get("review_notes", "") + "\n" + narrative).strip()
        )

    # Validate an explicit decision before any missing-field fallback can
    # reinterpret this note with a guessed review tier.
    if _normalize_text(parsed.get("review_tier")):
        _infer_review_tier({"review_tier": parsed["review_tier"]})

    # An Asset may stand in for the route only when the note names no identity.
    identity_declared = any(_normalize_text(parsed.get(key)) for key in ("url", "endpoint", "file"))
    if not parsed.get("file"):
        file_hint = FILE_HINT_RE.search(text)
        if file_hint:
            parsed["file"] = file_hint.group("path")
            if file_hint.group("line") and not parsed.get("line"):
                parsed["line"] = file_hint.group("line")

    plain = _plain_value if manual_note else _normalize_text
    file_value = plain(parsed.get("file"))
    file_path, inline_line = _split_file_reference(file_value)
    web_lane = family == "web_bounty" and lane in {"web", "api"}
    if web_lane and manual_note:
        declared = _declared_url(parsed.get("url")) or _declared_url(parsed.get("endpoint"))
        asset_url = "" if identity_declared else _declared_url(parsed.get("asset"))
        # An origin-only Asset names the in-scope site, not the affected route.
        if asset_url and "*" not in asset_url and urlsplit(asset_url).path not in {"", "/"}:
            declared = asset_url
        route = finding_web_route({**parsed, "url": declared, "endpoint": "", "file": file_value})
        if route:
            file_path = route
    elif web_lane:
        route = finding_web_route(parsed)
        if route:
            file_path = route
    line_number = _safe_int(plain(parsed.get("line"))) or inline_line

    class_name = _normalize_class(parsed.get("class_name"))
    class_inferred = not class_name
    if class_inferred and web_lane and manual_note:
        # The keyword table names source-hunt classes; on a web finding it guesses
        # a specific wrong class (for example dom-xss for reflected XSS).
        class_name = "unknown"
        print(
            "warning: no 'Class:' in note; class_name set to 'unknown' for this web finding. "
            "State 'Class: <x>' in the note, or correct it later with --edit-finding.",
            file=sys.stderr,
        )
    elif class_inferred:
        class_name = _infer_class("\n".join(line for i, line in enumerate(text.splitlines()) if i not in fenced))
        print(
            f"warning: no 'Class:' in note; class_name inferred as '{class_name}' by keyword match. "
            "Keyword matching cannot tell an asserted class from a denied one -- state 'Class: <x>' "
            "in the note to override.",
            file=sys.stderr,
        )

    category = _normalize_text(parsed.get("category")).lower() or ("novel" if class_name == "novel" else "class")
    if category not in {"class", "novel"}:
        category = "novel" if class_name == "novel" else "class"

    description = _normalize_text(parsed.get("description"))
    if not file_path:
        hint = "add 'File: <path>'"
        if web_lane:
            hint += " or 'URL: https://<host>/<path>' (a hostname or site origin is not a route identity)"
        raise MissingNoteFieldError(f"finding note is missing File; {hint}")
    if not description:
        raise MissingNoteFieldError("finding note is missing Description")

    title = (
        _normalize_text(parsed.get("title"))
        or _normalize_text(parsed.get("type"))
        or heading
        or _derive_title(description, first_line_only=True)
    )
    finding_type = _normalize_text(parsed.get("type")) or title
    severity = (_note_severity if manual_note else _normalize_severity)(parsed.get("severity"))
    sink = _infer_sink(parsed)
    exploitability = _normalize_text(parsed.get("exploitability"))
    blocked_reason = _precondition_text(parsed.get("blocked_reason"))
    chain_requirements = _precondition_text(parsed.get("chain_requirements"))
    review_tier = _infer_review_tier(parsed, read_exploitability=not manual_note)
    if manual_note and review_tier == "CONFIRMED":
        _require_exploit_fields(parsed)
    evidence_supplied = bool(
        _normalize_text(parsed.get("poc"))
        or _normalize_text(parsed.get("review_notes"))
        or re.search(
            r"\b(?:reproduced|observed|demonstrated|verified|confirmed|"
            r"response\s+(?:includes?|contains?|returns?|returned?|shows?|showed))\b",
            description,
            re.I,
        )
    )
    if (
        not _normalize_text(parsed.get("review_tier"))
        and review_tier == "DORMANT_HYPOTHETICAL"
        and not (blocked_reason or chain_requirements)
        and evidence_supplied
    ):
        raise ReviewTierDecisionRequired(
            "Review Tier is ambiguous from narrative wording; add "
            "'Review Tier: CONFIRMED' for observed proof (with Attacker gets, Attacker needs and Proof); "
            "an unproven idea goes to /hypothesis-ledger, not the ledger."
        )
    if manual_note and review_tier.startswith("DORMANT"):
        raise NotYetExploitableError(
            f"this note resolves to {review_tier}, and the ledger holds submittable findings only. "
            "A demonstrated primitive: load impact-escalation and its class overlay and work the missing links; "
            "if it stays a primitive, record a MapStore gadget with its promotion record. "
            "An unproven idea: /hypothesis-ledger or /leads."
        )
    vulnerability_name = title

    if review_tier.startswith("DORMANT") and not blocked_reason:
        blocked_reason = exploitability or "Manual finding requires additional preconditions."
    if review_tier == "DORMANT_ACTIVE" and not chain_requirements:
        chain_requirements = blocked_reason or exploitability

    if category == "novel" and not _normalize_text(parsed.get("source")):
        raise MissingNoteFieldError("novel finding is missing Source")

    review_notes = _normalize_text(parsed.get("review_notes"))
    if not review_notes:
        review_notes = f"Manual finding imported from {source_label}."

    impact = _normalize_text(parsed.get("impact")) or description
    remediation = _normalize_text(parsed.get("remediation")) or "Validate untrusted input and reduce trust-boundary exposure."

    finding = {
        "agent": "manual-hunter",
        "category": category,
        "class_name": class_name,
        "class_inferred": class_inferred,
        "type": finding_type,
        "title": title,
        "vulnerability_name": vulnerability_name,
        "file": file_path,
        "line": line_number,
        "description": description,
        "severity": severity,
        "severity_label": severity,
        "context": review_notes,
        "source": _normalize_text(parsed.get("source")),
        "trust_boundary": _normalize_text(parsed.get("trust_boundary")),
        "flow_path": _normalize_text(parsed.get("flow_path")),
        "sink": sink,
        "exploitability": exploitability,
        "review_tier": review_tier,
        "tier": review_tier,
        "impact": impact,
        "blocked_reason": blocked_reason,
        "chain_requirements": chain_requirements,
        "review_notes": review_notes,
        "review_reason": review_notes,
        "remediation": remediation,
        "poc": _normalize_text(parsed.get("poc")),
        "scoring_authority": _normalize_text(parsed.get("scoring_authority")),
        "severity_rationale": _normalize_text(parsed.get("severity_rationale")),
        "program_constraint": _normalize_text(parsed.get("program_constraint")),
        "cvss_vector": "",
        "cvss_score": "",
        "run_id": _default_run_id(),
        "manual_source_label": source_label,
        "submission": normalize_submission(None),
    }
    try:
        finding.update(duplicate_risk.fields(parsed.get("duplicate_risk"), parsed.get("duplicate_risk_reason")))
    except ValueError as exc:
        # Say so instead of guessing: the finding still gets logged, just without a risk.
        print(f"warning: {exc}; the duplicate risk was not saved.", file=sys.stderr)
    return ParsedFinding(finding=finding, raw_text=text, source_label=source_label, source_path=source_path)


class ManualHunter:
    def __init__(
        self,
        program: str,
        *,
        hunt_type: str = "source",
        family: str | None = None,
        source_root: str | Path | None = None,
        version_label: str | None = None,
        lane: str | None = None,
        storage_root: str | Path | None = None,
        migrate: bool = False,
    ) -> None:
        self.program = _sanitize_program_name(program)
        self.hunt_type = hunt_type
        self.version_label = _normalize_text(version_label)
        self.storage_root = Path(storage_root).expanduser().resolve(strict=False) if storage_root else None
        resolved_family, resolved_lane = resolve_family_lane(
            family=_normalize_text(family) or None,
            lane=_normalize_text(lane) or None,
            hunt_type=self.hunt_type,
        )
        self.lane = resolved_lane
        self.family = resolved_family
        self.shared_brain = load_index(
            self.program,
            family=self.family,
            lane=self.lane,
            root_override=self.storage_root,
        )
        self.source_root = self._resolve_source_root(source_root)
        self.migrate = bool(migrate)
        target_root = self._effective_source_root()
        # The snapshot identity hashes every file of a non-git source root, so it
        # is resolved lazily (see the ``snapshot_identity`` property): only
        # ingesting a new finding/sighting stamps it. ``version_label`` is the
        # value the identity would report.
        self._snapshot_root = target_root
        self._snapshot_identity: dict[str, Any] | None = None
        self.version_label = _normalize_text(_normalize_version_label(self.version_label or None))
        self.storage = resolve_storage(
            self.program,
            family=self.family,
            lane=self.lane,
            root_override=self.storage_root,
            create=False,
        )
        if self.migrate:
            self.prepare_storage()
            print(
                f"[/ledger] Migration mode requested for {self.program} ({self.family}/{self.lane}). "
                "Full migration helper is not implemented yet; current behavior only prepares canonical roots/context."
            )
        self.ledger = create_team_ledger_from_storage(
            self.program,
            storage=self.storage,
            target_root=target_root,
            version_label=self.version_label or None,
            snapshot_loader=lambda: self.snapshot_identity,
            agent="manual-hunter",
        )
        self.comment_store = DuplicateCommentStore(
            self.program,
            family=self.family,
            lane=self.lane,
            root_override=self.storage_root,
        )
        self.state_store = ManualStateStore(
            self.program,
            family=self.family,
            lane=self.lane,
            root_override=self.storage_root,
        )

    def prepare_storage(self) -> None:
        """Create the lane's folders and context files.

        Called once there is something to store, so a mistyped program or a
        refused note doesn't leave a tree behind.
        """
        resolve_storage(self.program, family=self.family, lane=self.lane, root_override=self.storage_root, create=True)
        write_context_files(self.storage)

    @property
    def snapshot_identity(self) -> dict[str, Any]:
        """Snapshot of the source root, computed on first use and cached per tree."""
        if self._snapshot_identity is None:
            self._snapshot_identity = get_snapshot_identity(
                self._snapshot_root, version_label=self.version_label or None,
                manifest_cache_dir=default_manifest_cache_dir(),
            )
        return self._snapshot_identity

    @snapshot_identity.setter
    def snapshot_identity(self, value: dict[str, Any]) -> None:
        self._snapshot_identity = value

    @property
    def snapshot_id(self) -> str:
        return _normalize_text(self.snapshot_identity.get("snapshot_id"))

    def _effective_source_root(self) -> Path:
        """The resolved source root, else the program's default source root.

        Never the working directory: agents run this from a shared artifact tree,
        and a non-git snapshot root is hashed file by file.
        """
        return self.source_root or _default_source_root(self.program)

    def _resolve_source_root(self, override: str | Path | None) -> Path | None:
        return resolve_source_root(
            self.program,
            explicit=override,
            hunt_type=self.hunt_type,
            family=self.family,
            lane=self.lane,
            root_override=self.storage_root,
            shared_brain=self.shared_brain,
        )

    def _default_family(self) -> str:
        return resolve_family_lane(hunt_type=self.hunt_type)[0]

    def _default_lane(self) -> str:
        return resolve_family_lane(hunt_type=self.hunt_type)[1]

    @property
    def drop_dir(self) -> Path:
        path = self.storage.working_root / "manual_drop"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def parse_text(
        self, raw_text: str, *, source_label: str, source_path: Path | None = None,
        class_decision_start: int = 0, manual_note: bool = False,
    ) -> ParsedFinding:
        return parse_finding_text(
            raw_text, source_label=source_label, source_path=source_path,
            family=self.family, lane=self.lane, class_decision_start=class_decision_start,
            manual_note=manual_note,
        )

    def ingest(self, parsed: ParsedFinding, *, link_duplicate_comment: bool = False) -> int:
        self.prepare_storage()
        candidate = parsed.finding
        # The importing agent (Herdr pane, CLI session), so Bounty Board can attach to it from the report.
        writer = current_agent_session()
        if writer and isinstance(candidate, dict) and "agent_session" not in candidate:
            candidate = {**candidate, "agent_session": writer}
        is_duplicate, existing_fid, finding = self.ledger.import_finding(
            candidate, packet_mode=EVIDENCE_ONLY
        )
        finding["fid"] = existing_fid or finding.get("fid", "")
        title = _normalize_text(finding.get("title") or finding.get("type"))

        if finding.get("tombstoned"):
            # The ledger wrapper already logged the skip; never link notes to a deleted FID.
            print(f"Skipped: {existing_fid} was permanently deleted from this lane")
            return 1

        if is_duplicate:
            print(f"Duplicate: {existing_fid} overlaps with {title}")
            if link_duplicate_comment or (
                sys.stdin.isatty() and not link_duplicate_comment and _bool_prompt(f"Link note to {existing_fid} as a comment")
            ):
                skipped = self.comment_store.append(
                    fid=str(existing_fid),
                    source_label=parsed.source_label,
                    source_path=parsed.source_path,
                    raw_text=parsed.raw_text,
                    parsed_finding=finding,
                )
                if skipped:
                    print(f"Not linked: {skipped}; the note was not stored")
                else:
                    print(f"Linked duplicate note to {existing_fid}")
            else:
                print("Use --link-duplicate-comment to attach the note to the existing finding.")
            return 1

        evidence_path = _normalize_text(finding.get("evidence_path"))
        if evidence_path:
            print(f"Evidence packet: {evidence_path}")
        self._print_chain_suggestions(finding)
        print(f"Added finding {finding['fid']}")
        missing = duplicate_risk.reminder(finding, program=self.program, lane=self.lane)
        if missing:
            print(missing)
        # Last, because agents often read only the end of this output.
        opens = finding_headline(self.program, finding, family=self.family, lane=self.lane, root=self.storage_root)
        if opens:
            print(opens)
        return 0

    def set_submission(
        self,
        fid: str,
        *,
        state: str,
        report: str | None = None,
        result: str | None = None,
        bounty: str | None = None,
    ) -> int:
        """Record one operator-reported submission outcome without a new workflow."""
        target_fid = _normalize_text(fid)
        if not target_fid:
            raise ValueError("finding fid is required")
        # A metadata lookup: no snapshot ordering needed, so the identity stays unresolved.
        current = next(
            (item for item in read_team_findings(self.program, family=self.family, lane=self.lane,
                                                 root_override=self.storage_root)
             if _normalize_text(item.get("fid")).upper() == target_fid.upper()),
            None,
        )
        if current is None:
            raise ValueError(f"no finding found for fid {target_fid}")
        # Only the new value is validated. The stored state is replaced, never
        # checked, so a legacy or agent-written value ("raw", "unsubmitted") cannot
        # block recording a new one; an unrecognised stored result is dropped too.
        stored = current.get("submission")
        if not isinstance(stored, dict):
            stored = {}
        carried = {key: stored[key] for key in ("report", "result", "outcome", "bounty") if stored.get(key) is not None}
        if str(carried.get("result") or "").strip().lower() not in SUBMISSION_RESULTS:
            carried.pop("result", None)
        if str(carried.get("outcome") or "").strip().lower() not in SUBMISSION_OUTCOMES:
            carried.pop("outcome", None)
        outcome = None
        if result is not None:
            # One platform decision per submission: a new one replaces the other kind.
            chosen = result.strip().lower()
            if chosen in SUBMISSION_OUTCOMES:
                outcome, result = chosen, ""
            else:
                outcome = ""
        submission = normalize_submission(
            {**carried, "state": state}, report=report, result=result, outcome=outcome, bounty=bounty,
        )
        updated = update_team_finding(
            self.program,
            {"fid": current["fid"], "submission": submission},
            family=self.family,
            lane=self.lane,
            root_override=self.storage_root,
            write_report=False,
            refresh=True,
        )
        print(f"Submission updated: {updated['fid']} -> {submission['state']}")
        return 0

    def edit_finding(self, fid: str, patch_path: Path) -> int:
        """Apply explicit content corrections from a JSON file to an existing FID only."""
        try:
            patch = json.loads(patch_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"--patch-file {patch_path} isn't valid JSON: {exc}") from exc
        return self.apply_finding_patch(fid, patch)

    def apply_finding_patch(self, fid: str, patch: Any) -> int:
        if not isinstance(patch, dict) or not patch:
            raise ValueError("finding patch must be a non-empty JSON object")
        unknown = set(patch) - EDITABLE_FINDING_FIELDS
        if unknown:
            raise ValueError(f"finding fields not editable: {', '.join(sorted(unknown))}")
        for key, value in patch.items():
            if key == "line":
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise ValueError("line must be a non-negative integer")
            elif not isinstance(value, str):
                raise ValueError(f"{key} must be a string")
        duplicate_risk.validate_patch(patch)
        if "review_tier" in patch:
            patch["tier"] = patch["review_tier"]

        target_fid = _normalize_text(fid)
        current = ledger_get(
            self.program, target_fid, family=self.family, lane=self.lane,
            root_override=self.storage_root,
        )
        if current is None:
            raise ValueError(f"no finding found for fid {target_fid}")
        # Bounty Board restores an archived finding to the exact status it had, which can be an older value.
        restoring = _normalize_text(current.get("status")).lower() in {"archive", "archived"}
        for key, allowed in (("status", EDITABLE_STATUSES), ("review_tier", REVIEW_TIERS)):
            if patch.get(key) and patch[key] not in allowed and not (key == "status" and restoring):
                raise ValueError(f"{key} {patch[key]!r} is not valid; use one of {', '.join(sorted(allowed))}")
        merged = {**current, **patch}
        promotes = _normalize_text(patch.get("review_tier")).upper() == "CONFIRMED"
        blanks = any(key in patch and not _normalize_text(patch[key]) for key, _ in CONFIRMED_GATE_FIELDS)
        if promotes or (blanks and _normalize_text(merged.get("review_tier") or merged.get("tier")).upper() == "CONFIRMED"):
            _require_exploit_fields(merged)
        if "title" in patch:
            patch["vulnerability_name"] = patch["title"]
        if "severity" in patch:
            patch["severity_label"] = normalize_severity(patch["severity"])
        if "file" in patch and current.get("asset") == current.get("file"):
            patch.setdefault("asset", patch["file"])
        updated = patch_finding_by_fid(
            self.program, target_fid, patch, family=self.family, lane=self.lane,
            root_override=self.storage_root, write_report=False, refresh=True,
            update_current=bool({"status", "review_tier"} & patch.keys()),
            packet_mode=EVIDENCE_ONLY,
        )
        if updated is None:
            raise ValueError(f"no finding found for fid {target_fid}")
        print(f"Finding updated: {target_fid}")
        print(f"Evidence: {updated.get('evidence_path', '(none)')}")
        if updated.get("report_path"):
            print(f"Existing report (review separately): {updated['report_path']}")
        return 0

    def _print_chain_suggestions(self, new_finding: dict[str, Any]) -> None:
        canonical_reports = [
            path
            for path in (self.storage.reports_root / "findings").glob("**/*.md")
            if path.is_file()
        ]
        legacy_reports = [
            path
            for bucket in ("confirmed", "dormant", "novel")
            for path in (self.storage.reports_root / bucket).glob("**/*.md")
            if path.is_file()
        ]
        report_paths = sorted({*canonical_reports, *legacy_reports})
        existing = _merge_findings(
            _load_markdown_findings(
                self.program,
                self.hunt_type,
                report_paths=report_paths,
                family=self.family,
                lane=self.lane,
            ),
            [FindingRecord.from_dict(item) for item in self.ledger.list_all()],
        )
        merged = [record.to_finding_dict() for record in existing]
        merged = [item for item in merged if item.get("fid") != new_finding.get("fid")] + [dict(new_finding)]

        chainable = {
            _normalize_text(item.get("fid"))
            for item in get_chainable_findings(merged)
            if _normalize_text(item.get("fid"))
        }
        if _normalize_text(new_finding.get("fid")) not in chainable:
            return

        graph = build_chain_graph(merged)
        related: set[str] = set()
        for node in graph.get("nodes", []):
            if _normalize_text(node.get("id")) != _normalize_text(new_finding.get("fid")):
                continue
            for edge in node.get("incoming", []):
                related.add(_normalize_text(edge.get("from")))
            for edge in node.get("outgoing", []):
                related.add(_normalize_text(edge.get("to")))
            break
        related.discard(_normalize_text(new_finding.get("fid")))
        if related:
            print(f"This could chain with: {', '.join(sorted(related))}")

    def ingest_file(self, note_path: Path, *, link_duplicate_comment: bool = False) -> int:
        raw_text = note_path.read_text(encoding="utf-8", errors="replace")
        parsed = self.parse_text(raw_text, source_label=str(note_path), source_path=note_path, manual_note=True)
        return self.ingest(parsed, link_duplicate_comment=link_duplicate_comment)

    def interactive(self, *, link_duplicate_comment: bool = False) -> int:
        title = input("Title: ").strip()
        finding_type = input("Type: ").strip()
        class_name = input("Class: ").strip()
        severity = input("Severity [EXCEPTIONAL/CRITICAL/HIGH/MEDIUM/LOW/INFO]: ").strip()
        file_value = input("File: ").strip()
        source = input("Source: ").strip()
        sink = input("Sink: ").strip()
        trust_boundary = input("Trust Boundary: ").strip()
        flow = input("Flow: ").strip()
        attacker_gets = input("Attacker gets: ").strip()
        exploitability = input("Attacker needs: ").strip()
        proof = input("Proof: ").strip()
        description = _read_multiline_input("Description (finish with a blank line):")

        lines = [
            f"Title: {title}",
            f"Type: {finding_type}",
            f"Class: {class_name}",
            f"Severity: {severity}",
            f"File: {file_value}",
            f"Source: {source}",
            f"Sink: {sink}",
            f"Trust Boundary: {trust_boundary}",
            f"Flow: {flow}",
            f"Attacker gets: {attacker_gets}",
            f"Attacker needs: {exploitability}",
            f"Proof: {proof}",
            f"Description: {description}",
        ]
        parsed = self.parse_text("\n".join(lines), source_label="interactive", manual_note=True)
        return self.ingest(parsed, link_duplicate_comment=link_duplicate_comment)

    def watch(self, *, poll_interval: float = 2.0, link_duplicate_comment: bool = False) -> int:
        self.prepare_storage()
        state = self.state_store.load()
        print(f"Watching {self.drop_dir}")
        try:
            while True:
                files_state = dict(state.get("files", {}))
                for note_path in sorted(self.drop_dir.glob("*")):
                    if not note_path.is_file():
                        continue
                    fingerprint = f"{note_path.stat().st_mtime_ns}:{note_path.stat().st_size}"
                    if files_state.get(str(note_path)) == fingerprint:
                        continue
                    try:
                        self.ingest_file(note_path, link_duplicate_comment=link_duplicate_comment)
                    except Exception as exc:
                        print(f"Failed to ingest {note_path}: {exc}; will retry on the next poll")
                    else:
                        files_state[str(note_path)] = fingerprint
                state["files"] = files_state
                self.state_store.save(state)
                time.sleep(max(0.2, poll_interval))
        except KeyboardInterrupt:
            print("Stopped watching.")
            return 0

    def hunt(self, *, timeout: int = 1800, fresh: bool = False) -> int:
        self.prepare_storage()
        target_root = self._effective_source_root()
        reports_dir = (self.storage.reports_root / "raw").resolve(strict=False)
        reports_dir.mkdir(parents=True, exist_ok=True)
        self.snapshot_identity = get_snapshot_identity(
            target_root, version_label=self.version_label or None,
            manifest_cache_dir=default_manifest_cache_dir(),
        )
        self.version_label = _normalize_text(self.snapshot_identity.get("version_label"))
        write_context_files(self.storage)

        context = _build_hunt_context(
            self.program,
            source_root=target_root,
            family=self.family,
            lane=self.lane,
            hunt_type=self.hunt_type,
            fresh=fresh,
            version_label=self.version_label or None,
            reports_dir=reports_dir,
            storage_root=self.storage_root,
        )
        context += (
            "\n## Canonical Storage Contract\n"
            f"- Family: {self.storage.family}\n"
            f"- Lane: {self.storage.lane}\n"
            f"- Canonical root: {self.storage.lane_root}\n"
            f"- Write raw reports to: {self.storage.reports_root / 'raw'}\n"
            f"- Use context files: {self.storage.context_root}\n"
            f"- Use notes root: {self.storage.notes_root}\n"
            "- Do not use cwd as canonical report storage unless explicit local mode was requested.\n"
        )
        subagent_handoff = _build_subagent_handoff_bundle(
            self.storage,
            program=self.program,
            source_root=target_root,
            hunt_prompt=context,
        )
        context += (
            "\n## Sub-agent inheritance\n"
            "- If you spawn a sub-agent, pass down the resolved ledger context and canonical storage contract.\n"
            "- Forward the exact handoff bundle below so children inherit the same family, lane, roots, and context files.\n"
        )
        if fresh:
            print(f"[/ledger] Fresh mode enabled for {self.program}; skipping ledger and coverage context...")
        else:
            print(f"[/ledger] Loading Ghost state for {self.program}...")
        print(
            f"[/ledger] Snapshot {self.snapshot_id} version={self.version_label or '(unspecified)'} "
            f"channel={_normalize_text(self.snapshot_identity.get('channel')) or 'stable'}"
        )
        print("[/ledger] Spawning Codex with context:")
        print(context)
        print("---")
        print("[/ledger] Sub-agent handoff bundle prepared.")
        print(subagent_handoff)
        print("---")

        codex_rc = 1
        try:
            result = _run_codex_hunt(
                context,
                target_root,
                timeout=timeout,
                extra_instructions=(
                    "If you decide to spawn a child agent, include the full /ledger handoff bundle below in that child prompt.\n\n"
                    + subagent_handoff
                ),
            )
            codex_rc = int(result.returncode)
        except FileNotFoundError:
            print("[/ledger] Codex executable not found in PATH")
        except subprocess.TimeoutExpired:
            print(f"[/ledger] Codex hunt timed out after {timeout} seconds")
        else:
            if codex_rc != 0:
                print(f"[/ledger] Codex exited with code {codex_rc}")

        print("[/ledger] Codex done. Running sync-reports to import findings...")
        from agents.sync_reports import sync_reports_main

        sync_kwargs: dict[str, Any] = {
            "source_dir": str(reports_dir),
            "source_root": str(target_root),
            "family": self.family,
            "lane": self.lane,
            "hunt_type": self.hunt_type,
            "verbose": True,
        }
        if self.storage_root is not None:
            sync_kwargs["storage_root"] = str(self.storage_root)
        sync_rc = sync_reports_main(self.program, **sync_kwargs)
        if sync_rc != 0:
            print(f"[/ledger] sync-reports exited with code {sync_rc}")
            return sync_rc

        print("[/ledger] Hunt complete!")
        return codex_rc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Ingest manual findings into the Ghost pipeline or launch a Ghost-aware hunt."
    )
    parser.add_argument("program", help="Bug bounty program slug.")
    mode = parser.add_mutually_exclusive_group(required=False)
    mode.add_argument("--watch", action="store_true", help="Watch the manual drop folder for notes to ingest.")
    mode.add_argument("--add", help="Paste a finding note directly.")
    mode.add_argument("--from-file", dest="from_file", help="Read a finding note from a markdown/text file.")
    mode.add_argument("--interactive", action="store_true", help="Prompt for finding fields interactively.")
    mode.add_argument("--set-submission", metavar="FID", help="Record whether one finding was submitted or dropped by FID.")
    mode.add_argument("--edit-finding", metavar="FID", help="Correct an existing finding by FID using --patch-file JSON.")
    mode.add_argument(
        "--set-duplicate-risk", nargs=3, metavar=("FID", "LEVEL", "REASON"),
        help="Say how likely one finding is to be a duplicate: LOW, MEDIUM, HIGH or UNKNOWN, plus one line on why. "
        "Stored as duplicate_risk and duplicate_risk_reason; Bounty Board shows both beside the severity.",
    )
    mode.add_argument(
        "--delete-finding", metavar="FID",
        help="Permanently delete one finding whose status is 'archive' (archive is the recoverable state; "
        "delete is final). Records a minimal tombstone (FID, identity, time, actor) in "
        "ledgers/deleted-findings.jsonl so the finding is not re-imported, deletes unedited BBH-generated "
        "report/evidence files, and lists every file it leaves. Exit 0 ok, 1 refused, 3 deleted with warnings.",
    )
    mode.add_argument(
        "--repair-report-dirs", action="store_true",
        help="List findings whose report_dir/report_path/evidence_path is relative or not in canonical form "
        "(dry run, the default). With --apply, rewrite the safely resolvable ones to the canonical absolute "
        "packet path under the ledger lock. Exit 0 clean/repaired, 2 issues remain.",
    )
    mode.add_argument(
        "--compact-review-errors", action="store_true",
        help="Count findings whose review_error is longer than 2000 characters (dry run, the default). "
        "With --apply, move each full value to the review log folder (sha256-verified), keep a capped "
        "summary plus review_log, and rewrite the ledger once under the ledger lock. Exit 0 ok, 1 refused.",
    )
    mode.add_argument(
        "--hunt",
        action="store_true",
        help="Hunt with Codex using current Ghost state as coordination context. Loads coverage/unexplored "
        "state without injecting prior findings, then runs sync-reports to import findings.",
    )
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="When hunting, skip loading ledger and coverage into the Codex prompt. Findings are still deduped "
        "and coverage is still coordinated through the shared ledger.",
    )
    parser.add_argument(
        "--hunt-type",
        choices=("source", "web", "api", "apk", "exe", "mac"),
        help="Optional legacy routing label. --lane is authoritative for all writes.",
    )
    parser.add_argument("--family", help="Storage family override (web_bounty or binaries).")
    parser.add_argument(
        "--lane",
        required=True,
        help="Required canonical storage lane (web, api, apk, exe, or mac).",
    )
    parser.add_argument("--root", dest="storage_root", help="Explicit local canonical root override. Defaults to Shared family roots.")
    parser.add_argument("--migrate", action="store_true", help="Explicitly trigger migration-aware mode for legacy layouts.")
    parser.add_argument("--source-root", help="Override the source root used for file resolution, coverage, and the snapshot identity (default: the lane's shared-brain target, else ~/source/<program>).")
    parser.add_argument("--version", dest="version_label", help="Override the snapshot version label.")
    parser.add_argument("--poll-interval", type=float, default=2.0, help="Watch mode polling interval in seconds.")
    parser.add_argument(
        "--link-duplicate-comment",
        action="store_true",
        help="When a duplicate is found, attach the raw note to the existing finding comment ledger.",
    )
    parser.add_argument("--patch-file", help="JSON object of explicit content fields to replace with --edit-finding.")
    parser.add_argument("--submission-state", choices=("not_submitted", "submitted", "dropped"), default="submitted")
    parser.add_argument("--submission-report", help="Short report reference or URL, when submitted.")
    parser.add_argument("--submission-result", choices=sorted(SUBMISSION_RESULTS | SUBMISSION_OUTCOMES),
                        help="Platform outcome, when known.")
    parser.add_argument("--submission-bounty", help="Amount paid, as the platform states it (for example '750 USD'), when known.")
    repair_mode = parser.add_mutually_exclusive_group()
    repair_mode.add_argument("--dry-run", action="store_true",
                             help="With --repair-report-dirs/--compact-review-errors: only report (the default).")
    repair_mode.add_argument("--apply", action="store_true",
                             help="With --repair-report-dirs/--compact-review-errors: write the changes.")
    parser.add_argument("--actor", help="Agent/user label recorded as deleted_by (default: manual_hunter).")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="Increase verbosity (-v or -vv).")
    return parser


def delete_finding_cli(args: argparse.Namespace) -> int:
    """``--delete-finding`` without ManualHunter's storage/context side effects.

    A lane that does not exist is refused before anything is created. Every
    failure before the ledger commit is a ``[manual_hunter]`` refusal (exit 1);
    after the commit, problems are ``Warning:`` lines with exit 3.
    """
    try:
        family, lane = resolve_family_lane(
            family=_normalize_text(args.family) or None,
            lane=_normalize_text(args.lane) or None,
            hunt_type=args.hunt_type or args.lane,
        )
        storage_root = Path(args.storage_root).expanduser().resolve(strict=False) if args.storage_root else None
        result = delete_finding_by_fid(
            _sanitize_program_name(args.program), args.delete_finding, family=family, lane=lane,
            root_override=storage_root, deleted_by=args.actor,
        )
    except Exception as exc:  # nothing was committed
        print(f"[manual_hunter] {exc}", file=sys.stderr)
        return EXIT_REFUSED
    print(f"Finding deleted: {result.fid}")
    print(f"Tombstone: {result.tombstone_path}")
    for path in result.deleted_files:
        print(f"Deleted file: {path}")
    for path, count in result.scrubbed:
        print(f"Removed {count} row(s) for {result.fid}: {path}")
    for path, reason in result.kept:
        print(f"Kept ({reason}): {path}")
    for warning in result.warnings:
        print(f"Warning: {warning}", file=sys.stderr)
    return EXIT_PARTIAL if result.warnings else EXIT_OK


def repair_report_dirs_cli(args: argparse.Namespace) -> int:
    """``--repair-report-dirs`` without ManualHunter's storage/context side effects."""
    try:
        family, lane = resolve_family_lane(
            family=_normalize_text(args.family) or None,
            lane=_normalize_text(args.lane) or None,
            hunt_type=args.hunt_type or args.lane,
        )
        storage_root = Path(args.storage_root).expanduser().resolve(strict=False) if args.storage_root else None
        result = repair_report_dirs(
            _sanitize_program_name(args.program), family=family, lane=lane,
            root_override=storage_root, apply=bool(args.apply),
        )
    except Exception as exc:
        print(f"[manual_hunter] {exc}", file=sys.stderr)
        return EXIT_REFUSED
    mode = "apply" if args.apply else "dry-run"
    print(f"Ledger: {result.ledger_path} ({mode})")
    if not result.issues:
        print("No relative or non-canonical packet pointers.")
        return EXIT_OK
    for issue in result.issues:
        if issue.repairable:
            verb = "Repaired" if result.applied else "Would repair"
            print(f"{verb}: {issue.fid} {issue.key}: {issue.stored} -> {issue.canonical} ({issue.reason})")
        else:
            print(f"Manual review: {issue.fid} {issue.key}: {issue.stored} ({issue.reason})")
    print(f"Summary: {len(result.repairable)} repairable, {len(result.unrepairable)} need manual review"
          + ("; ledger rewritten" if result.applied else "; nothing written"))
    remaining = result.unrepairable if result.applied else result.issues
    return 2 if remaining else EXIT_OK


def compact_review_errors_cli(args: argparse.Namespace) -> int:
    """``--compact-review-errors`` without ManualHunter's storage/context side effects."""
    try:
        family, lane = resolve_family_lane(
            family=_normalize_text(args.family) or None,
            lane=_normalize_text(args.lane) or None,
            hunt_type=args.hunt_type or args.lane,
        )
        storage_root = Path(args.storage_root).expanduser().resolve(strict=False) if args.storage_root else None
        result = compact_review_errors(
            _sanitize_program_name(args.program), family=family, lane=lane,
            root_override=storage_root, apply=bool(args.apply),
        )
    except (CompactAborted, ValueError, OSError) as exc:
        print(f"[manual_hunter] {exc}", file=sys.stderr)
        return EXIT_REFUSED
    mode = "apply" if args.apply else "dry-run"
    if not result.items:
        print(f"[{mode}] No oversized review_error values; nothing to do (ledger {result.ledger_bytes_before} bytes).")
        return EXIT_OK
    for item in result.items:
        if result.applied:
            print(f"Compacted: {item.fid} ({item.original_bytes} bytes) -> {item.log_path}")
        else:
            print(f"Would compact: {item.fid} ({item.original_bytes} bytes)")
    after = "after" if result.applied else "estimated after"
    print(f"[{mode}] {len(result.items)} finding(s), {result.bytes_moved} bytes moved to logs; "
          f"ledger {result.ledger_bytes_before} -> {result.ledger_bytes_after} bytes ({after})"
          + ("; ledger rewritten" if result.applied else "; nothing written"))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.actor is not None and not args.delete_finding:
        parser.error("--actor is only valid with --delete-finding")
    if bool(args.edit_finding) != bool(args.patch_file):
        raise ValueError("--edit-finding and --patch-file must be used together")
    if (args.dry_run or args.apply) and not (args.repair_report_dirs or args.compact_review_errors):
        parser.error("--dry-run/--apply are only valid with --repair-report-dirs or --compact-review-errors")
    if not (args.hunt or args.watch or args.add is not None or args.from_file or args.interactive
            or args.set_submission or args.edit_finding or args.set_duplicate_risk or args.delete_finding or args.repair_report_dirs
            or args.compact_review_errors):
        parser.error("choose what to do, for example --from-file NOTE to add a finding, or --hunt to start a Codex hunt")
    if args.delete_finding:
        return delete_finding_cli(args)
    if args.repair_report_dirs:
        return repair_report_dirs_cli(args)
    if args.compact_review_errors:
        return compact_review_errors_cli(args)
    verbosity = clamp_verbosity(args.verbose)
    note = None
    if args.from_file:
        note_path = Path(args.from_file).expanduser()
        family, lane = resolve_family_lane(
            family=_normalize_text(args.family) or None,
            lane=_normalize_text(args.lane) or None,
            hunt_type=args.hunt_type or args.lane,
        )
        note = parse_finding_text(
            note_path.read_text(encoding="utf-8", errors="replace"),
            source_label=str(note_path), source_path=note_path,
            family=family, lane=lane, manual_note=True,
        )
    hunter = ManualHunter(
        args.program,
        hunt_type=args.hunt_type or args.lane,
        family=args.family,
        source_root=args.source_root,
        version_label=args.version_label,
        lane=args.lane,
        storage_root=args.storage_root,
        migrate=args.migrate,
    )

    if args.watch:
        return hunter.watch(
            poll_interval=args.poll_interval,
            link_duplicate_comment=args.link_duplicate_comment,
        )
    if args.add is not None:
        parsed = hunter.parse_text(args.add, source_label="--add", manual_note=True)
        return hunter.ingest(parsed, link_duplicate_comment=args.link_duplicate_comment)
    if note is not None:
        return hunter.ingest(note, link_duplicate_comment=args.link_duplicate_comment)
    if args.interactive:
        return hunter.interactive(link_duplicate_comment=args.link_duplicate_comment)
    if args.set_submission:
        return hunter.set_submission(
            args.set_submission,
            state=args.submission_state,
            report=args.submission_report,
            result=args.submission_result,
            bounty=args.submission_bounty,
        )
    if args.edit_finding:
        return hunter.edit_finding(args.edit_finding, Path(args.patch_file).expanduser())
    if args.set_duplicate_risk:
        fid, level, reason = args.set_duplicate_risk
        level = level.strip().upper()
        if level not in duplicate_risk.LEVELS or not reason.strip():
            raise ValueError(f"--set-duplicate-risk needs one of {', '.join(duplicate_risk.LEVELS)} and one line on why")
        return hunter.apply_finding_patch(fid, {"duplicate_risk": level, "duplicate_risk_reason": " ".join(reason.split())})
    if args.hunt:
        if verbosity.verbose:
            print(f"[/ledger] verbosity={verbosity.level}")
            print(f"[/ledger] storage_root={hunter.storage.lane_root}")
            print(f"[/ledger] reports_root={hunter.storage.reports_root}")
            print(f"[/ledger] ledgers_root={hunter.storage.ledgers_root}")
        if verbosity.very_verbose:
            print(f"[/ledger] context_root={hunter.storage.context_root}")
            print(f"[/ledger] working_root={hunter.storage.working_root}")
            print(f"[/ledger] notes_root={hunter.storage.notes_root}")
        return hunter.hunt(fresh=args.fresh)
    raise AssertionError("unreachable")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:  # a refused note, an unknown FID, a file that isn't there
        print(f"[manual_hunter] {exc}", file=sys.stderr)
        raise SystemExit(1)
    except LedgerDeleteError as exc:  # e.g. a corrupt tombstone log blocks ingest fail-closed
        print(f"[manual_hunter] {exc}", file=sys.stderr)
        raise SystemExit(1)
