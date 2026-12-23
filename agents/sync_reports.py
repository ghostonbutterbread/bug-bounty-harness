#!/usr/bin/env python3
"""Import written report Markdown files into the findings ledger."""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.chain_matrix import build_chain_graph, get_chainable_findings
from agents.manual_hunter import (
    FIELD_ALIASES,
    ClassConflictError,
    FIELD_RE,
    InvalidReviewTierError,
    ManualHunter,
    ReviewTierDecisionRequired,
    _default_run_id,
    _derive_title,
    _explicit_class,
    _fenced_lines,
    _infer_class,
    _infer_review_tier,
    _note_severity,
    _normalize_text,
    _tier_field_value,
)
from agents.report_paths import (
    _is_category_navigation_link, canonical_raw_reports_dir, canonical_reports_root,
    discover_report_files, select_report_source,
)
from agents.report_checker import (
    FindingRecord, _load_ledger_findings, _load_markdown_findings,
    _load_markdown_findings_from_text, _merge_findings, _report_defaults_for_path,
)
from agents.source_roots import resolve_source_root
from agents.verbosity import clamp_verbosity

from bounty_core.storage import resolve_family_lane  # noqa: E402


# The trailing boundary stops a hostname such as www.example.com matching the
# path www.example.c.
FILE_HINT_RE = (
    r"(?P<path>[\w./-]+\.(?:js|jsx|ts|tsx|py|rb|java|go|rs|php|c|cc|cpp|h|hpp|swift|kt|mjs|cjs|json|html|md))"
    r"(?![A-Za-z0-9_])"
    r"(?:[:#](?P<line>\d+))?"
)


def _find_reports_dir(
    program: str,
    override: str | None,
    *,
    family: str | None,
    lane: str,
    hunt_type: str | None = None,
    root_override: str | Path | None = None,
) -> tuple[Path | None, str | None]:
    source = select_report_source(
        program,
        hunt_type=hunt_type or lane,
        source_dir=override,
        family=family,
        lane=lane,
        root_override=root_override,
    )
    return source.path, source.mode


def _default_reports_dir(
    program: str,
    *,
    family: str | None,
    lane: str,
    hunt_type: str | None = None,
    root_override: str | Path | None = None,
) -> Path:
    return canonical_raw_reports_dir(
        program,
        hunt_type or lane,
        family=family,
        lane=lane,
        root_override=root_override,
    ).resolve(strict=False)


def _program_root(program: str, source_dir: Path | None) -> Path:
    home_root = (Path.home() / "source" / program).resolve(strict=False)
    if home_root.exists():
        return home_root
    if source_dir is None:
        return home_root
    if source_dir.name in {"report", "reports"}:
        return source_dir.parent.resolve(strict=False)
    return source_dir.resolve(strict=False)


def _resolve_source_root(
    program: str,
    source_dir: Path | None,
    hunt_type: str,
    *,
    root_override: str | Path | None = None,
    source_root_override: str | Path | None = None,
) -> Path:
    return resolve_source_root(
        program,
        explicit=source_root_override,
        hunt_type=hunt_type,
        root_override=root_override,
        fallback=lambda: _program_root(program, source_dir),
    ) or _program_root(program, source_dir)


def _discover_report_files(source_dir: Path, *, category_root: Path | None = None) -> list[Path]:
    files = discover_report_files(source_dir)
    if category_root is not None:
        files = [path for path in files if not _is_category_navigation_link(path, category_root)]
    return files


def _loose_markdown_fallback(text: str, source_path: Path) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped:
        return None

    heading_match = None
    for line in stripped.splitlines():
        if line.strip():
            heading_match = line.strip()
            break
    if heading_match is None:
        return None

    title = heading_match[2:].strip() if heading_match.startswith("# ") else heading_match
    file_match = re.search(FILE_HINT_RE, stripped)
    if not file_match:
        return None

    file_path = file_match.group("path").strip()
    line_number = int(file_match.group("line") or 0)
    description = _derive_title(stripped, fallback=title)
    blob = "\n".join((title, stripped))
    class_name = _infer_class(blob)
    review_tier = _infer_review_tier({"description": stripped, "review_notes": stripped})
    blocked_reason = stripped if review_tier.startswith("DORMANT") else ""
    chain_requirements = stripped if review_tier == "DORMANT_ACTIVE" else ""

    return {
        "title": title,
        "type": title,
        "vulnerability_name": title,
        "class_name": class_name,
        "vuln_class": class_name,
        "category": "novel" if class_name == "novel" else "class",
        "status": "confirmed" if review_tier == "CONFIRMED" else "pending-review",
        "review_tier": review_tier,
        "tier": review_tier,
        "file": file_path,
        "line": line_number,
        "description": description,
        "impact": description,
        "review_notes": f"Imported from {source_path}",
        "context": f"Imported from {source_path}",
        "blocked_reason": blocked_reason,
        "chain_requirements": chain_requirements,
        "source": "",
        "trust_boundary": "",
        "flow_path": "",
        "sink": title,
        "severity": "UNKNOWN",
        "severity_label": "UNKNOWN",
        "agent": "sync-reports",
    }


def _flexible_findings_for_file(hunter: ManualHunter, path: Path, text: str, *, class_decision_start: int = 0) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    try:
        parsed = hunter.parse_text(text, source_label=str(path), source_path=path, class_decision_start=class_decision_start)
    except (ReviewTierDecisionRequired, ClassConflictError):
        raise  # Never downgrade an explicit decision conflict via the loose importer.
    except ValueError:
        loose = _loose_markdown_fallback(text, path)
        if loose:
            findings.append(FindingRecord.from_dict(loose))
        return findings

    findings.append(FindingRecord.from_dict(parsed.finding))
    return findings


def _stated_severity(text: str) -> str:
    """Read the report's own Severity line, which can say more than a level: ``High (CVSS 3.1: 8.1)``."""
    fenced = _fenced_lines(text)
    for index, line in enumerate(text.splitlines()):
        field = FIELD_RE.match(line)
        if index not in fenced and field and field.group("label").strip().lower() == "severity":
            return _note_severity(field.group("value"))
    return "UNKNOWN"


def _normalize_candidate(
    record: FindingRecord, raw_text: str, source_path: Path, *, explicit_tier: str | None = None,
    explicit_class: str | None = None,
) -> dict[str, Any]:
    finding = record.to_finding_dict()
    title = _normalize_text(finding.get("title") or finding.get("type"))
    description = _normalize_text(finding.get("description"))

    if not title:
        title = _derive_title(description or raw_text, fallback=source_path.stem.replace("_", " "))
    if not description:
        description = _derive_title(raw_text, fallback=title)

    if explicit_class is not None:
        class_name = explicit_class
    else:
        fenced = _fenced_lines(raw_text)
        class_name = _infer_class("\n".join(line for i, line in enumerate(raw_text.splitlines()) if i not in fenced))

    category = _normalize_text(finding.get("category")).lower() or ("novel" if class_name == "novel" else "class")
    if category not in {"class", "novel"}:
        category = "novel" if class_name == "novel" else "class"

    review_tier = explicit_tier or _normalize_text(finding.get("review_tier") or finding.get("tier")).upper()
    if review_tier not in {"CONFIRMED", "DORMANT_ACTIVE", "DORMANT_HYPOTHETICAL"}:
        review_tier = _infer_review_tier(
            {
                "description": description,
                "exploitability": finding.get("exploitability"),
                "blocked_reason": finding.get("blocked_reason"),
                "chain_requirements": finding.get("chain_requirements"),
                "review_notes": finding.get("review_notes") or finding.get("context") or raw_text,
            }
        )

    status = _normalize_text(finding.get("status")).lower()
    if not status or status == "pending-review":
        if category == "novel":
            status = "novel"
        elif review_tier == "CONFIRMED":
            status = "confirmed"
        else:
            status = "pending-review"

    blocked_reason = _normalize_text(finding.get("blocked_reason"))
    chain_requirements = _normalize_text(finding.get("chain_requirements"))
    exploitability = _normalize_text(finding.get("exploitability"))
    if review_tier.startswith("DORMANT") and not blocked_reason:
        blocked_reason = exploitability or "Imported report requires additional preconditions."
    if review_tier == "DORMANT_ACTIVE" and not chain_requirements:
        chain_requirements = blocked_reason or exploitability

    review_notes = _normalize_text(finding.get("review_notes") or finding.get("context"))
    if not review_notes:
        review_notes = f"Imported from {source_path}"

    severity = _normalize_text(finding.get("severity")).upper()
    if severity in {"", "UNKNOWN"}:
        severity = _stated_severity(raw_text)

    normalized = dict(finding)
    normalized.update(
        {
            "title": title,
            "type": _normalize_text(finding.get("type")) or title,
            "vulnerability_name": _normalize_text(finding.get("vulnerability_name")) or title,
            "class_name": class_name,
            "vuln_class": class_name,
            "class_inferred": explicit_class is None,
            "category": category,
            "status": status,
            "review_tier": review_tier,
            "tier": review_tier,
            "description": description,
            "impact": _normalize_text(finding.get("impact")) or description,
            "context": review_notes,
            "review_notes": review_notes,
            "blocked_reason": blocked_reason,
            "chain_requirements": chain_requirements,
            "exploitability": exploitability,
            "severity": severity,
            "severity_label": severity,
            "agent": _normalize_text(finding.get("agent")) or "sync-reports",
            "run_id": _normalize_text(finding.get("run_id")) or _default_run_id(),
            "manual_source_label": str(source_path),
        }
    )
    return normalized


def _keep_stored_class(hunter: ManualHunter, candidate: dict[str, Any]) -> None:
    """Give a report without a class the class its finding already has.

    The class is part of a finding's identity. A guessed one must not file the
    same report a second time because the guess changed.
    """
    if not candidate.get("class_inferred"):
        return

    def place(finding: dict[str, Any]) -> str:
        return hunter.ledger.fingerprint_for({**finding, "class_name": "any", "vuln_class": "any"})

    stored = [str(finding.get("class_name") or finding.get("vuln_class") or "")
              for finding in hunter.ledger.list_all() if place(finding) == place(candidate)]
    if stored and candidate["class_name"] not in stored:
        candidate["class_name"] = candidate["vuln_class"] = stored[0]


def _is_present_value(value: Any) -> bool:
    if value in ("", None, [], {}):
        return False
    if isinstance(value, int):
        return value > 0
    return True


def _merge_single_record(structured: FindingRecord, flexible: FindingRecord) -> FindingRecord:
    merged_payload = structured.to_finding_dict()
    flexible_payload = flexible.to_finding_dict()

    weak_string_values = {"unknown", "report"}
    for key, value in flexible_payload.items():
        current = merged_payload.get(key)
        if key == "line":
            if int(current or 0) <= 0 and int(value or 0) > 0:
                merged_payload[key] = value
            continue
        if key in {"file", "description", "source", "sink", "exploitability", "context", "title", "type"}:
            if not _is_present_value(current) and _is_present_value(value):
                merged_payload[key] = value
            continue
        if key in {"severity", "severity_label"}:
            if str(current or "").strip().upper() in {"", "UNKNOWN"} and _is_present_value(value):
                merged_payload[key] = value
            continue
        if key in {"class_name", "vuln_class"}:
            if str(current or "").strip().lower() in weak_string_values and _is_present_value(value):
                merged_payload[key] = value
            continue
        if key == "agent":
            if str(current or "").strip().lower() in weak_string_values and _is_present_value(value):
                merged_payload[key] = value
            continue
        if not _is_present_value(current) and _is_present_value(value):
            merged_payload[key] = value

    return FindingRecord.from_dict(merged_payload)


def _candidates_for_file(
    program: str,
    hunt_type: str,
    hunter: ManualHunter,
    source_path: Path,
    unread: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Read a report's findings; those that name no file or route are added to ``unread``."""
    raw_text = source_path.read_text(encoding="utf-8", errors="replace")
    fenced = _fenced_lines(raw_text)
    # The report reader uses line-based splitting; indent fake headings inside
    # fences so examples remain content rather than becoming findings.
    lines = raw_text.splitlines(keepends=True)
    safe_text = "".join("  " + line if i in fenced and re.match(r"^##\s+\[", line) else line for i, line in enumerate(lines))
    if safe_text == raw_text:
        structured = _load_markdown_findings(program, hunt_type, report_paths=[source_path])
    else:
        category, status = _report_defaults_for_path(source_path)
        structured = _load_markdown_findings_from_text(safe_text, default_category=category, default_status=status)
    heading_blocks = re.split(r"(?m)^##\s+\[", safe_text)[1:]
    explicit_headings: list[str] = []
    if heading_blocks and len(heading_blocks) != len(structured):
        raise ReviewTierDecisionRequired(
            "Structured Review Tier heading count does not match parsed findings; "
            "check each heading before importing."
        )
    if len(heading_blocks) == len(structured):
        for block in heading_blocks:
            heading = re.match(r"(CONFIRMED|DORMANT_ACTIVE|DORMANT_HYPOTHETICAL)\]\s+\S", block)
            if not heading:
                raise ReviewTierDecisionRequired(
                    "Unsupported Review Tier heading; use CONFIRMED, "
                    "DORMANT_ACTIVE, or DORMANT_HYPOTHETICAL."
                )
            tier = heading.group(1)
            fenced_block = _fenced_lines(block)
            for line_index, line in enumerate(block.splitlines()[1:], start=1):
                if line_index in fenced_block:
                    continue
                field = FIELD_RE.match(line)
                if not field:
                    continue
                label = field.group("label").strip().lower().replace("-", " ")
                if FIELD_ALIASES.get(label) != "review_tier":
                    continue
                value = _tier_field_value(field.group("value"))
                if not value:
                    raise InvalidReviewTierError("Review Tier field is empty; supply one explicit decision.")
                declared = _infer_review_tier({"review_tier": value})
                if declared != tier:
                    raise ReviewTierDecisionRequired(
                        "Conflicting Review Tier heading and field; supply one explicit decision."
                    )
            explicit_headings.append(tier)
    # Class decisions are per finding, independent of tier and required fields.
    # Validate all class/tier decisions before returning candidates to the writer.
    class_values = [_explicit_class(block)[0] for block in heading_blocks] if explicit_headings else [_explicit_class(raw_text)[0]]
    if explicit_headings:
        # Preserve the structured reader's authority for multi-finding reports.
        # Beta merges a whole-file flexible parse only for a single finding.
        merged = structured
        if len(structured) == 1:
            try:
                prelude = re.split(r"(?m)^##\s+\[", safe_text, maxsplit=1)[0]
                # parse_finding_text strips leading newlines before indexing.
                class_start = len(prelude.lstrip("\n").splitlines())
                flexible = _flexible_findings_for_file(hunter, source_path, raw_text, class_decision_start=class_start)
            except InvalidReviewTierError:
                raise
            except ReviewTierDecisionRequired:
                flexible = []
            if flexible:
                merged = [_merge_single_record(structured[0], flexible[0])]
    else:
        flexible = _flexible_findings_for_file(hunter, source_path, raw_text)
        if structured and flexible and len(structured) == 1 and len(flexible) == 1:
            merged = [_merge_single_record(structured[0], flexible[0])]
        elif structured:
            merged = structured
        else:
            merged = flexible

    unread = [] if unread is None else unread
    if not merged:
        unread.append(source_path.name)
    candidates: list[dict[str, Any]] = []
    seen_fingerprints: set[str] = set()
    for index, record in enumerate(merged):
        explicit_tier = explicit_headings[index] if explicit_headings else None
        block_text = heading_blocks[index] if explicit_headings else raw_text
        explicit_class = class_values[index] if explicit_headings else class_values[0]
        normalized = _normalize_candidate(record, block_text, source_path, explicit_tier=explicit_tier, explicit_class=explicit_class)
        if not _normalize_text(normalized.get("file")):
            unread.append(f"{source_path.name}: {normalized['title']}")
            continue
        fingerprint = hunter.ledger.fingerprint_for(normalized)
        if fingerprint in seen_fingerprints:
            continue
        seen_fingerprints.add(fingerprint)
        candidates.append(normalized)
    return candidates




def _chain_suggestions(
    program: str,
    hunt_type: str,
    finding: dict[str, Any],
    *,
    hunter: ManualHunter | None = None,
) -> list[str]:
    if hunter is None:
        existing = _merge_findings(
            _load_markdown_findings(program, hunt_type),
            _load_ledger_findings(program),
        )
    else:
        report_paths = sorted(
            path
            for bucket in ("confirmed", "dormant", "novel")
            for path in (hunter.storage.reports_root / bucket).glob("**/*.md")
            if path.is_file()
        )
        existing = _merge_findings(
            _load_markdown_findings(program, hunt_type, report_paths=report_paths),
            [FindingRecord.from_dict(item) for item in hunter.ledger.list_all()],
        )
    merged = [record.to_finding_dict() for record in existing]
    new_fid = _normalize_text(finding.get("fid"))
    merged = [item for item in merged if _normalize_text(item.get("fid")) != new_fid] + [dict(finding)]

    chainable = {
        _normalize_text(item.get("fid"))
        for item in get_chainable_findings(merged)
        if _normalize_text(item.get("fid"))
    }
    if new_fid not in chainable:
        return []

    graph = build_chain_graph(merged)
    related: set[str] = set()
    for node in graph.get("nodes", []):
        if _normalize_text(node.get("id")) != new_fid:
            continue
        for edge in node.get("incoming", []):
            related.add(_normalize_text(edge.get("from")))
        for edge in node.get("outgoing", []):
            related.add(_normalize_text(edge.get("to")))
        break
    related.discard(new_fid)
    return sorted(fid for fid in related if fid)


def _call_codex_exec(prompt: str, workdir: Path, timeout: int = 900) -> tuple[str, str, int]:
    workdir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".md", delete=False) as handle:
        handle.write(prompt)
        task_path = Path(handle.name)

    try:
        shell_cmd = (
            "codex exec -s danger-full-access -a never --skip-git-repo-check "
            f"-C {shlex.quote(str(workdir))} < {shlex.quote(str(task_path))}"
        )
        result = subprocess.run(
            ["bash", "-lc", shell_cmd],
            cwd=str(workdir),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return result.stdout or "", result.stderr or "", result.returncode
    finally:
        task_path.unlink(missing_ok=True)


def _memory_prompt(program: str, source_root: Path, reports_dir: Path, ledger_path: Path) -> str:
    return f"""You are preparing bug bounty source reports for the Ghost pipeline.

Program: {program}
Source root: {source_root}
Reports directory: {reports_dir}
Ledger path: {ledger_path}
Memory directory: {Path.home() / "memory"}

Task:
1. Read the ledger, recent memory entries, and recent notes under the source root.
2. Identify vulnerabilities already found for this program that do not yet have a markdown report in the reports directory.
3. Write one markdown report file per missing vulnerability directly into the reports directory.

Requirements:
- Use only evidence from the ledger, memory, and source-root notes. Do not invent findings.
- Prefer filenames like d01_sqlite_ipc.md or notion_ipc_sqlite.md.
- Use this report shape when possible:

# Finding title

**Type:** short vulnerability type
**Class:** vulnerability-class
**Severity:** HIGH
**File:** relative/path.js:123

## Description
Short clear explanation with the evidence you found.

## Source
Input or entry point.

## Sink
Dangerous sink or consequence.

## Trust Boundary
Boundary crossed, if known.

## Flow
Source to sink flow, if known.

## Exploitability
Why it is immediately exploitable or what preconditions are needed.

If nothing new can be written, print exactly NO_NEW_REPORTS and do not create files.
"""


def _write_reports_from_memory(program: str, source_root: Path, reports_dir: Path, ledger_path: Path) -> tuple[bool, str]:
    prompt = _memory_prompt(program, source_root, reports_dir, ledger_path)
    stdout_text, stderr_text, returncode = _call_codex_exec(prompt, source_root)
    ok = returncode == 0
    detail = (stdout_text or stderr_text).strip()
    return ok, detail


def _format_summary_count(label: str, count: int, noun: str, values: list[str]) -> str:
    base = f"  {label}: {count} {noun}"
    if not values:
        return base
    return f"{base} ({', '.join(values)})"


def sync_reports_main(
    program: str,
    *,
    source_dir: str | None = None,
    source_root: str | Path | None = None,
    family: str | None = None,
    lane: str,
    hunt_type: str | None = None,
    storage_root: str | Path | None = None,
    write_reports_from_memory: bool = False,
    verbose: bool | int = False,
) -> int:
    argv = [program, "--lane", lane]
    if family:
        argv.extend(["--family", family])
    if hunt_type:
        argv.extend(["--hunt-type", hunt_type])
    if source_dir:
        argv.extend(["--source-dir", source_dir])
    if source_root:
        argv.extend(["--source-root", str(source_root)])
    if storage_root:
        argv.extend(["--root", str(storage_root)])
    if write_reports_from_memory:
        argv.append("--write-reports-from-memory")
    if isinstance(verbose, bool):
        if verbose:
            argv.append("--verbose")
    else:
        argv.extend(["-v"] * max(0, int(verbose)))
    return main(argv)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Import working report markdown into the Ghost pipeline.")
    parser.add_argument("program", help="Bug bounty program slug.")
    parser.add_argument("--source-dir", help="Optional reports directory override.")
    parser.add_argument("--source-root", help="Optional source root override for coverage and snapshot identity.")
    parser.add_argument("--family", help="Storage family override (web_bounty or binaries).")
    parser.add_argument(
        "--lane",
        required=True,
        help="Required canonical destination lane (web, api, apk, exe, or mac).",
    )
    parser.add_argument(
        "--hunt-type",
        choices=("source", "web", "api", "apk", "exe", "mac"),
        help="Optional legacy routing label. --lane is authoritative for all writes.",
    )
    parser.add_argument("--root", dest="storage_root", help="Explicit local canonical root override.")
    parser.add_argument(
        "--write-reports-from-memory",
        action="store_true",
        help="Ask Codex to write reports from memory and recent notes when no reports exist.",
    )
    parser.add_argument("-v", "--verbose", action="count", default=0, help="Increase verbosity (-v or -vv).")
    args = parser.parse_args(argv)

    verbosity = clamp_verbosity(args.verbose)
    program = args.program
    family, lane = resolve_family_lane(
        family=args.family,
        lane=args.lane,
        hunt_type=args.hunt_type or args.lane,
    )
    hunt_type = args.hunt_type or lane
    reports_root = canonical_reports_root(
        program, hunt_type, family=family, lane=lane,
        root_override=args.storage_root, create=False,
    )
    # Core refreshes this destination even for explicit or fallback sources.
    # Refuse before constructing the hunter (which can create storage).
    for link in sorted((reports_root / "categories").glob("*/*.md")):
        if link.is_symlink() and not _is_category_navigation_link(link, reports_root):
            print(
                f"[sync_reports] unsafe category symlink: {link}. "
                "Category paths are managed navigation and may be removed or replaced. "
                "Move the source link outside categories, then use --source-dir "
                "on its new directory and retry; no import was started.",
                file=sys.stderr,
            )
            return 1
    source_dir, source_mode = _find_reports_dir(
        program,
        args.source_dir,
        family=family,
        lane=lane,
        hunt_type=hunt_type,
        root_override=args.storage_root,
    )
    source_root = _resolve_source_root(
        program,
        source_dir,
        hunt_type,
        root_override=args.storage_root,
        source_root_override=args.source_root,
    )
    hunter = ManualHunter(
        program,
        hunt_type=hunt_type,
        family=family,
        lane=lane,
        source_root=source_root,
        storage_root=args.storage_root,
    )

    if source_dir is None:
        source_dir = _default_reports_dir(
            program,
            family=family,
            lane=lane,
            hunt_type=hunt_type,
            root_override=args.storage_root,
        )
    resolved_reports_root = reports_root.resolve(strict=False)
    category_root = resolved_reports_root if source_dir.resolve(strict=False).is_relative_to(resolved_reports_root) else None
    report_files = _discover_report_files(source_dir, category_root=category_root) if source_dir.is_dir() else []

    if verbosity.verbose:
        print(f"[sync_reports] source_dir={source_dir} mode={source_mode or 'missing'} files={len(report_files)}")
        print(f"[sync_reports] lane_root={hunter.storage.lane_root}")
        if verbosity.very_verbose:
            print(f"[sync_reports] reports_root={hunter.storage.reports_root}")
            print(f"[sync_reports] ledgers_root={hunter.storage.ledgers_root}")

    memory_write_attempted = False
    memory_write_failed = False
    memory_write_detail = ""
    if not report_files and args.write_reports_from_memory:
        memory_write_attempted = True
        source_dir.mkdir(parents=True, exist_ok=True)
        ok, detail = _write_reports_from_memory(program, source_root, source_dir, hunter.ledger.path)
        memory_write_failed = not ok
        memory_write_detail = detail
        if verbosity.verbose and detail:
            print(detail)
        report_files = _discover_report_files(source_dir, category_root=category_root)
        if verbosity.verbose:
            print(f"[sync_reports] memory_write_ok={ok} files_after_write={len(report_files)}")

    if not source_dir.is_dir():
        print(f"[sync_reports] no reports folder at {source_dir}, so nothing was read. "
              "Check the program, --lane and --source-dir.", file=sys.stderr)
        return 1
    if not report_files:
        print("sync_reports complete")
        print(f"  Found: 0 reports in {source_dir}")
        print("  Imported: 0 new findings")
        print("  Skipped: 0 duplicates")
        if memory_write_failed:
            if memory_write_detail:
                print(f"  Memory write failed: {memory_write_detail}")
            else:
                print("  Memory write failed: codex exec returned non-zero")
            return 1
        if memory_write_attempted:
            if memory_write_detail and memory_write_detail != "NO_NEW_REPORTS":
                print(f"  Memory write: {memory_write_detail}")
            else:
                print("  Memory write: no new reports created")
        return 0

    imported_fids: list[str] = []
    skipped_fids: list[str] = []
    tombstoned_fids: list[str] = []
    review_tier_errors: list[Path] = []
    class_conflicts: list[Path] = []
    fid_collisions: list[tuple[Path, str]] = []
    unread: list[str] = []
    chain_lines: list[str] = []

    for report_path in report_files:
        try:
            candidates = _candidates_for_file(program, hunt_type, hunter, report_path, unread)
        except ClassConflictError as exc:
            class_conflicts.append(report_path)
            print(f"[sync_reports] skipped {report_path}: {exc}", file=sys.stderr)
            continue
        except ReviewTierDecisionRequired as exc:
            review_tier_errors.append(report_path)
            print(f"[sync_reports] skipped {report_path}: {exc}", file=sys.stderr)
            continue
        if verbosity.verbose:
            print(f"[sync_reports] parsed {len(candidates)} findings from {report_path}")

        if candidates:
            hunter.prepare_storage()
        for candidate in candidates:
            _keep_stored_class(hunter, candidate)
            try:
                is_duplicate, existing_fid, finding = hunter.ledger.import_finding(
                    candidate, packet_mode="evidence_only"
                )
            except ValueError as exc:
                if not str(exc).startswith("finding FID already assigned: "):
                    raise
                # A report that names an FID which is already assigned to a
                # different ledger identity (e.g. the finding's file path
                # changed across a rebuild) is a reconciliation decision for
                # a human, not an importable new finding. Skip the candidate
                # and surface it, keeping the remaining reports runnable.
                fid_collisions.append((report_path, str(exc)))
                print(f"[sync_reports] skipped {report_path}: {exc}", file=sys.stderr)
                continue
            if is_duplicate and finding.get("tombstoned"):
                # Deleted from this lane; the ledger wrapper logged the skip.
                tombstoned_fids.append(existing_fid or "?")
                continue
            if is_duplicate:
                skipped_fids.append(existing_fid or "?")
                print(f"{existing_fid} already exists, skipped")
                continue

            evidence_output = Path(str(finding.get("evidence_path") or ""))
            related = _chain_suggestions(program, hunt_type, finding, hunter=hunter)

            imported_fids.append(_normalize_text(finding.get("fid")))
            print(f"ADDED {finding['fid']}")
            if verbosity.verbose:
                print(f"[sync_reports] evidence={evidence_output}")
            if related:
                chain_lines.append(f"{finding['fid']} could chain with {', '.join(related)}")

    print("sync_reports complete")
    print(f"  Found: {len(report_files)} reports in {source_dir}")
    print(_format_summary_count("Imported", len(imported_fids), "new findings", imported_fids))
    duplicate_summary = [f"{fid} already in ledger" for fid in skipped_fids]
    print(_format_summary_count("Skipped", len(skipped_fids), "duplicates", duplicate_summary))
    if tombstoned_fids:
        print(_format_summary_count("Skipped", len(tombstoned_fids), "deleted findings", tombstoned_fids))
    if unread:
        print(_format_summary_count("Not imported", len(unread), "without a File: or URL:", unread))
    if review_tier_errors:
        print(f"  Review-tier decisions required: {len(review_tier_errors)}")
    if class_conflicts:
        print(f"  Class decisions required: {len(class_conflicts)}")
    if fid_collisions:
        print(_format_summary_count(
            "FID collisions", len(fid_collisions), "report needs manual reconciliation",
            [f"{path.name}: {msg}" for path, msg in fid_collisions],
        ))
    if chain_lines:
        print(f"  Chain suggestions: {'; '.join(chain_lines)}")
    return 1 if (review_tier_errors or class_conflicts or fid_collisions or unread) else 0


if __name__ == "__main__":
    raise SystemExit(main())
