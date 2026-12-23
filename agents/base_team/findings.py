"""Shared finding parsing, normalization, and identity helpers for BaseTeam-backed teams."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agents.base_team.reporting_compat import is_placeholder_finding

BRAINSTORM_METADATA_FIELDS = (
    "brainstorm_spec",
    "source_spec_path",
    "hypothesis_id",
    "hypothesis_title",
    "brainstorm_agent_key",
    "brainstorm_surface",
    "brainstorm_tags",
    "appmap_context_packet",
    "appmap_candidate_id",
    "appmap_flow_id",
    "appmap_run_id",
    "appmap_research_technique_ids",
    "appmap_research_source_ids",
    "appmap_research_citations",
)

PHASED_TESTING_FIELDS = (
    "finding_role",
    "entry_status",
    "entry_vector",
    "ingestion_path",
    "unlocked_context",
    "chain_handles",
    "required_entry_primitives",
    "unlocked_amplifiers",
    "impact_amplifiers",
    "chain_requirements",
    "reportability",
    "payout_confidence",
)


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize_relpath(value: Any) -> str:
    relpath = str(value or "").strip().replace("\\", "/")
    while relpath.startswith("./"):
        relpath = relpath[2:]
    return relpath


def findings_file_exists(findings_path: Path) -> bool:
    """False when there is no file. A device or pipe is refused: reading one can block, or never end."""
    if findings_path.exists() and not findings_path.is_file():
        raise ValueError(f"{findings_path} is not a regular file, so no findings can be read from it")
    return findings_path.exists()


def read_findings_jsonl(findings_path: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not findings_file_exists(findings_path):
        return findings
    try:
        with findings_path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(payload, dict):
                    findings.append(payload)
    except OSError:
        return []
    return findings


def normalize_finding(
    raw: Any,
    *,
    default_agent: str = "unknown",
    default_class: str = "unknown",
) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    file_path = normalize_relpath(raw.get("file"))
    if not file_path:
        return None

    category = str(raw.get("category") or "class").strip().lower()
    if category not in {"class", "novel"}:
        category = "class"

    class_name = str(raw.get("class_name") or raw.get("vuln_class") or default_class).strip().lower()
    if not class_name:
        class_name = default_class

    finding_type = str(raw.get("type") or raw.get("title") or "").strip()
    if not finding_type:
        return None

    normalized = {
        "agent": str(raw.get("agent") or default_agent).strip() or default_agent,
        "category": category,
        "class_name": class_name,
        "type": finding_type,
        "file": file_path,
        "line": safe_int(raw.get("line")),
        "description": str(raw.get("description") or "").strip(),
        "severity": str(raw.get("severity") or "UNKNOWN").strip().upper() or "UNKNOWN",
        "context": str(raw.get("context") or "").strip(),
        "source": str(raw.get("source") or "").strip(),
        "trust_boundary": str(raw.get("trust_boundary") or "").strip(),
        "flow_path": str(raw.get("flow_path") or "").strip(),
        "sink": str(raw.get("sink") or "").strip(),
        "exploitability": str(raw.get("exploitability") or "").strip(),
    }
    for key in (*BRAINSTORM_METADATA_FIELDS, *PHASED_TESTING_FIELDS):
        if key in raw:
            normalized[key] = raw[key]
    if is_placeholder_finding(raw) or is_placeholder_finding(normalized):
        return None
    return normalized


def unusable_finding_lines(findings_path: Path) -> list[str]:
    """Lines an agent wrote that `read_findings_jsonl` and `normalize_finding` drop, apart from templates and `{}`."""
    unusable: list[str] = []
    if not findings_file_exists(findings_path):
        return unusable
    for raw_line in findings_path.read_text(encoding="utf-8", errors="surrogateescape").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            unusable.append(raw_line)
            continue
        if payload == {} or (isinstance(payload, dict) and is_placeholder_finding(payload)):
            continue
        if normalize_finding(payload) is None:
            unusable.append(raw_line)
    return unusable


def log_has_empty_result(log_path: Path) -> bool:
    """True when the agent printed `{}` on its own line, which is how it says it found nothing."""
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(re.search(r"(?m)^\s*\{\s*\}\s*$", text))


def extract_findings_from_log(log_path: Path, *, default_agent: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not log_path.exists():
        return findings
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                normalized = normalize_finding(payload, default_agent=default_agent)
                if normalized is not None:
                    findings.append(normalized)
    except OSError:
        return []
    return findings


def finding_identity(finding: dict[str, Any]) -> tuple[str, int, str, str]:
    return (
        normalize_relpath(finding.get("file")),
        safe_int(finding.get("line")),
        str(finding.get("class_name") or "").strip().lower(),
        str(finding.get("type") or "").strip().lower(),
    )
