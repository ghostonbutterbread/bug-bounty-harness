#!/usr/bin/env python3
"""Chain vulnerabilities into exploitable attack paths.

Reads dormant and novel findings from the ledger (or older reports), filters out
placeholder/template entries, and uses codex to develop concrete exploit chains.

Exits 0 when every finding was analysed, 3 when some were not, 1 when none were.

Outputs two reports:
  - chained_report_*.md         — ONLY actively exploitable findings (real PoC exists)
  - hypothetical_chains_*.md    — findings whose impact is entirely contingent on a
                                  prior exploit (e.g. "SSRF if we get XSS first").
                                  These are idea generators for agents, NOT for publishing.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import sys
import textwrap
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from agents.ledger import read_team_findings
from agents.reporting.markdown import markdown_link_destinations
from agents.report_paths import canonical_reports_root, report_index_roots_for_read, status_report_path_for_read
from agents.storage_resolver import resolve_target_identity


EXIT_FAILED = 1
EXIT_PARTIAL = 3

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ChainFinding:
    fid: str
    title: str
    vuln_class: str
    file_ref: str
    description: str
    source: str
    sink: str
    trust_boundary: str
    flow_path: str
    blocked_reason: str
    chain_requirements: str
    impact: str
    remediation: str
    is_novel: bool = False


# ---------------------------------------------------------------------------
# Finding parsers
# ---------------------------------------------------------------------------

def _load_dormant_findings(path: Path) -> list[ChainFinding]:
    if not path.exists():
        return []

    text = path.read_text(encoding="utf-8", errors="replace")
    linked = _load_linked_canonical_findings(path, text, is_novel=False)
    if linked:
        return linked

    findings: list[ChainFinding] = []

    blocks = re.split(r"\n##\s+\[", text)
    for block in blocks[1:]:
        m = re.match(r"DORMANT(?:_[A-Z]+)?\]\s+(.+?)(?:\n|$)", block, re.DOTALL)
        if not m:
            continue
        title = m.group(1).strip()
        if _is_placeholder(block):
            continue

        fid = _assign_fid(findings, "D")
        findings.append(ChainFinding(
            fid=fid,
            title=title,
            vuln_class=_extract_field(block, "**Class:**") or "unknown",
            file_ref=_extract_field(block, "**File:**"),
            description=_extract_section(block, "### Why It's Dangerous"),
            source=_extract_field(block, "Source:") or "",
            sink=_extract_field(block, "Sink:") or "",
            trust_boundary=_extract_field(block, "Trust boundary:") or "",
            flow_path=_extract_field(block, "Flow:") or "",
            blocked_reason=_extract_section(block, "### Why It's Blocked Right Now") or "",
            chain_requirements=_extract_section(block, "### What's Needed to Exploit") or "",
            impact=_extract_section(block, "### Impact If Chained") or "",
            remediation=_extract_section(block, "### Remediation") or "",
            is_novel=False,
        ))

    return findings


def _load_novel_findings(path: Path) -> list[ChainFinding]:
    if not path.exists():
        return []

    text = path.read_text(encoding="utf-8", errors="replace")
    linked = _load_linked_canonical_findings(path, text, is_novel=True)
    if linked:
        return linked

    findings: list[ChainFinding] = []

    blocks = re.split(r"\n##\s+\[", text)
    for block in blocks[1:]:
        m = re.match(r"(CONFIRMED|DORMANT(?:_[A-Z]+)?)\]\s+(.+?)(?:\n|$)", block, re.DOTALL)
        if not m:
            continue
        title = m.group(2).strip()
        if _is_placeholder(block):
            continue

        fid = _assign_fid(findings, "N")
        findings.append(ChainFinding(
            fid=fid,
            title=title,
            vuln_class=_extract_field(block, "**Discovered During Class Pass:**") or "unknown",
            file_ref=_extract_field(block, "**File:**"),
            description=_extract_section(block, "### Why It Looks Novel") or _extract_section(block, "### Why It's Dangerous"),
            source=_extract_field(block, "Source:") or "",
            sink=_extract_field(block, "Sink:") or "",
            trust_boundary=_extract_field(block, "Trust boundary:") or "",
            flow_path=_extract_field(block, "Flow:") or "",
            blocked_reason=_extract_section(block, "### Why It's Blocked Right Now") or "",
            chain_requirements=_extract_section(block, "### What's Needed to Chain It") or "",
            impact=_extract_section(block, "### Impact") or "",
            remediation=_extract_section(block, "### Remediation") or "",
            is_novel=True,
        ))

    return findings


def _load_json_findings(path: Path) -> list[ChainFinding]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError(f"{path} must hold a JSON array of findings")
    return _findings_from_rows(payload)


def _load_ledger_findings(
    program: str,
    *,
    family: str,
    lane: str,
    storage_root: str | None,
    dormant: bool,
    novel: bool,
) -> list[ChainFinding]:
    rows = []
    for row in read_team_findings(program, family=family, lane=lane, root_override=storage_root):
        status = str(row.get("status") or row.get("review_tier") or "").strip().lower()
        if str(row.get("category") or "").strip().lower() == "novel":
            wanted = novel and status.startswith(("confirmed", "dormant", "novel"))
        else:
            wanted = dormant and status.startswith("dormant")
        if wanted:
            rows.append(row)
    return _findings_from_rows(rows)


def _findings_from_rows(rows: list) -> list[ChainFinding]:
    findings: list[ChainFinding] = []
    for index, item in enumerate(rows, start=1):
        if not isinstance(item, dict):
            continue
        fid = str(item.get("fid", "")).strip() or _assign_fid(findings, "J")
        findings.append(
            ChainFinding(
                fid=fid,
                title=str(item.get("vulnerability_name") or item.get("type") or f"Finding {index}").strip(),
                vuln_class=str(item.get("class_name") or item.get("agent") or "unknown").strip(),
                file_ref=str(item.get("file", "")).strip(),
                description=str(item.get("description", "")).strip(),
                source=str(item.get("source", "")).strip(),
                sink=str(item.get("sink", "")).strip(),
                trust_boundary=str(item.get("trust_boundary", "")).strip(),
                flow_path=str(item.get("flow_path", "")).strip(),
                blocked_reason=str(item.get("blocked_reason", "")).strip(),
                chain_requirements=str(item.get("chain_requirements", "")).strip(),
                impact=str(item.get("impact", "")).strip(),
                remediation=str(item.get("remediation", "")).strip(),
                is_novel=str(item.get("category", "class")).strip().lower() == "novel",
            )
        )
    return findings


def _load_linked_canonical_findings(index_path: Path, text: str, *, is_novel: bool) -> list[ChainFinding]:
    if "generated: bounty-core-report-navigation" not in text:
        return []

    findings: list[ChainFinding] = []
    seen: set[Path] = set()
    for raw_link in markdown_link_destinations(text):
        if raw_link.startswith(("http://", "https://", "mailto:")):
            continue
        target = (index_path.parent / raw_link).expanduser().resolve(strict=False)
        if target in seen or not target.is_file():
            continue
        seen.add(target)
        parsed = _load_canonical_markdown_finding(target, is_novel=is_novel, index=len(findings) + 1)
        if parsed is not None:
            findings.append(parsed)
    return findings


def _load_canonical_markdown_finding(path: Path, *, is_novel: bool, index: int) -> ChainFinding | None:
    text = path.read_text(encoding="utf-8", errors="replace")
    title_match = re.search(r"^#\s+(.+?)\s*$", text, re.MULTILINE)
    title = title_match.group(1).strip() if title_match else path.stem
    if title.lower() in {"short vulnerability label", "short novel pattern label", "placeholder"}:
        return None

    fid = _extract_bullet_field(text, "FID") or f"{'N' if is_novel else 'D'}{index:02d}"
    source_sink = _extract_heading_section(text, "Source -> Sink")
    blocking = _extract_heading_section(text, "Blocking / Chain Requirements")
    return ChainFinding(
        fid=fid,
        title=title,
        vuln_class=_extract_bullet_field(text, "Class") or _extract_bullet_field(text, "Type") or "unknown",
        file_ref=_extract_bullet_field(text, "File") or _extract_bullet_field(text, "Asset"),
        description=_extract_heading_section(text, "Summary"),
        source=_extract_field(source_sink, "Source:") or "",
        sink=_extract_field(source_sink, "Sink:") or "",
        trust_boundary=_extract_field(source_sink, "Trust boundary:") or "",
        flow_path=_extract_field(source_sink, "Flow:") or "",
        blocked_reason=_extract_field(blocking, "Blocked reason:") or "",
        chain_requirements=_extract_field(blocking, "Chain requirements:") or "",
        impact=_extract_heading_section(text, "Impact") or "",
        remediation=_extract_heading_section(text, "Remediation") or "",
        is_novel=is_novel,
    )


def _is_placeholder(block: str) -> bool:
    markers = (
        "path:123", "identified source", "dangerous sink category",
        "what boundary is crossed", "how the data moves", "UNRESOLVED",
        "UNAVAILABLE", "None provided.", "why this path is dangerous",
    )
    return sum(1 for m in markers if m in block) >= 3


def _extract_field(block: str, label: str) -> str:
    m = re.search(re.escape(label) + r"\s*(.+?)(?:\n|$)", block)
    return m.group(1).strip() if m else ""


def _extract_section(block: str, heading: str) -> str:
    m = re.search(re.escape(heading) + r"\n(.+?)(?=\n###\s|\n##\s|\Z)", block, re.DOTALL)
    return m.group(1).strip() if m else ""


def _extract_heading_section(block: str, heading: str) -> str:
    m = re.search(rf"^##+\s+{re.escape(heading)}\s*\n(.+?)(?=\n##+\s|\Z)", block, re.DOTALL | re.MULTILINE)
    return m.group(1).strip() if m else ""


def _extract_bullet_field(block: str, label: str) -> str:
    m = re.search(rf"^-\s+\*\*{re.escape(label)}:\*\*\s*(.+?)\s*$", block, re.MULTILINE)
    return m.group(1).strip() if m else ""


def _assign_fid(findings: list[ChainFinding], prefix: str) -> str:
    n = len([f for f in findings if f.fid.startswith(prefix)]) + 1
    return f"{prefix}{n:02d}"


def _is_real_finding(finding: ChainFinding) -> bool:
    title = (finding.title or "").strip()
    file_ref = (finding.file_ref or "").strip()
    description = (finding.description or "").strip()
    title_lc = title.lower()
    file_ref_lc = file_ref.lower()
    combined = " ".join(
        part for part in (title, description, finding.source, finding.sink, finding.blocked_reason) if part
    ).lower()
    placeholder_markers = (
        "identified source",
        "dangerous sink category",
        "what boundary is crossed",
        "how the data moves",
        "none provided.",
        "placeholder",
    )

    if not title:
        return False
    if title_lc in {"short vulnerability label", "short novel pattern label", "placeholder"}:
        return False
    if not file_ref or re.fullmatch(r"path:\d+", file_ref_lc):
        return False
    if not description or description == "...":
        return False
    return not any(marker in combined for marker in placeholder_markers)


# ---------------------------------------------------------------------------
# Codex interaction
# ---------------------------------------------------------------------------

_COX_HEADER_PREFIXES = (
    "OpenAI Codex", "--------", "workdir:", "model:", "provider:",
    "approval:", "sandbox:", "reasoning", "session", "mcp", "tokens used", "user",
)


def _resolve_source_file(source_root: Path, file_ref: str) -> Path | None:
    raw = str(file_ref or "").strip()
    if not raw:
        return None

    relpath = raw.rsplit(":", 1)[0] if ":" in raw else raw
    if not relpath:
        return None

    candidate = Path(relpath).expanduser()
    candidates: list[Path] = []
    if candidate.is_absolute():
        candidates.append(candidate)
    else:
        trimmed = relpath[2:] if relpath.startswith("./") else relpath
        relative = Path(trimmed)
        candidates.append((source_root / relative).resolve())
        if relative.parts and relative.parts[0] == source_root.name:
            candidates.append((source_root.parent / relative).resolve())

    for path in candidates:
        if path.exists() and path.is_file():
            return path
    return None


def _codex_develop_chain(finding: ChainFinding, source_path: Path, output_dir: Path) -> dict:
    """Develop an exploit chain and write a human-readable markdown report."""
    try:
        slug_title = slug(finding.title)
        report_path = output_dir / f"{finding.fid}_{slug_title}_report.md"
        output_root = output_dir.resolve()
        resolved_report_path = report_path.resolve()
        if not resolved_report_path.is_relative_to(output_root):
            return _empty_chain("Refusing to write chain report outside output directory")
        resolved_source = _resolve_source_file(source_path, finding.file_ref)
        source_ref_for_prompt = str(resolved_source) if resolved_source is not None else finding.file_ref
        report_before = report_path.stat().st_mtime_ns if report_path.exists() else None

        prompt = f'''TASK: Write a human-readable security report for this dormant finding.

VULNERABILITY:
  Title: {finding.title}
  Class: {finding.vuln_class}
  File: {finding.file_ref}
  Resolved Source File: {source_ref_for_prompt}
  Description: {finding.description[:500]}
  Source: {finding.source[:200]}
  Sink: {finding.sink[:200]}
  Trust Boundary: {finding.trust_boundary[:200]}
  Flow: {finding.flow_path[:200]}
  Blocked Because: {finding.blocked_reason[:300]}
  What's Needed: {finding.chain_requirements[:300]}
  Impact If Chained: {finding.impact[:200]}

STEPS:
1. Read the source file at: {source_ref_for_prompt}
2. Understand the actual code and data flow
3. Determine if the vulnerability is real and exploitable
4. Design a concrete exploit chain that overcomes the blocking reason
5. Write a fully working PoC — real, runnable code

OUTPUT: Write a human-readable markdown report directly to this file:
{report_path}

Use this exact format for the report (fill in all fields):

# {finding.fid} — {finding.title}

**Severity:** HIGH / MEDIUM / LOW / UNKNOWN
**Class:** {finding.vuln_class}
**File:** `{finding.file_ref}`

## Verdict
CONFIRMED / NOT EXPLOITABLE / NEEDS MORE RESEARCH

## Why It's Dangerous
[A clear 2-3 sentence explanation of the vulnerability and why it matters]

## Exploit Scenario
[Step-by-step plain-text explanation of how an attacker would exploit this.
Be specific — name the functions, the data flow, what the attacker controls vs what the app does.
If this needs a prior exploit (e.g. XSS first), say so explicitly here.]

## PoC Code
```code
[Fully working PoC — real code that demonstrates the vulnerability.
If no real PoC can be built because the finding needs a prior exploit,
write "Requires prior [XSS / arbitrary file write / etc.] to trigger."
If the file doesn't exist or the vulnerability is theoretical, say so.]
```

## What's Still Missing
[What blocks this from being a working exploit right now.
If nothing is missing and this IS the exploit, write "Nothing missing — this IS the exploit."]

## Estimated CVSS
[CVSS 3.1 vector string, e.g. CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N — or "N/A" if unknown]

## Technical Notes
[Any additional technical context, nuances, or observations from reading the source]

---

CRITICAL:
- If the vulnerability requires a prior exploit (e.g. XSS, arbitrary JS), write the PoC section as "Requires prior [XSS / file write / etc.]" and set Verdict to "NEEDS MORE RESEARCH"
- NEVER write placeholder PoC like "<insert payload here>" — either write real working code or honestly say what missing
- Be specific: name functions, APIs, file paths, data flows — not abstract hand-waving
- Output must be written to the file path above using the write tool — do NOT output to stdout
'''.replace("    ", "", 1)

        result = subprocess.run(
            [
                "codex",
                "exec",
                "-s",
                "workspace-write",
                "--skip-git-repo-check",
                "--cd",
                str(source_path),
                "--add-dir",
                str(output_root),
                prompt,
            ],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=str(source_path),
        )

        if result.returncode != 0 and result.returncode != 2:  # 2 = write used, not error
            return _empty_chain(f"codex exec failed (exit {result.returncode}): {result.stderr.strip()[:200]}")

        # Read what codex wrote, not a report left there by an earlier run
        if report_path.exists() and report_path.stat().st_mtime_ns != report_before:
            report_text = report_path.read_text(encoding="utf-8", errors="replace")
            # Fall back to stdout if report file is empty
            if len(report_text.strip()) < 50:
                report_text = (result.stdout or "").strip()
        else:
            report_text = (result.stdout or "").strip()
        if not report_text:
            return _empty_chain(f"codex gave no report (exit {result.returncode}): {result.stderr.strip()[:200]}")

        # Save raw response too
        (output_dir / f"{finding.fid}_chain_response.txt").write_text(report_text, encoding="utf-8")

        # Parse the markdown report to extract structured fields
        try:
            return _parse_markdown_report(report_text, finding)
        except Exception as e:
            print(f"[chainer] markdown parse failed for {finding.fid}: {e}")
            try:
                return _parse_text_fallback(report_text, finding)
            except Exception as fallback_exc:
                print(f"[chainer] text fallback failed for {finding.fid}: {fallback_exc}")
                return _empty_chain("Failed to parse Codex output")

    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return _empty_chain(str(exc))
    except Exception as exc:
        print(f"[chainer] unexpected chain failure for {finding.fid}: {exc}")
        return _empty_chain(str(exc))


def _parse_markdown_report(report_text: str, finding: ChainFinding) -> dict:
    """Extract structured fields from a human-readable markdown report."""
    lc = report_text.lower()
    lines = report_text.splitlines()

    # Extract verdict and severity — scan all lines, handle header + next-line value
    verdict = "UNKNOWN"
    verdict_next = False
    severity = "UNKNOWN"
    for i, line in enumerate(lines):
        stripped = line.strip().lower()

        # Verdict: found header, next non-empty line is the value
        if stripped.startswith("## verdict") or stripped == "**verdict**":
            verdict_next = True
            continue
        if verdict_next and stripped and stripped not in ("---", ""):
            if "confirmed" in stripped:
                verdict = "CONFIRMED"
            elif "not exploitable" in stripped:
                verdict = "NOT EXPLOITABLE"
            elif "needs more research" in stripped or "needs research" in stripped:
                verdict = "NEEDS MORE RESEARCH"
            verdict_next = False

        # Severity: check for **Severity:** or **severity** patterns
        stripped_clean = stripped.lstrip("[@")  # [@ for codex list-item prefix
        if severity == "UNKNOWN":
            lower_line = stripped_clean.lower()
            if "**severity" in lower_line or "severity:**" in lower_line:
                sev_map = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "unknown": "UNKNOWN"}
                for k, v in sev_map.items():
                    if k in lower_line:
                        severity = v
                        break

    # Extract CVSS
    cvss = ""
    m = re.search(r'CVSS[:.\s]*3\.1/[\w/\s]+', report_text, re.IGNORECASE)
    if m:
        cvss = m.group(0).strip()
    m2 = re.search(r'CVSS[:.\s]*([\d.]+[/][\w/\.]+)', report_text, re.IGNORECASE)
    if m2 and not cvss:
        cvss = m2.group(1).strip()

    # Extract PoC section
    poc_code = ""
    in_poc = False
    poc_lines = []
    for line in lines:
        if "## poc code" in line.lower() or "## poc:" in line.lower():
            in_poc = True
            continue
        if in_poc:
            if line.startswith("## ") or line.startswith("# "):
                break
            poc_lines.append(line)

    # Clean PoC — remove markdown code fences
    poc_raw = "\n".join(poc_lines).strip()
    poc_code = re.sub(r'^```code\s*$', "", poc_raw, flags=re.MULTILINE)
    poc_code = re.sub(r'^```$', "", poc_code, flags=re.MULTILINE).strip()
    poc_is_placeholder = _is_placeholder_poc(poc_code)

    # Extract exploit scenario (text between headers)
    exploit_scenario = ""
    in_exploit = False
    exploit_lines = []
    for line in lines:
        if "## exploit scenario" in line.lower():
            in_exploit = True
            continue
        if in_exploit:
            if line.startswith("## ") or line.startswith("# "):
                break
            exploit_lines.append(line)
    exploit_scenario = "\n".join(exploit_lines).strip()

    # Extract what's missing
    missing_link = ""
    in_missing = False
    missing_lines = []
    for line in lines:
        if "## what's still missing" in line.lower() or "## what's missing" in line.lower():
            in_missing = True
            continue
        if in_missing:
            if line.startswith("## ") or line.startswith("# "):
                break
            missing_lines.append(line)
    missing_link = "\n".join(missing_lines).strip()

    # Determine hypothetical_prereq from content
    hypothetical_prereq = ""
    hypoth_markers = ["requires prior", "needs prior", "xss first", "javascript execution first",
                      "depends on a separate", "separate exploit", "if we get xss"]
    if any(m in lc for m in hypoth_markers) or poc_is_placeholder:
        hypothetical_prereq = missing_link or "XSS or equivalent renderer JS execution (unconfirmed)"

    # chain_viable: has PoC and no missing link dependency
    chain_viable = bool(poc_code.strip()) and not hypothetical_prereq and not poc_is_placeholder

    # Build notes from technical notes section
    notes = ""
    in_notes = False
    notes_lines = []
    for line in lines:
        if "## technical notes" in line.lower():
            in_notes = True
            continue
        if in_notes:
            if line.startswith("## ") or line.startswith("# "):
                break
            notes_lines.append(line)
    notes = "\n".join(notes_lines).strip()[:500]

    result = {
        "chain_viable": chain_viable,
        "exploit_scenario": exploit_scenario[:800] or missing_link[:400],
        "poc_code": poc_code[:2000],
        "missing_link": missing_link[:400],
        "hypothetical_prereq": hypothetical_prereq,
        "cvss_estimate": cvss,
        "severity_estimate": severity,
        "notes": notes or missing_link[:200],
        "verdict": verdict,
    }
    # Store raw report for the render functions
    if report_text.strip():
        result["_raw_report"] = report_text.strip()
    return result


def _empty_chain(reason: str) -> dict:
    """A finding that was not analysed. `error` keeps it out of the hypothetical and unchained groups."""
    return {
        "error": reason, "chain_viable": False, "exploit_scenario": "", "poc_code": "",
        "missing_link": reason, "hypothetical_prereq": "",
        "cvss_estimate": "", "severity_estimate": "UNKNOWN", "notes": "",
    }


def _is_placeholder_poc(poc_code: str) -> bool:
    normalized = re.sub(r"\s+", " ", poc_code.strip().lower())
    if not normalized:
        return False
    placeholder_markers = (
        "requires prior",
        "needs prior",
        "requires xss",
        "needs xss",
        "no poc",
        "no real poc",
        "not exploitable",
        "placeholder",
        "insert payload",
        "todo",
        "n/a",
        "cannot be built",
    )
    return any(marker in normalized for marker in placeholder_markers)


def _parse_text_fallback(text: str, finding: ChainFinding) -> dict:
    """Heuristic parse when codex doesn't return clean JSON."""
    lc = text.lower()

    # Check for hypothetical indicators
    hypothetical_prereq = ""
    if any(k in lc for k in ("requires xss", "needs xss", "prior xss", "xss first", "javascript execution first",
                               "requires prior", "needs prior", "depends on a separate", "separate exploit")):
        hypothetical_prereq = "XSS or equivalent JS execution (unconfirmed)"

    chain_viable = any(tok in lc for tok in (
        "chain viable: true", "yes, exploitable", "can be chained", "confirmed", "real exploit",
        '"chain_viable": true')) and bool(_extract_field_heuristic(text, "poc_code"))

    result = {
        "chain_viable": chain_viable,
        "exploit_scenario": _extract_field_heuristic(text, "exploit_scenario") or text[:400],
        "poc_code": _extract_field_heuristic(text, "poc_code") or "",
        "missing_link": _extract_field_heuristic(text, "missing_link") or "",
        "hypothetical_prereq": hypothetical_prereq,
        "cvss_estimate": _extract_field_heuristic(text, "cvss_estimate") or "",
        "severity_estimate": _extract_field_heuristic(text, "severity_estimate") or "UNKNOWN",
        "notes": _extract_field_heuristic(text, "notes") or text[:200],
    }
    try:
        return copy.deepcopy(result)
    except Exception as exc:
        print(f"[chainer] fallback deepcopy failed for {finding.fid}: {exc}")
        return dict(result)


def _latest_report_path(reports_dir: Path, filename: str) -> Path | None:
    candidates: list[Path] = []
    for path in reports_dir.glob(f"*/{filename}"):
        if path.is_file():
            candidates.append(path)

    legacy_prefix = filename.rsplit(".", 1)[0]
    for path in reports_dir.glob(f"{legacy_prefix}_*.md"):
        if path.is_file():
            candidates.append(path)

    if not candidates:
        return None
    return max(candidates, key=lambda item: item.stat().st_mtime)


def _extract_field_heuristic(text: str, field: str) -> str:
    """Extract field value from non-JSON text using loose pattern matching."""
    # Try JSON-style "field": "value"
    patterns = [
        rf'"{field}"[:\s]+\[([^\]]+)\]',   # array
        rf'"{field}"[:\s]+"([^"\\]*(?:\\.[^"\\]*)*)"',  # quoted string
        rf'"{field}"[:\s]+([^\n,\}}]+)',     # bare value
        rf'{field}[:\s]+"([^"]+)"',          # no quotes around field
        rf'{field}[:\s]+([^\n]+)',            # plain text
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE | re.DOTALL)
        if m:
            return m.group(1).strip().strip('"` \'"')
    return ""


# ---------------------------------------------------------------------------
# Report writers
# ---------------------------------------------------------------------------

def _is_hypothetical(chain: dict) -> bool:
    """Return True if this chain's impact is entirely contingent on a prior exploit."""
    poc = chain.get("poc_code", "").strip()
    prereq = chain.get("hypothetical_prereq", "").strip()
    verdict = chain.get("verdict", "").upper()
    severity = chain.get("severity_estimate", "UNKNOWN")

    # CONFIRMED → never hypothetical (verdict is authoritative)
    if verdict == "CONFIRMED":
        return False

    # NOT EXPLOITABLE → hypothetical (not a real vuln)
    if verdict == "NOT EXPLOITABLE":
        return True

    # NEEDS MORE RESEARCH → hypothetical (plausible but unproven)
    if verdict == "NEEDS MORE RESEARCH":
        return True

    # Check for real working exploit code (JavaScript/Electron API patterns)
    real_poc_patterns = (
        "window.", "document.", "require(", "ipcRenderer",
        "electronApi", "fs.", "child_process", "spawn(",
        "eval(", "innerHTML", "document.createElement",
    )
    if any(p in poc for p in real_poc_patterns):
        return False

    # Has prerequisite → hypothetical
    if prereq:
        return True

    # PoC says it needs prior exploit → hypothetical
    needs_prior = (
        "requires prior", "needs prior", "requires xss",
        "no standalone weaponized", "no working rce",
        "no working exploit",
    )
    if any(p in poc.lower() for p in needs_prior):
        return True

    # No real PoC code → hypothetical
    if not poc or len(poc) < 20 or poc.startswith("```"):
        return True

    return False


def _is_active_chain(chain: dict) -> bool:
    return bool(chain.get("chain_viable")) and not _is_hypothetical(chain)


def _write_reports(
    findings: list[ChainFinding],
    chains: dict,
    output_dir: Path,
    program: str,
) -> tuple[Path, Path]:
    date_folder = datetime.now(timezone.utc).strftime("%d-%m-%Y")
    date_stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    # Date-stamped subdirs
    day_dir = output_dir / date_folder
    active_dir = day_dir / "active"
    hypoth_dir = day_dir / "hypothetical"
    active_dir.mkdir(parents=True, exist_ok=True)
    hypoth_dir.mkdir(parents=True, exist_ok=True)

    active_report_path = active_dir / "index.md"
    hypoth_path = hypoth_dir / "index.md"

    # Categorize findings
    active_viable = []    # chain_viable=True, real PoC, no hypothetical prereq
    hypothetical = []      # entire impact depends on a prior exploit
    unchained = []        # real finding but no working chain
    not_analysed = []     # codex failed or was skipped: says nothing about the finding

    for f in findings:
        chain = chains.get(f.fid, {})
        if chain.get("error"):
            not_analysed.append((f, chain))
        elif _is_active_chain(chain):
            active_viable.append((f, chain))
        elif _is_hypothetical(chain):
            hypothetical.append((f, chain))
        else:
            unchained.append((f, chain))

    # ---- Per-finding active exploit files ----
    if active_viable:
        for finding, chain in active_viable:
            finding_path = active_dir / f"{finding.fid}_{slug(finding.title)}.md"
            finding_path.write_text(_render_active_finding(finding, chain), encoding="utf-8")
        print(f"[chainer]   wrote {len(active_viable)} finding(s) → {active_dir}/")

    # ---- Index for active report ----
    idx_lines = [
        f"# Exploit Chain Report — {program}",
        f"**Generated:** {date_stamp}",
        f"**Actively exploitable findings:** {len(active_viable)}",
        "",
    ]
    if active_viable:
        for finding, _ in active_viable:
            slug_title = slug(finding.title)
            idx_lines.append(f"- [{finding.fid}] {finding.title} → `{finding.fid}_{slug_title}.md`")
    else:
        idx_lines.extend([
            "No findings met the bar for active exploitability.",
            "Run with Claude for deeper analysis.",
        ])
    active_report_path.write_text("\n".join(idx_lines), encoding="utf-8")

    # ---- Per-finding hypothetical files ----
    if hypothetical:
        for finding, chain in hypothetical:
            finding_path = hypoth_dir / f"{finding.fid}_{slug(finding.title)}.md"
            finding_path.write_text(_render_hypothetical_finding(finding, chain), encoding="utf-8")
        print(f"[chainer]   wrote {len(hypothetical)} hypothetical(s) → {hypoth_dir}/")

    # ---- Index for hypothetical report ----
    hypoth_idx = [
        f"# Hypothetical Chains — {program}",
        f"**Generated:** {date_stamp}",
        "",
        "⚠️ **NOT FOR PUBLICATION** — These are idea generators for agent research.",
        "Impact is entirely contingent on a prior exploit (e.g. XSS, arbitrary file write).",
        "",
        f"**Total hypothetical chains:** {len(hypothetical)}",
        "",
    ]
    if hypothetical:
        hypoth_idx.append("## Hypothetical Chains")
        hypoth_idx.append("")
        for finding, _ in hypothetical:
            slug_title = slug(finding.title)
            hypoth_idx.append(f"- [{finding.fid}] {finding.title} → `{finding.fid}_{slug_title}.md`")
    else:
        hypoth_idx.extend(["## Hypothetical Chains", "", "None identified.", ""])

    if unchained:
        hypoth_idx.extend(["", "## Investigated — Not Chainable", "",
                           "Real vulnerabilities found but no concrete chain could be constructed.",
                           "They remain dormant in the source.", ""])
        for finding, chain in unchained:
            s_title = slug(finding.title)
            finding_path = hypoth_dir / f"{finding.fid}_{s_title}.md"
            finding_path.write_text(_render_unchained_finding(finding, chain), encoding="utf-8")
            hypoth_idx.append(f"- [{finding.fid}] {finding.title} → `{finding.fid}_{s_title}.md`")

    if not_analysed:
        hypoth_idx.extend(["", "## Not Analysed", ""])
        hypoth_idx.extend(f"- [{finding.fid}] {finding.title}: {chain['error']}" for finding, chain in not_analysed)

    hypoth_path.write_text("\n".join(hypoth_idx), encoding="utf-8")

    # ---- Summary JSON ----
    summary = {
        "program": program,
        "generated": date_stamp,
        "total_findings": len(findings),
        "active_chains": len(active_viable),
        "hypothetical_chains": len(hypothetical),
        "unchained": len(unchained),
        "not_analysed": len(not_analysed),
        "findings": [
            {
                "fid": f.fid,
                "title": f.title,
                "vuln_class": f.vuln_class,
                "is_novel": f.is_novel,
                "chain_viable": chains.get(f.fid, {}).get("chain_viable", False),
                "hypothetical": not chains.get(f.fid, {}).get("error") and _is_hypothetical(chains.get(f.fid, {})),
                "error": chains.get(f.fid, {}).get("error", ""),
                "severity": chains.get(f.fid, {}).get("severity_estimate", "UNKNOWN"),
            }
            for f in findings
        ],
    }
    (day_dir / f"chain_summary_{date_stamp}.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )

    return active_report_path, hypoth_path


def slug(title: str) -> str:
    """Convert a finding title into a safe short filename slug."""
    slug = re.sub(r"[^a-zA-Z0-9\s\-_]", "", title)
    slug = re.sub(r"[\s_]+", "_", slug)
    return slug[:60].rstrip("_")


def _render_active_finding(finding: ChainFinding, chain: dict) -> str:
    # Use the full readable report if available, otherwise build from fields
    slug_title = slug(finding.title)
    report_path = f"{finding.fid}_{slug_title}_report.md"
    raw_report = (chain.get("_raw_report") or "").strip()

    if raw_report and len(raw_report) > 100:
        # Embed the full readable report as-is
        header = (
            f"# {finding.fid} — {finding.title}\n"
            f"**File:** `{finding.file_ref}`\n"
            f"**Report:** `{report_path}`\n"
        )
        return f"{header}\n{raw_report}\n"

    # Fallback: build from extracted fields
    lines = [
        f"# {finding.fid} — {finding.title}",
        f"**Severity:** {chain.get('severity_estimate', 'UNKNOWN')}",
        f"**Class:** {finding.vuln_class}",
        f"**File:** `{finding.file_ref}`",
        "",
        "## Verdict",
        chain.get("verdict", "CONFIRMED"),
        "",
        "## Why It's Dangerous",
        finding.description[:500] or "Not provided.",
        "",
        "## Exploit Scenario",
        chain.get("exploit_scenario", "Not provided.")[:1000],
        "",
        "## Working PoC",
        "",
        f"```code\n{chain.get('poc_code', 'Not provided.')}\n```",
        "",
        "## What's Still Missing",
        chain.get("missing_link", "Nothing — this IS the exploit."),
        "",
        "## CVSS",
        f"`{chain.get('cvss_estimate', 'N/A')}`",
        "",
        "## Technical Notes",
        chain.get("notes", "None."),
        "",
        f"**Original chain requirements:** {finding.chain_requirements[:300]}",
    ]
    return "\n".join(lines)


def _render_hypothetical_finding(finding: ChainFinding, chain: dict) -> str:
    slug_title = slug(finding.title)
    report_path = f"{finding.fid}_{slug_title}_report.md"
    raw_report = (chain.get("_raw_report") or "").strip()

    if raw_report and len(raw_report) > 100:
        header = (
            f"# {finding.fid} — {finding.title}\n"
            f"**File:** `{finding.file_ref}`\n"
            f"**Report:** `{report_path}`\n"
        )
        return f"{header}\n{raw_report}\n"

    prereq = chain.get("hypothetical_prereq", "Unknown — requires investigation")
    lines = [
        f"# {finding.fid} — {finding.title}",
        f"**Prerequisite:** {prereq}",
        f"**Class:** {finding.vuln_class}",
        f"**File:** `{finding.file_ref}`",
        "",
        "## Status",
        "This finding's impact is entirely contingent on a prior exploit. "
        "It is a real vulnerability but not independently exploitable.",
        "",
        "## Verdict",
        chain.get("verdict", "NEEDS MORE RESEARCH"),
        "",
        "## Exploit Scenario",
        chain.get("exploit_scenario", "Not provided.")[:800],
        "",
        "## Why It's Blocked",
        chain.get("missing_link", "No concrete path identified.")[:400],
        "",
        f"**CVSS (if prerequisite met):** `{chain.get('cvss_estimate', 'N/A')}` "
        f"({chain.get('severity_estimate', 'UNKNOWN')})",
        "",
        "## Technical Notes",
        chain.get("notes", "None.")[:300],
    ]
    return "\n".join(lines)


def _render_unchained_finding(finding: ChainFinding, chain: dict) -> str:
    lines = [
        f"# {finding.fid} — {finding.title}",
        f"**Class:** {finding.vuln_class}",
        f"**File:** `{finding.file_ref}`",
        "",
        "## Status",
        "No concrete exploit chain could be constructed from this finding.",
        "",
        "## Blocking Reason",
        chain.get("missing_link", finding.blocked_reason)[:400],
        "",
        "## What Was Examined",
        chain.get("notes", "No usable analysis returned.")[:300],
        "",
        f"**Original blocked reason:** {finding.blocked_reason[:200]}",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Develop exploit chains from dormant and novel zero-day findings.",
        epilog=textwrap.dedent("""\
            Examples:
              bbh agents/chainer.py evernote --source ~/source/
              bbh agents/chainer.py evernote --source ~/source/ --novel-only
              bbh agents/chainer.py evernote --source ~/source/ --skip-codex
        """),
    )
    parser.add_argument("program", help="Bug bounty program name")
    parser.add_argument("--source", default="~/source/",
                        help="Path to the application source code (default: ~/source/)")
    parser.add_argument("--output-dir",
                        help="Output directory (default: canonical reports/chained storage)")
    parser.add_argument("--storage-root",
                        help="Explicit local canonical root override for default report input/output paths.")
    parser.add_argument("--findings-json",
                        help="Optional JSON array of reviewed findings to process instead of report markdown.")
    parser.add_argument("--dormant-only", action="store_true", help="Only process dormant findings")
    parser.add_argument("--novel-only", action="store_true", help="Only process novel findings")
    parser.add_argument("--skip-codex", action="store_true",
                        help="Parse findings and write report without running codex")
    parser.add_argument("--hunt-type", default="source", choices=("source", "web", "api", "apk", "exe", "mac"),
                        help="Type of target namespace. Default: source, preserving legacy zero-day web routing.")
    parser.add_argument("--family", help="Explicit storage family override, such as web_bounty or binaries.")
    parser.add_argument("--lane", help="Explicit storage lane override, such as web, api, apk, exe, or mac.")
    parser.add_argument("--target-kind", help="Target kind hint, such as web, api, apk, exe, electron-exe, or mac.")
    parser.add_argument("--intent-text", help="Natural-language routing hint from the task or wrapper.")
    return parser.parse_args(argv or sys.argv[1:])


def _default_output_dir(
    program: str,
    hunt_type: str,
    storage_root: str | None,
    *,
    family: str | None = None,
    lane: str | None = None,
    target_kind: str | None = None,
    intent_text: str | None = None,
    target_path: str | Path | None = None,
) -> Path:
    resolved_family, resolved_lane = _chainer_family_lane(
        program,
        hunt_type,
        family=family,
        lane=lane,
        target_kind=target_kind,
        intent_text=intent_text,
        target_path=target_path,
    )
    return canonical_reports_root(
        program,
        hunt_type,
        family=resolved_family,
        lane=resolved_lane,
        root_override=storage_root,
        create=True,
    ) / "chained"


def _chainer_family_lane(
    program: str,
    hunt_type: str,
    *,
    family: str | None = None,
    lane: str | None = None,
    target_kind: str | None = None,
    intent_text: str | None = None,
    target_path: str | Path | None = None,
) -> tuple[str, str]:
    route = "0day_team" if hunt_type == "source" else hunt_type
    has_explicit_identity_hint = any(value is not None for value in (family, lane, target_kind, intent_text))
    identity = resolve_target_identity(
        program=program,
        family=family,
        lane=lane,
        target_kind=target_kind,
        intent_text=intent_text,
        target_path=target_path if hunt_type != "source" or has_explicit_identity_hint else None,
        wrapper_hint=route,
        hunt_type=route,
    )
    return identity.family, identity.lane


def _default_status_report_paths(
    program: str,
    hunt_type: str,
    storage_root: str | None,
    *,
    family: str | None = None,
    lane: str | None = None,
    target_kind: str | None = None,
    intent_text: str | None = None,
    target_path: str | Path | None = None,
) -> tuple[Path | None, Path | None]:
    resolved_family, resolved_lane = _chainer_family_lane(
        program,
        hunt_type,
        family=family,
        lane=lane,
        target_kind=target_kind,
        intent_text=intent_text,
        target_path=target_path,
    )
    for source in report_index_roots_for_read(
        program,
        hunt_type,
        family=resolved_family,
        lane=resolved_lane,
        root_override=storage_root,
    ):
        dormant_path = status_report_path_for_read(source.path, "dormant", "dormant.md")
        novel_path = status_report_path_for_read(source.path, "novel", "novel_findings.md")
        if dormant_path or novel_path:
            return dormant_path, novel_path
    return None, None


def main(argv: list[str] | None = None) -> int:
    result = run_chainer(argv)
    if not result["failed"]:
        return 0
    return EXIT_FAILED if len(result["failed"]) == result["findings"] else EXIT_PARTIAL


def run_chainer(argv: list[str] | None = None) -> dict:
    """Return how many findings were read, how many chains were developed, and why any were not analysed."""
    args = _parse_args(argv)
    program = args.program
    source_path = Path(args.source).expanduser().resolve()
    output_dir = (
        Path(args.output_dir).expanduser().resolve(strict=False)
        if args.output_dir
        else _default_output_dir(
            program,
            args.hunt_type,
            args.storage_root,
            family=args.family,
            lane=args.lane,
            target_kind=args.target_kind,
            intent_text=args.intent_text,
            target_path=source_path,
        ).resolve(strict=False)
    )
    output_dir.mkdir(parents=True, exist_ok=True)

    dormant_path, novel_path = _default_status_report_paths(
        program,
        args.hunt_type,
        args.storage_root,
        family=args.family,
        lane=args.lane,
        target_kind=args.target_kind,
        intent_text=args.intent_text,
        target_path=source_path,
    )

    print(f"[chainer] Program: {program}")
    print(f"[chainer] Source: {source_path}")
    print(f"[chainer] Output: {output_dir}")
    print(f"[chainer] Reports: dormant={dormant_path}, novel={novel_path}")

    findings: list[ChainFinding] = []
    nothing = {"findings": 0, "developed": 0, "failed": {}}
    if args.findings_json:
        findings = _load_json_findings(Path(args.findings_json).expanduser().resolve())
        print(f"[chainer] Loaded {len(findings)} finding(s) from JSON filter input")
    else:
        family, lane = _chainer_family_lane(
            program,
            args.hunt_type,
            family=args.family,
            lane=args.lane,
            target_kind=args.target_kind,
            intent_text=args.intent_text,
            target_path=source_path,
        )
        findings = _load_ledger_findings(
            program,
            family=family,
            lane=lane,
            storage_root=args.storage_root,
            dormant=not args.novel_only,
            novel=not args.dormant_only,
        )
        print(f"[chainer] Loaded {len(findings)} dormant/novel finding(s) from the {family}/{lane} ledger")
    if not findings and not args.findings_json:
        if not args.novel_only and dormant_path:
            d = _load_dormant_findings(dormant_path)
            findings.extend(d)
            print(f"[chainer] Loaded {len(d)} real dormant findings")
        if not args.dormant_only and novel_path:
            n = _load_novel_findings(novel_path)
            findings.extend(n)
            print(f"[chainer] Loaded {len(n)} real novel findings")

    if not findings:
        print("[chainer] No real findings found.")
        return nothing

    real_findings: list[ChainFinding] = []
    for finding in findings:
        if not _is_real_finding(finding):
            print(f"[chainer] SKIPPED, a placeholder or without a file or description: {finding.fid} {finding.title}")
            continue
        real_findings.append(finding)
    findings = real_findings

    if not findings:
        print("[chainer] No real findings found.")
        return nothing

    print(f"[chainer] Total real findings to chain: {len(findings)}")

    if args.skip_codex:
        print("[chainer] --skip-codex set — parsing only.")
        chains = {f.fid: _empty_chain("codex was skipped (--skip-codex)") for f in findings}
    else:
        chains: dict[str, dict] = {}
        for i, finding in enumerate(findings, start=1):
            print(f"[chainer] [{i}/{len(findings)}] {finding.fid} — {finding.title[:55]}")
            result = _codex_develop_chain(finding, source_path, output_dir)
            try:
                chains[finding.fid] = result
            except Exception as exc:
                print(f"[chainer] failed to store chain result for {finding.fid}: {exc}")
                chains[finding.fid] = _empty_chain(f"failed to store chain result: {exc}")
            if result.get("error"):
                print(f"[chainer]   NOT ANALYSED: {result['error']}")
                continue
            hypo = " [HYPOTHETICAL]" if _is_hypothetical(result) else ""
            verdict = result.get("verdict", "?")
            print(f"[chainer]   {verdict}{ hypo}  severity={result.get('severity_estimate','?')}  "
                  f"chain_viable={result.get('chain_viable')}")

    active_path, hypoth_path = _write_reports(findings, chains, output_dir, program)
    print(f"[chainer] Active report:  {active_path}")
    print(f"[chainer] Hypothetical:  {hypoth_path}")
    failed = {} if args.skip_codex else {fid: chain["error"] for fid, chain in chains.items() if chain.get("error")}
    if failed:
        print(f"[chainer] INCOMPLETE: {len(failed)} of {len(findings)} finding(s) were not analysed: "
              + "; ".join(f"{fid}: {reason}" for fid, reason in failed.items()), file=sys.stderr, flush=True)
    return {
        "findings": len(findings),
        "developed": sum(_is_active_chain(chain) for chain in chains.values()),
        "failed": failed,
    }


if __name__ == "__main__":
    raise SystemExit(main())
