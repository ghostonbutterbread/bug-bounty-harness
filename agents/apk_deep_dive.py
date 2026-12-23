#!/usr/bin/env python3
"""Rank an Android APK's surfaces from its surface_registry.json, then have one AI agent read the top ones in depth and chain what it finds.

Needs a surface registry first: `bbh agents/apk_prefingerprint.py <program> <apk>`.

Pass 1 — Surface Scout:     Rank all surfaces by exploit potential
Pass 2 — Deep Strike:       Codex-powered deep dive on top-ranked surfaces
Pass 3 — Chain Forge:       Build exploit chains connecting Pass 2 findings

PTE tracking: each Codex call is instrumented with token estimation and SPAN logging.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from typing import Any, Optional

# ── path bootstrap ──────────────────────────────────────────────────────────
_AGENT_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _AGENT_DIR.parent
for _p in (_PROJECT_ROOT,):
    if _p.as_posix() not in (x.as_posix() for x in map(Path, sys.path)):
        sys.path.insert(0, _p.as_posix())

# ── ledger + MGP imports (lazy so we don't break if not available) ──────────
try:
    from agents.ledger import create_team_ledger, update_team_finding
    from agents.snapshot_identity import get_snapshot_identity
    from agents.apk_surface_registry import ApkSurfaceRegistry
except ImportError:
    create_team_ledger = None
    update_team_finding = None
    get_snapshot_identity = None
    ApkSurfaceRegistry = None

# MGP / BountyMemory is optional and requires an explicit source root.
MGP_ROOT = Path(os.environ["MGP_ROOT"]).expanduser() if os.environ.get("MGP_ROOT") else None
if MGP_ROOT is not None:
    _sys_path_strs = [p.as_posix() for p in map(Path, sys.path)]
    if MGP_ROOT.as_posix() not in _sys_path_strs:
        sys.path.insert(0, MGP_ROOT.as_posix())

try:
    from mgp.bounty_integration import BountyMemory
except ImportError:
    BountyMemory = None

# ── logging + PTE ─────────────────────────────────────────────────────────────
def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def _estimate_tokens(text: str | bytes | None) -> int:
    if text is None:
        return 0
    size = len(text) if isinstance(text, bytes) else len(str(text).encode("utf-8", errors="replace"))
    return max(0, math.ceil(size / 4))

def _compute_pte(prompt_tokens: int, completion_tokens: int, tool_output_tokens: int = 0) -> int:
    return prompt_tokens + completion_tokens + tool_output_tokens

def _log(msg: str, emoji: str = "🤖") -> None:
    print(f"{emoji} [{_now_iso()}] {msg}", flush=True)

def _safe_log_span(
    logger: Any,
    span_type: str,
    level: str,
    message: str,
    **fields: Any,
) -> None:
    span = {"ts": _now_iso(), "type": span_type, "level": level, "message": message, **fields}
    print(f"  SPAN {json.dumps(span)}", flush=True)
    if logger is not None:
        try:
            logger.log_span(span_type=span_type, level=level, message=message, **fields)
        except Exception:
            pass

EXIT_FAILED = 1
EXIT_PARTIAL = 3


# ── Codex runner with PTE tracking ────────────────────────────────────────────
def _call_codex(
    prompt: str,
    workdir: Path,
    model: str | None = None,
    timeout: int = 480,
    logger: Any = None,
    label: str = "codex",
) -> tuple[str, int, str]:
    """Run Codex CLI with PTE tracking; returns (stdout, exit code, stderr)."""
    # `exec` so a timeout stops codex itself, not just the shell that started it.
    cmd = ["bash", "-lc", 'exec codex "$@"', "codex", "exec", "-s", "danger-full-access",
           "--skip-git-repo-check", "-C", str(workdir)]
    if model:
        cmd += ["-m", model]
    cmd.append("-")
    model = model or "codex default"

    prompt_tokens = _estimate_tokens(prompt)
    start = time.time()
    result = subprocess.run(cmd, input=prompt, capture_output=True, text=True, timeout=timeout, cwd=str(workdir))

    response = result.stdout or result.stderr or ""
    duration_ms = int((time.time() - start) * 1000)
    completion_tokens = _estimate_tokens(response)
    output_bytes = len(response.encode("utf-8", errors="replace"))
    tool_output_tokens = max(0, math.ceil(output_bytes / 4))
    pte = _compute_pte(prompt_tokens, completion_tokens, tool_output_tokens)

    _safe_log_span(
        logger,
        span_type="model",
        level="STEP",
        message=f"[{label}] {model} call",
        model_name=model,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        tool_output_tokens=tool_output_tokens,
        pte_lite=pte,
        latency_ms=duration_ms,
        output_bytes=output_bytes,
        success=result.returncode == 0,
    )
    return result.stdout or "", result.returncode, result.stderr or ""


def _read_answer(stdout: str, key: str) -> list[dict[str, Any]] | None:
    """Return the list under ``key`` in the model's JSON, or None when it isn't there.

    An answer without the list is not an empty one: nothing was reported either way.
    """
    match = re.search(r"\{[\s\S]*\}", stdout)
    try:
        parsed = json.loads(match.group()) if match else None
    except json.JSONDecodeError:
        return None
    items = parsed.get(key) if isinstance(parsed, dict) else None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        return None
    return items


# ── helpers ─────────────────────────────────────────────────────────────────
def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")

def _ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path

# ── Pass 1: Surface Scout ────────────────────────────────────────────────────
def _pass1_surface_scout(
    extracted_root: Path,
    registry_path: Path,
    logger: Any = None,
) -> dict[str, Any]:
    """Rank surfaces from the registry by exploit potential."""
    _safe_log_span(logger, "phase", "START", "Pass 1: Surface Scout", target=str(registry_path))
    t0 = time.time()

    registry = ApkSurfaceRegistry.load(registry_path)
    payload = registry.payload

    surfaces: list[dict[str, Any]] = []
    all_components: list[dict[str, Any]] = list(payload.get("components", []))
    content_providers: list[dict[str, Any]] = list(payload.get("content_providers", []))
    webview_classes: list[dict[str, Any]] = list(payload.get("webview_classes", []))

    def _norm(comp: dict[str, Any], surf_type: str) -> dict[str, Any]:
        name = comp.get("class_name", comp.get("name", ""))
        metadata = comp.get("metadata", {}) or {}
        guards = (metadata.get("permission"), metadata.get("read_permission"), metadata.get("write_permission"))
        return {
            "type": surf_type,
            "name": name,
            "exported": comp.get("exported", False),
            "permissions": [item for item in dict.fromkeys(guards) if item],
            "intent_actions": metadata.get("intent_actions", []) or [],
            "file": comp.get("file_path", comp.get("file", "")),
            "score": 0,
            "reasons": [],
            "metadata": metadata,
        }

    dangerous = {
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_CONTACTS", "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO", "android.permission.SEND_SMS",
    }

    # The registry lists each exported provider twice; the provider entry also
    # holds its read and write permissions, so that one is ranked.
    provider_names = {item.get("class_name") for item in content_providers}
    components = [
        comp for comp in all_components
        if not (comp.get("component_type") == "provider" and comp.get("class_name") in provider_names)
    ]
    for comp in [*components, *content_providers]:
        surf = _norm(comp, comp.get("component_type", "component"))
        if surf["exported"] and not surf["permissions"]:
            surf["score"] += 3
            surf["reasons"].append("exported with no permission")
        for perm in surf["permissions"]:
            if perm in dangerous:
                surf["score"] += 2
                surf["reasons"].append(f"dangerous permission: {perm}")
        for action in surf["intent_actions"]:
            if any(x in action.lower() for x in ["view", "send", "pick", "process"]):
                surf["score"] += 1
                surf["reasons"].append(f"interesting action: {action}")
        if "webview" in surf["name"].lower():
            surf["score"] += 2
            surf["reasons"].append("WebView surface")
        if surf["type"] == "provider":
            surf["score"] += 2
            surf["reasons"].append("content provider")
        if surf["score"] > 0:
            surfaces.append(surf)

    for webview in webview_classes:
        surf = _norm(webview, "webview")
        surf["score"] += 2
        surf["reasons"].append("WebView class")
        surfaces.append(surf)

    surfaces.sort(key=lambda x: x["score"], reverse=True)

    elapsed = int((time.time() - t0) * 1000)
    _safe_log_span(
        logger, "phase", "RESULT",
        f"Surface Scout: {len(surfaces)} surfaces ranked, top score={surfaces[0]['score'] if surfaces else 0}",
        surface_count=len(surfaces),
        top_score=surfaces[0]["score"] if surfaces else 0,
        latency_ms=elapsed,
    )

    return {
        "all_surfaces": surfaces,
        "source": str(extracted_root),
        "registry_stats": payload.get("stats") or {},
        "registry_incomplete": payload.get("incomplete") or [],
        # In the registry, but this script doesn't rank them.
        "not_ranked": {key: len(payload.get(key) or []) for key in ("smali_hints", "url_schemes", "native_libs")},
    }


def _surface_key(surface: dict[str, Any], version: str) -> str:
    """Shared-memory key; the version keeps a new release from counting as already tested."""
    return f"surface:{version or 'unversioned'}:{surface['type']}:{_slugify(surface['name'])}"


def _drop_already_tested(
    surfaces: list[dict[str, Any]], mem: Any, program: str, version: str
) -> tuple[list[dict[str, Any]], list[str]]:
    """Leave out surfaces shared memory lists as tested, before the top ones are picked."""
    remaining, tested = [], []
    for surface in surfaces:
        try:
            known = mem.is_tested(program, _surface_key(surface, version))
        except Exception as exc:
            print(f"[deep-dive] shared memory could not be read, so nothing is skipped: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            return surfaces, []
        if known:
            tested.append(surface["name"])
        else:
            remaining.append(surface)
    return remaining, tested


# ── Pass 2: Deep Strike ──────────────────────────────────────────────────────
def _pass2_deep_strike(
    top_surfaces: list[dict[str, Any]],
    extracted_root: Path,
    program: str,
    logger: Any = None,
    mem: Any = None,
    version: str = "",
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Deep-dive on each surface with Codex.

    Returns the findings, and why each surface without a usable answer failed.
    """
    _safe_log_span(logger, "phase", "START", f"Pass 2: Deep Strike on {len(top_surfaces)} surfaces")
    t0 = time.time()

    findings: list[dict[str, Any]] = []
    failed: dict[str, str] = {}

    def _fail(name: str, reason: str) -> None:
        failed[name] = reason
        _safe_log_span(logger, "phase", "WARN", f"{name}: {reason}", surface=name)
        print(f"[deep-dive] {name}: {reason}, so it is not marked as tested", file=sys.stderr)

    for i, surface in enumerate(top_surfaces):
        surf_type = surface["type"]
        surf_name = surface["name"]
        file_path = surface.get("file", "")

        if file_path and not (extracted_root / file_path).exists():
            _fail(surf_name, f"{file_path} is not in {extracted_root}")
            continue

        prompt = f"""You are a senior Android security researcher doing DEEP ANALYSIS on a single app surface.

## TARGET
- Program: {program}
- Surface type: {surf_type}
- Component: {surf_name}
- File: {file_path}
- Exported: {surface['exported']}
- Permissions: {', '.join(surface['permissions']) or 'none'}
- Why interesting: {', '.join(surface.get('reasons', [])) or 'score-ranked high-value surface'}

## APK SOURCE: {extracted_root}

## YOUR TASK
Deep code analysis. Go beyond surface-level hints.

1. Read the relevant smali/java files for this component
2. Trace the full call chain: entrypoint → attacker-controlled input → security gate → sink
3. Identify what's broken: missing checks, weak gates, unsafe defaults
4. Look for: missing permission checks, unsafe reflection, unsecured IPC, deep-link injection, WebView JS execution, native lib loading from untrusted paths, SQL injection, SSRF, IDOR
5. For each vuln found, document:
   - Exact file + line (smali offset or method name)
   - Attacker's control point
   - Missing/flawed security gate
   - Concrete impact in 2 sentences
   - PoC steps (pseudocode is fine)

## OUTPUT
Respond ONLY with JSON:
{{
  "surface_analysis": {{"component": "{surf_name}", "surface_type": "{surf_type}", "summary": "..."}},
  "findings": [
    {{
      "type": "missing_permission_check|unsafe_reflection|ssrf|xss|idor|auth_bypass|webview_rce|native_injection|provider_sql|other",
      "title": "short title",
      "severity": "HIGH|MEDIUM|LOW",
      "file": "path/to/file.smali",
      "description": "what's wrong",
      "attacker_control": "where attacker controls data",
      "gate": "missing or flawed gate",
      "impact": "concrete impact",
      "poc_steps": ["step1", "step2"]
    }}
  ]
}}

If no vulns: {{"surface_analysis": {{...}}, "findings": []}}"""

        label = f"deep_strike[{i+1}/{len(top_surfaces)}]"
        try:
            stdout, rc, stderr = _call_codex(prompt, extracted_root, timeout=600, logger=logger, label=label)
        except subprocess.TimeoutExpired:
            _fail(surf_name, "no answer after 600s")
            continue

        if rc != 0:
            detail = stderr.strip().splitlines()[-1][:200] if stderr.strip() else "no message"
            _fail(surf_name, f"codex exited {rc}: {detail}")
            continue

        surf_findings = _read_answer(stdout, "findings")
        if surf_findings is None:
            _fail(surf_name, "the answer had no readable findings list")
            continue
        for f in surf_findings:
            f["agent"] = f"deep_dive.{surf_type}"
            f["surface"] = surf_name
            f["source"] = "codex_deep_strike"
            f["review_tier"] = "deep_dive"
        findings.extend(surf_findings)
        _safe_log_span(logger, "phase", "STEP", f"[{label}] {len(surf_findings)} findings", surface=surf_name, finding_count=len(surf_findings))

        # Record in MGP that this surface was tested (regardless of findings count)
        if mem is not None:
            try:
                result_str = f"findings={len(surf_findings)}" if surf_findings else "no_findings"
                mem.claim_tested(program, _surface_key(surface, version), result=result_str)
            except Exception as exc:
                print(f"[deep-dive] {surf_name} was tested but not recorded: {type(exc).__name__}: {exc}", file=sys.stderr)

    elapsed = int((time.time() - t0) * 1000)
    _safe_log_span(logger, "phase", "RESULT", f"Deep Strike: {len(findings)} raw findings", finding_count=len(findings), latency_ms=elapsed)
    return findings, failed


# ── Pass 3: Chain Forge ─────────────────────────────────────────────────────
def _pass3_chain_forge(
    findings: list[dict[str, Any]],
    extracted_root: Path,
    program: str,
    output_dir: Path,
    logger: Any = None,
) -> tuple[list[dict[str, Any]], str]:
    """Chain Pass 2 findings into multi-step exploit scenarios.

    Returns the chains and, when the model gave no usable answer, why.
    """
    _safe_log_span(logger, "phase", "START", "Pass 3: Chain Forge")

    if not findings:
        _safe_log_span(logger, "phase", "SKIP", "No findings to chain")
        return [], ""

    real = [f for f in findings if f.get("type") not in ("parse_error", "info")]
    if len(real) < 2:
        _safe_log_span(logger, "phase", "SKIP", f"Only {len(real)} findings — need 2+ to chain")
        return [], ""

    brief = "\n".join(
        f"- [{f.get('severity','?')}] {f.get('title','?')} ({f.get('type','?')}) on {f.get('surface','?')} — {str(f.get('impact') or '?')[:80]}"
        for f in real
    )

    prompt = f"""You are an exploit developer. Given findings from an Android app audit, chain them into multi-step attacks.

## PROGRAM: {program}
## APK SOURCE: {extracted_root}

## FINDINGS
{brief}

## YOUR TASK
Find pairs/groups that combine into worse attacks than either alone.

Patterns to look for:
- Info leak → Auth bypass via leaked tokens
- Exported surface + no perms → WebView RCE via injected content
- SSRF → Internal service access
- Broadcast spoofing → State manipulation
- File-provider + WebView → Arbitrary file read
- Custom URL scheme → Deeplink injection → Activity hijack
- Native lib loading → ROP via downloaded .so

For each valid chain:
- Describe the attack narrative step by step
- Explain why chaining is worse than each finding alone
- Note gaps: what's unknown/missing for full exploit
- Give pseudocode for the full chain

## OUTPUT
Respond ONLY with JSON:
{{
  "chains": [
    {{
      "id": "chain_1",
      "title": "Descriptive chain name",
      "findings_used": ["title1", "title2"],
      "severity": "HIGH|MEDIUM|LOW",
      "steps": [
        {{"step": 1, "action": "what attacker does", "finding": "enabling finding"}}
      ],
      "narrative": "attack story",
      "cumulative_impact": "why this is worse chained",
      "gaps": ["gap1", "gap2"],
      "poc_sketch": "pseudocode"
    }}
  ]
}}

If no valid chains: {{"chains": []}}"""

    chains: list[dict[str, Any]] | None = None
    problem = ""
    try:
        stdout, rc, stderr = _call_codex(prompt, extracted_root, model="gpt-4.1", timeout=300, logger=logger, label="chain_forge")
        if rc != 0:
            problem = f"codex exited {rc}: {stderr.strip()[-200:] or 'no message'}"
        elif (chains := _read_answer(stdout, "chains")) is None:
            problem = "the answer had no readable chains list"
    except subprocess.TimeoutExpired:
        problem = "no answer after 300s"
    if problem:
        _safe_log_span(logger, "phase", "WARN", f"Chain Forge did not run: {problem}")
        return [], problem

    if chains:
        chains_file = output_dir / f"chains_{_now_iso().replace(':', '-')}.json"
        chains_file.write_text(json.dumps(chains, indent=2), encoding="utf-8")
        _safe_log_span(logger, "phase", "RESULT", f"Chain Forge: {len(chains)} chains saved", chain_count=len(chains), path=str(chains_file))
    else:
        _safe_log_span(logger, "phase", "RESULT", "Chain Forge: no valid chains found")

    return chains, ""


def _persist_pass2_findings(
    findings: list[dict[str, Any]],
    *,
    ledger: Any,
    registry: Any,
    program: str,
    logger: Any = None,
    unsaved: list[str] | None = None,
) -> int:
    """Reserve new pass-2 findings, then persist through the harness adapter.

    Returns how many were new; titles that could not be saved go into ``unsaved``.
    """
    deduplicated_count = 0
    for f in findings:
        if ledger is not None:
            try:
                is_duplicate, existing_fid, finding_with_fid = ledger.check(f)
                if is_duplicate:
                    _safe_log_span(
                        logger,
                        "phase",
                        "STEP",
                        f" Deduped: {f.get('title', f.get('type', 'unknown'))}",
                    )
                else:
                    fid = str(existing_fid or finding_with_fid.get("fid") or "").strip()
                    if not fid:
                        raise ValueError("ledger.check did not reserve a fid")
                    finding_with_fid = dict(finding_with_fid)
                    finding_with_fid["fid"] = fid
                    if update_team_finding is None:
                        raise RuntimeError("harness ledger adapter is unavailable")
                    update_team_finding(
                        program,
                        finding_with_fid,
                        snapshot_id=getattr(ledger, "snapshot_id", None) or None,
                        version_label=getattr(ledger, "version_label", None) or None,
                        run_id=getattr(ledger, "run_id", None),
                        agent="deep-dive",
                        family=getattr(ledger, "family", None),
                        lane=getattr(ledger, "lane", None),
                        root_override=getattr(ledger, "root_override", None),
                        write_report=False,
                        refresh=False,
                        update_current=False,
                        update_sighting=False,
                    )
                    deduplicated_count += 1
            except Exception as exc:
                if unsaved is not None:
                    unsaved.append(str(f.get("title") or f.get("type") or "untitled"))
                _safe_log_span(
                    logger,
                    "phase",
                    "WARN",
                    f"Ledger update failed: {exc}",
                    finding=f.get("title", "unknown"),
                )
        elif unsaved is not None:
            unsaved.append(str(f.get("title") or f.get("type") or "untitled"))
        if registry is not None:
            registry.record_progressive_finding(f, requested_by="deep_dive")
    return deduplicated_count


# ── Main ─────────────────────────────────────────────────────────────────────
def _resolve_source(apk: Path, registry: Any) -> Path:
    """Return the decoded folder to read: ``apk`` itself, or the one the registry holds for that APK file."""
    if not apk.exists():
        raise ValueError(f"{apk} does not exist")
    source = apk.resolve()
    if apk.is_file():
        mapped_apk = str(registry.payload.get("apk_path") or "")
        if source != Path(mapped_apk).resolve():
            raise ValueError(f"the registry was built from {mapped_apk or 'an unnamed APK'}, not {apk}")
        source = registry.extracted_root
    if not any(source.glob("smali*/")):
        raise ValueError(f"{source} has no decoded code to read; decode the APK with apk_prefingerprint.py first")
    return source


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Have one AI agent read the highest-ranked surfaces of a decoded Android APK in depth.",
        epilog="Exit codes: 0 every selected surface was analysed, 3 part of the run failed, 1 nothing was analysed. "
               "Build the registry first: bbh agents/apk_prefingerprint.py <program> <apk>",
    )
    parser.add_argument("program", help="Bug bounty program name")
    parser.add_argument("--apk", required=True, help="The APK, or its decoded folder, that the registry was built from")
    parser.add_argument("--registry", required=True, help="surface_registry.json written by apk_prefingerprint.py")
    parser.add_argument("--output-dir", help="Output directory")
    parser.add_argument("--max-surfaces", type=int, default=5, help="Surfaces for Pass 2 (default: 5)")
    parser.add_argument("--force", action="store_true", help="Re-run even if complete")
    args = parser.parse_args(argv)

    program = args.program
    # APK/extraction and registry are caller-selected external inputs. Do not
    # guess a host-local source or a cross-program registry.
    registry_path = Path(args.registry).expanduser()
    if ApkSurfaceRegistry is None:
        print("[deep-dive] ERROR: nothing was analysed: the harness modules could not be imported", file=sys.stderr)
        return EXIT_FAILED
    try:
        # Progressive findings are recorded in this registry too.
        registry = ApkSurfaceRegistry.load(registry_path)
        extracted_root = _resolve_source(Path(args.apk).expanduser(), registry)
    except (OSError, ValueError) as exc:
        print(f"[deep-dive] ERROR: nothing was analysed: {exc}", file=sys.stderr)
        return EXIT_FAILED
    version = str(registry.payload.get("version_name") or "")

    if args.output_dir:
        output_dir = Path(args.output_dir)
    else:
        # One folder per app and version, so a second APK on the same day isn't "already complete".
        app = _slugify(f"{registry.payload.get('package_name') or ''} {version} {extracted_root.name}")
        run_id = datetime.now(timezone.utc).strftime("%d-%m-%Y")
        output_dir = Path.home() / "Shared" / "bounty_recon" / program / "ghost" / "deep_dive" / run_id / app
    if not args.force and (output_dir / "COMPLETE").exists():
        _log(f"Already complete: {output_dir}. Use --force to re-run.", "⏭️")
        return 0
    findings_path = _ensure_dir(output_dir / "findings")
    # A forced run that fails must not leave the older run marked as complete.
    (output_dir / "COMPLETE").unlink(missing_ok=True)

    # Init logger
    logger = None
    try:
        from subagent_logger import SubagentLogger
        logger = SubagentLogger("deep_dive", program)
        logger.start(target=program, mode="deep_dive")
    except Exception:
        pass

    # Init ledger — matches apk_team dedup so findings merge across both tools
    ledger = None
    if create_team_ledger and get_snapshot_identity:
        try:
            snapshot_identity = get_snapshot_identity(extracted_root)
            version_label = str(snapshot_identity.get("version_label") or registry_path.parent.name or "")
            ledger = create_team_ledger(
                program,
                target_root=extracted_root,
                version_label=version_label,
                snapshot_identity=snapshot_identity,
                agent="deep-dive",
                lane="apk",
                family="binaries",
            )
        except Exception as exc:
            _log(f"Ledger init failed (will run without dedup): {exc}", "⚠️")

    # Init MGP — shared memory across all agents; best-effort (never blocks scan)
    mem = None
    if BountyMemory:
        try:
            mem = BountyMemory(
                agent_id=f"apk_deep_dive.{program}",
                program=program,
            )
            _log(f"🌐 MGP initialized: agent_id=apk_deep_dive.{program}", "🌐")
        except Exception as exc:
            _log(f"MGP init failed (will run without shared memory): {exc}", "⚠️")
            mem = None

    _log(f"🎯 Deep Dive: {program} | Source: {extracted_root} | Registry: {registry_path}", "🚀")

    # ── Pass 1 ──
    p1_start = time.time()
    p1_result = _pass1_surface_scout(extracted_root, registry_path, logger)
    surfaces, already_tested = p1_result["all_surfaces"], []
    if mem is not None:
        surfaces, already_tested = _drop_already_tested(surfaces, mem, program, version)
    top_surfaces = surfaces[:args.max_surfaces]
    p1_time = time.time() - p1_start

    p1_file = output_dir / "pass1_surface_scout.json"
    p1_file.write_text(json.dumps(
        {**p1_result, "already_tested": already_tested, "selected": [item["name"] for item in top_surfaces]}, indent=2,
    ), encoding="utf-8")

    def _finish(success: bool) -> None:
        if logger is not None:
            try:
                logger.finish(success=success)
            except Exception:
                pass

    if not top_surfaces:
        print(f"[deep-dive] ERROR: nothing was analysed: {len(p1_result['all_surfaces'])} surface(s) ranked, "
              f"{len(already_tested)} already tested, --max-surfaces {args.max_surfaces}", file=sys.stderr)
        _finish(False)
        return EXIT_FAILED

    # ── Pass 2 ──
    p2_start = time.time()
    findings, failed = _pass2_deep_strike(top_surfaces, extracted_root, program, logger, mem=mem, version=version)
    p2_time = time.time() - p2_start

    # Written before the ledger and pass 3, which can still fail. A run where
    # nothing answered leaves an earlier run's findings alone.
    if len(failed) < len(top_surfaces):
        (output_dir / "pass2_deep_strike.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
        with (findings_path / "findings.jsonl").open("w", encoding="utf-8") as f:
            for finding in findings:
                f.write(json.dumps(finding, ensure_ascii=False) + "\n")

    # Feed findings through the shared ledger (deduplicates with apk_team findings)
    unsaved: list[str] = []
    deduplicated_count = _persist_pass2_findings(
        findings,
        ledger=ledger,
        registry=registry,
        program=program,
        logger=logger,
        unsaved=unsaved,
    )

    # ── Pass 3 ──
    p3_start = time.time()
    chains, chain_problem = _pass3_chain_forge(findings, extracted_root, program, output_dir, logger)
    p3_time = time.time() - p3_start

    # ── Summary ──
    analysed = len(top_surfaces) - len(failed)
    incomplete = list(p1_result["registry_incomplete"])
    incomplete += [f"surface not analysed: {name} ({reason})" for name, reason in failed.items()]
    if unsaved:
        incomplete.append(f"{len(unsaved)} finding(s) not saved to the ledger; they are in {findings_path / 'findings.jsonl'}")
    if chain_problem:
        incomplete.append(f"the chain pass failed: {chain_problem}")
    not_ranked = ", ".join(f"{count} {name}" for name, count in p1_result["not_ranked"].items() if count)

    _log("", "=")
    _log(f"DEEP DIVE {'INCOMPLETE' if incomplete else 'COMPLETE'} — {program}", "🏁")
    _log(f"  Pass 1 (Surface Scout): {p1_time:.1f}s — {len(p1_result['all_surfaces'])} surfaces ranked, "
         f"{len(already_tested)} already tested, {len(surfaces) - len(top_surfaces)} left out by --max-surfaces", "📊")
    if not_ranked:
        _log(f"  Not ranked or read by this script: {not_ranked}", "📊")
    _log(f"  Pass 2 (Deep Strike):   {p2_time:.1f}s — {analysed} of {len(top_surfaces)} surfaces analysed, "
         f"{len(findings)} raw findings, {deduplicated_count} new to ledger", "💣")
    _log(f"  Pass 3 (Chain Forge):   {p3_time:.1f}s — {len(chains)} chains", "⛓️")
    _log(f"  Output: {output_dir}", "📤")
    _log("", "=")
    for reason in incomplete:
        print(f"[deep-dive] INCOMPLETE: {reason}", file=sys.stderr)

    if not incomplete:
        (output_dir / "COMPLETE").write_text(
            f"Completed at {_now_iso()}\n"
            f"Surfaces analysed: {analysed} of {len(p1_result['all_surfaces'])} ranked\n"
            f"Raw findings: {len(findings)}\n"
            f"New to ledger: {deduplicated_count}\n"
            f"Chains: {len(chains)}\n",
            encoding="utf-8"
        )

    _safe_log_span(logger, "tool", "RESULT" if incomplete else "COMPLETE", f"deep_dive {program}",
                   tool_name="apk_deep_dive", tool_category="apk", target=program,
                   params={"max_surfaces": args.max_surfaces},
                   result={"raw_findings": len(findings), "new_to_ledger": deduplicated_count,
                           "chains": len(chains), "output": str(output_dir), "incomplete": incomplete},
                   success=not incomplete)
    _finish(not incomplete)
    if not analysed:
        return EXIT_FAILED
    return EXIT_PARTIAL if incomplete else 0


if __name__ == "__main__":
    raise SystemExit(main())
