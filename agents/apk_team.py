"""Run a team of AI agents over an Android APK (or its apktool folder): deep links, WebViews, exported components, providers, native code and manifest, then review what they report."""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import math
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

_AGENT_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _AGENT_DIR.parent
if _PROJECT_ROOT.as_posix() not in (p.as_posix() for p in map(Path, sys.path)):
    sys.path.insert(0, _PROJECT_ROOT.as_posix())

# MGP / BountyMemory is optional and requires an explicit source root.
_MGP_ROOT = Path(os.environ["MGP_ROOT"]).expanduser() if os.environ.get("MGP_ROOT") else None
if _MGP_ROOT is not None and _MGP_ROOT.as_posix() not in (p.as_posix() for p in map(Path, sys.path)):
    sys.path.insert(0, _MGP_ROOT.as_posix())
try:
    from mgp.bounty_integration import BountyMemory
except ImportError:
    BountyMemory = None

from agents.base_team import AgentSession, AgentSpec as TeamAgentSpec
from agents.base_team import BaseTeam
from agents.base_team import display_file_reference, ensure_directory, extract_findings_from_log, is_placeholder_finding, load_findings, pretty_print_findings, reset_findings_store, run_agent_session, stage2_ghost_review, summarize_findings, write_chainable_findings_input
from agents.apk_prefingerprint import EXIT_FAILED, EXIT_PARTIAL, ApkExtractionError, build_surface_registry
from agents.apk_profiles import ApkHuntProfile, BUILTIN_PROFILES, PROFILE_BY_KEY
from agents.apk_surface_registry import ApkSurfaceRegistry
from agents.brainstorm_adapters import brainstorm_intent_to_apk_profile
from agents.chain_matrix import build_chain_graph, get_chainable_findings
from agents.decompiler import decompile_smali_targets
from agents.dynamic_agent_builder import DynamicAgentBuilder
from agents.hunter_memory_adapter import (
    HunterMemoryRef,
    _ensure_core_importable,
    build_hunter_memory_ref,
    harvest_hunter_memory_from_log,
)
from agents.ledger import create_team_ledger_from_storage, update_team_finding
from agents.base_team.promotion import promote_reviewed_findings
from agents.base_team.review import finding_dedupe_key
from agents.base_team.storage import resolve_team_storage
from agents.snapshot_identity import get_snapshot_identity
from agents.verbosity import clamp_verbosity


from bounty_core.reports import DAILY_REPORT_DATE_FORMAT, daily_report_paths  # noqa: E402
from bounty_core.brainstorm_spec import (  # noqa: E402
    append_coverage,
    hypothesis_to_agent_intents,
    parse_brainstorm_spec,
)

try:
    from subagent_logger import SubagentLogger, compute_pte_lite
except ImportError:  # pragma: no cover
    SubagentLogger = None

    def compute_pte_lite(**kwargs: Any) -> int:
        return (
            int(kwargs.get("prompt_tokens") or 0)
            + int(kwargs.get("completion_tokens") or 0)
            + int(kwargs.get("tool_output_tokens") or 0)
        )


FINDINGS_FILENAME = "findings.jsonl"
DEFAULT_MAX_AGENTS = 8
MAX_PARALLEL_AGENTS = 10
# Stands in for an exit code when the agent exited 0 but gave neither a finding nor `{}`.
EXIT_NO_ANSWER = -2
_APK_TEAM_LOGGER = None

APK_STATIC_PROFILE_DEFS: list[dict[str, Any]] = [
    {
        "key": "dom-xss",
        "surface": "webview",
        "description": "Hunt for attacker-controlled data reaching WebView HTML or JavaScript execution sinks.",
        "patterns": ["addJavascriptInterface", "evaluateJavascript", "loadUrl", "loadDataWithBaseURL"],
    },
    {
        "key": "exec-sink-reachability",
        "surface": "android-exec",
        "description": "Find attacker influence over command execution, dynamic loading, or privileged helper invocation.",
        "patterns": ["Runtime.getRuntime().exec", "ProcessBuilder", "DexClassLoader", "System.loadLibrary"],
    },
    {
        "key": "ipc-trust-boundary",
        "surface": "android-ipc",
        "description": "Trace Intents, Binder, PendingIntent, and exported component trust boundaries.",
        "patterns": ["onReceive", "onStartCommand", "Binder", "PendingIntent", "Intent.get*Extra"],
    },
    {
        "key": "native-module-abuse",
        "surface": "jni",
        "description": "Look for dangerous JNI/native library entry points reachable from app-controlled data.",
        "patterns": ["System.loadLibrary", "JNI_OnLoad", "native ", "registerNatives"],
    },
    {
        "key": "memory-unsafe-parser",
        "surface": "parser",
        "description": "Prioritize file, image, media, and archive parsing paths that cross into native code.",
        "patterns": ["BitmapFactory", "MediaExtractor", "ZipInputStream", "Parcel", "ByteBuffer"],
    },
    {
        "key": "path-traversal",
        "surface": "filesystem",
        "description": "Search for unsafe path joins, file-provider exposure, and external storage abuse.",
        "patterns": ["openFile", "File(", "getExternalFilesDir", "Uri.getPath", "../"],
    },
    {
        "key": "prototype-pollution",
        "surface": "javascript-bridge",
        "description": "Check embedded JavaScript bundles and hybrid bridges for object merge abuse.",
        "patterns": ["Object.assign", "__proto__", "merge", "JSON.parse", "WebMessagePort"],
    },
    {
        "key": "unsafe-deserialization",
        "surface": "serialization",
        "description": "Inspect Parcel, Bundle, Serializable, and custom object loading boundaries.",
        "patterns": ["readSerializable", "ObjectInputStream", "Parcel.read", "Bundle.getParcelable"],
    },
    {
        "key": "ssrf",
        "surface": "network-client",
        "description": "Look for attacker-controlled URLs reaching internal network or local resource fetchers.",
        "patterns": ["OkHttp", "HttpURLConnection", "WebView.loadUrl", "content://", "file://"],
    },
]


class APKTeam(BaseTeam):
    """Class-based APK team built on the shared BaseTeam framework."""

    asks_for_empty_result = True

    def get_static_profiles(self) -> list[TeamAgentSpec]:
        snapshot_id = self._snapshot_id() or "unspecified"
        created_at = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
        return [
            TeamAgentSpec(
                key=item["key"],
                vuln_class=item["key"],
                surface=item["surface"],
                prompt_template=self._static_prompt(item),
                focus_globs=["**/*.xml", "**/*.smali", "**/*.kt", "**/*.java", "**/*.js"],
                code_patterns=list(item["patterns"]),
                program=self.program,
                created_at=created_at,
                snapshot_id=snapshot_id,
            )
            for item in APK_STATIC_PROFILE_DEFS
        ]

    def generate_dynamic_from_surfaces(
        self,
        surfaces: Sequence[dict[str, Any]],
        *,
        snapshot_id: str,
    ) -> list[TeamAgentSpec]:
        created_at = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
        specs: list[TeamAgentSpec] = []
        for surface in surfaces:
            surface_type = str(surface.get("surface_type") or "apk-surface").strip() or "apk-surface"
            vuln_class = str(surface.get("vuln_class") or "apk-flow").strip() or "apk-flow"
            key = str(surface.get("key") or f"{self.program}-{surface_type}-{vuln_class}").strip()
            patterns = [str(item).strip() for item in (surface.get("patterns") or []) if str(item).strip()]
            focus_globs = [
                str(item).strip()
                for item in (surface.get("focus_files_glob") or [])
                if str(item).strip()
            ]
            specs.append(
                TeamAgentSpec(
                    key=key,
                    vuln_class=vuln_class,
                    surface=surface_type,
                    prompt_template=self._dynamic_prompt(
                        key=key,
                        surface_type=surface_type,
                        vuln_class=vuln_class,
                        description=str(surface.get("description") or "").strip(),
                        patterns=patterns,
                        upstream_prompt=str(surface.get("agent_prompt_template") or "").rstrip(),
                    ),
                    focus_globs=focus_globs,
                    code_patterns=patterns,
                    program=self.program,
                    created_at=created_at,
                    snapshot_id=snapshot_id,
                )
            )
        return specs

    def _static_prompt(self, profile: dict[str, Any]) -> str:
        pattern_lines = "\n".join(f"- {item}" for item in profile["patterns"]) or "- None"
        return (
            f"You are an APK static-analysis hunter focused on '{profile['key']}'.\n\n"
            "Program: {program}\n"
            "Extracted APK root: {target_path}\n"
            "Shared brain index: {shared_brain_index}\n"
            "Append-only findings file: {findings_path}\n"
            "Ledger path: {ledger_path}\n"
            "Snapshot id: {snapshot_id}\n\n"
            f"Mission: {profile['description']}\n\n"
            "Prioritized file globs:\n"
            "{focus_globs}\n\n"
            "Relevant code patterns:\n"
            f"{pattern_lines}\n\n"
            "Rules:\n"
            "- Review the extracted APK statically only.\n"
            "- Start from exported components, manifest routes, WebViews, native boundaries, and privileged sinks.\n"
            "- If a finding does not fit the current class but appears meaningful, mark category=novel.\n"
            "- If there is no real issue, print exactly {{}}.\n"
            "- When you find an issue, append a single-line JSON object to {findings_path} and print the same JSON line to stdout.\n"
            "- Use keys: agent, category, class_name, type, file, line, description, severity, context, source, trust_boundary, flow_path, sink, exploitability.\n"
        )

    def _dynamic_prompt(
        self,
        *,
        key: str,
        surface_type: str,
        vuln_class: str,
        description: str,
        patterns: Sequence[str],
        upstream_prompt: str,
    ) -> str:
        pattern_lines = "\n".join(f"- {_escape_format(item)}" for item in patterns) or "- None"
        description = _escape_format(description)
        upstream_section = _escape_format(upstream_prompt.strip())
        if upstream_section:
            upstream_section = f"\n\nExisting brainstorm context:\n{upstream_section}\n"
        return (
            f"You are an APK dynamic hunter for the detected '{surface_type}' surface.\n\n"
            "Program: {program}\n"
            "Extracted APK root: {target_path}\n"
            "Shared brain index: {shared_brain_index}\n"
            "Append-only findings file: {findings_path}\n"
            "Ledger path: {ledger_path}\n"
            "Snapshot id: {snapshot_id}\n\n"
            f"Dynamic agent key: {key}\n"
            f"Primary vulnerability class: {vuln_class}\n"
            f"Surface summary: {description or surface_type}\n\n"
            "Prioritized file globs:\n"
            "{focus_globs}\n\n"
            "Relevant code patterns:\n"
            f"{pattern_lines}"
            f"{upstream_section}\n"
            "Rules:\n"
            "- Stay focused on the detected APK surface rather than mapping the whole app.\n"
            "- Prioritize attacker-controlled Intents, URIs, providers, WebViews, parsers, native bridges, and exported components.\n"
            "- If there is no real issue, print exactly {{}}.\n"
            "- When you find an issue, append a single-line JSON object to {findings_path} and print the same JSON line to stdout.\n"
            "- Use keys: agent, category, class_name, type, file, line, description, severity, context, source, trust_boundary, flow_path, sink, exploitability.\n"
        )


def _escape_format(value: Any) -> str:
    """Keep braces from the app's own code from being read as template fields."""
    return str(value).replace("{", "{{").replace("}", "}}")


def _estimate_tokens(text: str | bytes | None) -> int:
    if text is None:
        return 0
    if isinstance(text, bytes):
        size = len(text)
    else:
        size = len(str(text).encode("utf-8", errors="replace"))
    return max(0, math.ceil(size / 4))


def _safe_log_span(**fields: Any) -> None:
    if _APK_TEAM_LOGGER is None:
        return
    try:
        _APK_TEAM_LOGGER.log_span(**fields)
    except Exception:
        pass


def _sanitize_program_name(program: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(program or "").strip()) or "default_program"


def _select_profiles(selected_profile: str | None, extra_profiles: Sequence[ApkHuntProfile]) -> list[ApkHuntProfile]:
    all_profiles = list(BUILTIN_PROFILES) + list(extra_profiles)
    if not selected_profile:
        return all_profiles
    normalized = str(selected_profile or "").strip().lower()
    for profile in all_profiles:
        if profile.key.lower() == normalized:
            return [profile]
    known = ", ".join(sorted(profile.key for profile in all_profiles))
    raise ValueError(f"unknown APK profile {selected_profile!r}. Expected one of: {known}")


def _infer_surface_types_from_dynamic_spec(spec: Any) -> tuple[str, ...]:
    blob = " ".join(
        str(item)
        for item in (
            getattr(spec, "key", ""),
            getattr(spec, "name", ""),
            getattr(spec, "description", ""),
            getattr(spec, "surface_type", ""),
            " ".join(getattr(spec, "patterns", []) or []),
        )
    ).lower()
    matches: list[str] = []
    if any(token in blob for token in ("deep", "scheme", "uri", "browsable", "intent-filter")):
        matches.extend(["url-scheme", "exported-activity"])
    if any(token in blob for token in ("webview", "javascriptinterface", "javascript", "evaluatejavascript")):
        matches.append("webview")
    if any(token in blob for token in ("receiver", "broadcast")):
        matches.extend(["exported-receiver", "ordered-broadcast"])
    if any(token in blob for token in ("provider", "contentprovider", "sqlite", "openfile")):
        matches.extend(["content-provider", "exported-provider"])
    if any(token in blob for token in ("native", "jni", "loadlibrary")):
        matches.extend(["native-library", "jni-load"])
    if any(token in blob for token in ("service", "activity", "pendingintent", "ipc", "intent")):
        matches.extend(["exported-activity", "exported-service", "pending-intent"])
    if any(token in blob for token in ("dexclassloader", "classloader", "loadclass", "dynamic")):
        matches.append("dynamic-loader")
    if any(token in blob for token in ("runtime.exec", "processbuilder", "command", "exec")):
        matches.append("command-exec")
    if not matches:
        matches.append("permission")
    return tuple(dict.fromkeys(matches))


def _profile_from_agent_spec(spec: Any) -> ApkHuntProfile:
    surface_types = _infer_surface_types_from_dynamic_spec(spec)
    surface_text = ", ".join(surface_types)
    prompt_addendum = str(
        getattr(spec, "agent_prompt_template", None)
        or getattr(spec, "prompt_template", "")
        or ""
    ).rstrip()
    return ApkHuntProfile(
        key=str(getattr(spec, "key", "")).strip(),
        title=str(getattr(spec, "name", "")).strip() or str(getattr(spec, "key", "")).replace("-", " ").title(),
        description=str(getattr(spec, "description", "")).strip(),
        surface_types=surface_types,
        entry_questions=(
            f"Which APK entry points expose the surface(s): {surface_text}?",
            "Which smali files from the provided targeted set make this flow reachable?",
        ),
        cross_questions=(
            "Where does attacker-controlled data cross from Android IPC, URI, network, or file input into privileged code?",
            "Which validation or permission checks fail or can be bypassed in the targeted APK slice?",
        ),
        sink_categories=tuple(str(item).strip() for item in (getattr(spec, "patterns", []) or []) if str(item).strip())[:8]
        or ("APK-specific sink reachability",),
        reasoning=(
            f"Use the brainstorm dynamic spec for APK surfaces {surface_text}. Stay anchored to the surface registry and targeted files first."
        ),
        prompt_addendum=prompt_addendum,
        tags=tuple(surface_types),
        brainstorm_metadata=dict(getattr(spec, "brainstorm_metadata", {}) or {}),
    )


def _launcher_script() -> str:
    return r'''
set +e
log_path="${APK_TEAM_AGENTS_DIR}/agent_${APK_TEAM_AGENT_NAME}_$$.log"

{
  printf 'agent=%s\n' "$APK_TEAM_AGENT_NAME"
  printf 'pid=%s\n' "$$"
  printf 'cli=%s\n' "$APK_TEAM_AGENT_CLI"
  printf 'workspace=%s\n' "$APK_TEAM_AGENT_WORKDIR"
  printf 'target=%s\n' "$APK_TEAM_TARGET_PATH"
} >> "$log_path"

if [ "$APK_TEAM_AGENT_CLI" = "codex" ]; then
  {
    cat "$APK_TEAM_PROMPT_FILE"
    printf '\n\nAgent working directory: %s\nAgent log file: %s\n' "$APK_TEAM_AGENT_WORKDIR" "$log_path"
  } | codex exec -s danger-full-access --skip-git-repo-check - >> "$log_path" 2>&1
  status=$?
else
  printf 'unsupported_cli=%s\n' "$APK_TEAM_AGENT_CLI" >> "$log_path"
  status=127
fi

printf 'exit_code=%s\n' "$status" >> "$log_path"
exit "$status"
'''.strip()


def _build_prompt_base(
    profile: ApkHuntProfile,
    *,
    program: str,
    extracted_root: Path,
    findings_path: Path,
    registry_path: Path,
    registry_context: dict[str, Any],
    profile_context: str,
    targeted_files: Sequence[str],
    pseudo_java: dict[str, str],
    hunter_memory_prompt: str = "",
    surface_file_count: int = 0,
) -> str:
    entry_lines = "\n".join(f"- {item}" for item in profile.entry_questions)
    cross_lines = "\n".join(f"- {item}" for item in profile.cross_questions)
    sink_lines = "\n".join(f"- {item}" for item in profile.sink_categories)
    target_file_lines = "\n".join(f"- {item}" for item in targeted_files[:40]) or "- None"
    if surface_file_count > len(targeted_files[:40]):
        target_file_lines += (
            f"\n(showing {len(targeted_files[:40])} of {surface_file_count} files with these surfaces; "
            "the rest are in the surface registry JSON)"
        )
    pseudo_sections = []
    for path, text in list(pseudo_java.items())[:4]:
        pseudo_sections.append(f"### {path}\n{text}")
    pseudo_block = "\n\n".join(pseudo_sections) or "None."
    registry_json = json.dumps(registry_context, indent=2, sort_keys=True)
    return f"""You are a specialized APK static-analysis agent focused on "{profile.key}" ({profile.title}).

Program: {program}
Extracted APK root: {extracted_root}
Surface registry JSON: {registry_path}
Append-only findings file: {findings_path}

Prior APK context:
{profile_context}

Core rule:
- Do NOT build a whole-app mental model or index the full smali tree.
- Start from the provided surface registry and targeted files.
- Expand only when the flow demands nearby classes in the same package, receiver chain, provider implementation, or deep-link route.

Profile description:
{profile.description}

ENTRY questions:
{entry_lines}

CROSS questions:
{cross_lines}

Dangerous sinks:
{sink_lines}

Reasoning:
{profile.reasoning}

Profile-specific instructions:
{profile.prompt_addendum or "None."}

{hunter_memory_prompt.strip()}

Targeted files to inspect first:
{target_file_lines}

Surface registry excerpt:
{registry_json}

Targeted pseudo-Java summaries:
{pseudo_block}

Output rules:
- Static review only. Do not run the APK, emulators, tests, or build steps.
- Every finding must identify source, trust boundary, flow path, sink, and exploitability.
- If a pattern looks real but incomplete, still report it as dormant-quality evidence rather than inventing a PoC.
- Prefer zero findings over weak findings. Empty output is good when the evidence is not there.
- If you do not find a real issue, output exactly: {{}}
- Do NOT copy literal placeholder text from this prompt. Any finding that uses generic filler values will be rejected.

Finding contract:
- Emit a single-line JSON object only for real evidence-backed findings.
- A CLASS finding must use:
  - agent = {profile.key}
  - category = class
  - class_name = {profile.key}
- A NOVEL finding must use:
  - agent = {profile.key}
  - category = novel
  - class_name = novel
- Required fields for any finding:
  - type: specific vulnerability label, not a generic placeholder
  - file: real relative smali path you actually inspected
  - line: real line number from that file
  - description: concrete reason this path is dangerous
  - severity: one of LOW, MEDIUM, HIGH, CRITICAL
  - context: concrete smali reasoning tied to this APK
  - source: real attacker-controlled input or trust entrypoint
  - trust_boundary: actual boundary crossed or missing guard
  - flow_path: concrete data flow, or the exact missing hop if incomplete
  - sink: real dangerous sink category or concrete sink
  - exploitability: concrete triggerability reasoning
- Never use values like "short vulnerability label", "relative/path.smali", "123", "LOW|MEDIUM|HIGH|CRITICAL", "identified source", "what boundary is crossed", "how the data moves", or other schema filler.
- Also print each finding JSON object on one line to stdout so the orchestrator can salvage findings from the agent log.
- Never emit placeholder findings, fake lines, or template text.
"""


def _spawn_apk_agent(
    profile: ApkHuntProfile,
    *,
    program: str,
    extracted_root: Path,
    findings_path: Path,
    agents_root: Path,
    registry_path: Path,
    registry_context: dict[str, Any],
    profile_context: str,
    targeted_files: Sequence[str],
    pseudo_java: dict[str, str],
    fresh: bool,
    hunter_memory_enabled: bool = False,
    hunter_memory_root: str | Path | None = None,
) -> AgentSession:
    workspace = agents_root / f"{profile.key}_{int(time.time() * 1000)}"
    ensure_directory(workspace)

    hunter_memory_ref: HunterMemoryRef | None = None
    hunter_memory_prompt = ""
    if hunter_memory_enabled:
        hunter_memory_ref = build_hunter_memory_ref(
            program=program,
            agent_key=profile.key,
            vulnerability=profile.key,
            surface="-".join(profile.surface_types) if profile.surface_types else profile.key,
            goal=f"Run {profile.key} APK static-analysis learning loop against {extracted_root}",
            target=extracted_root,
            provider="codex",
            root=hunter_memory_root,
        )
        hunter_memory_prompt = hunter_memory_ref.prompt

    env = os.environ.copy()
    env["APK_TEAM_AGENT_NAME"] = profile.key
    env["APK_TEAM_AGENT_CLI"] = "codex"
    prompt_base = _build_prompt_base(
        profile,
        program=program,
        extracted_root=extracted_root,
        findings_path=findings_path,
        registry_path=registry_path,
        registry_context=registry_context,
        profile_context=profile_context,
        targeted_files=targeted_files,
        pseudo_java=pseudo_java,
        hunter_memory_prompt=hunter_memory_prompt,
        surface_file_count=int(registry_context.get("surface_file_count") or 0),
    )
    # Linux refuses any single argument or environment value over 128 KB, and a
    # real app's surface map goes past that, so the prompt travels as a file.
    prompt_file = workspace / "prompt.md"
    prompt_file.write_text(prompt_base, encoding="utf-8")
    env["APK_TEAM_PROMPT_FILE"] = str(prompt_file)
    env["APK_TEAM_TARGET_PATH"] = str(extracted_root)
    env["APK_TEAM_AGENT_WORKDIR"] = str(workspace)
    env["APK_TEAM_AGENTS_DIR"] = str(agents_root)
    spawn_start = time.time()

    try:
        process = subprocess.Popen(
            ["bash", "-lc", _launcher_script()],
            cwd=str(extracted_root),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except OSError as exc:
        fallback_log = agents_root / f"agent_{profile.key}_spawn_error.log"
        fallback_log.write_text(f"spawn failed: {exc}\n", encoding="utf-8")
        _safe_log_span(
            span_type="tool",
            phase="spawn",
            level="ERROR",
            message=f"spawn failed for {profile.key}",
            tool_name="codex_exec_spawn",
            tool_category="subprocess",
            target=str(extracted_root),
            prompt_tokens=_estimate_tokens(prompt_base),
            completion_tokens=0,
            context_tokens_before=_estimate_tokens(prompt_base),
            context_tokens_after=_estimate_tokens(prompt_base),
            tool_output_tokens=0,
            pte_lite=compute_pte_lite(
                prompt_tokens=_estimate_tokens(prompt_base),
                completion_tokens=0,
                tool_output_tokens=0,
                context_tokens_after=_estimate_tokens(prompt_base),
            ),
            latency_ms=int((time.time() - spawn_start) * 1000),
            input_bytes=len(prompt_base.encode("utf-8", errors="replace")),
            output_bytes=0,
            success=False,
            error=str(exc),
        )
        session = AgentSession(profile=profile, workspace=workspace, log_path=fallback_log, process=None, skip_ledger=fresh)
        setattr(session, "hunter_memory_ref", hunter_memory_ref)
        return session

    log_path = agents_root / f"agent_{profile.key}_{process.pid}.log"
    _safe_log_span(
        span_type="tool",
        phase="spawn",
        level="STEP",
        message=f"spawned {profile.key}",
        tool_name="codex_exec_spawn",
        tool_category="subprocess",
        target=str(extracted_root),
        prompt_tokens=_estimate_tokens(prompt_base),
        completion_tokens=0,
        context_tokens_before=_estimate_tokens(prompt_base),
        context_tokens_after=_estimate_tokens(prompt_base),
        tool_output_tokens=0,
        pte_lite=compute_pte_lite(
            prompt_tokens=_estimate_tokens(prompt_base),
            completion_tokens=0,
            tool_output_tokens=0,
            context_tokens_after=_estimate_tokens(prompt_base),
        ),
        latency_ms=int((time.time() - spawn_start) * 1000),
        input_bytes=len(prompt_base.encode("utf-8", errors="replace")),
        output_bytes=0,
        success=True,
    )
    session = AgentSession(profile=profile, workspace=workspace, log_path=log_path, process=process, skip_ledger=fresh)
    setattr(session, "hunter_memory_ref", hunter_memory_ref)
    return session


def _targeted_files_for_profile(registry: ApkSurfaceRegistry, profile: ApkHuntProfile) -> list[str]:
    direct_files = registry.file_paths_for_surfaces(profile.surface_types, limit=24)
    if len(direct_files) >= 12:
        return direct_files
    expanded = registry.expand_for_surface_types(profile.key, profile.surface_types, limit=60)
    return list(dict.fromkeys([*direct_files, *expanded]))


def _decompile_context(extracted_root: Path, targeted_files: Sequence[str]) -> dict[str, str]:
    candidate_paths = [extracted_root / item for item in targeted_files[:6]]
    if not candidate_paths:
        return {}
    return decompile_smali_targets(candidate_paths, base_root=extracted_root, max_files=4, max_methods=10)


def _prepare_profile_bundle(
    registry: ApkSurfaceRegistry,
    profile: ApkHuntProfile,
) -> tuple[dict[str, Any], list[str], dict[str, str]]:
    targeted_files = _targeted_files_for_profile(registry, profile)
    registry_context = registry.prompt_context(profile.surface_types, max_entries=20, max_files=40, max_expansions=5)
    registry_context["surface_file_count"] = len(registry.file_paths_for_surfaces(profile.surface_types))
    pseudo_java = _decompile_context(registry.extracted_root, targeted_files)
    return registry_context, targeted_files, pseudo_java




def _brainstorm_event_base(profile: ApkHuntProfile) -> dict[str, Any] | None:
    metadata = dict(getattr(profile, "brainstorm_metadata", {}) or {})
    hypothesis_id = str(metadata.get("hypothesis_id") or "").strip()
    agent_key = str(metadata.get("brainstorm_agent_key") or profile.key).strip()
    if not hypothesis_id or not agent_key:
        return None
    return {
        "hypothesis_id": hypothesis_id,
        "hypothesis_title": metadata.get("hypothesis_title"),
        "agent_key": agent_key,
        "source_spec_path": metadata.get("source_spec_path") or metadata.get("brainstorm_spec"),
        "expected_chain": metadata.get("expected_chain"),
        "brainstorm_spec": metadata.get("brainstorm_spec"),
    }


def _append_brainstorm_coverage(
    coverage_path: Path | None,
    profile: ApkHuntProfile,
    event: str,
    **fields: Any,
) -> None:
    if coverage_path is None:
        return
    base = _brainstorm_event_base(profile)
    if base is None:
        return
    try:
        append_coverage(coverage_path, {"event": event, **base, **fields})
    except Exception as exc:
        print(f"[apk_team][brainstorm] coverage warning for {profile.key}: {exc}", flush=True)


def _append_brainstorm_hypothesis_loaded(
    coverage_path: Path,
    *,
    hypothesis: Any,
    spec_path: Path,
) -> None:
    try:
        append_coverage(
            coverage_path,
            {
                "event": "hypothesis_loaded",
                "hypothesis_id": hypothesis.id,
                "hypothesis_title": hypothesis.title,
                "status": hypothesis.status,
                "source_spec_path": str(spec_path),
                "brainstorm_spec": str(spec_path),
            },
        )
    except Exception as exc:
        print(f"[apk_team][brainstorm] coverage warning for {hypothesis.id}: {exc}", flush=True)


def _agent_log_has_empty_result(log_path: Path) -> bool:
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(re.search(r"(?m)^\s*\{\s*\}\s*$", text))


def _append_brainstorm_completion(
    session: AgentSession,
    *,
    exit_code: int,
    initial_salvaged: Sequence[dict[str, Any]],
    final_salvaged: Sequence[dict[str, Any]],
) -> None:
    coverage_path = getattr(session, "coverage_path", None)
    if coverage_path is None or not getattr(session.profile, "brainstorm_metadata", None):
        return
    if exit_code == -9:
        _append_brainstorm_coverage(coverage_path, session.profile, "agent_timeout")
        return
    if exit_code != 0:
        _append_brainstorm_coverage(
            coverage_path,
            session.profile,
            "agent_crashed",
            exit_code=exit_code,
        )
        return
    if final_salvaged:
        _append_brainstorm_coverage(
            coverage_path,
            session.profile,
            "agent_completed_with_raw_findings",
            raw_finding_signatures=[_review_match_key(item) for item in final_salvaged],
        )
        return
    if initial_salvaged:
        _append_brainstorm_coverage(coverage_path, session.profile, "agent_duplicate_only")
        return
    if _agent_log_has_empty_result(session.log_path):
        _append_brainstorm_coverage(coverage_path, session.profile, "agent_completed_no_finding")
        return
    _append_brainstorm_coverage(coverage_path, session.profile, "agent_invalid_output")


def _brainstorm_profile_key(profile: ApkHuntProfile) -> tuple[str, str] | None:
    metadata = dict(getattr(profile, "brainstorm_metadata", {}) or {})
    hypothesis_id = str(metadata.get("hypothesis_id") or "").strip()
    agent_key = str(metadata.get("brainstorm_agent_key") or profile.key).strip()
    if not hypothesis_id or not agent_key:
        return None
    return hypothesis_id, agent_key


def _finding_brainstorm_profile(
    finding: dict[str, Any],
    profiles_by_key: dict[tuple[str, str], ApkHuntProfile],
) -> ApkHuntProfile | None:
    hypothesis_id = str(finding.get("hypothesis_id") or "").strip()
    agent_key = str(finding.get("brainstorm_agent_key") or finding.get("agent") or "").strip()
    if not hypothesis_id or not agent_key:
        return None
    return profiles_by_key.get((hypothesis_id, agent_key))


def _review_match_key(finding: dict[str, Any]) -> tuple[str, ...]:
    fid = str(finding.get("fid") or "").strip()
    if fid:
        return ("fid", fid)
    return (
        "shape",
        str(finding.get("hypothesis_id") or "").strip(),
        str(finding.get("brainstorm_agent_key") or finding.get("agent") or "").strip(),
        str(finding.get("type") or "").strip(),
        str(finding.get("file") or "").strip(),
        str(finding.get("line") or "").strip(),
        str(finding.get("source") or "").strip(),
        str(finding.get("sink") or "").strip(),
    )


def _append_brainstorm_review_coverage(
    coverage_path: Path | None,
    *,
    raw_findings: Sequence[dict[str, Any]],
    reviewed_findings: Sequence[dict[str, Any]],
    profiles: Sequence[ApkHuntProfile],
) -> None:
    if coverage_path is None:
        return
    profiles_by_key = {
        key: profile
        for profile in profiles
        if (key := _brainstorm_profile_key(profile)) is not None
    }
    if not profiles_by_key:
        return
    reviewed_by_key = {_review_match_key(item): item for item in reviewed_findings}
    for raw in raw_findings:
        profile = _finding_brainstorm_profile(raw, profiles_by_key)
        if profile is None:
            continue
        reviewed = reviewed_by_key.get(_review_match_key(raw))
        if reviewed is None:
            _append_brainstorm_coverage(coverage_path, profile, "review_rejected")
            continue
        fid = str(reviewed.get("fid") or raw.get("fid") or "").strip()
        if fid:
            _append_brainstorm_coverage(coverage_path, profile, "review_promoted", linked_fids=[fid])


def _reject_brainstorm_profile_collisions(
    brainstorm_profiles: Sequence[ApkHuntProfile],
    existing_profiles: Sequence[ApkHuntProfile],
) -> None:
    existing_keys = {profile.key.casefold(): profile.key for profile in existing_profiles}
    seen: dict[str, str] = {}
    for profile in brainstorm_profiles:
        normalized_key = profile.key.casefold()
        if normalized_key in seen:
            raise ValueError(
                "duplicate brainstorm APK profile key "
                f"{profile.key!r} conflicts with {seen[normalized_key]!r}"
            )
        seen[normalized_key] = profile.key
        if normalized_key in existing_keys:
            raise ValueError(
                "brainstorm APK profile key "
                f"{profile.key!r} conflicts with existing profile {existing_keys[normalized_key]!r}"
            )


def _load_brainstorm_profiles(
    *,
    spec_path: str | Path,
    program_slug: str,
    version: str,
    selected_hypothesis: str | None = None,
) -> tuple[list[ApkHuntProfile], list[Any], Path]:
    spec = parse_brainstorm_spec(spec_path)
    selected_id = str(selected_hypothesis or "").strip()
    selected_hypotheses = []
    for hypothesis in spec.hypotheses:
        if hypothesis.status == "retired":
            continue
        if selected_id and hypothesis.id != selected_id:
            continue
        selected_hypotheses.append(hypothesis)
    if selected_id and not selected_hypotheses:
        raise ValueError(f"brainstorm hypothesis {selected_id!r} was not found or is retired")

    profiles: list[ApkHuntProfile] = []
    for hypothesis in selected_hypotheses:
        for intent in hypothesis_to_agent_intents(spec, hypothesis):
            profiles.append(
                brainstorm_intent_to_apk_profile(
                    intent,
                    program=program_slug,
                    version=version,
                )
            )
    return profiles, selected_hypotheses, spec.path



def _findings_file_offset(findings_path: Path) -> int:
    try:
        return findings_path.stat().st_size
    except OSError:
        return 0


def _load_new_profile_findings(
    findings_path: Path,
    *,
    offset: int,
    profile: ApkHuntProfile,
) -> list[dict[str, Any]]:
    if not findings_path.exists():
        return []
    loaded: list[dict[str, Any]] = []
    try:
        with findings_path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(offset)
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(item, dict) or is_placeholder_finding(item):
                    continue
                agent_key = str(item.get("brainstorm_agent_key") or item.get("agent") or "").strip()
                if agent_key == profile.key:
                    loaded.append(item)
    except OSError:
        return []
    return loaded

def _reserve_missing_fids(
    findings: Sequence[dict[str, Any]],
    ledger: Any,
    *,
    fresh: bool,
) -> tuple[list[dict[str, Any]], int]:
    """Give every raw finding a ledger id before review; one without an id can't be saved after it.

    Agents append a finding to the findings file and print it as well, so the
    same one often arrives twice: with the id reserved from the log, and bare.
    Returns the findings to review and how many copies or known duplicates were
    left out. ``fresh`` reviews findings an earlier run already recorded.
    """
    kept: list[dict[str, Any]] = []
    fid_by_key: dict[tuple[str, ...], str] = {}
    seen: set[str] = set()
    for finding in findings:
        if fid := str(finding.get("fid") or "").strip():
            fid_by_key.setdefault(finding_dedupe_key(finding), fid)
    skipped = 0
    # Copies that already hold an id go first, so the bare copy is the one dropped.
    for finding in sorted(findings, key=lambda item: not str(item.get("fid") or "").strip()):
        fid = str(finding.get("fid") or "").strip() or fid_by_key.get(finding_dedupe_key(finding), "")
        queued = dict(finding)
        known_before = False
        if not fid:
            try:
                known_before, reserved_fid, reserved = ledger.check(finding)
            except Exception as exc:
                print(f"[ledger] no id for {finding.get('type')}, so it will be reviewed but not saved: {exc}",
                      file=sys.stderr, flush=True)
                kept.append(queued)
                continue
            fid = str(reserved_fid or "").strip()
            if not known_before:
                queued.update({key: value for key, value in reserved.items() if value not in (None, "")})
            if fid:
                fid_by_key[finding_dedupe_key(finding)] = fid
        if fid and fid in seen:
            skipped += 1
            continue
        if known_before and not fresh:
            print(f"[ledger] SKIPPED duplicate {fid}: {finding.get('type')}", flush=True)
            skipped += 1
            continue
        if fid:
            queued["fid"] = fid
            seen.add(fid)
        kept.append(queued)
    return kept, skipped


def _run_single_profile(
    profile: ApkHuntProfile,
    *,
    program: str,
    extracted_root: Path,
    findings_path: Path,
    agents_root: Path,
    ledger: Any,
    fresh: bool,
    prepared_bundle: tuple[dict[str, Any], list[str], dict[str, str]],
    registry: ApkSurfaceRegistry,
    coverage_path: Path | None = None,
    hunter_memory_enabled: bool = False,
    hunter_memory_root: str | Path | None = None,
) -> tuple[ApkHuntProfile, int]:
    registry_context, targeted_files, pseudo_java = prepared_bundle
    session = _spawn_apk_agent(
        profile,
        program=program,
        extracted_root=extracted_root,
        findings_path=findings_path,
        agents_root=agents_root,
        registry_path=registry.registry_path,
        registry_context=registry_context,
        profile_context=ledger.get_class_context(profile.key),
        targeted_files=targeted_files,
        pseudo_java=pseudo_java,
        fresh=fresh,
        hunter_memory_enabled=hunter_memory_enabled,
        hunter_memory_root=hunter_memory_root,
    )
    setattr(session, "coverage_path", coverage_path)
    if session.process is not None:
        _append_brainstorm_coverage(coverage_path, profile, "agent_spawned")
    findings_offset = _findings_file_offset(findings_path)
    exit_code = run_agent_session(
        session,
        findings_path,
        ledger,
        extract_findings_from_log=lambda log_path, default_agent: extract_findings_from_log(
            log_path,
            default_agent=default_agent,
        ),
        maybe_log_span=_safe_log_span,
    )
    harvest_result = harvest_hunter_memory_from_log(
        session.log_path,
        getattr(session, "hunter_memory_ref", None),
    )
    if harvest_result.get("enabled"):
        _safe_log_span(
            span_type="tool",
            level="RESULT",
            message=f"Hunter memory harvested: {profile.key}",
            tool_name="hunter_memory_adapter",
            tool_category="storage",
            success=not bool(harvest_result.get("errors")),
            output_bytes=int(harvest_result.get("attempts") or 0),
        )
    try:
        initial_salvaged = extract_findings_from_log(session.log_path, default_agent=profile.key)
        initial_salvaged = [item for item in initial_salvaged if not is_placeholder_finding(item)]
    except Exception:
        initial_salvaged = []
    final_salvaged = _load_new_profile_findings(findings_path, offset=findings_offset, profile=profile)
    _append_brainstorm_completion(
        session,
        exit_code=exit_code,
        initial_salvaged=initial_salvaged,
        final_salvaged=final_salvaged,
    )
    if initial_salvaged and not final_salvaged:
        print(f"[apk_team] {profile.key}: everything it reported is already in the ledger, so nothing goes to review")
    if exit_code == 0 and not (initial_salvaged or final_salvaged or _agent_log_has_empty_result(session.log_path)):
        exit_code = EXIT_NO_ANSWER
    return profile, exit_code


def orchestrate_apk_team(
    program: str,
    apk_path: str,
    *,
    selected_profile: str | None = None,
    parallel: bool = False,
    chain: bool = False,
    fresh: bool = False,
    max_agents: int = DEFAULT_MAX_AGENTS,
    version_label: str | None = None,
    force_refresh_dynamic_agents: bool = False,
    output_root: str | Path | None = None,
    family: str | None = None,
    lane: str | None = None,
    target_kind: str | None = None,
    intent_text: str | None = None,
    brainstorm_spec: str | None = None,
    brainstorm_only: bool = False,
    brainstorm_hypothesis: str | None = None,
    verbose: int = 0,
    hunter_memory: bool = False,
    hunter_memory_root: str | Path | None = None,
) -> dict[str, Any]:
    """
    1. Extract APK if not already (apktool)
    2. Run prefingerprint scan (~30s, builds surface_registry)
    3. Load built-in profiles and dynamic APK-focused profiles
    4. Run profiles in parallel with targeted file sets
    5. Ghost review -> dedupe -> optional chainer
    """
    global _APK_TEAM_LOGGER

    if brainstorm_only and not brainstorm_spec:
        raise ValueError("--brainstorm-only requires --brainstorm-spec")
    if brainstorm_hypothesis and not brainstorm_spec:
        raise ValueError("--brainstorm-hypothesis requires --brainstorm-spec")

    program_slug = _sanitize_program_name(program)
    storage_root_override = (
        Path(output_root).expanduser().resolve(strict=False) if output_root is not None else None
    )
    storage = resolve_team_storage(
        program_slug,
        team_type="apk",
        output_root=storage_root_override,
        family=family,
        lane=lane,
        target_kind=target_kind,
        intent_text=intent_text,
        target_path=apk_path,
    )
    team_root = storage.lane_root
    agents_root = team_root / "agents"
    findings_path = storage.ledgers_root / FINDINGS_FILENAME
    ensure_directory(team_root)
    ensure_directory(agents_root)

    if SubagentLogger is not None:
        try:
            _APK_TEAM_LOGGER = SubagentLogger("apk_team", program_slug, f"apkt_{int(time.time())}")
            _APK_TEAM_LOGGER.start(target=str(apk_path))
        except Exception:
            _APK_TEAM_LOGGER = None

    prefingerprint = build_surface_registry(
        program_slug,
        apk_path,
        output_root=team_root,
        logger=_APK_TEAM_LOGGER,
    )
    registry = ApkSurfaceRegistry.load(prefingerprint["surface_registry_path"])
    extracted_root = registry.extracted_root
    incomplete: list[str] = list(prefingerprint.get("incomplete") or [])
    # After the APK is decoded: a run that can't start keeps the last run's raw findings.
    reset_findings_store(findings_path)
    verbosity = clamp_verbosity(locals().get("verbose", 0))
    snapshot_identity = get_snapshot_identity(extracted_root, version_label=version_label or str(registry.payload.get("version_name") or ""))
    ledger = create_team_ledger_from_storage(
        program_slug,
        storage=storage,
        target_root=extracted_root,
        version_label=str(snapshot_identity.get("version_label") or registry.payload.get("version_name") or ""),
        snapshot_identity=snapshot_identity,
        agent="apk-team",
    )

    if verbosity.verbose:
        print(f"[apk_team] storage lane root={storage.lane_root}")
        print(f"[apk_team] reports root={storage.reports_root}")
        print(f"[apk_team] ledgers root={storage.ledgers_root}")
        print(f"[apk_team] snapshot id={snapshot_identity.get('snapshot_id')} version={snapshot_identity.get('version_label') or '(unspecified)'}")
        print(f"[apk_team] ledger path={ledger.path}")
    if verbosity.very_verbose:
        print(f"[apk_team] context root={storage.context_root}")
        print(f"[apk_team] working root={storage.working_root}")
        print(f"[apk_team] extracted root={extracted_root}")

    if hunter_memory:
        try:
            _ensure_core_importable()
            importlib.import_module("hunter_memory")
        except Exception as exc:
            incomplete.append(f"--hunter-memory was asked for but is off: {exc}")
            hunter_memory = False

    # MGP — shared memory across agents; best-effort
    mem = None
    if BountyMemory:
        try:
            mem = BountyMemory(agent_id=f"apk_team.{program_slug}", program=program_slug)
            print(f"[apk_team] 🌐 MGP initialized: apk_team.{program_slug}", flush=True)
        except Exception:
            mem = None

    dynamic_profiles: list[ApkHuntProfile] = []
    dynamic_version = (
        str(snapshot_identity.get("version_label") or "").strip()
        or str(registry.payload.get("version_name") or "").strip()
        or str(snapshot_identity.get("snapshot_id") or "").strip()
        or "unversioned"
    )
    dynamic_started = time.time()
    try:
        builder = DynamicAgentBuilder(program=program_slug, logger=_APK_TEAM_LOGGER)
        dynamic_specs = builder.run(
            extracted_root,
            program_slug,
            force_refresh=force_refresh_dynamic_agents,
            app_version=dynamic_version,
        )
        dynamic_profiles = [_profile_from_agent_spec(spec) for spec in dynamic_specs if getattr(spec, "key", "")]
        _safe_log_span(
            span_type="tool",
            phase="preflight",
            level="RESULT",
            message=f"dynamic agent builder loaded {len(dynamic_profiles)} APK profile(s)",
            tool_name="dynamic_agent_builder",
            tool_category="dynamic_agents",
            target=str(extracted_root),
            params={"version": dynamic_version, "count": len(dynamic_profiles)},
            prompt_tokens=_estimate_tokens(dynamic_version),
            completion_tokens=0,
            context_tokens_before=_estimate_tokens(dynamic_version),
            context_tokens_after=_estimate_tokens(dynamic_version),
            tool_output_tokens=_estimate_tokens("\n".join(profile.key for profile in dynamic_profiles)),
            pte_lite=compute_pte_lite(
                prompt_tokens=_estimate_tokens(dynamic_version),
                completion_tokens=0,
                tool_output_tokens=_estimate_tokens("\n".join(profile.key for profile in dynamic_profiles)),
                context_tokens_after=_estimate_tokens(dynamic_version),
            ),
            latency_ms=int((time.time() - dynamic_started) * 1000),
            input_bytes=len(dynamic_version.encode("utf-8", errors="replace")),
            output_bytes=len("\n".join(profile.key for profile in dynamic_profiles).encode("utf-8", errors="replace")),
            success=True,
        )
    except Exception as exc:
        incomplete.append(f"app-specific profiles were not built: {type(exc).__name__}: {exc}")
        _safe_log_span(
            span_type="tool",
            phase="preflight",
            level="ERROR",
            message="dynamic agent builder failed",
            tool_name="dynamic_agent_builder",
            tool_category="dynamic_agents",
            target=str(extracted_root),
            params={"version": dynamic_version},
            prompt_tokens=_estimate_tokens(dynamic_version),
            completion_tokens=0,
            context_tokens_before=_estimate_tokens(dynamic_version),
            context_tokens_after=_estimate_tokens(dynamic_version),
            tool_output_tokens=0,
            pte_lite=compute_pte_lite(
                prompt_tokens=_estimate_tokens(dynamic_version),
                completion_tokens=0,
                tool_output_tokens=0,
                context_tokens_after=_estimate_tokens(dynamic_version),
            ),
            latency_ms=int((time.time() - dynamic_started) * 1000),
            input_bytes=len(dynamic_version.encode("utf-8", errors="replace")),
            output_bytes=0,
            success=False,
            error=str(exc),
        )

    brainstorm_profiles: list[ApkHuntProfile] = []
    brainstorm_hypotheses: list[Any] = []
    brainstorm_spec_path: Path | None = None
    brainstorm_coverage_path: Path | None = None
    if brainstorm_spec:
        brainstorm_coverage_path = team_root / "brainstorm" / "coverage.jsonl"
        brainstorm_profiles, brainstorm_hypotheses, brainstorm_spec_path = _load_brainstorm_profiles(
            spec_path=brainstorm_spec,
            program_slug=program_slug,
            version=dynamic_version,
            selected_hypothesis=brainstorm_hypothesis,
        )
        _reject_brainstorm_profile_collisions(
            brainstorm_profiles,
            [*BUILTIN_PROFILES, *dynamic_profiles],
        )
        for hypothesis in brainstorm_hypotheses:
            _append_brainstorm_hypothesis_loaded(
                brainstorm_coverage_path,
                hypothesis=hypothesis,
                spec_path=brainstorm_spec_path,
            )

    selectable_profiles = [*dynamic_profiles, *brainstorm_profiles]
    if brainstorm_only:
        if selected_profile:
            normalized_profile = str(selected_profile).strip().lower()
            profiles = [profile for profile in brainstorm_profiles if profile.key.lower() == normalized_profile]
            if not profiles:
                known = ", ".join(sorted(profile.key for profile in brainstorm_profiles))
                raise ValueError(f"unknown APK profile {selected_profile!r}. Expected one of: {known}")
        else:
            profiles = list(brainstorm_profiles)
    else:
        profiles = _select_profiles(selected_profile, selectable_profiles)
    prepared_bundles: dict[str, tuple[dict[str, Any], list[str], dict[str, str]]] = {}
    for profile in profiles:
        prepared_bundles[profile.key] = _prepare_profile_bundle(registry, profile)

    # MGP: record APK profile coverage, but do not block reruns.
    # APK analysis is intentionally incremental: the same profile may need to be rerun
    # as prompts evolve, evidence accumulates, or the profile mix changes over time.
    mgp_skipped: list[str] = []
    mgp_scheduled: list[str] = []
    if mem is not None:
        mgp_scheduled = [profile.key for profile in profiles]
        if fresh:
            print("[apk_team] 🌐 fresh mode enabled, forcing a real rerun of all selected profiles", flush=True)
        else:
            print("[apk_team] 🌐 MGP logging enabled, but tested-profile skip gate is disabled for incremental APK reruns", flush=True)

    failed_profiles: dict[str, str] = {}

    def _record_outcome(profile: ApkHuntProfile, exit_code: int) -> None:
        if exit_code != 0:
            failed_profiles[profile.key] = (
                "ended without a finding or an empty result" if exit_code == EXIT_NO_ANSWER else f"exit code {exit_code}"
            )
            return
        # MGP: only an agent that answered counts as tested
        if mem is not None:
            try:
                mem.claim_tested(program_slug, f"profile:{dynamic_version}:{profile.key}", result="completed")
            except Exception as exc:
                print(f"[apk_team] {profile.key} ran but was not recorded as tested: {type(exc).__name__}: {exc}",
                      file=sys.stderr)

    def _record_crash(profile: ApkHuntProfile, exc: Exception) -> None:
        failed_profiles[profile.key] = f"{type(exc).__name__}: {exc}"
        _append_brainstorm_coverage(brainstorm_coverage_path, profile, "agent_crashed", error=str(exc))
        print(f"[apk_team] {profile.key} raised: {exc}")

    worker_cap = min(MAX_PARALLEL_AGENTS, max(1, int(max_agents or DEFAULT_MAX_AGENTS)))
    if parallel:
        print(f"[apk_team] Running {len(profiles)} profiles in PARALLEL mode (cap: {worker_cap})")
        with ThreadPoolExecutor(max_workers=min(worker_cap, len(profiles) or 1)) as pool:
            futures = {}
            for profile in profiles:
                _append_brainstorm_coverage(brainstorm_coverage_path, profile, "agent_queued")
                futures[
                    pool.submit(
                        _run_single_profile,
                        profile,
                        program=program_slug,
                        extracted_root=extracted_root,
                        findings_path=findings_path,
                        agents_root=agents_root,
                        ledger=ledger,
                        fresh=fresh,
                        prepared_bundle=prepared_bundles[profile.key],
                        registry=registry,
                        coverage_path=brainstorm_coverage_path,
                        hunter_memory_enabled=hunter_memory,
                        hunter_memory_root=hunter_memory_root,
                    )
                ] = profile
            for future in as_completed(futures):
                profile = futures[future]
                try:
                    completed_profile, exit_code = future.result()
                except Exception as exc:
                    _record_crash(profile, exc)
                    continue
                print(f"[apk_team] {completed_profile.key} finished (exit={exit_code})")
                _record_outcome(completed_profile, exit_code)
    else:
        print(f"[apk_team] Running {len(profiles)} profiles in SEQUENTIAL mode")
        for index, profile in enumerate(profiles, start=1):
            print(f"[apk_team] Starting {index}/{len(profiles)}: {profile.key}")
            _append_brainstorm_coverage(brainstorm_coverage_path, profile, "agent_queued")
            try:
                _, exit_code = _run_single_profile(
                    profile,
                    program=program_slug,
                    extracted_root=extracted_root,
                    findings_path=findings_path,
                    agents_root=agents_root,
                    ledger=ledger,
                    fresh=fresh,
                    prepared_bundle=prepared_bundles[profile.key],
                    registry=registry,
                    coverage_path=brainstorm_coverage_path,
                    hunter_memory_enabled=hunter_memory,
                    hunter_memory_root=hunter_memory_root,
                )
            except Exception as exc:
                _record_crash(profile, exc)
                continue
            _record_outcome(profile, exit_code)
            print(f"[apk_team] Finished {index}/{len(profiles)}: {profile.key} (exit={exit_code})")

    raw_findings = load_findings(findings_path)
    prefiltered_findings: list[dict[str, Any]] = []
    prefilter_rejected = 0
    for finding in raw_findings:
        if is_placeholder_finding(finding):
            prefilter_rejected += 1
            if verbosity.very_verbose:
                title = str(finding.get("vulnerability_name") or finding.get("type") or "untitled").strip()
                print(f"[prefilter] REJECTED placeholder before review: {title}")
            continue
        prefiltered_findings.append(finding)
    if verbosity.verbose and prefilter_rejected:
        print(f"[apk_team] prefilter rejected {prefilter_rejected} placeholder finding(s) before review")
    prefiltered_findings, duplicate_count = _reserve_missing_fids(prefiltered_findings, ledger, fresh=fresh)
    confirmed_findings, dormant_findings, novel_findings = stage2_ghost_review(
        prefiltered_findings,
        extracted_root,
        program_slug,
        "apk",
        output_root=storage_root_override,
        write_reports=False,
    )
    def _record_promoted_apk_finding(finding: dict[str, Any], fid: str, title: str) -> None:
        registry.record_progressive_finding(finding, requested_by=str(finding.get("agent") or "apk-team"))
        # MGP: claim this finding so other agents know it's confirmed
        if mem is not None:
            try:
                severity = str(finding.get("severity") or finding.get("review_tier") or "UNKNOWN").strip()
                mem.claim_finding(
                    program=program_slug,
                    fid=fid,
                    severity=severity,
                    description=title,
                    evidence=[str(findings_path)],
                    confidence=0.85,
                )
            except Exception as exc:
                print(f"[apk-team] {fid} was promoted but not shared with other agents: {type(exc).__name__}: {exc}",
                      file=sys.stderr)

    reviewed_before_save = [*confirmed_findings, *dormant_findings, *novel_findings]
    promotion = promote_reviewed_findings(
        program=program_slug,
        storage=storage,
        reviewed_groups={
            "confirmed": confirmed_findings,
            "dormant": dormant_findings,
            "novel": novel_findings,
        },
        snapshot_identity=snapshot_identity,
        run_id=getattr(ledger, "run_id", None),
        agent="apk-team",
        root_override=getattr(ledger, "root_override", storage_root_override),
        update_finding=update_team_finding,
        log_span=_safe_log_span,
        on_promoted=_record_promoted_apk_finding,
        verbose=verbosity.very_verbose,
        ledger_path=ledger.path,
    )
    confirmed_findings = promotion["confirmed"]
    dormant_findings = promotion["dormant"]
    novel_findings = promotion["novel"]
    reviewed_findings = promotion["reviewed"]
    ledger_updates = promotion["ledger_updates"]
    saved_keys = {_review_match_key(item) for item in reviewed_findings}
    unsaved_keys = {_review_match_key(item) for item in reviewed_before_save} - saved_keys
    not_reviewed = sum(1 for item in reviewed_before_save if item.get("review_error"))
    _append_brainstorm_review_coverage(
        brainstorm_coverage_path,
        # A finding that passed review but wasn't saved was not rejected.
        raw_findings=[item for item in prefiltered_findings if _review_match_key(item) not in unsaved_keys],
        reviewed_findings=reviewed_findings,
        profiles=brainstorm_profiles,
    )
    confirmed_report_path, dormant_report_path, novel_report_path = promotion.get("report_paths") or (None, None, None)
    planned_daily_paths = daily_report_paths(storage, datetime.now().strftime(DAILY_REPORT_DATE_FORMAT))
    planned_confirmed_report_path = planned_daily_paths["confirmed"]
    planned_dormant_report_path = planned_daily_paths["dormant"]
    planned_novel_report_path = planned_daily_paths["novel"]
    daily_root = confirmed_report_path.parent if confirmed_report_path else planned_daily_paths["root"]
    rejected_count = max(0, len(raw_findings) - duplicate_count - len(reviewed_before_save))
    if failed_profiles:
        incomplete.append(f"{len(failed_profiles)} of {len(profiles)} agent(s) gave no result: " + ", ".join(
            f"{key} ({reason})" for key, reason in sorted(failed_profiles.items())))
    if unsaved_keys:
        incomplete.append(f"{len(unsaved_keys)} reviewed finding(s) not saved to the ledger; raw copies are in {findings_path}")
    if not_reviewed:
        incomplete.append(f"{not_reviewed} finding(s) got no reviewer answer and are filed as dormant")
    summary = summarize_findings(reviewed_findings)
    summary["raw_findings"] = len(raw_findings)
    summary["profiles_run"] = [profile.key for profile in profiles if profile.key not in failed_profiles]
    summary["profiles_failed"] = failed_profiles
    summary["incomplete"] = incomplete
    summary["agent_logs"] = str(agents_root)
    summary["by_tier"] = {
        "confirmed": len(confirmed_findings),
        "dormant": len(dormant_findings),
        "rejected": rejected_count,
        "duplicate": duplicate_count,
        "not_saved": len(unsaved_keys),
    }
    summary["storage"] = {
        "lane_root": str(storage.lane_root),
        "reports_root": str(storage.reports_root),
        "ledgers_root": str(storage.ledgers_root),
    }
    summary["reports"] = {
        "daily_root": str(daily_root),
        "daily_index": str(daily_root / "index.md"),
        "daily_confirmed": str(confirmed_report_path or planned_confirmed_report_path),
        "daily_dormant": str(dormant_report_path or planned_dormant_report_path),
        "daily_novel": str(novel_report_path or planned_novel_report_path),
        "findings_root": str(storage.reports_root / "findings"),
        "categories_root": str(storage.reports_root / "categories"),
        "confirmed_date_root": str(confirmed_report_path.parent) if confirmed_report_path else None,
        "dormant_date_root": str(dormant_report_path.parent) if dormant_report_path else None,
        "novel_date_root": str(novel_report_path.parent) if novel_report_path else None,
        "confirmed": str(confirmed_report_path) if confirmed_report_path else None,
        "dormant": str(dormant_report_path) if dormant_report_path else None,
        "novel_findings": str(novel_report_path) if novel_report_path else None,
        "planned_confirmed": str(planned_confirmed_report_path),
        "planned_dormant": str(planned_dormant_report_path),
        "planned_novel_findings": str(planned_novel_report_path),
    }
    summary["surface_registry"] = {
        "path": str(registry.registry_path),
        "stats": registry.payload.get("stats") or {},
        "package_name": registry.payload.get("package_name"),
        "version_name": registry.payload.get("version_name"),
        "warnings": list(prefingerprint.get("warnings") or []),
    }
    summary["snapshot"] = snapshot_identity
    summary["hunter_memory"] = {
        "enabled": bool(hunter_memory),
        "root": str(Path(hunter_memory_root).expanduser()) if hunter_memory_root else str(Path.home() / "Shared" / "bounty_recon"),
    }
    summary["dynamic_agents"] = {
        "count": len(dynamic_profiles),
        "keys": [profile.key for profile in dynamic_profiles],
        "version": dynamic_version,
    }
    if brainstorm_spec_path is not None:
        summary["brainstorm"] = {
            "spec": str(brainstorm_spec_path),
            "coverage": str(brainstorm_coverage_path) if brainstorm_coverage_path is not None else None,
            "profiles": [profile.key for profile in brainstorm_profiles],
            "hypotheses": [hypothesis.id for hypothesis in brainstorm_hypotheses],
            "only": bool(brainstorm_only),
        }
    summary["ledger_updates"] = ledger_updates
    if verbosity.verbose:
        print(f"[apk_team] ledger_updates={ledger_updates} ledger_path={ledger.path}")
        print(f"[apk_team] confirmed_date_root={confirmed_report_path.parent if confirmed_report_path else None}")
        print(f"[apk_team] dormant_date_root={dormant_report_path.parent if dormant_report_path else None}")
        print(f"[apk_team] novel_date_root={novel_report_path.parent if novel_report_path else None}")
        print(f"[apk_team] confirmed_report={confirmed_report_path or '(not written)'}")
        print(f"[apk_team] dormant_report={dormant_report_path or '(not written)'}")
        print(f"[apk_team] novel_report={novel_report_path or '(not written)'}")
    pretty_print_findings(reviewed_findings, display_file_reference=display_file_reference)

    if chain and reviewed_findings:
        graph = build_chain_graph(reviewed_findings)
        chainable = get_chainable_findings(reviewed_findings)
        print(f"[chain] {len(chainable)}/{len(reviewed_findings)} findings are chainable")
        if chainable:
            chain_input_path = write_chainable_findings_input(team_root / "chainable_findings.json", chainable)
            try:
                spec = importlib.util.spec_from_file_location("chainer", Path(__file__).parent / "chainer.py")
                chainer_mod = importlib.util.module_from_spec(spec)  # type: ignore[assignment]
                assert spec.loader is not None
                spec.loader.exec_module(chainer_mod)  # type: ignore[union-attr]
                chainer_mod.main(
                    [
                        program_slug,
                        "--source",
                        str(extracted_root),
                        "--findings-json",
                        str(chain_input_path),
                        "--output-dir",
                        str(storage.reports_root / "chained"),
                    ]
                )
                print(
                    f"[apk_team] Chainer finished, reports in {storage.reports_root / 'chained'}; "
                    f"graph nodes={len(graph.get('nodes', []))} edges={len(graph.get('edges', []))}"
                )
            except Exception as exc:
                print(f"[apk_team] Chainer failed: {exc}")
                incomplete.append(f"the chainer failed: {type(exc).__name__}: {exc}")
        else:
            print("[apk_team] No chainable findings; skipping chainer.")
    elif chain:
        print("[apk_team] --chain set but there are no reviewed findings to chain.")

    return summary


def _parse_cli_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run a team of AI agents over an Android APK, then review what they report.",
        epilog="Exit codes: 0 every agent answered, 3 part of the run failed (see 'incomplete' in the output), "
               "1 no agent gave a result.",
    )
    parser.add_argument("program", nargs="?", help="Bug bounty program name used for output directories.")
    parser.add_argument("apk_path", help="APK file, or a folder already decoded with apktool.")
    parser.add_argument("--program", dest="program_override", help="Optional override for the program slug.")
    parser.add_argument("--profile", dest="selected_profile", help="Run only a single APK profile.")
    parser.add_argument("--parallel", action="store_true", help="Run APK profiles concurrently.")
    parser.add_argument("--chain", action="store_true", help="Run the chainer after review.")
    parser.add_argument("--fresh", action="store_true", help="Skip ledger dedupe and treat findings as new.")
    parser.add_argument("--max-agents", type=int, default=DEFAULT_MAX_AGENTS, help="Default 8, hard cap 10.")
    parser.add_argument("--version", dest="version_label", help="Override snapshot version label.")
    parser.add_argument(
        "--force-refresh-dynamic-agents",
        action="store_true",
        help="Regenerate dynamic agent specs for the current APK version.",
    )
    parser.add_argument("--output-root", help="Override the apk_team output root.")
    parser.add_argument("--brainstorm-spec", help="Markdown brainstorm spec to convert into APK profiles.")
    parser.add_argument(
        "--brainstorm-only",
        action="store_true",
        help="Run only profiles generated from --brainstorm-spec.",
    )
    parser.add_argument(
        "--brainstorm-hypothesis",
        help="Run only one hypothesis id from --brainstorm-spec.",
    )
    parser.add_argument("--family", help="Explicit storage family override, such as binaries.")
    parser.add_argument("--lane", help="Explicit storage lane override, such as apk.")
    parser.add_argument(
        "--target-kind",
        help="Optional target kind hint for storage routing, such as apk.",
    )
    parser.add_argument(
        "--intent-text",
        help="Optional natural-language task text used as routing evidence before path/artifact fallback.",
    )
    parser.add_argument(
        "--hunter-memory",
        action="store_true",
        help="Enable Hunter Memory Loop scaffolding and parent-side attempt harvesting for each profile.",
    )
    parser.add_argument(
        "--hunter-memory-root",
        help="Override Hunter Memory storage root. Defaults to ~/Shared/bounty_recon.",
    )
    parser.add_argument("-v", "--verbose", action="count", default=0, help="Increase verbosity (-v or -vv).")
    args = parser.parse_args(list(argv))
    if not args.program and not args.program_override:
        parser.error("program is required either positionally or via --program")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_cli_args(argv or sys.argv[1:])
    program = args.program_override or args.program
    try:
        result = orchestrate_apk_team(
            program,
            args.apk_path,
            selected_profile=args.selected_profile,
            parallel=args.parallel,
            chain=args.chain,
            fresh=args.fresh,
            max_agents=args.max_agents,
            version_label=args.version_label,
            force_refresh_dynamic_agents=args.force_refresh_dynamic_agents,
            output_root=args.output_root,
            family=args.family,
            lane=args.lane,
            target_kind=args.target_kind,
            intent_text=args.intent_text,
            brainstorm_spec=args.brainstorm_spec,
            brainstorm_only=args.brainstorm_only,
            brainstorm_hypothesis=args.brainstorm_hypothesis,
            verbose=args.verbose,
            hunter_memory=args.hunter_memory,
            hunter_memory_root=args.hunter_memory_root,
        )
    except ApkExtractionError as exc:
        print(f"[apk_team] ERROR: nothing was run: {exc}", file=sys.stderr)
        return EXIT_FAILED
    print(json.dumps(result, indent=2, sort_keys=True))
    for reason in result["incomplete"]:
        print(f"[apk_team] INCOMPLETE: {reason}", file=sys.stderr)
    if not result["profiles_run"]:
        print("[apk_team] ERROR: no agent gave a result, so this says nothing about the app", file=sys.stderr)
        return EXIT_FAILED
    return EXIT_PARTIAL if result["incomplete"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
