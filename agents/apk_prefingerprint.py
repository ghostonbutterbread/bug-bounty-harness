"""Decompile an Android APK with apktool and list its attack surface: exported components, URL schemes, WebViews, providers, native libraries and risky smali calls, saved to surface_registry.json."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from xml.etree import ElementTree as ET

_AGENT_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _AGENT_DIR.parent
if _PROJECT_ROOT.as_posix() not in (p.as_posix() for p in map(Path, sys.path)):
    sys.path.insert(0, _PROJECT_ROOT.as_posix())

from agents.apk_surface_registry import ApkSurfaceRegistry
from agents.verbosity import clamp_verbosity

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


ANDROID_NS = "http://schemas.android.com/apk/res/android"
DEFAULT_MAX_RUNTIME_SECONDS = 60
# Decoding a large app (tens of thousands of smali files) takes minutes.
APKTOOL_TIMEOUT_SECONDS = 1200
EXIT_FAILED = 1
EXIT_PARTIAL = 3


class ApkExtractionError(RuntimeError):
    """The APK could not be decoded, so nothing was mapped."""


def _estimate_tokens(text: str | bytes | None) -> int:
    if text is None:
        return 0
    payload = text if isinstance(text, bytes) else str(text).encode("utf-8", errors="replace")
    return max(0, (len(payload) + 3) // 4)


def _safe_log_span(logger: SubagentLogger | None, **fields: Any) -> None:
    if logger is None:
        return
    try:
        logger.log_span(**fields)
    except Exception:
        pass


def _android_attr(element: ET.Element, name: str) -> str:
    return str(element.attrib.get(f"{{{ANDROID_NS}}}{name}") or "").strip()


def _sanitize_program_name(program: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(program or "").strip()) or "default_program"


def _resolve_class_name(package_name: str, raw_name: str) -> str:
    name = str(raw_name or "").strip()
    if not name:
        return ""
    if name.startswith("."):
        return f"{package_name}{name}"
    if "." not in name and package_name:
        return f"{package_name}.{name}"
    return name


def _relative_to(root: Path, path: Path) -> str:
    try:
        return str(path.resolve(strict=False).relative_to(root.resolve(strict=False)))
    except ValueError:
        return str(path.resolve(strict=False))


def _run(cmd: list[str], cwd: Path, timeout_seconds: int = DEFAULT_MAX_RUNTIME_SECONDS) -> tuple[int, str, str]:
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
        return completed.returncode, completed.stdout, completed.stderr
    except FileNotFoundError:
        return 127, "", f"tool not found: {cmd[0]}"
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", "replace")
        stderr = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", "replace")
        return 124, stdout, f"timed out after {timeout_seconds}s {stderr}".strip()


@dataclass(frozen=True)
class HintPattern:
    key: str
    regex: str
    severity_score: float
    category: str
    tags: tuple[str, ...]


HINT_PATTERNS = (
    HintPattern(
        key="webview",
        regex=(
            r"Landroid/webkit/WebView;|->addJavascriptInterface\(|->evaluateJavascript\("
            r"|->setJavaScriptEnabled\(Z\)V|->setAllowFileAccess\(|->setAllowUniversalAccessFromFileURLs\("
        ),
        severity_score=0.8,
        category="webview_classes",
        tags=("webview", "javascript"),
    ),
    HintPattern(
        key="command-exec",
        regex=r"Ljava/lang/Runtime;->exec\(|Ljava/lang/ProcessBuilder;|->execve\(",
        severity_score=0.9,
        category="smali_hints",
        tags=("exec", "command"),
    ),
    HintPattern(
        key="dynamic-loader",
        regex=r"DexClassLoader|PathClassLoader|InMemoryDexClassLoader|Ljava/lang/ClassLoader;",
        severity_score=0.8,
        category="smali_hints",
        tags=("loader", "code-loading"),
    ),
    HintPattern(
        key="pending-intent",
        regex=r"Landroid/app/PendingIntent;->get(?:Activity|Broadcast|Service)\(",
        severity_score=0.7,
        category="smali_hints",
        tags=("pending-intent", "ipc"),
    ),
    HintPattern(
        key="jni-load",
        regex=r"Ljava/lang/System;->loadLibrary\(|Ljava/lang/System;->load\(|^\.method .* native ",
        severity_score=0.7,
        category="smali_hints",
        tags=("jni", "native"),
    ),
    HintPattern(
        key="content-provider",
        regex=r"->openFile\(|->query\(|->insert\(|->update\(|->delete\(",
        severity_score=0.75,
        category="smali_hints",
        tags=("provider", "storage"),
    ),
    HintPattern(
        key="ordered-broadcast",
        regex=r"sendOrderedBroadcast|registerReceiver|setResultData",
        severity_score=0.6,
        category="smali_hints",
        tags=("broadcast", "receiver"),
    ),
)


def _find_manifest(extracted_root: Path) -> Path:
    candidate = extracted_root / "AndroidManifest.xml"
    if candidate.exists():
        return candidate
    nested = sorted(extracted_root.rglob("AndroidManifest.xml"))
    if nested:
        return nested[0]
    raise FileNotFoundError(f"AndroidManifest.xml not found under {extracted_root}")


def _score_apk_candidate(path: Path, program_slug: str) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    name = path.name.lower()
    stem = path.stem.lower()
    program_token = str(program_slug or "").strip().lower()

    if program_token and program_token in name:
        score += 5
        reasons.append("matches program slug")
    if stem.startswith("com."):
        score += 4
        reasons.append("package-like filename")
    if any(token in name for token in ["config.", ".config", "split", "x86", "arm64", "armeabi", "dpi", "lang", "features"]):
        score -= 4
        reasons.append("looks like split/config APK")
    if name.endswith('.apk'):
        score += 1
        reasons.append("apk extension")
    return score, reasons


def _extract_version_tuple(name: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", name or "")
    if not parts:
        return (0,)
    return tuple(int(part) for part in parts)


def _score_and_debug_candidates(candidates: list[Path], program_slug: str) -> tuple[Path, list[dict[str, Any]]]:
    scored: list[tuple[Path, int, list[str]]] = []
    for candidate in candidates:
        score, reasons = _score_apk_candidate(candidate, program_slug)
        scored.append((candidate, score, reasons))
    scored.sort(key=lambda item: (item[1], item[0].name), reverse=True)
    chosen = scored[0][0]
    debug_rows = [
        {"path": str(path), "score": score, "reasons": reasons}
        for path, score, reasons in scored
    ]
    return chosen, debug_rows


def _select_apk_candidate(apk_dir: Path, program_slug: str) -> tuple[Path, list[dict[str, Any]], Path | None]:
    top_level_apks = sorted(path for path in apk_dir.iterdir() if path.is_file() and path.suffix.lower() == '.apk')
    if top_level_apks:
        chosen, debug_rows = _score_and_debug_candidates(top_level_apks, program_slug)
        for row in debug_rows:
            row["source"] = "top_level"
        return chosen, debug_rows, None

    bundle_dirs = sorted(
        [path for path in apk_dir.iterdir() if path.is_dir() and any(child.is_file() and child.suffix.lower() == '.apk' for child in path.iterdir())],
        key=lambda path: (_extract_version_tuple(path.name), path.name),
        reverse=True,
    )
    if not bundle_dirs:
        raise FileNotFoundError(f"no APK candidates found under {apk_dir}")

    selected_bundle = bundle_dirs[0]
    bundle_apks = sorted(path for path in selected_bundle.iterdir() if path.is_file() and path.suffix.lower() == '.apk')
    chosen, debug_rows = _score_and_debug_candidates(bundle_apks, program_slug)
    bundle_debug = [
        {
            "path": str(bundle_dir),
            "source": "bundle_dir",
            "version": list(_extract_version_tuple(bundle_dir.name)),
            "selected": str(bundle_dir == selected_bundle),
        }
        for bundle_dir in bundle_dirs
    ]
    for row in debug_rows:
        row["source"] = f"bundle:{selected_bundle.name}"
    return chosen, bundle_debug + debug_rows, selected_bundle


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _legacy_extraction_hint(base_root: Path) -> str:
    """Older runs decoded every APK of a program into one unlabelled folder."""
    legacy = base_root / "extracted"
    if not (legacy / "AndroidManifest.xml").exists():
        return ""
    label = _apktool_metadata(legacy).get("apk_file_name") or "an unknown APK"
    return f" {legacy} holds an older decode of {label}; pass that folder if it is the version you want."


def _extract_apk(
    apk_path: Path,
    base_root: Path,
    logger: SubagentLogger | None,
    *,
    program_slug: str = "",
) -> tuple[Path, list[str], Path, list[Path]]:
    """Return (decoded root, warnings, APK used, other APKs found beside it)."""
    warnings: list[str] = []
    selected_apk = apk_path
    other_apks: list[Path] = []
    if apk_path.is_dir():
        manifest_candidate = apk_path / "AndroidManifest.xml"
        if manifest_candidate.exists():
            return apk_path.resolve(strict=False), warnings, apk_path.resolve(strict=False), other_apks
        try:
            selected_apk, debug_rows, selected_bundle = _select_apk_candidate(apk_path, program_slug)
        except FileNotFoundError as exc:
            raise ApkExtractionError(f"{exc}; no AndroidManifest.xml there either") from exc
        other_apks = sorted(
            path for path in apk_path.rglob("*")
            if path.is_file() and path.suffix.lower() == ".apk" and path != selected_apk
        )
        if selected_bundle is not None:
            warnings.append(f"selected bundle directory: {selected_bundle.name}")
        warnings.append(f"selected APK candidate: {selected_apk.name}")
        if selected_bundle is not None:
            print(f"[apk_prefingerprint] selected bundle={selected_bundle}", file=sys.stderr, flush=True)
        print(f"[apk_prefingerprint] selected apk={selected_apk}", file=sys.stderr, flush=True)
        if logger is not None:
            _safe_log_span(
                logger,
                span_type="tool",
                phase="prefingerprint",
                level="STEP",
                message="APK candidate selection",
                tool_name="apk_candidate_selector",
                tool_category="apk",
                target=str(apk_path),
                params={"program": program_slug, "selected": str(selected_apk), "selected_bundle": str(selected_bundle) if selected_bundle is not None else None, "candidates": debug_rows},
                prompt_tokens=0,
                completion_tokens=0,
                context_tokens_before=0,
                context_tokens_after=0,
                tool_output_tokens=0,
                pte_lite=0,
                latency_ms=0,
                input_bytes=0,
                output_bytes=0,
                success=True,
            )
    if not selected_apk.is_file():
        raise ApkExtractionError(f"APK not found: {selected_apk}")

    # The folder name carries the APK's hash: one shared folder made a second
    # version reuse the first version's code.
    extracted_root = base_root / f"extracted-{_sha256(selected_apk)[:12]}"
    if (extracted_root / "AndroidManifest.xml").exists():
        return extracted_root.resolve(strict=False), warnings, selected_apk.resolve(strict=False), other_apks

    apktool_path = shutil.which("apktool")
    if not apktool_path:
        raise ApkExtractionError(
            "apktool is not on PATH, so the APK cannot be decoded (its manifest and code are binary). "
            "Install apktool, or pass a folder already decoded with it." + _legacy_extraction_hint(base_root)
        )

    base_root.mkdir(parents=True, exist_ok=True)
    # Decode beside the final name and rename, so a killed run is not reused as a complete one.
    partial_root = extracted_root.with_name(extracted_root.name + ".partial")
    started = time.time()
    cmd = [apktool_path, "d", "-f", "-o", str(partial_root), str(selected_apk)]
    command_text = " ".join(cmd)
    rc, stdout, stderr = _run(cmd, cwd=base_root, timeout_seconds=APKTOOL_TIMEOUT_SECONDS)
    response_text = "\n".join(part for part in (stdout, stderr) if part)
    _safe_log_span(
        logger,
        span_type="tool",
        phase="prefingerprint",
        level="RESULT" if rc == 0 else "ERROR",
        message="apktool extraction",
        tool_name="apktool",
        tool_category="apk",
        target=str(selected_apk),
        params={"output_dir": str(extracted_root)},
        prompt_tokens=_estimate_tokens(command_text),
        completion_tokens=0,
        context_tokens_before=_estimate_tokens(command_text),
        context_tokens_after=_estimate_tokens(command_text),
        tool_output_tokens=_estimate_tokens(response_text),
        pte_lite=compute_pte_lite(
            prompt_tokens=_estimate_tokens(command_text),
            completion_tokens=0,
            tool_output_tokens=_estimate_tokens(response_text),
            context_tokens_after=_estimate_tokens(command_text),
        ),
        latency_ms=int((time.time() - started) * 1000),
        input_bytes=len(command_text.encode("utf-8", errors="replace")),
        output_bytes=len(response_text.encode("utf-8", errors="replace")),
        success=rc == 0,
        error=None if rc == 0 else stderr[:400],
    )
    if rc != 0:
        detail = (stderr.strip() or stdout.strip() or f"rc={rc}")[-600:]
        raise ApkExtractionError(f"apktool could not decode {selected_apk.name}: {detail}")
    if not (partial_root / "AndroidManifest.xml").exists():
        raise ApkExtractionError(f"apktool finished but wrote no AndroidManifest.xml for {selected_apk.name}")
    partial_root.rename(extracted_root)
    return extracted_root.resolve(strict=False), warnings, selected_apk.resolve(strict=False), other_apks


def _apktool_metadata(extracted_root: Path) -> dict[str, str]:
    """Version and SDK numbers, which apktool moves out of the manifest into apktool.yml."""
    try:
        text = (extracted_root / "apktool.yml").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    found: dict[str, str] = {}
    for key, name in (("apkFileName", "apk_file_name"), ("versionName", "version_name"),
                      ("versionCode", "version_code"), ("minSdkVersion", "min_sdk"),
                      ("targetSdkVersion", "target_sdk")):
        match = re.search(rf"^\s*{key}:\s*(.+?)\s*$", text, re.MULTILINE)
        value = match.group(1).strip("'\"") if match else ""
        if value and value != "null":
            found[name] = value
    return found


def _read_other_apks(selected_apk: Path, other_apks: list[Path]) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """List native libraries in the split APKs beside the base, and name what stays unread.

    Returns (native library entries, warnings, reasons the map is incomplete).
    """
    libraries: list[dict[str, Any]] = []
    warnings: list[str] = []
    incomplete: list[str] = []
    for path in other_apks:
        is_split = path.parent == selected_apk.parent and "looks like split/config APK" in _score_apk_candidate(path, "")[1]
        if not is_split:
            warnings.append(f"not mapped, run it on its own if it matters: {path}")
            continue
        try:
            with zipfile.ZipFile(path) as archive:
                members = archive.infolist()
        except (OSError, zipfile.BadZipFile) as exc:
            incomplete.append(f"split APK could not be read: {path.name} ({exc})")
            continue
        for member in members:
            if member.filename.endswith(".so"):
                libraries.append(
                    {
                        "surface_type": "native-library",
                        "name": Path(member.filename).name,
                        "class_name": "",
                        "file_path": f"{path}!{member.filename}",
                        "evidence": [f"size={member.file_size}", f"inside split APK {path.name}, not extracted"],
                        "severity_score": 0.7,
                        "tags": ["native", "jni", "split-apk"],
                        "metadata": {"size_bytes": member.file_size, "split_apk": str(path)},
                    }
                )
        if any(re.fullmatch(r"classes\d*\.dex", member.filename) for member in members):
            incomplete.append(f"split APK has code that was not scanned: {path.name}")
    return libraries, warnings, incomplete


def _find_smali_file(extracted_root: Path, class_name: str, cache: dict[str, str]) -> str:
    normalized = str(class_name or "").strip()
    if not normalized:
        return ""
    if normalized in cache:
        return cache[normalized]
    # An inner class keeps its "$" in the file name: Outer$Inner.smali.
    *package_parts, simple_name = normalized.split(".")
    class_path = Path(*package_parts, f"{simple_name}.smali")
    for smali_root in sorted(extracted_root.glob("smali*")):
        candidate = smali_root / class_path
        if candidate.exists():
            cache[normalized] = _relative_to(extracted_root, candidate)
            return cache[normalized]
    cache[normalized] = ""
    return ""


def _parse_manifest(
    extracted_root: Path,
    manifest_path: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    try:
        root = ET.parse(manifest_path).getroot()
    except ET.ParseError as exc:
        raise ApkExtractionError(
            f"{manifest_path} is not readable XML ({exc}). A plain unzip leaves the manifest in binary form; "
            "pass the APK itself or a folder decoded with apktool."
        ) from exc
    package_name = str(root.attrib.get("package") or "").strip()
    apktool_meta = _apktool_metadata(extracted_root)
    version_name = _android_attr(root, "versionName") or apktool_meta.get("version_name", "")
    version_code = _android_attr(root, "versionCode") or apktool_meta.get("version_code", "")
    sdk_elem = root.find("uses-sdk")
    min_sdk = (_android_attr(sdk_elem, "minSdkVersion") if sdk_elem is not None else "") or apktool_meta.get("min_sdk", "")
    target_sdk = (_android_attr(sdk_elem, "targetSdkVersion") if sdk_elem is not None else "") or apktool_meta.get("target_sdk", "")
    app_elem = root.find("application")
    application_flags = {
        "allow_backup": _android_attr(app_elem, "allowBackup") if app_elem is not None else "",
        "debuggable": _android_attr(app_elem, "debuggable") if app_elem is not None else "",
        "uses_cleartext_traffic": _android_attr(app_elem, "usesCleartextTraffic") if app_elem is not None else "",
        "network_security_config": _android_attr(app_elem, "networkSecurityConfig") if app_elem is not None else "",
    }

    permissions: list[dict[str, Any]] = []
    components: list[dict[str, Any]] = []
    url_schemes: list[dict[str, Any]] = []
    providers: list[dict[str, Any]] = []
    smali_cache: dict[str, str] = {}

    for permission in root.findall("permission"):
        permissions.append(
            {
                "surface_type": "permission",
                "name": _android_attr(permission, "name"),
                "class_name": "",
                "file_path": _relative_to(extracted_root, manifest_path),
                "evidence": [f"protectionLevel={_android_attr(permission, 'protectionLevel') or 'unspecified'}"],
                "severity_score": 0.4,
                "tags": ["declared-permission"],
                "metadata": {"protection_level": _android_attr(permission, "protectionLevel")},
            }
        )
    for permission in root.findall("uses-permission"):
        permissions.append(
            {
                "surface_type": "permission",
                "name": _android_attr(permission, "name"),
                "class_name": "",
                "file_path": _relative_to(extracted_root, manifest_path),
                "evidence": ["uses-permission"],
                "severity_score": 0.3,
                "tags": ["uses-permission"],
                "metadata": {"max_sdk_version": _android_attr(permission, "maxSdkVersion")},
            }
        )

    if app_elem is not None:
        component_specs = (
            ("activity", "exported-activity"),
            ("activity-alias", "exported-activity"),
            ("service", "exported-service"),
            ("receiver", "exported-receiver"),
            ("provider", "exported-provider"),
        )
        for tag_name, surface_type in component_specs:
            for element in app_elem.findall(tag_name):
                class_name = _resolve_class_name(package_name, _android_attr(element, "name"))
                # An alias has no class of its own: its code is the target activity's.
                code_class = _resolve_class_name(package_name, _android_attr(element, "targetActivity")) or class_name
                exported_attr = _android_attr(element, "exported")
                has_intent_filter = bool(element.findall("intent-filter"))
                exported = exported_attr.lower() == "true" or (not exported_attr and has_intent_filter)
                permission_name = _android_attr(element, "permission")
                intent_actions = [
                    _android_attr(action, "name")
                    for intent_filter in element.findall("intent-filter")
                    for action in intent_filter.findall("action")
                    if _android_attr(action, "name")
                ]
                data_specs: list[dict[str, str]] = []
                for intent_filter in element.findall("intent-filter"):
                    # Android combines every <data> of one filter, so a scheme on
                    # its own tag still takes the hosts named on the others.
                    filter_hosts = ",".join(dict.fromkeys(
                        host for data in intent_filter.findall("data") if (host := _android_attr(data, "host"))
                    ))
                    for data in intent_filter.findall("data"):
                        data_specs.append(
                            {
                                "scheme": _android_attr(data, "scheme"),
                                "host": _android_attr(data, "host") or filter_hosts,
                                "path": _android_attr(data, "path"),
                                "pathPrefix": _android_attr(data, "pathPrefix"),
                                "pathPattern": _android_attr(data, "pathPattern"),
                            }
                        )
                if exported:
                    component_entry = {
                        "surface_type": surface_type,
                        "component_type": tag_name,
                        "name": class_name,
                        "class_name": class_name,
                        "file_path": _find_smali_file(extracted_root, code_class, smali_cache),
                        "exported": True,
                        "evidence": [f"android:exported={exported_attr or 'implicit-via-intent-filter'}"],
                        "severity_score": 0.8 if tag_name in {"provider", "service"} else 0.65,
                        "tags": [tag_name, "manifest", "exported"],
                        "metadata": {
                            "permission": permission_name,
                            "intent_actions": intent_actions,
                            "data_specs": data_specs,
                        },
                    }
                    components.append(component_entry)
                    if tag_name == "provider":
                        authorities = _android_attr(element, "authorities")
                        provider_entry = dict(component_entry)
                        provider_entry["surface_type"] = "content-provider"
                        provider_entry["metadata"] = {
                            **provider_entry.get("metadata", {}),
                            "authorities": authorities,
                            "grant_uri_permissions": _android_attr(element, "grantUriPermissions"),
                            "read_permission": _android_attr(element, "readPermission"),
                            "write_permission": _android_attr(element, "writePermission"),
                        }
                        providers.append(provider_entry)
                for spec in data_specs:
                    scheme = str(spec.get("scheme") or "").strip()
                    if scheme and scheme not in {"http", "https", "content", "file"}:
                        url_schemes.append(
                            {
                                "surface_type": "url-scheme",
                                "name": scheme,
                                "class_name": class_name,
                                "exported": exported,
                                "file_path": _find_smali_file(extracted_root, code_class, smali_cache),
                                "evidence": [
                                    f"host={spec.get('host') or '*'} path={spec.get('path') or spec.get('pathPrefix') or spec.get('pathPattern') or '*'}"
                                ],
                                "severity_score": 0.7,
                                "tags": ["deeplink", "intent-filter"],
                                "metadata": {
                                    "host": spec.get("host"),
                                    "path": spec.get("path"),
                                    "path_prefix": spec.get("pathPrefix"),
                                    "path_pattern": spec.get("pathPattern"),
                                },
                            }
                        )

    meta = {
        "package_name": package_name,
        "version_name": version_name,
        "version_code": version_code,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "application_flags": application_flags,
    }
    return meta, components, url_schemes, permissions, providers


def _class_name_from_smali(rel_path: str) -> str:
    path = Path(rel_path)
    parts = list(path.parts)
    if parts and parts[0].startswith("smali"):
        parts = parts[1:]
    return ".".join(Path(*parts).with_suffix("").parts)


def _scan_with_ripgrep(smali_roots: list[Path], pattern: HintPattern) -> list[dict[str, Any]]:
    if not shutil.which("rg") or not smali_roots:
        return []
    cmd = ["rg", "-n", "-H", "-S", "--glob", "*.smali", "-e", pattern.regex, *[str(item) for item in smali_roots]]
    rc, stdout, stderr = _run(cmd, cwd=smali_roots[0].parent, timeout_seconds=DEFAULT_MAX_RUNTIME_SECONDS)
    if rc not in {0, 1}:
        raise RuntimeError(stderr.strip() or stdout.strip() or f"rg returned {rc}")
    grouped: dict[str, dict[str, Any]] = {}
    for raw_line in stdout.splitlines():
        parts = raw_line.split(":", 2)
        if len(parts) != 3:
            continue
        file_path, line_number, snippet = parts
        rel_path = _relative_to(smali_roots[0].parent, Path(file_path))
        bucket = grouped.setdefault(
            rel_path,
            {
                "surface_type": pattern.key if pattern.category == "smali_hints" else "webview",
                "class_name": _class_name_from_smali(rel_path),
                "file_path": rel_path,
                "evidence": [],
                "severity_score": pattern.severity_score,
                "tags": list(pattern.tags),
                "metadata": {"match_count": 0},
            },
        )
        bucket["metadata"]["match_count"] = int(bucket["metadata"].get("match_count") or 0) + 1
        if len(bucket["evidence"]) < 4:
            bucket["evidence"].append(f"{line_number}: {snippet[:220]}")
    return list(grouped.values())


def _scan_with_python(smali_roots: list[Path], pattern: HintPattern, unreadable: set[str]) -> list[dict[str, Any]]:
    compiled = re.compile(pattern.regex)
    grouped: dict[str, dict[str, Any]] = {}
    for root in smali_roots:
        for smali_file in root.rglob("*.smali"):
            try:
                text = smali_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                unreadable.add(_relative_to(root.parent, smali_file))
                continue
            evidence: list[str] = []
            match_count = 0
            for idx, line in enumerate(text.splitlines(), start=1):
                if not compiled.search(line):
                    continue
                match_count += 1
                if len(evidence) < 4:
                    evidence.append(f"{idx}: {line[:220]}")
            if not evidence:
                continue
            rel_path = _relative_to(root.parent, smali_file)
            grouped[rel_path] = {
                "surface_type": pattern.key if pattern.category == "smali_hints" else "webview",
                "class_name": _class_name_from_smali(rel_path),
                "file_path": rel_path,
                "evidence": evidence,
                "severity_score": pattern.severity_score,
                "tags": list(pattern.tags),
                "metadata": {"match_count": match_count},
            }
    return list(grouped.values())


def _scan_smali_hints(extracted_root: Path, logger: SubagentLogger | None) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    smali_roots = [path for path in sorted(extracted_root.glob("smali*")) if path.is_dir()]
    hints: list[dict[str, Any]] = []
    webview_classes: list[dict[str, Any]] = []
    totals: dict[str, int] = {}
    unreadable: set[str] = set()
    for pattern in HINT_PATTERNS:
        started = time.time()
        matches = _scan_with_ripgrep(smali_roots, pattern) if shutil.which("rg") else []
        if not matches:
            matches = _scan_with_python(smali_roots, pattern, unreadable)
        totals[pattern.key] = len(matches)
        if pattern.category == "webview_classes":
            webview_classes.extend(matches)
        else:
            hints.extend(matches)
        response_text = json.dumps({"pattern": pattern.key, "matches": len(matches)})
        _safe_log_span(
            logger,
            span_type="tool",
            phase="prefingerprint",
            level="RESULT",
            message=f"smali hint scan: {pattern.key}",
            tool_name="rg" if shutil.which("rg") else "python-fallback",
            tool_category="apk",
            target=str(extracted_root),
            params={"pattern": pattern.key},
            prompt_tokens=_estimate_tokens(pattern.regex),
            completion_tokens=0,
            context_tokens_before=_estimate_tokens(pattern.regex),
            context_tokens_after=_estimate_tokens(pattern.regex),
            tool_output_tokens=_estimate_tokens(response_text),
            pte_lite=compute_pte_lite(
                prompt_tokens=_estimate_tokens(pattern.regex),
                completion_tokens=0,
                tool_output_tokens=_estimate_tokens(response_text),
                context_tokens_after=_estimate_tokens(pattern.regex),
            ),
            latency_ms=int((time.time() - started) * 1000),
            input_bytes=len(pattern.regex.encode("utf-8", errors="replace")),
            output_bytes=len(response_text.encode("utf-8", errors="replace")),
            success=True,
        )
    return hints, webview_classes, {
        "smali_hint_counts": totals,
        "smali_roots": len(smali_roots),
        "unreadable_smali_files": sorted(unreadable),
    }


def build_surface_registry(
    program: str,
    apk_path: str | Path,
    *,
    output_root: str | Path | None = None,
    logger: SubagentLogger | None = None,
) -> dict[str, Any]:
    started = time.time()
    program_slug = _sanitize_program_name(program)
    resolved_apk_path = Path(apk_path).expanduser().resolve(strict=False)
    base_root = (
        Path(output_root).expanduser().resolve(strict=False)
        if output_root is not None
        else Path.home() / "Shared" / "bounty_recon" / program_slug / "apk_team"
    )
    registry_path = base_root / "surface_registry.json"

    extracted_root, warnings, selected_apk_path, other_apks = _extract_apk(
        resolved_apk_path, base_root, logger, program_slug=program_slug
    )
    manifest_path = _find_manifest(extracted_root)
    manifest_meta, components, url_schemes, permissions, providers = _parse_manifest(extracted_root, manifest_path)
    smali_hints, webview_classes, scan_stats = _scan_smali_hints(extracted_root, logger)

    native_libs: list[dict[str, Any]] = []
    for library in sorted(extracted_root.rglob("*.so")):
        native_libs.append(
            {
                "surface_type": "native-library",
                "name": library.name,
                "class_name": "",
                "file_path": _relative_to(extracted_root, library),
                "evidence": [f"size={library.stat().st_size}"],
                "severity_score": 0.7,
                "tags": ["native", "jni"],
                "metadata": {"size_bytes": library.stat().st_size},
            }
        )
    split_libs, split_warnings, incomplete = _read_other_apks(selected_apk_path, other_apks)
    native_libs.extend(split_libs)
    warnings.extend(split_warnings)

    stats = {
        "component_count": len(components),
        "url_scheme_count": len(url_schemes),
        "permission_count": len(permissions),
        "native_lib_count": len(native_libs),
        "webview_class_count": len(webview_classes),
        "content_provider_count": len(providers),
        "smali_hint_count": len(smali_hints),
        "smali_file_count": sum(1 for _ in extracted_root.glob("smali*/**/*.smali")),
        **scan_stats,
    }
    if not stats["smali_file_count"]:
        incomplete.append("no smali files in the decoded folder, so no code was scanned")
    if scan_stats["unreadable_smali_files"]:
        incomplete.append(f"{len(scan_stats['unreadable_smali_files'])} smali file(s) could not be read")
    registry = ApkSurfaceRegistry.create(
        registry_path,
        apk_path=selected_apk_path,
        extracted_root=extracted_root,
        manifest_path=manifest_path,
        package_name=str(manifest_meta.get("package_name") or ""),
        version_name=str(manifest_meta.get("version_name") or ""),
        version_code=str(manifest_meta.get("version_code") or ""),
        min_sdk=str(manifest_meta.get("min_sdk") or ""),
        target_sdk=str(manifest_meta.get("target_sdk") or ""),
        application_flags=dict(manifest_meta.get("application_flags") or {}),
        stats=stats,
    )
    registry.payload["incomplete"] = incomplete
    registry.add_entries("components", components)
    registry.add_entries("url_schemes", url_schemes)
    registry.add_entries("permissions", permissions)
    registry.add_entries("native_libs", native_libs)
    registry.add_entries("webview_classes", webview_classes)
    registry.add_entries("content_providers", providers)
    registry.add_entries("smali_hints", smali_hints)
    registry.save()

    result = {
        "program": program_slug,
        "apk_path": str(selected_apk_path),
        "requested_path": str(resolved_apk_path),
        "extracted_root": str(extracted_root),
        "manifest_path": str(manifest_path),
        "surface_registry_path": str(registry_path),
        "package_name": registry.payload.get("package_name"),
        "version_name": registry.payload.get("version_name"),
        "version_code": registry.payload.get("version_code"),
        "stats": stats,
        "warnings": warnings,
        "incomplete": incomplete,
        "elapsed_seconds": round(time.time() - started, 2),
    }
    response_text = json.dumps(result, sort_keys=True)
    _safe_log_span(
        logger,
        span_type="tool",
        phase="prefingerprint",
        level="RESULT",
        message="APK prefingerprint complete",
        tool_name="apk_prefingerprint",
        tool_category="apk",
        target=str(resolved_apk_path),
        params={"surface_registry_path": str(registry_path)},
        prompt_tokens=_estimate_tokens(str(resolved_apk_path)),
        completion_tokens=0,
        context_tokens_before=_estimate_tokens(str(resolved_apk_path)),
        context_tokens_after=_estimate_tokens(str(resolved_apk_path)),
        tool_output_tokens=_estimate_tokens(response_text),
        pte_lite=compute_pte_lite(
            prompt_tokens=_estimate_tokens(str(resolved_apk_path)),
            completion_tokens=0,
            tool_output_tokens=_estimate_tokens(response_text),
            context_tokens_after=_estimate_tokens(str(resolved_apk_path)),
        ),
        latency_ms=int((time.time() - started) * 1000),
        input_bytes=len(str(resolved_apk_path).encode("utf-8", errors="replace")),
        output_bytes=len(response_text.encode("utf-8", errors="replace")),
        success=True,
    )
    return result


def _parse_args(argv: Iterable[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Decode an APK with apktool and write its attack surface to surface_registry.json.",
        epilog="Exit codes: 0 mapped, 3 mapped in part (see 'incomplete' in the output), 1 nothing mapped.",
    )
    parser.add_argument("program", help="Bug bounty program name")
    parser.add_argument("apk_path", help="APK file, folder of split APKs, or folder already decoded with apktool")
    parser.add_argument("--output-root", help="Where to write (default: ~/Shared/bounty_recon/<program>/apk_team)")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="Increase verbosity (-v or -vv).")
    return parser.parse_args(list(argv))


def main(argv: Iterable[str] | None = None) -> int:
    args = _parse_args(argv or sys.argv[1:])
    verbosity = clamp_verbosity(args.verbose)
    logger = None
    if SubagentLogger is not None:
        try:
            logger = SubagentLogger("apk_prefingerprint", _sanitize_program_name(args.program), f"apkpf_{int(time.time())}")
            logger.start(target=str(args.apk_path))
        except Exception:
            logger = None
    try:
        result = build_surface_registry(args.program, args.apk_path, output_root=args.output_root, logger=logger)
    except ApkExtractionError as exc:
        print(f"[apk_prefingerprint] ERROR: nothing was mapped: {exc}", file=sys.stderr)
        return EXIT_FAILED
    if verbosity.verbose:
        if result.get("requested_path"):
            print(f"[apk_prefingerprint] requested_path={result['requested_path']}")
        print(f"[apk_prefingerprint] selected_apk={result['apk_path']}")
    if verbosity.very_verbose:
        print(f"[apk_prefingerprint] extracted_root={result['extracted_root']}")
        print(f"[apk_prefingerprint] surface_registry_path={result['surface_registry_path']}")
    print(json.dumps(result, indent=2, sort_keys=True))
    for reason in result["incomplete"]:
        print(f"[apk_prefingerprint] INCOMPLETE: {reason}", file=sys.stderr)
    return EXIT_PARTIAL if result["incomplete"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

