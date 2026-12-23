#!/usr/bin/env python3
"""Search a decoded Android APK (an apktool folder) for risky smali calls, manifest settings and secrets in its assets, without AI.

Decode the APK first: `bbh agents/apk_prefingerprint.py <program> <apk>` prints
the folder as `extracted_root`. Hits are places to look, not confirmed bugs.
"""

import argparse
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional

# ── imports ──────────────────────────────────────────────────────────────────
_AGENT_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _AGENT_DIR.parent
for p in map(Path, sys.path):
    if _PROJECT_ROOT.as_posix() in p.as_posix():
        break
else:
    sys.path.insert(0, _PROJECT_ROOT.as_posix())

try:
    from subagent_logger import SubagentLogger, compute_pte_lite
except ImportError:
    SubagentLogger = None

    def compute_pte_lite(**kw: any) -> int:
        return (
            int(kw.get("prompt_tokens") or 0)
            + int(kw.get("completion_tokens") or 0)
            + int(kw.get("tool_output_tokens") or 0)
        )


# ── helpers ───────────────────────────────────────────────────────────────────
def _ts() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _tokens(text: str | bytes | None) -> int:
    if text is None:
        return 0
    size = len(text) if isinstance(text, bytes) else len(str(text).encode())
    return max(0, (size + 3) // 4)


def _safe_span(logger, **kw) -> None:
    if logger is None:
        return
    try:
        logger.log_span(**kw)
    except Exception:
        pass


# ── findings ─────────────────────────────────────────────────────────────────
@dataclass
class Finding:
    fid: str
    severity: str
    surface: str
    title: str
    description: str
    file: str
    line: Optional[int]
    evidence: str
    remediation: str


FINDINGS: list[Finding] = []
FINDING_COUNTER = 0
# One smali file over this size is refused and reported rather than scanned: a
# single generated class can cost minutes of regex. This bounds one input, not
# how many files the scan covers.
MAX_SMALI_FILE_BYTES = 4 * 1024 * 1024
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
EXIT_FAILED = 1
EXIT_PARTIAL = 3


def add(severity: str, surface: str, title: str, description: str,
        file: str = "", line: int = 0, evidence: str = "", remediation: str = "") -> None:
    global FINDING_COUNTER
    FINDING_COUNTER += 1
    fid = f"SC{FINDING_COUNTER:02d}"
    FINDINGS.append(Finding(fid, severity, surface, title, description,
                            file, line, evidence, remediation))


# ── scanners ─────────────────────────────────────────────────────────────────
def scan_manifest(apk_dir: Path, logger=None) -> list[str]:
    """Check manifest settings; returns what could not be read."""
    manifest_path = apk_dir / "AndroidManifest.xml"
    try:
        content = manifest_path.read_text(encoding="utf-8", errors="replace")
        application = ET.fromstring(content).find("application")
    except FileNotFoundError:
        return ["the manifest: there is no AndroidManifest.xml"]
    except OSError as exc:
        return [f"the manifest: {exc}"]
    except ET.ParseError:
        return ["the manifest: AndroidManifest.xml is not readable XML, so this folder was not decoded with apktool"]
    start = time.time()
    findings_at_start = len(FINDINGS)

    def _open_to_other_apps(*tags: str) -> list[str]:
        """Names of exported components with no permission guarding them."""
        if application is None:
            return []
        return [
            node.get(f"{ANDROID_NS}name", "") for node in application
            if node.tag in tags and node.get(f"{ANDROID_NS}exported") == "true"
            and not (node.get(f"{ANDROID_NS}permission") or application.get(f"{ANDROID_NS}permission"))
        ]

    # Exported components
    exported = re.findall(r'android:exported="true"', content)
    if len(exported) > 20:
        add("HIGH", "android-manifest",
            f"{len(exported)} exported components — large attack surface",
            f"The manifest declares {len(exported)} exported components. "
            "Every additional exported component is a potential entry point for other apps.",
            str(manifest_path), 0,
            f"{len(exported)} android:exported=\"true\" occurrences",
            "Review each exported component. Set android:exported=\"false\" unless "
            "the component must be accessible to other apps.")

    # Custom URL schemes
    schemes = re.findall(r'android:scheme="([^"]+)"', content)
    schemes = [s for s in dict.fromkeys(schemes) if s not in ("content", "file", "http", "https")]
    if schemes:
        add("HIGH", "android-manifest",
            f"Custom URL schemes: {', '.join(schemes)}",
            "Custom URL schemes allow other apps or webpages to trigger app actions. "
            "If the handling activity doesn't validate input, this enables deep-link attacks.",
            str(manifest_path), 0,
            ", ".join(schemes),
            "Validate all incoming URI parameters. Use allowlist for allowed actions.")

    # allowBackup
    if 'android:allowBackup="true"' in content:
        add("MEDIUM", "android-manifest",
            "allowBackup enabled — app data accessible via ADB",
            "With allowBackup, 'adb backup' or a rooted device can extract "
            "shared preferences, databases, and files.",
            str(manifest_path), 0, "android:allowBackup=\"true\"",
            "Set android:allowBackup=\"false\" or use encryptedSharedPreferences.")

    # cleartext traffic: a manifest flag, or rules in the network security config
    cleartext = [("AndroidManifest.xml", 'android:usesCleartextTraffic="true"')] \
        if 'android:usesCleartextTraffic="true"' in content else []
    unread: list[str] = []
    config = application.get(f"{ANDROID_NS}networkSecurityConfig", "") if application is not None else ""
    if config:
        config_file = apk_dir / "res" / f"{config.lstrip('@')}.xml"
        rel_config = config_file.relative_to(apk_dir).as_posix()
        try:
            if 'cleartextTrafficPermitted="true"' in config_file.read_text(encoding="utf-8", errors="replace"):
                cleartext.append((rel_config, 'cleartextTrafficPermitted="true"'))
        except OSError:
            unread.append(f"the network security config: {rel_config} could not be read")
    for file, setting in cleartext:
        add("MEDIUM", "android-manifest",
            "Cleartext HTTP traffic permitted",
            "App allows cleartext (unencrypted) network traffic, for every host or for the ones "
            "the config lists. Attacker on same network can intercept/modify data.",
            file, 0, setting,
            "Use HTTPS only. Set networkSecurityConfig to block HTTP.")

    # Exported activities
    activities = _open_to_other_apps("activity", "activity-alias")
    sensitive = [a for a in activities if any(x in a.lower() for x in
                ["auth", "login", "payment", "admin", "debug", "settings", "upload", "widget"])]
    if sensitive:
        add("MEDIUM", "android-manifest",
            f"Sensitive exported activities: {', '.join(sensitive)}",
            "Activities whose names suggest auth, payments, or settings are exported with no permission. "
            "Other apps can launch these activities directly.",
            str(manifest_path), 0,
            ", ".join(sensitive),
            "Protect with permissions or set android:exported=\"false\".")

    # Exported receivers
    receivers = _open_to_other_apps("receiver")
    if receivers:
        add("LOW", "android-manifest",
            f"{len(receivers)} exported BroadcastReceiver(s) with no permission",
            "Exported receivers can be triggered by any other app. "
            "If they perform privileged actions, this is a vulnerability.",
            str(manifest_path), 0,
            ", ".join(receivers),
            "Use LocalBroadcastManager or set android:exported=\"false\".")

    _safe_span(logger, span_type="tool", phase="scan", level="RESULT",
               message=f"Manifest scan: {len(FINDINGS) - findings_at_start} findings",
               tool_name="apk_surface_analyzer", tool_category="android",
               target=str(apk_dir),
               params={"scanned": "AndroidManifest.xml"},
               prompt_tokens=_tokens(content),
               completion_tokens=0,
               context_tokens_before=_tokens(content),
               context_tokens_after=_tokens(content),
               tool_output_tokens=0,
               pte_lite=compute_pte_lite(prompt_tokens=_tokens(content),
                                          completion_tokens=0, tool_output_tokens=0,
                                          context_tokens_after=_tokens(content)),
               latency_ms=int((time.time() - start) * 1000),
               input_bytes=len(content.encode()),
               output_bytes=0, success=True)
    return unread


# WebView/intent/crypto rules applied to every smali file. They must be written
# as smali (`Ljava/lang/Runtime;->exec(`), not Java. Module level so a test can
# assert their shape -- in particular that a gap between two calls is bounded,
# because an unbounded `.*` with re.DOTALL is quadratic in file size.
SMALI_PATTERNS = [
    # (regex, severity, surface, title, remediation)
    # The 4000-char window approximates "in the same method" -- far more
    # than one method of smali -- rather than verifying it.
    (r"setJavaScriptEnabled\(Z\)V.{0,4000}?addJavascriptInterface",
     "CRITICAL", "webview-rce",
     "WebView with JavaScript enabled + addJavascriptInterface",
     "Remove addJavascriptInterface or ensure injected objects are safe."),

    (r"addJavascriptInterface",
     "HIGH", "webview-rce",
     "addJavascriptInterface detected — check injected objects",
     "Audit injected Java objects. Remove if not required."),

    (r"Ljava/lang/Runtime;->exec\(",
     "HIGH", "command-injection",
     "Runtime.exec() call — possible command injection",
     "Validate and sanitize all inputs to exec(). Use ProcessBuilder instead."),

    (r"ProcessBuilder",
     "MEDIUM", "command-injection",
     "ProcessBuilder usage — verify input sanitization",
     "Ensure all process arguments come from trusted sources."),

    (r"ClassLoader;->loadClass\(Ljava/lang/String;",
     "HIGH", "code-execution",
     "Dynamic class loading — potential code execution",
     "Verify class names come from trusted sources only."),

    (r"DexClassLoader|PathClassLoader|InMemoryDexClassLoader",
     "HIGH", "code-execution",
     "Dynamic dex/code loading — potential RCE",
     "Ensure loaded DEX comes from app's own assets, not external source."),

    (r"android\.intent\.action\.VIEW(?:(?!\.end method).)*?Landroid/content/Intent;->setData",
     "MEDIUM", "intent-redirect",
     "Intent with VIEW action and setData — possible open redirect",
     "Validate URI scheme and host before dispatching."),

    (r"\.method [^\n]*openFile\(Landroid/net/Uri;[^\n]*Landroid/os/ParcelFileDescriptor;",
     "HIGH", "file-provider",
     "ContentProvider openFile() — verify URI validation",
     "Validate URI parameters. Don't trust user-controlled path components."),

    (r";->startActivity\(Landroid/content/Intent;",
     "MEDIUM", "intent-hijacking",
     "Programmatic startActivity — verify intent destination",
     "Use explicit intents with component names where possible."),

    (r"Landroid/app/PendingIntent;->get(?:Activity|Activities|Broadcast|Service|ForegroundService)\(",
     "MEDIUM", "pendingintent-hijacking",
     "PendingIntent created — verify its intent is explicit and it is immutable",
     "Always use setComponent() or setPackage() on PendingIntents."),

    # The compiler replaces MODE_WORLD_READABLE/WRITEABLE with 1 and 2, so look
    # for that number in the register passed as the mode.
    (r"const/4 ([vp]\d+), 0x[123]\n(?:(?!\.end method|const/4 \1,).){0,400}?"
     r"invoke-\w+(?:/range)? \{[^}\n]*, \1\}, [^\n]*;->(?:getSharedPreferences|openFileOutput)\(Ljava/lang/String;I\)",
     "HIGH", "file-permission",
     "World-readable/writable file or preferences mode — data leakage",
     "Use MODE_PRIVATE. For cross-app sharing, use ContentProvider with permissions."),

    (r"Landroid/webkit/WebView;->evaluateJavascript\(",
     "MEDIUM", "webview-rce",
     "WebView evaluateJavascript — verify JS source",
     "Only evaluate JS from trusted, app-controlled sources."),

    (r"Landroid/database/sqlite/SQLiteDatabase;->rawQuery\(",
     "MEDIUM", "sql-injection",
     "rawQuery call — check that the SQL isn't built from input",
     "Use parameterized queries instead of string concatenation."),

    (r"Lcom/fasterxml/jackson/databind/ObjectMapper;->readValue\(",
     "MEDIUM", "deserialization",
     "Jackson deserialization — verify input source",
     "Don't deserialize untrusted JSON from network or Intent extras."),

    (r"Ljava/lang/reflect/Method;->invoke\(|Lkotlin/reflect/full/",
     "LOW", "reflection",
     "Reflection — increased attack surface",
     "Minimize use of reflection. If needed, validate class names."),

    (r"content://[^\"\n]*\.\./",
     "HIGH", "path-traversal",
     "URI path traversal attempt — content provider may be exploitable",
     "Canonicalize and validate all URI paths before use."),

    (r"file:///data/data/|file:///data/user/",
     "MEDIUM", "file-access",
     "Direct access to app data directory — verify necessity",
     "Use Context methods for data directory access instead of hardcoded paths."),
]


def scan_smali(apk_dir: Path, logger=None, max_files: int = 0,
               max_file_bytes: int = MAX_SMALI_FILE_BYTES) -> list[str]:
    """Scan smali files for vulnerability patterns; returns what was not scanned.

    `max_files` is an optional budget for a quick look; 0 (default) scans every
    smali file in the extracted APK. When a budget stops the scan, the result
    records `truncated` and how many files were left unscanned.

    `max_file_bytes` refuses one pathologically large file instead of stalling
    the whole scan on it; refused files are named in the result as `oversized`.
    Both are reported, never silently applied.
    """
    smali_files = [path for smali_dir in apk_dir.glob("smali*/") for path in smali_dir.rglob("*.smali")]
    if not smali_files:
        return ["the code: there are no smali files"]

    start = time.time()
    total_bytes = 0
    findings_at_start = len(FINDINGS)

    total_files = len(smali_files)
    file_count = 0
    truncated = False
    oversized: list[str] = []
    unreadable: list[str] = []
    seen_hits: set[tuple] = set()
    for smali_file in smali_files:
        if max_files and file_count >= max_files:
            truncated = True
            break
        try:
            rel_path = smali_file.relative_to(apk_dir).as_posix()
            if max_file_bytes and smali_file.stat().st_size > max_file_bytes:
                # Refuse loudly rather than spend minutes of regex on one
                # generated class; the file is named so it can be run alone.
                oversized.append(rel_path)
                print(f"  [apk] SKIPPED {rel_path}: larger than --max-file-bytes "
                      f"({smali_file.stat().st_size} > {max_file_bytes})")
                continue
            content = smali_file.read_text(encoding="utf-8", errors="replace")
            total_bytes += len(content.encode())

            for pattern, severity, surface, title, remediation in SMALI_PATTERNS:
                for m in re.finditer(pattern, content, re.IGNORECASE | re.DOTALL):
                    line_num = content[:m.start()].count("\n") + 1
                    hit = (rel_path, line_num, title)
                    if hit in seen_hits:
                        continue  # same line, same rule: one finding
                    seen_hits.add(hit)
                    snippet = content[max(0, m.start()-40):m.end()+40].strip().replace("\n", " ")
                    add(severity, surface, title, f"{title} in {rel_path}",
                        rel_path, line_num, snippet[:200], remediation)
        except OSError:
            unreadable.append(smali_file.relative_to(apk_dir).as_posix())
            continue
        file_count += 1

    elapsed = int((time.time() - start) * 1000)
    new_findings = len(FINDINGS) - findings_at_start

    _safe_span(logger, span_type="tool", phase="scan", level="RESULT",
               message=(
                   f"Smali scan: {new_findings} findings from {file_count} of {total_files} files"
                   + (" (budget reached; remaining files unscanned)" if truncated else "")
                   + (f"; {len(oversized)} file(s) over the size limit were skipped" if oversized else "")
               ),
               tool_name="apk_surface_analyzer", tool_category="android",
               target=str(apk_dir),
               params={
                   "files_scanned": file_count,
                   "files_total": total_files,
                   "files_unscanned": total_files - file_count,
                   "truncated": truncated,
                   "max_files": max_files,
                   "oversized_skipped": oversized,
                   "unreadable": unreadable,
                   "max_file_bytes": max_file_bytes,
               },
               prompt_tokens=total_bytes // 4,
               completion_tokens=0,
               context_tokens_before=total_bytes // 4,
               context_tokens_after=total_bytes // 4,
               tool_output_tokens=0,
               pte_lite=compute_pte_lite(
                   prompt_tokens=total_bytes // 4,
                   completion_tokens=0, tool_output_tokens=0,
                   context_tokens_after=total_bytes // 4),
               latency_ms=elapsed,
               input_bytes=total_bytes,
               output_bytes=0, success=True)
    print(f"  Code: {file_count} of {total_files} smali files scanned")
    gaps = []
    if truncated:
        gaps.append(f"{total_files - file_count - len(oversized) - len(unreadable)} smali file(s): "
                    f"stopped at --max-smali {max_files}")
    if oversized:
        gaps.append(f"{len(oversized)} smali file(s) over --max-file-bytes {max_file_bytes}: {', '.join(oversized)}")
    if unreadable:
        gaps.append(f"{len(unreadable)} smali file(s) that could not be read: {', '.join(unreadable)}")
    return gaps


def scan_assets(apk_dir: Path, logger=None) -> list[str]:
    """Scan text assets for hardcoded secrets and risky JavaScript; returns what could not be read."""
    assets_dir = apk_dir / "assets"
    if not assets_dir.exists():
        print("  Assets: this app has no assets folder")
        return []

    start = time.time()
    total_bytes = 0
    findings_at_start = len(FINDINGS)

    SECRET_PATTERNS = [
        (r"api[_-]?key['\"]?\s*[:=]\s*['\"][A-Za-z0-9_-]{20,}['\"]",
         "CRITICAL", "secrets",
         "Hardcoded API key detected", "", "Rotate and use secure storage (Android Keystore)."),
        (r"secret['\"]?\s*[:=]\s*['\"][A-Za-z0-9_!-]{16,}['\"]",
         "CRITICAL", "secrets",
         "Hardcoded secret detected", "", "Remove hardcoded secrets. Use Android Keystore or server-side retrieval."),
        (r"password['\"]?\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
         "HIGH", "secrets",
         "Hardcoded password detected", "", "Remove hardcoded passwords."),
        (r"token['\"]?\s*[:=]\s*['\"][A-Za-z0-9_-]{20,}['\"]",
         "HIGH", "secrets",
         "Hardcoded token detected", "", "Use secure token storage."),
        (r"private[_-]?key['\"]?\s*[:=]",
         "CRITICAL", "secrets",
         "Private key hardcoded", "", "Remove immediately. Use secure key storage."),
        (r"-----BEGIN\s+(RSA|DSA|EC|OPENSSH)?\s*PRIVATE\s+KEY-----",
         "CRITICAL", "secrets",
         "Private key material in assets", "", "Remove from APK. Use Android Keystore."),
    ]

    INJECTION_PATTERNS = [
        (r"<script[^>]*src\s*=\s*['\"]https?://",
         "HIGH", "remote-code-injection",
         "External script loaded from asset HTML", "",
         "Never load remote scripts from HTML assets."),
        (r"eval\s*\(", "HIGH", "code-injection",
         "eval() call in JavaScript asset", "",
         "Remove eval(). Use safe alternatives."),
        (r"document\.write\s*\(", "MEDIUM", "xss",
         "document.write() in JavaScript asset", "",
         "Avoid document.write(). Use textContent or innerHTML with sanitization."),
    ]

    searched = 0
    binary = 0
    unreadable: list[str] = []
    for asset_file in assets_dir.rglob("*"):
        if not asset_file.is_file():
            continue
        try:
            content = asset_file.read_bytes()
            total_bytes += len(content)
            rel_path = asset_file.relative_to(apk_dir).as_posix()

            # Text files only for pattern matching
            if b"\x00" in content[:1024]:
                binary += 1
                continue
            text = content.decode("utf-8", errors="replace")
            searched += 1

            for pattern, severity, surface, title, _, remediation in SECRET_PATTERNS + INJECTION_PATTERNS:
                # One finding per distinct value, so a second key in the same file
                # shows up and 500 eval() calls in one bundle stay one line.
                matches = list(re.finditer(pattern, text, re.IGNORECASE))
                first = {m.group(): m for m in reversed(matches)}
                counts = Counter(m.group() for m in matches)
                for value, m in sorted(first.items(), key=lambda item: item[1].start()):
                    times = f" ({counts[value]} times)" if counts[value] > 1 else ""
                    add(severity, surface, title,
                        f"{title} in {rel_path}{times}",
                        rel_path, text.count("\n", 0, m.start()) + 1,
                        text[max(0, m.start()-50):m.end()+50][:200], remediation)

        except OSError:
            unreadable.append(asset_file.relative_to(apk_dir).as_posix())

    print(f"  Assets: {searched} text file(s) searched, {binary} binary file(s) not searched")
    new_findings = len(FINDINGS) - findings_at_start
    _safe_span(logger, span_type="tool", phase="scan", level="RESULT",
               message=f"Asset scan: {new_findings} findings",
               tool_name="apk_surface_analyzer", tool_category="android",
               target=str(apk_dir),
               params={"scanned": "assets/", "searched": searched, "binary_skipped": binary, "unreadable": unreadable},
               prompt_tokens=total_bytes // 4,
               completion_tokens=0,
               context_tokens_before=total_bytes // 4,
               context_tokens_after=total_bytes // 4,
               tool_output_tokens=0,
               pte_lite=compute_pte_lite(prompt_tokens=total_bytes // 4,
                                          completion_tokens=0, tool_output_tokens=0,
                                          context_tokens_after=total_bytes // 4),
               latency_ms=int((time.time() - start) * 1000),
               input_bytes=total_bytes,
               output_bytes=0, success=True)
    return [f"{len(unreadable)} asset(s) that could not be read: {', '.join(unreadable)}"] if unreadable else []


def write_report(program: str, apk_dir: Path, output_dir: Path, logger=None, not_scanned: list[str] = ()) -> list[dict]:
    """Write findings report to output directory."""
    output_dir.mkdir(parents=True, exist_ok=True)

    # Sort by severity
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    sorted_findings = sorted(FINDINGS, key=lambda f: (
        severity_order.get(f.severity, 4), f.fid))

    now = datetime.now()
    today = now.strftime("%d-%m-%Y")
    # With the time, so a second app on the same day doesn't replace this report.
    stem = f"apk_surface_{now.strftime('%d-%m-%Y_%H%M%S')}"

    # Markdown report
    report_path = output_dir / f"{stem}.md"
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(f"# APK Surface Analysis — {program}\n\n")
        f.write(f"**APK:** `{apk_dir}`\n")
        f.write(f"**Date:** {today}\n")
        f.write(f"**Findings:** {len(sorted_findings)}\n\n")
        if not_scanned:
            f.write("**Incomplete, these were not scanned:**\n" + "".join(f"- {gap}\n" for gap in not_scanned) + "\n")

        for finding in sorted_findings:
            f.write(f"---\n\n")
            f.write(f"### [{finding.fid}] {finding.title}\n\n")
            f.write(f"**Severity:** {finding.severity} | **Surface:** {finding.surface}\n\n")
            f.write(f"**File:** `{finding.file}`")
            if finding.line:
                f.write(f":{finding.line}")
            f.write("\n\n")
            f.write(f"**Description:** {finding.description}\n\n")
            if finding.evidence:
                f.write(f"**Evidence:**\n```\n{finding.evidence}\n```\n\n")
            f.write(f"**Remediation:** {finding.remediation}\n\n")

    # JSON output
    json_path = output_dir / f"{stem}.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({"source": str(apk_dir), "not_scanned": list(not_scanned),
                   "findings": [asdict(finding) for finding in sorted_findings]}, f, indent=2)

    # Severity summary
    summary = {sev: sum(1 for f in FINDINGS if f.severity == sev)
               for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    print(f"\n[apk_surface_analyzer] Scan {'INCOMPLETE' if not_scanned else 'complete'}: {len(FINDINGS)} findings")
    print(f"  CRITICAL: {summary.get('CRITICAL', 0)} | HIGH: {summary.get('HIGH', 0)} "
          f"| MEDIUM: {summary.get('MEDIUM', 0)} | LOW: {summary.get('LOW', 0)}")
    print(f"  Report: {report_path}")
    print(f"  JSON: {json_path}")

    _safe_span(logger, span_type="tool", phase="finish", level="RESULT",
               message=f"APK scan complete: {len(FINDINGS)} findings",
               tool_name="apk_surface_analyzer", tool_category="android",
               target=str(apk_dir),
               params={"total": len(FINDINGS), "critical": summary.get("CRITICAL", 0),
                       "high": summary.get("HIGH", 0)},
               success=True)

    return [asdict(f) for f in sorted_findings]


# ── main ─────────────────────────────────────────────────────────────────────
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Search a decoded Android APK for risky smali calls, manifest settings and secrets in assets.",
        epilog="Exit codes: 0 everything was scanned, 3 part of it was not, 1 nothing was scanned.",
    )
    parser.add_argument("program", help="Bug bounty program name")
    parser.add_argument("apk_dir", help="Folder the APK was decoded to with apktool")
    parser.add_argument("--output-dir", help="Override output directory")
    parser.add_argument("--max-smali", type=int, default=0,
                        help="Optional smali file budget for a quick look (default: 0 = scan every file)")
    parser.add_argument("--max-file-bytes", type=int, default=MAX_SMALI_FILE_BYTES,
                        help=f"Skip (and report) one smali file larger than this (default: {MAX_SMALI_FILE_BYTES}; 0 = no limit)")
    args = parser.parse_args(argv)

    program = args.program
    apk_dir = Path(args.apk_dir).expanduser().resolve()

    if not apk_dir.is_dir():
        problem = "is an APK file, not a decoded folder; decode it with apk_prefingerprint.py first" \
            if apk_dir.exists() else "does not exist"
        print(f"[ERROR] nothing was scanned: {apk_dir} {problem}", file=sys.stderr)
        return EXIT_FAILED

    # Determine output dir
    base = Path.home() / "Shared" / "bounty_recon" / program / "ghost"
    output_dir = Path(args.output_dir) if args.output_dir else (base / "reports_source")

    # Logger
    log = None
    if SubagentLogger:
        try:
            log = SubagentLogger("apk_analyzer", program, f"apk_{int(time.time())}")
            log.start(target=str(apk_dir), mode="surface-scan")
        except Exception:
            pass

    print(f"[apk_surface_analyzer] Starting scan of {apk_dir}")
    print(f"[apk_surface_analyzer] Output: {output_dir}")

    manifest_gaps = scan_manifest(apk_dir, log)
    code_gaps = scan_smali(apk_dir, log, max_files=args.max_smali, max_file_bytes=args.max_file_bytes)
    not_scanned = manifest_gaps + code_gaps + scan_assets(apk_dir, log)
    if not (apk_dir / "AndroidManifest.xml").exists() and not any(apk_dir.glob("smali*/")):
        print(f"[ERROR] nothing was scanned: {apk_dir} has no manifest and no smali, so it is not a decoded APK",
              file=sys.stderr)
        return EXIT_FAILED

    write_report(program, apk_dir, output_dir, log, not_scanned)
    for gap in not_scanned:
        print(f"[apk_surface_analyzer] NOT SCANNED: {gap}", file=sys.stderr)

    if log:
        try:
            log.finish(success=not not_scanned)
        except Exception:
            pass

    return EXIT_PARTIAL if not_scanned else 0


if __name__ == "__main__":
    raise SystemExit(main())
