#!/usr/bin/env python3
"""Older pattern-only scan for risky calls; `agents/zero_day_team.py` is the maintained zero-day review.

It reads Python, JavaScript and C/C++ files, matches fixed rules, and can ask
Claude or Codex to weed out false positives. It writes nothing to the ledger.
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import re
import sys
import textwrap
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from typing import Iterable

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scripts.memory_limit import lift as lift_memory_limit

try:
    from subagent_logger import SubagentLogger, compute_pte_lite
except ImportError:  # pragma: no cover
    SubagentLogger = None

    def compute_pte_lite(**kwargs) -> int:
        return (
            int(kwargs.get("prompt_tokens") or 0)
            + int(kwargs.get("completion_tokens") or 0)
            + int(kwargs.get("tool_output_tokens") or 0)
        )

_ZERO_DAY_HUNTER_LOGGER = None


EXIT_ERROR = 2
EXIT_PARTIAL = 3

SEVERITY_ORDER = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}

LANGUAGE_EXTENSIONS = {
    "python": {".py"},
    "javascript": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"},
    "c": {".c", ".h"},
    "cpp": {".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx"},
}

WEB_INPUT_RE = re.compile(
    r"(?:req|request|ctx|context|params|query|body|argv|location|cookie|headers|input)",
    re.IGNORECASE,
)

ROUTE_DECORATORS = {
    "route",
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "options",
    "head",
}

# Downstream agent templates interpolate {program} and {vuln_type}; keep these
# placeholders literal so follow-on agents can generate target-aware comments.


@dataclass(slots=True)
class Finding:
    rule_id: str
    vuln_type: str
    severity: str
    language: str
    file: str
    line: int
    sink: str
    description: str
    exploit_scenario: str
    snippet: str
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "vuln_type": self.vuln_type,
            "severity": self.severity,
            "language": self.language,
            "file": self.file,
            "line": self.line,
            "sink": self.sink,
            "description": self.description,
            "exploit_scenario": self.exploit_scenario,
            "snippet": self.snippet,
            "tags": self.tags,
            "comment_template": "Review {program} for {vuln_type} exposure at this sink.",
        }


@dataclass(slots=True)
class FunctionContext:
    name: str
    route_handler: bool
    user_controlled: set[str]


class PythonAnalyzer(ast.NodeVisitor):
    """AST-backed Python analyzer focused on RCE primitives."""

    def __init__(self, path: Path, source: str):
        self.path = path
        self.source = source
        self.lines = source.splitlines()
        self.findings: list[Finding] = []
        self._dedupe: set[tuple[str, int, str]] = set()
        self._contexts: list[FunctionContext] = []
        self._imports: dict[str, str] = {}

    def analyze(self) -> list[Finding]:
        tree = ast.parse(self.source, filename=str(self.path))
        self.visit(tree)
        return self.findings

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        ctx = self._current_context()
        if ctx and self._expr_uses_user_input(node.value, ctx):
            for target in node.targets:
                for name in self._extract_target_names(target):
                    ctx.user_controlled.add(name)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        ctx = self._current_context()
        if ctx and node.value and self._expr_uses_user_input(node.value, ctx):
            for name in self._extract_target_names(node.target):
                ctx.user_controlled.add(name)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._imports[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            imported_name = f"{module}.{alias.name}".strip(".")
            self._imports[alias.asname or alias.name] = imported_name
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        ctx = self._current_context()
        call_name = self._call_name(node.func)
        if not call_name:
            self.generic_visit(node)
            return

        self._check_python_rce_calls(node, call_name, ctx)
        self.generic_visit(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        route_handler = any(self._is_route_decorator(decorator) for decorator in node.decorator_list)
        user_controlled = {arg.arg for arg in node.args.args}
        if node.args.vararg:
            user_controlled.add(node.args.vararg.arg)
        if node.args.kwarg:
            user_controlled.add(node.args.kwarg.arg)
        if route_handler:
            user_controlled.add("request")

        self._contexts.append(
            FunctionContext(
                name=node.name,
                route_handler=route_handler,
                user_controlled=user_controlled,
            )
        )
        self.generic_visit(node)
        self._contexts.pop()

    def _check_python_rce_calls(
        self,
        node: ast.Call,
        call_name: str,
        ctx: FunctionContext | None,
    ) -> None:
        first_arg = node.args[0] if node.args else None
        arg_is_user_controlled = bool(first_arg is not None and ctx and self._expr_uses_user_input(first_arg, ctx))
        arg_is_dynamic = bool(first_arg is not None and self._is_dynamic_string(first_arg))
        in_route = bool(ctx and ctx.route_handler)
        route_amplified = in_route and (arg_is_user_controlled or arg_is_dynamic)

        if call_name in {"eval", "builtins.eval", "exec", "builtins.exec"}:
            if arg_is_user_controlled or arg_is_dynamic:
                self._add_finding(
                    node=node,
                    rule_id="python-eval-user-input",
                    vuln_type="code_injection",
                    severity="CRITICAL" if route_amplified else "HIGH",
                    sink=call_name,
                    description="Dynamic Python evaluation reaches a web-facing or user-influenced string.",
                    scenario="User-controlled content may be executed as Python code, which can become full server-side RCE.",
                    tags=["python", "rce", "eval", "web-rce" if in_route else "static-analysis"],
                )
            return

        if call_name in {"compile", "builtins.compile", "__import__", "builtins.__import__"}:
            if arg_is_user_controlled or arg_is_dynamic:
                self._add_finding(
                    node=node,
                    rule_id="python-dynamic-import-compile",
                    vuln_type="code_injection",
                    severity="CRITICAL" if in_route else "HIGH",
                    sink=call_name,
                    description="Dynamic code compilation or importing uses a user-controlled string.",
                    scenario="An attacker who can influence module names or compiled source may redirect execution into arbitrary code paths.",
                    tags=["python", "rce", "code-injection"],
                )
            return

        if call_name in {"os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput"}:
            if arg_is_user_controlled or arg_is_dynamic:
                self._add_finding(
                    node=node,
                    rule_id="python-os-command-injection",
                    vuln_type="command_injection",
                    severity="CRITICAL" if route_amplified else "HIGH",
                    sink=call_name,
                    description="OS command execution consumes a dynamic or user-controlled string.",
                    scenario="Unsanitized request data may be interpreted by the shell and lead to arbitrary command execution.",
                    tags=["python", "rce", "command-injection", "web-rce" if in_route else "static-analysis"],
                )
            return

        if call_name in {
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        }:
            shell_true = any(
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            )
            if shell_true and (arg_is_user_controlled or arg_is_dynamic):
                self._add_finding(
                    node=node,
                    rule_id="python-subprocess-shell-true",
                    vuln_type="command_injection",
                    severity="CRITICAL" if route_amplified else "HIGH",
                    sink=call_name,
                    description="`subprocess` is invoked with `shell=True` and a dynamic command source.",
                    scenario="Shell metacharacters in request-controlled arguments may pivot into arbitrary command execution.",
                    tags=["python", "rce", "command-injection", "web-rce" if in_route else "static-analysis"],
                )
            elif shell_true:
                self._add_finding(
                    node=node,
                    rule_id="python-subprocess-shell-true-review",
                    vuln_type="os_command_injection",
                    severity="HIGH",
                    sink=call_name,
                    description="`subprocess` uses `shell=True`; verify the command string never incorporates external input.",
                    scenario="Even indirect string concatenation or future refactors can turn this shell invocation into a reachable command-injection sink.",
                    tags=["python", "rce", "shell-true"],
                )
            return

        if call_name == "pickle.loads":
            self._add_finding(
                node=node,
                rule_id="python-pickle-loads",
                vuln_type="deserialization",
                severity="CRITICAL" if (arg_is_user_controlled or in_route) else "HIGH",
                sink=call_name,
                description="`pickle.loads()` deserializes attacker-influenced bytes.",
                scenario="Python pickle opcodes can trigger object construction and code execution during deserialization.",
                tags=["python", "rce", "deserialization", "web-rce" if in_route else "static-analysis"],
            )
            return

        if call_name == "yaml.load":
            loader_keyword = next((keyword for keyword in node.keywords if keyword.arg == "Loader"), None)
            safe_loader = loader_keyword and "SafeLoader" in ast.unparse(loader_keyword.value)
            if not safe_loader:
                self._add_finding(
                    node=node,
                    rule_id="python-yaml-load-unsafe",
                    vuln_type="deserialization",
                    severity="CRITICAL" if (arg_is_user_controlled or in_route) else "HIGH",
                    sink=call_name,
                    description="`yaml.load()` is used without `SafeLoader`.",
                    scenario="Unsafe YAML constructors may instantiate attacker-chosen objects and reach code execution paths.",
                    tags=["python", "rce", "deserialization"],
                )
            return

        if call_name == "json.loads" and arg_is_user_controlled:
            self._add_finding(
                node=node,
                rule_id="python-json-loads-review",
                vuln_type="deserialization",
                severity="MEDIUM",
                sink=call_name,
                description="`json.loads()` accepts user-controlled data. This is rarely direct RCE but is worth tracing for sink chaining.",
                scenario="Decoded attacker-controlled objects can become dangerous if later passed into `eval`, templates, shell commands, or unsafe deserializers.",
                tags=["python", "deserialization", "review"],
            )
            return

        if call_name in {"flask.render_template_string", "render_template_string"}:
            if arg_is_user_controlled or arg_is_dynamic:
                self._add_finding(
                    node=node,
                    rule_id="python-render-template-string",
                    vuln_type="template_injection",
                    severity="CRITICAL" if route_amplified else "HIGH",
                    sink=call_name,
                    description="Runtime template rendering uses a dynamic string source.",
                    scenario="If template text is attacker-controlled, SSTI may expose server objects and sometimes reach code execution.",
                    tags=["python", "ssti", "web-rce", "template-injection"],
                )

    def _is_route_decorator(self, decorator: ast.AST) -> bool:
        if isinstance(decorator, ast.Call):
            return self._is_route_decorator(decorator.func)
        if isinstance(decorator, ast.Attribute):
            return decorator.attr in ROUTE_DECORATORS
        if isinstance(decorator, ast.Name):
            return decorator.id in ROUTE_DECORATORS
        return False

    def _expr_uses_user_input(self, expr: ast.AST, ctx: FunctionContext) -> bool:
        for node in ast.walk(expr):
            if isinstance(node, ast.Name):
                if node.id in ctx.user_controlled:
                    return True
            elif isinstance(node, ast.Attribute):
                dotted = self._call_name(node)
                if dotted.startswith("request.") or dotted.startswith("flask.request."):
                    return True
                if dotted in {"sys.argv", "sys.stdin", "sys.stdin.readline"}:
                    return True
            elif isinstance(node, ast.Call):
                call_name = self._call_name(node.func)
                if call_name in {
                    "input",
                    "sys.stdin.readline",
                    "request.args.get",
                    "request.form.get",
                    "request.values.get",
                    "request.headers.get",
                    "request.cookies.get",
                    "request.get_json",
                }:
                    return True
        return False

    def _is_dynamic_string(self, expr: ast.AST) -> bool:
        if isinstance(expr, ast.JoinedStr):
            return True
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return True
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            return expr.func.attr == "format"
        return False

    def _extract_target_names(self, target: ast.AST) -> set[str]:
        names: set[str] = set()
        for node in ast.walk(target):
            if isinstance(node, ast.Name):
                names.add(node.id)
        return names

    def _call_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self._imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._call_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def _add_finding(
        self,
        *,
        node: ast.AST,
        rule_id: str,
        vuln_type: str,
        severity: str,
        sink: str,
        description: str,
        scenario: str,
        tags: Iterable[str],
    ) -> None:
        # Scanner-local collector only. Canonical team ledger persistence is
        # owned by zero_day_team/BaseTeam after review, not by this analyzer.
        line = getattr(node, "lineno", 1)
        key = (rule_id, line, sink)
        if key in self._dedupe:
            return
        self._dedupe.add(key)
        snippet = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        self.findings.append(
            Finding(
                rule_id=rule_id,
                vuln_type=vuln_type,
                severity=severity,
                language="python",
                file=str(self.path),
                line=line,
                sink=sink,
                description=description,
                exploit_scenario=scenario,
                snippet=snippet[:240],
                tags=[tag for tag in tags if tag],
            )
        )

    def _current_context(self) -> FunctionContext | None:
        return self._contexts[-1] if self._contexts else None


class ZeroDayHunter:
    """Language-aware static analysis for RCE primitives and memory hazards."""

    def __init__(self, *, severity: str = "MEDIUM", lang: str = "all"):
        self.minimum_severity = severity
        self.lang_filter = lang
        self.not_scanned: list[dict[str, str]] = []

    def scan_file(self, path: Path) -> tuple[int, list[Finding]]:
        language = self._detect_language(path)
        if not language or not self._language_selected(language):
            return 0, []

        source = path.read_text(encoding="utf-8", errors="replace")
        findings: list[Finding]
        if language == "python":
            findings = PythonAnalyzer(path, source).analyze()
        elif language == "javascript":
            findings = self._scan_javascript(path, source)
        else:
            findings = self._scan_c_family(path, source, language)

        return 1, self._filter_findings(findings)

    def scan_directory(self, directory: Path) -> tuple[int, list[Finding]]:
        findings: list[Finding] = []
        files_scanned = 0
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            try:
                scanned, file_findings = self.scan_file(path)
            except Exception as exc:  # one odd file must not lose the rest; it is reported
                self.not_scanned.append({"file": str(path), "error": f"{type(exc).__name__}: {exc}"})
                continue
            files_scanned += scanned
            findings.extend(file_findings)
        return files_scanned, findings

    def build_report(
        self,
        *,
        target: Path,
        files_scanned: int,
        findings: list[Finding],
    ) -> dict[str, object]:
        severity_counts = Counter(finding.severity for finding in findings)
        return {
            "scanner": "zero_day_hunter",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": str(target),
            "files_scanned": files_scanned,
            "not_scanned": self.not_scanned,
            "filters": {
                "severity": self.minimum_severity,
                "lang": self.lang_filter,
            },
            "summary": {
                "finding_count": len(findings),
                "severity_counts": {key: severity_counts.get(key, 0) for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
            },
            "findings": [finding.to_dict() for finding in findings],
        }

    def _language_selected(self, language: str) -> bool:
        return self.lang_filter == "all" or self.lang_filter == language

    def _detect_language(self, path: Path) -> str | None:
        suffix = path.suffix.lower()
        for language, extensions in LANGUAGE_EXTENSIONS.items():
            if suffix in extensions:
                return language
        return None

    def _filter_findings(self, findings: list[Finding]) -> list[Finding]:
        threshold = SEVERITY_ORDER[self.minimum_severity]
        findings = [finding for finding in findings if SEVERITY_ORDER[finding.severity] >= threshold]
        findings.sort(
            key=lambda finding: (
                -SEVERITY_ORDER[finding.severity],
                finding.file,
                finding.line,
                finding.rule_id,
            )
        )
        return findings

    def _scan_javascript(self, path: Path, source: str) -> list[Finding]:
        masked = _mask_c_like_source(source)
        findings: list[Finding] = []
        dedupe: set[tuple[str, int, str]] = set()
        raw_lines = source.splitlines()
        masked_lines = masked.splitlines()

        patterns = [
            (
                "js-eval-user-input",
                "code_injection",
                "CRITICAL",
                re.compile(r"\beval\s*\("),
                "JavaScript `eval()` appears on a live code path.",
                "If request-controlled data reaches `eval()`, it can execute arbitrary server-side or client-side code depending on runtime context.",
                "eval",
                True,
            ),
            (
                "js-function-constructor",
                "code_injection",
                "HIGH",
                re.compile(r"\b(?:new\s+)?Function\s*\("),
                "Dynamic function construction is present.",
                "User-controlled input passed into the Function constructor can become executable code.",
                "Function",
                True,
            ),
            (
                "js-child-process-exec",
                "command_injection",
                "CRITICAL",
                re.compile(r"\bchild_process\.(?:exec|execSync)\s*\("),
                "Node.js command execution API is used.",
                "If attacker input controls any portion of the command string, the host may execute arbitrary shell commands.",
                "child_process.exec",
                True,
            ),
            (
                "js-child-process-shell",
                "command_injection",
                "CRITICAL",
                re.compile(r"\bchild_process\.(?:spawn|spawnSync)\s*\("),
                "Node.js process spawning is present; review for shell-like command composition.",
                "Dynamic arguments or shell options can turn process spawning into a command-injection path.",
                "child_process.spawn",
                True,
            ),
            (
                "js-vm-run",
                "code_injection",
                "CRITICAL",
                re.compile(r"\bvm\.runIn(?:New|This)Context\s*\("),
                "The Node `vm` module executes dynamic code.",
                "Feeding user-controlled strings into VM execution can create a direct code-injection primitive.",
                "vm.runInContext",
                True,
            ),
            (
                "js-template-ssti",
                "template_injection",
                "HIGH",
                re.compile(r"\b(?:twig|nunjucks)\.render(?:String)?\s*\("),
                "Template rendering uses a potentially dynamic template string.",
                "If a request parameter can shape the template body, SSTI may expose server internals or code-execution gadgets.",
                "template.render",
                True,
            ),
            (
                "js-res-render-user-template",
                "template_injection",
                "HIGH",
                re.compile(r"\bres\.render\s*\("),
                "A web handler renders a template path or template name dynamically.",
                "Supplying template names or expressions from request data can open template traversal or SSTI-style execution flows.",
                "res.render",
                True,
            ),
        ]

        for line_no, (raw_line, masked_line) in enumerate(zip(raw_lines, masked_lines), start=1):
            lowered_raw = raw_line.lower()
            for rule_id, vuln_type, severity, pattern, description, scenario, sink, needs_input in patterns:
                if not pattern.search(masked_line):
                    continue
                if needs_input and not WEB_INPUT_RE.search(lowered_raw):
                    if rule_id not in {"js-child-process-shell", "js-template-ssti"}:
                        continue
                if rule_id == "js-child-process-shell" and "shell" not in lowered_raw and not WEB_INPUT_RE.search(lowered_raw):
                    continue
                if rule_id == "js-res-render-user-template" and not WEB_INPUT_RE.search(lowered_raw):
                    continue
                key = (rule_id, line_no, sink)
                if key in dedupe:
                    continue
                dedupe.add(key)
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        vuln_type=vuln_type,
                        severity=severity,
                        language="javascript",
                        file=str(path),
                        line=line_no,
                        sink=sink,
                        description=description,
                        exploit_scenario=scenario,
                        snippet=raw_line.strip()[:240],
                        tags=["javascript", "rce", vuln_type.replace("_", "-")],
                    )
                )

        return findings

    def _scan_c_family(self, path: Path, source: str, language: str) -> list[Finding]:
        masked = _mask_c_like_source(source)
        findings: list[Finding] = []
        raw_lines = source.splitlines()
        masked_lines = masked.splitlines()
        dedupe: set[tuple[str, int, str]] = set()

        def add_finding(
            line_no: int,
            *,
            rule_id: str,
            vuln_type: str,
            severity: str,
            sink: str,
            description: str,
            scenario: str,
        ) -> None:
            # Scanner-local collector only; do not promote raw native-code
            # indicators into the canonical team ledger from this nested helper.
            key = (rule_id, line_no, sink)
            if key in dedupe:
                return
            dedupe.add(key)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    vuln_type=vuln_type,
                    severity=severity,
                    language=language,
                    file=str(path),
                    line=line_no,
                    sink=sink,
                    description=description,
                    exploit_scenario=scenario,
                    snippet=raw_lines[line_no - 1].strip()[:240],
                    tags=[language, "memory-safety", vuln_type.replace("_", "-")],
                )
            )

        freed_vars: dict[str, int] = {}

        for line_no, (raw_line, masked_line) in enumerate(zip(raw_lines, masked_lines), start=1):
            stripped = masked_line.strip()
            if not stripped:
                continue

            if re.search(r"\bgets\s*\(", stripped):
                add_finding(
                    line_no,
                    rule_id="c-gets",
                    vuln_type="buffer_overflow",
                    severity="CRITICAL",
                    sink="gets",
                    description="`gets()` reads unbounded input into a fixed buffer.",
                    scenario="Any oversized input can overrun stack memory and may become code execution on vulnerable builds.",
                )

            for sink_name in ("strcpy", "strcat", "sprintf", "vsprintf"):
                if re.search(rf"\b{sink_name}\s*\(", stripped):
                    add_finding(
                        line_no,
                        rule_id=f"c-{sink_name}",
                        vuln_type="buffer_overflow",
                        severity="HIGH",
                        sink=sink_name,
                        description=f"`{sink_name}()` performs unsafe copying or formatting without inherent bounds enforcement.",
                        scenario="If destination sizing assumptions break, attacker-controlled data can overflow stack or heap buffers.",
                    )

            if re.search(r"\b(?:s|f|v)?scanf\s*\(", stripped) and _scanf_without_width(raw_line):
                add_finding(
                    line_no,
                    rule_id="c-scanf-unbounded",
                    vuln_type="buffer_overflow",
                    severity="HIGH",
                    sink="scanf",
                    description="`scanf`-style input uses `%s` without a field width.",
                    scenario="A long token can exceed the destination buffer and corrupt adjacent memory.",
                )

            if re.search(r"\bmemcpy\s*\(", stripped):
                args = _extract_call_args(raw_line, "memcpy")
                if len(args) >= 3 and _suspicious_length_expression(args[2]):
                    add_finding(
                        line_no,
                        rule_id="c-memcpy-length",
                        vuln_type="buffer_overflow",
                        severity="HIGH",
                        sink="memcpy",
                        description="`memcpy()` uses a length expression that should be checked against the destination capacity.",
                        scenario="If the computed length exceeds the allocated destination, the copy can corrupt memory and become exploitable.",
                    )

            for sink_name, arg_index in (("printf", 0), ("fprintf", 1), ("sprintf", 1), ("snprintf", 2)):
                if re.search(rf"\b{sink_name}\s*\(", stripped):
                    args = _extract_call_args(raw_line, sink_name)
                    if len(args) > arg_index and _looks_non_literal(args[arg_index]):
                        add_finding(
                            line_no,
                            rule_id=f"c-{sink_name}-format-string",
                            vuln_type="format_string",
                            severity="HIGH",
                            sink=sink_name,
                            description=f"`{sink_name}()` appears to use a non-literal format string.",
                            scenario="An attacker-controlled format string can leak memory, write arbitrary values, or redirect execution.",
                        )

            if re.search(r"\balloca\s*\(", stripped) or re.search(r"\b(?:char|wchar_t|uint8_t|int)\s+\w+\s*\[\s*[A-Za-z_]\w*\s*\]", stripped):
                add_finding(
                    line_no,
                    rule_id="c-stack-dynamic-allocation",
                    vuln_type="stack_overflow_indicator",
                    severity="HIGH",
                    sink="stack-allocation",
                    description="Dynamic stack allocation or a variable-length array is present.",
                    scenario="If the size derives from external input or large integers, stack exhaustion or overwrite conditions can follow.",
                )

            if re.search(r"\b(?:malloc|calloc|realloc)\s*\([^)]*[*+][^)]*\)", stripped) or re.search(r"\bnew\s+\w+\s*\[[^\]]*[*+][^\]]*\]", stripped):
                add_finding(
                    line_no,
                    rule_id="c-integer-overflow-allocation",
                    vuln_type="integer_overflow",
                    severity="MEDIUM",
                    sink="allocation-size",
                    description="Allocation size arithmetic is performed inline.",
                    scenario="Unchecked integer overflow can shrink the allocation and set up a later heap overflow during copy or initialization.",
                )

            free_match = re.search(r"\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)", stripped)
            delete_match = re.search(r"\bdelete(?:\s*\[\])?\s+([A-Za-z_]\w*)", stripped)
            if free_match or delete_match:
                var_name = (free_match or delete_match).group(1)
                if var_name in freed_vars:
                    add_finding(
                        line_no,
                        rule_id="c-double-free",
                        vuln_type="double_free",
                        severity="HIGH",
                        sink="free",
                        description=f"`{var_name}` appears to be freed more than once.",
                        scenario="Repeated frees can corrupt allocator metadata and may become a reliable code-execution primitive in native targets.",
                    )
                freed_vars[var_name] = line_no
                continue

            for var_name, free_line in list(freed_vars.items()):
                if re.search(rf"\b{re.escape(var_name)}\s*=", stripped):
                    freed_vars.pop(var_name, None)
                    continue
                if re.search(rf"\b{re.escape(var_name)}\b", stripped) and not re.search(r"\bNULL\b|\bnullptr\b", stripped):
                    add_finding(
                        line_no,
                        rule_id="c-use-after-free",
                        vuln_type="use_after_free",
                        severity="HIGH",
                        sink=var_name,
                        description=f"`{var_name}` is referenced after being released at line {free_line}.",
                        scenario="Using a dangling pointer can corrupt reused heap objects or redirect control flow through stale memory.",
                    )
                    freed_vars.pop(var_name, None)

        return findings


def _mask_c_like_source(source: str) -> str:
    """Blank comments and strings while preserving line numbers."""

    result: list[str] = []
    i = 0
    state = "code"
    quote = ""
    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""

        if state == "code":
            if ch == "/" and nxt == "/":
                result.extend("  ")
                i += 2
                state = "line_comment"
                continue
            if ch == "/" and nxt == "*":
                result.extend("  ")
                i += 2
                state = "block_comment"
                continue
            if ch in {"'", '"', "`"}:
                result.append(" ")
                i += 1
                quote = ch
                state = "string"
                continue
            result.append(ch)
            i += 1
            continue

        if state == "line_comment":
            if ch == "\n":
                result.append("\n")
                state = "code"
            else:
                result.append(" ")
            i += 1
            continue

        if state == "block_comment":
            if ch == "*" and nxt == "/":
                result.extend("  ")
                i += 2
                state = "code"
            else:
                result.append("\n" if ch == "\n" else " ")
                i += 1
            continue

        if state == "string":
            if ch == "\\":
                result.append(" ")
                if nxt:
                    result.append(" " if nxt != "\n" else "\n")
                i += 2
                continue
            # Only a template string runs past its line. An apostrophe in text
            # (JSX "Don't") would otherwise hide the code below it.
            if ch == quote or (ch == "\n" and quote != "`"):
                result.append("\n" if ch == "\n" else " ")
                i += 1
                state = "code"
                quote = ""
                continue
            result.append("\n" if ch == "\n" else " ")
            i += 1

    return "".join(result)


def _extract_call_args(line: str, function_name: str) -> list[str]:
    match = re.search(rf"\b{re.escape(function_name)}\s*\(", line)
    if not match:
        return []

    args: list[str] = []
    current: list[str] = []
    depth = 1
    i = match.end()
    in_string = False
    quote = ""

    while i < len(line):
        ch = line[i]
        if in_string:
            current.append(ch)
            if ch == "\\" and i + 1 < len(line):
                current.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                in_string = False
                quote = ""
            i += 1
            continue

        if ch in {"'", '"'}:
            in_string = True
            quote = ch
            current.append(ch)
            i += 1
            continue

        if ch == "(":
            depth += 1
            current.append(ch)
            i += 1
            continue

        if ch == ")":
            depth -= 1
            if depth == 0:
                fragment = "".join(current).strip()
                if fragment:
                    args.append(fragment)
                break
            current.append(ch)
            i += 1
            continue

        if ch == "," and depth == 1:
            args.append("".join(current).strip())
            current = []
            i += 1
            continue

        current.append(ch)
        i += 1

    return args


def _scanf_without_width(line: str) -> bool:
    for function_name, format_index in (("scanf", 0), ("fscanf", 1), ("sscanf", 1)):
        args = _extract_call_args(line, function_name)
        if not args:
            continue
        if len(args) <= format_index:
            return False
        format_arg = args[format_index]
        return "%s" in format_arg and not re.search(r"%\d+s", format_arg)
    return False


def _suspicious_length_expression(expr: str) -> bool:
    normalized = expr.replace(" ", "")
    if "sizeof" in normalized and any(token in normalized for token in ("dest", "dst", "buf", "buffer")):
        return False
    return bool(re.search(r"(?:len|size|count|argc|argv|input|user|strlen|\*)", normalized, re.IGNORECASE))


def _looks_non_literal(expr: str) -> bool:
    expr = expr.strip()
    if not expr:
        return False
    return not (expr.startswith('"') and expr.endswith('"')) and not (expr.startswith("'") and expr.endswith("'"))


def _estimate_tokens_from_text(text: str | bytes | None) -> int:
    if text is None:
        return 0
    if isinstance(text, bytes):
        size = len(text)
    else:
        size = len(str(text).encode("utf-8", errors="replace"))
    return max(0, math.ceil(size / 4))


def _safe_log_span(**fields) -> None:
    if _ZERO_DAY_HUNTER_LOGGER is None:
        return
    try:
        _ZERO_DAY_HUNTER_LOGGER.log_span(**fields)
    except Exception:
        pass


MODEL_COMMANDS = {
    "claude": ["claude", "--print"],
    "codex": ["codex", "exec", "-s", "read-only", "--skip-git-repo-check", "-"],
}


def _ask_model(prompt: str, choice: str, timeout: int = 120) -> tuple[str | None, str]:
    """Ask Claude, Codex, or with "auto" Claude and then Codex; returns (answer, model or why there is none)."""
    problems = []
    for name in ("claude", "codex") if choice == "auto" else (choice,):
        answer, problem = _model_gate(name, prompt, timeout)
        if answer:
            return answer, name
        problems.append(f"{name}: {problem}")
    return None, "; ".join(problems)


def _model_gate(name: str, prompt: str, timeout: int) -> tuple[str | None, str]:
    """Run one prompt through a model CLI; returns (answer, what went wrong)."""
    import subprocess

    _context_tokens_before = _estimate_tokens_from_text(prompt)
    _start = time.time()
    try:
        result = subprocess.run(
            MODEL_COMMANDS[name],
            input=prompt,  # not an argument: Linux refuses one over 128 KB
            preexec_fn=lift_memory_limit if name == "claude" else None,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        response_text = result.stdout or result.stderr or ""
        _duration = int((time.time() - _start) * 1000)
        _prompt_tokens = _context_tokens_before
        _completion_tokens = _estimate_tokens_from_text(response_text)
        _context_tokens_after = _context_tokens_before + _completion_tokens
        _output_bytes = len(response_text.encode("utf-8", errors="replace"))
        _tool_output_tokens = max(0, math.ceil(_output_bytes / 4))
        _safe_log_span(
            span_type="model",
            level="STEP",
            message=f"Model call: {name}",
            model_name=name,
            prompt_tokens=_prompt_tokens,
            completion_tokens=_completion_tokens,
            context_tokens_before=_context_tokens_before,
            context_tokens_after=_context_tokens_after,
            tool_output_tokens=_tool_output_tokens,
            pte_lite=compute_pte_lite(
                prompt_tokens=_prompt_tokens,
                completion_tokens=_completion_tokens,
                tool_output_tokens=_tool_output_tokens,
                context_tokens_after=_context_tokens_after,
            ),
            latency_ms=_duration,
            output_bytes=_output_bytes,
            success=result.returncode == 0,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip(), ""
        return None, f"exit code {result.returncode}" if result.returncode else "empty answer"
    except subprocess.TimeoutExpired:
        return None, f"no answer after {timeout}s"
    except OSError as exc:
        return None, str(exc)


def _run_ai_gate(
    findings: list[Finding],
    gate_model: str,
    task: str,
) -> tuple[list[Finding], dict[str, object]]:
    """Ask a model which findings are false positives; returns the rest and what the gate did.

    Only a finding the model rejects by its own id is dropped. One it does not
    mention stays in, counted as unreviewed.
    """
    findings_json = json.dumps([{"id": index, **f.to_dict()} for index, f in enumerate(findings, 1)], indent=2)

    prompt = (
        f"You are a security research gatekeeper. Review the following static analysis findings.\n"
        f"Task: {task}\n\n"
        f"Findings (JSON):\n{findings_json}\n\n"
        "Answer with one line for each finding, using its id:\n"
        "  [VALID] Id=1 — brief validation comment\n"
        "  [REJECT] Id=2 — brief reason for rejection as false positive\n"
    )

    response, model = _ask_model(prompt, gate_model)
    if response is None:
        return findings, {"model": "none", "filter_applied": False, "error": model}

    verdicts: dict[int, str] = {}
    comments: list[str] = []
    for line in response.splitlines():
        line = line.strip()
        match = re.match(r"\W*(VALID|REJECT)\W+Id\s*=\s*(\d+)\b", line, re.IGNORECASE)
        if match and 1 <= int(match.group(2)) <= len(findings):
            verdicts[int(match.group(2))] = match.group(1).upper()
            comments.append(line)
    if not verdicts:
        return findings, {"model": model, "filter_applied": False, "error": "the answer held no verdicts"}
    kept = [f for index, f in enumerate(findings, 1) if verdicts.get(index) != "REJECT"]
    return kept, {
        "model": model,
        "filter_applied": True,
        "original_count": len(findings),
        "filtered_count": len(kept),
        "unreviewed_count": len(findings) - len(verdicts),
        "rejected": [f"{findings[index - 1].rule_id} {findings[index - 1].file}:{findings[index - 1].line}"
                     for index, verdict in sorted(verdicts.items()) if verdict == "REJECT"],
        "comments": comments,
    }


def _finding_key(finding: Finding) -> tuple[str, str, int]:
    return finding.rule_id, finding.file, finding.line


def _generate_poc(
    findings: list[Finding],
    poc_model: str,
    program: str,
) -> dict[tuple[str, str, int], dict]:
    """
    For each validated finding, have the AI model assess real impact and generate a PoC.
    Returns dict mapping _finding_key(finding) -> poc_result.
    """
    poc_results: dict[tuple[str, str, int], dict] = {}

    for finding in findings:
        prompt = (
            f"You are analyzing a possible vulnerability in {program}, reported by a pattern scan.\n\n"
            f"Finding:\n"
            f"  Rule: {finding.rule_id}\n"
            f"  Type: {finding.vuln_type}\n"
            f"  Severity: {finding.severity}\n"
            f"  File: {finding.file}:{finding.line}\n"
            f"  Sink: {finding.sink}\n"
            f"  Description: {finding.description}\n"
            f"  Exploit scenario: {finding.exploit_scenario}\n"
            f"  Code snippet:\n{finding.snippet}\n\n"
            "Assess this vulnerability:\n"
            "1. Can an attacker actually reach and exploit this in a running application?\n"
            "2. What can the attacker actually do (impact)?\n"
            "3. Generate a concrete PoC snippet or attack scenario.\n"
            "4. Should the severity be escalated or de-escalated based on real-world exploitability?\n\n"
            "Respond with:\n"
            "  CONFIRMED: yes/no\n"
            "  IMPACT: [one line description of real attacker impact]\n"
            "  POC: [code snippet or attack scenario]\n"
            "  SEVERITY_OVERRIDE: CRITICAL|HIGH|MEDIUM|LOW|none\n"
        )

        response, model_used = _ask_model(prompt, poc_model, timeout=180)

        result = {
            "confirmed": False,
            "impact_statement": "Unable to confirm real-world exploitability.",
            "poc_snippet": "",
            "severity_override": None,
            "model_used": model_used if response else "none",
            **({} if response else {"error": model_used}),
        }

        if response:
            confirmed = False
            impact = ""
            poc = ""
            override = None
            in_poc = False

            for raw_line in response.splitlines():
                line = raw_line.strip()
                if in_poc and not line.startswith(("CONFIRMED:", "IMPACT:", "SEVERITY_OVERRIDE:")):
                    poc += f"\n{raw_line}"
                    continue
                in_poc = line.startswith("POC:")
                if line.startswith("CONFIRMED:"):
                    confirmed = "yes" in line.lower()
                elif line.startswith("IMPACT:"):
                    impact = line[len("IMPACT:"):].strip()
                elif line.startswith("POC:"):
                    poc = line[len("POC:"):].strip()
                elif line.startswith("SEVERITY_OVERRIDE:"):
                    val = line[len("SEVERITY_OVERRIDE:"):].strip().lower()
                    if val in ("critical", "high", "medium", "low"):
                        override = val.upper()
                    else:
                        override = None

            result = {
                "confirmed": confirmed,
                "impact_statement": impact or result["impact_statement"],
                "poc_snippet": poc.strip(),
                "severity_override": override,
                "model_used": model_used,
            }

        poc_results[_finding_key(finding)] = result

    return poc_results


def _write_report(
    findings: list[Finding],
    output_path: Path,
    program: str,
    gate_model: str,
    poc_results: dict[tuple[str, str, int], dict] | None = None,
    not_scanned: list[dict[str, str]] = (),
) -> None:
    """Write a human-readable markdown report, optionally including PoC details."""
    lines = [
        f"# Zero-Day Hunter Report — {program}",
        "",
        f"**Scanner:** zero_day_hunter",
        f"**AI Gate:** {gate_model}",
        f"**Findings:** {len(findings)}",
        "",
    ]
    if not_scanned:
        lines += ["**Incomplete, these files were not scanned:**",
                  *(f"- `{item['file']}`: {item['error']}" for item in not_scanned), ""]

    by_severity = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": []}
    for f in findings:
        by_severity[f.severity].append(f)

    finding_counter = 0
    for severity in by_severity:
        if not by_severity[severity]:
            continue
        lines.append(f"## {severity} — {len(by_severity[severity])} findings")
        lines.append("")
        for finding in by_severity[severity]:
            finding_counter += 1
            fid = f"F{finding_counter:02d}"
            poc = poc_results.get(_finding_key(finding)) if poc_results else None
            confirmed_tag = f" **[judged real by {poc['model_used']}, not reproduced]**" if (poc and poc.get("confirmed")) else ""
            lines.append(f"### {fid} — {finding.file}:{finding.line}{confirmed_tag}")
            lines.append(f"**Rule:** `{finding.rule_id}`")
            lines.append(f"**Type:** {finding.vuln_type}")
            lines.append(f"**Sink:** `{finding.sink}`")
            lines.append(f"**Description:** {finding.description}")
            lines.append(f"**Exploit scenario:** {finding.exploit_scenario}")
            if finding.snippet:
                lines.append(f"```\n{finding.snippet}\n```")
            if poc:
                if poc.get("confirmed"):
                    lines.append(f"**Impact:** {poc.get('impact_statement', 'Confirmed')}")
                if poc.get("poc_snippet"):
                    lines.append("")
                    lines.append("**PoC:**")
                    lines.append(f"```\n{poc['poc_snippet']}\n```")
                if poc.get("severity_override"):
                    lines.append(f"**Severity set by the model:** {poc['severity_override']} (the rule said {poc.get('rule_severity', '?')})")
            lines.append("")

    output_path.write_text("\n".join(lines), encoding="utf-8")


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=textwrap.dedent(
            """\
            Older pattern-only scan for code-execution bugs in source code.
            For a full review use agents/zero_day_team.py.

            Detects:
              - Command and code injection primitives
              - Unsafe deserialization and template execution
              - Native memory-safety patterns that commonly lead to RCE

            AI GATE (default: auto-enabled):
              The AI gate runs automatically by default -- it validates each finding
              through Claude (primary) or Codex (fallback), generates PoCs for confirmed
              vulnerabilities, and adjusts severity based on real-world exploitability.
              Use --no-validate to disable the gate entirely.

            Exit codes: 0 nothing found, 1 findings, 2 nothing was scanned,
            3 some files could not be scanned (the rest are in the output).
            """
        ),
        epilog=textwrap.dedent(
            """\
            Examples:
              bbh agents/zero_day_hunter.py --file app.py
              bbh agents/zero_day_hunter.py --dir src --severity HIGH --lang python
              bbh agents/zero_day_hunter.py --dir . --output findings.json
              bbh agents/zero_day_hunter.py --dir . --gate-model auto --report report.md
              bbh agents/zero_day_hunter.py --dir . --no-validate  # disable AI gate
            """
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--file", help="Single file to analyze")
    target_group.add_argument("--dir", help="Directory to scan recursively")
    parser.add_argument(
        "--severity",
        choices=("CRITICAL", "HIGH", "MEDIUM"),
        default="MEDIUM",
        help="Minimum severity to include in output",
    )
    parser.add_argument(
        "--lang",
        choices=("c", "cpp", "python", "javascript", "all"),
        default="all",
        help="Restrict analysis to a language family",
    )
    parser.add_argument("--output", help="Write JSON results to a file")
    parser.add_argument(
        "--gate-model",
        choices=("claude", "codex", "auto"),
        default="auto",
        help="AI model for gating/validation: claude (primary), codex (fallback), auto (try claude then fall back to codex). Default: auto",
    )
    parser.add_argument(
        "--no-validate",
        action="store_true",
        help="Disable AI gate — skip validation, PoC generation, and severity adjustment",
    )
    parser.add_argument(
        "--poc-model",
        choices=("claude", "codex", "auto"),
        default=None,
        help="AI model for PoC generation and impact confirmation. Default: same as gate-model",
    )
    parser.add_argument(
        "--min-poc-severity",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default="HIGH",
        help="Minimum severity to run PoC generation on. Default: HIGH",
    )
    parser.add_argument(
        "--report",
        metavar="PATH",
        help="Write a human-readable markdown report",
    )
    parser.add_argument(
        "--program",
        default="unknown",
        help="Bug bounty program name for report header",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    global _ZERO_DAY_HUNTER_LOGGER
    args = _parse_args(argv or sys.argv[1:])
    if SubagentLogger is not None:
        try:
            _ZERO_DAY_HUNTER_LOGGER = SubagentLogger(
                "zero_day_hunter",
                args.program or "unknown",
                f"zdh_{int(time.time())}",
            )
            _ZERO_DAY_HUNTER_LOGGER.start(target=args.file or args.dir or "unknown")
        except Exception:
            _ZERO_DAY_HUNTER_LOGGER = None
    hunter = ZeroDayHunter(severity=args.severity, lang=args.lang)

    try:
        if args.file:
            target = Path(args.file).expanduser().resolve()
            if not target.is_file():
                raise FileNotFoundError(f"File not found: {target}")
            files_scanned, findings = hunter.scan_file(target)
        else:
            target = Path(args.dir).expanduser().resolve()
            if not target.is_dir():
                raise NotADirectoryError(f"Directory not found: {target}")
            files_scanned, findings = hunter.scan_directory(target)
    except Exception as exc:
        print(json.dumps({"error": str(exc), "exit_code": EXIT_ERROR}, indent=2), file=sys.stderr)
        return EXIT_ERROR
    if not files_scanned:
        reason = f"nothing was scanned: {target} has no readable source file for --lang {args.lang}"
        print(json.dumps({"error": reason, "not_scanned": hunter.not_scanned, "exit_code": EXIT_ERROR}, indent=2),
              file=sys.stderr)
        return EXIT_ERROR

    ai_gate: dict[str, object] = {"model": "none", "filter_applied": False}
    poc_generation: dict[str, object] | None = None
    poc_results: dict[tuple[str, str, int], dict] = {}

    # AI gate: auto-enabled unless --no-validate is set
    if not args.no_validate and findings:
        gate_task = (
            f"Validate zero-day RCE findings from {target.name} for program {args.program or 'unknown'}. "
            "Mark each as [VALID] if exploitable in a real attack scenario, [REJECT] if likely false positive. "
            "Focus on whether user-controlled input can reach the sink in a running application."
        )
        findings, ai_gate = _run_ai_gate(findings, args.gate_model, gate_task)
        if ai_gate.get("error"):
            print(f"WARNING: the AI gate did not run, so these findings are unreviewed: {ai_gate['error']}", file=sys.stderr)

        # PoC generation for HIGH+ findings that passed the gate
        if findings and not ai_gate.get("error"):
            poc_threshold = SEVERITY_ORDER[args.min_poc_severity]
            poc_eligible = [
                f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= poc_threshold
            ]
            if poc_eligible:
                poc_model = args.poc_model or args.gate_model
                poc_results = _generate_poc(poc_eligible, poc_model, args.program or "unknown")

                # Apply severity overrides
                for finding in findings:
                    poc = poc_results.get(_finding_key(finding))
                    if poc and poc.get("severity_override"):
                        poc["rule_severity"] = finding.severity
                        finding.severity = poc["severity_override"]

                poc_generation = {
                    "model": poc_model,
                    "findings_generated": sum(1 for r in poc_results.values() if "error" not in r),
                    "unanswered_count": sum(1 for r in poc_results.values() if "error" in r),
                    "confirmed_count": sum(1 for r in poc_results.values() if r.get("confirmed")),
                }

    # Built after the gate, so the findings and counts are the ones that passed it.
    report = hunter.build_report(target=target, files_scanned=files_scanned, findings=findings)
    for finding, entry in zip(findings, report["findings"]):
        if poc := poc_results.get(_finding_key(finding)):
            entry["poc"] = poc
    report["ai_gate"] = ai_gate
    if poc_generation:
        report["poc_generation"] = poc_generation

    # Write human-readable report
    if args.report:
        report_path = Path(args.report).expanduser().resolve()
        _write_report(findings, report_path, args.program or "unknown",
                      str(ai_gate["model"]) if ai_gate["filter_applied"] else "not run",
                      poc_results or None, hunter.not_scanned)
        report["report_path"] = str(report_path)

    # Write JSON output
    if args.output:
        output_path = Path(args.output).expanduser().resolve()
        output_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    for finding in findings:
        _safe_log_span(
            span_type="finding",
            level="RESULT",
            message=f"Finding: {finding.rule_id}",
            finding_fid=f"zero-day-hunter:{finding.rule_id}:{finding.file}:{finding.line}",
            review_tier=finding.severity,
            duplicate=False,
            finding_reward=0,
            allocated_pte_lite=0,
        )

    print(json.dumps(report, indent=2))
    for item in hunter.not_scanned:
        print(f"NOT SCANNED: {item['file']}: {item['error']}", file=sys.stderr)
    if hunter.not_scanned:
        return EXIT_PARTIAL
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
