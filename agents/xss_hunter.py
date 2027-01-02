"""Scan one URL's parameters for reflected XSS with payloads chosen for each context.

Exit codes: 0 candidates found, 1 none, 2 the target never answered so nothing was measured.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import html
import json
import math
import sys
from pathlib import Path

import re
import time
from typing import Iterable
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit, urlunsplit
from uuid import uuid4

import httpx
try:
    from agents.rate_limiter import RateLimiter, DEFAULT_TARGET_RPS, DEFAULT_PAYLOAD_RPS
except ImportError:  # pragma: no cover - standalone script path
    try:
        from rate_limiter import RateLimiter, DEFAULT_TARGET_RPS, DEFAULT_PAYLOAD_RPS
    except ImportError:
        RateLimiter = None
        DEFAULT_TARGET_RPS = 15.0
        DEFAULT_PAYLOAD_RPS = 15.0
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

try:
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover
    BeautifulSoup = None

try:
    from .bypass_generator import BypassGenerator
    from .context_detector import ContextDetector, ContextType, InjectionContext
    from .deep_mode_agent import Attempt, DeepModeAgent
    from .framework_fingerprinter import FrameworkFingerprinter, FrameworkInfo
    from .js_literal_context import literal_at
    from .payload_sets import get_payloads_for_context
    from .sink_detector import Sink, SinkDetector
except ImportError:  # pragma: no cover
    from bypass_generator import BypassGenerator
    from context_detector import ContextDetector, ContextType, InjectionContext
    from deep_mode_agent import Attempt, DeepModeAgent
    from framework_fingerprinter import FrameworkFingerprinter, FrameworkInfo
    from js_literal_context import literal_at
    from payload_sets import get_payloads_for_context
    from sink_detector import Sink, SinkDetector


@dataclass
class ScanResult:
    url: str
    param: str
    payload: str
    reflected: bool
    blocked: bool
    truncated: bool
    likely_executable: bool
    status_code: int
    context: str
    sink: str = ""
    filter_type: str = "NO_BLOCK"
    response_evidence: str = ""
    reflected_fragment: str = ""


@dataclass
class XSSFinding:
    type: str
    url: str
    param: str
    payload: str
    context: str
    sink: str
    poc: str
    severity: str
    response_evidence: str


class XSSHunter:
    """Main XSS testing harness."""

    def __init__(self, target_url: str, params: dict | None = None, program: str | None = None, rate_limit: float = DEFAULT_PAYLOAD_RPS, scan_depth: str = "shallow"):
        self.target_url = target_url
        self.params = self._normalize_params(params)
        self.program = program or "adhoc"
        # Volume is bounded by pace, not by truncating what the hunt looks at.
        # The limiter carries 429/Retry-After backoff; the sleep is the fallback
        # when rate_limiter cannot be imported from a standalone script path.
        # The default is the same 15 rps ceiling as reads; pass a lower
        # --rate-limit for a program limit or state-changing/fragile flow.
        self.rate_limit = rate_limit
        self._request_delay = 1.0 / max(rate_limit, 0.1)
        self._limiter = (
            RateLimiter(requests_per_second=rate_limit, burst=max(2, int(rate_limit * 2)))
            if RateLimiter is not None
            else None
        )
        self.scan_depth = scan_depth
        self.session = httpx.Client(
            timeout=30,
            follow_redirects=True,
            headers={"User-Agent": "XSSHunter/1.0"},
        )
        self.framework: FrameworkInfo | None = None
        self.context: InjectionContext | None = None
        self.sinks: list[Sink] = []
        self.findings: list[XSSFinding] = []
        # What the scan asked for and did not get, so a thin result can say so.
        self.payloads_sent = 0
        self.refused: Counter[int] = Counter()  # 4xx/5xx answers that echoed nothing, by status
        self.errors: list[dict] = []

        self.context_detector = ContextDetector()
        self.framework_fingerprinter = FrameworkFingerprinter()
        self.sink_detector = SinkDetector()
        self.bypass_generator = BypassGenerator()
        self.deep_mode_agent = DeepModeAgent()
        self.log = None
        if SubagentLogger is not None:
            try:
                self.log = SubagentLogger("xss_hunter", self.program, f"xss_{uuid4().hex[:8]}")
                self.log.start(target=self.target_url)
            except Exception:
                self.log = None

        self._baseline_response: httpx.Response | None = None
        self._base_params = self._extract_url_params()
        if self.params:
            self._base_params.update(self.params)

    def scan(self, mode: str = "standard") -> list[XSSFinding]:
        """Run the XSS scan."""
        self.findings, self.payloads_sent, self.refused, self.errors = [], 0, Counter(), []
        self._baseline_response = self._make_request(self._base_params)
        self._baseline_response.raise_for_status()  # no page to compare against: nothing can be measured
        self.framework = self.framework_fingerprinter.fingerprint(self._baseline_response)
        self.sinks = self._collect_sinks(self._baseline_response)

        try:
            findings = self._deep_scan() if mode == "deep" else self._standard_scan()
        except BaseException as exc:
            self.errors.append({"stage": "scan stopped early", "error": f"{type(exc).__name__}: {exc}"})
            self._save_outputs(self.findings, mode)
            raise

        self._save_outputs(findings, mode)
        return findings

    def status(self) -> str:
        """How much of the scan got an answer; `not measured` when none of it did."""
        lost = sum(self.refused.values()) + sum("payload" in e for e in self.errors)
        if not self.payloads_sent or lost >= self.payloads_sent:
            return "not measured"
        return f"incomplete ({self.payloads_sent - lost} of {self.payloads_sent} payloads answered)" if lost or self.errors else "complete"

    def _baseline_for(self, param: str) -> tuple[httpx.Response, InjectionContext] | None:
        """A fresh baseline and the marker context for one parameter, or None when it cannot be probed."""
        try:
            baseline = self._make_request(self._base_params)
            if baseline.is_error:
                baseline = self._baseline_response
            return baseline, self._probe_param(param, baseline)
        except httpx.HTTPError as exc:
            self.errors.append({"stage": "probe", "param": param, "error": f"{type(exc).__name__}: {exc}"})
            return None

    def _try_payload(self, param: str, payload: str, baseline: httpx.Response) -> ScanResult | None:
        """One payload that fails must not end the scan."""
        self.payloads_sent += 1
        try:
            result = self._submit_payload_for_param(param, payload, baseline)
        except httpx.HTTPError as exc:
            self.errors.append({"stage": "payload", "param": param, "payload": payload,
                                "error": f"{type(exc).__name__}: {exc}"})
            return None
        if result.status_code >= 400 and not result.reflected:
            self.refused[result.status_code] += 1
        return result

    def _standard_scan(self) -> list[XSSFinding]:
        """Standard scan: probe reflection and apply context payload sets."""
        findings = self.findings
        for param in self._scan_params():
            probed = self._baseline_for(param)
            if probed is None:
                continue
            baseline, context = probed
            self.context = context

            payloads = get_payloads_for_context(context.type)
            for payload in payloads:
                result = self._try_payload(param, payload, baseline)
                if result is not None and self._is_finding(result):
                    findings.append(self._build_finding(result))

        self.findings = self._dedupe_findings(findings)
        return self.findings

    def _deep_scan(self) -> list[XSSFinding]:
        """Deep scan: AI-driven contextual analysis."""
        findings = self.findings
        for param in self._scan_params():
            probed = self._baseline_for(param)
            if probed is None:
                continue
            baseline, context = probed
            self.context = context

            attempts: list[Attempt] = []
            standard_payloads = get_payloads_for_context(context.type)
            for payload in standard_payloads:
                result = self._try_payload(param, payload, baseline)
                if result is None:
                    continue
                attempts.append(self._attempt_from_result(result))
                if self._is_finding(result):
                    findings.append(self._build_finding(result))

            _model_start = time.time()
            bypass_payload = asyncio.run(
                self.deep_mode_agent.analyze(
                    target=self.target_url,
                    framework=self.framework or FrameworkInfo(name="vanilla"),
                    context=context,
                    sinks=self.sinks,
                    attempt_history=attempts,
                )
            )
            try:
                response_text = json.dumps(getattr(bypass_payload, "payloads", []), sort_keys=True)
                prompt_basis = json.dumps(
                    {
                        "target": self.target_url,
                        "framework": getattr(self.framework, "name", "unknown"),
                        "context": getattr(context, "type", ""),
                        "sinks": [getattr(sink, "name", "") for sink in self.sinks],
                        "attempts": [asdict(attempt) for attempt in attempts],
                    },
                    sort_keys=True,
                    default=str,
                )
                prompt_tokens = max(0, math.ceil(len(prompt_basis.encode("utf-8", errors="replace")) / 4))
                completion_tokens = max(0, math.ceil(len(response_text.encode("utf-8", errors="replace")) / 4))
                output_bytes = len(response_text.encode("utf-8", errors="replace"))
                tool_output_tokens = max(0, math.ceil(output_bytes / 4))
                if self.log is not None:
                    self.log.log_span(
                        span_type="model",
                        level="STEP",
                        message="Model call: deep_mode_agent",
                        model_name="deep_mode_agent",
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        context_tokens_before=prompt_tokens,
                        context_tokens_after=prompt_tokens + completion_tokens,
                        tool_output_tokens=tool_output_tokens,
                        pte_lite=compute_pte_lite(
                            prompt_tokens=prompt_tokens,
                            completion_tokens=completion_tokens,
                            tool_output_tokens=tool_output_tokens,
                            context_tokens_after=prompt_tokens + completion_tokens,
                        ),
                        output_bytes=output_bytes,
                        latency_ms=int((time.time() - _model_start) * 1000),
                        success=True,
                    )
            except Exception:
                pass

            for payload in bypass_payload.payloads:
                result = self._try_payload(param, payload, baseline)
                if result is None:
                    continue
                attempts.append(self._attempt_from_result(result))
                if self._is_finding(result):
                    findings.append(self._build_finding(result, finding_type="dom" if self._dom_style_sink(result.sink) else "reflected"))

        self.findings = self._dedupe_findings(findings)
        return self.findings

    def submit_payload(self, payload: str, context: str, param: str | None = None) -> ScanResult:
        """Submit a single payload and return reflection/blocking metadata."""
        param_name = param or next(iter(self._scan_params()), "q")
        baseline = self._baseline_response or self._make_request(self._base_params)
        return self._submit_payload_for_param(param_name, payload, baseline, context_hint=context)

    def close(self) -> None:
        self.session.close()

    def _probe_param(self, param: str, baseline: httpx.Response) -> InjectionContext:
        marker = f"XSSHUNTER_{uuid4().hex[:12]}"
        probe_response = self._make_request(self._params_with(param, marker))
        return self.context_detector.detect(baseline, probe_response, marker)

    def _submit_payload_for_param(
        self,
        param: str,
        payload: str,
        baseline: httpx.Response,
        context_hint: str | None = None,
    ) -> ScanResult:
        # A 400 or 500 page that echoes the payload is as much a reflection as a 200.
        response = self._make_request(self._params_with(param, payload))
        context = self.context_detector.detect(baseline, response, payload)
        if context_hint and context.type == ContextType.NO_REFLECTION:
            context.type = context_hint

        reflected_fragment = context.reflected_fragment
        filter_type = self.bypass_generator.detect_filter_type(payload, reflected_fragment, response.text)
        truncated = bool(reflected_fragment) and len(reflected_fragment) < len(payload)
        # A JS code token inside a quoted value is data unless the reflection
        # itself supplies a matching literal break or an HTML script break.
        script_quote = ""
        if context.type in {ContextType.JS_STRING, ContextType.JS_TEMPLATE} and context.location_hint.startswith("offset:"):
            offset = int(context.location_hint.split(":", 1)[1])
            script_quote = self._script_literal_delimiter(response.text, offset)
        likely_executable = context.reflected and self._looks_executable(context.type, reflected_fragment, script_quote)
        blocked = filter_type != "NO_BLOCK" and not likely_executable

        return ScanResult(
            url=str(response.url),
            param=param,
            payload=payload,
            reflected=context.reflected,
            blocked=blocked,
            truncated=truncated,
            likely_executable=likely_executable,
            status_code=response.status_code,
            context=context.type,
            sink=self._select_sink(context.type),
            filter_type=filter_type,
            response_evidence=context.surrounding_text or self._response_snippet(response.text, payload),
            reflected_fragment=reflected_fragment,
        )

    def _pace(self) -> None:
        """Block until the configured requests-per-second rate allows a request."""
        if self._limiter is not None:
            self._limiter.wait_for_host(urlsplit(self.target_url).netloc or self.target_url)
            return
        time.sleep(self._request_delay)

    def _observe(self, response) -> None:
        """Let a 429/Retry-After slow the hunt instead of hammering on."""
        if self._limiter is not None:
            self._limiter.adapt_to_response(response)

    def _make_request(self, params: dict[str, str]) -> httpx.Response:
        start = time.time()
        self._pace()
        response = self.session.get(self._base_url(), params=params)
        self._observe(response)
        try:
            output_bytes = len(response.text.encode("utf-8", errors="replace"))
            if self.log is not None:
                self.log.log_span(
                    span_type="tool",
                    level="STEP",
                    message=f"Tool: GET {response.url}",
                    tool_name="httpx.get",
                    tool_category="http_request",
                    input_bytes=len(json.dumps(params, sort_keys=True).encode("utf-8", errors="replace")),
                    output_bytes=output_bytes,
                    latency_ms=int((time.time() - start) * 1000),
                    output_tokens_est=max(0, math.ceil(output_bytes / 4)),
                    success=True,
                )
        except Exception:
            pass
        return response

    def _collect_sinks(self, response: httpx.Response) -> list[Sink]:
        sinks: list[Sink] = []
        for script in self._extract_inline_scripts(response.text):
            sinks.extend(self.sink_detector.find_sinks(script))
        for script_url in self._extract_script_urls(response.text):
            self._pace()
            try:
                js_response = self.session.get(script_url)
                self._observe(js_response)
                js_response.raise_for_status()
            except Exception as exc:
                self.errors.append({"stage": "script", "url": script_url, "error": f"{type(exc).__name__}: {exc}"})
                continue
            try:
                output_bytes = len(js_response.text.encode("utf-8", errors="replace"))
                if self.log is not None:
                    self.log.log_span(
                        span_type="tool",
                        level="STEP",
                        message=f"Tool: GET {script_url}",
                        tool_name="httpx.get",
                        tool_category="http_request",
                        input_bytes=len(script_url.encode("utf-8", errors="replace")),
                        output_bytes=output_bytes,
                        output_tokens_est=max(0, math.ceil(output_bytes / 4)),
                        success=True,
                    )
            except Exception:
                pass
            sinks.extend(self.sink_detector.find_sinks(js_response.text))
        return self._dedupe_sinks(sinks)

    def _extract_script_urls(self, html_text: str) -> list[str]:
        if BeautifulSoup is not None:
            soup = BeautifulSoup(html_text, "html.parser")
            urls = []
            for script in soup.find_all("script", src=True):
                urls.append(urljoin(self.target_url, script["src"]))
            return urls
        return [
            urljoin(self.target_url, match.group(1))
            for match in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html_text, re.IGNORECASE)
        ]

    def _extract_inline_scripts(self, html_text: str) -> list[str]:
        if BeautifulSoup is not None:
            soup = BeautifulSoup(html_text, "html.parser")
            return [script.get_text() for script in soup.find_all("script") if not script.get("src")]
        return re.findall(r"<script[^>]*>(.*?)</script>", html_text, re.IGNORECASE | re.DOTALL)

    def _script_literal_delimiter(self, response_text: str, offset: int) -> str:
        """Return the open quote at a script reflection, if unambiguous."""
        script_start = response_text.lower().rfind("<script", 0, offset)
        open_end = response_text.find(">", script_start) if script_start >= 0 else -1
        if open_end < 0 or open_end >= offset:
            return ""
        prefix = response_text[open_end + 1:offset]
        return literal_at(prefix, len(prefix))

    def _looks_executable(self, context_type: str, fragment: str, script_quote: str = "") -> bool:
        # Entity-escaped markup is text in an HTML response, not an active tag.
        lowered = fragment.lower()
        if context_type == ContextType.HTML_BODY:
            return any(token in lowered for token in ("<script", "<svg", "<img", "<iframe"))
        if context_type == ContextType.HTML_COMMENT:
            # Markup inside a comment is inert unless the payload closes it.
            return "-->" in fragment and self._looks_executable(ContextType.HTML_BODY, fragment.split("-->", 1)[1])
        if context_type == ContextType.HTML_ATTRIBUTE:
            if "&lt;" in lowered and "<" not in lowered:
                return False
            return any(token in lowered for token in ("<script", "onerror", "onload", "onfocus", "javascript:", "<svg", "<img", "<iframe"))
        if context_type in {ContextType.JS_STRING, ContextType.JS_TEMPLATE}:
            # HTML parsing closes a script even inside a JS literal, but only
            # active markup after the close is a candidate.
            if "</script>" in lowered and self._looks_executable(ContextType.HTML_BODY, lowered.split("</script>", 1)[1]):
                return True
            if context_type == ContextType.JS_TEMPLATE and script_quote == "`" and re.search(r"(?<!\\)\$\{\s*(?:alert|confirm|prompt)\s*\(", fragment, re.IGNORECASE):
                return True
            if script_quote not in ("'", '"', "`"):
                return False
            escaped = False
            for index, char in enumerate(fragment):
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == script_quote:
                    return bool(re.match(r"\s*;\s*(?:alert|confirm|prompt)\s*\(", fragment[index + 1:], re.IGNORECASE))
            return False
        if context_type == ContextType.URL_PARAM:
            return "javascript:" in lowered or lowered.startswith("data:text/html")
        if context_type == ContextType.STYLESHEET:
            return "javascript:" in lowered or "@import" in lowered or "</style>" in lowered
        return False

    def _select_sink(self, context_type: str) -> str:
        if self.sinks:
            return self.sinks[0].name
        if context_type == ContextType.URL_PARAM:
            return "URL navigation"
        if self.framework and self.framework.sinks:
            return self.framework.sinks[0]
        return "reflection"

    def _response_snippet(self, response_text: str, value: str, radius: int = 80) -> str:
        candidates = [value, html.escape(value), html.escape(value, quote=True)]
        for candidate in candidates:
            index = response_text.find(candidate)
            if index >= 0:
                left = max(0, index - radius)
                right = min(len(response_text), index + len(candidate) + radius)
                return response_text[left:right].replace("\n", "\\n")
        return response_text[: radius * 2].replace("\n", "\\n")

    def _attempt_from_result(self, result: ScanResult) -> Attempt:
        outcome = "reflected" if result.reflected else "blocked"
        if result.blocked:
            outcome = "blocked"
        elif result.truncated:
            outcome = "truncated"
        elif result.likely_executable:
            outcome = "likely_executable"
        return Attempt(
            payload=result.payload,
            outcome=outcome,
            filter_type=result.filter_type,
            response_preview=result.response_evidence,
            reflected_fragment=result.reflected_fragment,
        )

    def _is_finding(self, result: ScanResult) -> bool:
        if not result.reflected:
            return False
        if result.blocked:
            return False
        if not result.likely_executable:
            return False
        return True

    def _build_finding(self, result: ScanResult, finding_type: str = "reflected") -> XSSFinding:
        severity = self._severity_for(result, finding_type)
        finding = XSSFinding(
            type=finding_type,
            url=result.url,
            param=result.param,
            payload=result.payload,
            context=result.context,
            sink=result.sink,
            poc=self._build_poc(result.param, result.payload),
            severity=severity,
            response_evidence=result.response_evidence,
        )
        try:
            if self.log is not None:
                self.log.log_span(
                    span_type="finding",
                    level="RESULT",
                    message=f"Finding: xss:{result.param}:{finding_type}",
                    finding_fid=f"xss:{result.param}:{finding_type}:{result.url}",
                    review_tier=severity,
                    duplicate=False,
                    finding_reward=0,
                    allocated_pte_lite=0,
                )
        except Exception:
            pass
        return finding

    def _severity_for(self, result: ScanResult, finding_type: str) -> str:
        if finding_type == "stored":
            return "P1"
        if "eval" in result.sink.lower() or "function" in result.sink.lower() or "dangerouslysetinnerhtml" in result.sink.lower():
            return "P1"
        return "P2"

    def _dom_style_sink(self, sink_name: str) -> bool:
        lowered = sink_name.lower()
        return any(token in lowered for token in ("innerhtml", "eval", "function", "render", "ng-bind-html", "dangerouslysetinnerhtml"))

    def _build_poc(self, param: str, payload: str) -> str:
        params = self._params_with(param, payload)
        query = urlencode(params, doseq=False)
        split = urlsplit(self.target_url)
        return urlunsplit((split.scheme, split.netloc, split.path, query, split.fragment))

    def _base_url(self) -> str:
        split = urlsplit(self.target_url)
        return urlunsplit((split.scheme, split.netloc, split.path, "", split.fragment))

    def _extract_url_params(self) -> dict[str, str]:
        split = urlsplit(self.target_url)
        parsed = parse_qs(split.query, keep_blank_values=True)
        normalized: dict[str, str] = {}
        for key, values in parsed.items():
            normalized[key] = values[0] if values else ""
        return normalized

    def _normalize_params(self, params: dict | None) -> dict[str, str]:
        if not params:
            return {}
        normalized: dict[str, str] = {}
        for key, value in params.items():
            if isinstance(value, list):
                normalized[str(key)] = str(value[0]) if value else ""
            else:
                normalized[str(key)] = str(value)
        return normalized

    def _params_with(self, param: str, value: str) -> dict[str, str]:
        params = dict(self._base_params)
        params[param] = value
        return params

    def _scan_params(self) -> Iterable[str]:
        params = self.params or self._base_params
        if params:
            return list(params.keys())
        return ["q"]

    def _save_outputs(self, findings: list[XSSFinding], mode: str) -> None:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output_dir = (
            Path.home()
            / "Shared"
            / "bounty_recon"
            / self.program
            / "agent_shared"
            / "findings"
            / "xss"
            / "hunter"
        )
        output_dir.mkdir(parents=True, exist_ok=True)

        report_path = output_dir / f"xss_scan_{mode}_{timestamp}.json"
        report = {
            "target_url": self.target_url,
            "program": self.program,
            "mode": mode,
            "status": self.status(),
            "payloads_sent": self.payloads_sent,
            "refused_by_status": {str(code): count for code, count in self.refused.items()},
            "errors": self.errors,
            "framework": asdict(self.framework) if self.framework else None,
            "context": asdict(self.context) if self.context else None,
            "sinks": [asdict(sink) for sink in self.sinks],
            "findings": [asdict(finding) for finding in findings],
        }
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

        note_path = output_dir / f"xss_scan_{timestamp}.md"
        note_lines = [
            f"# XSS Scan - {self.target_url}",
            "",
            f"- Mode: {mode}",
            f"- Framework: {(self.framework.name if self.framework else 'unknown')}",
            f"- Status: {self.status()}",
            f"- Findings: {len(findings)}" + (" (first 10 below, all in the JSON)" if len(findings) > 10 else ""),
            "",
        ]
        for finding in findings[:10]:
            note_lines.extend(
                [
                    f"## {finding.severity} - {finding.param}",
                    f"- Type: {finding.type}",
                    f"- Context: {finding.context}",
                    f"- Sink: {finding.sink}",
                    f"- Payload: `{finding.payload}`",
                    f"- PoC: `{finding.poc}`",
                    f"- Evidence: `{finding.response_evidence[:300]}`",
                    "",
                ]
            )
        note_path.write_text("\n".join(note_lines), encoding="utf-8")

    def _dedupe_findings(self, findings: list[XSSFinding]) -> list[XSSFinding]:
        deduped: list[XSSFinding] = []
        seen: set[tuple[str, str, str]] = set()
        for finding in findings:
            key = (finding.url, finding.param, finding.payload)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(finding)
        return deduped

    def _dedupe_sinks(self, sinks: list[Sink]) -> list[Sink]:
        deduped: list[Sink] = []
        seen: set[tuple[str, int, str]] = set()
        for sink in sinks:
            key = (sink.name, sink.line, sink.snippet)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(sink)
        return deduped


def build_parser():
    """The CLI's arguments, separate from main() so a test can read its defaults."""
    import argparse

    parser = argparse.ArgumentParser(description="XSS Hunter - Find XSS vulnerabilities")
    parser.add_argument("--target", required=True, help="Target URL")
    parser.add_argument("--program", default="test", help="Bug bounty program name")
    parser.add_argument("--rate-limit", type=float, default=DEFAULT_PAYLOAD_RPS,
                        help=f"Requests per second (default: {DEFAULT_PAYLOAD_RPS}). The same host "
                             f"ceiling as reads; lower it for a program limit or state-changing/fragile flow.")
    parser.add_argument("--depth", choices=["shallow", "deep"], default="shallow", help="Scan depth")
    parser.add_argument("--output", help="Output file for findings (JSON)")
    parser.add_argument("--verbose", action="store_true", help="Verbose output")
    return parser


def main():
    """CLI entry point for XSS harness."""
    args = build_parser().parse_args()
    
    # Handle URL format
    target = args.target
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    
    print(f"[*] Starting XSS scan against: {target}")
    print(f"[*] Program: {args.program}")
    print(f"[*] Rate limit: {args.rate_limit}/sec")
    print(f"[*] Depth: {args.depth}")
    print()
    
    try:
        harness = XSSHunter(
            target_url=target,
            program=args.program,
            rate_limit=args.rate_limit,
            scan_depth=args.depth
        )
        
        findings = harness.scan(mode="deep" if args.depth == "deep" else "standard")
        
        status = harness.status()
        print(f"\n[+] Scan finished, {status}. Found {len(findings)} XSS candidates")
        for code, count in sorted(harness.refused.items()):
            print(f"    {count} payload(s) answered HTTP {code} without an echo")
        for error in harness.errors[:5]:
            print(f"    {error['stage']}: {error['error']}")
        if len(harness.errors) > 5:
            print(f"    showing 5 of {len(harness.errors)} errors; all are in the saved report")
        
        for f in findings:
            print(f"  - {f.url} | {f.param} | {f.context}")
        
        if args.output:
            output_data = [
                {
                    "url": f.url,
                    "param": f.param,
                    "context": f.context,
                    "payload": f.payload,
                    "poc": f.poc,
                    "sink": f.sink,
                    "evidence": f.response_evidence[:500]
                }
                for f in findings
            ]
            with open(args.output, "w") as out:
                json.dump(output_data, out, indent=2)
            print(f"[+] Results saved to: {args.output}")
        
        if not findings and status == "not measured":
            return 2
        return 0 if findings else 1
        
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 2


if __name__ == "__main__":
    sys.exit(main())
