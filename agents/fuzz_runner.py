import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    if __package__:
        from .scope_validator import ScopeValidator
    else:
        from scope_validator import ScopeValidator
except ImportError as exc:
    ScopeValidator = None
    _scope_import_error = exc
else:
    _scope_import_error = None
try:
    from rate_limiter import RateLimiter
except ImportError:
    RateLimiter = None

import base64
import fcntl
import json
import math
import os
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urlsplit, urlunsplit

from harness_core import CampaignState, HarnessConstraints, HarnessViolation
from agents.storage_resolver import HARNESS_WORDLISTS, wordlists_root

try:
    from subagent_logger import SubagentLogger
except ImportError:  # pragma: no cover
    SubagentLogger = None


FFUF_PATH = shutil.which("ffuf") or "/home/linuxbrew/.linuxbrew/bin/ffuf"
# Wordlists come from the documented HARNESS_WORDLISTS contract (README), not a
# hardcoded root. A SecLists checkout keeps these names under
# Discovery/Web-Content while a flat curated root keeps them at the top, so look
# in both rather than making the operator reshape their tree.
WORDLIST_SUBDIRS = (
    "",
    "SecLists/Discovery/Web-Content",
    "Seclists/Discovery/Web-Content",  # the spelling installed on this host
    "Discovery/Web-Content",
)
DEFAULT_WORDLISTS = [
    "common.txt",
    "raft-small-words.txt",
    "directory-list-2.3-small.txt",
    "raft-medium-words.txt",
    "directory-list-2.3-medium.txt",
]
INTERESTING_KEYWORDS = (
    "admin",
    "api",
    "debug",
    "test",
    "config",
    "backup",
    "internal",
    "v1",
    "v2",
    "v3",
    ".env",
    ".git",
    "swagger",
    "metrics",
)
SIGNAL_STATUSES = {301, 302, 307, 401, 403, 405, 500, 429}


def _ffuf_base_url(target: str) -> str:
    """ffuf -u template with FUZZ under the target's path; query/fragment dropped.

    Joining onto "<target>/" would place FUZZ beside the last path segment when
    the target carries a query or fragment, i.e. outside a path-scoped allow.
    """
    parts = urlsplit(target)
    return urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/") + "/", "", "")) + "FUZZ"


def _candidate_url(target: str, entry: str) -> str:
    """The concrete URL ffuf requests for one wordlist entry (it substitutes FUZZ)."""
    return _ffuf_base_url(target).replace("FUZZ", entry.lstrip("/"))


def _safe_log_span(logger, **fields) -> None:
    if logger is None:
        return
    try:
        logger.log_span(**fields)
    except Exception:
        pass


def operator_error(exc: Exception) -> Exception:
    """Mark an exception whose message BBH composed for the operator.

    The campaign CLI prints only marked messages, through safe_text(); any other
    exception text may carry request data, so it is withheld from output.
    """
    exc.bbh_operator_message = True
    return exc


class FuzzAgent:
    def __init__(self, campaign_id: str, program: str = ""):
        self.campaign_id = campaign_id
        self.state = CampaignState()
        self.campaigns_root = self.state.CAMPAIGNS_DIR
        self.campaign_dir = self.campaigns_root / campaign_id
        self.campaign_dir.mkdir(parents=True, exist_ok=True)
        self._lock_path = self.campaign_dir / ".ffuf.lock"
        self._lock_path.touch(exist_ok=True)

        # Load scope. HarnessConstraints carries no exclusions, so fuzzing
        # without the program's saved scope would ignore them; refuse instead.
        if ScopeValidator is None:
            raise operator_error(RuntimeError("Scope validator unavailable; provision dependencies from requirements.txt and retry")) from _scope_import_error
        if not program:
            raise operator_error(ValueError("Fuzz requires the campaign's saved-scope program; create a campaign with `run_campaign.py init --program <program>`"))
        self.program = program
        self.scope = ScopeValidator(program)

        # Setup rate limiter (ffuf handles its own rate; this covers pre-checks)
        self.limiter = RateLimiter(requests_per_second=5) if RateLimiter else None
        self.log = None
        if SubagentLogger is not None:
            try:
                self.log = SubagentLogger("fuzz_runner", program or campaign_id, f"fuzz_{campaign_id}")
                self.log.start(target=campaign_id, campaign_id=campaign_id)
            except Exception:
                self.log = None

    def is_in_scope(self, url: str) -> bool:
        """Check the program's saved scope, including its exclusions."""
        return self.scope.is_in_scope(url)

    def run(self, max_requests: int = 500) -> dict:
        if self.scope.is_empty():
            # Otherwise every target is skipped and the run looks successful.
            raise operator_error(ValueError(
                f"saved scope for program {self.program!r} has no allow entries; "
                "pull the program's scope (scripts/program_init.py <program> --platform <platform>) and retry"
            ))
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        raw_path = self.campaign_dir / f"fuzz_raw_{timestamp}.txt"
        findings_path = self.campaign_dir / f"fuzz_findings_{timestamp}.txt"
        summary = {
            "campaign_id": self.campaign_id,
            "raw_output": str(raw_path),
            "findings_output": str(findings_path),
            "requests_planned": 0,
            "interesting_findings": 0,
            "rate_limited": False,
            "deferred": False,
            "not_sent": [],
        }
        error = None
        commit_message = f"Fuzz agent: session completed for {self.campaign_id}"

        with self._campaign_lock():
            try:
                campaign = self.state.load(self.campaign_id)
                constraints = HarnessConstraints(campaign)
                fuzz_state = self._ensure_fuzz_state(campaign)
                self._persist_campaign(campaign)

                if self._is_backed_off(fuzz_state):
                    summary["deferred"] = True
                    commit_message = f"Fuzz agent: deferred for {self.campaign_id} due to backoff"
                    self._write_findings_summary(findings_path, [], fuzz_state, summary_note="Deferred by backoff")
                    return summary

                wordlists = self._resolve_wordlists()
                if not wordlists:
                    root = wordlists_root()
                    raise operator_error(FileNotFoundError(
                        f"No wordlists found. Looked for {', '.join(DEFAULT_WORDLISTS)} "
                        f"under {root} and its "
                        f"{', '.join(s for s in WORDLIST_SUBDIRS if s)} subdirectories. "
                        f"Set {HARNESS_WORDLISTS} to the directory holding them "
                        f"(print the current value with "
                        f"'bbh agents/storage_resolver.py --wordlists')."
                    ))

                fuzz_state["wordlist_paths"] = [str(path) for path in wordlists]
                targets = self._resolve_targets(campaign)
                findings = []
                start_idx = fuzz_state["wordlist_idx"]

                with open(raw_path, "w", encoding="utf-8") as raw_file:
                    for target in targets:
                        fuzz_state["wordlist_idx"] = start_idx  # every target starts at the same list
                        target_result = self._run_target(
                            campaign=campaign,
                            constraints=constraints,
                            fuzz_state=fuzz_state,
                            target=target,
                            max_requests=max_requests - summary["requests_planned"],
                            raw_file=raw_file,
                        )
                        summary["requests_planned"] += target_result["requests_used"]
                        summary["interesting_findings"] += len(target_result["findings"])
                        findings.extend(target_result["findings"])
                        summary["not_sent"].extend(target_result["not_sent"])

                        if target_result["answered"] and target not in fuzz_state["targets_tested"]:
                            fuzz_state["targets_tested"].append(target)

                        if target_result["rate_limited"]:
                            summary["rate_limited"] = True
                            commit_message = (
                                f"Fuzz agent: rate limited for {self.campaign_id}"
                            )
                            break

                        error = target_result["error"]
                        if error:
                            commit_message = f"Fuzz agent: ffuf failed for {self.campaign_id}"
                            break

                        if summary["requests_planned"] >= max_requests:
                            break

                self._record_findings(campaign, findings)
                self._finalize_fuzz_state(fuzz_state, findings)
                self._sync_constraint_state(campaign, constraints)
                self._persist_campaign(campaign)
                self._write_findings_summary(findings_path, findings, fuzz_state,
                                             summary_note=error, not_sent=summary["not_sent"])
                for item in summary["not_sent"]:
                    print(f"[NOT TESTED] {item}")
                if error:
                    raise operator_error(RuntimeError(error))

                if findings:
                    commit_message = (
                        f"Fuzz agent: {len(findings)} findings for {self.campaign_id}"
                    )
                return summary
            finally:
                self.state.git_commit(self.campaign_id, commit_message)

    @contextmanager
    def _campaign_lock(self):
        with open(self._lock_path, "a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _ensure_fuzz_state(self, campaign: dict) -> dict:
        fuzz_state = campaign.setdefault("fuzz_state", {})
        fuzz_state.setdefault("wordlist_idx", 0)
        fuzz_state.setdefault("wordlist_paths", [])
        fuzz_state.setdefault("paths_tested", [])
        fuzz_state.setdefault("targets_tested", [])
        fuzz_state.setdefault("findings_interesting", 0)
        fuzz_state.setdefault("rate_limit_events", 0)
        fuzz_state.setdefault("backoff_until", None)
        fuzz_state.setdefault("session_start", self._iso_now())
        fuzz_state.setdefault("last_wordlist", None)
        fuzz_state.setdefault("tested_pairs", [])
        return fuzz_state

    def _is_backed_off(self, fuzz_state: dict) -> bool:
        backoff_until = fuzz_state.get("backoff_until")
        if not backoff_until:
            return False
        return time.time() < float(backoff_until)

    def _resolve_wordlists(self) -> list[Path]:
        root = wordlists_root()
        resolved = []
        for name in DEFAULT_WORDLISTS:
            for subdir in WORDLIST_SUBDIRS:
                candidate = root / subdir / name if subdir else root / name
                if candidate.exists():
                    resolved.append(candidate)
                    break
        return resolved

    def _resolve_targets(self, campaign: dict) -> list[str]:
        targets = []
        primary = campaign.get("target")
        if isinstance(primary, str) and primary:
            targets.append(primary.rstrip("/"))
        for extra in campaign.get("targets", []):
            if isinstance(extra, str) and extra:
                normalized = extra.rstrip("/")
                if normalized not in targets:
                    targets.append(normalized)
        return targets

    def _run_target(
        self,
        campaign: dict,
        constraints: HarnessConstraints,
        fuzz_state: dict,
        target: str,
        max_requests: int,
        raw_file,
    ) -> dict:
        result = {"findings": [], "requests_used": 0, "rate_limited": False,
                  "answered": 0, "error": None, "not_sent": []}
        if max_requests <= 0:
            result["not_sent"].append(f"{target}: nothing sent, the run's request limit was reached")
            return result

        if not self.is_in_scope(target):
            print(f"[SKIP] Out of scope: {target}")
            result["not_sent"].append(f"{target}: nothing sent, out of scope")
            return result
        if not constraints.check_scope(target):
            raise operator_error(HarnessViolation(f"SCOPE VIOLATION: {target} is not in scope"))
        if not constraints.check_budget():
            raise operator_error(HarnessViolation("BUDGET EXHAUSTED: no requests remaining"))
        if constraints.should_defer(target):
            result["not_sent"].append(f"{target}: nothing sent, the per-minute rate limit is used up")
            return result

        wordlists = [Path(p) for p in fuzz_state["wordlist_paths"]]
        if not wordlists:
            return result

        start_idx = min(fuzz_state.get("wordlist_idx", 0), len(wordlists) - 1)
        for wordlist_idx in range(start_idx, len(wordlists)):
            fuzz_state["wordlist_idx"] = wordlist_idx
            wordlist = wordlists[wordlist_idx]
            candidates = self._load_candidates(wordlist)
            remaining = self._filter_candidates(target, fuzz_state, candidates)
            if not remaining:
                continue

            run_remaining = max_requests - result["requests_used"]
            budget_remaining = constraints.max_requests_session - constraints.state["stats"]["requests_this_session"]
            rate_remaining = constraints.rate_limit_rpm - self._current_rate_count(constraints, target)
            batch_size = min(run_remaining, budget_remaining, rate_remaining, len(remaining))
            if batch_size <= 0:
                result["not_sent"].append(f"{target}: {len(remaining)} paths of {wordlist.name} (rate or request limit)")
                break

            # Gate each concrete request URL, not only the target, so a path
            # exclusion under an allowed host never reaches ffuf. Checked lazily:
            # wordlists are large and only one batch is sent per wordlist.
            batch, refused = [], 0
            for path in remaining:
                if len(batch) >= batch_size:
                    break
                # Whitespace-bearing entries fail closed: ScopeValidator strips a
                # trailing " [..]" tool annotation before checking, so the checked
                # URL could differ from the one ffuf sends.
                if not any(ch.isspace() for ch in path) and self.is_in_scope(_candidate_url(target, path)):
                    batch.append(path)
                else:
                    refused += 1
            if refused:
                print(f"[SKIP] {refused} out-of-scope path(s) under {target} in {wordlist.name}")
            if not batch:
                print(f"[SKIP] No in-scope paths left under {target} in {wordlist.name}")
                continue
            batch_size = len(batch)
            batch_start_time = time.time()
            run_result = self._execute_ffuf(
                target=target,
                wordlist=wordlist,
                batch=batch,
                rate_sensitive=fuzz_state.get("rate_limit_events", 0) > 0,
                raw_file=raw_file,
                rps=constraints.rate_limit_rps,
            )
            fuzz_state["last_wordlist"] = str(wordlist)
            result["findings"].extend(run_result["findings"])
            # Tested means the target answered. A 429 or no answer tested nothing.
            for path in run_result["answered"]:
                self._mark_path_tested(target, path, fuzz_state)
            result["answered"] += len(run_result["answered"])
            left = len(remaining) - refused - len(run_result["answered"])
            if left:
                result["not_sent"].append(f"{target}: {left} paths of {wordlist.name}")
            result["requests_used"] += run_result["sent"]
            self._record_attempts(constraints, target, run_result["sent"])

            if run_result["rate_limited"]:
                fuzz_state["rate_limit_events"] += 1
                fuzz_state["backoff_until"] = time.time() + 60
                fuzz_state["wordlist_idx"] = max(0, wordlist_idx - 1)
                result["rate_limited"] = True
                break
            if run_result["error"]:
                result["error"] = run_result["error"]
                break

            # Pace at the program's allowed rate: sleep if we completed faster than the rate limit
            if constraints.rate_limit_rps > 0:
                expected_duration = batch_size / constraints.rate_limit_rps
                elapsed = time.time() - batch_start_time
                sleep_time = expected_duration - elapsed
                if sleep_time > 0.05:  # only sleep if more than 50ms
                    time.sleep(sleep_time)
            batch_start_time = time.time()

            if result["requests_used"] >= max_requests:
                break

        return result

    def _load_candidates(self, wordlist: Path) -> list[str]:
        candidates = []
        with open(wordlist, encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                entry = line.strip()
                if not entry or entry.startswith("#"):
                    continue
                if not entry.startswith("/"):
                    entry = f"/{entry}"
                candidates.append(entry)
        return candidates

    def _filter_candidates(self, target: str, fuzz_state: dict, candidates: list[str]) -> list[str]:
        tested_paths = set(fuzz_state.get("paths_tested", []))
        tested_pairs = set(fuzz_state.get("tested_pairs", []))
        pair_tracking_enabled = bool(tested_pairs)
        remaining = []
        for candidate in candidates:
            pair_key = self._tested_pair_key(target, candidate)
            if pair_key in tested_pairs:
                continue
            if not pair_tracking_enabled and candidate in tested_paths:
                continue
            remaining.append(candidate)
        return remaining

    def _execute_ffuf(
        self,
        target: str,
        wordlist: Path,
        batch: list[str],
        rate_sensitive: bool,
        raw_file,
        rps: float = 0,
    ) -> dict:
        """Send one batch. `answered` lists the paths that got a response other than 429."""
        answers = []
        rate_limited = False
        output_bytes = 0
        error = None
        # ffuf's -rate takes whole numbers, so a limit under 1 becomes a delay.
        # No -r: ffuf would follow a redirect to a host nobody checked. Every
        # status is matched, so an answer can be told from a request that failed.
        threads = 5 if rate_sensitive else 20
        if 0 < rps < 1:
            pace = ["-t", "1", "-p", f"{1 / rps:.3f}"]
        else:
            pace = ["-t", str(threads)] + (["-rate", str(int(rps))] if rps >= 1 else [])

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            delete=False,
            prefix="ffuf_batch_",
            suffix=".txt",
            dir=self.campaign_dir,
        ) as temp_wordlist:
            temp_wordlist.write("\n".join(path.lstrip("/") for path in batch))
            temp_wordlist.write("\n")
            temp_wordlist_path = temp_wordlist.name

        ffuf_args = [FFUF_PATH, "-u", _ffuf_base_url(target), "-w", temp_wordlist_path,
                     *pace, "-mc", "all", "-json", "-s"]

        _start = time.time()
        _input_bytes = len(" ".join(ffuf_args).encode("utf-8", errors="replace")) + sum(
            len(path.encode("utf-8", errors="replace")) for path in batch
        )
        return_code = -1
        try:
            process = subprocess.Popen(
                ffuf_args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert process.stdout is not None
            for line in process.stdout:
                raw_file.write(line)
                raw_file.flush()
                output_bytes += len(line.encode("utf-8", errors="replace"))
                answer = self._parse_ffuf_line(target, line)
                if answer:
                    answers.append(answer)
                    if answer["status"] == 429 and not rate_limited:
                        rate_limited = True
                        process.terminate()
            return_code = process.wait()
            if return_code not in (0,):
                raw_file.write(f"[ffuf exited with code {return_code}]\n")
                raw_file.flush()
        except FileNotFoundError:
            error = "ffuf is not installed or not on PATH; nothing was sent"
        finally:
            os.unlink(temp_wordlist_path)
            _safe_log_span(
                self.log,
                span_type="tool",
                level="STEP",
                message="Tool: ffuf",
                tool_name="ffuf",
                tool_category="subprocess",
                input_bytes=_input_bytes,
                output_bytes=output_bytes,
                latency_ms=int((time.time() - _start) * 1000),
                output_tokens_est=max(0, math.ceil(output_bytes / 4)),
                success=return_code == 0,
            )

        answered = [answer["path"] for answer in answers if answer["status"] != 429]
        sent = 0 if error else len(batch)
        if rate_limited:  # stopped early: what was answered, and what was still in flight
            sent = min(len(batch), len(answers) + threads)
        elif not error and return_code != 0:
            error = f"ffuf exited with code {return_code} after {len(answers)} of {len(batch)} answers; its output is in the raw file"
        elif not error and not answers:
            error = f"no response from {target} to any of {len(batch)} requests"
        return {"findings": self._findings_from(answers), "answered": answered, "sent": sent,
                "rate_limited": rate_limited, "error": error}

    def _findings_from(self, answers: list[dict]) -> list[dict]:
        """Answers worth a look, without the one the target gives to most paths."""
        def shape(answer: dict) -> tuple:
            return answer["status"], answer["content_length"], answer["words"], answer["lines"]

        usual = None
        if len(answers) >= 5:
            top, count = Counter(map(shape, answers)).most_common(1)[0]
            if count > len(answers) / 2:
                usual = top
        findings = {}
        for answer in answers:
            if answer["status"] == 429 or (self._is_interesting(answer) and shape(answer) != usual):
                findings.setdefault(answer["path"], answer)
        return list(findings.values())

    def _parse_ffuf_line(self, target: str, line: str) -> dict | None:
        """One `ffuf -json` record; None for any other output."""
        try:
            record = json.loads(line)
            word = base64.b64decode(record["input"]["FUZZ"]).decode("utf-8", errors="replace")
            status, size = int(record["status"]), int(record.get("length") or 0)
        except (ValueError, KeyError, TypeError):
            return None
        path = f"/{word.lstrip('/')}"
        return {
            "type": "fuzz",
            "category": "fuzz",
            "target": target,
            "path": path,
            "url": _candidate_url(target, path),
            "status": status,
            "content_length": size,
            "words": record.get("words"),
            "lines": record.get("lines"),
            "redirect_location": record.get("redirectlocation") or None,
            "signal": self._signal_for(path, status, size),
        }

    def _is_interesting(self, finding: dict) -> bool:
        if finding["status"] in SIGNAL_STATUSES:
            return True
        path = finding["path"].lower()
        return (200 <= finding["status"] < 300 and finding["content_length"] > 0
                and any(keyword in path for keyword in INTERESTING_KEYWORDS))

    def _signal_for(self, path: str, status: int, size: int) -> str:
        lowered = path.lower()
        if status == 429:
            return "rate_limit"
        if status in {301, 302, 307}:
            return "redirect"
        if status in {401, 403}:
            return "auth_boundary"
        if status == 405:
            return "method_probe"
        if status == 500:
            return "server_error"
        if status == 200 and any(token in lowered for token in (".env", ".git", "backup", "config")) and size > 0:
            return "sensitive_asset"
        return "interesting_path"

    def _record_findings(self, campaign: dict, findings: list[dict]) -> None:
        existing = {
            (
                item.get("target"),
                item.get("path"),
                item.get("status"),
            )
            for item in campaign.get("findings", {}).get("potential", [])
            if item.get("category") == "fuzz"
        }
        for finding in findings:
            key = (finding["target"], finding["path"], finding["status"])
            if key in existing:
                continue
            finding_copy = dict(finding)
            finding_copy["endpoint"] = finding["url"]
            campaign["findings"]["potential"].append(finding_copy)
            existing.add(key)

    def _finalize_fuzz_state(self, fuzz_state: dict, findings: list[dict]) -> None:
        interesting_count = len(findings)
        fuzz_state["findings_interesting"] += interesting_count
        fuzz_state["session_start"] = self._iso_now()
        if findings and fuzz_state["wordlist_paths"] and not self._is_backed_off(fuzz_state):
            fuzz_state["wordlist_idx"] = min(
                fuzz_state.get("wordlist_idx", 0) + 1,
                len(fuzz_state["wordlist_paths"]) - 1,
            )
        if not self._is_backed_off(fuzz_state):
            fuzz_state["backoff_until"] = None

    def _sync_constraint_state(self, campaign: dict, constraints: HarnessConstraints) -> None:
        campaign["stats"] = constraints.state["stats"]
        campaign["_rate_tracker"] = constraints.state["_rate_tracker"]
        campaign["last_session"] = self._iso_now()

    def _persist_campaign(self, campaign: dict) -> None:
        self.state.save(self.campaign_id, campaign)
        snapshot_path = self.campaign_dir / "campaign.json"
        tmp_path = snapshot_path.with_name(f"{snapshot_path.name}.tmp")
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(campaign, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(snapshot_path)

    def _write_findings_summary(
        self,
        findings_path: Path,
        findings: list[dict],
        fuzz_state: dict,
        summary_note: str | None = None,
        not_sent: list[str] = (),
    ) -> None:
        lines = [
            f"campaign_id: {self.campaign_id}",
            f"generated_at: {self._iso_now()}",
            f"wordlist_idx: {fuzz_state.get('wordlist_idx', 0)}",
            f"rate_limit_events: {fuzz_state.get('rate_limit_events', 0)}",
            f"backoff_until: {fuzz_state.get('backoff_until')}",
            f"last_wordlist: {fuzz_state.get('last_wordlist')}",
        ]
        if summary_note:
            lines.append(f"note: {summary_note}")
        lines += [f"not tested: {item}" for item in not_sent]
        lines.append("")
        if not findings:
            lines.append("No interesting findings.")
        else:
            for finding in findings:
                lines.append(
                    f"[{finding['status']}] {finding['url']} signal={finding['signal']} size={finding['content_length']}"
                    + (f" location={finding['redirect_location']}" if finding.get("redirect_location") else "")
                )
        with open(findings_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
            handle.write("\n")

    def _mark_path_tested(self, target: str, path: str, fuzz_state: dict) -> None:
        normalized_path = path if path.startswith("/") else f"/{path.lstrip('/')}"
        if normalized_path not in fuzz_state["paths_tested"]:
            fuzz_state["paths_tested"].append(normalized_path)
        pair_key = self._tested_pair_key(target, normalized_path)
        if pair_key not in fuzz_state["tested_pairs"]:
            fuzz_state["tested_pairs"].append(pair_key)

    def _record_attempts(self, constraints: HarnessConstraints, target: str, attempts: int) -> None:
        for _ in range(max(0, attempts)):
            constraints.record_request(target)

    def _current_rate_count(self, constraints: HarnessConstraints, target: str) -> int:
        key = constraints._get_endpoint_key(target, "GET")
        tracker = constraints.state.get("_rate_tracker", {}).get(key, {})
        return int(tracker.get("count", 0))

    def _tested_pair_key(self, target: str, path: str) -> str:
        parsed = urlparse(target)
        host = parsed.netloc or target
        return f"{host}::{path}"

    def _iso_now(self) -> str:
        return datetime.now(timezone.utc).isoformat()
