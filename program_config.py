"""
Program Config — Loads per-program settings from web_bounty/{program}/web/.

Reads:
- rate_limit.conf    → requests per second limit
- scope/scope.md     → program metadata, notes, credentials path

Usage:
    from program_config import ProgramConfig
    cfg = ProgramConfig("superdrug")
    cfg.rate_limit_rps    # 15.0 unless the program publishes a lower limit
    cfg.rate_limit_rpm    # 900
    cfg.credentials_path   # Path to credentials dir
    cfg.is_rate_limit_bypass_in_scope  # False (superdrug excludes it)
"""

import os
import re
from pathlib import Path
from dataclasses import dataclass
from typing import Optional

try:  # canonical pace owner; falls back when imported outside the repo root
    from agents.rate_limiter import DEFAULT_TARGET_RPS
except ImportError:  # pragma: no cover - standalone import path
    DEFAULT_TARGET_RPS = 15.0
try:
    from agents.scope_seed_files import parse_scope_line, scopes_base, shared_root
except ModuleNotFoundError:  # pragma: no cover - standalone import path
    from scope_seed_files import parse_scope_line, scopes_base, shared_root

BASE_DIR = shared_root() / "web_bounty"
SCOPES_DIR = scopes_base()
_OUT_OF_SCOPE_RE = re.compile(r"out[- ]of[- ]scope|not in scope|exclu(?:ded|sion)", re.IGNORECASE)


@dataclass
class ProgramConfig:
    """Loaded configuration for a bug bounty program."""

    program: str
    rate_limit_rps: float = DEFAULT_TARGET_RPS  # requests per second
    rate_limit_rpm: int = 900         # requests per minute (derived in __post_init__)
    timeout_per_request: float = 10.0  # seconds
    is_rate_limit_bypass_in_scope: bool = False
    is_csrf_in_scope: bool = True
    credentials_path: Optional[Path] = None
    scope_domains: list = None
    notes: str = ""

    def __post_init__(self):
        if self.scope_domains is None:
            self.scope_domains = []
        # Derive RPM from RPS
        if self.rate_limit_rps > 0:
            self.rate_limit_rpm = int(self.rate_limit_rps * 60)
        else:
            self.rate_limit_rpm = 30  # safe default

    @classmethod
    def load(cls, program: str) -> "ProgramConfig":
        """
        Load program config from ~/Shared/web_bounty/{program}/web/.
        Falls back to safe defaults if files not found.
        """
        safe = re.sub(r"[^a-zA-Z0-9_\-]", "", program.lower().replace(" ", "_"))
        program_dir = BASE_DIR / safe / "web"
        conf_path = program_dir / "rate_limit.conf"
        if not conf_path.exists() and (program_dir.parent / "rate_limit.conf").exists():
            conf_path = program_dir.parent / "rate_limit.conf"  # several programs keep it one level up
        scope_md_path = program_dir / "scope" / "scope.md"

        cfg = cls(program=safe)

        if program_dir.exists():
            cfg.credentials_path = program_dir / "credentials"

        # Load rate_limit.conf
        if conf_path.exists():
            cfg = _parse_rate_limit_conf(conf_path, cfg)

        # Load scope/scope.md for metadata
        if scope_md_path.exists():
            published = cfg.rate_limit_rps if conf_path.exists() else None
            cfg = _parse_scope_md(scope_md_path, cfg)
            if published is not None and cfg.rate_limit_rps > published:  # two limits: keep the lower one
                cfg.rate_limit_rps, cfg.rate_limit_rpm = published, int(published * 60)

        authoritative = _load_in_scope_domains(safe)
        if authoritative is not None:
            cfg.scope_domains = authoritative

        return cfg


def _load_in_scope_domains(program: str) -> Optional[list[str]]:
    """Host rules of the pulled platform scope; None when no scope file is saved.

    The first file present decides. One with only URL rules gives an empty list,
    so prose never widens it.
    """
    for path in (
        SCOPES_DIR / program / "in-scope.txt",
        BASE_DIR / program / "web" / "scope" / "in-scope.txt",
    ):
        if not path.exists():
            continue
        domains = []
        rules = [rule for line in path.read_text().splitlines() if line.strip() and not line.startswith("#")
                 for rule in parse_scope_line(re.split(r"\s+::(?:\s+|$)", line.strip(), maxsplit=1)[0].strip())[0]]
        for value in rules:
            # HarnessConstraints consumes host/wildcard entries and cannot
            # enforce a URL path. Never turn a path-scoped asset into a broad
            # host allow-list; ScopeValidator retains URL-pattern semantics.
            if value.lower().startswith(("http://", "https://")):
                continue
            if value and value not in domains:
                domains.append(value)
        return sorted(domains)
    return None


def _parse_rate_limit_conf(path: Path, cfg: "ProgramConfig") -> "ProgramConfig":
    """Parse rate_limit.conf format: key=value, blank lines and # comments ignored."""
    rate_limit_rps = None
    timeout = None

    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key == "default" and val:
                try:
                    rate_limit_rps = float(val)
                except ValueError:
                    raise ValueError(f"{path}: default={val} is not a number; write requests per second") from None
            elif key == "timeout" and val:
                try:
                    timeout = float(val)
                except ValueError:
                    pass

    if rate_limit_rps is not None:
        cfg.rate_limit_rps = max(0.1, rate_limit_rps)  # minimum 0.1 req/sec
        cfg.rate_limit_rpm = int(cfg.rate_limit_rps * 60)

    if timeout is not None:
        cfg.timeout_per_request = timeout

    return cfg


def _parse_scope_md(path: Path, cfg: "ProgramConfig") -> "ProgramConfig":
    """Extract key metadata from scope.md."""
    text = path.read_text()

    # Extract rate limit note (e.g. "Rate limit: Max 5 req/sec")
    rl_match = re.search(r"rate limit[^\n\d]*(\d+(?:\.\d+)?)\s*req\w*(?:\s*(?:/|per|an?)\s*(min|h))?", text, re.IGNORECASE)
    if rl_match and float(rl_match.group(1)) > 0:
        seconds = {"min": 60, "h": 3600}.get((rl_match.group(2) or "").lower(), 1)
        cfg.rate_limit_rps = float(rl_match.group(1)) / seconds
        cfg.rate_limit_rpm = max(1, int(cfg.rate_limit_rps * 60))

    # Check if rate limit bypass is OOS
    for line in text.splitlines():
        if "out of scope" in line.lower() and "rate limit" in line.lower():
            cfg.is_rate_limit_bypass_in_scope = False
            break

    # Extract in-scope domains, leaving out every host a line or section calls out of scope
    domains, excluded, under_exclusions = [], set(), False
    for line in text.splitlines():
        if line.startswith("#"):
            under_exclusions = bool(_OUT_OF_SCOPE_RE.search(line))
        hosts = re.findall(r"`?([\w\-\.]+\.(?:com|co\.uk|org|net|io))(?![\w-]|\.\w)`?", line)
        if under_exclusions or _OUT_OF_SCOPE_RE.search(line):
            excluded.update(host.lower() for host in hosts)
        else:
            domains += hosts
    domains = [host for host in domains if host.lower() not in excluded]
    if domains:
        # Deduplicate and clean
        seen = set()
        for d in domains:
            d = d.strip("`").lower().lstrip(".")
            if d not in seen and len(d) > 4:
                seen.add(d)
        # Every parsed in-scope domain is kept: a cap here would hide scope.
        cfg.scope_domains = sorted(seen)

    # Extract notes (useful metadata)
    notes_lines = []
    for line in text.splitlines():
        if any(line.startswith(m) for m in ("**", "#", "##", "###")):
            notes_lines.append(line.strip("#* ").strip())

    cfg.notes = " | ".join(notes_lines[:5])

    return cfg


def rate_limit_for_program(program: str) -> tuple[int, float]:
    """
    Convenience: return (rpm, rps) for a program.
    Uses rate_limit.conf if present, else safe defaults.
    """
    cfg = ProgramConfig.load(program)
    return cfg.rate_limit_rpm, cfg.rate_limit_rps
