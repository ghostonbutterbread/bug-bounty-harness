#!/usr/bin/env python3
"""Scope manager for bug bounty programs."""

import argparse
import json
from pathlib import Path
from textwrap import dedent
from urllib.parse import urlparse

try:
    from agents.scope_seed_files import legacy_recon_base, scopes_base
    from agents.scope_validator import ScopeValidator, _extract_host, _safe_host, strip_tool_annotation
except ModuleNotFoundError:
    from scope_seed_files import legacy_recon_base, scopes_base
    from scope_validator import ScopeValidator, _extract_host, _safe_host, strip_tool_annotation


class ScopeManager:
    """Load and validate scope for a bug bounty program.

    Allow entries come from this class's own files (domains/urls below).
    Exclusions, their file precedence, deny-wins matching and host parsing
    are ScopeValidator's, so the two gates agree on excluded and ambiguous
    targets. An unreadable scope file raises ScopeFileReadError (an OSError).
    """
    
    SCOPES_BASE = scopes_base()
    LEGACY_RECON_BASE = legacy_recon_base()
    # Set by __init__; only an instance that bypasses __init__ has none.
    _validator: ScopeValidator | None = None
    
    def __init__(self, program: str):
        self.program = program
        self.scope_dir = self.SCOPES_BASE / program
        self.legacy_scope_dir = self.LEGACY_RECON_BASE / program / "scope"
        self.policy = self._load_policy()
        self.platform = self.policy.get("platform", "unknown")
        self.source_url = self.policy.get("source_url")
        self.source_brief_url = self.policy.get("source_brief_url")
        self.blocked_or_sensitive_classes = self.policy.get("blocked_or_sensitive_classes", [])
        self.domains = self._load_domains()
        self.urls = self._load_urls()
        self._validator = ScopeValidator(
            program, scopes_base=self.SCOPES_BASE, legacy_recon_base=self.LEGACY_RECON_BASE
        )

    def _candidate_files(self, names: list[str]) -> list[Path]:
        paths = [self.scope_dir / name for name in names]
        paths.extend(self.legacy_scope_dir / name for name in names)
        return paths

    def _load_policy(self) -> dict:
        """Load normalized rules/platform metadata when available."""
        path = self.scope_dir / "rules-of-engagement.json"
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return {}
    
    def _load_domains(self) -> set:
        """Load domains from scope files."""
        domains = set()
        for fpath in self._candidate_files(["in-scope.txt", "domains.txt", "scope.txt"]):
            if fpath.exists():
                for line in fpath.read_text().splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and not line.startswith("http"):
                        domains.add(line)
        return domains
    
    def _load_urls(self) -> set:
        """Load URLs from scope files."""
        urls = set()
        for fpath in self._candidate_files(["in-scope.txt", "scope.txt"]):
            if fpath.exists():
                for line in fpath.read_text().splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and line.startswith("http"):
                        urls.add(line)
        return urls

    def _extract_host(self, target: str) -> str:
        """Extract a hostname from a URL or bare host; "" if ambiguous.

        Uses ScopeValidator's parser, which refuses backslashes, userinfo,
        control characters and malformed ports instead of guessing which
        host a browser or HTTP client would contact.
        """
        return _extract_host(target or "")
    
    def is_in_scope(self, target: str) -> bool:
        """Check if target is in scope; an exclusion always wins."""
        host = self._extract_host(target)
        if not host:
            return False
        if self._validator is not None and self._validator.is_out_of_scope(target):
            return False
        target = strip_tool_annotation(target)
        parsed = urlparse(target)
        
        # Exact domain or wildcard (*.example.com), compared in canonical form
        for domain in self.domains:
            if domain.startswith("*."):
                base = _safe_host(domain[2:])
                if base and (host == base or host.endswith(f".{base}")):
                    return True
            elif _safe_host(domain) == host:
                return True
        
        # Check if URL is in scope
        if target.rstrip("/") in self.urls:
            return True
        
        # Check base URL
        base = f"{parsed.scheme}://{host}"
        if base.rstrip("/") in self.urls:
            return True
        
        return False
    
    def get_in_scope_domains(self) -> list:
        """Get list of in-scope domains."""
        return sorted(self.domains)
    
    def save_scope(self, domains: list, urls: list):
        """Save scope data to files."""
        self.scope_dir.mkdir(parents=True, exist_ok=True)
        
        with open(self.scope_dir / "in-scope.txt", "w") as f:
            f.write("# In-scope domains and URLs\n")
            for domain in sorted(domains):
                f.write(f"{domain}\n")
            for url in sorted(urls):
                f.write(f"{url}\n")
        
        print(f"[+] Saved {len(domains)} domains and {len(urls)} URLs to {self.scope_dir}")


def build_arg_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        description="Inspect saved in-scope domains and URLs for a program.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=dedent(
            """\
            Example:
              bbh agents/scope_manager.py adobe

            Output:
              Reads from ~/Shared/scopes/<program>/ with legacy fallback.
            """
        ),
    )


def main() -> int:
    parser = build_arg_parser()
    parser.add_argument("program", help="Bug bounty program slug")
    args = parser.parse_args()

    mgr = ScopeManager(args.program)
    print(f"Program: {mgr.program}")
    print(f"Platform: {mgr.platform}")
    print(f"Domains: {len(mgr.domains)}")
    print(f"URLs: {len(mgr.urls)}")
    if mgr.domains:
        print("In-scope domains:")
        for d in mgr.get_in_scope_domains()[:10]:
            print(f"  - {d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
