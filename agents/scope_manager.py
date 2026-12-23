#!/usr/bin/env python3
"""Scope manager for bug bounty programs."""

import argparse
from textwrap import dedent

try:
    from agents.scope_seed_files import legacy_recon_base, scopes_base
    from agents.scope_validator import ScopeValidator
except ModuleNotFoundError:
    from scope_seed_files import legacy_recon_base, scopes_base
    from scope_validator import ScopeValidator


class ScopeManager:
    """Load and validate scope for a bug bounty program.

    ScopeValidator picks the files, parses the rules and gives every verdict,
    so the two gates can't disagree. ``domains`` and ``urls`` are the allow
    rules it loaded, split for callers that seed recon from them. An unreadable
    scope file raises ScopeFileReadError (an OSError).
    """
    
    SCOPES_BASE = scopes_base()
    LEGACY_RECON_BASE = legacy_recon_base()
    
    def __init__(self, program: str):
        self.program = program
        self.scope_dir = self.SCOPES_BASE / program
        self._validator = ScopeValidator(
            program, scopes_base=self.SCOPES_BASE, legacy_recon_base=self.LEGACY_RECON_BASE
        )
        self.policy = self._validator.policy
        self.platform = self._validator.platform
        self.source_url = self._validator.source_url
        self.source_brief_url = self._validator.source_brief_url
        self.blocked_or_sensitive_classes = self._validator.blocked_or_sensitive_classes
        rules = {entry.source for entry in self._validator._entries}
        self.urls = {rule for rule in rules if rule.lower().startswith(("http://", "https://"))}
        self.domains = rules - self.urls

    def is_in_scope(self, target: str) -> bool:
        """Check if target is in scope; an exclusion always wins."""
        return self._validator.is_in_scope(target or "")
    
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
