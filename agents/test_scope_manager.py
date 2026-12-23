from __future__ import annotations

import pytest

from agents.scope_manager import ScopeManager


@pytest.fixture
def manager(tmp_path, monkeypatch):
    monkeypatch.setattr(ScopeManager, "SCOPES_BASE", tmp_path / "scopes")
    monkeypatch.setattr(ScopeManager, "LEGACY_RECON_BASE", tmp_path / "legacy")

    def make(allow: str, legacy: dict[str, str] | None = None) -> ScopeManager:
        for path, body in {tmp_path / "scopes/demo/in-scope.txt": allow,
                           **{tmp_path / "legacy/demo/scope" / name: body for name, body in (legacy or {}).items()}}.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        return ScopeManager("demo")

    return make


def test_scope_manager_wildcard_requires_subdomain_boundary(manager) -> None:
    scope = manager("*.example.com\n")

    assert scope.is_in_scope("https://api.example.com") is True
    assert scope.is_in_scope("https://example.com") is True
    assert scope.is_in_scope("https://badexample.com") is False


def test_scope_manager_accepts_bare_host_inputs(manager) -> None:
    scope = manager("api.example.com\n*.example.com\n")

    assert scope.is_in_scope("api.example.com") is True
    assert scope.is_in_scope("foo.example.com") is True
    assert scope.is_in_scope("badexample.com") is False


@pytest.mark.parametrize("target", [
    "https://app.example.org:8443/",
    "http://app.example.org/",
    "https://app.example.org.evil.test/",
    "app.example.org",
    "https://api.example.org/v2/users",
])
def test_url_rule_does_not_grant_another_origin_or_path(manager, target) -> None:
    scope = manager("https://app.example.org\nhttps://api.example.org/v1/*\n")

    assert scope.is_in_scope("https://app.example.org/any") is True
    assert scope.is_in_scope("https://api.example.org/v1/users") is True
    assert scope.is_in_scope(target) is False
    assert scope._validator.is_in_scope(target) is False


def test_legacy_allow_files_do_not_widen_a_canonical_scope(manager) -> None:
    scope = manager("api.example.com\n", {"domains.txt": "legacy.example.io\n", "in-scope.txt": "*.old.test\n"})

    assert scope.domains == {"api.example.com"}
    assert scope.is_in_scope("legacy.example.io") is False
    assert scope.is_in_scope("https://x.old.test/") is False


def test_an_empty_canonical_file_still_wins_over_legacy(manager) -> None:
    scope = manager("", {"domains.txt": "legacy.example.io\n"})

    assert scope.domains == set() and scope.is_in_scope("legacy.example.io") is False


def test_rules_drop_platform_export_columns_so_recon_seeds_are_hosts(manager) -> None:
    scope = manager("https://app.example.com/ | website | In Scope | in-scope\n"
                    "*.example.net | other | in-scope | tags: Website Testing\nCustomer portal\n")

    assert scope.urls == {"https://app.example.com/"}
    assert scope.domains == {"*.example.net"}
