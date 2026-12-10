"""Offline: secrets_finder network paths obey the saved scope (fail closed).

No network, scanner, or program data: urlopen and subprocess.run are replaced
with fakes that fail the test if reached.
"""
from __future__ import annotations

import io
import json
import subprocess
import urllib.request

import pytest

from agents import scope_validator, secrets_finder


@pytest.fixture
def scopes(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_validator.ScopeValidator, "SCOPES_BASE", tmp_path / "scopes")
    monkeypatch.setattr(scope_validator.ScopeValidator, "LEGACY_RECON_BASE", tmp_path / "legacy")
    monkeypatch.setattr(secrets_finder, "ScopeValidator", scope_validator.ScopeValidator)
    monkeypatch.setattr(secrets_finder, "OutOfScopeError", scope_validator.OutOfScopeError, raising=False)
    monkeypatch.setattr(secrets_finder, "RateLimiter", None)

    def make(name, allow=(), deny=()):
        d = tmp_path / "scopes" / name
        d.mkdir(parents=True)
        (d / "in-scope.txt").write_text("".join(f"{x}\n" for x in allow))
        if deny:
            (d / "out-of-scope.txt").write_text("".join(f"{x}\n" for x in deny))
        return name

    return make


@pytest.fixture
def no_network(monkeypatch):
    calls = []

    def forbid_urlopen(request, *a, **k):
        calls.append(("urlopen", getattr(request, "full_url", request)))
        raise AssertionError("urlopen reached")

    def forbid_run(cmd, *a, **k):
        calls.append(("run", cmd))
        raise AssertionError("subprocess.run reached")

    monkeypatch.setattr(urllib.request, "urlopen", forbid_urlopen)
    monkeypatch.setattr(subprocess, "run", forbid_run)
    return calls


def _finder(program):
    return secrets_finder.SecretsFinder(program, max_workers=1, wayback_delay=0)


def test_nuclei_refuses_denied_target(scopes, no_network):
    program = scopes("syn", allow=["*.example.test"], deny=["admin.example.test"])
    finder = _finder(program)
    with pytest.raises(scope_validator.OutOfScopeError):
        finder.scan_nuclei_creds("https://admin.example.test/")
    with pytest.raises(scope_validator.OutOfScopeError):
        finder.scan_nuclei_creds("https://elsewhere.test/")
    assert no_network == []


@pytest.mark.parametrize("program_setup", ["exclusion_only", "empty_program"])
def test_network_paths_refuse_without_saved_allow(scopes, no_network, program_setup):
    if program_setup == "exclusion_only":
        program = scopes("syn", deny=["admin.example.test"])
    else:
        program = ""
    finder = _finder(program)
    assert finder.is_in_scope("https://www.example.test/") is False
    with pytest.raises(ValueError):
        finder.scan_nuclei_creds("https://www.example.test/")
    with pytest.raises(ValueError):
        finder.scan_wayback("example.test")
    with pytest.raises(ValueError):
        finder._wayback_cdx_records("example.test", 1)
    assert no_network == []


def test_wayback_refuses_excluded_or_unscoped_domain(scopes, no_network):
    program = scopes("syn", allow=["*.example.test"], deny=["*.internal.example.test"])
    finder = _finder(program)
    for domain in ("internal.example.test", "elsewhere.test"):
        with pytest.raises(scope_validator.OutOfScopeError):
            finder.scan_wayback(domain)
    assert no_network == []


def test_wayback_skips_out_of_scope_archived_urls(scopes, monkeypatch):
    program = scopes("syn", allow=["*.example.test"], deny=["https://www.example.test/private/"])
    finder = _finder(program)
    monkeypatch.setattr(
        finder,
        "_wayback_cdx_records",
        lambda domain, limit: [
            {"original": "https://www.example.test/app.js", "timestamp": "20200101000000"},
            {"original": "https://www.example.test/private/x.js", "timestamp": "20200101000000"},
            {"original": "https://evil.test/x.js", "timestamp": "20200101000000"},
        ],
    )
    fetched = []

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, *a, **k):
        fetched.append(request.full_url)
        return Resp(b"const x = 1;")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    finder.scan_wayback("example.test")
    assert fetched == ["https://web.archive.org/web/20200101000000id_/https://www.example.test/app.js"]


def test_cli_refuses_out_of_scope_wayback(scopes, no_network, capsys):
    program = scopes("syn", allow=["*.example.test"])
    assert secrets_finder.main(["--program", program, "--wayback", "elsewhere.test"]) == 2
    assert "refused" in capsys.readouterr().err
    assert no_network == []


@pytest.mark.parametrize("setup", ["no_program", "exclusion_only", "corrupt_scope"])
def test_cli_refuses_unusable_saved_scope_with_exit_2(scopes, no_network, capsys, tmp_path, setup):
    if setup == "no_program":
        program = ""
    elif setup == "exclusion_only":
        program = scopes("syn", deny=["admin.example.test"])
    else:
        program = scopes("syn", allow=["*.example.test"])
        bad = tmp_path / "scopes" / "syn" / "out-of-scope.txt"
        bad.mkdir()  # unreadable as a file: ScopeExclusionReadError at construction
    assert secrets_finder.main(["--program", program, "--wayback", "example.test"]) == 2
    assert capsys.readouterr().err.startswith("refused: ")
    assert no_network == []


def test_trufflehog_git_scan_of_remote_repo_needs_saved_scope(scopes, no_network, tmp_path):
    program = scopes("syn", allow=["*.example.test"])
    finder = _finder(program)
    for url in ("https://github.com/acme/app.git", "git@github.com:acme/app.git"):
        with pytest.raises(scope_validator.OutOfScopeError):
            finder.run_trufflehog(url, "git")
    with pytest.raises(ValueError):
        _finder("").run_trufflehog("https://git.example.test/app.git", "git")
    assert no_network == []
