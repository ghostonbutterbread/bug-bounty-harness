"""Program settings: published limits hold, and prose never widens a saved scope."""
from pathlib import Path

import pytest

import program_config


@pytest.fixture
def program(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(program_config, "SCOPES_DIR", tmp_path / "scopes")
    monkeypatch.setattr(program_config, "BASE_DIR", tmp_path / "web_bounty")

    def load(*, scope_md: str = "", conf: str = "", in_scope: str | None = None) -> program_config.ProgramConfig:
        web = tmp_path / "web_bounty/demo/web"
        (web / "scope").mkdir(parents=True, exist_ok=True)
        if scope_md:
            (web / "scope/scope.md").write_text(scope_md, encoding="utf-8")
        if conf:
            (web / "rate_limit.conf").write_text(conf, encoding="utf-8")
        if in_scope is not None:
            (tmp_path / "scopes/demo").mkdir(parents=True, exist_ok=True)
            (tmp_path / "scopes/demo/in-scope.txt").write_text(in_scope, encoding="utf-8")
        return program_config.ProgramConfig.load("demo")

    return load


@pytest.mark.parametrize("text, rps", [
    ("Rate limit: Max 5 req/sec", 5),
    ("Rate limit: 5 requests per second", 5),
    ("Please use a rate limit of 2 requests/s", 2),
    ("Rate limit: 30 requests/minute", 0.5),
    ("Rate limit: 5 req", 5),
])
def test_published_rate_limit_is_read_with_its_unit(program, text, rps):
    cfg = program(scope_md=text + "\n")
    assert cfg.rate_limit_rps == rps
    assert cfg.rate_limit_rpm == rps * 60


def test_the_lower_of_two_limits_holds(program):
    assert program(conf="default=2\n", scope_md="Rate limit: 10 req/sec\n").rate_limit_rps == 2
    assert program(conf="default=20\n").rate_limit_rps == 10


def test_an_unreadable_limit_is_an_error_not_the_default_pace(program):
    with pytest.raises(ValueError, match="default=five"):
        program(conf="default=five\n")


def test_prose_hosts_called_out_of_scope_are_not_scope(program):
    cfg = program(scope_md="# In scope\n- api.example.com\n- blog.example.com\n- shop.example.com.au\n"
                           "Out of scope: returns.example.com\n## Excluded\n- blog.example.com\n- old.example.com\n")
    assert cfg.scope_domains == ["api.example.com"]


@pytest.mark.parametrize("in_scope", ["https://api.example.com/v1/*\n", ""])
def test_prose_never_widens_a_saved_scope(program, in_scope):
    cfg = program(scope_md="# Scope\n- example.com\n", in_scope=in_scope)
    assert cfg.scope_domains == []


def test_platform_export_columns_are_not_part_of_the_host(program):
    cfg = program(in_scope="*.example.net | other | in-scope | tags: Web\napi.example.com :: main API\n")
    assert cfg.scope_domains == ["*.example.net", "api.example.com"]
