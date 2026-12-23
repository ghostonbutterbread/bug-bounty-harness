"""The fast character checks refuse exactly what the character-by-character ones refused."""

from __future__ import annotations

from agents import scope_validator


def test_control_and_plain_ascii_patterns_match_the_written_rule() -> None:
    for number in [*range(0x3000), 0xD800, 0xFFFF, 0x1F600]:
        char = chr(number)
        assert bool(scope_validator._CONTROL.search(f"a{char}b")) == (number < 32 or number == 127), number
        assert bool(scope_validator._NOT_PLAIN_ASCII.search(f"a{char}b")) == (number <= 32 or number >= 127), number


def test_a_control_character_anywhere_keeps_a_url_out(tmp_path) -> None:
    (tmp_path / "acme").mkdir()
    (tmp_path / "acme/in-scope.txt").write_text("*.acme.test\n", encoding="utf-8")
    validator = scope_validator.ScopeValidator(program="acme", strict=True, scopes_base=tmp_path)
    assert validator.is_in_scope("https://a.acme.test/x")
    for char in ("\x00", "\x0b", "\x1f", "\x7f", "\r"):
        assert not validator.is_in_scope(f"https://a.acme.test/{char}x")
