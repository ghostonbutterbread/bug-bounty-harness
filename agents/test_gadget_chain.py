"""Needs/gives word list and grammar for gadget entries (agents/gadget_chain.py)."""
import pytest

from agents.gadget_chain import (
    format_gives, format_needs, hosts_compatible, parse_gives, parse_needs, satisfies,
)


def test_needs_and_gives_round_trip_with_alternatives_and_hosts():
    needs = parse_needs(" XSS@WWW.Example.com + one-click | victim-session@https://www.example.com/path ")
    assert needs == [["xss@www.example.com", "one-click"], ["victim-session@www.example.com"]]
    assert format_needs(needs) == "xss@www.example.com + one-click | victim-session@www.example.com"
    assert parse_gives("ato + 2fa-control + ato") == ["ato", "2fa-control"]
    assert format_gives(["ato", "2fa-control"]) == "ato + 2fa-control"
    assert parse_needs("token-theft@*.example.nl") == [["token-theft@*.example.nl"]]


@pytest.mark.parametrize("needs,gives,message", [
    ("foo", "ato", "unknown word 'foo'"),
    ("anonymous@www.example.com", "ato", "takes no @host"),
    ("xss", "one-click", "belongs in needs"),
    ("xss", "ato | rce", "| (either) belongs in needs"),
    ("xss@", "ato", "must be a host"),
    ("xss + + csrf", "ato", "empty term"),
])
def test_bad_terms_are_refused_with_the_reason(needs, gives, message):
    with pytest.raises(ValueError, match=message.replace("|", r"\|").replace("(", r"\(").replace(")", r"\)")):
        parse_needs(needs)
        parse_gives(gives)


def test_satisfies_counts_implications_on_a_compatible_host_only():
    assert satisfies("xss@www.example.com", "victim-session@www.example.com")
    assert satisfies("xss@www.example.com", "csrf")
    assert satisfies("xss@a.example.com", "xss@*.example.com")
    assert not satisfies("xss@sandbox.example-usercontent.com", "xss@app.example.com")
    assert not satisfies("victim-session", "xss")      # a session does not run script
    assert not satisfies("xss", "one-click")           # preconditions are never supplied by a gadget
    assert hosts_compatible("", "www.example.com") and not hosts_compatible("a.example.com", "b.example.com")
    assert satisfies("known-id", "known-id")            # an ID leak feeds a gadget that needs the ID
    assert satisfies("host-control@old.example.com", "cookie-write@*.example.com")
    assert not satisfies("host-control@old.example.com", "xss@www.example.com")   # not the app host
    assert parse_gives("known-id + cookie-write@*.example.com") == ["known-id", "cookie-write@*.example.com"]
