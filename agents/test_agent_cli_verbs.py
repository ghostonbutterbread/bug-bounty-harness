"""The verbs and flags agents actually type at the hunt-state CLIs, checked end to end on a temporary store."""
import json

import pytest

from agents import blockers, controls, leads, map_store
from agents.map_store import MapStore


@pytest.fixture
def base(tmp_path):
    return ["--program", "acme", "--root", str(tmp_path)]


def run(module, capsys, *args):
    code = module.main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def lead(capsys, base, title, **extra):
    fields = {"class": "xss", "surface": "xss", "title": title, "observed-basis": "bio is stored raw",
              "candidate-chain": "c", "exact-unknown": "u", "next-discriminator": "send a canary", "evidence-ref": "e",
              **extra}
    flags = [part for key, value in fields.items() for part in (f"--{key}", value)]
    return run(leads, capsys, "add", *base, *flags, "--relative-id")[1].strip()


def test_leads_accept_the_verbs_and_filters_agents_use(base, capsys):
    path = lead(capsys, base, "Does the bio reach admin")
    lead(capsys, base, "Does the banner reach email")
    assert path in run(leads, capsys, "list", *base, "--query", "bio admin")[1]
    code, out, err = run(leads, capsys, "search", *base, "--limit", "1")
    assert code == 0 and len(out.splitlines()) == 1 and "showing 1 of 2 leads" in err
    assert "bio is stored raw" in run(leads, capsys, "show", *base, path)[1]
    assert json.loads(run(leads, capsys, "get", *base, "--path", path, "--json")[1])["path"] == path
    code, _, err = run(leads, capsys, "show", *base, "xss/nope/index.md")
    assert code == 2 and err.startswith("ERROR: ")


def test_map_store_text_search_reads_the_body_and_show_prints_it(base, tmp_path, capsys):
    run(map_store, capsys, "add", *base, "--url", "https://a.example/api", "--surface", "authz", "--title", "Owner check",
        "--body", "swapped the brandId and got 403")
    run(map_store, capsys, "write", *base, "--url", "https://a.example/other", "--surface", "authz", "--title", "Other",
        "--body", "nothing here")
    rows = json.loads(run(map_store, capsys, "search", *base, "--query", "owner BRANDID", "--json")[1])
    assert [row["title"] for row in rows] == ["Owner check"]
    assert "got 403" in run(map_store, capsys, "show", *base, rows[0]["path"])[1]
    assert run(map_store, capsys, "show", *base, "authz/nope/index.md")[0] == 2


def test_controls_show_takes_a_name_and_suggests_the_closest_card(base, tmp_path, capsys):
    MapStore("acme", root=tmp_path, create=True).init()
    run(controls, capsys, "add", *base, "--name", "bio sanitizer", "--stops", "script tags",
        "--url", "https://a.example/bio", "--layer", "sanitizer")
    run(controls, capsys, "update", *base, "--name", "bio sanitizer", "--class", "stored-xss")
    assert "bio-sanitizer" in run(controls, capsys, "show", *base, "bio sanitizer")[1]
    assert "bio-sanitizer" in run(controls, capsys, "card", *base, "--id", "bio-sanitizer")[1]
    assert "bio-sanitizer" in run(controls, capsys, "search", *base, "bio", "script")[1]
    code, _, err = run(controls, capsys, "show", *base, "bio-sanitizer-v2")
    assert code == 2 and "closest cards: bio-sanitizer" in err
    assert "bio-sanitizer" in run(controls, capsys, "queue", *base, "--class", "xss")[1]
    assert "bio-sanitizer" not in run(controls, capsys, "queue", *base, "--class", "idor")[1]


def test_blocker_check_shows_a_differently_worded_blocker(base, capsys):
    record = ["record", "--producer", "a", "--blocker-type", "environment", "--remediation-evidence", "tried",
              "--unblock-condition", "new egress", "--run-id", "r1", "--subject", "business.acme.example survey",
              "--test-scope", "xss:business.acme.example", "--blocker-key", "edge-406", "--reason", "blocked"]
    run(blockers, capsys, record[0], *base, *record[1:])

    def check(*flags):
        return json.loads(run(blockers, capsys, "check", *base, *flags)[1])

    exact = check("--subject", "business.acme.example survey", "--test-scope", "xss:business.acme.example")
    assert exact["known_blocker"] and not exact["related_blockers"]
    near = check("--subject", "DOM XSS mapping on business.acme.example", "--test-scope", "dom-xss")
    assert not near["known_blocker"] and [row["blocker_key"] for row in near["related_blockers"]] == ["edge-406"]
    assert "Read related_blockers" in near["next_action"]
    assert check("--subject", "x", "--test-scope", "y", "--blocker-key", "edge-406")["known_blocker"]
    unrelated = check("--subject", "upload form on files.acme.example", "--test-scope", "upload")
    assert not unrelated["known_blocker"] and not unrelated["related_blockers"]
    assert unrelated["open_blockers_total"] == 1
    listed = json.loads(run(blockers, capsys, "list", *base, "--text", "survey")[1])
    assert [row["blocker_key"] for row in listed["open_blockers"]] == ["edge-406"]


def test_flag_names_carried_over_from_other_tools_work(base, tmp_path, capsys):
    run(map_store, capsys, "write", *base, "--url", "https://a.example/api", "--surface", "authz", "--title", "Owner check",
        "--body", "got 403", "--agent-id", "hunter-1")
    for flags in (["--host", "a.example"], ["--search", "owner 403"], ["--agent-id", "hunter-1"]):
        assert "Owner check" in run(map_store, capsys, "query", *base, *flags)[1], flags
    assert "Owner check" not in run(map_store, capsys, "query", *base, "--host", "b.example")[1]
    run(controls, capsys, "add", *base, "--name", "bio sanitizer", "--stops", "script tags", "--url", "https://a.example/bio")
    for flag in ("--control-id", "--control", "--card"):
        code, out, err = run(controls, capsys, "show", *base, flag, "bio-sanitizer")
        assert code == 0 and "bio-sanitizer" in out, err


def test_map_store_query_covers_a_whole_host_and_says_when_an_exact_url_misses(base, capsys):
    for url, title in (("https://a.example/", "Root"), ("https://a.example/api/v1", "Deep"),
                       ("https://sub.a.example/x", "Sub"), ("https://nota.example/", "Other")):
        run(map_store, capsys, "write", *base, "--url", url, "--surface", "authz", "--title", title, "--body", "b")

    def titles(*flags):
        return {row["title"] for row in json.loads(run(map_store, capsys, "query", *base, *flags, "--json")[1])}

    assert titles("--host", "a.example") == titles("--host", "https://a.example/any") == {"Root", "Deep"}
    assert titles("--host", "*.a.example") == {"Root", "Deep", "Sub"}
    assert titles("--url", "a.example") == {"Root"}  # --url stays exact: dedupe depends on it
    assert "1 more on a.example at other URLs: use --host a.example" in run(map_store, capsys, "query", *base, "--url", "a.example")[1]
    missed = run(map_store, capsys, "query", *base, "--url", "https://a.example/nope")[1]
    assert missed.startswith("2 more on a.example") and "(no observations found)" in missed
    assert "more on" not in run(map_store, capsys, "query", *base, "--url", "https://a.example/api/v1")[1]
