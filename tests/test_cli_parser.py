import pytest

from agents.cli_parser import AgentParser, accept_json, closest, FLAG_GROUPS


def build() -> AgentParser:
    parser = AgentParser(prog="tool.py")
    subs = parser.add_subparsers(dest="command", required=True)
    query = subs.add_parser("query", aliases=["search"])
    query.add_argument("--program", required=True)
    query.add_argument("--text")
    accept_json(query)
    nested = subs.add_parser("behavior").add_subparsers(dest="behavior_command", required=True)
    nested.add_parser("show", aliases=["get"]).add_argument("--id", required=True)
    subs.add_parser("write")
    return parser


def test_aliases_dispatch_under_the_canonical_name() -> None:
    assert build().parse_args(["search", "--program", "p"]).command == "query"
    parsed = build().parse_args(["behavior", "get", "--id", "x"])
    assert (parsed.command, parsed.behavior_command) == ("behavior", "show")


def test_unknown_flag_names_the_subcommand_the_fix_and_the_options(capsys) -> None:
    with pytest.raises(SystemExit) as stop:
        build().parse_args(["query", "--program", "p", "--query", "updateuser"])
    error = capsys.readouterr().err
    assert stop.value.code == 2
    assert "tool.py query: error: unrecognized arguments: --query updateuser" in error
    assert "for --query try --text" in error
    assert "Options here: --program --text --json" in error


def test_unknown_flag_in_a_nested_subcommand_reports_that_subcommand(capsys) -> None:
    with pytest.raises(SystemExit):
        build().parse_args(["behavior", "show", "--id", "x", "--path", "y"])
    error = capsys.readouterr().err
    assert "tool.py behavior show: error:" in error and "for --path try --id" in error


def test_wrong_verb_suggests_the_matching_one(capsys) -> None:
    with pytest.raises(SystemExit):
        build().parse_args(["add"])
    error = capsys.readouterr().err
    assert "invalid choice: 'add'" in error and "did you mean 'write'?" in error


def test_no_suggestion_when_nothing_is_close() -> None:
    assert closest("--zzz", ["--program", "--text"], FLAG_GROUPS) is None


def test_the_whole_error_is_one_line(capsys) -> None:
    for argv in (["query"], ["query", "--program", "p", "--nope"], ["qury"]):
        with pytest.raises(SystemExit):
            build().parse_args(argv)
        error = capsys.readouterr().err
        assert error.count("\n") == 1 and error.startswith("tool.py") and "--help" in error
