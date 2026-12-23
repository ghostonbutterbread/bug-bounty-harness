"""Argument parser for BBH command-line tools, with errors an agent can act on.

Stock argparse reports an unknown flag from the top-level parser, so the caller
sees neither which subcommand rejected it nor what that subcommand accepts, and
spends another ``--help`` call finding out. ``AgentParser`` keeps the standard
message and adds the likely intended name plus the subcommand's own options.
Subcommand aliases resolve to their canonical name before dispatch, so handlers
compare one spelling.
"""

from __future__ import annotations

import argparse
import copy
import difflib
import os
import sys
from collections.abc import Callable, Iterable

# Names agents swap for one another, taken from failed calls in hunt transcripts.
FLAG_GROUPS = (
    ("text", "query", "search", "contains", "keyword", "q", "summary", "stops"),
    ("id", "path", "name", "lead-id", "control", "control-id", "event-id"),
    ("agent", "agent-id", "producer"),
    ("class", "class-name", "vuln-class", "surface"),
    ("limit", "max", "count", "top"),
    ("evidence-ref", "attempt-ref", "attempt", "observation"),
    ("url", "host", "target"),
)
VERB_GROUPS = (
    ("query", "search", "list", "board", "brief", "find", "ls", "match", "audit"),
    ("write", "add", "create", "record", "new", "assess", "save"),
    ("show", "get", "read", "card", "view", "detail"),
    ("update-status", "update", "status", "set", "resolve", "close"),
)


def closest(word: str, options: Iterable[str], groups: tuple[tuple[str, ...], ...]) -> str | None:
    """Return the option the caller most likely meant, or None."""
    wanted, by_name = word.lstrip("-"), {option.lstrip("-"): option for option in options}
    for group in groups:
        if wanted in group:
            for name in group:
                if name != wanted and name in by_name:
                    return by_name[name]
    match = difflib.get_close_matches(wanted, by_name, n=1, cutoff=0.7)
    return by_name[match[0]] if match else None


class AgentParser(argparse.ArgumentParser):
    """``argparse.ArgumentParser`` whose errors name the fix. Subparsers inherit it."""

    def _subcommands(self) -> argparse._SubParsersAction | None:
        return next((action for action in self._actions if isinstance(action, argparse._SubParsersAction)), None)

    def _long_options(self) -> list[str]:
        return [option for action in self._actions if action.help is not argparse.SUPPRESS
                for option in action.option_strings if option.startswith("--") and option != "--help"]

    def parse_known_args(self, args=None, namespace=None):  # type: ignore[override]
        parsed, extra = super().parse_known_args(args, namespace)
        action = self._subcommands()
        if action is not None and action.dest is not argparse.SUPPRESS:
            chosen = action.choices.get(getattr(parsed, action.dest, None))
            if chosen is not None:
                setattr(parsed, action.dest, next(name for name, item in action.choices.items() if item is chosen))
        return parsed, extra

    def parse_args(self, args=None, namespace=None):  # type: ignore[override]
        parsed, extra = self.parse_known_args(args, namespace)
        if extra:
            parser: AgentParser = self
            while (action := parser._subcommands()) is not None:
                chosen = action.choices.get(getattr(parsed, action.dest, None))
                if chosen is None:
                    break
                parser = chosen
            parser.error(parser._unknown(extra))
        return parsed

    def error(self, message: str):  # type: ignore[override]
        """One line, no usage dump: agents read errors through ``| head`` and ``| tail``."""
        self.exit(2, f"{self.prog}: error: {message} (all options: --help)\n")

    def _unknown(self, extra: list[str]) -> str:
        options = self._long_options()
        message = f"unrecognized arguments: {' '.join(extra)}"
        hints = []
        for flag in dict.fromkeys(item.partition("=")[0] for item in extra if item.startswith("--")):
            guess = closest(flag, options, FLAG_GROUPS)
            if guess:
                hints.append(f"for {flag} try {guess}")
        if hints:
            message += f" ({'; '.join(hints)})"
        return message + (f". Options here: {' '.join(options)}" if options else "")

    def _check_value(self, action, value):  # type: ignore[override]
        try:
            super()._check_value(action, value)
        except argparse.ArgumentError as error:
            guess = closest(str(value), [str(choice) for choice in action.choices or ()], VERB_GROUPS)
            if guess:
                raise argparse.ArgumentError(action, f"{error.message}; did you mean {guess!r}?") from None
            raise


def _subparsers(parser: argparse.ArgumentParser) -> list[argparse.ArgumentParser]:
    """Each distinct subcommand parser once; aliases share a parser."""
    return list({id(item): item for action in parser._actions if isinstance(action, argparse._SubParsersAction)
                 for item in action.choices.values()}.values())


def options_anywhere(parser: argparse.ArgumentParser) -> None:
    """Also accept the top-level options after the subcommand; call once every subcommand exists."""
    shared = [action for action in parser._actions if action.option_strings and action.dest != "help"]
    for command in _subparsers(parser):
        for action in shared:
            if not set(action.option_strings) & set(command._option_string_actions):
                repeat = copy.copy(action)
                # SUPPRESS keeps the subcommand from resetting a value given before it.
                repeat.default, repeat.required = argparse.SUPPRESS, False
                command._add_action(repeat)


def accept_json(parser: argparse.ArgumentParser) -> None:
    """Accept ``--json`` on every subcommand of a tool whose output is already JSON."""
    for command in _subparsers(parser) or [parser]:
        if "--json" not in command._option_string_actions:
            command.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                                 help="Accepted for consistency; the output is always JSON")


def run_cli(main: Callable[[], int | None]) -> None:
    """Exit with ``main``'s status; a reader that closes the pipe early (``| head``) is not an error."""
    try:
        code = main()
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())  # keeps the exit-time flush quiet
        code = 0
    raise SystemExit(code)
