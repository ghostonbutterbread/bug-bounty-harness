"""Every `bbh` command in a skill, prompt or doc must name a real script, subcommand and flag.

Agents copy these lines as written, so a flag that was renamed in the code but
not in the skill costs each of them a failed call. The scripts' own parsers are
the reference: each one is started with ``--help`` and its parser is read instead
of printed.
"""
import json
import re
import shlex
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = [path for pattern in ("skills/**/*.md", "prompts/**/*.md", "agents/*.md", "docs/*.md", "*.md")
        for path in ROOT.glob(pattern)
        if "node_modules" not in path.parts and not re.match(r"BUGFIXES|bugspec|.*(?:plan|migration|spec)", path.name)]
COMMAND = re.compile(r"(?:^|[\s`(\"$])bbh\s+((?:agents|scripts|skills)/[\w./-]+\.(?:py|sh|js|mjs))([^\n`]*)")
# These hand their remaining arguments to another program's parser.
PASS_THROUGH = {"scripts/safety_incident.py"}
DUMP = r'''
import argparse, json, os, runpy, sys
def tree(parser):
    out = {"flags": [], "switches": [], "sub": {}}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            out["sub"] = {name: tree(item) for name, item in action.choices.items()}
        out["flags"] += action.option_strings
        out["switches"] += action.option_strings if action.nargs == 0 else []
    return out
def dump(self, *_args, **_kwargs):
    sys.__stdout__.write("\n@@" + json.dumps(tree(self)) + "\n"); sys.__stdout__.flush(); os._exit(0)
argparse.ArgumentParser.parse_known_args = argparse.ArgumentParser.parse_args = dump
script = sys.argv[1]; sys.argv = [script, "--help"]
sys.path.insert(0, os.path.dirname(script)); runpy.run_path(script, run_name="__main__")
'''


def documented() -> list[tuple[str, str, str]]:
    """(document, script, rest of the command) for every documented command, continuation lines joined."""
    rows = []
    for doc in DOCS:
        text = re.sub(r"\\\n\s*", " ", doc.read_text(encoding="utf-8", errors="replace"))
        rows += [(doc.relative_to(ROOT).as_posix(), *match.groups()) for match in COMMAND.finditer(text)]
    return rows


COMMANDS = documented()


def words(rest: str) -> list[str]:
    """The command's own words: optional brackets dropped, and nothing past a pipe or redirect."""
    rest = re.split(r"\s(?:\||&&|\|\||;|>|>>|2>|<<)", rest)[0].replace("[", " ").replace("]", " ")
    try:
        return shlex.split(rest, comments=True)
    except ValueError:  # prose after the command with an apostrophe
        return rest.split()


def parser_tree(script: str) -> dict | None:
    done = subprocess.run([sys.executable, "-c", DUMP, str(ROOT / script)], capture_output=True, text=True,
                          timeout=60, stdin=subprocess.DEVNULL, cwd=ROOT)
    line = next((line for line in done.stdout.splitlines() if line.startswith("@@")), None)
    return json.loads(line[2:]) if line else None


@pytest.fixture(scope="module")
def trees() -> dict[str, dict]:
    scripts = sorted({script for _doc, script, _rest in COMMANDS
                      if script.endswith(".py") and script not in PASS_THROUGH and (ROOT / script).is_file()
                      and re.search(r"argparse|AgentParser|import main", (ROOT / script).read_text(encoding="utf-8"))})
    with ThreadPoolExecutor(4) as pool:
        found = dict(zip(scripts, pool.map(parser_tree, scripts)))
    return {script: tree for script, tree in found.items() if tree}


def problems(tree: dict, tokens: list[str]) -> list[str]:
    found, flags, value_next = [], set(tree["flags"]), False
    for token in tokens:
        if token == "--":
            break
        if value_next and not token.startswith("--"):
            value_next = False
            continue
        if token in tree["sub"]:
            tree = tree["sub"][token]
            flags = set(tree["flags"])
            continue
        if token.startswith("<") and tree["sub"]:  # "<command>": any subcommand's flags fit
            flags |= {flag for sub in tree["sub"].values() for flag in sub["flags"]}
            continue
        flag = re.match(r"--[a-z][\w-]*", token)
        value_next = bool(flag) and "=" not in token and flag.group() not in tree["switches"]
        # argparse accepts an unambiguous prefix, so a longer real flag also counts.
        if flag and not any(known.startswith(flag.group()) for known in flags):
            found.append(f"no flag {flag.group()}")
        elif tree["sub"] and re.fullmatch(r"[a-z][a-z-]+", token) and not found:
            found.append(f"no subcommand {token}")
            break
    return found


def test_documented_scripts_exist() -> None:
    assert len(COMMANDS) > 300
    assert not sorted({f"{doc}: {script}" for doc, script, _rest in COMMANDS if not (ROOT / script).is_file()})


def test_documented_commands_match_the_script_parsers(trees: dict[str, dict]) -> None:
    assert len(trees) > 40
    wrong = [f"{doc}: bbh {script}{rest[:120]} -> {', '.join(issues)}" for doc, script, rest in COMMANDS
             if script in trees and (issues := problems(trees[script], words(rest)))]
    assert not wrong, "\n".join(wrong)


def test_command_continuations_use_one_backslash() -> None:
    """``\\\\`` at a line end is a literal backslash: the shell runs the first line alone."""
    broken = [f"{doc.relative_to(ROOT)}:{number}" for doc in DOCS
              for number, line in enumerate(doc.read_text(encoding="utf-8", errors="replace").splitlines(), 1)
              if line.endswith("\\\\") and re.search(r"\bbbh |^\s+--", line)]
    assert not broken


def test_the_check_notices_a_wrong_flag_and_a_wrong_subcommand(trees: dict[str, dict]) -> None:
    leads = trees["agents/leads.py"]
    assert problems(leads, words("search --program <p> --rank | head")) == []
    assert problems(leads, words("search --program <p> --colour red")) == ["no flag --colour"]
    assert problems(leads, words("destroy --program <p>")) == ["no subcommand destroy"]
    assert problems(leads, words("<command> --program <p>")) == []
    assert problems(leads, words("<command> --colour red")) == ["no flag --colour"]
