#!/usr/bin/env python3
"""List and search every script this checkout can run, for ``bbh --list`` and ``bbh --find``.

The catalog is read from the code and the script indexes on each call, so it
has no list of its own to go stale. Standard library only: ``bbh`` imports it
before the checkout's virtual environment is known to work.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

SHELL_SUFFIXES = (".sh", ".js", ".mjs")
FIND_DISPLAY = 8
STOPWORDS = frozenset("a an and any are at by do does for from get how i in into is it my of on or our "
                      "have already need this that was we "
                      "script scripts the there to tool tools what where which with".split())
# Words agents use for a job that the code names differently.
SYNONYMS = {
    "defense": ("control",), "defence": ("control",), "waf": ("control", "bypass"), "sanitizer": ("control",),
    "login": ("account", "auth"), "credential": ("account", "auth"), "user": ("account",),
    "chrome": ("browser",), "cdp": ("browser",), "chromium": ("browser",), "traffic": ("proxy",),
    "mitm": ("proxy",), "har": ("proxy",), "javascript": ("js",), "endpoint": ("url", "surface"),
    "tested": ("coverage", "attempt"), "history": ("attempt", "proxy"), "log": ("attempt", "record"),
    "observation": ("map",), "gadget": ("map",), "dedupe": ("dedupe", "duplicate"), "dedup": ("dedupe", "duplicate"), "duplicate": ("ledger", "duplicate"), "dupe": ("duplicate",),
    "ram": ("memory",), "throttle": ("rate",), "pace": ("rate",), "email": ("email",), "inbox": ("email",),
    "chunk": ("js", "chunk"), "scope": ("scope",), "report": ("report", "finding"), "todo": ("lead",),
}


@dataclass
class Tool:
    path: str
    purpose: str
    commands: list[str] = field(default_factory=list)
    skills: list[str] = field(default_factory=list)
    indexed: bool = False
    mentions: int = 0

    @property
    def owned(self) -> bool:
        """Whether a skill or a script index vouches for this tool."""
        return self.indexed or bool(self.skills)


def first_sentence(text: str) -> str:
    text = re.sub(r"\s+", " ", text.strip().split("\n\n")[0]).strip()
    match = re.match(r"(.+?[.!?])(?:\s|$)", text)
    return (match.group(1) if match else text).strip()


def index_purposes(root: Path) -> dict[str, str]:
    """Return repository path -> Purpose from every script index."""
    found: dict[str, str] = {}
    for index in [root / "scripts" / "README.md", *sorted(root.glob("skills/*/scripts/README.md")),
                  *sorted(root.glob("skills/bounty-tools/scripts/*/README.md"))]:
        if not index.is_file():
            continue
        text = index.read_text(encoding="utf-8", errors="replace")
        for section in re.split(r"^## ", text, flags=re.MULTILINE)[1:]:
            name = re.match(r"`([^`]+)`", section)
            purpose = re.search(r"\*\*Purpose:\*\*(.+?)(?=\n- \*\*|\n\n|\Z)", section, re.DOTALL)
            if not name or not purpose:
                continue
            target = root / name.group(1) if "/" in name.group(1) else index.parent / name.group(1)
            if target.is_file():
                found[target.relative_to(root).as_posix()] = first_sentence(purpose.group(1))
    return found


DOCSTRING = re.compile(r"""\A(?:[ \t]*#[^\n]*\n|\s*\n)*[rR]?(\"\"\"|\'\'\')(.*?)\1""", re.DOTALL)
MAIN_GUARD = re.compile(r"""^if __name__ == ['"]__main__['"]""", re.MULTILINE)
RELATIVE_IMPORT = re.compile(r"^from \.+[\w.]* import|^from \. import", re.MULTILINE)
SUBCOMMAND = re.compile(r"""\.add_parser\(\s*(?:prefix \+ )?['"]([\w-]+)['"]""")


def python_facts(source: str) -> tuple[bool, str, list[str]]:
    """Return (runnable by path, docstring purpose, subcommand names).

    Text patterns rather than a parse: the hint for a mistyped path has to be
    quick, and the provisioner alone is over 6,000 lines.
    """
    # `bbh` runs a file by path, where a package-relative import cannot work.
    runnable = bool(MAIN_GUARD.search(source)) and not RELATIVE_IMPORT.search(source)
    docstring = DOCSTRING.match(source)
    return runnable, first_sentence(docstring.group(2)) if docstring else "", list(dict.fromkeys(SUBCOMMAND.findall(source)))


def candidate_files(root: Path) -> list[Path]:
    files = [*(root / "scripts").glob("*"), *(root / "agents").rglob("*.py"), *root.glob("skills/*/scripts/**/*")]
    return sorted({
        path for path in files
        if path.is_file() and path.suffix in {".py", *SHELL_SUFFIXES}
        and not path.name.startswith(("test_", "conftest", "_"))
        and not {"__pycache__", "node_modules", "fixtures", "tests"} & set(path.parts)
        and path.name not in {"bbh.py", "script_catalog.py"}
    })


def build(root: Path) -> list[Tool]:
    purposes = index_purposes(root)
    skills = {path.parent.name: path.read_text(encoding="utf-8", errors="replace")
              for path in sorted(root.glob("skills/*/SKILL.md"))}
    tools: list[Tool] = []
    for path in candidate_files(root):
        relative = path.relative_to(root).as_posix()
        if path.suffix == ".py":
            runnable, purpose, commands = python_facts(path.read_text(encoding="utf-8", errors="replace"))
            if not runnable:
                continue
        else:
            purpose, commands = "", []
        # scripts/<name>.py is the command for a same-named agents/ implementation.
        if relative.startswith("agents/") and (root / "scripts" / path.name).is_file():
            continue
        named = [name for name, text in skills.items() if relative in text]
        home = path.relative_to(root).parts[1] if relative.startswith("skills/") else None
        named.sort(key=lambda name: (name != home, -skills[name].count(relative), name))
        tools.append(Tool(relative, purposes.get(relative) or purpose, commands, named, relative in purposes,
                          sum(text.count(relative) for text in skills.values())))
    return tools


def words(text: str) -> list[str]:
    out = []
    # "non-secret inventory" is not about secrets.
    for word in re.findall(r"[a-z0-9]+", re.sub(r"\bnon-\w+", "", text.lower()).replace("_", " ")):
        if word in STOPWORDS:
            continue
        if len(word) > 4 and word.endswith("ies"):
            word = word[:-3] + "y"
        elif len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
            word = word[:-1]
        if word not in out:
            out.append(word)
    return out


def name_words(path: str) -> list[str]:
    """Words in a script's name, plus the joined form: "mapstore" also names map_store.py."""
    stem = Path(path).stem
    return [*words(stem), stem.replace("_", "").replace("-", "")]


def score(tool: Tool, query: list[str]) -> tuple[int, int]:
    """Return (query words matched, weight): a path word beats a command, then prose."""
    fields = ((6, name_words(tool.path)), (3, words(" ".join(tool.commands))),
              (3, words(" ".join(tool.skills))), (2, words(tool.purpose)))
    matched = weight = 0
    for word in query:
        best = 0
        for rank, term in enumerate((word, *SYNONYMS.get(word, ()))):
            for value, terms in fields:
                if term in terms:
                    best = max(best, value * 2 - (rank > 0))
                elif len(term) > 3 and any(other.startswith(term) or (len(other) > 3 and term.startswith(other))
                                           for other in terms):
                    best = max(best, value - (rank > 0))
        matched += best > 0
        weight += best
    return matched, weight


def find(tools: list[Tool], text: str) -> list[Tool]:
    query = words(text)
    scored = [(score(tool, query), tool) for tool in tools]
    hits = [(value, tool) for value, tool in scored if value[0]]
    # Ties go to the tool more skills point at: browser_provisioner.py over a repair helper.
    hits.sort(key=lambda item: (-item[0][0], not item[1].owned, -item[0][1], -item[1].mentions, item[1].path))
    return [tool for _, tool in hits]


def render(tool: Tool) -> str:
    lines = [f"bbh {tool.path}", f"    {tool.purpose or 'No description in the code or an index.'}"]
    if tool.commands:
        lines.append(f"    commands: {', '.join(tool.commands)}")
    if tool.skills:
        lines.append(f"    skill: {', '.join(tool.skills)}")
    elif not tool.indexed:
        lines.append("    no skill or index names this one: read the code before relying on it")
    return "\n".join(lines)


def main(root: Path, args: list[str]) -> int:
    """Run ``--list`` or ``--find WORDS``; ``--json`` for data, ``--all`` for every match."""
    mode, rest = args[0], args[1:]
    as_json, everything = "--json" in rest, "--all" in rest
    text = " ".join(item for item in rest if item not in {"--json", "--all"})
    tools = build(root)
    if mode == "--find":
        if not words(text):
            print("bbh: --find needs words for the job, e.g. bbh --find record attempt", file=sys.stderr)
            return 2
        hits = find(tools, text)
        shown = hits if everything or as_json else hits[:FIND_DISPLAY]
    else:
        hits = shown = sorted(tools, key=lambda tool: (not tool.owned, tool.path))
    if as_json:
        print(json.dumps([asdict(tool) for tool in shown], indent=2))
        return 0
    if not hits:
        print(f"No script matches {text!r}. bbh --list shows all {len(tools)}; before writing a new one, "
              "load script-manager.")
        return 1
    if mode == "--find":
        print("\n".join(render(tool) for tool in shown))
        print(f"\nshowing {len(shown)} of {len(hits)} matches"
              + ("; add --all for the rest" if len(shown) < len(hits) else "")
              + ". Load the named skill before a first run, or add --help for the options.")
        return 0
    for owned in (True, False):
        group = [tool for tool in shown if tool.owned is owned]
        if not owned and group:
            print("\nNot named by any skill or index (read the code before relying on one):")
        for tool in group:
            print(f"{tool.path}  {tool.purpose or 'No description.'}")
    print(f"\n{len(shown)} scripts. bbh --find <words> searches them; bbh <path> --help shows options.")
    return 0
