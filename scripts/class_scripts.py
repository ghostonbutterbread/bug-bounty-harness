"""What ``bbh --class`` prints: the scripts for one vulnerability class, and how to start each.

Three kinds, in this order: the jobs ``legwork.py`` can run, the scripts someone
starts by hand, and the program's own helpers. The first two come from
agents/legwork.json. The third is read from the program's lane each time, so a
helper somebody saved an hour ago is in it and there is no list to keep up.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import script_catalog

ROOT = Path(__file__).resolve().parents[1]
SUFFIXES = {".py", ".sh", ".js", ".mjs"}
HEAD_CHARS = 4000      # where a script says what it is for
PURPOSE_CHARS = 200
OWN_SHOWN = 8
NOT_HELPERS = {"node_modules", "tests", "fixtures", "corpus"}


@dataclass
class Helper:
    """A script that lives with the program, not in BBH."""

    path: Path
    purpose: str
    head: str            # the text its author wrote at the top
    kept: bool           # the folder's README names it
    run_id: str = ""     # the run that left it, for a scratch script


# --- reading a program's folder -------------------------------------------------------------------

def opening(source: str, suffix: str) -> str:
    """The text a script opens with: its docstring, or its first block of comments."""
    if suffix == ".py" and (found := script_catalog.DOCSTRING.match(source)):
        return found.group(2).strip()
    lines = []
    for line in source.splitlines():
        text = line.strip()
        if text.startswith("#!") or (not text and not lines):
            continue
        if not text.startswith(("#", "//", "/*", "*")):
            break
        lines.append(re.sub(r"^(#+|//+|/\*+|\*+/?)\s?|\*/$", "", text).strip())
    return "\n".join(lines).strip()


def said_in(readme: str, name: str) -> str | None:
    """What a README says a script is for. "" when it only names it, None when it doesn't."""
    quoted = rf"`(?:\./|scripts/)?{re.escape(name)}`"
    if row := re.search(rf"^\|\s*{quoted}\s*\|\s*((?:\\\||[^|\n])+)\|", readme, re.MULTILINE):
        return row.group(1).replace("\\|", "|").strip()
    if bullet := re.search(rf"^[-*]\s+{quoted}\s*(?:[-:—–]+)\s*(.+(?:\n[ \t]+\S.*)*)", readme, re.MULTILINE):
        return script_catalog.first_sentence(bullet.group(1))
    if section := re.search(rf"^#+\s+`?{re.escape(name)}`?[^\n]*\n(.*?)(?=^#+\s|\Z)", readme, re.MULTILINE | re.DOTALL):
        purpose = re.search(r"\**Purpose\**[\s.:|*]+(.+?)(?=\n\s*\n|\n[-|]|\s*\|\s*$|\Z)", section.group(1), re.DOTALL | re.MULTILINE)
        return script_catalog.first_sentence(purpose.group(1)) if purpose else ""
    return "" if re.search(quoted, readme) else None


def helpers(lane_root: Path) -> tuple[list[Helper], list[str]]:
    """A program's own scripts, and what couldn't be read."""
    folder, found, unread = lane_root / "scripts", [], []
    if not folder.is_dir():
        return found, unread
    readmes: dict[Path, str] = {}

    def readme(where: Path) -> str:
        if where not in readmes:
            path = where / "README.md"
            readmes[where] = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
        return readmes[where]

    def add(path: Path, purpose: str = "", run_id: str = "") -> None:
        try:
            with path.open(encoding="utf-8", errors="replace") as handle:
                head = opening(handle.read(HEAD_CHARS), path.suffix)
            said = None if run_id else next((text for where in (path.parent, folder)
                                             if (text := said_in(readme(where), path.name)) is not None), None)
        except OSError as exc:
            unread.append(f"{path} ({exc.strerror or exc})")
            return
        found.append(Helper(path, purpose or said or script_catalog.first_sentence(head), head, said is not None, run_id))

    for path in sorted([*folder.glob("*"), *folder.glob("*/*")]):
        inside = path.relative_to(folder).parts
        if (path.suffix in SUFFIXES and not path.is_symlink() and path.is_file() and not path.name.startswith(("_", ".", "test_"))
                and not any(part.startswith(("_", ".")) or part in NOT_HELPERS for part in inside[:-1])):
            add(path)
    for record in sorted((folder / "_scratch_records").glob("*.json")):
        try:
            row = json.loads(record.read_text(encoding="utf-8"))
            path = lane_root / "working" / "_runs" / row["run_id"] / "_scratch" / "scripts" / f"{row['name']}.py"
            if not path.resolve().is_relative_to(lane_root.resolve()):
                raise ValueError("points outside the lane")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            unread.append(f"{record} ({exc})")
            continue
        if path.is_file():
            add(path, script_catalog.first_sentence(str(row.get("description") or "")), str(row["run_id"]))
    return found, unread


# --- which ones fit -------------------------------------------------------------------------------

def page_words(url: str, program: str) -> list[str]:
    """What sets this page apart: its subdomain and its path, not the program's own name."""
    at = urlsplit(url)
    labels = (at.hostname or "").split(".")[:-2]
    known = {*script_catalog.words(program), "www", "app", "en"}
    return [word for word in script_catalog.words(" ".join([*labels, at.path])) if word not in known and len(word) > 2]


def weight(helper: Helper, wanted: list[str]) -> int:
    fields = ((4, script_catalog.name_words(str(helper.path))), (2, script_catalog.words(helper.purpose)),
              (1, script_catalog.words(helper.head)))
    return sum(max((value for value, terms in fields if word in terms), default=0) for word in wanted)


def fitting(found: list[Helper], class_words: str, url: str, program: str) -> list[Helper]:
    """The helpers that mention the class or the page, best first."""
    wanted, page = script_catalog.words(class_words), page_words(url, program)
    scored = [(weight(helper, wanted) + 2 * weight(helper, page), helper) for helper in found]
    return [helper for score, helper in sorted(scored, key=lambda item: (-item[0], not item[1].kept, str(item[1].path)))
            if score]


# --- printing -------------------------------------------------------------------------------------

def short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= PURPOSE_CHARS else text[:PURPOSE_CHARS - 1].rstrip() + "…"


def own_section(program: str, lane_root: Path, class_name: str, class_words: str, url: str, everything: bool) -> list[str]:
    """The program's own scripts that fit, as lines to print."""
    found, unread = helpers(lane_root)
    lines = [f"\n### {program}'s own scripts"]
    fit = fitting(found, class_words, url, program)
    listed = [*fit, *(helper for helper in found if helper not in fit)] if everything else fit[:OWN_SHOWN]
    if not found:
        lines.append(f"None saved in {lane_root / 'scripts'}." if not unread else "None that could be read.")
    elif not listed:
        lines.append(f"None of the {len(found)} in {lane_root / 'scripts'} mentions {class_name}{' or this page' if url else ''}. "
                     "Add --all to list them.")
    else:
        lines += ["Left by earlier runs. This only says where they are, so read one before you run it or hand it over: for its options, "
                  "for old accounts and IDs, and because it may not keep to the program's pace or add its header.",
                  f"Start a Python one with: PYTHONPATH={shlex.quote(str(ROOT))} {shlex.quote(str(ROOT / '.venv/bin/python'))} PATH"]
        for helper in listed:
            tag = f" (scratch, from {helper.run_id})" if helper.run_id else " (the README says more)" if helper.kept else ""
            lines.append(f"- {shlex.quote(str(helper.path))}{tag}\n    {short(helper.purpose) or 'It does not say what it is for.'}")
        if len(listed) < len(found):
            lines.append(f"Showing {len(listed)} of {len(found)}; {len(fit)} mention {class_name}{' or this page' if url else ''}. "
                         "Add --all for every one.")
    if unread:
        lines.append(f"Couldn't read {len(unread)}, so this list has gaps: {'; '.join(unread[:3])}{' …' if len(unread) > 3 else ''}")
    return lines

