"""Does this program want our traffic labelled, and is the label missing?"""
from __future__ import annotations

import re
from pathlib import Path


STOCK_AGENT = re.compile(r"\([^)]*\)|\b(?:Mozilla|AppleWebKit|Chrome|Safari|Gecko|Firefox|Version|Mobile|Edg|OPR)\b(?:/[\w.]+)?")


def missing_identity(folder: Path, headers: dict[str, str], suffix: str) -> str | None:
    """The program's own rule about identifying our traffic, when we aren't following it.

    Programs word this in too many ways to match, so any researcher header they name counts. A needless label does no harm.
    """
    named = {h.lower() for h in headers}
    agent_given = next((value for name, value in headers.items() if name.lower() == "user-agent"), "")
    suffix = suffix or STOCK_AGENT.sub("", agent_given).strip()     # a whole User-Agent can carry the tag too
    for name in ("testing-policy.md", "program-policy.md", "rules-of-engagement.json"):     # ours first: it can say there is no such rule
        try:
            text = (folder / name).read_text(errors="replace").replace("\\n", "\n")
        except FileNotFoundError:
            continue
        for line in text.splitlines():
            says = f"{name} says: {line.strip()[:260]}"
            agent = re.search(r"user[- ]?agent", line, re.I)
            header = re.search(r"\bX-[\w-]*(?:bounty|hackerone|bugcrowd|intigriti|research|yeswehack|hacker)[\w-]*", line, re.I)
            if agent and not header and re.search(r"\bno (?:mandatory|required|fixed|special)|\bnot (?:applicable|required|needed)|\*\*not applicable", line, re.I):
                if name == "testing-policy.md" and re.search(r"request[- ]header", line, re.I):
                    return None         # our own notes say neither is needed
                continue
            if header and header.group(0).lower() not in named and not (agent and suffix):
                return says
            if agent and not header and not suffix and re.search(r"\b(?:append|suffix|tag|identif|modif|mandatory|carry|includ(?:e|ing) your|add(?:ing)? (?:your|an?|the))", line, re.I):
                return says
    return None
