"""What the hunt scripts found, as leads a hunter can pick up, and what became of each one.

`scripts/legwork.py` runs the scripts; this reads their answers and keeps the
verdicts. A lead says what we have, what is still missing and what to do next. Its
id stays the same from run to run, so a verdict on it still holds next time.

How to read a script's answer is in agents/legwork.json, under the job's "leads".
Most need only that. The ones with an answer of their own shape have a reader here.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import re
import shlex
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

RESULTS = {
    "worked": "it does what the lead says, on the live target",
    "failed": "you tried it live and it doesn't",
    "blocked": "something stopped you; --why says what would bring it back",
    "dropped": "not worth a test, and nothing was sent",
}
FILE = "verdicts.jsonl"
KEPT = "leads.json"     # in a run's own folder: what it found, so a later run can't take it away
VALUE_CHARS = 200
WHAT_CHARS = 280
WORDS = ("have", "need", "next")
SPEC = {"reader", "in", "named", "rows", "only", "what", "same", "raw", *WORDS}  # what a table row may say


# Values that let someone in: by the name in front of them, by how a header or a sentence says them, or by their shape.
SECRET = re.compile(r"""(?<![\w.-])([\w.-]*(?:token|secret|passw(?:or)?d|pwd|(?:api|access)[_-]?key|jwt|credentials?|sess(?:ion)?(?:[_-]?id)?|sid|csrf|xsrf|nonce|auth|signature|clearance|remember[_-]?me|(?<![a-z])pass)|x-[\w-]*(?:key|token|auth)[\w-]*)"""
                    r"""(\\*["']?)(\s*[:=](?!=)\s*\\*["']?)([^\s"'\\,;&}<>]+)""", re.I)
PAIR = r"""[\w.-]+=(?:"[^"\r\n]*"|[^;\s"'\\]*)"""
COOKIES = re.compile(rf"""(?<![\w-])((?:set-)?cookie\\*["']?\s*:\s*\\*["']?)((?:{PAIR}|[^\s;="'\\]+)(?:(?:\s*;\s*(?:{PAIR}|[\w-]+))|\s+{PAIR})*)""", re.I)
LOGIN = re.compile(r"""(?<![\w-])((?:proxy-)?authorization\\*["']?\s*[:=]\s*\\*["']?)((?:basic|bearer|token|digest|negotiate|apikey|jwt|aws4[\w-]*)\s+)?([^\r\n"'\\]+)""", re.I)
SAID = re.compile(r"""(?<!error )(?<!status )(?<![\w-])(passw(?:or)?d|pwd|pw|passcode|otp|pin|code|[a-z]*sess(?:ion)?id|session(?: id| cookie)?|cookie|token|secret|api[ -]key|bearer|sig|refresh)"""
                  r"""(\s+(?:(?:is|was)\s+)?["']?|\s*[:=]\s*["']?)([^\s"',;]{6,})""", re.I)
INSIDE = re.compile(r"""(["'](?:session|token|auth|credentials?)\\*["']\s*:\s*\{[^{}]*?["'](?:id|value|key)\\*["']\s*:\s*\\*["'])([^"'\\]{8,})""", re.I)
PLAIN = re.compile(r"none|null|undefined|missing|empty|absent|expired|invalid|valid|wrong|true|false|(?:[a-z]+|\d{1,4})(?:[-._/](?:[a-z]+|\d{1,4}))+", re.I)     # words, a date, level-2-needed
KEY_FILE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)")
IN_ADDRESS = re.compile(r"(\b[a-z][a-z\d+.-]{0,30}://)[^/?#\s@]*@", re.I)
SHAPES = re.compile(r"\b(?:(?:sk|pk|rk)_(?:live|test)_\w{8,}|gh[pousr]_\w{16,}|github_pat_\w{16,}|glpat-[\w-]{16,}|xox[a-z]-[\w-]{10,}|AKIA[0-9A-Z]{16}|AIza[\w-]{30,}|ya29\.[\w.-]{16,}|sk-[\w-]{20,})")


class Unreadable(ValueError):
    """The script answered, and we couldn't pick the leads out of it."""


@dataclass
class Lead:
    id: str
    job: str
    what: str
    have: str = ""
    need: str = ""
    next: str = ""
    now: str = ""        # changes when the thing itself does, so a verdict on what it was doesn't settle what it is
    more: list[str] = field(default_factory=list)          # commands that take it further
    store: dict[str, str] = field(default_factory=dict)    # verdict -> how to close it where it is saved


@dataclass
class Answer:
    """One finished run, as a reader gets it."""
    job: str
    folder: Path
    page: str = ""
    given: str = ""      # what --with said, when that is part of the question
    program: str = ""
    lane: str = ""
    family: str = ""
    inputs: str = ""     # fingerprint of the files it was given

    def text(self) -> str:
        return self.file("out.txt").read_text(encoding="utf-8", errors="replace")

    def file(self, name: str) -> Path:
        found = sorted(self.folder.glob(name))
        if not found:
            raise Unreadable(f"there is no {name} in {self.folder}")
        return found[-1]

    def where(self) -> str:
        return shlex.join(["--program", self.program, "--family", self.family, "--lane", self.lane])


def _id(*parts: object) -> str:
    return hashlib.sha256("\0".join(map(str, parts)).encode("utf-8", "surrogateescape")).hexdigest()[:8]


def _placeless(what: str) -> str:
    """Without the line in `Main.java:120`: code moves when something is added above it, and it is still the same lead."""
    return re.sub(r"(\.\w{1,10}):\d+(?::\d+)?\b", r"\1", what)


def _clip(value: object, size: int = VALUE_CHARS) -> str:
    """One line of it, with the logins out before it is cut: half an address isn't recognised as one."""
    said = " ".join(safe(json.dumps(value) if isinstance(value, (dict, list)) else str(value)).split())
    return said if len(said) <= size else said[:size] + "…"


def _hide(part: str) -> str:
    """Take out what opens an account, and leave the sentence around it: a verdict's reason is worth keeping."""
    from agents.niche_xss.private import GONE

    def pairs(m):
        kept = "path domain samesite max-age expires".split()
        rest = re.sub(r"^(?=\S*\d)[^\s;=]{6,}(?=[\s;]|$)", GONE, m.group(2))     # a value with no name in front of it
        return m.group(1) + re.sub(r"(?<![\w.-])([\w.-]+)=(\"[^\"]*\"|[^;\s\"]+)", lambda c: c.group(0) if c.group(1).lower() in kept else f"{c.group(1)}={GONE}", rest)

    def login(m):
        head, scheme, value = m.group(1), m.group(2) or "", m.group(3)
        first, space, rest = value.partition(" ")
        if scheme.lower().startswith(("digest", "aws4")):
            return f"{head}{scheme}{GONE}"
        coded = len(first) >= 6 and re.search(r"\d|[a-z][A-Z]|=$", first) or len(first) >= 20
        return f"{head}{scheme}{GONE}{space}{rest}" if coded else m.group(0)

    def named(m):
        name, closed, sep, value = m.groups()
        if "(" in value or re.fullmatch(r"[A-Za-z_$]+(?:\.[A-Za-z_$]+)+", value):
            return m.group(0)       # code that handles one, not one
        data = closed or "=" in sep     # `token=x` and `"token": "x"` hold a value. `the token: expired` is a sentence
        secret = len(value) >= 3 if data else len(value) >= 6 and (re.search(r"\d", value) or len(value) >= 20)
        if PLAIN.fullmatch(value) and not re.search(r"passw|pwd", name, re.I) and (value.isalpha() if data and "=" in sep else not data and "-" in value):
            secret = False
        return f"{name}{closed}{sep}{GONE}" if secret else m.group(0)

    def said(m):
        word, between, value = m.groups()
        if word.lower() in ("otp", "pin", "code", "passcode"):
            secret = re.match(r"\d{6,8}\b", value)
        elif word.lower().startswith("p"):
            secret = re.search(r"[\d!@#$%^&*]", value)
        else:
            secret = len(value) >= 12 and len(re.findall(r"\d", value)) >= 3 and not PLAIN.fullmatch(value)
        return f"{word}{between}{GONE}" if secret else m.group(0)
    part = INSIDE.sub(rf"\1{GONE}", part)
    part = SAID.sub(said, SECRET.sub(named, LOGIN.sub(login, COOKIES.sub(pairs, part))))
    return IN_ADDRESS.sub(rf"\1{GONE}@", SHAPES.sub(GONE, KEY_FILE.sub(GONE, part)))


def safe(text: str) -> str:
    """No logins, tokens or email addresses. Our own `xss@app.example.com` looks like an address and stays."""
    from agents.gadget_chain import CAPABILITIES
    from agents.niche_xss import private
    ours = re.compile(rf"(?<![\w.+-])((?:{'|'.join(map(re.escape, CAPABILITIES))})@[\w*.-]+)")
    return "".join(part if n % 2 else private.text(_hide(part)) for n, part in enumerate(ours.split(text)))


def _json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Unreadable(f"{path} can't be read ({type(exc).__name__})") from exc


def _printed(answer: Answer, pattern: str) -> Path:
    """The report whose path the script printed."""
    found = re.findall(pattern, answer.text(), re.M)
    if not found:
        raise Unreadable("it didn't say where its report is")
    return Path(found[-1].strip())


# --- readers --------------------------------------------------------------------------------------
# Each yields (what makes it this lead, what we have found, anything else a Lead holds). ``same`` survives a new run and a
# new build. ``basis`` is what a verdict rests on, ``what`` if it isn't given: when it changes, the lead is open again.

Found = Iterator[tuple[tuple, str, dict]]


def _rows(answer: Answer, spec: dict) -> Found:
    """A JSON report with a list of findings: the table says which list, and how to put a row into words."""
    data = _json(_printed(answer, spec["named"]) if "named" in spec else answer.file(spec["in"]))
    try:
        for step in filter(None, spec.get("rows", "").split(".")):
            data = data[step]
        if not isinstance(data, list):
            raise TypeError("not a list")
        for row in data:
            row = {**row, "page": answer.page, "given": answer.given}
            if "only" in spec and not row.get(spec["only"]):
                if spec["only"] not in row and "error" not in row:
                    raise KeyError(spec["only"])
                continue
            words = {name: _clip(value) for name, value in row.items()}
            yield tuple(row[name] for name in spec["same"]), spec["what"].format_map(words), {
                # A new line number is the same code. A new version of the file we tried it on isn't.
                "basis": spec["what"].format_map({**words, "line": ""}) + (answer.inputs if "given" in spec["same"] else ""), **{key: spec[key].format_map(words) for key in WORDS if key in spec}}
    except (KeyError, TypeError, IndexError) as exc:
        raise Unreadable(f"its report isn't laid out as expected ({type(exc).__name__}: {exc})") from exc


def _chains(answer: Answer, spec: dict) -> Found:
    """`map_store.py unlocked --json`: a waiting gadget, and what we already have that feeds it."""
    from agents.gadget_chain import format_gives
    data = _json(answer.file("out.txt"))
    command = f"bbh agents/map_store.py chain-result {answer.where()}"
    try:
        for row in data["shown"]:
            fed = [(one["title"], one["path"]) for one in row.get("suppliers") or []]
            pairs = [f"--supplier {shlex.quote(by)} --waiter {shlex.quote(row['path'])}" for _, by in fed]
            close = {} if not pairs else {
                "worked": f"{command} {pairs[0]} --result proven --reason WHY",
                "failed": f"{command} {pairs[0]} --result dead --reason WHY --wake 'WHAT WOULD REOPEN IT'"}
            sure = "host-confirmed" if row["host_confirmed"] else "possible, a host is missing"
            yield (row["path"], *(by for _, by in fed)), f"{row['title']} [{row.get('surface') or 'gadget'}] ({sure}) gives {format_gives(row.get('gives') or []) or 'nothing named'}", {
                # MapStore reopens a dead chain when one of its cards changes, and says when it was ruled out before.
                "basis": (row.get("ruled_out_before") or {}).get("timestamp", ""),
                "have": "fed by " + "; ".join(_clip(name) for name, _ in fed) if fed else "every piece is saved",
                "more": [f"bbh agents/map_store.py show {answer.where()} {shlex.quote(row['path'])}"],
                "store": {**close, **({"dropped": close["failed"]} if close else {})}}
        titles = {row["path"]: row["title"] for row in data["shown"]}
        for one in data["folded"]:
            count, nowhere = len(one["chains"]), one["why"] == "no-host"
            yield ("folded", one["path"], one["why"]), f"{count} possible chains hang on one card: {one['title']}", {
                "basis": one["why"], "have": "; ".join(f"{side} {' + '.join(terms)}" for side, terms in one["terms"].items()),
                "need": "the host this card is about" if nowhere else "the host each of those chains needs it on",
                "next": "Look up where it works and put that host on the card. Then unlocked-chains lists the ones that hold."
                        if nowhere else "Pick one, put the host it needs on it, and run unlocked-chains again.",
                "more": [f"bbh agents/map_store.py show {answer.where()} {shlex.quote(one['path'])}",
                         *(f"bbh agents/map_store.py show {answer.where()} {shlex.quote(path)}   ({_clip(titles.get(path, 'one of the chains'))})" for path in one["chains"][:5])]}
        if data["has_more"]:
            raise Unreadable(f"it listed {len(data['shown'])} chains and left the rest out")
    except (KeyError, TypeError, AttributeError) as exc:
        raise Unreadable(f"its answer isn't laid out as expected ({type(exc).__name__}: {exc})") from exc


def _gadgets(answer: Answer, spec: dict) -> Found:
    """`map_store.py query --tags gadget,close-to-bug`: one line for each saved gadget."""
    text = answer.text()
    if "(no observations found)" in text:
        return
    count = re.search(r"^Observations: (\d+)$", text, re.M)
    lines = re.findall(r"^- (\S+) \| (.+?) \| (.+)$", text, re.M)
    if not count or len(lines) < int(count.group(1)):
        raise Unreadable(f"it counts {count.group(1) if count else 'no'} gadgets, and {len(lines)} could be read")
    for _, _, rest in lines:
        rest = rest.split(" | superseded by ")[0]
        said, _, path = rest.rpartition(" | ")
        title, chain = re.fullmatch(r"(.*?)(?: \[close-to-bug\])?( \| (?:needs|gives) .+)?", said).groups(default="")
        needs = re.search(r"^ \| needs (.+?)(?: -> gives |$)", chain)
        gives = re.search(r"(?:-> |^ \| )gives (.+)$", chain)
        untag = (f"if it isn't one link from a bug anymore: bbh agents/map_store.py tag {answer.where()} "
                 f"--path {shlex.quote(path)} --remove close-to-bug --reason WHY")
        yield (path,), title, {"have": f"a saved gadget{' that gives ' + gives.group(1) if gives else ''}", "basis": chain,
                               "more": [f"bbh agents/map_store.py show {answer.where()} {shlex.quote(path)}"], "store": dict.fromkeys(RESULTS, untag),
                               **({"need": needs.group(1)} if needs else {})}


def _saved_leads(answer: Answer, spec: dict) -> Found:
    """`leads.py search --rank --json`: the open lead cards, best first."""
    from agents.leads import OPEN_LEAD_STATUSES
    rows = _json(answer.file("out.txt"))
    try:
        for row in rows:
            command = f"bbh agents/leads.py update-status {answer.where()} --path {shlex.quote(row['path'])} --reason WHY --status"
            past = [one["status"] for one in row.get("status_history") or []]
            # Closing the card is part of a verdict. Only opening it again makes it a new question.
            opened = sum(old not in OPEN_LEAD_STATUSES and new in OPEN_LEAD_STATUSES for old, new in zip(past, past[1:]))
            yield (row["path"],), row["title"], {
                "have": f"saved lead, {row['status']}", "more": [f"bbh agents/leads.py show {answer.where()} {shlex.quote(row['path'])}"],
                "basis": opened, "store": {"worked": f"{command} archived", "failed": f"{command} failed", "dropped": f"{command} archived"}}
    except (KeyError, TypeError, AttributeError) as exc:
        raise Unreadable(f"its answer isn't laid out as expected ({type(exc).__name__}: {exc})") from exc


def of_signal(s) -> Lead:
    """A `niche_xss.py` signal as a lead. It has an id, HAVE, NEED and NEXT of its own, and those are used as they are."""
    from agents.niche_xss import private, report
    from agents.niche_xss.cards import CARDS
    what = _clip(f"{report.TRY[s.status]} {s.title}", WHAT_CHARS)
    return Lead(s.id, "niche-xss", what, report.have(s), report.NEED[report.needs(s)], report.BY_STATUS.get(s.status, CARDS[s.niche].next[0]),
                _id(re.sub(r"([?&](?:v|ver|version|hash|h|t|ts|cb|_)=)[^&#\s]+", r"\1N", private.steady(what)), *sorted(map(private.text, (s.evidence.get("gaps") or {}).values()))))


def _niche(answer: Answer, spec: dict) -> Found:
    """`niche_xss.py hunt`."""
    from agents.niche_xss import report
    from agents.niche_xss.hunt import Signal
    text = answer.text()
    if not text.strip():
        raise Unreadable("it was stopped before it printed anything")
    saved = re.search(r"explain <id> --from (.+)$", text, re.M)
    if not saved:
        raise Unreadable("it didn't say where its report is")
    data = _json(Path(shlex.split(saved.group(1))[0]) / "signals.json")
    tool = "bbh skills/xss/scripts/niche_xss.py"
    try:
        for row in data["signals"]:
            s = Signal(**{name: value for name, value in row.items() if name != "id"})
            if s.status not in (*report.STRONG, "cleaned", "crash", "told", "lead"):
                continue  # near misses: they stay in its report
            at = f"{s.id} --from {saved.group(1).strip()}"
            made = of_signal(s)
            yield (s.id,), made.what, {
                "id": s.id, "now": made.now, "have": made.have, "need": made.need, "next": made.next,
                "more": [f"{tool} explain {at}", f"{tool} try {at} --payload '...'   (offline, no traffic)"],
                "store": {"worked": f"{tool} gadget {at} --program {answer.program} --lane {answer.lane} --save"}}
    except (KeyError, TypeError) as exc:
        raise Unreadable(f"its report isn't laid out as expected ({type(exc).__name__}: {exc})") from exc


def _listeners(answer: Answer, spec: dict) -> Found:
    """`msglisteners.js`: each listener another site can reach, with the start of its handler."""
    head, found, rest = answer.text().partition("=== window/unknown NOT gated (")
    if not found:
        raise Unreadable("it has no list of open listeners")
    for block in rest.split("\n--- [")[1:]:
        at = re.match(r"[^\]]*\] (.+) tgt=(\S+) (\S+) at=(\S+) code=(\S+) expr=(.*)\n?([\s\S]*)", block)
        if not at:
            raise Unreadable(f"this isn't a listener: {_clip(block)}")
        name, target, state, spot, whole, called, code = at.groups()
        who = "messages sent to the window" if target == "window" else "messages, and we can't tell from whom"
        # A new build renames the file and not the code, so the hash in its name isn't part of the lead.
        yield (re.sub(r"[.-][0-9a-zA-Z_]{8,}(?=\.)", "", name), called, whole), (
            f"{name}:{spot} takes {who}, " + ("with no origin check in sight" if state == "ungated" else "and its handler couldn't be found")), {
            "have": code or called, "basis": state}


def _trust(answer: Answer, spec: dict) -> Found:
    """`trust_map.py`: whether inline script runs, script hosts worth a look, and answers other sites can read."""
    data = _json(answer.file(spec["in"]))
    try:
        for origin in data["origins"]:
            site, summary = origin["origin"], origin["summary"]
            inline = sorted(url for url, verdict in summary["csp_verdict_by_url"].items() if verdict == "weak: inline allowed")
            if inline:
                yield (site, "inline"), f"{site} lets inline script run", {
                    "basis": inline, "have": f"the CSP allows it on {', '.join(inline)}", "need": "HTML injection there",
                    "next": "Look for a value drawn as HTML. No script host is needed unless a filter takes inline script out."}
            hosts = [host for host in summary["script_hosts"] if host.get("allowed_by_all_enforced", True)]
            ready = [host for host in hosts if {"attacker_hostable", "gtm"} & set(host["classes"])]
            for host in sorted(ready, key=lambda host: bool(host.get("paths"))):  # where anyone can publish, and we can use it as it is, first
                paths = host.get("paths") or []
                yield (site, host["host"]), f"{site} runs scripts from {host['host']}", {
                    "basis": ["ready", *paths], "have": "; ".join([*host.get("notes", []), *([f"the CSP only allows {', '.join(paths)}"] if paths else [])]),
                    "need": "HTML injection here that keeps a script tag" + (", and an open redirect on a host this page allows" if paths else ""),
                    "next": "Browsers don't check the path again after a redirect: put a harmless script there and load it through one." if paths else
                            "Put a harmless script there and load it from the injection."}
            others = sorted(host["host"] + (f" (only {', '.join(host['paths'])})" if host.get("paths") else "")
                            for host in hosts if host not in ready and host.get("needs_review"))
            if others:  # one lead: a page can allow dozens, and one each buries everything else
                yield (site, "hosts"), f"{site} runs scripts from {f'{len(others)} more hosts' if len(others) > 1 else others[0]}", {
                    "basis": others, "have": ", ".join(others), "need": "something on one of them that runs what you give it, and HTML injection here",
                    "next": "Load csp-bypass and look for uploads, JSONP or old libraries there. The script's own output lists every host and why."}
        for row in data["cors"]:
            kinds = [kind for kind in row["classes"] if kind.startswith(("reflects_any", "allows_"))]
            if kinds:
                yield (row["target"], *kinds), f"{row['target']} lets other sites read its answer", {
                    "have": ", ".join(kinds), "need": "an answer there that is worth reading when the victim is signed in",
                    "next": "Fetch it with your own account from a page on an origin it allows."}
    except (KeyError, TypeError) as exc:
        raise Unreadable(f"its report isn't laid out as expected ({type(exc).__name__}: {exc})") from exc


def _apk(answer: Answer, spec: dict) -> Found:
    """`apk_prefingerprint.py`: what other apps and links can open, the ones no permission guards."""
    data = _json(_printed(answer, r'^  "surface_registry_path": "(.+)",?$'))
    try:
        entries = data["entries"]
        for row in entries:
            more = row.get("metadata") or {}
            if row["surface_type"] == "url-scheme" and row.get("exported"):
                yield (row["surface_type"], row["name"], row["class_name"]), f"{row['name']}:// opens {row['class_name']}", {
                    "have": "; ".join(row.get("evidence") or [])}
            elif row.get("component_type") and row["surface_type"] != "content-provider" and not more.get("permission"):
                yield (row["component_type"], row["class_name"]), f"any app can open the {row['component_type']} {row['class_name']}", {
                    "have": "; ".join(row.get("evidence") or [])}
    except (KeyError, TypeError) as exc:
        raise Unreadable(f"its report isn't laid out as expected ({type(exc).__name__}: {exc})") from exc


READERS: dict[str, Callable[[Answer, dict], Found]] = {
    "rows": _rows, "chains": _chains, "gadgets": _gadgets, "saved-leads": _saved_leads, "niche-xss": _niche,
    "listeners": _listeners, "trust-map": _trust, "apk": _apk}


def read(answer: Answer, spec: dict) -> list[Lead]:
    """The leads in one answer, in the script's own order. Raises Unreadable when they can't be told apart.

    Two that look the same to us and read differently both stay, and get an id from how they read: which of them came first
    can change, and a verdict must not move to the other one. Only when nothing but the line tells them apart, the line is in it
    too, so those open again when it moves. Two that read the same are one, and it says so."""
    found: dict[str, dict[str, Lead]] = {}
    times: dict[tuple[str, str], int] = {}
    try:
        for same, what, more in READERS[spec.get("reader", "rows")](answer, spec):
            more = {**{word: spec[word] for word in WORDS if word in spec and "{" not in spec[word]}, **more}
            basis = more.pop("basis", what)
            made = Lead(more.pop("id", "") or _id(answer.job, *same), answer.job, _clip(what, WHAT_CHARS), **more)
            made.have, made.need, made.now = _clip(made.have), _clip(made.need), made.now or _id(_placeless(str(basis)))
            found.setdefault(made.id, {}).setdefault(made.what, made)
            times[made.id, made.what] = times.get((made.id, made.what), 0) + 1
    except OSError as exc:
        raise Unreadable(f"{exc.strerror or type(exc).__name__}: {exc.filename}") from exc
    for name, alike in found.items():
        reads = Counter(map(_placeless, alike))
        for what, lead in alike.items():
            if times[name, what] > 1:
                lead.have = f"{times[name, what]} times in its report; {lead.have}"
            if len(alike) > 1:
                lead.id = _id(name, what if reads[_placeless(what)] > 1 else _placeless(what))
    return [lead for alike in found.values() for lead in alike.values()]


def keep(folder: Path, leads: list[Lead]) -> None:
    """Leave what a run found in its own folder. Reports can be shared between runs, and the next one overwrites them."""
    part = folder / f".{KEPT}.part"
    part.write_text(json.dumps([asdict(lead) for lead in leads]), encoding="utf-8")
    part.replace(folder / KEPT)


def kept(folder: Path) -> list[Lead] | None:
    """What ``keep`` left there. None when there is nothing we can use, so the caller reads the answer again."""
    try:
        return [Lead(**row) for row in json.loads((folder / KEPT).read_text(encoding="utf-8"))]
    except (OSError, ValueError, TypeError):
        return None


# --- verdicts -------------------------------------------------------------------------------------

def record(folder: Path, lead: Lead, result: str, why: str, *, url: str = "", attempt: str = "", agent: str = "", run_id: str = "") -> dict:
    """Add one verdict. Nothing is overwritten: a later verdict on the same lead counts, and the earlier ones stay readable."""
    from agents.niche_xss import private
    if result not in RESULTS:
        raise ValueError(f"{result!r} is not a verdict; use one of {', '.join(RESULTS)}")
    if not why.strip():
        raise ValueError("say why, so the next hunter doesn't have to find out again")
    row = {"lead": lead.id, "result": result, "why": safe(why.strip()), "job": lead.job, "what": lead.what, "url": private.link(url),
           "saw": lead.now, "attempt": attempt, "agent": agent, "run_id": run_id, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / FILE, "a+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        broken = handle.seek(0, 2) and (handle.seek(-1, 2), handle.read(1))[1] != b"\n"  # a write that was cut short
        handle.write((b"\n" if broken else b"") + json.dumps(row).encode() + b"\n")
    return row


def verdict_on(lead: Lead, past: dict[str, list[dict]]) -> dict | None:
    """The last verdict on the lead as it is now. One on what it was before it changed doesn't count."""
    return next((row for row in reversed(past.get(lead.id, [])) if not (row.get("saw") and lead.now and row["saw"] != lead.now)), None)


def verdicts(folder: Path) -> tuple[dict[str, list[dict]], int]:
    """Every verdict by lead id, oldest first, and how many lines couldn't be read."""
    found: dict[str, list[dict]] = {}
    damaged = 0
    try:
        with open(folder / FILE, encoding="utf-8", errors="replace") as handle:
            for line in filter(str.strip, handle):
                try:
                    row = json.loads(line)
                    found.setdefault(row["lead"], []).append({"result": row["result"], "why": row["why"], "at": row["at"], **row})
                except (ValueError, KeyError, TypeError):
                    damaged += 1
    except FileNotFoundError:
        pass
    return found, damaged
