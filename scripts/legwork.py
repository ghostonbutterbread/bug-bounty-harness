#!/usr/bin/env python3
"""Find and run the scripts that fit a class and a page, and print the results ready for a packet.

`bbh --class xss --program acme` shows what there is and the command for each.
Bunny runs the quick lookups (`run --quick`) and hands the rest out; whoever gets
a script runs it from here with --job. Which scripts fit, and who runs each of
the others, is in agents/legwork.json. Quick lookups go first, together. Slow scripts
go one at a time on this machine, after a check that it has memory to spare. A
slow result from the last 24 hours is shown again, not run again, so five hunters
on one page cost one run.

Nothing here sends payloads by itself: those scripts run only when you name them
with --job. A page outside the program's saved scope is not opened, nor is any page
of a program that wants our traffic labelled until you pass the label.

  bbh scripts/legwork.py run --program acme --class xss --url https://app.acme.com/settings
  bbh scripts/legwork.py run --program acme --class xss --url URL --flows lane.mitm   # niche-xss reuses your traffic
  bbh scripts/legwork.py run --program acme --class ssrf --url URL --job ssrf-sweep --with param=url
  bbh scripts/legwork.py results --program acme --url URL     # any time, also while it runs
  bbh scripts/legwork.py plan --program acme --class xss --url URL
  bbh scripts/legwork.py table                                # who runs what

What a script finds is a lead with an id: what we have, what's missing, what to
do next. Say how each one ended, and every later run and packet shows it:

  bbh scripts/legwork.py leads --program acme [--class xss] [--url URL]   # what's still open
  bbh scripts/legwork.py leads 1a2b3c4d --program acme                    # one lead, and how to take it further
  bbh scripts/legwork.py verdict 1a2b3c4d failed --program acme --why "server strips <"

Exit: 0 all of it finished; 3 something finished with gaps, failed or couldn't
run (it says which); 1 nothing finished; 2 usage.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import class_scripts  # noqa: E402  (next to this file)
from agents import script_leads  # noqa: E402

TABLE = ROOT / "agents" / "legwork.json"
TOUCHES = ("nothing", "platform", "page", "payloads")
FRESH_HOURS = 24
SHOW_LINES = 12
LINE_CHARS = 300
LEADS_SHOWN = 6     # in a packet, for each script; `leads` lists the rest
LOCAL = ("127.0.0.1", "localhost", "::1")
PART = re.compile(r"\{([\w-]+)\}")
OWN = ("program", "lane", "family", "class", "url", "host", "origin", "har", "flows", "js", "apk", "routes", "cdp",
       "header", "already-identified", "out")  # values with an option of their own, or none; the rest comes from --with
FILES = ("har", "flows", "js", "apk", "routes")
LOST_HOURS = 6    # a run on another machine that hasn't ended by then isn't coming back
STOP_SECONDS = 10


class Usage(Exception):
    """The command can't be carried out as asked."""


@dataclass(frozen=True)
class Job:
    name: str
    run: str
    gives: str
    classes: tuple[str, ...]
    touches: str = "nothing"
    slow: bool = False
    later: str = ""         # the sign that calls for it; empty means it runs by itself
    needs: str = ""         # in words, for "not run: needs ..."
    show: int = SHOW_LINES  # lines worth having in a packet; below zero counts from the end
    lanes: tuple[str, ...] = ()  # only in these lanes; empty means any
    who: str = "hunter"     # whose work it helps: recon maps, a hunter tests an idea
    read: str = "out.txt"   # the file in the run's folder that holds the answer
    done: tuple[int, ...] = (0,)
    gaps: tuple[int, ...] = (3,)
    empty: str = ""         # what it says when nothing is stored yet, if it calls that an error
    saved: tuple[str, ...] = ()  # inputs that spare it the page load, such as recorded flows
    instead: dict = field(default_factory=dict)  # input -> the command to use when we have it
    leads: dict = field(default_factory=dict)  # how to pick the leads out of its answer; empty means it prints facts

    @property
    def script(self) -> str:
        return self.run.split()[0]

    def command(self, values: dict[str, list[str]]) -> str:
        return next((run for name, run in self.instead.items() if values.get(name)), self.run)

    def fits(self, name: str, lane: str = "") -> bool:
        return ("*" in self.classes or name in self.classes) and (not lane or not self.lanes or lane in self.lanes)


@dataclass
class Result:
    job: Job
    status: str             # finished, gaps, failed, running, cut off, not run
    why: str = ""
    folder: Path | None = None
    started: float = 0
    ended: float = 0
    record: dict = field(default_factory=dict)
    reused: bool = False    # an earlier result, shown in place of a new run
    older: bool = False     # a later run answered the same question, and not all of it

    @property
    def url(self) -> str:
        return self.record.get("url", "")


def load(path: Path = TABLE) -> tuple[dict[str, Job], dict[str, dict]]:
    """The jobs Bunny runs, and the other groups of scripts with the reason Bunny doesn't."""
    data = json.loads(path.read_text(encoding="utf-8"))
    jobs = {}
    for name, row in data["jobs"].items():
        jobs[name] = Job(name=name, **{key: tuple(value) if isinstance(value, list) else value for key, value in row.items()})
    return jobs, data["others"]


def render(template: str, values: dict[str, list[str]]) -> tuple[list[str], list[str]]:
    """Fill a command in. Returns it with the names that are still missing.

    [square brackets] hold an optional part: it is left out when its value isn't
    given, and repeated when there are several.
    """
    missing: list[str] = []
    out: list[str] = []

    def fill(text: str, picked: dict[str, str]) -> str:
        def one(match: re.Match) -> str:
            name = match.group(1)
            if name not in picked:
                missing.append(name)
                return match.group(0)
            return picked[name]
        return PART.sub(one, text)

    first = {name: given[0] for name, given in values.items() if given}
    for piece in re.findall(r"\[[^\]]*\]|[^\s\[]+", template):
        if not piece.startswith("["):
            out.append(fill(piece, first))
            continue
        names = PART.findall(piece)
        if not all(values.get(name) for name in names):
            continue
        for turn in range(max(len(values[name]) for name in names)):
            picked = {name: values[name][min(turn, len(values[name]) - 1)] for name in names}
            out += [fill(word, picked) for word in piece[1:-1].split()]
    return out, list(dict.fromkeys(missing))


# --- where results live ---------------------------------------------------------------------------

def lane_folder(program: str, lane: str, family: str | None) -> Path:
    from agents.storage_resolver import resolve
    return Path(resolve(program, lane=lane, family=family).lane_root) / "legwork"


def file_at(value: str) -> Path | None:
    """The file a value points to, if it does. A piece of code can be far too long to be a path."""
    try:
        path = Path(value).expanduser()
        return path.resolve() if ("/" in value or path.suffix) and path.is_file() else None
    except (OSError, RuntimeError, ValueError):
        return None


def contents(value: str) -> str:
    """A fingerprint of what is in a file, or of the names, sizes and times in a folder."""
    path, seen = Path(value), hashlib.sha256()
    if path.is_file():
        with open(path, "rb") as handle:
            while block := handle.read(1 << 20):
                seen.update(block)
    for one in sorted(path.rglob("*")) if path.is_dir() else []:
        about_one = one.stat()
        seen.update(f"{one.relative_to(path)} {about_one.st_size} {about_one.st_mtime_ns}\n".encode("utf-8", "surrogateescape"))
    return seen.hexdigest()[:16]


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]+", "_", text).strip("_.")[:60] or "program"


def about(url: str, class_name: str) -> str:
    from agents.niche_xss.private import link
    at = urlsplit(link(url))
    return slug(f"{at.netloc}{at.path}") if url else slug(class_name)


def stamp(value: str) -> str:
    """Changes when the file, or anything in the folder, does."""
    path = Path(value)
    if path.is_file():
        return f"{path.stat().st_size} {path.stat().st_mtime_ns}"
    seen = hashlib.sha256()
    for folder, below, names in os.walk(path):
        below.sort()
        for name in sorted(names):
            with contextlib.suppress(FileNotFoundError):  # gone since we listed it, which is a change too
                at = os.stat(os.path.join(folder, name))
                seen.update(f"{folder}/{name} {at.st_size} {at.st_mtime_ns}\n".encode("utf-8", "surrogateescape"))
    return seen.hexdigest()


def key(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "surrogateescape")).hexdigest()[:10]


def job_folder(base: Path, job: Job, command: list[str], url: str, class_name: str, inputs: list[str]) -> Path:
    """One folder per job, exact input and version of the script, so the same question finds the earlier answer."""
    script = ROOT / job.script
    version = hashlib.sha256(script.read_bytes()).hexdigest() if script.is_file() else ""
    return base / job.name / f"{about(url, class_name)}-{key(*command, version, *map(stamp, inputs))}"


def write_json(path: Path, data: dict) -> None:
    draft = path.with_suffix(".tmp")
    draft.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(draft, path)


def born(pid: int) -> str:
    """When that process started, so a reused number isn't taken for it. Empty when it's gone."""
    try:
        state = Path(f"/proc/{int(pid)}/stat").read_text(encoding="ascii", errors="replace").rsplit(")", 1)[1].split()
    except (OSError, ValueError, IndexError):
        return ""
    return "" if state[0] == "Z" else state[19]


def alive(record: dict) -> bool | None:
    """Is the script still going, with or without the legwork that started it? None when it's on another machine."""
    if record.get("host") != os.uname().nodename:
        return None
    return any(when and born(pid) == when for pid, when in record.get("processes", []))


def read_run(job: Job, folder: Path) -> Result | None:
    """What one run folder says happened."""
    try:
        record = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        return Result(job, "failed", f"its record can't be read ({exc})", folder)
    result = Result(job, record.get("status", "running"), record.get("why", ""), folder, record.get("started", 0),
                    record.get("ended", 0), record)
    if result.status == "running":
        going = alive(record)
        if going is None and time.time() - result.started < LOST_HOURS * 3600:
            result.why = f"on {record.get('host')}, so we can't see from here how far it is"
        elif not going:
            result.status, result.why = "cut off", STOPPED
    return result


def runs(folder: Path) -> list[Path]:
    """Every run of one job on one input, newest first."""
    try:
        return sorted((p for p in folder.iterdir() if p.is_dir()), reverse=True)
    except FileNotFoundError:
        return []


# --- running --------------------------------------------------------------------------------------

def state_folder() -> Path:
    folder = Path(os.environ.get("XDG_STATE_HOME") or "~/.local/state").expanduser() / "bbh-legwork"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def say(text: str) -> None:
    print(f"legwork: {text}", file=sys.stderr, flush=True)


@dataclass
class Turn:
    """A held lock, with a line in it that tells whoever waits who has it."""
    handle: object
    who: str

    def sign(self, pid: int) -> None:
        self.handle.seek(0)
        self.handle.truncate()
        self.handle.write(f"{self.who} (pid {pid})")
        self.handle.flush()


@contextlib.contextmanager
def turn(name: str, waiting_for: str):
    """Hold a machine-wide lock. The script we start holds it with us, so it stays held if only we are killed."""
    with open(state_folder() / f"{name}.lock", "a+", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.seek(0)
            say(f"{waiting_for} waits for {handle.read().strip() or 'another run'}")
            fcntl.flock(handle, fcntl.LOCK_EX)
        held = Turn(handle, waiting_for)
        held.sign(os.getpid())
        yield held


def room(minutes: int) -> str:
    """Wait for memory. Returns "" when there is some, else why not."""
    import memory_guard  # next to this file
    if memory_guard.check()["status"] == "ok":
        return ""
    say(f"this machine is short on memory; waiting up to {minutes} minutes")
    found = memory_guard.wait_for_ok(minutes * 60, 15)
    return "" if found["status"] == "ok" else (
        f"this machine was short on memory for {minutes} minutes ({', '.join(found['reasons'])}); start it again later")


def refusal(job: Job, args: argparse.Namespace, values: dict[str, list[str]]) -> str:
    """Why this job may not touch the page, or "" when it may (or doesn't)."""
    if job.touches not in ("page", "payloads") or any(values.get(name) for name in job.saved):
        return ""
    if urlsplit(args.url or "").hostname in LOCAL:
        return ""
    from agents.scope_validator import ScopeValidator
    from agents.traffic_identity import missing_identity
    try:
        scope = ScopeValidator(args.program, strict=True)
        state, _, reason = scope.classify_target(args.url or "")
    except (OSError, ValueError, RuntimeError) as exc:
        return f"no usable saved scope for {args.program} ({exc}); load pullscope"
    if state != "in":
        return f"not in {args.program}'s saved scope: {reason}"
    headers = {name.strip(): value.strip() for name, _, value in (pair.partition(":") for pair in values.get("header", []))
               if value and "{header}" in job.run}
    suffix = (values.get("agent-suffix") or [""])[0] if "{agent-suffix}" in job.run else ""
    if args.already_identified and values.get("cdp") and "{cdp}" in job.run:
        return ""
    rule = missing_identity(scope.scopes_base / args.program, headers, suffix)
    if not rule:
        return ""
    ways = [way for part, way in (("{header}", "--header 'Name: value' (for a User-Agent tag, the whole User-Agent)"), ("{agent-suffix}", "--with agent-suffix=TAG"),
                                  ("{cdp}", "--cdp with --already-identified")) if part in job.run]
    return "this program wants our traffic labelled, " + (
        f"so pass {' or '.join(ways)}" if ways else "and this script can't add a label") + f". {rule}"


def private_values(values: dict[str, list[str]]) -> dict[str, str]:
    """Values that may hold a login or a tag, and what to show in their place."""
    from agents.niche_xss.private import NAMES
    hide = {}
    for name, given in values.items():
        for value in given:
            head, _, rest = value.partition(":") if name == "header" else (name, "", value)
            login = head.strip().lower() == "cookie" or bool(NAMES.search(head.strip()))
            if name == "header":
                hide |= {value: f"{head}: ...", rest.strip(): "..."}
            elif name == "cdp" or login and not file_at(value):
                hide[value] = "..."
            if login:  # a script may repeat just one cookie, or the token without "Bearer"
                parts = [part.partition("=")[2] or part for part in re.split(r"[;,\s]+", rest)]
                hide |= {part: "..." for part in parts if len(part) >= 6 and not file_at(part)}
    hide.pop("", None)
    return hide


def scrub(text: str, url: str, private: dict[str, str]) -> str:
    """Text as it may be saved: no logins, no tokens from the address."""
    from agents.niche_xss import private as clean
    if url:
        text = text.replace(url, clean.link(url))
    for value in sorted(private, key=len, reverse=True):
        # A short one, such as a user name, is also part of folder names: there it stays.
        found = re.escape(value) if len(value) >= 12 else rf"(?<![\w/]){re.escape(value)}(?![\w/])"
        text = re.sub(found, lambda _: private[value], text)
    return clean.text(text)


def shown(command: list[str], url: str, private: dict[str, str]) -> str:
    return "bbh " + shlex.join(scrub(part, url, private) for part in command)


CHILDREN: set[subprocess.Popen] = set()
STOPS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)


class Stop:
    code = 0           # what we exit with, once we've been told to stop
    launching = False  # a script is starting, so we don't have its pid yet


STOPPED = "it was stopped before it finished; run it again"
NOTHING_STORED = "nothing stored yet"


@contextlib.contextmanager
def taking_children_along():
    """When we are told to stop, stop the scripts we started too, and wait until they have."""
    def tell(number: int) -> None:
        for child in list(CHILDREN):
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, number)

    def stop(signum: int, _frame: object) -> None:
        if Stop.code:  # told twice: end the script now, and still wait for it, or nothing would be left to end it
            tell(signal.SIGKILL)
            return
        Stop.code = 128 + signum
        tell(signal.SIGTERM)
        impatient = threading.Timer(STOP_SECONDS, tell, [signal.SIGKILL])
        impatient.daemon = True
        impatient.start()
        if not Stop.launching:
            raise SystemExit(Stop.code)

    # Under nohup, hanging up is already ignored, and stays that way.
    before = {number: signal.signal(number, stop) for number in STOPS if signal.getsignal(number) != signal.SIG_IGN}
    try:
        yield
    finally:
        Stop.code = 0
        for number, handler in before.items():
            signal.signal(number, handler)


def launcher(job: Job, command: list[str]) -> list[str]:
    """Through this checkout's own bbh, so a script gets the right Python. Slow ones make way for everything else."""
    argv = [sys.executable, str(ROOT / "scripts" / "bbh.py"), *command]
    if job.script.endswith(".js"):
        argv = ["node", str(ROOT / job.script), *command[1:]]
    return ["nice", "-n", "10", *argv] if job.slow else argv


def start(job: Job, command: list[str], folder: Path, about_it: dict, say_safely, lock: Turn | None = None) -> Result:
    """Run one script to its end and keep its output next to a record of how it went."""
    folder.mkdir(parents=True)
    began = time.time()
    record = {"job": job.name, **about_it, "status": "running", "started": began, "host": os.uname().nodename,
              "processes": [[os.getpid(), born(os.getpid())]]}
    write_json(folder / "run.json", record)
    status, why, code = "failed", "", None
    try:
        with open(folder / "out.txt", "wb") as out, open(folder / "err.txt", "wb") as err:
            Stop.launching = True
            try:
                child = subprocess.Popen(launcher(job, command), stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                         start_new_session=True, pass_fds=(lock.handle.fileno(),) if lock else ())
                CHILDREN.add(child)
            finally:
                Stop.launching = False
            try:
                if Stop.code:  # the stop came while it was starting
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGTERM)
                    raise SystemExit(Stop.code)
                if lock:
                    lock.sign(child.pid)
                record["processes"].append([child.pid, born(child.pid)])
                write_json(folder / "run.json", record)
                code = child.wait()
            except BaseException:
                child.wait()  # it was told to stop; the timer sees to it that it does
                raise
            finally:
                CHILDREN.discard(child)
        crashed = code != 0 and "Traceback (most recent call last)" in tail(folder / "err.txt", 65536)
        status = "failed" if crashed else "finished" if code in job.done else "gaps" if code in job.gaps else "failed"
        why = "" if status == "finished" else f"exit {code}"
        if code and (Stop.code or code in {-number for number in STOPS}):
            status, why = "cut off", STOPPED
        elif code in (-signal.SIGKILL, 128 + signal.SIGKILL):
            why = "it was killed, most likely for using too much memory"
        elif status == "failed" and job.empty and not crashed and job.empty in tail(folder / "err.txt"):
            status, why = "finished", NOTHING_STORED
        elif status == "failed":
            why += f": {clip(say_safely(last_line(folder)))}"  # cut last: half a login wouldn't be recognised
    except OSError as exc:
        why = say_safely(f"couldn't start it: {exc}")
    except BaseException:
        write_json(folder / "run.json", {**record, "status": "cut off", "ended": time.time(), "why": STOPPED})
        raise
    record |= {"status": status, "why": why, "ended": time.time(), "exit": code}
    write_json(folder / "run.json", record)
    return Result(job, status, why, folder, began, record["ended"], record)


def last_line(folder: Path) -> str:
    """The last thing a script said, which is normally the reason it stopped."""
    for name in ("err.txt", "out.txt"):
        lines = [line for line in tail(folder / name, 65536).splitlines() if line.strip()]
        if lines:
            return lines[-1].strip()
    return "it gave no reason"


def tail(path: Path, size: int = 4096) -> str:
    with open(path, "rb") as handle:
        handle.seek(0, os.SEEK_END)
        handle.seek(max(0, handle.tell() - size))
        return handle.read().decode("utf-8", "replace")


# --- printing -------------------------------------------------------------------------------------

def clip(line: str) -> str:
    line = line.rstrip()
    return line if len(line) <= LINE_CHARS else line[:LINE_CHARS] + " …"


def clock(when: float) -> str:
    return datetime.fromtimestamp(when, timezone.utc).strftime("%m-%d %H:%MZ")


def leads_in(result: Result, args: argparse.Namespace) -> tuple[list[script_leads.Lead], str]:
    """The leads in one result, and why there are none when they couldn't be read."""
    if not result.job.leads or not result.folder or result.status not in ("finished", "gaps", "cut off"):
        return [], ""
    if result.why == NOTHING_STORED:
        return [], ""
    kept = script_leads.kept(result.folder)
    if kept is not None:
        return kept, ""
    layout = program_layout(args)
    answer = script_leads.Answer(result.job.name, result.folder, result.url, ", ".join(result.record.get("with", [])),
                                 layout.program, layout.lane, layout.family, result.record.get("inputs", ""))
    try:
        return script_leads.read(answer, result.job.leads), ""
    except script_leads.Unreadable as exc:
        return [], str(exc)


def ended(row: dict) -> str:
    return f"{row['result']} on {row['at'][5:10]}: {clip(row['why'])}"


def card(number: int, lead: script_leads.Lead, shared: dict[str, str], past: dict[str, list[dict]]) -> list[str]:
    """One open lead in a packet. What is the same for all of them was said once, above."""
    return [f"    {number}. [{lead.id}] {lead.what}"] + [
        f"       {word.upper():<5}{clip(getattr(lead, word))}" for word in script_leads.WORDS if getattr(lead, word) and word not in shared] + [
        f"       BEFORE it changed: {ended(row)}. To end it as it reads here, add --saw {lead.now}" for row in past.get(lead.id, [])[-1:]]


def list_leads(result: Result, leads: list[script_leads.Lead], past: dict[str, list[dict]], args: argparse.Namespace) -> list[str]:
    """The open leads of one result, then the ones somebody already settled."""
    said = {lead.id: script_leads.verdict_on(lead, past) for lead in leads}
    fresh, settled = [lead for lead in leads if not said[lead.id]], [lead for lead in leads if said[lead.id]]
    lines = [f"    LEADS: {len(fresh)} open" + (f", {len(settled)} settled" if settled else "")]
    if result.job.leads.get("raw") and result.job.leads.get("reader") == "niche-xss":
        fresh = []  # its own output lists them, with the same ids
    shared = {word: getattr(fresh[0], word) for word in script_leads.WORDS
              if len(fresh) > 1 and len({getattr(lead, word) for lead in fresh}) == 1 and getattr(fresh[0], word)}
    lines += [f"    {word.upper()} (all of them): {text}" for word, text in shared.items()]
    for number, lead in enumerate(fresh[:LEADS_SHOWN], 1):
        lines += card(number, lead, shared, past)
    if len(fresh) > LEADS_SHOWN:
        lines.append(f"    showing {LEADS_SHOWN} of {len(fresh)} open; the rest: bbh scripts/legwork.py leads {whose(args)} --job {result.job.name}")
    lines += [f"    settled [{lead.id}] {clip(lead.what)[:100]}: {ended(said[lead.id])}" for lead in settled[:LEADS_SHOWN]]
    if len(settled) > LEADS_SHOWN:
        lines.append(f"    and {len(settled) - LEADS_SHOWN} more settled")
    return lines


def whose(args: argparse.Namespace) -> str:
    return shlex.join(["--program", args.program, "--lane", args.lane, *(["--family", args.family] if args.family else [])])


def describe(result: Result, args: argparse.Namespace) -> str:
    """One result as it should read in a packet: how it went, its leads or the top of the output, where the rest is."""
    job, status = result.job, result.status
    head = {"finished": "done", "gaps": "done, WITH GAPS", "failed": "FAILED, so this says nothing about the page",
            "running": f"still running, since {clock(result.started)}", "cut off": "CUT OFF, not a result",
            "not run": "not run"}[status]
    if status in ("finished", "gaps"):
        head += f" at {clock(result.ended)}" + (", so not run again" if result.reused else "")
    given = f" [{', '.join(result.record['with'])}]" if result.record.get("with") else ""
    lines = [f"### {job.name}{given}: {head}" + (f" ({result.why})" if result.why else ""), job.gives]
    if not result.folder:
        return lines[0]
    out = result.folder / job.read
    if not out.is_file():
        out = result.folder / "out.txt"
    leads, trouble = leads_in(result, args)
    if trouble and status != "cut off":
        lines.append(f"    Couldn't pick the leads out of this ({trouble}), so they have no ids here. Read it yourself.")
    if leads:
        past, damaged = script_leads.verdicts(lane_folder(args.program, args.lane, args.family))
        lines += list_leads(result, leads, past, args)
        if damaged:
            lines.append(f"    {damaged} saved verdicts couldn't be read, so an open lead here may have been settled")
        if not job.leads.get("raw"):
            lines.append(f"    its own output: {out}")
            return "\n".join(lines + notes(result))
    if job.leads and not leads and not trouble and status in ("finished", "gaps") and "--json" in PART.sub("", job.run):
        return "\n".join(lines + [f"    LEADS: none; its own output: {out}"] + notes(result))
    total, top = 0, deque(maxlen=-job.show if job.show < 0 else None)
    if out.is_file():
        with open(out, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                total += 1
                if job.show < 0 or len(top) < job.show:
                    top.append("    " + clip(line))
    if top:
        lines += top
    elif not total and status == "finished" and not result.why:
        said = (result.folder / "err.txt").stat().st_size if (result.folder / "err.txt").is_file() else 0
        lines.append("    (it printed nothing" + (f"; what it said along the way: {result.folder / 'err.txt'})" if said else ")"))
    if total > len(top):
        lines.append(f"    showing {'the last ' if job.show < 0 else ''}{len(top)} of {total} lines; the rest: {out}" if top else
                     f"    {total} lines, to read when you get there: {out}")
    return "\n".join(lines + notes(result))


def notes(result: Result) -> list[str]:
    """What a reader has to know about how it went."""
    lines = []
    if result.status in ("gaps", "failed") and result.job.read != "err.txt" and (result.folder / "err.txt").stat().st_size:
        lines.append(f"    what it said about that: {result.folder / 'err.txt'}")
    if result.status == "gaps" and result.job.leads:
        lines.append("    It didn't get to everything, so a lead from an earlier run that isn't here may still hold: `legwork.py leads` lists those too.")
    if result.job.touches == "payloads":
        lines.append("    This sent payloads: whoever ran it logs it as an Attempt (scripts/append_attempt.py) if the script didn't.")
    return lines


def heading(program: str, class_name: str, url: str) -> str:
    from agents.niche_xss.private import link
    return f"## Script results: {program}, {class_name or 'any class'}, {link(url) if url else 'whole program'}"


def how_to_read(args: argparse.Namespace) -> str:
    return ("These scripts already ran, so spend your time on the page. What they print are leads, not findings, "
            "and a quiet script doesn't mean a clean page.\n"
            "Pick the ones you believe in, follow them wherever they go, and say how each one ended: "
            f"bbh scripts/legwork.py verdict ID {'|'.join(script_leads.RESULTS)} {whose(args)} --why '...'")


def leftovers(jobs: dict[str, Job], class_name: str, lane: str, waiting: list[tuple[Job, list[str]]]) -> str:
    lines = [f"- `{job.name}` needs {job.needs or ', '.join(names)}. {job.gives}"
             for job, names in waiting]
    lines += [f"- `{job.name}`, when {job.later}. {job.gives}" + (" Sends payloads." if job.touches == "payloads" else "")
              for job in jobs.values() if job.later and job.fits(class_name, lane)]
    return "\n".join(["### More, when you need it",
                      "The same command with `--job NAME` starts one.", *lines]) if lines else ""


# --- commands -------------------------------------------------------------------------------------

def canonical_class(name: str) -> str:
    from agents.vuln_classes import _class_key, class_labels
    if not name:
        return ""
    found = class_labels().get(_class_key(name))
    if not found:
        raise Usage(f"unknown class {name!r}; use one from agents/class-skills.json: "
                    + ", ".join(sorted(set(class_labels().values()))))
    return found


def program_layout(args: argparse.Namespace):
    """Where this program's files are. A mistyped name is refused, or it would get a folder of its own."""
    from agents.storage_resolver import resolve
    layout = resolve(args.program, lane=args.lane, family=args.family)
    root = Path(layout.program_root)  # <shared>/<family>/<program>, and <shared>/scopes/<program> sits next to it
    if not any((family / root.name).is_dir() for family in root.parent.parent.glob("*")):
        raise Usage(f"no files and no saved scope for {args.program!r}; check the name, or load pullscope to start it")
    return layout


def gather(args: argparse.Namespace) -> dict[str, list[str]]:
    """Every value a command can ask for, by name."""
    layout = program_layout(args)
    values: dict[str, list[str]] = {"program": [layout.program], "lane": [layout.lane], "family": [layout.family]}
    if args.class_name:
        values["class"] = [args.class_name]
    if args.url:
        at = urlsplit(args.url)
        if at.scheme not in ("http", "https") or not at.hostname:
            raise Usage(f"--url needs a full address, such as https://app.example.com/settings, not {args.url!r}")
        if at.username or at.password:
            raise Usage("take the login out of --url; pass it with --header or use --cdp")
        values |= {"url": [args.url], "host": [at.hostname], "origin": [f"{at.scheme}://{at.netloc}"]}
    for name in FILES:
        given = getattr(args, name)
        if given:
            path = Path(given).expanduser().resolve()
            if not path.exists():
                raise Usage(f"--{name}: {path} doesn't exist")
            values[name] = [str(path)]
    if args.cdp:
        values["cdp"] = [args.cdp]
        if args.already_identified:
            values["already-identified"] = ["--already-identified"]
    if args.header:
        values["header"] = args.header
    for pair in args.extra:
        name, equals, value = pair.partition("=")
        if not equals or not value:
            raise Usage(f"--with takes name=value, not {pair!r}")
        values.setdefault(name.strip(), []).append(str(file_at(value) or value))
    return values


def nobody_asks(args: argparse.Namespace, chosen: list[Job]) -> None:
    """Stop on a --with that no chosen job reads. Left out quietly, it would look like that value had been tested."""
    asked = {name for job in chosen for name in PART.findall(job.run)}
    if unused := sorted({pair.partition("=")[0].strip() for pair in args.extra} - asked):
        raise Usage(f"nothing here reads --with {', '.join(unused)}. " + "; ".join(
            f"{job.name} takes {', '.join(sorted(set(PART.findall(job.run)) - set(OWN))) or 'no --with'}" for job in chosen[:6]))


def choose(jobs: dict[str, Job], args: argparse.Namespace) -> list[Job]:
    unknown = [name for name in args.job if name not in jobs]
    if unknown:
        raise Usage(f"no job named {', '.join(unknown)}; there is: {', '.join(jobs)}")
    if args.job:
        if getattr(args, "quick", False):
            raise Usage("--quick picks the lookups for you; leave out --job, or leave out --quick")
        return [jobs[name] for name in args.job]
    return [job for job in jobs.values() if not job.later and job.fits(args.class_name, args.lane)]


def split(chosen: list[Job], values: dict[str, list[str]]) -> tuple[list[tuple[Job, list[str]]], list[tuple[Job, list[str]]]]:
    """Jobs that can run, with their commands, and jobs that lack an input, with its name."""
    ready, waiting = [], []
    for job in chosen:
        command, missing = render(job.command(values), {**values, "out": ["{out}"]})
        (waiting if missing else ready).append((job, missing or command))
    return ready, waiting


def carry_out(job: Job, command: list[str], base: Path, args: argparse.Namespace, values: dict[str, list[str]]) -> Result:
    """Run one job, or hand back the result that already answers it."""
    from agents.niche_xss.private import link
    used = PART.findall(job.command(values))
    inputs = [value for name in used for value in values.get(name, [])
              if name in FILES and name != "flows" or name not in OWN and file_at(value)]  # flows: may still be recording
    home = job_folder(base, job, command, args.url or "", args.class_name, inputs)
    private = private_values(values)

    def safely(text: str) -> str:
        return scrub(text, args.url or "", private)

    # What was asked, whatever the command for it looks like by now: a new version of the table replaces the old answer.
    asked = [f"{name}={value}" for name in sorted(set(used) - {"out"}) for value in values.get(name, [])]
    about_it = {"command": shown(command, args.url or "", private), "question": key(*asked), "url": link(args.url or ""),
                "class": args.class_name if "class" in used else "", "inputs": key(*map(contents, inputs)) if inputs else "",
                "with": [f"{name}={safely(value)}" for name in used if name not in OWN for value in values.get(name, [])]}

    def earlier() -> Result | None:
        for folder in runs(home):
            found = read_run(job, folder)
            if found and found.status == "running" and not (args.again and alive(found.record) is None):
                return found
            if found and found.status in ("finished", "gaps"):
                found.reused = True
                return found if not args.again and time.time() - found.ended < FRESH_HOURS * 3600 else None
        return None

    def go(lock: Turn | None = None) -> Result:
        folder = home / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        result = start(job, [part.replace("{out}", str(folder / "files")) for part in command], folder, about_it, safely, lock)
        leads, trouble = leads_in(result, args)
        if job.leads and result.status in ("finished", "gaps") and not trouble:
            try:
                script_leads.keep(folder, leads)
            except OSError as exc:
                say(f"{job.name}: its leads couldn't be kept in {folder} ({exc.strerror}), so a later run may take them away")
        return result

    if not job.slow:
        return go()
    done = earlier()
    if done:
        return done
    refused = refusal(job, args, values)
    if refused:
        return Result(job, "not run", refused)
    with turn("slow", f"{job.name} on {link(args.url) if args.url else args.program}") as lock:
        done = earlier()  # someone else may have just answered it while we waited
        if done:
            return done
        full = room(args.wait_minutes)
        if full:
            return Result(job, "not run", full)
        say(f"{job.name} started")
        return go(lock)


def run(args: argparse.Namespace) -> int:
    from agents.niche_xss.private import link
    jobs, _ = load()
    values = gather(args)
    chosen = choose(jobs, args)
    nobody_asks(args, chosen)
    ready, waiting = split(chosen, values)
    if args.job and waiting:
        raise Usage("; ".join(f"{job.name} needs {job.needs or ', '.join(names)} (--with {names[0]}=...)"
                              for job, names in waiting))
    base = lane_folder(args.program, args.lane, args.family)
    print(heading(args.program, args.class_name, args.url or ""), how_to_read(args), sep="\n", flush=True)
    results: list[Result] = []

    def note(result: Result) -> None:
        results.append(result)
        print("\n" + describe(result, args), flush=True)

    quick = [(job, command) for job, command in ready if not job.slow]
    with taking_children_along():
        with ThreadPoolExecutor(max_workers=4) as pool:
            for result in pool.map(lambda item: carry_out(*item, base, args, values), quick):
                note(result)
        slow = [(job, command) for job, command in ready if job.slow]
        if args.quick and slow:
            print(f"\n### Not started: {', '.join(job.name for job, _ in slow)}\nThese take longer. What each one does and "
                  f"the command to hand out: {lookup(args)}", flush=True)
            slow = []
        elif not args.job:
            rest = leftovers(jobs, args.class_name, args.lane, waiting)
            if rest:
                print("\n" + rest, flush=True)
            if slow:
                print(f"\n### Still to come: {', '.join(job.name for job, _ in slow)}\nSee how far they are: bbh "
                      f"scripts/legwork.py results --program {args.program} --lane {args.lane} --url {shlex.quote(link(args.url or ''))}",
                      flush=True)
        for job, command in slow:
            note(carry_out(job, command, base, args, values))
    good = [r for r in results if r.status == "finished"]
    some = [r for r in results if r.status in ("finished", "gaps", "running")]
    if not some:
        print("\nNothing finished, so there are no script results for this page.", file=sys.stderr)
        return 1
    return 0 if len(good) == len(results) else 3


def results(args: argparse.Namespace) -> int:
    """Show the newest run of everything asked about a page (or the whole program)."""
    from agents.niche_xss.private import link
    jobs, _ = load()
    page = link(args.url or "")
    waiting = split(choose(jobs, args), gather(args))[1]
    found, unreadable = newest_runs(jobs, args)
    print(heading(args.program, args.class_name, page), how_to_read(args), sep="\n")
    for result in found:
        where = " ".join(filter(None, (result.record.get("class"), "" if page else result.url)))
        print("\n" + (f"({where})\n" if where and not (page and args.class_name) else "") + describe(result, args))
    if unreadable:
        say(f"{unreadable} run folders have no record, so they aren't shown")
    if not found:
        print(f"\nNo script has run here yet: {lane_folder(args.program, args.lane, args.family)}")
        return 1
    rest = leftovers(jobs, args.class_name, args.lane, waiting) if args.class_name else ""
    if rest:
        print("\n" + rest)
    return 0


def newest_runs(jobs: dict[str, Job], args: argparse.Namespace, answered: bool = False) -> tuple[list[Result], int]:
    """The newest run of every question about a page (or the program), and how many folders have no record.

    ``answered`` is for reading leads, newest first: a run that got to everything, and before it any that didn't. What those
    don't list may still be there.
    """
    from agents.niche_xss.private import link
    base, page = lane_folder(args.program, args.lane, args.family), link(args.url or "")
    enough = ("finished",) if answered else ("finished", "gaps")
    asked: dict[tuple, list[Result]] = {}
    unreadable = 0
    for job in jobs.values():
        for home in sorted((base / job.name).glob("*")) if (base / job.name).is_dir() else []:
            tries = [read_run(job, folder) for folder in runs(home)[:None if answered else 1]]
            whole = next((n for n, r in enumerate(tries) if r and r.status in enough), len(tries))
            unreadable += sum(r is None or answered and not r.record for r in tries[:whole])   # one from before a good one doesn't matter
            for result in filter(None, tries):
                about_class, same_page = result.record.get("class", ""), not page or result.url == page
                if same_page and (not args.class_name or job.fits(args.class_name) and about_class in ("", args.class_name)):
                    asked.setdefault((job.name, result.record.get("question"), about_class, result.url), []).append(result)
    found = []
    for tries in asked.values():        # a changed script or input has a folder of its own, so one question can have several
        tries.sort(key=lambda result: result.started, reverse=True)
        if answered:
            whole = next((n for n, r in enumerate(tries) if r.status in enough), len(tries))
            told = [r for r in tries[:whole + 1] if r.status in ("finished", "gaps", "cut off")]
            for older in told[1:]:
                older.older = True
            found += told
        else:
            found.append(tries[0])
    if answered:
        found.sort(key=lambda result: result.started, reverse=True)
    return found, unreadable


def every_lead(args: argparse.Namespace) -> tuple[list[tuple[Result, list[script_leads.Lead]]], list[str]]:
    """All the leads the scripts have for this program, by the run that found them, and which answers couldn't be read."""
    jobs, _ = load()
    wanted = {name: job for name, job in jobs.items() if job.leads and name in (args.job or jobs)}
    unknown = [name for name in args.job if name not in wanted]
    if unknown:
        raise Usage(f"no leads from {', '.join(unknown)}; there are from: {', '.join(name for name, job in jobs.items() if job.leads)}")
    found, trouble, seen = [], [], {}
    answers, unreadable = newest_runs(wanted, args, answered=True)
    if unreadable:
        trouble.append(f"{unreadable} run folders without a readable run.json in {lane_folder(args.program, args.lane, args.family)}")
    for result in answers:
        leads, why = leads_in(result, args)
        if why and result.status != "cut off":
            trouble.append(f"{result.job.name} ({why})")
        # Of one question, only the newest answer counts. Two questions can both be right about one lead, and then both show.
        about = (result.job.name, result.record.get("question"), result.record.get("class", ""), result.url)
        new = [lead for lead in leads if all(about != other and lead.now != now for other, now in seen.get(lead.id, []))]
        for lead in new:
            seen.setdefault(lead.id, []).append((about, lead.now))
        if new:
            found.append((result, new))
    return found, trouble


def lanes_with_runs(args: argparse.Namespace) -> list[str]:
    """The lanes to look for a lead in: the one that was given, or all of this program's."""
    if args.lane:
        return [args.lane]
    beside = lane_folder(args.program, "web", args.family).parent.parent.glob("*/legwork")
    return list(dict.fromkeys(["web", *(lane for job in load()[0].values() for lane in job.lanes), *sorted(folder.parent.name for folder in beside)]))


def the_lead(args: argparse.Namespace) -> list[tuple[Result, script_leads.Lead]]:
    """One lead by its id, once for every way it has read, newest first. A packet can be older than the newest run, so all runs count.

    ``args.lane`` becomes the lane it was in."""
    wanted = args.id.strip("[]").lower()
    jobs, _ = load()
    lanes, trouble, found = lanes_with_runs(args), [], {}
    for args.lane in lanes:
        base = lane_folder(args.program, args.lane, args.family)
        for job in (job for job in jobs.values() if job.leads and (base / job.name).is_dir()):
            tries = sorted((folder for home in (base / job.name).glob("*") for folder in runs(home)), key=lambda folder: folder.name, reverse=True)
            for result in filter(None, (read_run(job, folder) for folder in tries)):
                leads, why = leads_in(result, args)
                if why and result.status != "cut off" and job.name not in trouble:
                    trouble.append(job.name)
                for lead in leads:
                    if lead.id == wanted and all(lead.now != other.now for _, other in found.get(args.lane, [])):
                        found.setdefault(args.lane, []).append((result, lead))
    if len(found) > 1:
        raise Usage(f"{wanted} is in {len(found)} lanes, each with its own verdicts. Say which one: " + " or ".join(f"--lane {lane}" for lane in found))
    for args.lane, versions in found.items():
        return versions
    raise Usage(f"no lead {wanted} in any result for {args.program} ({' or '.join(lanes)}). List them: bbh scripts/legwork.py leads "
                + f"--program {shlex.quote(args.program)} --lane {lanes[0]}" + (f". Some answers couldn't be read: {', '.join(trouble)}" if trouble else ""))


def the_one_tested(args: argparse.Namespace, versions: list[tuple[Result, script_leads.Lead]], past: dict[str, list[dict]]) -> tuple[Result, script_leads.Lead]:
    """Which version of a lead a verdict is about. If it ever read differently we can't tell which one was tested, so ask."""
    if args.saw:
        named = [one for one in versions if one[1].now == args.saw]
        if not named:
            raise Usage(f"{args.id} never read like that; --saw is one of: {', '.join(lead.now for _, lead in versions)}")
        return named[0]
    if len(versions) == 1:
        return versions[0]
    raise Usage("\n".join([f"{args.id} hasn't read the same in every run, and nothing is saved yet. Which one did you test? Add its --saw:",
                           *(f"  --saw {lead.now}  ({clock(result.ended or result.started)}) {lead.what}" + (f". HAVE {clip(lead.have)}" if lead.have else "")
                             + (f". Already {ended(row)}" if (row := script_leads.verdict_on(lead, past)) else "") for result, lead in versions)]))


def leads(args: argparse.Namespace) -> int:
    """What is still open for Bunny to hand out, or everything about one lead."""
    if args.id:
        program_layout(argparse.Namespace(**{**vars(args), "lane": args.lane or "web"}))
        return one_lead(args)
    args.lane = args.lane or "web"
    program_layout(args)
    past, damaged = saved_verdicts(args)
    found, trouble = every_lead(args)
    total = sum(len(some) for _, some in found)
    said = [script_leads.verdict_on(lead, past) for _, some in found for lead in some]
    settled, stuck = sum(row is not None for row in said), sum(row is not None and row["result"] == "blocked" for row in said)
    print(f"{heading(args.program, args.class_name, args.url or '').replace('Script results', 'Script leads')}: {total - settled} open, {settled} settled"
          + (f" ({stuck} blocked: --all says what would bring them back)" if stuck and not args.all else ""))
    for result, some in sorted(found, key=lambda item: item[0].url):
        fresh = [lead for lead in some if not script_leads.verdict_on(lead, past)]
        shown = some if args.all else fresh[:LEADS_SHOWN * 2]
        if not shown:
            continue
        print(f"\n### {result.job.name}, {result.url or 'whole program'} ({clock(result.ended or result.started)}): {len(fresh)} open"
              + (", from an earlier run: the newer one didn't get to everything" if result.older else ""))
        for lead in shown:
            now = script_leads.verdict_on(lead, past)
            print(f"- [{lead.id}] {lead.what}" + (f"\n    {'' if now else 'before it changed: '}{ended(now or past[lead.id][-1])}" if lead.id in past else ""))
        if len(shown) < len(fresh):
            print(f"  showing {len(shown)} of {len(fresh)}; all of them: --all")
    if trouble:
        print(f"\nCOULDN'T READ, so their leads are missing here: {'; '.join(trouble)}")
        return 3
    if not found:
        print("\nNo script has left a lead here. That's not a clean bill: see what ran with `legwork.py results`.")
        return 1
    print(f"\nOne of them, and how to take it further: bbh scripts/legwork.py leads ID {whose(args)}")
    return 3 if damaged else 0


def saved_verdicts(args: argparse.Namespace) -> tuple[dict[str, list[dict]], int]:
    past, damaged = script_leads.verdicts(lane_folder(args.program, args.lane, args.family))
    if damaged:
        say(f"{damaged} saved verdicts couldn't be read, so an open lead here may have been settled")
    return past, damaged


def one_lead(args: argparse.Namespace) -> int:
    from agents.attempts import iter_lane_attempts
    versions = the_lead(args)
    result, lead = versions[0]
    past, damaged = saved_verdicts(args)
    print(f"[{lead.id}] {lead.what}\nfrom {lead.job}, {result.url or 'whole program'}, {clock(result.ended or result.started)}")
    print(*(f"{word.upper():<5}{getattr(lead, word)}" for word in script_leads.WORDS if getattr(lead, word)), sep="\n")
    print(*(f"MORE {command}" for command in lead.more), f"READ {result.folder}", sep="\n")
    for older, was in versions[1:]:
        print(f"WAS  {was.what} ({clock(older.ended or older.started)}, --saw {was.now})" + (f". HAVE {clip(was.have)}" if was.have else ""))
    for row in past.get(lead.id, []):
        print(f"THEN {ended(row)}" + (f" (Attempt {row['attempt']})" if row.get("attempt") else "") + ("" if script_leads.verdict_on(lead, {lead.id: [row]}) else ". It has changed since"))
    tries = [row for name in ("lead", "niche_signal") for row in iter_lane_attempts(lane_folder(args.program, args.lane, args.family).parent, having=name)
             if row[name] == lead.id]
    for row in sorted(tries, key=lambda row: str(row.get("timestamp", ""))):
        print(f"TRIED {str(row.get('timestamp', ''))[:10]} {row.get('outcome')}: {clip(str(row.get('payload') or row.get('test') or row.get('stop_reason') or ''))}")
    print(f"END  bbh scripts/legwork.py verdict {lead.id} {'|'.join(script_leads.RESULTS)} {whose(args)} --why '...'")
    return 3 if damaged else 0


def verdict(args: argparse.Namespace) -> int:
    """Say how a lead ended. With --payload it is logged as an Attempt too, so that takes one command."""
    program_layout(argparse.Namespace(**{**vars(args), "lane": args.lane or "web"}))
    if args.result == "dropped" and (args.payload or args.attempt):
        raise Usage("dropped means nothing was sent; you tried it, so use worked, failed or blocked")
    if not args.why.strip():
        raise Usage("--why is empty; say why, so the next hunter doesn't have to find out again")
    versions = the_lead(args)
    result, lead = the_one_tested(args, versions, saved_verdicts(args)[0])
    attempt = args.attempt
    if args.payload:
        from agents.attempts import append_attempt, resolve_attempts_path
        run_id = args.run_id or f"legwork-{datetime.now(timezone.utc):%Y%m%d}"
        row = append_attempt(resolve_attempts_path(args.program, run_id=run_id, lane=args.lane, family=args.family), {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"), "tool": f"legwork.py: {lead.job}", "program": args.program,
            "target": result.url or lead.what, "vuln_class": args.class_name or result.record.get("class") or next((c for c in result.job.classes if c != "*"), "unknown"),
            "test": lead.what, "payload": args.payload, "outcome": args.result, "stop_reason": args.why, "lead": lead.id}, agent_id=args.agent or None)
        attempt = str(row.get("attempt_id") or row.get("event_id") or "")
    script_leads.record(lane_folder(args.program, args.lane, args.family), lead, args.result, args.why, url=result.url,
                        attempt=attempt, agent=args.agent, run_id=args.run_id)
    print(f"saved: [{lead.id}] {args.result}, on: {lead.what}. Every later run and packet shows it.")
    if attempt:
        print(f"Attempt: {attempt}")
    elif args.result != "dropped":
        print(f"If your tests aren't logged yet, log them with \"lead\": \"{lead.id}\" (scripts/append_attempt.py), or add --payload here next time.")
    if lead.store.get(args.result):
        print(f"It's also saved elsewhere, so close it there: {lead.store[args.result].replace('WHY', shlex.quote(args.why))}"
              if lead.job != "niche-xss" else f"Now save it: {lead.store[args.result]}")
    elif args.result == "worked":
        print("Now save it: a bug on its own goes in Findings, a piece that needs another one goes in MapStore as a gadget.")
    return 0


def plan(args: argparse.Namespace) -> int:
    jobs, _ = load()
    values = gather(args)
    private = private_values(values)
    chosen = choose(jobs, args)
    nobody_asks(args, chosen)
    ready, waiting = split(chosen, values)
    print(heading(args.program, args.class_name, args.url or "").replace("results", "plan"))
    for job, command in ready:
        size = "slow, one at a time" if job.slow else "quick"
        load_note = {"nothing": "sends nothing", "platform": "asks the bounty platform",
                     "page": "loads the page", "payloads": "SENDS PAYLOADS"}[job.touches]
        refused = refusal(job, args, values)
        print(f"- {job.name} ({size}; {load_note}): {job.gives}\n    {shown(command, args.url or '', private)}"
              + (f"\n    WON'T RUN: {refused}" if refused else ""))
    rest = leftovers(jobs, args.class_name, args.lane, waiting) if not args.job else ""
    if rest:
        print("\n" + rest)
    return 0


def lookup(args: argparse.Namespace) -> str:
    """The command that lists the scripts for this class and page."""
    from agents.niche_xss.private import link
    return (f"bbh --class {args.class_name or '<class>'} --program {args.program}" + (f" --lane {args.lane}" if args.lane != "web" else "")
            + (f" --url {shlex.quote(link(args.url))}" if args.url else ""))


def spelled(words: list[str]) -> str:
    """A command to copy. What the reader still has to fill in stands in <angle brackets>."""
    return " ".join(word if "<" in word else shlex.quote(word) for word in (PART.sub(r"<\1>", word) for word in words))


def starter(job: Job, args: argparse.Namespace, values: dict[str, list[str]]) -> str:
    """The command that starts one job through legwork, so it takes turns and its leads get ids."""
    from agents.niche_xss.private import link
    missing = render(job.command(values), {**values, "out": ["-"]})[1]
    words = ["bbh", "scripts/legwork.py", "run", "--program", args.program or "<program>"]
    if args.lane != "web":
        words += ["--lane", args.lane]
    words += ["--class", args.class_name]
    if args.url or {"url", "host", "origin"} & set(missing):
        words += ["--url", link(args.url) if args.url else "<page>"]
    words += ["--job", job.name]
    for name in missing:
        if name in FILES or name == "cdp":
            words += [f"--{name}", f"<{name}>"]
        elif name not in OWN:
            words += ["--with", f"{name}=<{name}>"]
    return spelled(words)


def ran_here(jobs: dict[str, Job], args: argparse.Namespace) -> tuple[dict[str, Result], int]:
    """The newest run of each job on this page, whatever its query was, and how many runs have no readable record."""
    def page(url: str) -> tuple[str, str]:
        at = urlsplit(url)
        return at.hostname or "", at.path.rstrip("/")
    found, unreadable = newest_runs(jobs, argparse.Namespace(**{**vars(args), "url": ""}))
    here = [result for result in found if result.status in ("finished", "gaps", "running") and page(result.url) == page(args.url)]
    return {result.job.name: result for result in sorted(here, key=lambda result: result.started)}, unreadable


def for_class(args: argparse.Namespace) -> int:
    """Every script for one class: what it does, when to use it and how to start it."""
    jobs, _ = load()
    more = json.loads(TABLE.read_text(encoding="utf-8"))
    from agents.niche_xss.private import link
    values = gather(args) if args.program else {"class": [args.class_name], "lane": [args.lane]}
    page = link(args.url) if args.url else ""  # without a token that was in it
    fit = [job for job in jobs.values() if job.fits(args.class_name, args.lane)]
    before, unreadable = ran_here(jobs, args) if args.program and args.url else ({}, 0)
    slow = [job for job in fit if job.slow]
    print(f"## Scripts for {args.class_name}{f' on {args.program}' if args.program else ''}{f', {page}' if page else ''}\n"
          "Pick the ones that fit the page and hand them over with their command. They're a place to start, not a list to work through.")
    sends = {"nothing": "sends nothing", "platform": "asks the bounty platform", "page": "loads the page", "payloads": "SENDS PAYLOADS"}
    for who, title in (("hunter", "For a hunter: test an idea"), ("recon", "For recon: map it")):
        lines = []
        for job in sorted((job for job in slow if job.who == who), key=lambda job: (bool(job.later), "*" in job.classes)):
            spared = f"; with --{' or --'.join(job.saved)} it sends nothing" if job.saved else ""
            lines += [f"- {job.name}{f', when {job.later}' if job.later else ''} ({sends[job.touches]}{spared}). {job.gives}",
                      f"    {starter(job, args, values)}"]
            if old := before.get(job.name):
                how = {"finished": "finished", "gaps": "finished with gaps", "running": "still running"}[old.status]
                lines.append(f"    ALREADY RAN here {clock(old.started)}, {how}, on {old.url}\n    its results: "
                             + spelled(["bbh", "scripts/legwork.py", "results", "--program", args.program, "--lane", args.lane,
                                        "--class", args.class_name, "--url", old.url, "--job", job.name]))
        if who == "hunter":
            for row in more["by_hand"]:
                if args.class_name in row["classes"]:
                    lines += [f"- {Path(row['script']).stem}, when {row['when']}. {row['gives']}",
                              f"    bbh {spelled(render(row['run'], {**values, 'url': [page]} if page else values)[0])}"]
            if not lines:
                lines = [f"BBH has no script made for {args.class_name}. `bbh --find <words>` searches all of them by job."]
        if lines:
            print("\n".join([f"\n### {title}", *lines]))
    if unreadable:
        print(f"\n{unreadable} earlier run{'s' if unreadable > 1 else ''} left no readable record, so a script may have run here without this list saying so.")
    if args.program and args.url:
        reasons: dict[str, list[str]] = {}
        for job in slow:
            if why := refusal(job, args, values):
                reasons.setdefault(why, []).append(job.name)
        for why, names in reasons.items():
            print(f"\nWON'T RUN as written ({', '.join(names)}): {why}")
    if args.program:
        from agents.storage_resolver import resolve
        root = Path(resolve(args.program, lane=args.lane, family=args.family, create=False).lane_root)
        print("\n".join(class_scripts.own_section(args.program, root, args.class_name, more["class_words"][args.class_name],
                                                  args.url or "", args.all)))
    quick = [job.name for job in fit if not job.slow]
    print(f"\n### What we already know (seconds, nothing goes to the target)\n{', '.join(quick)}\n    "
          + spelled(["bbh", "scripts/legwork.py", "run", "--program", args.program or "<program>", *(["--lane", args.lane] if args.lane != "web" else []),
                     "--class", args.class_name, "--url", page or "<page>", "--quick"]))
    if not args.program:
        print("\nAdd --program to see that program's own scripts too, and --url for the ones that fit a page.")
    return 0


def table(args: argparse.Namespace) -> int:
    if args.class_name:
        return for_class(args)
    if args.program or args.url or args.all:
        raise Usage("say which class: bbh --class xss --program acme")
    jobs, others = load()
    print("Jobs for `legwork.py run` (`bbh --class <class>` shows how to start each):")
    for job in jobs.values():
        whose = job.who if job.slow else "Bunny"
        print(f"- {job.name} [{', '.join(job.classes)}] {whose}, {'when ' + job.later if job.later else 'by itself'}: {job.script}")
    for name, group in others.items():
        print(f"\n{name}: {group['why']}")
        print("  " + ", ".join(group["scripts"]))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    def where(name: str, **more) -> argparse.ArgumentParser:
        made = sub.add_parser(name, **more)
        made.add_argument("--program", required=True)
        made.add_argument("--lane", default="web")
        made.add_argument("--family", help="only when the lane alone doesn't settle it")
        made.add_argument("--url", help="the page the hunter gets")
        made.add_argument("--class", dest="class_name", default="", help="vulnerability class or alias")
        return made

    for name, text in (("run", "run what fits and print the results"), ("plan", "say what would run, and run nothing"),
                       ("results", "show what has run and what is running; takes the same options as run")):
        made = where(name, help=text)
        made.add_argument("--flows", help="mitmproxy flows of the page: niche-xss uses them and doesn't load it")
        made.add_argument("--har", help="HAR of the page: niche-xss uses it and doesn't load it")
        made.add_argument("--cdp", help="your logged-in browser, for scripts that can record from it")
        made.add_argument("--js", help="folder of JavaScript already pulled")
        made.add_argument("--apk", help="APK file or folder of split APKs")
        made.add_argument("--routes", help="file of paths on this origin, one per line")
        made.add_argument("--header", action="append", default=[], help="'Name: value' the program wants on requests")
        made.add_argument("--already-identified", action="store_true",
                          help="the browser at --cdp already adds the label the program wants")
        made.add_argument("--job", action="append", default=[], help="run only this one; repeat for more")
        made.add_argument("--with", dest="extra", action="append", default=[], metavar="NAME=VALUE",
                          help="any other value a job asks for, such as param=url")
        made.add_argument("--again", action="store_true", help="run slow scripts even if there is a fresh result")
        made.add_argument("--wait-minutes", type=int, default=30, help="how long to wait for memory (default 30)")
        if name == "run":
            made.add_argument("--quick", action="store_true", help="only the lookups of what we already know; nothing that takes long")
    made = where("leads", help="what the scripts found that nobody has settled yet, or everything about one lead")
    made.add_argument("id", nargs="?", default="", help="the id between [brackets]")
    made.add_argument("--job", action="append", default=[], help="only from this script; repeat for more")
    made.add_argument("--all", action="store_true", help="every lead, the settled ones too")
    made.set_defaults(lane=None)  # an id says which lane it is in
    made = where("verdict", help="say how a lead ended; later runs and packets show it")
    made.add_argument("id", help="the id between [brackets]")
    made.add_argument("result", choices=list(script_leads.RESULTS), help="; ".join(f"{name}: {text}" for name, text in script_leads.RESULTS.items()))
    made.add_argument("--why", required=True, help="what you saw, or for blocked: what would bring it back")
    made.add_argument("--saw", default="", help="which version of the lead you tested; the command asks when there is more than one")
    made.add_argument("--payload", default="", help="what you sent; logs it as an Attempt too")
    made.add_argument("--attempt", default="", help="the Attempt you already logged for it")
    made.add_argument("--agent", default="", help="who you are")
    made.add_argument("--run-id", default="", help="your run")
    made.set_defaults(lane=None)
    made = sub.add_parser("table", help="who runs which script; with --class (or `bbh --class NAME`), what fits and how to start it")
    made.add_argument("--class", dest="class_name", default="", help="vulnerability class or alias")
    made.add_argument("--program", default="", help="also list this program's own scripts")
    made.add_argument("--lane", default="web")
    made.add_argument("--family", help="only when the lane alone doesn't settle it")
    made.add_argument("--url", help="the page, to put in the commands and to find scripts that mention it")
    made.add_argument("--all", action="store_true", help="every script the program has, not only the ones that fit")
    made.set_defaults(har=None, flows=None, js=None, apk=None, routes=None, cdp=None, header=[], extra=[], already_identified=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if hasattr(args, "class_name"):
            args.class_name = canonical_class(args.class_name)
        if getattr(args, "program", ""):
            from agents.storage_resolver import canonical_program
            args.program = canonical_program(args.program)
        return {"run": run, "plan": plan, "results": results, "leads": leads, "verdict": verdict, "table": table}[args.command](args)
    except Usage as exc:
        say(str(exc))
        return 2
    except ValueError as exc:  # the storage resolver's word for a program or lane it can't use
        say(str(exc))
        return 2


if __name__ == "__main__":
    sys.exit(main())
