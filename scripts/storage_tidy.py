#!/usr/bin/env python3
"""Move finished browser captures and the bulk of finished run folders to the big drive.

Everything stays under its own program: Shared/web_bounty/<program>/<path> becomes
/mnt/bounty/<program>/<path>, and a link stays at the old path. Notes, small files and
saved scripts in a run folder don't move, so searching Shared still finds them. The proxy
database is told where each capture went, so request lookups keep working.

  move          show what would move; with --apply, move it
  old-captures  list old captures nothing mentions; with --delete, delete the ones whose
                requests are all in the proxy database. Only by hand, never on a timer.
  links         check that every link into the big drive opens; with --repair, re-link what
                was moved there; with --alert, tell Ryushe about links that stay broken

Exit codes: 0 all done, 1 could not run, 3 some items failed (each one is named).
"""

from __future__ import annotations

import ctypes
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "skills/chromium-test/scripts")]
from agents.cli_parser import AgentParser  # noqa: E402
from agents.js_adopt import KEEP_REAL  # noqa: E402
from browser_lifecycle import filesystem_id  # noqa: E402
import proxy_store  # noqa: E402

SEND = Path.home() / ".claude/skills/agent-outreach/scripts/send.py"
SMALL = 1 << 20  # anything up to this stays in Shared, where a search finds it
SPARE = 20 << 30  # never fill the big drive past this
CHUNK = 1 << 20
TURN = 32 << 20  # write this much, then let the rest of the machine use the drive
MOVING, MOVED = ".moving-", ".moved-"  # a copy not finished yet; an original not removed yet
RUN_FOLDERS = ("*/*/_runs/*", "*/*/working/_runs/*")
# Folders and labels that hold no single program, so nothing should be filed under them.
NOT_PROGRAMS = {"default", "task-owned", "files", "tmp", "lab", "demo", "recon", "web", "tools"}
CITING = {"reports", "reports-heavy", "findings", "ledgers", "notes", "evidence", "handoffs", "attempts", "context",
          "maps", "campaigns"}
CITING_FILES = {".md", ".json", ".jsonl", ".txt", ".tsv", ".py", ".sh", ".yaml", ".yml", ".sqlite", ".db"}
# What our proxies leave next to a recording: their own certificates, state and log.
PROXY_FILES = re.compile(r"(mitmproxy/mitmproxy-[a-z-]+\.(pem|p12|cer)|state\.json|mitm(dump)?\.log|\.start\.lock)")


class LeaveAlone(Exception):
    """This item should not move now. Expected, so it is counted and not an error."""


class Problem(Exception):
    """Something is wrong and a person or a later run has to deal with it."""


@dataclass
class Places:
    shared: Path = Path.home() / "Shared/web_bounty"
    big: Path = Path(os.environ.get("BOUNTY_ARTIFACT_ROOT", "/mnt/bounty"))
    leases: Path = Path.home() / ".local/state/ghost/browser-profile-leases"
    database: Path = proxy_store.DEFAULT_STORE

    @property
    def captures(self) -> Path:
        return self.leases / "task-proxies"

    @property
    def logs(self) -> Path:
        return Path.home() / ".local/state/storage-maintenance" if self.leases == Places.leases else self.leases

    @property
    def log(self) -> Path:
        return self.logs / "deleted-captures.log"


@dataclass
class Item:
    source: Path
    target: Path
    size: int
    kind: str  # "capture" or "run"


def gb(size: float) -> str:
    return f"{size / 1e9:.2f} GB"


# --- looking ---------------------------------------------------------------------------------------

def walk(top: Path) -> Iterator[tuple[Path, os.stat_result]]:
    """top and everything below it, links not followed. An unreadable folder raises."""
    def fail(error: OSError) -> None:
        raise error

    info = top.lstat()
    yield top, info
    if stat.S_ISDIR(info.st_mode):
        for folder, folders, files in os.walk(top, onerror=fail):
            for name in sorted(folders + files):
                path = Path(folder, name)
                yield path, path.lstat()


def weigh(top: Path) -> tuple[int, float]:
    """Bytes on disk, and when a file in it last changed (0 when it holds no files)."""
    size, newest = 0, 0.0
    for _, info in walk(top):
        if stat.S_ISREG(info.st_mode):
            size, newest = size + info.st_blocks * 512, max(newest, info.st_mtime)
    return size, newest


def paths_in_use() -> set[str]:
    """What this account's processes hold open or stand in, and what running containers mount."""
    used: set[str] = set()
    for process in Path("/proc").glob("[0-9]*"):
        try:
            links = [process / "cwd", *(process / "fd").iterdir()]
        except OSError:
            continue  # it ended, or it belongs to another account, which can't open owner-only files
        for link in links:
            try:
                used.add(os.readlink(link))
            except OSError:
                continue  # closed meanwhile
    if shutil.which("docker"):
        ids = subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True, timeout=30)
        if ids.returncode:
            raise Problem(f"can't tell which folders containers use: docker ps: {ids.stderr.strip()[:200]}")
        if ids.stdout.split():
            mounts = subprocess.run(["docker", "inspect", "-f", '{{range .Mounts}}{{println .Source}}{{end}}',
                                     *ids.stdout.split()], capture_output=True, text=True, timeout=30)
            if mounts.returncode:
                raise Problem(f"can't tell which folders containers use: docker inspect: {mounts.stderr.strip()[:200]}")
            used.update(line for line in mounts.stdout.splitlines() if line)
    return used


def in_use(top: Path, used: set[str]) -> bool:
    name = os.path.realpath(top)
    return any(path == name or path.startswith(name + "/") for path in used)


# --- moving ----------------------------------------------------------------------------------------

def link_text(link: Path, top: Path) -> str:
    """The link's target, made absolute when it points outside top, because a relative one would break."""
    target = os.readlink(link)
    if os.path.isabs(target):
        return target
    inside = os.path.realpath(top)
    full = os.path.normpath(os.path.join(os.path.realpath(link.parent), target))
    return target if full == inside or full.startswith(inside + "/") else full


def digest(path: Path, *, from_disk: bool = False) -> str:
    seen = hashlib.sha256()
    with path.open("rb") as handle:
        if from_disk:  # drop the cached copy, so this reads what the drive really holds
            os.posix_fadvise(handle.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        while chunk := handle.read(CHUNK):
            seen.update(chunk)
    return seen.hexdigest()


def contents(top: Path, *, original: bool) -> dict[str, tuple]:
    """What top holds, comparable between an original and its copy."""
    found: dict[str, tuple] = {}
    for path, info in walk(top):
        name = str(path.relative_to(top))
        if stat.S_ISDIR(info.st_mode):
            found[name] = ("folder",)
        elif stat.S_ISLNK(info.st_mode):
            found[name] = ("link", link_text(path, top) if original else os.readlink(path))
        elif stat.S_ISREG(info.st_mode):
            found[name] = ("file", info.st_size, digest(path, from_disk=not original and info.st_size > SMALL))
        else:
            raise LeaveAlone("holds a socket or device file")
    return found


def state(top: Path) -> dict[str, tuple]:
    return {str(path): (info.st_ino, info.st_size, info.st_mtime_ns, info.st_mode) for path, info in walk(top)}


def copy_in_turns(reader, writer) -> None:
    """Rest as long as each write took, so a busy drive slows this down and not the hunts using it."""
    while True:
        started = time.monotonic()
        written = 0
        while written < TURN and (chunk := reader.read(CHUNK)):
            writer.write(chunk)
            written += len(chunk)
        if written > SMALL:
            writer.flush()
            os.fdatasync(writer.fileno())
            time.sleep(min(time.monotonic() - started, 30))
        if written < TURN:
            return


def copy(source: Path, target: Path) -> None:
    """Copy source to target, readable by the owner only, and push it to the drive."""
    folders = []
    for path, info in walk(source):
        new = target / path.relative_to(source) if path != source else target
        if stat.S_ISDIR(info.st_mode):
            new.mkdir(mode=0o700)
            os.chmod(new, 0o700)
            folders.append((new, info))
        elif stat.S_ISLNK(info.st_mode):
            os.symlink(link_text(path, source), new)
        elif stat.S_ISREG(info.st_mode):
            with path.open("rb") as reader, open(new, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as writer:
                copy_in_turns(reader, writer)
            os.chmod(new, info.st_mode & 0o700)
            os.utime(new, ns=(info.st_atime_ns, info.st_mtime_ns))
        else:
            raise LeaveAlone("holds a socket or device file")
    for new, info in reversed(folders):
        os.utime(new, ns=(info.st_atime_ns, info.st_mtime_ns))
    handle = os.open(target, os.O_RDONLY)
    try:
        if ctypes.CDLL(None, use_errno=True).syncfs(handle):
            raise OSError(ctypes.get_errno(), "the drive did not confirm the copy", str(target))
    finally:
        os.close(handle)


def remove(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
        return
    for folder, _, _ in os.walk(path):
        os.chmod(folder, 0o700)  # a read-only folder, such as Go's module cache, can't be emptied
    shutil.rmtree(path)


def finish_interrupted(folder: Path) -> list[str]:
    """Settle what a stopped run left in folder: the copy is complete whenever its link exists."""
    notes = []
    for held in sorted(folder.glob(MOVED + "*")):
        original = folder / held.name[len(MOVED):]
        if original.is_symlink() and original.exists():
            remove(held)
            notes.append(f"finished an interrupted move: {original}")
        elif not os.path.lexists(original):
            held.rename(original)
            notes.append(f"put back an interrupted move: {original}")
        else:
            raise Problem(f"both {original} and {held} exist; compare them and remove one")
    return notes


def move(item: Item, places: Places, used: set[str]) -> None:
    """Copy, compare, switch, and only then remove the original."""
    source, target = item.source, item.target
    if in_use(source, used):
        raise LeaveAlone("in use")
    before = state(source)
    if any(info.st_uid != os.getuid() for _, info in walk(source)):
        raise LeaveAlone("holds files of another account")
    free = shutil.disk_usage(places.big).free
    if free - item.size < SPARE:
        raise Problem(f"the big drive has only {gb(free)} free")
    wanted = contents(source, original=True)
    if os.path.lexists(target):  # an earlier run may have stopped between copying and switching
        if target.is_symlink() or contents(target, original=False) != wanted:
            raise Problem(f"something different is already at {target}")
    else:
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        partial = target.with_name(MOVING + target.name)
        if os.path.lexists(partial):
            remove(partial)
        try:
            copy(source, partial)
            if contents(partial, original=False) != wanted:
                raise Problem("the copy differs from the original; the original is untouched")
        except BaseException:
            if os.path.lexists(partial):
                remove(partial)
            raise
        partial.rename(target)
    if state(source) != before or in_use(source, paths_in_use()):
        remove(target)
        raise LeaveAlone("changed while it was copied")
    if item.kind == "capture":
        repoint(places.database, source, target)
    held = source.with_name(MOVED + source.name)
    source.rename(held)
    try:
        source.symlink_to(target)
    except OSError:
        held.rename(source)
        raise
    remove(held)


def repoint(database: Path, source: Path, target: Path) -> int:
    """Tell the proxy database where a capture is now. A copy is a new file, so its identity changes too."""
    old, new = source / "flows.mitm", target / "flows.mitm"
    now = new.stat()
    was = old.stat() if old.exists() else now  # already renamed on the drive, so only the path changed
    # A row naming another generation of the file keeps its identity, so it still reads as unavailable.
    change = ("{path}=?, capture_dev=CASE WHEN capture_ino=? THEN ? ELSE capture_dev END, "
              "capture_fs=CASE WHEN capture_ino=? THEN ? ELSE capture_fs END, "
              "capture_ino=CASE WHEN capture_ino=? THEN ? ELSE capture_ino END")
    values = (str(new), was.st_ino, now.st_dev, was.st_ino, filesystem_id(new), was.st_ino, now.st_ino)
    done = 0
    conn = proxy_store.connect(database)
    try:
        conn.execute("PRAGMA busy_timeout=60000")
        lanes = {source.parent.name, source.name} | {row[0] for row in conn.execute("SELECT lane FROM lanes WHERE flow_file=?", (str(old),))}
        for lane in sorted(lanes):
            last = 0
            while ids := [row[0] for row in conn.execute(
                    "SELECT id FROM requests WHERE lane=? AND raw_flow_file=? AND id>? ORDER BY id LIMIT 2000",
                    (lane, str(old), last))]:
                with conn:  # short turns, because running browsers write here too
                    conn.executemany(f"UPDATE requests SET {change.format(path='raw_flow_file')} WHERE id=?",
                                     [(*values, one) for one in ids])
                last, done = ids[-1], done + len(ids)
        with conn:
            conn.execute(f"UPDATE lanes SET {change.format(path='flow_file')} WHERE flow_file=?", (*values, str(old)))
    finally:
        conn.close()
    return done


# --- choosing --------------------------------------------------------------------------------------

def program_names(places: Places) -> list[str]:
    return sorted((path.name for path in places.shared.iterdir()
                   if path.is_dir() and not path.is_symlink() and path.name[0] not in "_."
                   and path.name not in NOT_PROGRAMS and (path / "web").is_dir()),
                  key=len, reverse=True)


def program_of(lane: str, conn: sqlite3.Connection, names: list[str]) -> str | None:
    """The program a capture belongs to: recorded, else named in its run, else the one it visited most."""
    row = conn.execute("SELECT program, run_id, agent_id, task FROM requests WHERE lane=? LIMIT 1", (lane,)).fetchone()
    if not row:
        return None
    if row[0] in names:
        return row[0]
    short = {name: re.sub(r"-mbb(-og)?$", "", name) for name in names}
    said = "-" + re.sub(r"[^a-z0-9]+", "-", " ".join(str(value or "") for value in row[1:]).lower()) + "-"
    for name in names:
        if len(short[name]) > 3 and f"-{re.sub(r'[^a-z0-9]+', '-', short[name].lower())}-" in said:
            return name
    visits: Counter[str] = Counter()
    for (host,) in conn.execute("SELECT host FROM requests WHERE lane=? LIMIT 5000", (lane,)):
        labels = (host or "").lower().split(".")
        visits.update(name for name in names if len(short[name]) > 3 and short[name].lower() in labels[:-1])
    if len(visits) > 1:
        visits.pop("google", None)  # every browser talks to Google
    best = visits.most_common(1)
    return best[0][0] if best and best[0][1] > 5 else None


def finished_captures(places: Places, idle_days: float, notes: list[str], apply: bool) -> Iterator[Item]:
    if not places.captures.is_dir():
        return
    leases = places.leases / "browser_provisioner.sqlite"
    with sqlite3.connect(f"file:{leases}?mode=ro", uri=True, timeout=10) as conn:
        leased = {row[0] for row in conn.execute("SELECT lane FROM task_proxies")}
    names, quiet = program_names(places), time.time() - idle_days * 86400
    store = proxy_store.connect(places.database, read_only=True)
    try:
        for lane in sorted(places.captures.glob("task-*")):
            source = lane / "capture"
            try:
                if apply:
                    notes += finish_interrupted(lane)
                if lane.name in leased or source.is_symlink() or not (source / "flows.mitm").is_file():
                    continue
                size, newest = weigh(source)
            except (OSError, Problem) as error:
                notes.append(f"FAILED {lane}: {error}")
                continue
            if newest > quiet:
                continue
            program = program_of(lane.name, store, names)
            target = (places.big / program / "web/proxy/flows" / lane.name if program
                      else places.big / "_ghost-state/task-proxies-unsorted" / lane.name)
            yield Item(source, target, size, "capture")
    finally:
        store.close()


def run_items(run: Path, places: Places, quiet: float, apply: bool) -> tuple[list[Item], list[str]]:
    """The bulky parts of one run folder, or none while any file in it is recent."""
    scratch, notes = run / "_scratch", []
    split = scratch.is_dir() and not scratch.is_symlink()
    if apply:
        notes = finish_interrupted(run) + (finish_interrupted(scratch) if split else [])
    parts = [path for path in run.iterdir() if path != scratch or not split]
    if split:
        parts += scratch.iterdir()
    weights = {part: weigh(part) for part in parts}
    if max((newest for _, newest in weights.values()), default=0) > quiet:
        return [], notes
    # Saved scripts stay, because the tool that reruns them refuses links. Proof stays readable where it is.
    return [Item(part, places.big / part.relative_to(places.shared.resolve()), size, "run")
            for part, (size, _) in sorted(weights.items())
            if size > SMALL and part != scratch / "scripts" and not KEEP_REAL.search(f"/{part.relative_to(run)}/")], notes


def finished_runs(places: Places, idle_days: float, notes: list[str], apply: bool) -> Iterator[Item]:
    shared, quiet = places.shared.resolve(), time.time() - idle_days * 86400
    runs = []
    for run in sorted({run for pattern in RUN_FOLDERS for run in shared.glob(pattern)}):
        parts = run.relative_to(shared).parts
        # Attempts are records, not bulk. A linked program folder is reached under its real name.
        if "attempts" not in parts and parts[0][0] not in "_." and run.resolve() == run and run.is_dir():
            runs.append(run)

    def one(run: Path) -> tuple[list[Item], list[str]]:
        try:
            return run_items(run, places, quiet, apply)
        except FileNotFoundError:
            return [], []  # something removed a file just now, so this run isn't finished
        except (OSError, Problem) as error:
            return [], [f"FAILED {run}: {error}"]

    with ThreadPoolExecutor(4) as pool:
        for items, settled in pool.map(one, runs):
            notes += settled
            yield from items


# --- commands --------------------------------------------------------------------------------------

def need_big_drive(places: Places) -> None:
    if not places.big.is_dir() or places.big.stat().st_dev == places.shared.stat().st_dev:
        raise Problem(f"{places.big} is not mounted, so moving there would fill the main drive")
    if not os.access(places.big, os.W_OK):
        raise Problem(f"{places.big} is not writable")


def command_move(args, places: Places) -> int:
    need_big_drive(places)
    started, notes = time.monotonic(), []
    done, left = {"capture": [0, 0], "run": [0, 0]}, Counter()
    sources = []
    if args.only != "runs":
        sources.append(finished_captures(places, args.capture_days, notes, args.apply))
    if args.only != "captures":
        sources.append(finished_runs(places, args.run_days, notes, args.apply))
    items = []
    for source in sources:
        items += [item for item in source if args.program in (None, item.target.relative_to(places.big).parts[0])]
    for note in notes:
        print(note)
    unread = failed = sum(note.startswith("FAILED") for note in notes)
    items.sort(key=lambda item: -item.size)
    for number, item in enumerate(items):
        if args.minutes and time.monotonic() - started > args.minutes * 60:
            print(f"stopped after {args.minutes:g} minutes; {len(items) - number} items wait for the next run")
            break
        try:
            if args.apply:
                move(item, places, paths_in_use())
            count = done[item.kind]
            count[0], count[1] = count[0] + 1, count[1] + item.size
            if args.verbose:
                print(f"{'moved' if args.apply else 'would move'} {gb(item.size)} {item.source} -> {item.target}", flush=True)
        except LeaveAlone as reason:
            left[str(reason)] += 1
        except (OSError, sqlite3.Error, Problem) as error:
            failed += 1
            print(f"FAILED {item.source}: {error}", flush=True)
    word = "moved" if args.apply else "would move"
    print(f"{word} {done['capture'][0]} browser captures ({gb(done['capture'][1])}) and "
          f"{done['run'][0]} run items ({gb(done['run'][1])}) to {places.big}")
    for reason, count in left.items():
        print(f"left {count} in place: {reason}")
    if failed:
        print(f"{failed} of {len(items) + unread} items failed; the next run tries them again")
    return 3 if failed else 0


def documents(top: Path, everywhere: bool) -> Iterator[str]:
    """Files under top that may mention a capture: records of any size, and small files anywhere else."""
    def fail(error: OSError) -> None:
        if not isinstance(error, FileNotFoundError):  # removed meanwhile, so it mentions nothing
            raise Problem(f"can't look for mentions in {error.filename}: {error.strerror}")

    for folder, folders, files in os.walk(top, onerror=fail):
        record = any(part.lstrip("_") in CITING for part in Path(folder).relative_to(top.parent).parts)
        folders[:] = [name for name in folders if name not in {"node_modules", ".git", "js", "surface_index"}]
        for name in files if record or everywhere else ():
            path = os.path.join(folder, name)
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                continue
            if os.path.splitext(name)[1].lower() in CITING_FILES and stat.S_ISREG(info.st_mode) and (record or info.st_size <= SMALL):
                yield path


def cited_names(places: Places, names: set[str]) -> tuple[set[str], int, list[str]]:
    """Which names our records and run folders mention; how many files were read; which could not be."""
    spelled = {name: name for name in names}
    spelled |= {name[:13]: name for name in names if re.fullmatch(r"task-[0-9a-f]{32}", name)}  # notes shorten these
    tops = [(top, True) for root in (places.shared, places.shared.parent / "bounty_recon") if root.is_dir()
            for top in sorted(root.iterdir()) if top.is_dir() and not top.is_symlink()]
    tops += [(top, False) for top in sorted(places.big.glob("*/web/*")) if top.name in CITING and top.is_dir()]

    def search(files: list[str]) -> tuple[set[str], list[str]]:
        found = subprocess.run(["grep", "-Fhoa", "-f", listing.name, "--", *files], capture_output=True, text=True,
                               errors="replace", env={**os.environ, "LC_ALL": "C"})
        if found.returncode > 1 and not found.stderr.strip():
            raise Problem(f"the search for mentions stopped with exit code {found.returncode}")
        return {spelled[hit] for hit in found.stdout.split("\n") if hit in spelled}, [line for line in found.stderr.splitlines() if "No such file" not in line]

    cited, read, unread = set(), 0, []
    if not names:
        return cited, read, unread
    with tempfile.NamedTemporaryFile("w", suffix=".names") as listing, ThreadPoolExecutor(4) as pool:
        listing.write("\n".join(sorted(spelled)) + "\n")
        listing.flush()
        files = [path for found in pool.map(lambda top: list(documents(*top)), tops) for path in found]
        for hits, errors in pool.map(search, (files[at:at + 300] for at in range(0, len(files), 300))):
            cited |= hits
            unread += errors
        read = len(files)
    return cited, read, unread


def why_keep(folder: Path, store: sqlite3.Connection) -> str | None:
    """Why deleting this capture would lose more than old responses, or None when it wouldn't."""
    recordings = []
    for path, info in walk(folder):
        if path.name == "flows.mitm" and stat.S_ISREG(info.st_mode):
            recordings.append(path)
        elif not stat.S_ISDIR(info.st_mode) and not PROXY_FILES.fullmatch(str(path.relative_to(folder))):
            return "holds other files too"
    from mitmproxy.exceptions import FlowReadException
    from mitmproxy.io import FlowReader

    lanes = [folder.name] + [row[0] for row in store.execute(
        "SELECT generation_lane FROM capture_lane_aliases WHERE logical_lane=? UNION SELECT lane FROM lanes WHERE instr(flow_file, ?)",
        (folder.name, f"/{folder.name}/"))]
    for recording in recordings:
        with recording.open("rb") as handle:
            try:
                for flow in FlowReader(handle).stream():
                    if getattr(flow, "request", None) is None:
                        server = flow.server_conn
                        if server and "mtalk.google.com" in (server.sni, (server.address or ("",))[0]):
                            continue  # Chrome's own push channel, not something we sent
                        return "holds traffic the database can't store"
                    if any(message.from_client for message in getattr(getattr(flow, "websocket", None), "messages", ())):
                        return "holds WebSocket messages we sent, which the database can't store"
                    if not any(saved(flow, lane, store) for lane in lanes):
                        return "has requests that aren't in the database"
            except FlowReadException:
                return "can't be read to the end"
    return None


def saved(flow, lane: str, store: sqlite3.Connection) -> bool:
    """Whether the database holds this exact request in full."""
    uid = proxy_store.flow_record(flow, lane, None, None, Path())["flow_uid"]
    sent = proxy_store.request_packet_record(flow, uid)
    row = store.execute("SELECT full_url, headers_json, body FROM request_packets WHERE flow_uid=?", (uid,)).fetchone()
    return row is not None and (row[0], row[1], bytes(row[2] or b"")) == (sent["full_url"], sent["headers_json"], sent["body"])


def old_captures(args, places: Places) -> tuple[list[tuple[int, Path]], int]:
    """Old captures nothing mentions, and how many folders or documents could not be read. Prints a summary."""
    folders = [path for pattern in ("*/web/proxy/flows/*", "_ghost-state/task-proxies-archive-*/*",
                                    "_ghost-state/task-proxies-unsorted/*", "_ghost-state/mitm-lanes-archive/*")
               for path in places.big.glob(pattern)
               if path.name[0] != "." and path.is_dir() and path.resolve() == places.big.resolve() / path.relative_to(places.big)]
    if not folders:
        raise Problem(f"no captures found under {places.big}; is it mounted?")
    limit, old, failed, total = time.time() - args.days * 86400, [], 0, 0
    for path in folders:
        try:
            size, newest = weigh(path)
            newest = newest or path.stat().st_mtime
        except OSError as error:
            failed += 1
            print(f"could not read {path}: {error}", file=sys.stderr)
            continue
        total += size
        if newest < limit:
            old.append((size, path))
    cited, read, unread = cited_names(places, {path.name for _, path in old})
    if old and not read:
        raise Problem(f"read no reports or notes under {places.shared}, so nothing can be called uncited")
    for line in unread:
        print(f"could not read a document: {line}", file=sys.stderr)
    free = [(size, path) for size, path in old if path.name not in cited]
    by_program: dict[str, list[int]] = {}
    for size, path in free:
        row = by_program.setdefault(path.relative_to(places.big).parts[0], [0, 0])
        row[0], row[1] = row[0] + 1, row[1] + size
    if args.verbose:
        for size, path in old:
            print(f"{'cited, keep' if path.name in cited else 'old'}\t{gb(size)}\t{path}")
    for name, (count, size) in sorted(by_program.items(), key=lambda row: -row[1][1]):
        print(f"{name}: {count} captures, {gb(size)}")
    print(f"{len(free)} of {len(folders)} captures ({gb(sum(size for size, _ in free))} of {gb(total)}) are over "
          f"{args.days:g} days old and not mentioned in {read} records, notes and run files")
    print(f"{len(old) - len(free)} more are that old but mentioned, so they stay "
          f"({gb(sum(size for size, path in old if path.name in cited))})")
    if failed or unread:
        print(f"incomplete: {failed} capture folders and {len(unread)} documents could not be read")
    return free, failed + len(unread)


def command_old(args, places: Places) -> int:
    free, unread = old_captures(args, places)
    if not (args.check or args.delete):
        print("deleted nothing; --check tests each one against the proxy database, --delete also deletes those that pass")
        return 3 if unread else 0
    if unread and args.delete:
        raise Problem("some folders or documents could not be read, so a mention may be missed; nothing deleted")
    with sqlite3.connect(f"file:{places.leases / 'browser_provisioner.sqlite'}?mode=ro", uri=True, timeout=10) as conn:
        leased = {row[0] for row in conn.execute("SELECT lane FROM task_proxies")}
    proxy_store.scrub_user_site_for_mitmproxy()
    kept, done, failed = {}, [0, 0], 0
    log = places.log.open("a") if args.delete else None
    store = proxy_store.connect(places.database, read_only=True)
    try:
        for size, path in free:
            try:
                before = state(path)
                why = "in use" if path.name in leased or in_use(path, paths_in_use()) else why_keep(path, store)
                if not why and args.delete:
                    if state(path) != before:
                        why = "changed while it was checked"
                    else:
                        print(f"{time.strftime('%F %T')}\t{size}\t{path}", file=log, flush=True)
                        remove(path)
                        link = places.captures / path.name / "capture"
                        if link.is_symlink() and os.readlink(link) == str(path):
                            link.unlink()
            except (OSError, sqlite3.Error, Problem) as error:
                failed += 1
                print(f"FAILED {path}: {error}", flush=True)
                continue
            count = kept.setdefault(why, [0, 0]) if why else done
            count[0], count[1] = count[0] + 1, count[1] + size
            if args.verbose:
                print(f"{'keep: ' + why if why else 'deleted' if args.delete else 'would delete'}\t{gb(size)}\t{path}", flush=True)
    finally:
        store.close()
        if log:
            log.close()
    print(f"{'deleted' if args.delete else 'would delete'} {done[0]} captures ({gb(done[1])}); all their requests are in the proxy database"
          + (f"; each one is named in {places.log}" if args.delete else ""))
    for why, (count, size) in sorted(kept.items(), key=lambda row: -row[1][1]):
        print(f"kept {count} ({gb(size)}): {why}")
    if failed:
        print(f"{failed} of {len(free)} captures failed and may still be there")
    return 3 if failed or unread else 0


def links_into(places: Places) -> tuple[dict[str, str], list[str]]:
    """Every link in our folders that points into the big drive, and what could not be searched."""
    tops = [str(top) for root in (places.shared, places.shared.parent / "bounty_recon", places.captures) if root.is_dir()
            for top in sorted(root.iterdir()) if not top.is_symlink()]

    def search(some: list[str]) -> tuple[list[str], list[str]]:
        found = subprocess.run(["find", *some, "(", "-name", "node_modules", "-o", "-name", ".git", ")", "-prune", "-o",
                                "-type", "l", "-lname", f"{places.big}/*", "-printf", "%p\\0%l\\0"], capture_output=True)
        missed = [line for line in os.fsdecode(found.stderr).splitlines() if "No such file" not in line]
        if found.returncode and not found.stderr:
            missed.append(f"find stopped with exit code {found.returncode} in {some[0]} and {len(some) - 1} more")
        return os.fsdecode(found.stdout).split("\0")[:-1], missed

    links, unread = {}, []
    with ThreadPoolExecutor(4) as pool:
        for found, missed in pool.map(search, (tops[at:at + 4] for at in range(0, len(tops), 4))):
            links.update(zip(found[::2], found[1::2]))
            unread += missed
    return links, unread


def fingerprint(path: str | Path) -> list | None:
    """What tells a file or folder from another one of the same name. A rename or a full copy keeps it."""
    try:
        info = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    return ["folder", 0, info.st_mtime_ns] if stat.S_ISDIR(info.st_mode) else ["file", info.st_size, info.st_mtime_ns]


def find_again(target: str, was: list, places: Places, renamed: dict[str, str], seen: dict[Path, dict]) -> str | None:
    """Where the thing that was at target is now, if one folder or file on the way there was renamed."""
    for old, new in renamed.items():
        if (target + "/").startswith(old + "/") and fingerprint(new + target[len(old):]) == was:
            return new + target[len(old):]
    folder, parts, matches = places.big, Path(target).relative_to(places.big).parts, {}
    for at, part in enumerate(parts):
        if folder not in seen:
            seen[folder] = {name: None for name in os.listdir(folder) if not name.startswith((MOVING, MOVED))}
        for name in seen[folder]:
            if at == len(parts) - 1:  # read each file here only once, however many links lost theirs
                now = seen[folder][name] = seen[folder][name] or fingerprint(folder / name)
            else:
                now = fingerprint(folder.joinpath(name, *parts[at + 1:]))
            if name != part and now == was:
                found = os.path.realpath(folder.joinpath(name, *parts[at + 1:]))
                matches[found] = (str(folder / part), str(folder / name))
        folder = folder / part
        if not folder.is_dir():
            break
    if len(matches) != 1:
        return None  # nothing, or several that look the same: don't guess
    old, new = next(iter(matches.values()))
    renamed[old] = new
    return new + target[len(old):]


def relink(link: str, target: str, new: str, places: Places) -> None:
    if os.readlink(link) != target:
        raise LeaveAlone("changed meanwhile")
    if Path(link).is_relative_to(places.captures):
        repoint(places.database, Path(target), Path(new))
    fresh = Path(link).with_name(MOVING + Path(link).name)
    fresh.unlink(missing_ok=True)
    fresh.symlink_to(new)
    os.replace(fresh, link)


def alert(summary: str, action: str) -> None:
    sent = subprocess.run([sys.executable, str(SEND), "--kind", "notice", "--agent", "storage maintenance",
                           "--run", time.strftime("%F"), "--summary", summary, "--action", action,
                           "--status", "Nothing was deleted. The next daily run checks and tries again."],
                          capture_output=True, text=True, timeout=60)
    if sent.returncode:
        raise Problem(f"the alert could not be sent: {(sent.stderr or sent.stdout).strip()[:200]}")
    print("alert sent")


def save(path: Path, text: str) -> None:
    new = path.with_name(path.name + ".new")
    new.write_text(text, errors="surrogateescape")
    new.replace(path)


def command_links(args, places: Places) -> int:
    known, told = places.logs / "links.json", places.logs / "broken-links.txt"
    before = told.read_text(errors="surrogateescape").splitlines() if told.exists() else []
    try:
        need_big_drive(places)
    except Problem as error:
        if args.alert and str(error) not in before:
            alert(f"The big drive can't be used: {error}.", f"Mount {places.big} again. Links into it open again once it is back.")
            save(told, str(error) + "\n")
        raise
    try:
        remembered = json.loads(known.read_text()) if known.exists() else {}
    except ValueError as error:
        print(f"{known} can't be read, so nothing can be repaired this time: {error}")
        remembered = {}
    links, unread = links_into(places)
    if not links and remembered:
        raise Problem(f"found no links into {places.big}, but {len(remembered)} last time")
    with ThreadPoolExecutor(8) as pool:
        now = dict(zip(links, pool.map(fingerprint, links)))
    renamed, seen, repaired, broken = {}, {}, 0, []
    for link, target in sorted(links.items()):
        if now[link] or not os.path.islink(link):
            continue
        try:
            was = remembered.get(link)
            new = find_again(target, was[1:], places, renamed, seen) if was and was[0] == target else None
            if not new:
                broken.append(f"{link} -> {target}")
                continue
            if args.repair:
                relink(link, target, new, places)
                links[link], now[link] = new, was[1:]
            repaired += 1
        except LeaveAlone:
            continue
        except (OSError, sqlite3.Error, Problem) as error:
            broken.append(f"{link} -> {target}")
            print(f"FAILED to repair {link}: {error}")
    for old, new in renamed.items():
        print(f"{'re-linked' if args.repair else 'would re-link'}: {old} is now {new}")
    shown = 20 if args.alert else len(broken)  # the daily log stays readable; the file names them all
    for line in broken[:shown]:
        print(f"BROKEN {line}")
    if broken[shown:]:
        print(f"BROKEN and {len(broken) - shown} more, all named in {told}")
    for line in unread:
        print(f"could not search: {line}")
    print(f"links into {places.big}: {len(links)} checked, {repaired} {'repaired' if args.repair else 'can be repaired'}, "
          f"{len(broken)} broken" + (f"; {len(unread)} places could not be searched" if unread else ""))
    if args.repair:
        # A broken link keeps what it was known by, so a later run can still find its file.
        save(known, json.dumps({link: [links[link], *now[link]] if now[link] else remembered[link]
                                for link in links if now[link] or link in remembered}))
    if args.alert:
        if set(broken) - set(before):
            alert(f"Broken links into {places.big} that could not be repaired: {len(broken)}.",
                  f"Ask an agent to look at {told}, which names each one.")
        save(told, "".join(line + "\n" for line in broken))
    return 3 if broken or unread else 0


def main(argv: list[str] | None = None, places: Places | None = None) -> int:
    parser = AgentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    mover = commands.add_parser("move", help="Move finished captures and run output; shows a plan unless --apply is given.")
    mover.add_argument("--apply", action="store_true", help="Really move.")
    mover.add_argument("--only", choices=("captures", "runs"), help="Do one kind.")
    mover.add_argument("--program", help="Do one program.")
    mover.add_argument("--capture-days", type=float, default=3, help="Captures untouched this long are finished (default 3).")
    mover.add_argument("--run-days", type=float, default=7, help="Runs untouched this long are finished (default 7).")
    mover.add_argument("--minutes", type=float, default=0, help="Start nothing new after this long (default: no limit).")
    mover.add_argument("--verbose", action="store_true", help="Name each item.")
    old = commands.add_parser("old-captures", help="List old captures nothing mentions; deletes only with --delete.")
    old.add_argument("--days", type=float, default=30)
    old.add_argument("--check", action="store_true", help="Also read each one and say whether the proxy database has all its requests.")
    old.add_argument("--delete", action="store_true", help="Delete those that pass the check. Their responses are gone for good.")
    old.add_argument("--verbose", action="store_true", help="Name each capture.")
    links = commands.add_parser("links", help="Check that every link into the big drive opens.")
    links.add_argument("--repair", action="store_true", help="Re-link what was renamed on the drive, when it is certainly the same file.")
    links.add_argument("--alert", action="store_true", help="Tell Ryushe once about each link that stays broken.")
    args = parser.parse_args(argv)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # so a stopped run removes its half-made copy
    places = places or Places()
    lock_file = places.logs / "tidy.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with lock_file.open("a") as lock:
        if args.command == "move" or getattr(args, "delete", False) or getattr(args, "repair", False):
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("another storage tidy is running; nothing done", file=sys.stderr)
                return 1
        try:
            return {"move": command_move, "old-captures": command_old, "links": command_links}[args.command](args, places)
        except (OSError, sqlite3.Error, Problem, subprocess.TimeoutExpired) as error:
            print(f"storage tidy stopped: {error}", file=sys.stderr)
            return 1


if __name__ == "__main__":
    raise SystemExit(main())
