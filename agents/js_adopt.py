"""Move JavaScript we already hold into a program's library, and find it again.

``js_analyzer.py adopt``, ``tidy`` and ``find`` run this. Nothing here touches the network. A pull or a lookup starts
``tidy`` in the background, so scripts an agent saved in Shared end up in the library without anyone moving them.

A script goes into ``_library/downloads/<sha256>.js`` once, however many copies we have. Every place it was found is
written down, so a search by run, folder or file name still finds it. A big original then becomes a link to the library.
A small one stays a real file: a link takes a disk block too, and most scripts we wrote ourselves are small. So does one
from the last day, a run may still be using it; the library just gets its copy early. A script with no known address is recorded with none: nothing guesses one.
"""
from __future__ import annotations

import collections
import ctypes
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path

if __package__:
    from .artifact_root import LEGACY_ARTIFACT_ROOT
    from .scope_seed_files import shared_root
else:
    from artifact_root import LEGACY_ARTIFACT_ROOT
    from scope_seed_files import shared_root

SUFFIXES = {".js": ".js", ".mjs": ".js", ".cjs": ".js", ".jsx": ".js", ".map": ".map"}
NOT_OURS_TO_MOVE = {".git", ".stversions", "node_modules", ".venv", "__pycache__"}
# Our own helpers live here. The target's code can have a scripts or tools folder too, so only these exact places count.
# A lane's reports/ holds our PoCs and evidence: Bounty Board doesn't show links, so a moved PoC vanishes from its report.
OUR_FOLDERS = re.compile(r"/_scratch/scripts/|/Shared/tools/|/(?:web_bounty|bounty_recon)/[^/]+/(?:[^/]+/)?(?:scripts|tools)/"
                         r"|/(?:web_bounty|binaries)/[^/]+/[^/]+/reports/")
# Unpacked desktop apps, findings and PoC folders (also ones like browser-proof-v3): stored too, but a link would break them.
KEEP_REAL = re.compile(r"/binaries/[^/]+/|/findings/|/(?:[^/]*[-_])?(?:pocs?|proofs?)(?:[-_][^/]*)?/", re.IGNORECASE)
SLICE = re.compile(r"/chunks/([0-9a-f]{64})/size-\d+_overlap-\d+/[^/]+$")
# What a probe or test tool of ours has near its top and a page's script doesn't.
OUR_CODE = re.compile(rb"""\A\#!|(?:from|require\(|import\()\s*['"](?:playwright(?:-core)?|@playwright/test|puppeteer(?:-core)?"""
                      rb"""|chrome-remote-interface|jsdom|node:[a-z/_]+)['"]|\bprocess\.argv\b""")
HEAD = 200_000
BLOCK = 1 << 20
BATCH = 2000
WAIT = 120               # seconds to wait for someone else's turn at a library's database
KEEP_FREE = 5 << 30
SETTLED = 600            # seconds without a change before a file counts as completely written
TIDY_EVERY = 3600        # seconds between background tidies of one program
LOOK_AGAIN = 7 * 86400   # a folder renamed into Shared keeps its files' old times, so look at everything this often
LINK_OVER = 32 << 10    # on 2026-12-28, 114,000 of 135,000 moved files were smaller, and linking those saved 0.3 of 5.9 GB


class Skipped(Exception):
    """This file stays where it is, and why."""


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def digest_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(BLOCK), b""):
            digest.update(block)
    return digest.hexdigest()


def candidates(root: Path, unread: list[str]) -> Iterator[Path]:
    """Every JavaScript file and source map under ``root``, links and dependency folders left out."""
    for folder, folders, names in os.walk(root, onerror=lambda exc: unread.append(f"{exc.filename}: {exc.strerror}")):
        folders[:] = sorted(name for name in folders if name not in NOT_OURS_TO_MOVE)
        for name in sorted(names):
            path = Path(folder, name)
            if path.suffix.lower() in SUFFIXES and not path.is_symlink():
                yield path


def look(path: Path, since: float) -> tuple[os.stat_result, str, bool]:
    """Its stat, its sha256, and whether it is one slice of a bigger script. Raises Skipped when it should stay."""
    before = path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise Skipped("not a plain file")
    if max(before.st_mtime, before.st_ctime) < since:
        raise Skipped("unchanged since the last tidy")
    if before.st_mtime > time.time() - SETTLED:
        raise Skipped("changed too recently")
    if OUR_FOLDERS.search(str(path)):
        raise Skipped("ours, in a scripts, tools or reports folder")
    with path.open("rb") as handle:
        head = handle.read(HEAD)
    if not before.st_size:
        raise Skipped("empty")
    # Minified code has very long lines; ours doesn't.
    if path.suffix.lower() != ".map" and len(head) / (head.count(b"\n") + 1) < 400 and OUR_CODE.search(head):
        raise Skipped("ours, by its imports or arguments")
    return before, digest_of(path), bool(SLICE.search(str(path)))


def runs_in_place(folder: Path, root: Path, known: dict[Path, bool]) -> bool:
    """Whether this is part of an unpacked app or package under ``root``. Node looks for a linked file's neighbours next to the link's target,
    and an app can't be packed again from links, so its files stay real."""
    if folder not in known:
        known[folder] = (folder / "package.json").is_file() or (folder != root and runs_in_place(folder.parent, root, known))
    return known[folder]


def same(before: os.stat_result, now: os.stat_result) -> bool:
    return (before.st_ino, before.st_size, before.st_mtime_ns) == (now.st_ino, now.st_size, now.st_mtime_ns)


def store(source: Path, digest: str, target: Path, keep_free: int) -> int:
    """Put one body in the library and check the copy. Returns the bytes written, 0 when it was already there.

    It isn't safely on disk until ``settle``, so no original may go before that.
    """
    if target.exists() and digest_of(target) == digest:
        return 0        # a copy a crash or a bad disk damaged is replaced below, from the good original
    target.parent.mkdir(parents=True, exist_ok=True)
    times = source.stat()
    if shutil.disk_usage(target.parent).free - times.st_size < keep_free:
        raise SystemExit(f"stopped: {target.parent} would drop below {keep_free >> 30} GiB free. "
                         "What was moved so far is recorded; run it again once there is room.")
    temporary = target.parent / f".{digest}.{secrets.token_hex(6)}.tmp"
    try:
        with source.open("rb") as read, temporary.open("xb") as write:
            shutil.copyfileobj(read, write, BLOCK)
        if digest_of(temporary) != digest:
            raise Skipped("it changed while it was being copied")
        os.utime(temporary, ns=(times.st_atime_ns, times.st_mtime_ns))
        # Owner-only and read-only: a saved inline script can hold session data, and writing to an old path
        # must fail instead of changing the shared copy.
        temporary.chmod(0o400)
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    return times.st_size


def settle(folder: Path) -> None:
    """Get a batch onto the disk in one go. Syncing file by file takes about a second each on a busy drive."""
    handle = os.open(folder, os.O_RDONLY)
    try:
        if ctypes.CDLL(None, use_errno=True).syncfs(handle):
            raise OSError(ctypes.get_errno(), "couldn't sync the library's drive", str(folder))
    finally:
        os.close(handle)


def warm(database: Path) -> None:
    """Read the database once from start to end. On a spinning drive its scattered pages otherwise take minutes."""
    if database.is_file():
        with database.open("rb", buffering=0) as handle:
            while handle.read(BLOCK):
                pass


def link(source: Path, before: os.stat_result, target: Path) -> None:
    """Swap a checked original for a link in one step, so its path never stops working."""
    temporary = source.parent / f".{source.name[:60]}.{secrets.token_hex(6)}.lnk"
    try:
        temporary.symlink_to(target)
        os.utime(temporary, ns=(before.st_atime_ns, before.st_mtime_ns), follow_symlinks=False)
        if not same(before, source.lstat()):
            raise Skipped("it changed while it was being copied")
        temporary.replace(source)
    finally:
        temporary.unlink(missing_ok=True)


def known_urls(source: Path, digest: str, ledgers: dict[Path, dict], gaps: list[str]) -> list[str]:
    """Addresses an older library beside this file recorded for the same content."""
    ledger = source.parent.parent / "ledger.json"
    if source.parent.name != "downloads":
        return []
    if ledger not in ledgers:
        try:
            ledgers[ledger] = json.loads(ledger.read_text(encoding="utf-8")).get("files", {})
        except FileNotFoundError:
            ledgers[ledger] = {}
        except (OSError, ValueError, AttributeError) as exc:
            ledgers[ledger] = {}
            gaps.append(f"{ledger}: {exc}, so addresses it held aren't carried over")
    return [url for url in ledgers[ledger].get(digest, {}).get("urls", []) if isinstance(url, str)]


def recorded(database: Path) -> Callable[[str, Path], bool]:
    """A check for whether an earlier run already stored this content from this path."""
    if not database.is_file():
        return lambda digest, path: False
    db = sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True, timeout=WAIT)
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'js_artifacts'").fetchone():
        return lambda digest, path: False
    return lambda digest, path: db.execute("SELECT 1 FROM js_artifacts WHERE sha256 = ? AND artifact_type = 'local_copy' "
                                           "AND artifact_path = ?", (digest, str(path))).fetchone() is not None


def record(analyzer, library: Path, run_id: str, found: dict[str, dict]) -> None:
    """Write a batch to the durable log and the lookup database, before any original is touched."""
    rows, copies = [], []
    for item in found.values():
        digest = item["digest"]
        if item["slice"]:           # it repeats part of a script stored whole, so it isn't listed as one
            continue
        copies += [(digest, "local_copy", str(path), run_id) for path, _ in item["copies"]]
        if item["target"].suffix == ".map":
            copies.append((digest, "source_map", str(item["target"]), run_id))
        else:
            row = {"metadata_schema_version": 2, "run_id": run_id, "generated_at": stamp(), "sha256": digest,
                   "artifact_path": str(item["target"]), "byte_count": item["size"], "origin": "adopted",
                   "source": "adopted", "analysis": "none: stored and indexed only, signals not extracted",
                   "local_copies": [[str(path), mtime] for path, mtime in item["copies"]]}
            rows += [{**row, "url": url} for url in item["urls"] or [""]]
    analyzer.append_jsonl(library / "metadata.jsonl", rows)
    analyzer.write_metadata_db(library / "js_info.sqlite", rows, [])
    with sqlite3.connect(library / "js_info.sqlite", timeout=WAIT) as db:
        db.executemany("INSERT OR IGNORE INTO js_artifacts (sha256, artifact_type, artifact_path, run_id) VALUES (?, ?, ?, ?)", copies)


def adopt(analyzer, args, library: Path) -> int:
    root = Path(args.source).expanduser().resolve()
    if not root.is_dir():
        raise SystemExit(f"{root} isn't a folder")
    if library.resolve().is_relative_to(root):
        raise SystemExit(f"{root} holds the library itself; point --from at the copies")
    quiet_before = time.time() - args.quiet_hours * 3600
    shared = str(shared_root().resolve())
    run_id = args.run_id or f"adopt-{analyzer.utc_stamp()}"
    unread: list[str] = []
    stayed: collections.Counter = collections.Counter()
    problems: list[str] = []
    ledgers: dict[Path, dict] = {}
    total = collections.Counter()
    ours: list[str] = []
    unique: set[str] = set()
    stored: set[Path] = set()
    apps: dict[Path, bool] = {}
    database = library / "js_info.sqlite"
    warm(database)
    known = recorded(database)
    batch: dict[str, dict] = {}
    pending = 0

    def move(_) -> int:
        if batch:
            ready = {}
            for key, item in batch.items():
                try:
                    if item["target"] not in stored:
                        total["written"] += store(item["copies"][0][0], item["digest"], item["target"], args.keep_free)
                        stored.add(item["target"])
                    ready[key] = item
                except (Skipped, OSError) as exc:
                    problems.append(f"{item['copies'][0][0]}: {exc}")
            settle(library)
            record(analyzer, library, run_id, ready)
            for item in ready.values():
                total["stored"] += len(item["copies"])
                for (path, _), before in zip(item["copies"], item["stats"]):
                    if stays_real(path, before):
                        continue
                    try:
                        link(path, before, item["target"])
                        total["linked"] += 1
                        total["freed"] += before.st_blocks * 512
                    except (Skipped, OSError) as exc:
                        problems.append(f"{path}: {exc}")
        return 0

    def flush() -> None:
        nonlocal pending
        if args.apply and batch:        # one batch at a time, so a pull never waits for a whole move
            analyzer._with_library_lock(library, move, args)
        batch.clear()
        pending = 0

    def stays_real(path: Path, before: os.stat_result) -> bool:
        where = str(path).removeprefix(shared)      # a folder above Shared says nothing about the file
        return (before.st_size <= LINK_OVER or before.st_mtime > quiet_before or KEEP_REAL.search(where) is not None
                or runs_in_place(path.parent, root, apps))

    for path in candidates(root, unread):
        total["seen"] += 1
        try:
            before, digest, part = look(path, getattr(args, "since", 0))
        except Skipped as why:
            stayed[str(why)] += 1
            if str(why).startswith("ours"):
                ours.append(str(path))
            continue
        except OSError as exc:
            unread.append(f"{path}: {exc.strerror}")
            continue
        keep_real = stays_real(path, before)
        if keep_real and known(digest, path):
            stayed["in the library already"] += 1
            continue
        total["real" if keep_real else "to link"] += 1
        suffix = SUFFIXES[path.suffix.lower()]
        if part:
            target = library / "chunks" / Path(str(path).rsplit("/chunks/", 1)[1])
        else:
            target = library / ("sourcemaps" if suffix == ".map" else "downloads") / f"{digest}{suffix}"
        total["slices" if part else "whole"] += 1
        if not part:
            unique.add(digest)
        item = batch.setdefault(str(target), {"target": target, "size": before.st_size, "copies": [], "stats": [], "urls": [],
                                      "slice": part, "digest": digest})
        item["copies"].append((path, datetime.fromtimestamp(before.st_mtime, timezone.utc).strftime("%Y-%m-%d")))
        item["stats"].append(before)
        item["urls"] += [url for url in known_urls(path, digest, ledgers, problems) if url not in item["urls"]]
        pending += 1
        if pending >= BATCH:
            flush()
    flush()
    return report(args, library, run_id, total, len(unique), stayed, ours, unread, problems)


def report(args, library: Path, run_id: str, total: collections.Counter, unique: int, stayed: collections.Counter,
           ours: list[str], unread: list[str], problems: list[str]) -> int:
    if not total["seen"]:
        print(f"adopt: no JavaScript files under {args.source}" + (f"; couldn't read {len(unread)} folders" if unread else ""))
        return 1 if unread else 0
    print(f"{args.program}: {'stored' if args.apply else 'would store'} {total['stored'] if args.apply else total['whole'] + total['slices']} of {total['seen']} files "
          f"({unique} different scripts, {total['slices']} slices of scripts) in {library}")
    if args.apply:
        print(f"  {total['linked']} of them are links now, the other {total['stored'] - total['linked']} stay real files (small, changed in the last day, or part of an app, package or PoC)")
        print(f"  freed {total['freed'] / 2**20:.0f} MB there, wrote {total['written'] / 2**20:.0f} MB here, run {run_id}")
    else:
        print(f"  {total['to link']} of them would become links, the other {total['real']} stay real files (small, changed in the last day, or part of an app, package or PoC)")
        print("  nothing changed; add --apply to do it")
    for why, count in stayed.most_common():
        print(f"  left in place: {count} {why}")
    for path in ours if args.show_ours else []:
        print(f"    {path}")
    for title, lines in (("couldn't read", unread), ("went wrong", problems)):
        if lines:
            print(f"  {title}: {len(lines)}, first {min(5, len(lines))}:")
            print("".join(f"    {line}\n" for line in lines[:5]), end="")
    return 3 if unread or problems else 0


def shared_folders(program: str) -> list[Path]:
    """Where agents save this program's files in Shared."""
    if Path(program).name != program:
        return []
    return [folder for kind in ("web_bounty", "binaries") if (folder := shared_root() / kind / program).is_dir()]


def notes(program: str) -> Path:
    """What the last tidy of this program did."""
    state = Path(os.environ.get("XDG_STATE_HOME") or "~/.local/state").expanduser() / "bbh-js-tidy"
    return state / f"{Path(program).name}.json"


def last_tidy(program: str) -> dict:
    try:
        found = json.loads(notes(program).read_text(encoding="utf-8"))
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}       # never tidied, or a damaged note: both mean look at everything


def tidy(analyzer, args, library: Path) -> int:
    """Store the JavaScript this program has in Shared. After the first time it only looks at what changed since."""
    folders = [folder for folder in shared_folders(args.program) if not library.resolve().is_relative_to(folder.resolve())]
    if not folders:
        print(f"{args.program}: no folder in {shared_root()} to tidy")
        return 0
    note = notes(args.program)
    note.parent.mkdir(parents=True, exist_ok=True)
    with note.with_suffix(".lock").open("a") as only_one:
        try:
            fcntl.flock(only_one, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"{args.program}: a tidy is already running")
            return 0
        before, started = last_tidy(args.program), time.time()

        def write(**changes) -> None:
            temporary = note.with_suffix(".tmp")
            temporary.write_text(json.dumps({**before, "tried": started, **changes}), encoding="utf-8")
            temporary.replace(note)

        write(exit=1)       # stays there if this one is stopped or crashes, and the next one covers the same files
        everything = args.everything or started - before.get("everything", 0) > LOOK_AGAIN
        args.apply, args.run_id, args.show_ours = True, None, False
        args.since = 0 if everything else before.get("done", 0) - args.quiet_hours * 3600 - SETTLED
        worst = 0
        for folder in folders:
            args.source = str(folder)
            worst = max(worst, adopt(analyzer, args, library))
        write(exit=worst, done=started, **({"everything": started} if everything else {}))
    return worst


def start_tidy(program: str, library: Path) -> None:
    """Run ``tidy`` in the background, at most once an hour. Says so, and says when the last one had trouble.

    Only for the normal library: an original must never become a link into a test's or a one-off run's folder.
    """
    if (os.environ.get("BBH_JS_TIDY") == "off" or not shared_folders(program)
            or library != LEGACY_ARTIFACT_ROOT / program / "web" / "recon" / "js" / "_library"):
        return
    before, log = last_tidy(program), notes(program).with_suffix(".log")
    if time.time() - before.get("tried", 0) < TIDY_EVERY:
        return
    log.parent.mkdir(parents=True, exist_ok=True)
    gently = ["ionice", "-c2", "-n7"] if shutil.which("ionice") else []
    launcher = Path(__file__).resolve().parents[1] / "scripts" / "bbh.py"
    with log.open("ab") as output:
        subprocess.Popen([*gently, sys.executable, str(launcher), "agents/js_analyzer.py", "tidy", program],
                         stdin=subprocess.DEVNULL, stdout=output, stderr=output, start_new_session=True)
    print(f"[js_analyzer] storing the JavaScript saved in Shared for {program} in {library / 'downloads'}, in the background"
          + (f"; the last one didn't finish cleanly, see {log}" if before.get("exit") else ""), file=sys.stderr)


def find(args, library: Path) -> int:
    """Where a script is, by part of its address, old path or sha256. Also names the ones only Shared has so far."""
    database = library / "js_info.sqlite"
    unread: list[str] = []
    in_shared = [str(path) for folder in shared_folders(args.program) for path in candidates(folder, unread)
                 if args.text.lower() in str(path).lower()]
    if not database.is_file():
        if not in_shared:
            raise SystemExit(f"{args.program} has no JavaScript library at {library}")
        print("".join(f"{path}  (only in Shared so far)\n" for path in in_shared), end="")
        print(f"{len(in_shared)} files in Shared match {args.text!r}; {args.program} has no library yet")
        return 0
    warm(database)
    like = "%" + args.text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    with sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True, timeout=WAIT) as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not {"js_files", "js_url_aliases", "js_artifacts"} <= tables:
            raise SystemExit(f"{database} is an older layout without the lookup tables; search {library}/downloads instead")
        hits: dict[str, list[str]] = {}
        for digest, where in db.execute(
                "SELECT sha256, js_url FROM js_url_aliases WHERE js_url LIKE ?1 ESCAPE '\\' UNION ALL "
                "SELECT sha256, artifact_path FROM js_artifacts WHERE artifact_type = 'local_copy' AND artifact_path LIKE ?1 ESCAPE '\\' "
                "UNION ALL SELECT sha256, '' FROM js_files WHERE sha256 LIKE ?1 ESCAPE '\\'", (like,)):
            hits.setdefault(digest, [])
            if where and where not in hits[digest]:
                hits[digest].append(where)
        for digest, places in hits.items():
            row = db.execute("SELECT artifact_path, byte_count FROM js_files WHERE sha256 = ?1 UNION ALL SELECT artifact_path, 'source map, ?' "
                             "FROM js_artifacts WHERE sha256 = ?1 AND artifact_type = 'source_map'", (digest,)).fetchone()
            reviewed = "js_observations" in tables and db.execute(
                "SELECT count(*) FROM js_observations WHERE sha256 = ?", (digest,)).fetchone()[0]
            path = row[0] if row else str(library / "downloads" / f"{digest}.js")
            print(f"{path}  ({row[1] if row else '?'} bytes, {reviewed or 'no'} review rows)" + ("" if os.path.exists(path) else "  MISSING"))
            for place in places:
                print(f"    {place}")
    stored = {place for places in hits.values() for place in places}
    in_shared = [path for path in in_shared if path not in stored]
    for path in in_shared:
        print(f"{path}  (only in Shared: brand new, or our own script)")
    if unread:
        print(f"couldn't read {len(unread)} folders in Shared, first: {unread[0]}")
    print(f"{len(hits)} scripts match {args.text!r} by address, old path or sha256. "
          f"To search inside them: rg -l '<text>' {library}/downloads")
    return 0 if hits or in_shared else 1
