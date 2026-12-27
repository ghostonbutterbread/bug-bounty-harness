#!/usr/bin/env python3
"""Find niche XSS: record a page once, then attack an offline copy of it from every side.

Start here on any page that runs JavaScript. You don't have to remember the odd classes:
the tool watches what the page asks for, puts a mark in each of those places and tells you
which marks came out of a dangerous sink, what is still missing and what to do next.

It covers server fields drawn as HTML, unlinked parameters, prototype pollution (both
halves), DOM clobbering, data-attribute gadgets, postMessage shapes and weak origin checks
(frames' own handlers too), private data told to any window, storage, window.name, paste and
drop, file names, client-side path traversal, template injection, HTML edited after cleaning,
Trusted Types, and header-level oddities.

Put summerdeal in each parameter of the address (?q=summerdeal) before you record. That is
how it follows a value the server prints into a script.

The target gets one normal page load, or none with --har or --flows. All testing happens in
Chromium with the network off, so there is no WAF, no rate limit and nothing to break: it can
press every button. A result is a lead until it runs in a real browser on the live page.

  niche_xss.py hunt --program acme --url https://app.acme.com/settings [--cdp http://127.0.0.1:9222]
  niche_xss.py hunt --har capture.har --url https://app.acme.com/settings
  niche_xss.py try 864f307d --from DIR --payload '<img src=x onerror=alert(1)>'
  niche_xss.py page 864f307d --from DIR > attack.html    # to host: for messages, window.name, the referrer
  niche_xss.py explain 864f307d --from DIR      # or a niche name: explain clobber
  niche_xss.py ideas                            # every niche in one line each
  niche_xss.py verdict 864f307d failed --from DIR --program acme --why "server strips <"
  niche_xss.py gadget 864f307d --from DIR --program acme [--save]
  niche_xss.py selftest                         # prove it still finds what it should

A page on this machine needs no --program. The recording always goes to ~/.local/state/niche_xss
(it can hold account data), wherever --out points; a report never contains it.

Exit status: 0 the hunt finished, 1 nothing was tested, 3 it finished with gaps (listed), 2 usage.
"""
from __future__ import annotations

import argparse
import asyncio
import dataclasses
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents import script_leads  # noqa: E402
from agents.niche_xss import attack_page, capture, private, report  # noqa: E402
from agents.niche_xss.cards import CARDS  # noqa: E402
from agents.niche_xss.hunt import Hunt, Signal  # noqa: E402
from agents.niche_xss.replay import Replayer  # noqa: E402
from agents.traffic_identity import missing_identity  # noqa: E402

TOOL = "bbh skills/xss/scripts/niche_xss.py"
# Recordings can hold account data, so they stay on this machine and out of Shared.
PRIVATE = Path(os.environ.get("XDG_STATE_HOME") or "~/.local/state").expanduser() / "niche_xss"
KEEP_DAYS = 14


def fail(message: str, code: int = 1) -> int:
    print(f"NOT TESTED - {message}", file=sys.stderr)
    return code


def on_this_machine(url: str) -> bool:
    return (urlsplit(url).hostname or "") in ("localhost", "127.0.0.1", "::1")


def out_dir(args, url: str) -> Path:
    if args.out:
        return Path(args.out)
    parts = urlsplit(private.link(url))
    view = parts.fragment.split("?")[0] if parts.fragment[:1] in ("/", "!") else ""       # "#/settings" is a page of its own
    slug = re.sub(r"[^\w.-]+", "-", f"{parts.hostname}{parts.path}{view}").strip("-")[:90]
    if parts.query:         # ?page=admin is another page than ?page=profile, and gets a report of its own
        slug += "-" + hashlib.sha256(parts.query.encode()).hexdigest()[:8]
    if args.program:
        from agents.storage_resolver import resolve_storage
        return Path(resolve_storage(args.program, lane=args.lane).lane_root) / "xss" / "niche" / slug
    return PRIVATE / "reports" / slug


def clear_old() -> None:
    old = [p for p in (PRIVATE / "recordings").glob("*") if p.stat().st_mtime < time.time() - KEEP_DAYS * 86400]
    for p in old:
        p.unlink(missing_ok=True)
    if old:
        print(f"[*] deleted {len(old)} of our recordings older than {KEEP_DAYS} days", file=sys.stderr)


async def record(args) -> capture.Recording:
    if args.har:
        return capture.from_har(Path(args.har), args.url)
    if args.flows:
        return capture.from_flows(Path(args.flows), args.url)
    scope = lambda u: True  # noqa: E731
    limiter = None
    headers = {}
    for h in args.header or []:
        name, colon, value = h.partition(":")
        if not colon or not name.strip():
            raise capture.CaptureError(f"--header {h!r} is not 'Name: value'")
        headers[name.strip().lower()] = value.strip()
    if args.cdp and args.proxy:
        raise capture.CaptureError("--proxy can't change a browser that is already running, so with --cdp it would do nothing. Start that browser with the proxy instead")
    if not on_this_machine(args.url):
        from agents.rate_limiter import create_http_limiter
        from agents.scope_validator import ScopeValidator
        validator = ScopeValidator(args.program, strict=True)
        if validator.is_empty():
            raise capture.CaptureError(f"no saved scope for {args.program!r}; load the pullscope skill and save it first")
        if not validator.is_in_scope(args.url):
            raise capture.CaptureError(f"{args.url} is out of scope for {args.program}")
        rule = None if args.already_identified else missing_identity(validator.scopes_base / args.program, headers, args.agent_suffix)
        if rule:
            raise capture.CaptureError(f"this program wants our traffic labelled. {rule}\n  Add --header 'Name: value' or --agent-suffix 'tag', "
                                       "or --already-identified if your proxy or browser lane adds it")
        scope, limiter = validator.is_in_scope, create_http_limiter(args.program)
    return await capture.live(args.url, limiter=limiter, in_scope=scope, cdp=args.cdp, proxy=args.proxy,
                              headers=headers, agent_suffix=args.agent_suffix)


def known_suppliers(program: str, lane: str, signals: list[Signal]) -> str | None:
    """Mark signals whose missing half is already a saved gadget. Returns why it couldn't, if so."""
    try:
        from agents.map_store import MapStore
        store = MapStore(program, lane=lane, create=False)
        for s in signals:
            word = report.needs(s)
            if word not in ("html-injection", "prototype-pollution", "cookie-write"):
                continue
            host = urlsplit(s.where).hostname
            have = store.query(gives=f"{word}@{host}", tags=["gadget"], limit=3)
            if have:
                s.evidence["mapstore"] = "MapStore already has: " + "; ".join(f"{h.get('title', '')[:80]} ({h.get('path')})" for h in have)
    except Exception as exc:  # the hunt stands on its own; say the lookup was skipped
        return f"{type(exc).__name__}: {str(exc)[:160]}"
    return None


def file_of(rec: capture.Recording, s: Signal) -> str:
    """Fingerprint of the script a signal came from, so the same file is known again on any other site."""
    at = re.search(r"https?://[^\s)]+?(?=:\d+:\d+)", s.evidence.get("stack") or "")
    body = next((e.body for e in rec.entries if at and e.url == at.group(0) and "javascript" in e.mime), None)
    return hashlib.sha256(body).hexdigest()[:16] if body else ""


def look_back(args, rec: capture.Recording, signals: list[Signal], here: Path) -> list[str]:
    """What we already know: verdicts on these same signals, and what these same script files gave us elsewhere."""
    trees = [PRIVATE / "reports"]
    past: dict[str, dict] = {}
    try:        # a page on this machine has no program, so its verdicts sit next to the report
        past = {row["niche_signal"]: row for row in map(json.loads, (here / "verdicts.jsonl").read_text().splitlines())}
    except FileNotFoundError:
        pass
    if args.program:
        from agents.attempts import iter_lane_attempts
        from agents.storage_resolver import resolve_storage
        layout = resolve_storage(args.program, lane=args.lane, create=False)
        for row in iter_lane_attempts(layout.lane_root, having="niche_signal"):
            if str(row.get("timestamp") or "") >= str(past.get(row["niche_signal"], {}).get("timestamp") or ""):
                past[row["niche_signal"]] = row
        said, unread = script_leads.verdicts(Path(layout.lane_root) / "legwork")     # given through legwork.py
        for s in (s for s in signals if s.id in said):
            now = script_leads.verdict_on(script_leads.of_signal(s), said)
            row = now or said[s.id][-1]
            if row["at"] >= str(past.get(s.id, {}).get("timestamp") or ""):
                past[s.id] = {"timestamp": row["at"], "outcome": row["result"], "reason": row["why"], "changed": now is None}
        if unread:
            print(f"[!] {unread} saved verdicts could not be read, so something settled may look new here", file=sys.stderr)
        trees += [*Path(layout.family_root).glob(f"*/{args.lane}/xss/niche"), *Path(layout.family_root).glob(f"*/{args.lane}/legwork/niche-xss/*/*")]
    for s in signals:
        row = past.get(s.id)
        if row:
            s.evidence["before"] = (f"{str(row.get('timestamp') or row.get('ts') or '')[:10]} {row.get('outcome')}{', but it has changed since' if row.get('changed') else ''}: "
                                    f"{row.get('reason') or 'no reason given'}")
    loaded = {hashlib.sha256(e.body).hexdigest()[:16]: e.url for e in rec.entries if e.body and "javascript" in e.mime}
    found, damaged = {}, 0
    for path in (p for tree in trees for p in tree.glob("*/signals.json") if p.parent.resolve() != here.resolve()):
        try:
            old = json.loads(path.read_text())
            for row in old["signals"]:
                sha = row["evidence"].get("file")
                if sha in loaded and row["status"] in (*report.STRONG, "cleaned") and row["id"] not in {s.id for s in signals}:
                    found.setdefault((sha, row["title"]), f"{loaded[sha].split('?')[0].rsplit('/', 1)[-1]} is the same file that gave us "
                                                          f"\"{row['title'][:110]}\" on {old['url'].split('?')[0]} ({path.parent}, {row['id']}). It should hold here too")
        except (OSError, ValueError, KeyError, TypeError):
            damaged += 1
    if damaged:
        print(f"[!] {damaged} earlier reports could not be read, so what they knew is missing here", file=sys.stderr)
    return list(found.values())


async def hunt(args) -> int:
    if not (args.har or args.flows or args.url):
        return fail("give --url, --har or --flows", 2)
    if args.url and not (args.har or args.flows or on_this_machine(args.url)) and not args.program:
        return fail("give --program, so its saved scope and pace apply to the page load", 2)
    clear_old()
    # A shell that gives up on us sends SIGTERM: stop, close what we opened, and report what is proven so far.
    job = asyncio.current_task()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, job.cancel)
    try:
        rec = await record(args)
    except capture.CaptureError as exc:
        return fail(str(exc))
    except asyncio.CancelledError:
        return fail("stopped while the page was loading")
    where = out_dir(args, rec.url)
    where.mkdir(parents=True, exist_ok=True)
    host = re.sub(r"[^\w.-]+", "-", urlsplit(rec.url).hostname or "page")
    saved = PRIVATE / "recordings" / f"{host}-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}.har"
    capture.save(rec, saved)
    full = saved.with_suffix(".full.json")

    known: list[str] = []

    def write() -> tuple[list[Signal], list[str], dict, dict]:
        signals, questions, coverage = h.ranked(), known + h.questions(), h.coverage()
        for s in signals:
            s.evidence["file"] = file_of(rec, s)

        def packed(signals, questions, coverage) -> dict:
            return {"url": rec.url, "recording": str(saved), "full": str(full), "taken": rec.taken, "questions": questions, "coverage": coverage,
                    "signals": [{"id": s.id, **dataclasses.asdict(s)} for s in signals]}
        with os.fdopen(os.open(full, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8", errors="replace") as fh:
            json.dump(packed(signals, questions, coverage), fh, indent=1)
        signals, questions, coverage = report.shareable(signals), private.clean(questions), private.clean(coverage)
        data = {**packed(signals, questions, coverage), "url": private.link(rec.url)}
        for name, text in (("signals.json", json.dumps(data, indent=1)), ("report.md", report.markdown(signals, questions, coverage, str(full)))):
            (where / f".{name}.new").write_text(text, encoding="utf-8", errors="replace")
            (where / f".{name}.new").replace(where / name)
        return signals, questions, coverage, data
    h = None
    try:
        async with Replayer(rec, pages=args.pages) as rp:
            rp.named = list(dict.fromkeys(n.strip().removeprefix("window.").removesuffix("()") for n in args.sink or [] if n.strip()))
            rp.no_csp = args.no_csp
            h = Hunt(rec, rp)
            await h.run(saved=write)
    except asyncio.CancelledError:
        if h is None or not h.not_run:
            return fail(f"stopped before anything was tested. The recording is at {saved}; go on with --har {saved}")
        print("[!] stopped early; this is what was found so far", file=sys.stderr)
    except RuntimeError as exc:
        return fail(f"{exc}. The recording is at {saved}")
    if args.program:
        skipped = known_suppliers(args.program, args.lane, list(h.signals.values()))
        if skipped:
            print(f"[!] MapStore was not checked for missing halves: {skipped}", file=sys.stderr)
    try:
        known += look_back(args, rec, list(h.signals.values()), where)
    except Exception as exc:  # the hunt stands on its own; say the lookup was skipped
        print(f"[!] earlier verdicts and reports were not checked: {type(exc).__name__}: {str(exc)[:160]}", file=sys.stderr)
    signals, questions, coverage, data = write()
    print(json.dumps(data) if args.json else report.summary(signals, questions, coverage, TOOL, str(where), args.program))
    return 3 if report.problems(coverage) else 0


def load(args, full: bool = False) -> tuple[dict, Signal]:
    """``full`` prefers the copy with nothing cut out of it, which never leaves this machine."""
    path = Path(args.dir) / "signals.json"
    try:
        data = json.loads(path.read_text())
        if full and data.get("full") and Path(data["full"]).exists():
            data = json.loads(Path(data["full"]).read_text())
    except (OSError, ValueError) as exc:
        raise SystemExit(fail(f"{path} can't be read ({exc}); --from is the folder a hunt printed", 2)) from exc
    for row in data["signals"]:
        if row["id"] == args.id:
            return data, Signal(**{k: v for k, v in row.items() if k != "id"})
    raise SystemExit(fail(f"no signal {args.id} in {path}; it has {', '.join(r['id'] for r in data['signals']) or 'none'}", 2))


async def attempt(args) -> int:
    data, s = load(args, full=True)
    try:
        rec = capture.from_har(Path(data["recording"]), None)
    except capture.CaptureError as exc:
        return fail(f"{exc}. Recordings are kept {KEEP_DAYS} days; run the hunt again")
    marked = re.sub(r"\b(?:alert|prompt|confirm|print)\s*(\(|`)", r"__nxexec\1", args.payload)
    async with Replayer(rec) as rp:
        if named := re.fullmatch(r"(.+)\(\) argument \d+", s.sink):       # a function the hunt was told to watch
            rp.named = [named.group(1)]
        h = Hunt(rec, rp, say=lambda _s: None)
        try:
            got = await h.experiment(s.source, s.evidence, marked, csp=not args.no_csp, name=args.name)
        except (LookupError, RuntimeError) as exc:
            return fail(str(exc))
    if got["failed"]:
        return fail(f"the replay failed: {got['failed']}")
    if args.json:
        print(json.dumps(got, indent=1))
        return 0
    print("RAN" if got["ran"] else "DID NOT RUN", "-", s.title)
    if marked == args.payload and "__nxexec" not in marked:
        print("  only alert(), prompt(), confirm() or print() count as running; this payload has none of them")
    for b in got["csp_blocked"]:
        print(f"  CSP blocked {b['blocked'] or 'inline'} ({b['directive']}). Add --no-csp to see whether it is the only thing in the way")
    for e in got["errors"][:5]:
        print(f"  page error: {e}")
    if not got["ran"] and re.search(r"<script|<svg[^>]*onload", args.payload, re.I) and any("innerHTML" in k["name"] or "insertAdjacent" in k["name"] for k in got["sinks"]):
        print("  innerHTML never runs <script> or <svg onload>; that is the browser, not a filter. Use <img src=x onerror=alert(1)>")
    if not got["ran"] and not got["csp_blocked"]:
        print("  nothing blocked it" + (", so compare what arrived with what you sent:" if got["sinks"] else
                                        ", and the start of your payload reached no sink intact: something changed or dropped it on the way"))
    for k in got["sinks"][:6]:
        print(f"  at {k['name']}: {k['near'][:220].replace('__nxexec', 'alert')}")
    if got["message"]:
        print("  message: " + got["message"][:600].replace("__nxexec", "alert"))
    if got["link"]:
        print("  link: " + got["link"].replace("__nxexec", "alert"))
    return 0


async def page(args) -> int:
    """The page to host, with the exact message the replay sent."""
    data, s = load(args, full=True)
    payload = args.payload or s.evidence.get("payload") or ""
    if not payload:
        return fail("no payload ran here by itself, so say which one to put in the page with --payload", 2)
    try:
        rec, message = capture.from_har(Path(data["recording"]), None), None
        if s.source.startswith("message to handler"):
            async with Replayer(rec) as rp:
                got = await Hunt(rec, rp, say=lambda _s: None).experiment(s.source, s.evidence, payload)
            if got["failed"] or got["message"] is None:
                return fail(f"the message couldn't be sent again offline ({got['failed'] or 'its handler is gone'}), so there is nothing to put in the page")
            message = got["message"]
        print(attack_page.build(s, rec.document, payload, message), end="")
    except capture.CaptureError as exc:
        return fail(f"{exc}. Recordings are kept {KEEP_DAYS} days; run the hunt again")
    except (LookupError, RuntimeError) as exc:
        return fail(str(exc))
    print("Host it, open it in the browser of a test account, and click if it shows a button. It can hold values copied from the recording, so read it before you share it.", file=sys.stderr)
    return 0


def explain(args) -> int:
    if args.id in CARDS:
        print(report.explain(None, args.id))
        return 0
    if not args.dir:
        return fail(f"{args.id!r} is not a niche name ({', '.join(CARDS)}); for a signal id add --from DIR", 2)
    _, s = load(args)
    print(report.explain(s, s.niche))
    return 0


def ideas(_args) -> int:
    for key, c in CARDS.items():
        print(f"{key:<16} {c.name}. {c.missed}")
    return 0


def gadget(args) -> int:
    _, s = load(args)
    argv, body = report.gadget(s, args.program)
    command = [sys.executable, str(REPO_ROOT / "agents" / "map_store.py"), *argv, "--lane", args.lane]
    if args.save:
        return subprocess.run(command, input=body, text=True).returncode
    import shlex
    print("bbh agents/map_store.py " + shlex.join([*argv, "--lane", args.lane]) + " <<'BODY'\n" + body + "BODY")
    return 0


def verdict(args) -> int:
    data, s = load(args)
    if not args.program:
        if not on_this_machine(data["url"]):
            return fail("give --program, so this is saved with that program's other attempts", 2)
        with (Path(args.dir) / "verdicts.jsonl").open("a") as fh:
            fh.write(json.dumps({"niche_signal": s.id, "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"), "outcome": args.result, "reason": args.why}) + "\n")
        print(f"saved {args.result} for [{s.id}] in {args.dir}/verdicts.jsonl. The next hunt with this --out shows it.")
        return 0
    from agents.attempts import append_attempt, resolve_attempts_path
    run = args.run_id or f"niche-xss-{time.strftime('%Y%m%d')}"
    path = resolve_attempts_path(args.program, run_id=run, lane=args.lane)
    row = append_attempt(path, {
        "program": args.program, "target": data["url"], "vuln_class": "xss", "tool": "niche_xss.py", "test": f"{s.niche}: {s.title}",
        "payload": args.payload or s.poc or s.evidence.get("payload") or s.title, "parameter": s.source, "outcome": args.result, "reason": args.why,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"), "stop_reason": args.why, "niche_signal": s.id, "niche": s.niche, "offline_status": s.status}, agent_id=args.agent, model_id=args.model)
    attempt = str(row.get("attempt_id") or row.get("id") or "")
    from agents.storage_resolver import resolve_storage
    if args.result in script_leads.RESULTS:     # inconclusive leaves it open
        script_leads.record(Path(resolve_storage(args.program, lane=args.lane, create=False).lane_root) / "legwork", script_leads.of_signal(s),
                            args.result, args.why, url=data["url"], attempt=attempt, agent=args.agent or "", run_id=run)
    print(f"saved {args.result} for [{s.id}] in {path} ({attempt or 'no id'}). The next hunt on this page shows it.")
    if args.result == "worked":
        print(f"Now save it as a gadget or a finding: {TOOL} gadget {s.id} --from {args.dir} --program {args.program} --save")
    return 0


async def selftest(args) -> int:
    from agents.niche_xss import lab
    names = args.page or list(lab.EXPECT)
    unknown = [n for n in names if n not in lab.EXPECT]
    if unknown:
        return fail(f"no lab page {', '.join(unknown)}", 2)
    gate, bad = asyncio.Semaphore(4), 0

    async def check(base, name):
        async with gate:
            _, card, status = lab.EXPECT[name]
            try:
                rec = await capture.live(base + name, settle=0.2)
                async with Replayer(rec, pages=4, settle=0.15) as rp:   # lab pages have no slow timers to wait for
                    signals = await Hunt(rec, rp, say=lambda _s: None).run()
            except (RuntimeError, capture.CaptureError) as exc:
                return name, False, card, status, [Signal("lead", "", f"not tested: {exc}", "")]
            strong = [s for s in signals if s.status in (*report.STRONG, "told")]
            ok = any(s.niche == card and s.status == status for s in signals) if card else not strong
            return name, ok, card, status, signals
    with lab.serve() as (base, _server):
        for name, ok, card, status, signals in await asyncio.gather(*(check(base, n) for n in names)):
            bad += not ok
            want = f"{card} {status}" if card else "nothing above a near miss"
            print(f"  {'OK ' if ok else 'BAD'} {name:<18} {want}" + ("" if ok else f" - got {[(s.niche, s.status) for s in signals]}"))
    print(f"SELFTEST {'PASS' if not bad else 'FAIL'}: {len(names) - bad} of {len(names)} lab pages")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("hunt", help="record a page and test an offline copy of it")
    s.add_argument("--url", help="the page; with --har or --flows, which page in the capture")
    s.add_argument("--program", help="program whose saved scope and pace apply to the page load")
    s.add_argument("--lane", default="web")
    s.add_argument("--har", help="use this HAR and send nothing (Caido, DevTools and Playwright all export one)")
    s.add_argument("--flows", help="use this mitmproxy flow file and send nothing")
    s.add_argument("--cdp", help="record from your logged-in browser over CDP, in a new tab. That browser fetches the site's icon by itself, without --header")
    s.add_argument("--proxy", help="proxy for the page load; not with --cdp")
    s.add_argument("--header", action="append", help="'Name: value' the program wants on our requests; repeat for more")
    s.add_argument("--agent-suffix", default="", help="tag the program wants at the end of the User-Agent")
    s.add_argument("--already-identified", action="store_true", help="your proxy or browser lane already adds the program's tag")
    s.add_argument("--no-csp", action="store_true", help="act as if the page had no CSP: what its code does where the policy is missing, or once you have a bypass")
    s.add_argument("--sink", action="append", metavar="FUNCTION", help="a function of the page you think is dangerous, like Renderer.render: say what reaches it. Repeat for more")
    s.add_argument("--out", help="folder for signals.json and report.md")
    s.add_argument("--pages", type=int, default=6, help="replays at once (default 6)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=lambda a: asyncio.run(hunt(a)))
    s = sub.add_parser("try", help="run your own payload through a signal, offline")
    s.add_argument("id")
    s.add_argument("--from", dest="dir", required=True)
    s.add_argument("--payload", required=True, help="alert(), prompt(), confirm() or print() is how it knows the payload ran")
    s.add_argument("--name", default="", help="for a signal that pollutes the prototype: the option to set")
    s.add_argument("--no-csp", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=lambda a: asyncio.run(attempt(a)))
    s = sub.add_parser("page", help="print a ready page to host for a message, window.name or referrer finding")
    s.add_argument("id")
    s.add_argument("--from", dest="dir", required=True, help="folder a hunt printed")
    s.add_argument("--payload", help="put this in it instead of the payload that ran")
    s.set_defaults(func=lambda a: asyncio.run(page(a)))
    s = sub.add_parser("explain", help="why a signal or niche matters, what to try, when to drop it")
    s.add_argument("id")
    s.add_argument("--from", dest="dir")
    s.set_defaults(func=explain)
    s = sub.add_parser("ideas", help="every niche, one line each")
    s.set_defaults(func=ideas)
    s = sub.add_parser("gadget", help="print (or --save) the MapStore entry for a signal")
    s.add_argument("id")
    s.add_argument("--from", dest="dir", required=True)
    s.add_argument("--program", required=True)
    s.add_argument("--lane", default="web")
    s.add_argument("--save", action="store_true")
    s.set_defaults(func=gadget)
    s = sub.add_parser("verdict", help="record what happened when you tried a signal live; the next hunt shows it")
    s.add_argument("id")
    s.add_argument("result", choices=("worked", "failed", "blocked", "inconclusive"))
    s.add_argument("--from", dest="dir", required=True)
    s.add_argument("--program", help="not needed for a page on this machine")
    s.add_argument("--why", required=True, help="one line: what you saw")
    s.add_argument("--payload", help="what you sent, if not the one in the report")
    s.add_argument("--run-id")
    s.add_argument("--agent")
    s.add_argument("--model")
    s.add_argument("--lane", default="web")
    s.set_defaults(func=verdict)
    s = sub.add_parser("selftest", help="run the lab and check the answer key")
    s.add_argument("page", nargs="*")
    s.set_defaults(func=lambda a: asyncio.run(selftest(a)))
    args = ap.parse_args()
    if getattr(args, "program", None):
        from agents.storage_resolver import canonical_program
        args.program = canonical_program(args.program)      # two names for one program, one place for what we know
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
