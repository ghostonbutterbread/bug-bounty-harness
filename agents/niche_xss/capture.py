"""Get a page into a Recording: from one live load, a HAR, or a mitmproxy flow file."""
from __future__ import annotations

import asyncio
import base64
import binascii
import codecs
import gzip
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import cached_property
from pathlib import Path
from urllib.parse import urljoin, urlsplit

# Kept out of recordings: the replay never talks to a server, so it never needs them. The cookies a
# script can read are kept, because a page may draw nothing without them.
SECRET_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization", "x-csrf-token",
                  "x-xsrf-token", "x-api-key", "api-key"}


class CaptureError(Exception):
    """The page could not be recorded or read, so there is nothing to test."""


# What browsers mean by these names, which is a superset of what Python means.
CHARSETS = {"shift_jis": "cp932", "shift-jis": "cp932", "x-sjis": "cp932", "sjis": "cp932", "windows-31j": "cp932", "iso-8859-1": "cp1252", "latin1": "cp1252",
            "us-ascii": "cp1252", "ascii": "cp1252", "gb2312": "gb18030", "gbk": "gb18030", "euc-kr": "cp949", "ks_c_5601-1987": "cp949", "iso-8859-9": "cp1254"}
# Text some servers put in front of JSON so another site can't load it as a script.
GUARD = re.compile(r"\s*(?:\)\]\}'?,?|while\s*\(\s*(?:1|true)\s*\)\s*;?|for\s*\(;;\)\s*;?|throw [^;\n]{1,40};|&&&\w*&&&|/\*[^*]{0,40}\*/)?\s*(?=[\[{])")


@dataclass
class Entry:
    method: str
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    post: str = ""
    fallback: str = "cp1252"        # the page's own charset, for a script that names none

    @property
    def mime(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def is_text(self) -> bool:
        return bool(re.search(r"^text/|javascript|json|xml|ecmascript", self.mime)) or not self.mime and b"\0" not in self.body[:2000]

    @cached_property
    def charset(self) -> str:
        """The encoding a browser would read this with, as a Python codec name.

        Chrome and most HAR exporters hand text over as UTF-8 already, whatever the header says, so that is tried first.
        """
        if self.body.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            return "utf-16"
        try:
            self.body.decode("utf-8")
            return "utf-8"
        except UnicodeDecodeError:
            pass
        named = re.search(r"charset=[\"']?([\w.:-]+)", self.headers.get("content-type", ""), re.I)
        if not named and is_html(self):
            named = re.search(r"<meta[^>]+charset=[\"']?([\w.:-]+)", self.body[:2048].decode("latin-1"), re.I)
        name = named.group(1).lower() if named else self.fallback
        try:
            return codecs.lookup(CHARSETS.get(name, name)).name
        except LookupError:
            return "utf-8"

    @cached_property
    def text(self) -> str:
        return self.body.decode(self.charset, "replace")

    @cached_property
    def guard(self) -> str:
        """The anti-hijacking text in front of JSON, which the page's code expects to cut off."""
        found = GUARD.match(self.text.removeprefix("\ufeff"))
        return found.group(0) if found else ""

    def json(self):
        """Parsed body, or None when this isn't JSON."""
        raw = self.text.removeprefix("\ufeff")[len(self.guard):].strip()
        if raw[:1] not in ("{", "["):
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None


@dataclass
class Recording:
    url: str
    entries: list[Entry]
    storage: dict[str, dict[str, str]] = field(default_factory=lambda: {"local": {}, "session": {}})
    taken: float = 0.0
    live_nodes: int | None = None
    missing_bodies: int = 0
    gaps: list[str] = field(default_factory=list)    # what we could not record, in words

    @property
    def document(self) -> Entry:
        wanted = self.url.split("#")[0]
        pages = [e for e in self.entries if e.method == "GET" and e.status < 400 and is_html(e)]
        for match in (lambda e: e.url.split("#")[0] == wanted,
                      lambda e: e.url.split("?")[0].split("#")[0] == wanted.split("?")[0]):
            hit = next((e for e in reversed(pages) if match(e)), None)
            if hit:
                return hit
        raise CaptureError(f"the capture has no HTML page for {wanted} (it has {len(pages)} other pages: "
                           + ", ".join(sorted({p.url.split('?')[0] for p in pages})[:5]) + ")")

    def scripts(self) -> dict[str, str]:
        """Every script body we hold, keyed by URL. Inline scripts are in the document itself."""
        return {e.url: e.text for e in self.entries
                if "javascript" in e.mime or urlsplit(e.url).path.endswith((".js", ".mjs"))}


PUSHED = ("WS", "SSE")      # stand-in methods for what a WebSocket or an event stream sent the page
FRAME = re.compile(r"\A([^\[{]{0,40}?)([\[{].*[\]}])([^\]}]{0,8})\Z", re.S)


def pushed(kind: str, url: str, messages: list[tuple[str, str]]) -> Entry:
    """All the text one socket or stream sent, as one JSON entry: [{event, pre, data, post}].

    ``pre`` and ``post`` are the wrapping some libraries put around the JSON (42[...] in socket.io).
    """
    out = []
    for event, text in messages:
        found = FRAME.match(text)
        try:
            pre, data, post = (found.group(1), json.loads(found.group(2)), found.group(3)) if found else ("", text, "")
        except ValueError:
            pre, data, post = "", text, ""
        out.append({"event": event, "pre": pre, "data": data, "post": post})
    return Entry(kind, url, 101, {"content-type": "application/json"}, json.dumps(out).encode())


MOST_LOADS = 8

# A bot check answers 200 with a real page, so a hunt on it would look like a clean result.
CHALLENGES = (("Fastly", r"/_fs-ch-[\w-]+/|<title>Client Challenge</title>"), ("Cloudflare", r"<title>Just a moment\.\.\.|/cdn-cgi/challenge-platform/[^\"']*/orchestrate/"),
              ("DataDome", r"geo\.captcha-delivery\.com|ct\.captcha-delivery\.com"), ("PerimeterX", r"px-captcha|_pxAppId[^<]{0,400}captcha"),
              ("Akamai", r"sec-if-cpt-container|/_sec/cp_challenge/"), ("Imperva", r"_Incapsula_Resource[^<]{0,200}(?:incident|SWCGHOEL)"),
              ("AWS WAF", r"awswaf\.com[^<]{0,200}challenge\.js[^<]{0,2000}(?:AwsWafIntegration\.(?:checkForceRefresh|getToken))"))


def challenge(document: "Entry") -> str | None:
    """Whose bot check this page is, if it is one instead of the app."""
    if "cf-mitigated" in document.headers:
        return "Cloudflare"
    head = document.text[:200_000]
    return next((name for name, sign in CHALLENGES if re.search(sign, head, re.I)), None)


def usable(rec: "Recording") -> "Recording":
    """The recording, or a clear refusal when it holds no app to test."""
    if not rec.document.body.strip():
        raise CaptureError(f"the capture has {rec.url} without its body, so there is nothing to test. Export it again with response bodies "
                           "(in a browser, turn the cache off first)")
    for e in rec.entries:
        e.fallback = rec.document.charset
    who = challenge(rec.document)
    if who:
        raise CaptureError(f"{rec.url} answered with {who}'s bot check, not the app, so there is nothing to test. Record it from a "
                           "browser that gets through (--cdp), or pass a --har saved from one")
    return rec


def is_html(e: Entry) -> bool:
    return e.mime in ("text/html", "application/xhtml+xml") or (not e.mime and e.body.lstrip()[:1] == b"<")


def _clean(headers) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in headers:
        name = str(name).lower()
        if name in SECRET_HEADERS or name.startswith(":"):
            continue
        # Two CSP headers are two policies, and both apply.
        out[name] = f"{out[name]}, {value}" if name in out else str(value)
    return out


def stream(text: str) -> list[tuple[str, str]]:
    """(event name, data) for each message in a text/event-stream body."""
    out = []
    for block in re.split(r"\r?\n\r?\n", text):
        rows = [line.partition(":") for line in block.splitlines()]
        data = [value.removeprefix(" ") for name, _, value in rows if name == "data"]
        if data:
            out.append((next((v.strip() for n, _, v in rows if n == "event"), "message"), "\n".join(data)))
    return out


def same_page(a: str, b: str) -> bool:
    a, b = urlsplit(a), urlsplit(b)
    return (a.hostname, a.path.rstrip("/")) == (b.hostname, b.path.rstrip("/"))


def moved(asked: str, got: str) -> str:
    return f"asked for {asked}, but the page that loaded is {got}. If that is a login page or another view, this says nothing about the one you asked for"


def follow(entries: list[Entry], hops: dict[str, tuple[Entry, str]]) -> int:
    """Give each redirected address the answer it led to, because a replay can't follow a redirect. Returns how many led nowhere."""
    lost, final = 0, {e.url.split("#")[0]: e for e in entries}
    for start, (hop, target) in hops.items():
        seen = {start}
        while target in hops and target not in seen:
            seen.add(target)
            target = hops[target][1]
        answer = final.get(target)
        if answer:
            entries.append(replace(answer, method=hop.method, url=hop.url, post=hop.post))
        lost += answer is None
    return lost


def from_har(path: Path, url: str | None) -> Recording:
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rt", encoding="utf-8-sig", errors="replace") as fh:
            log = json.load(fh)["log"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CaptureError(f"{path} is not a readable HAR: {type(exc).__name__}: {exc}") from exc
    entries, lost, hops = [], 0, {}
    cookies: dict[str, dict[str, bool | None]] = {}      # page -> cookie=value -> can scripts read it?
    for item in log.get("entries", []):
        heard = [("message", m.get("data") or "") for m in item.get("_webSocketMessages") or [] if m.get("type") == "receive" and m.get("opcode", 1) == 1]
        if heard:
            entries.append(pushed("WS", (item.get("request") or {}).get("url", ""), heard))
            continue
        request, response = item.get("request") or {}, item.get("response") or {}
        content = response.get("content") or {}
        body = content.get("text") or ""
        try:
            data = base64.b64decode(body) if content.get("encoding") == "base64" else body.encode("utf-8", "replace")
        except (binascii.Error, ValueError):
            data = b""
        if not response.get("status"):
            continue
        beside = content.get("_file")       # Playwright can keep bodies in files next to the HAR
        if beside and not data:
            try:
                data = (path.parent / Path(beside).name).read_bytes()
            except OSError:
                pass                        # counted as missing just below
        status, method = int(response["status"]), request.get("method", "GET")
        if not data and content.get("size") != 0 and "text" not in content and status not in (204, 205) and not 300 <= status < 304 and method not in ("HEAD", "OPTIONS"):
            lost += 1
        elif not data and (content.get("size") or 0) > 0:
            lost += 1
        headers = _clean((h.get("name"), h.get("value")) for h in response.get("headers") or [])
        if "content-type" not in headers and content.get("mimeType") and not log.get("_niche"):
            headers["content-type"] = content["mimeType"]
        entry = Entry(method, request.get("url", ""), status, headers, data, (request.get("postData") or {}).get("text") or "")
        to = response.get("redirectURL") or headers.get("location")
        if 300 <= status < 400 and status != 304 and to:
            hops[entry.url.split("#")[0]] = (entry, urljoin(entry.url, to).split("#")[0])
            continue
        cookies.setdefault(entry.url.split("#")[0], {}).update(
            {f"{c.get('name')}={c.get('value')}": None if c.get("httpOnly") is None else not c["httpOnly"] for c in request.get("cookies") or [] if c.get("name")})
        entries.append(pushed("SSE", entry.url, stream(entry.text)) if entry.mime == "text/event-stream" else entry)
    lost += follow(entries, hops)
    if not entries:
        raise CaptureError(f"{path} holds no answered requests")
    ours = log.get("_niche") or {}
    page = url or ours.get("url") or next((e.url for e in entries if e.status < 400 and is_html(e)), None)
    if not page:
        raise CaptureError(f"{path} holds no HTML page; name one with --url")
    gaps, asked, seen = [], page, set()
    while page.split("#")[0] in hops and page not in seen:
        seen.add(page)
        page = hops[page.split("#")[0]][1]
    if not same_page(asked, page):
        gaps.append(moved(asked, page))
    taken = ours.get("taken") or 0.0
    if not taken:
        try:
            taken = datetime.fromisoformat(str(log["entries"][0]["startedDateTime"]).replace("Z", "+00:00")).timestamp()
        except (KeyError, ValueError):
            taken = time.time()
    storage = ours.get("storage") or {"local": {}, "session": {}}
    if not ours:
        sent = cookies.get(page.split("#")[0], {})
        storage["cookie"] = "; ".join(c for c, readable in sent.items() if readable)
        if None in sent.values() and any(b"document.cookie" in e.body for e in entries):
            gaps.append("the page reads document.cookie, and this capture doesn't say which cookies scripts can see, so they were left out")
    return usable(Recording(page, entries, storage, taken, ours.get("nodes"), ours.get("missing", lost), [*ours.get("gaps", []), *gaps]))


def from_flows(path: Path, url: str | None) -> Recording:
    """Read a mitmproxy flow file through mitmdump's own HAR export."""
    tool = shutil.which("mitmdump")
    if not tool:
        raise CaptureError("mitmdump is not installed, so a .mitm file can't be read; export it as HAR instead")
    with tempfile.TemporaryDirectory(prefix="niche-xss-") as tmp:
        har = Path(tmp) / "flows.har"
        done = subprocess.run([tool, "-q", "-n", "-r", str(path), "--set", f"hardump={har}"],
                              capture_output=True, text=True)
        if done.returncode or not har.exists():
            raise CaptureError(f"mitmdump could not export {path}: {(done.stderr or done.stdout).strip()[:300]}")
        return from_har(har, url)


def save(rec: Recording, path: Path) -> None:
    """Write our HAR. It can hold account data, so only this user can read it."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    log = {"version": "1.2", "creator": {"name": "niche_xss", "version": "1"},
           "_niche": {"url": rec.url, "taken": rec.taken, "storage": rec.storage, "nodes": rec.live_nodes, "missing": rec.missing_bodies, "gaps": rec.gaps},
           "entries": [{"request": {"method": e.method, "url": e.url, "postData": {"text": e.post}},
                        "response": {"status": e.status,
                                     "headers": [{"name": k, "value": v} for k, v in e.headers.items()],
                                     "content": {"size": len(e.body), "mimeType": e.mime, "encoding": "base64",
                                                 "text": base64.b64encode(e.body).decode()}}} for e in rec.entries]}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"log": log}, fh)


# Popups, service workers and shared workers are not part of the tab, so some of what they send can't carry a label.
# When the program wants one, the page goes without them.
UNLABELLED = """window.open = () => null; try { delete window.SharedWorker } catch (e) {}
if (navigator.serviceWorker) ServiceWorkerContainer.prototype.register = () => Promise.reject(new DOMException('blocked while recording', 'SecurityError'));"""


async def gate(page, watch, session, *, own: bool, headers: dict[str, str], suffix: str, in_scope, enough: asyncio.Event, gaps: list[str]) -> Counter:
    """Sit in front of every request this page sends, one hop at a time. Returns the live count of loads per frame.

    Raw CDP rather than Playwright's routing: that keeps our label on redirects to other hosts, and it answers
    CORS checks itself, so a request the browser would have held back really goes out.
    """
    label, tasks, loads = {k.lower(): (k, v) for k, v in headers.items()}, set(), Counter()
    main = (await watch.send("Page.getFrameTree"))["frameTree"]["frame"]["id"]
    agent = await page.evaluate("navigator.userAgent")
    tagged = agent if not suffix or suffix in agent else f"{agent} {suffix}"
    marks = bool(label or suffix)

    async def checked(send, event, asked: dict[str, str], rest: list[str]):
        """While a socket is being labelled, the browser puts the label on the page's calls too, and asks other sites whether that
        is allowed. They must not hear of it, and the call must not fail for it."""
        request, reply = event["request"], {"requestId": event["requestId"]}

        def allow(names):
            return {"name": "Access-Control-Allow-Headers", "value": ", ".join(names)}
        if "responseStatusCode" in event:       # their answer to the page's own question: add that our label is fine
            names = [h["value"] for h in event.get("responseHeaders") or [] if h["name"].lower() == "access-control-allow-headers"]
            others = [h for h in event.get("responseHeaders") or [] if h["name"].lower() != "access-control-allow-headers"]
            await send("Fetch.continueResponse", {**reply, "responseCode": event["responseStatusCode"], "responseHeaders": [*others, allow([*names, *label])]})
        elif "responseErrorReason" in event:
            await send("Fetch.continueRequest", reply)
        elif not rest and asked["access-control-request-method"] in ("GET", "HEAD", "POST"):       # only our label made it ask
            await send("Fetch.fulfillRequest", {**reply, "responseCode": 204, "responseHeaders": [
                {"name": "Access-Control-Allow-Origin", "value": asked.get("origin", "*")}, {"name": "Access-Control-Allow-Credentials", "value": "true"}, allow(label)]})
        else:
            sent = {k: v for k, v in request["headers"].items() if k.lower() != "access-control-request-headers"} | ({"Access-Control-Request-Headers": ",".join(rest)} if rest else {})
            request["headers"] = sent
            await label_and_send(send, event, {**reply, "interceptResponse": True})

    async def label_and_send(send, event, reply):
        request = event["request"]
        if marks:
            sent = {k: v for k, v in request["headers"].items() if k.lower() not in label and not (suffix and k.lower() == "user-agent")}
            ours = in_scope(request["url"])
            sent |= dict(label.values()) if ours else {}
            sent |= {"User-Agent": tagged if ours else agent} if suffix else {}
            reply["headers"] = [{"name": k, "value": v} for k, v in sent.items()]
        await send("Fetch.continueRequest", reply)

    async def pass_on(send, event):
        request, reply = event["request"], {"requestId": event["requestId"]}
        try:
            asked = {k.lower(): v for k, v in request["headers"].items()} if request["method"] == "OPTIONS" else {}
            names = [n.strip() for n in asked.get("access-control-request-headers", "").split(",") if n.strip()]
            if "access-control-request-method" in asked and ("responseStatusCode" in event or "responseErrorReason" in event or any(n.lower() in label for n in names)):
                return await checked(send, event, asked, [n for n in names if n.lower() not in label])
            if event["resourceType"] == "Document" and not event.get("redirectedRequestId"):
                loads[event["frameId"]] += 1
                if loads[event["frameId"]] > MOST_LOADS:        # it reloads itself forever; don't let that hammer the site
                    if event["frameId"] == main:
                        enough.set()
                    await send("Fetch.fulfillRequest", {**reply, "responseCode": 204})     # "nothing new": the browser stays on the page it has
                    return
            await label_and_send(send, event, reply)
        except Exception as exc:
            if re.search(r"closed|Invalid InterceptionId|detached|not found", str(exc), re.I):
                return      # the request ended before we answered
            gaps.append(f"{request['url'].split('?')[0]} was not sent, because it could not be checked first: {type(exc).__name__}: {str(exc)[:120]}")
            await send("Fetch.failRequest", {"requestId": event["requestId"], "errorReason": "Failed"})

    def start(work):
        task = asyncio.ensure_future(work)
        tasks.add(task)
        task.add_done_callback(lambda t: (tasks.discard(t), t.cancelled() or t.exception()))
    session.on("Fetch.requestPaused", lambda event: start(pass_on(session.send, event)))
    await session.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})
    if not marks:
        return loads
    await page.add_init_script(UNLABELLED)
    # Fetch doesn't show WebSocket handshakes; only this setting reaches them. The agent tag can stay on. The header
    # can't: it would turn the page's simple calls to other sites into checked ones, and those would fail.
    usual = {"User-Agent": tagged} if suffix else {}
    await watch.send("Network.setExtraHTTPHeaders", {"headers": usual})
    number = iter(range(1, 10 ** 9))

    async def child(target: str, method: str, params: dict):
        await watch.send("Target.sendMessageToTarget", {"sessionId": target, "message": json.dumps({"id": next(number), "method": method, "params": params})})

    async def attached(event):
        target, kind = event["sessionId"], event["targetInfo"]["type"]
        if kind == "iframe" and not own:        # another site's frame has a process of its own, which this session doesn't see into
            await child(target, "Fetch.enable", {"patterns": [{"urlPattern": "*"}]})
        if label:
            await child(target, "Network.enable", {})
            if kind == "worker":        # its sockets can't be labelled. This is usually in time; said() reports it when it isn't
                await child(target, "Runtime.evaluate", {"expression": "delete self.WebSocket"})
        await child(target, "Runtime.runIfWaitingForDebugger", {})

    def said(event):
        message = json.loads(event["message"])
        if message.get("method") == "Fetch.requestPaused":
            start(pass_on(lambda method, params, target=event["sessionId"]: child(target, method, params), message["params"]))
        elif message.get("method") == "Network.webSocketCreated" and in_scope(re.sub(r"^ws", "http", message["params"]["url"])):
            gaps.append(f"a worker or frame opened {message['params']['url'].split('?')[0]}, probably without --header, because it can't be put on there. "
                        "For a program that wants it on every request, record through a proxy that adds it")
    watch.on("Target.attachedToTarget", lambda event: start(attached(event)))
    watch.on("Target.receivedMessageFromTarget", said)
    await watch.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": False})
    one, shaken = asyncio.Lock(), asyncio.Event()
    watch.on("Network.webSocketWillSendHandshakeRequest", lambda _event: shaken.set())

    async def socket(route):        # one at a time, so the setting is right for each
        async with one:
            wanted = {**dict(label.values()), **usual} if in_scope(re.sub(r"^ws", "http", route.url)) else {}
            await watch.send("Network.setExtraHTTPHeaders", {"headers": wanted})
            shaken.clear()
            route.connect_to_server()
            try:
                await asyncio.wait_for(shaken.wait(), 3)
            except asyncio.TimeoutError:
                pass        # it was refused before it was sent, so nothing went out
            await watch.send("Network.setExtraHTTPHeaders", {"headers": usual})
    await page.route_web_socket("**/*", socket)
    return loads


async def live(url: str, *, limiter=None, in_scope=lambda u: True, cdp: str | None = None,
               proxy: str | None = None, settle: float = 4.0, headers: dict[str, str] | None = None,
               agent_suffix: str = "") -> Recording:
    """Load the page once, the way a visitor would. Nothing we test with is in it.

    ``headers`` and ``agent_suffix`` identify us to the program; they go to in-scope hosts only.
    """
    from playwright.async_api import Error, async_playwright

    entries: list[Entry] = []
    lost, gaps = 0, []
    async with async_playwright() as p:
        if cdp:
            browser = await p.chromium.connect_over_cdp(cdp)
            ctx = browser.contexts[0] if browser.contexts else await browser.new_context()
        else:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox"],
                                              proxy={"server": proxy} if proxy else None)
            ctx = await browser.new_context(ignore_https_errors=bool(proxy), service_workers="block")
        page = await ctx.new_page()
        popups: list = []

        def popped(other):
            popups.append(asyncio.ensure_future(other.close()))
            popups[-1].add_done_callback(lambda f: f.cancelled() or f.exception())
        page.on("popup", popped)
        try:
            watch = await ctx.new_cdp_session(page)
            await watch.send("Network.enable")
            await watch.send("Network.setBypassServiceWorker", {"bypass": True})
            await watch.send("Network.setCacheDisabled", {"cacheDisabled": True})      # a cached answer has no body to record
            # What the server pushes: chat, presence, notifications. Only read, never sent.
            lines: dict[str, tuple[str, str]] = {}
            heard: dict[tuple[str, str], list[tuple[str, str]]] = {}
            watch.on("Network.webSocketCreated", lambda e: lines.update({e["requestId"]: ("WS", e["url"])}))
            watch.on("Network.requestWillBeSent", lambda e: lines.update({e["requestId"]: ("SSE", e["request"]["url"])}) if e.get("type") == "EventSource" else None)
            watch.on("Network.webSocketFrameReceived", lambda e: heard.setdefault(lines[e["requestId"]], []).append(("message", e["response"]["payloadData"]))
                     if e["requestId"] in lines and e["response"]["opcode"] == 1 else None)
            watch.on("Network.eventSourceMessageReceived", lambda e: heard.setdefault(lines[e["requestId"]], []).append((e.get("eventName") or "message", e["data"]))
                     if e["requestId"] in lines else None)
            enough = asyncio.Event()
            # In our own browser the gate covers popups and workers too. In yours it stays on the one tab we opened.
            loads = await gate(page, watch, watch if cdp else await browser.new_browser_cdp_session(), own=not cdp,
                               headers=headers or {}, suffix=agent_suffix, in_scope=in_scope, enough=enough, gaps=gaps)
            done = []
            page.on("requestfinished", lambda request: done.append(request))
            if limiter:
                limiter.wait_for_host(urlsplit(url).hostname or "")
            first = []
            page.on("response", lambda r: first.append(r) if r.request.is_navigation_request() and not 300 <= r.status < 400 and r.request.frame == page.main_frame else None)
            going = asyncio.ensure_future(page.goto(url, wait_until="domcontentloaded", timeout=25000))
            going.add_done_callback(lambda f: f.cancelled() or f.exception())     # read it, so nobody warns about it later
            stop = asyncio.ensure_future(enough.wait())
            await asyncio.wait({going, stop}, return_when=asyncio.FIRST_COMPLETED)
            stop.cancel()
            try:
                response = await going if going.done() else first[0]
            except Error as exc:
                if not first:
                    raise CaptureError(f"{url} did not load: {str(exc).splitlines()[0]}") from exc
                response = first[0]     # it answered but never settles, like a page that keeps reloading itself
            if response is None or response.status >= 400 or "cf-mitigated" in response.headers:
                raise CaptureError(f"{url} answered {response.status if response else 'nothing'}, a block or error page, "
                                   "not the app. Record it from a browser that gets through (--cdp) or pass a --har")
            if not in_scope(page.url):
                raise CaptureError(f"{url} sent the browser to {page.url}, which is out of scope")
            try:
                await page.wait_for_load_state("networkidle", timeout=1000 if enough.is_set() else 15000)
            except Error:
                pass  # pages that poll never go idle; the settle below is enough
            await page.wait_for_timeout(settle * 1000)
            final = page.url
            if not in_scope(final):
                raise CaptureError(f"{url} moved the browser to {final} after loading, which is out of scope")
            if not same_page(url, final):
                gaps.append(moved(url, final))
            look = """() => { const all = (s) => { try { return Object.fromEntries(
                Object.keys(s()).map((k) => [k, s().getItem(k)])) } catch (e) { return {} } };
                let cookie = ''; try { cookie = document.cookie } catch (e) {}
                return { local: all(() => localStorage), session: all(() => sessionStorage), cookie,
                         nodes: document.querySelectorAll('*').length } }"""
            for tries in range(5):
                try:
                    state = await asyncio.wait_for(page.evaluate(look), 5)
                    break
                except (Error, asyncio.TimeoutError) as exc:
                    if tries == 4:
                        state = {"local": {}, "session": {}, "cookie": "", "nodes": None}
                        gaps.append(f"the page keeps replacing itself, so its saved browser storage was not read ({(str(exc) or 'no answer').splitlines()[0][:80]})")
                        break
                    await page.wait_for_timeout(150)
            if enough.is_set():
                gaps.append(f"the page kept reloading itself, so loading was stopped after {MOST_LOADS} times")
            elif max(loads.values(), default=0) > MOST_LOADS:
                gaps.append(f"a frame in the page kept reloading itself, so it was stopped after {MOST_LOADS} times")
            kept: dict[tuple, list] = {}
            for request in done:        # the first and the last answer to the same call are enough
                kept.setdefault((request.method, request.url, request.post_data_buffer), []).append(request)
            for request in [r for same in kept.values() for r in (same[:1] + same[1:][-1:])]:
                try:
                    answer = await request.response()
                    if answer is None or 300 <= answer.status < 400:
                        continue
                    got = _clean((h["name"], h["value"]) for h in await answer.headers_array())
                    entry = Entry(request.method, request.url, answer.status, got, await answer.body(), (request.post_data_buffer or b"").decode("utf-8", "replace"))
                except Error:
                    lost += 1
                    continue
                entries.append(entry)
                hop = request.redirected_from
                while hop:          # a replay can't follow a redirect, so the first address gets the answer it led to
                    entries.append(replace(entry, method=hop.method, url=hop.url, post=(hop.post_data_buffer or b"").decode("utf-8", "replace")))
                    hop = hop.redirected_from
            entries += [pushed(kind, where, messages) for (kind, where), messages in heard.items()]
        finally:
            await asyncio.gather(*popups, return_exceptions=True)
            await page.close()
            if not cdp:
                await browser.close()
    return usable(Recording(final, entries, {k: state[k] for k in ("local", "session", "cookie")}, time.time(), state["nodes"], lost, gaps))
