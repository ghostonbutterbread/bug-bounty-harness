"""Run a Recording in Chromium with the network off, changed however a Plan says."""
from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from .capture import PUSHED, Entry, Recording

MARK = re.compile(r"zq[a-z]\d+x")
ATTACKER = "zq-attacker.invalid"
RECORDER = (Path(__file__).with_name("recorder.js")).read_text()
# Hop-by-hop and length headers describe the original bytes, not the ones we serve.
DROP_HEADERS = {"content-encoding", "content-length", "transfer-encoding", "connection", "strict-transport-security",
                "content-security-policy-report-only", "report-to", "nel", "alt-svc"}


@dataclass
class Plan:
    """One replay: where the marks go."""
    url: str | None = None
    traps: list[str] = field(default_factory=list)
    pollute: list[tuple[str, str]] = field(default_factory=list)
    local: dict[str, str] = field(default_factory=dict)
    session: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)
    window_name: str | None = None
    referrer: str | None = None
    markup: str = ""                    # attacker HTML at the top of <body>
    fields: dict[tuple[str, str], str] = field(default_factory=dict)   # (response key, json path) -> text to add
    unseen: bool = False                # plant them so for...in loops don't notice, which no real writer can do
    poison: dict[str, tuple[str, str]] = field(default_factory=dict)   # response key -> a name and value put under __proto__ at every level
    form_names: list[tuple[str, str]] = field(default_factory=list)    # hidden fields added to every form
    replace: bool = False               # fields replace the value rather than extend it
    typed: str = ""                     # put in every text box before the buttons are pressed
    attacker_json: str = ""             # let our own server answer a hijacked call like the real one at this path would
    paste: str | None = None
    filename: str | None = None
    messages: dict | None = None        # grow message shapes
    send: dict | None = None            # one exact message
    watch: str = ""                     # also report sinks that carry this text
    click: bool = False
    hold: bool = True                   # stay on the page when it tries to navigate
    csp: bool = True


@dataclass
class Result:
    events: list[dict] = field(default_factory=list)
    final: dict = field(default_factory=dict)
    requests: list[dict] = field(default_factory=list)
    unanswered: list[str] = field(default_factory=list)
    answered: int = 0
    failed: str | None = None

    def of(self, kind: str) -> list[dict]:
        return [e for e in self.events if e.get("t") == kind]


# One address, many calls: GraphQL and JSON-RPC name the real endpoint in the body or the query.
OPERATION = re.compile(r'''"operationName"\s*:\s*"(\w+)"|"query"\s*:\s*"(?:\\n|\s)*(?:query|mutation|subscription)\s+(\w+)|"sha256Hash"\s*:\s*"(\w{12})'''
                       r'''|"jsonrpc"[^{}]{0,80}"method"\s*:\s*"([\w./-]+)"|\b(?:operationName|fb_api_req_friendly_name|doc_id)=(\w+)''')


def response_key(e: Entry) -> str:
    """The same endpoint whatever its query, so a cache-buster can't hide it."""
    bare, _, query = e.url.partition("?")
    names = dict.fromkeys(next(n for n in found if n) for found in OPERATION.findall(e.post[:50_000] + "&" + query))
    return f"{e.method} {bare}{'#' + '+'.join(names) if names else ''}"


def leaves(value, path: str = ""):
    """Every string in a JSON body as (path, value). List items share one path: items[].name."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaves(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list):
        for v in value:
            yield from leaves(v, path + "[]")
    elif isinstance(value, str):
        yield path, value


def marked(value, marks: dict[str, str], replace: bool, path: str = ""):
    if isinstance(value, dict):
        return {k: marked(v, marks, replace, f"{path}.{k}" if path else str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [marked(v, marks, replace, path + "[]") for v in value]
    if isinstance(value, str) and path in marks:
        return marks[path] if replace else value + " " + marks[path]
    return value


def poisoned(value, name: str, text: str):
    """The same JSON with a ``__proto__`` key at every level, which JSON.parse keeps as an ordinary key."""
    if isinstance(value, dict):
        return {**{k: poisoned(v, name, text) for k, v in value.items()}, "__proto__": {name: text}}
    return [poisoned(v, name, text) for v in value] if isinstance(value, list) else value


def with_field(value, path: str, text: str):
    """A made-up answer with one more field: ``items[].name`` goes into every item."""
    head, _, rest = path.partition(".")
    out = dict(value) if isinstance(value, dict) else {}
    name = head[:-2] if head.endswith("[]") else head
    if head.endswith("[]"):
        items = out.get(name) if isinstance(out.get(name), list) and out.get(name) else [{}]
        out[name] = [with_field(v, rest, text) if rest else text for v in items]
    else:
        out[name] = with_field(out.get(name), rest, text) if rest else text
    return out


JSON_TAG = re.compile(r'(<script\b[^>]*\btype=["\']?application/(?:ld\+)?json["\']?[^>]*>)(.*?)(</script>)', re.I | re.S)


def json_tags(html: str) -> list[tuple[str, object]]:
    """State the server printed into the page (__NEXT_DATA__ and friends)."""
    out = []
    for n, m in enumerate(JSON_TAG.finditer(html)):
        if "ld+json" in m.group(1).lower():
            continue
        try:
            out.append((f"page state #{n}", json.loads(m.group(2))))
        except ValueError:
            continue
    return out


class Replayer:
    def __init__(self, rec: Recording, *, pages: int = 6, settle: float = 0.45, longest: float = 9.0):
        self.rec, self.settle, self.longest = rec, settle, longest
        self.document = rec.document
        self.runs = 0
        # Calls the recording can't answer get a blank object back. Its shape is grown by Hunt.
        self.invented: dict[str, object] = {}
        self.site = ".".join((urlsplit(rec.url).hostname or "").split(".")[-2:])
        self._json_hosts = {urlsplit(e.url).hostname for e in rec.entries if "json" in e.mime}
        self._gate = asyncio.Semaphore(pages)
        self._exact: dict[tuple[str, str], list[Entry]] = {}
        self._loose: dict[str, list[Entry]] = {}
        for e in rec.entries:
            self._exact.setdefault((e.method, e.url.split("#")[0]), []).append(e)
            self._loose.setdefault(response_key(e), []).append(e)

    async def __aenter__(self):
        from playwright.async_api import async_playwright
        self._pw = await async_playwright().start()
        try:
            # Two locks on the same door: every request is answered from the recording, and
            # names don't resolve, so a request that slipped past the first still goes nowhere.
            self.browser = await self._pw.chromium.launch(headless=True, args=[
                "--no-sandbox", "--host-resolver-rules=MAP * ~NOTFOUND", "--disable-background-networking",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",       # WebRTC skips both locks; the page gets a stand-in too
                "--disable-features=IsolateOrigins,site-per-process", "--disable-site-isolation-trials"])
        except Exception:
            await self._pw.stop()
            raise
        return self

    async def __aexit__(self, *exc):
        await self.browser.close()
        await self._pw.stop()

    def find(self, method: str, url: str, post: str) -> Entry | None:
        bare = url.split("#")[0]
        same = self._exact.get((method, bare))
        key = response_key(Entry(method, bare, 0, {}, b"", post))
        if same:        # one address can serve many operations, so another one's answer is no answer
            same = [e for e in same if e.post == post] or [e for e in same if response_key(e) == key]
            if same:
                return same[-1]
        near = self._loose.get(key)
        if not near:
            return None
        asked = set(parse_qsl(urlsplit(bare).query))
        return max(near, key=lambda e: len(asked & set(parse_qsl(urlsplit(e.url).query))))

    def invent(self, method: str, url: str, post: str, plan: Plan) -> str | None:
        """A stand-in answer for a call nobody made while recording, on the site's own hosts only."""
        host = urlsplit(url).hostname or ""
        if not (host == self.site or host.endswith("." + self.site) or host in self._json_hosts):
            return None
        key = response_key(Entry(method, url.split("#")[0], 0, {}, b"", post))
        value = self.invented.get(key, {"zqblank": key + "|"})
        for (where, path), text in plan.fields.items():
            if where == key:
                value = with_field(value, path, text)
        return json.dumps(value)

    def lure(self, mark: str, prefix: str) -> str:
        """What an attacker's server would answer: the real answer's shape with HTML in every string."""
        html = f"<img src=x onerror=__nxexec('{mark}')>"
        like = next((e for e in self.rec.entries if e.json() is not None and urlsplit(e.url).path.startswith(prefix or "/")), None)
        if like is None:
            return html

        def fill(v):
            return {k: fill(x) for k, x in v.items()} if isinstance(v, dict) else [fill(x) for x in v] if isinstance(v, list) else html if isinstance(v, str) else v
        return json.dumps(fill(like.json()))

    def _body(self, e: Entry, plan: Plan, is_page: bool) -> bytes:
        key = response_key(e)
        marks = {path: text for (where, path), text in plan.fields.items() if where == key}
        if marks:
            data = e.json()
            if data is not None:
                return (e.guard + json.dumps(marked(data, marks, plan.replace))).encode()
        if key in plan.poison:
            data = e.json()
            if data is not None:
                return (e.guard + json.dumps(poisoned(data, *plan.poison[key]))).encode()
        if not is_page:
            return e.text.encode("utf-8", "replace") if e.charset != "utf-8" else e.body
        html = e.text
        states = {}
        for (where, path), text in plan.fields.items():
            if where.startswith("page state #"):
                states.setdefault(int(where.rsplit("#", 1)[1]), {})[path] = text
        dirty = {int(k.rsplit("#", 1)[1]): v for k, v in plan.poison.items() if k.startswith("page state #")}
        if states or dirty:
            count = iter(range(10 ** 9))

            def swap(m):
                n = next(count)
                if n not in states and n not in dirty:
                    return m.group(0)
                data = marked(json.loads(m.group(2)), states.get(n, {}), plan.replace)
                if n in dirty:
                    data = poisoned(data, *dirty[n])
                # < is escaped the way a careful server does it: this tests the page, not the server.
                return m.group(1) + json.dumps(data).replace("<", "\\u003c") + m.group(3)
            html = JSON_TAG.sub(swap, html)
        if plan.markup:
            html, n = re.subn(r"(<body\b[^>]*>)", lambda m: m.group(1) + plan.markup, html, count=1, flags=re.I)
            if not n:
                html = plan.markup + html
        return html.encode("utf-8", "replace")

    async def run(self, plan: Plan) -> Result:
        async with self._gate:
            self.runs += 1
            out = Result()
            try:
                await asyncio.wait_for(self._run(plan, out), self.longest + 25)
            except asyncio.TimeoutError:
                out.failed = "the page hung"
            except Exception as exc:  # one broken replay must not end the hunt; it is counted
                out.failed = f"{type(exc).__name__}: {str(exc).splitlines()[0][:160]}"
            return out

    async def _run(self, plan: Plan, out: Result) -> None:
        ctx = await self.browser.new_context(service_workers="block", bypass_csp=False)
        try:
            url = plan.url or self.rec.url
            config = {"traps": plan.traps, "pollute": plan.pollute, "unseen": plan.unseen, "hold": plan.hold,
                      "local": list({**self.rec.storage["local"], **plan.local}.items()),
                      "session": list({**self.rec.storage["session"], **plan.session}.items()),
                      "cookies": [*filter(None, (c.strip() for c in self.rec.storage.get("cookie", "").split(";"))), *plan.cookies], "formNames": plan.form_names, "typed": plan.typed, "watch": plan.watch, "windowName": plan.window_name}
            config["pushed"] = [[e.method, e.url, [[m["event"], m["pre"] + (m["data"] if isinstance(m["data"], str) else json.dumps(m["data"])) + m["post"]]
                                                   for m in json.loads(self._body(e, plan, False))]] for e in self.rec.entries if e.method in PUSHED]
            script = RECORDER.replace("__NX_CONFIG__", json.dumps(config).replace("\u2028", "\\u2028"))
            await ctx.add_init_script(script)
            page = await ctx.new_page()
            cdp = await ctx.new_cdp_session(page)
            busy = {"at": asyncio.get_running_loop().time(), "talking": 0}     # talking: sockets still repeating what they said

            def heard(event):
                try:
                    said = json.loads(event["payload"])
                    if "\\ud" in event["payload"]:        # half an emoji, cut by a slice, can't be printed or saved
                        said = json.loads(json.dumps(said, ensure_ascii=False).encode("utf-8", "replace"))
                except ValueError:
                    return
                if said.get("t") == "said":
                    busy.update(talking=busy["talking"] - 1, at=asyncio.get_running_loop().time())
                    return
                out.events.append(said)
                if said.get("t") == "line":
                    if said["known"]:
                        busy["talking"] += 1
                    else:
                        out.unanswered.append(f"{said['kind']} {said['url']}")

            def scheduled(event):
                target = event.get("url", "")
                for m in set(MARK.findall(target)):
                    if target.lower().startswith("javascript:"):
                        out.events.append({"t": "sink", "kind": "url", "name": "navigation (javascript:)", "mark": m,
                                           "html": "raw", "start": True, "near": target[:200], "stack": ""})

            async def answer(route):
                busy["at"] = asyncio.get_running_loop().time()
                request = route.request
                target, kind = request.url, request.resource_type
                parts = urlsplit(target)
                hits = set(MARK.findall(unquote(target)))
                try:
                    main = request.is_navigation_request() and request.frame == page.main_frame
                except Exception:
                    main = False   # a new window: it has no frame yet, and it gets closed anyway
                if hits and not main:
                    path = unquote(parts.path)
                    for m in hits:
                        where = "host" if m in (parts.hostname or "") else "path" if m in path else "query"
                        out.requests.append({"mark": m, "url": target[:300], "method": request.method, "type": kind, "where": where})
                if (parts.hostname or "").endswith(ATTACKER):
                    m = MARK.search(unquote(target))
                    code = f'window.__nxexec && __nxexec("{m.group(0)}")' if m else ""
                    if m and kind in ("fetch", "xhr"):
                        code = self.lure(m.group(0), plan.attacker_json)
                    await route.fulfill(status=200, body=code, headers={"content-type": "text/javascript", "access-control-allow-credentials": "true",
                                                                       "access-control-allow-origin": request.headers.get("origin", "*")})
                    return
                post = (request.post_data_buffer or b"").decode("utf-8", "replace")
                entry = self.document if main else self.find(request.method, target, post)
                if entry is None:
                    out.unanswered.append(f"{request.method} {target[:200]}")
                    body = self.invent(request.method, target, post, plan) if kind in ("fetch", "xhr") else None
                    if body is None or "text/html" in request.headers.get("accept", ""):
                        await route.abort()
                    else:
                        await route.fulfill(status=200, body=body, headers={
                            "content-type": "application/json", "access-control-allow-credentials": "true",
                            "access-control-allow-origin": request.headers.get("origin", "*")})
                    return
                out.answered += 1
                headers = {k: v for k, v in entry.headers.items() if k not in DROP_HEADERS}
                if entry.is_text and entry.mime:        # text is served as UTF-8 whatever it was
                    headers["content-type"] = f"{entry.mime}; charset=utf-8"
                if not plan.csp:
                    headers.pop("content-security-policy", None)
                body = self._body(entry, plan, main)
                if main and not plan.csp:
                    body = re.sub(rb"<meta[^>]+content-security-policy[^>]*>", b"", body, flags=re.I)
                await route.fulfill(status=entry.status, headers=headers, body=body)

            cdp.on("Runtime.bindingCalled", heard)
            cdp.on("Page.frameScheduledNavigation", scheduled)
            page.on("dialog", lambda d: asyncio.ensure_future(d.dismiss()))
            page.on("popup", lambda p: asyncio.ensure_future(p.close()))
            await cdp.send("Page.enable")
            await cdp.send("Runtime.enable")
            await cdp.send("Runtime.addBinding", {"name": "__nx"})
            await ctx.route("**/*", answer)

            async def call(code: str):
                """Evaluate through raw CDP: Playwright's own evaluate breaks on a polluted page."""
                try:
                    got = await cdp.send("Runtime.evaluate", {"expression": code, "awaitPromise": True, "returnByValue": True})
                except Exception as exc:
                    if "context" not in str(exc) and "navigated" not in str(exc):
                        raise
                    await asyncio.sleep(0.3)      # the page replaced itself mid-call; ask the new one
                    got = await cdp.send("Runtime.evaluate", {"expression": code, "awaitPromise": True, "returnByValue": True})
                if "exceptionDetails" in got:
                    raise RuntimeError("page script failed: " + str(got["exceptionDetails"].get("exception", {}).get("description", "?"))[:140])
                return got.get("result", {}).get("value")

            async def quiet(limit: float):
                loop = asyncio.get_running_loop()
                end = loop.time() + limit
                while loop.time() < end:
                    await asyncio.sleep(0.1)
                    if loop.time() - busy["at"] > self.settle and busy["talking"] <= 0:
                        return

            await page.goto(url, wait_until="commit", timeout=15000, **({"referer": plan.referrer} if plan.referrer else {}))
            try:
                await page.wait_for_load_state("load", timeout=self.longest * 1000)
            except Exception:
                pass  # a request the recording can't answer may hold up load; the checks below still work
            await quiet(self.longest)
            if plan.click:
                out.final["clicks"] = json.loads(await call("__nxclick(6000)") or "{}")
                await quiet(2)
            if plan.messages is not None:
                await call(f"__nxmessages({json.dumps(json.dumps(plan.messages))})")
                await quiet(2)
            if plan.send is not None:
                await call(f"__nxsend({json.dumps(json.dumps(plan.send))})")
                await quiet(1.5)
                if plan.click:     # what the message changed may only show on the next press
                    await call("__nxclick(6000)")
                    await quiet(1.5)
            if plan.paste is not None:
                out.final["pasted"] = await call(f"__nxpaste({json.dumps(plan.paste)})")
                await quiet(1)
            if plan.filename is not None:
                out.final["files"] = await call(f"__nxfiles({json.dumps(plan.filename)})")
                await quiet(1)
            await asyncio.sleep(0.15)
            out.final.update(json.loads(await call("__nxend()")))
        finally:
            try:
                await ctx.close()
            except Exception:
                pass  # cleanup only: the browser may already be closing


