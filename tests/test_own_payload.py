"""A payload tester reports its own live payload, never markup the page already had."""
import html
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.own_payload import live_count, mark, raw_count, with_param  # noqa: E402
from agents.xss_bypasses import (  # noqa: E402
    AttributeInjection, DanglingMarkup, EncodingBypass, FileUploadXSS, Polyglot, PostMessageBypass, ScriptContext,
)
from agents.xss_types import DOMXSS, MutationXSS, StoredXSS, WebhookXSS  # noqa: E402
from agents.xss_types.stored import DisplayPoint, StorageMapping, StoragePoint  # noqa: E402
from agents.xss_types.webhook import WebhookEndpoint  # noqa: E402

URL = "https://app.example/search?lang=en"
# An ordinary page: its own script, its own alert, its own onerror handler.
SHELL = ('<html><script>var a=1;function go(){alert(1)}</script><img src=l.png onerror="this.remove()">'
         '<a href="javascript:void(0)">x</a>%s</html>')
REFLECTED = [AttributeInjection, DanglingMarkup, EncodingBypass, Polyglot, ScriptContext]


class App:
    """Answers every GET with ``render(value of q)``."""
    def __init__(self, render, **headers):
        self.render, self.headers, self.urls = render, {"content-type": "text/html", **headers}, []

    def get(self, url, **_kwargs):
        self.urls.append(url)
        value = parse_qs(urlsplit(url).query, keep_blank_values=True).get("q", [""])[0]
        return httpx.Response(200, headers=self.headers, text=self.render(value), request=httpx.Request("GET", url))


def scan(tester, app):
    found = (tester(URL, session=app).scan({"q": ""}) if tester is MutationXSS else tester(session=app).scan(URL, "q"))
    return [item.payload for item in found]


@pytest.mark.parametrize("tester", [*REFLECTED, MutationXSS], ids=lambda cls: cls.__name__)
def test_only_the_scanners_own_live_payload_is_a_hit(tester):
    escaping = App(lambda q: SHELL % html.escape(q))
    assert scan(tester, escaping) == []
    assert all("lang=en" in url for url in escaping.urls)  # the page under test keeps its other parameters
    assert scan(tester, App(lambda q: SHELL % q))
    assert scan(tester, App(lambda q: SHELL % q, **{"content-type": "application/json"})) == []


@pytest.mark.parametrize(("page", "payload", "live"), [
    ("<p>%s</p>", "<img src=x onerror=alert(1)>", True),
    ("<!-- %s -->", "<img src=x onerror=alert(1)>", False),
    ("<textarea>%s</textarea>", "<img src=x onerror=alert(1)>", False),
    ("<textarea>%s</textarea>", "</textarea><svg onload=alert(1)>", True),
    ("<noscript>%s</noscript>", "<img src=x onerror=alert(1)>", False),
    ("<template>%s</template>", "<script>alert(1)</script>", False),
    ('<input value="%s">', "<img src=x onerror=alert(1)>", False),
    ('<input value="%s">', '" onfocus=alert(1) x="', True),
    ('<input value="%s">', "' onfocus=alert(1) x='", False),
    ('<a href="%s">x</a>', "java\tscript:alert(1)", True),
    ('<a href="/go?u=%s">x</a>', "javascript:alert(1)", False),
    ("<p>%s</p>", "javascript:alert(1)", False),
    ("<script>var a='%s';</script>", "';alert(1)//", True),
    ("<script>var a='%s';</script>", '";alert(1)//', False),
    ("<script>var a='%s';</script>", "</script><img src=x onerror=alert(1)>", True),
    ("<script>/* %s */</script>", "alert(1)", False),
    ("<script>var a=`%s`;</script>", "${alert(1)}", True),
    ("<svg>%s</svg>", "<script>alert&#40;1&#41;</script>", True),
    ("<p>%s</p>", "{{constructor.constructor('alert(1)')()}}", False),
    ('<body ng-app><p>%s</p>', "{{constructor.constructor('alert(1)')()}}", True),
    ("<head>%s</head>", '<base href="//attacker.example/"><!--', True),
])
def test_where_a_payload_is_live(page, payload, live):
    assert bool(live_count(page % payload, payload)) is live
    assert live_count(page % "", payload) == 0


def test_a_slash_escaped_quote_does_not_leave_the_string():
    assert live_count(r"<script>var a='\';alert(1)//';</script>", "';alert(1)//") == 0


def test_a_mutation_payload_counts_when_it_comes_back_whole_as_markup():
    payload = "<svg><style>&lt;/style&gt;<img src=x onerror=alert(1)></svg>"
    assert raw_count(f"<p>{payload}</p>", payload) == 1
    assert raw_count(f"<textarea>{payload}</textarea>", payload) == 0


def test_a_page_with_no_payload_that_fails_leaves_its_hits_unproven():
    class NoBaseline(App):
        def get(self, url, **kwargs):
            if "bbhbaseline" in url:
                raise httpx.ReadTimeout("timed out")
            return super().get(url, **kwargs)
    tester = Polyglot(session=NoBaseline(lambda q: SHELL % q))
    assert tester.scan(URL, "q") == []
    assert len(tester.untested) == 1 and "without a payload" in tester.untested[0]


def test_double_decoding_is_seen_and_single_decoding_is_not():
    assert EncodingBypass(session=App(unquote)).detect_double_decode(URL, "q") is True
    assert EncodingBypass(session=App(lambda q: q)).detect_double_decode(URL, "q") is False
    twice = App(lambda q: SHELL % html.escape(q) if "<" in q else SHELL % unquote(q))
    assert any(payload.startswith("%253C") for payload in scan(EncodingBypass, twice))


def test_with_param_replaces_one_value_and_keeps_the_rest():
    assert with_param("https://a.example/p?q=old&x=1#f", "q", "<b>") == "https://a.example/p?x=1&q=%3Cb%3E"


# --- payloads that are stored first

class Store:
    """Saves what it is sent; ``render`` turns the saved values into the display page."""
    def __init__(self, render, status=200):
        self.render, self.status, self.saved = render, status, ['<img src=x onerror=alert(document.domain)>']

    def post(self, url, data=None, content=None, **_kwargs):
        self.saved.append((data or {}).get("bio") or content)
        return httpx.Response(self.status, text="saved", request=httpx.Request("POST", url))

    def get(self, url, **_kwargs):
        return httpx.Response(200, html=self.render(self.saved), request=httpx.Request("GET", url))


STORAGE = StorageMapping(StoragePoint("https://app.example/save", "POST", {"bio": "text"}, False, "200"),
                         [DisplayPoint("https://app.example/profile", ["*"], "page_load")], "bio")


def test_an_older_stored_copy_is_not_this_payload():
    first_only = StoredXSS("https://app.example", session=Store(lambda saved: saved[0]))
    assert first_only.scan([STORAGE]) == []
    assert "none of the 1 display page(s)" in first_only.untested[0]
    escaped = StoredXSS("https://app.example", session=Store(lambda saved: html.escape(saved[-1])))
    assert escaped.scan([STORAGE]) == [] and escaped.untested == []
    live = StoredXSS("https://app.example", session=Store(lambda saved: saved[0] + saved[-1])).scan([STORAGE])
    assert live and all(item.payload in item.evidence for item in live[:1])


def test_a_refused_store_and_an_unreadable_display_are_named():
    refused = StoredXSS("https://app.example", session=Store(lambda saved: "", status=403))
    assert refused.scan([STORAGE]) == [] and "refused with HTTP 403" in refused.untested[0]
    down = SimpleNamespace(get=lambda *_a, **_k: (_ for _ in ()).throw(httpx.ReadTimeout("x")))
    tester = StoredXSS("https://app.example", session=down)
    assert tester.scan() == [] and "ReadTimeout" in tester.untested[0]


def test_an_accepted_webhook_is_not_a_finding_until_its_own_payload_shows():
    endpoint = WebhookEndpoint("https://app.example/hook", "POST", "form", "generic", {"bio": ""},
                               "https://app.example/inbox")
    unseen = WebhookXSS("https://app.example", session=Store(lambda saved: saved[0]))
    assert unseen.scan([endpoint]) == [] and "accepted, but not in" in unseen.untested[0]
    escaped = WebhookXSS("https://app.example", session=Store(lambda saved: html.escape(saved[-1])))
    assert escaped.scan([endpoint]) == [] and escaped.untested == []
    shown = WebhookXSS("https://app.example", session=Store(lambda saved: saved[-1])).scan([endpoint])
    assert shown and {item.severity for item in shown} == {"P1"}


def test_marks_differ_so_two_copies_can_be_told_apart():
    assert mark("<script>alert(1)</script>") != mark("<script>alert(1)</script>")


# --- uploads

class Uploads:
    def __init__(self, serve, reply='{"url": "https://cdn.example/f.svg"}', **headers):
        self.serve, self.reply, self.headers = serve, reply, {"content-type": "image/svg+xml", **headers}

    def post(self, url, files, **_kwargs):
        self.body = files["file"][1].decode()
        return httpx.Response(200, text=self.reply, request=httpx.Request("POST", url))

    def get(self, url, **_kwargs):
        return httpx.Response(200, headers=self.headers, text=self.serve(self.body), request=httpx.Request("GET", url))


def test_an_upload_is_a_hit_only_when_its_own_script_is_served_to_run():
    up = "https://app.example/upload"
    assert FileUploadXSS(session=Uploads(lambda body: body)).scan(up)
    assert FileUploadXSS(session=Uploads(lambda _body: "<html><script>app()</script></html>")).scan(up) == []
    download = {"content-disposition": "attachment; filename=f.svg"}
    assert FileUploadXSS(session=Uploads(lambda body: body, **download)).scan(up) == []
    silent = FileUploadXSS(session=Uploads(lambda body: body, reply="ok"))
    assert silent.scan(up) == [] and "names no URL" in silent.untested[0]


# --- static readers

def handler_page(check):
    return ('<script>addEventListener("message",function(e){%s;document.body.innerHTML=e.data})</script>' % check)


@pytest.mark.parametrize(("check", "missing", "weak"), [
    ('if(e.origin!=="https://a.example")return', None, None),
    ('if("https://a.example"!=e.origin)return', None, None),
    ('if(!ALLOWED.includes(e.origin))return', None, None),
    ('if(e.origin.indexOf("a.example")<0)return', False, True),
    ("var x=1", True, False),
])
def test_a_whole_origin_compare_is_not_a_weak_check(check, missing, weak):
    found = PostMessageBypass(session=App(lambda _q: handler_page(check))).scan("https://app.example/")
    assert [(item.missing_origin_check, item.weak_origin_check) for item in found] == (
        [] if missing is None else [(missing, weak)])


def test_message_scripts_are_read_from_where_the_page_loads_them():
    app = App(lambda _q: '<script src="//cdn.example/a.js"></script><script src="b.js"></script>')
    PostMessageBypass(session=app).scan("https://app.example/dir/page")
    assert app.urls[1:] == ["https://cdn.example/a.js", "https://app.example/dir/b.js"]


def test_a_dom_candidate_needs_a_source_close_to_the_sink():
    far = "var h=location.hash;" + "x();" * 200 + "el.innerHTML=cfg.title"
    assert DOMXSS(URL, session=App(lambda _q: f"<script>{far}</script>")).scan() == []
    near = "el.innerHTML=location.hash.slice(1)"
    found = DOMXSS(URL, session=App(lambda _q: f"<script>{near}</script>")).scan()
    assert found and {item.source for item in found} == {"location.hash"}
    assert all("not sent" in item.evidence for item in found)
