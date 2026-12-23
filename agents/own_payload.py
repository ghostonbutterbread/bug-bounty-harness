"""Tell a scanner's own live payload from markup the page already had.

A payload counts as a hit only when a browser parsing the answer would run that
payload's own code, and the same page without the payload would not. This reads
HTTP answers: it is a strong lead, and only a browser shows that code ran.
"""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from secrets import randbelow
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

try:
    from agents.untested import UntestedLog
    from agents.rate_limiter import DEFAULT_PAYLOAD_RPS, RateLimiter, host_from_url
except ModuleNotFoundError:  # run with agents/ itself on the path
    from untested import UntestedLog
    from rate_limiter import DEFAULT_PAYLOAD_RPS, RateLimiter, host_from_url

BASELINE_VALUE = "bbhbaseline"
_CALL = re.compile(r"alert(?:\?\.)?\([^()]*\)")
_JS_URL = re.compile(r"[\x00-\x20]*javascript:", re.I)
_URL_ATTRS = {"href", "xlink:href", "src", "action", "formaction", "data", "values", "to"}
_TEMPLATE_ENGINE = re.compile(r"\bng-(?:app|version|controller)\b|angular[\w.-]*\.js|\bvue[\w.-]*\.js|data-v-app", re.I)


def with_param(url: str, param: str, value: str) -> str:
    """The same URL with ``param`` set to ``value`` and its other parameters kept."""
    parts = urlsplit(url)
    query = [(key, old) for key, old in parse_qsl(parts.query, keep_blank_values=True) if key != param]
    return urlunsplit(parts._replace(query=urlencode([*query, (param, value)]), fragment=""))


def mark(payload: str) -> str:
    """The payload with a number of its own in the call, so an older copy of it is never taken for this one."""
    return re.sub(r"alert\(([^()]*)\)", rf"alert(\1,{randbelow(10**9) + 10**9})", payload)


def marked_call(payload: str) -> str:
    """The call inside ``payload``, which stays readable where the markup around it was escaped."""
    call = _CALL.search(html.unescape(payload))
    return call.group() if call else ""


class _RunnableCode(HTMLParser):
    """Collect the JavaScript and base URLs a browser would act on."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.code: list[str] = []
        self.bases: list[str] = []
        self._in_script = False
        self._svg = self._template = 0

    def handle_starttag(self, tag, attrs):
        self._svg += tag == "svg"
        self._template += tag == "template"
        if tag == "noscript":  # raw text wherever scripts run
            self.set_cdata_mode(tag)
        if self._template:
            return
        self._in_script = tag == "script"
        for name, value in attrs:
            value = value or ""
            if name.startswith("on"):
                self.code.append(value)
            elif name in _URL_ATTRS:
                url = re.sub(r"[\t\n\r]", "", value)
                if tag == "base":
                    self.bases.append(url)
                elif _JS_URL.match(url):
                    self.code.append(unquote(url.split(":", 1)[1]))

    def handle_endtag(self, tag):
        self._in_script = False
        self._svg -= tag == "svg" and self._svg > 0
        self._template -= tag == "template" and self._template > 0

    def handle_data(self, data):
        if self._in_script:
            self.code.append(html.unescape(data) if self._svg else data)


def _calls(code: str, call: str) -> int:
    """How often ``call`` stands in ``code`` as a call, not inside a string or a comment."""
    if call not in code:
        return 0
    from tree_sitter import Language, Parser
    import tree_sitter_javascript

    nodes = [Parser(Language(tree_sitter_javascript.language())).parse(code.encode("utf-8", "replace")).root_node]
    found = 0
    while nodes:
        node = nodes.pop()
        found += node.type == "call_expression" and node.text.decode("utf-8", "replace") == call
        nodes.extend(node.children)
    return found


def live_count(page: str, payload: str) -> int:
    """How often this payload's own code is live in ``page``."""
    source = html.unescape(payload)
    if source.startswith("{{"):  # runs only where a template engine reads the page
        return page.count(source) if _TEMPLATE_ENGINE.search(page) else 0
    parser = _RunnableCode()
    parser.feed(page)
    parser.close()
    call = marked_call(payload)
    if call:
        return sum(_calls(code, call) for code in parser.code)
    return sum(bool(base) and base in source for base in parser.bases)


def raw_count(page: str, payload: str) -> int:
    """How often ``payload`` came back whole, in a place where a browser reads tags."""
    found = 0
    at = page.find(payload)
    while at >= 0:
        parser = _RunnableCode()
        parser.feed(f"{page[:at]}<bbhmark onx=1>")
        parser.close()
        found += "1" in parser.code[-1:]
        at = page.find(payload, at + 1)
    return found


def renders(resp) -> bool:
    """Whether a browser would show this answer as a page (and not as text or a download)."""
    kind = resp.headers.get("content-type", "").lower()
    download = resp.headers.get("content-disposition", "").lower().startswith("attachment")
    return not download and (not kind or any(token in kind for token in ("html", "svg", "xml")))


class PayloadTester(UntestedLog):
    """A scanner that needs ``self.session`` and reports only hits for its own payload."""

    def paced(self, method: str, url: str, **kwargs):
        limiter = self.__dict__.setdefault("_payload_pace", RateLimiter(requests_per_second=DEFAULT_PAYLOAD_RPS))
        limiter.wait_for_host(host_from_url(url))
        resp = getattr(self.session, method)(url, **kwargs)
        limiter.adapt_to_response(resp)
        return resp

    def ask(self, url: str, param: str, value: str):
        return self.paced("get", with_param(url, param, value))

    def own_payload(self, url: str, param: str, payload: str, resp, count_in=live_count) -> bool:
        """True when ``payload`` is live in ``resp`` and the page without it has fewer copies."""
        count = count_in(resp.text, payload) if renders(resp) else 0
        if not count:
            return False
        baselines = self.__dict__.setdefault("_baselines", {})
        if (url, param) not in baselines:
            try:
                baselines[url, param] = self.ask(url, param, BASELINE_VALUE).text
            except Exception as exc:
                baselines[url, param] = None
                self.not_tested(f"{param} without a payload, so its hits can't be told from the page's own markup", exc)
        baseline = baselines[url, param]
        return baseline is not None and count > count_in(baseline, payload)

    @staticmethod
    def snippet(body: str, payload: str) -> str:
        """The answer around the payload, or around its call when the app changed the rest."""
        idx = body.find(payload[:15])
        if idx < 0 and marked_call(payload):
            idx = body.find(marked_call(payload))
        return body[max(0, idx - 50): max(0, idx) + 120].replace("\n", "\\n")
