"""Bounded, non-exhaustive API-level XSS review seeds in JavaScript text.

These signatures name *places to inspect*, not attacker control or browser proof.
Keep the historical broad `sinks` categories in js_analyzer.py for consumers.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import sys

if __package__:
    from .js_literal_forms import QUOTE, object_key
else:
    from js_literal_forms import QUOTE, object_key


@dataclass(frozen=True, slots=True)
class SiteRule:
    signature: str
    family: str
    tier: str  # html, code, url, candidate
    pattern: re.Pattern[str]
    needles: tuple[str, ...]


def rule(signature: str, family: str, tier: str, pattern: str, *needles: str, flags: int = 0) -> SiteRule:
    return SiteRule(signature, family, tier, re.compile(pattern, flags), needles)


_ASSIGN = r"\s*(?:\+=|=(?!=|>))"
_ARG = r"\s*\(\s*(?=[^\s)])"
# Traversal position accepts ANY chained method call, not a fixed allowlist. The
# allowlist (find|filter|eq|first|last|closest|parent|children|end|addBack) missed
# every other chainable: `$(".send-email-btn").empty().html(payload)` in one real
# storefront bundle reported nothing because `empty` was not on the list.
_JQ = (r"(?:\bjQuery|(?<![\w$])\$j?)\s*\([^)]{0,120}\)\s*\.\s*"
       r"(?:[A-Za-z_$][\w$]*\s*\([^()]{0,120}\)\s*\.\s*){0,3}")
# A jQuery object held in a VARIABLE. Minified code nearly always does this, so an
# inline-`$(...)`-only pattern is near-blind: on one 1,621-body corpus 106 files had
# a jQuery-style HTML write and reported zero jQuery.* signatures, including a
# login bundle whose 8 `.html(` sites were all missed - among them
# `t.html(i.fields[e])`, a server-supplied validation error written as HTML.
# Receiver must be a plain identifier, optionally with chained calls, and must not
# be preceded by `.` or `$(`-style heads already covered by _JQ above.
_JQ_BARE = (r"(?<![\w$.)\]])[A-Za-z_$][\w$]*\s*\.\s*"
            r"(?:[A-Za-z_$][\w$]*\s*\([^()]{0,120}\)\s*\.\s*){0,2}")
# `.html(value)` is jQuery on any receiver, so it is also taken after a property or a
# call the two patterns above can't start from: `t.errorEl.html(x)`, `e(sel).html(x)`,
# `(a?b:c).html(x)`. Those were 41 of 362 writes on that corpus.
# marked's renderer.html()/tokenizer.html() are the one lookalike seen.
_JQ_ANY = (rf"(?:{_JQ_BARE}|(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)+\s*\.\s*"
           r"|(?<=[)\]])\s*\.\s*)(?<!renderer\.)(?<!tokenizer\.)")
_EVENT_NAMES = (
    "abort", "animationend", "animationstart", "beforeinput", "blur", "change",
    "click", "contextmenu", "dblclick", "drag", "drop", "error", "focus",
    "input", "keydown", "keypress", "keyup", "load", "message", "mousedown",
    "mouseenter", "mouseleave", "mousemove", "mouseout", "mouseover", "mouseup",
    "pointerdown", "pointerup", "reset", "resize", "scroll", "submit", "touchend",
    "touchstart", "unload", "wheel",
)
_HTML_PROPS = ("innerHTML", "outerHTML")
_SCRIPT_PROPS = ("text", "textContent", "innerText", "innerHTML", "src")
_JQ_HTML_METHODS = (
    "add", "after", "append", "appendTo", "before", "html", "insertAfter",
    "insertBefore", "prepend", "prependTo", "replaceAll", "replaceWith",
    "wrap", "wrapAll", "wrapInner",
)
# Which of those are safe to match on a BARE identifier receiver. Each has no DOM
# equivalent that takes markup, so `t.html(x)` is jQuery or nothing.
# Deliberately EXCLUDES add/after/append/before/prepend/insertAfter/insertBefore:
# every one is a real DOM, Set or FormData method, so a bare receiver there is
# mostly noise - `.append(` alone was 976 hits across 128 files on one corpus,
# nearly all non-jQuery. Those keep the inline `$(...)`-anchored rule only.
# Also excludes appendTo/prependTo/replaceAll, where the markup is the receiver
# rather than the argument, so a bare receiver says nothing about the content.
_JQ_BARE_HTML_METHODS = ("html", "wrap", "wrapAll", "wrapInner", "replaceWith")
# Families whose rules are meaningless unless the artifact actually ships jQuery.
# Checked with `any`, which the per-rule `needles` (an `all` check) cannot express.
_JQUERY_PRESENCE_FAMILIES = frozenset({"jquery_html_bare_receiver"})
# The `$(` has to be a call of its own: a minified `e$(` says nothing about jQuery.
_JQUERY_MARKER = re.compile(r"jQuery|(?<![\w$])\$j?\s*\(")


def _sites() -> tuple[SiteRule, ...]:
    rules = [
        rule(f"document.{method}", "dom_write", "html",
             rf"\bdocument\s*(?:\.\s*{method}|\[\s*{QUOTE}{method}{QUOTE}\s*\])\s*\(", "document", method)
        for method in ("write", "writeln")
    ]
    rules.append(rule("contentDocument.write", "dom_write", "html",
                      r"\bcontentDocument\s*\.\s*write(?:ln)?\s*\(", "contentDocument", "write"))
    for name in _HTML_PROPS:
        rules.append(rule(f"Element.{name}", "dom_write", "html",
                          rf"(?:\.\s*{name}\b|\[\s*{QUOTE}{name}{QUOTE}\s*\]){_ASSIGN}", name))
        # A build-compiled Vue or JSX template emits a raw-HTML write as a vnode
        # prop key, never as an assignment, so `Vue.v-html` below (which needs the
        # literal `v-html=` of a runtime-compiled template) sees nothing at all in
        # a bundler-built app. This is the same write, one compile step later.
        rules.append(rule(f"CompiledVNode.{name}", "framework_raw_html", "html",
                          object_key(name), name))
        # Angular compiles `[innerHTML]="x"` to `property("innerHTML", x, sanitizer)`, with the
        # function renamed. Angular cleans x unless it came from bypassSecurityTrustHtml.
        rules.append(rule(f"Angular.compiledBinding({name})", "framework_template_candidate", "candidate",
                          rf"(?:(?<![\w$])(?!(?:setAttribute|attr|prop|createSimpleExpression)\b)[\w$\u0275]+|\))"
                          rf"\s*\(\s*{QUOTE}{name}{QUOTE}\s*,", name))
    rules.extend([
        rule("CompiledVNode.srcdoc", "iframe_srcdoc", "html", object_key("srcdoc"), "srcdoc"),
        rule("Element.insertAdjacentHTML", "dom_write", "html", rf"(?:\.\s*insertAdjacentHTML|\[\s*{QUOTE}insertAdjacentHTML{QUOTE}\s*\])\s*\(", "insertAdjacentHTML"),
        rule("Document.execCommand(insertHTML)", "html_parse", "html", rf"\bdocument\s*\.\s*execCommand\s*\(\s*{QUOTE}insertHTML{QUOTE}\s*,", "document", "execCommand", "insertHTML"),
        rule("DOMParser.parseFromString(text/html)", "html_parse", "candidate", rf"\.\s*parseFromString\s*\(\s*[^,)]{{1,160}},\s*{QUOTE}text/html{QUOTE}", "parseFromString", "text/html"),
        # Mostly a sanitizer or jQuery itself, so listed as a pointer and not ranked.
        rule("Document.createHTMLDocument", "inert_parse_candidate", "candidate", r"\.\s*createHTMLDocument\s*\(", "createHTMLDocument"),
        rule("Document.parseHTMLUnsafe", "html_parse", "candidate", r"\b(?:document|Document)\s*\.\s*parseHTMLUnsafe\s*\(", "parseHTMLUnsafe"),
        rule("Element.setHTMLUnsafe", "html_parse", "html", r"\.\s*setHTMLUnsafe\s*\(", "setHTMLUnsafe"),
        rule("Range.createContextualFragment", "html_parse", "candidate", r"\.\s*createContextualFragment\s*\(", "createContextualFragment"),
        rule("fbjs.createNodesFromMarkup", "html_parse", "candidate", r"\bcreateNodesFromMarkup\s*\(\s*(?=[^\s'\"`)])", "createNodesFromMarkup"),
        rule("HTMLIFrameElement.srcdoc", "iframe_srcdoc", "html", rf"\.\s*srcdoc\b{_ASSIGN}", "srcdoc"),
        rule("HTMLIFrameElement.setAttribute(srcdoc)", "iframe_srcdoc", "html", rf"\.\s*setAttribute\s*\(\s*{QUOTE}srcdoc{QUOTE}\s*,", "setAttribute", "srcdoc"),
    ])
    frame = rf"(?:\b(?:iframe|frame)\b|\bdocument\s*\.\s*querySelector\s*\(\s*{QUOTE}iframe{QUOTE}\s*\))"
    for name in ("nodeValue", "value", "textContent"):
        rules.append(rule(f"HTMLIFrameElement.attributes.srcdoc.{name}", "iframe_srcdoc", "html",
                          rf"{frame}\s*\.\s*attributes\s*(?:\.\s*srcdoc|\[\s*{QUOTE}srcdoc{QUOTE}\s*\])\s*\.\s*{name}{_ASSIGN}",
                          "attributes", "srcdoc", name))
    for event in _EVENT_NAMES:
        rules.append(rule(f"Element.on{event}", "event_handler", "candidate",
                          rf"(?:\.\s*on{event}\b|\[\s*{QUOTE}on{event}{QUOTE}\s*\]){_ASSIGN}", f"on{event}"))
        rules.append(rule(f"Element.setAttribute(on{event})", "event_handler", "candidate",
                          rf"\.\s*setAttribute(?:NS)?\s*\(\s*{QUOTE}on{event}{QUOTE}\s*,", "setAttribute", f"on{event}"))
    for name in _SCRIPT_PROPS:
        tier = "url" if name == "src" else "code"
        rules.append(rule(f"HTMLScriptElement.{name}", "script_content", tier,
                          rf"\b(?:script|scriptElement|scriptTag)\s*(?:\.\s*{name}\b|\[\s*{QUOTE}{name}{QUOTE}\s*\]){_ASSIGN}", name))
    rules.extend([
        rule("eval", "eval", "code", r"(?<![\w$.])eval\s*\(", "eval"),
        rule("window.eval", "eval", "code", r"\b(?:window|globalThis|self)\s*\.\s*eval\s*\(", "eval"),
        rule("Function", "eval", "code", r"(?<![\w$.])(?:new\s+)?Function\s*\(", "Function"),
        rule("jQuery.globalEval", "eval", "code", r"(?:\bjQuery|(?<![\w$])\$)\s*\.\s*globalEval\s*\(", "globalEval"),
        rule("eval.call", "eval", "code", r"(?<![\w$.])eval\s*\.\s*call\s*\(", "eval", "call"),
        rule("Reflect.construct(Function)", "eval", "code", r"\bReflect\s*\.\s*construct\s*\(\s*Function\s*,\s*\[", "Reflect", "Function"),
    ])
    for name in ("setTimeout", "setInterval"):
        rules.append(rule(f"{name}(string)", "string_timer_candidate", "code", rf"\b{name}\s*\(\s*['\"`]", name))
        rules.append(rule(f"{name}(candidate)", "string_timer_candidate", "candidate",
                          rf"\b{name}\s*\(\s*(?!['\"`]|function\b|async\b|\(|[\w$]+\s*=>)([A-Za-z_$][\w$]*)\s*,", name))
    rules.extend([
        rule("importScripts", "script_import", "url", r"\bimportScripts\s*\(", "importScripts"),
        rule("import(dynamic)", "script_import", "url", r"(?<![\w$.])import\s*\(\s*(?!['\"`])", "import"),
        rule("Worker(url)", "script_import", "url", r"\bnew\s+Worker\s*\(\s*(?!['\"`])[^\s)]", "Worker"),
        rule("jQuery.getScript", "script_import", "url", r"(?:\bjQuery|(?<![\w$])\$)\s*\.\s*getScript\s*\(", "getScript"),
        rule("jQuery.ajax(script)", "script_import_candidate", "candidate", r"(?:\bjQuery|(?<![\w$])\$)\s*\.\s*ajax\s*\(\s*\{[^}]{0,200}\bdataType\s*:\s*" + QUOTE + "script" + QUOTE, "ajax", "dataType", "script"),
        rule("window.open", "navigation", "url", r"\bwindow\s*\.\s*open\s*\(", "window", "open"),
        rule("Navigation.navigate", "navigation", "url", r"\bnavigation\s*\.\s*navigate\s*\(", "navigation", "navigate"),
        rule("Location.href", "navigation", "url", rf"\b(?:location|window\.location|document\.location)\s*(?:\.\s*href|\[\s*{QUOTE}href{QUOTE}\s*\]){_ASSIGN}", "location", "href"),
        rule("HTMLObjectElement.data", "url_attribute", "url", rf"\b(?:object|objectElement)\s*\.\s*data{_ASSIGN}", "data"),
        rule("jQuery.parseHTML", "jquery_parse", "candidate", r"(?:\bjQuery|(?<![\w$])\$)\s*\.\s*parseHTML\s*\(", "parseHTML"),
        rule("jQuery.constructor(candidate)", "jquery_selector_candidate", "candidate",
             r"(?:\bjQuery|(?<![\w$])\$)\s*\(\s*(?:(?:window\s*\.\s*)?location\s*\.\s*(?:hash|search)|(?:html|markup|fragment|template|payload|untrusted|user\w*|input|selector|hash)\w*)\s*\)",
             "(", ")", flags=re.IGNORECASE),
        rule("AngularJS.$compile", "framework_template_candidate", "candidate", r"(?<![\w$])\$compile\s*\(\s*(?!['\"`])\w+\s*\)\s*\(", "$compile"),
        rule("WinJS.Utilities.setInnerHTMLUnsafe", "framework_raw_html", "html", r"\bWinJS\.Utilities\.setInnerHTMLUnsafe\s*\(", "WinJS.Utilities", "setInnerHTMLUnsafe"),
        rule("WinJS.Utilities.setOuterHTMLUnsafe", "framework_raw_html", "html", r"\bWinJS\.Utilities\.setOuterHTMLUnsafe\s*\(", "WinJS.Utilities", "setOuterHTMLUnsafe"),
        rule("Lit.unsafeHTML", "framework_raw_html", "html", r"\bunsafeHTML\s*\(", "unsafeHTML"),
        rule("Lit.unsafeSVG", "framework_raw_html", "html", r"\bunsafeSVG\s*\(", "unsafeSVG"),
        rule("Lit.unsafeStatic(template)", "framework_template_candidate", "candidate", r"\b(?:html|svg)\s*`[^`]{0,120}\$\{\s*unsafeStatic\s*\(", "unsafeStatic"),
        rule("React.dangerouslySetInnerHTML", "framework_raw_html", "html", r"\bdangerouslySetInnerHTML\s*[:=]", "dangerouslySetInnerHTML"),
        rule("Vue.v-html", "framework_raw_html", "html", r"\bv-html\s*=", "v-html"),
        rule("Vue.compile", "framework_template_candidate", "candidate", r"\bVue\s*\.\s*compile\s*\(\s*(?!['\"`)]|null\b)(?:/\*[\s\S]{0,100}?\*/\s*)?[A-Za-z_$][\w$]*", "Vue", "compile"),
        rule("Alpine.x-html", "framework_raw_html", "html", r"\bx-html\s*=", "x-html"),
        rule("Svelte.@html", "framework_raw_html", "html", r"\{@html\s+", "@html"),
        # Svelte 5 before a minifier renames `$`; after that the call has no name to match.
        rule("Svelte5.$.html", "framework_raw_html", "html", r"(?<![\w$.])\$\.html\s*\(\s*[A-Za-z_$][\w$]*\s*,", "$.html"),
        rule("Astro.set:html", "framework_raw_html", "html", r"\bset:html\s*=", "set:html"),
        rule("Angular.Renderer2.setProperty(innerHTML)", "framework_raw_html", "html", rf"\.\s*setProperty\s*\(\s*[^,()]{{1,100}},\s*{QUOTE}innerHTML{QUOTE}\s*,", "setProperty", "innerHTML"),
        rule("AngularJS.$sce.trustAsHtml", "framework_trust_bypass", "candidate", r"\$sce\s*\.\s*trustAsHtml\s*\(", "$sce", "trustAsHtml"),
        rule("Object.assign(innerHTML,candidate)", "dom_write", "candidate", r"\bObject\.assign\s*\(\s*(?:el|element|node|iframe|script|document\.querySelector\([^)]{1,80}\))\s*,\s*\{\s*innerHTML\s*:\s*", "Object.assign", "innerHTML"),
        rule("Object.assign(location,href)", "navigation", "url", r"\bObject\.assign\s*\(\s*(?:window\s*\.\s*)?location\s*,\s*\{\s*href\s*:\s*", "Object.assign", "location", "href"),
        rule("Location.set", "navigation", "url", rf"\b(?:window\.)?location{_ASSIGN}", "location"),
    ])
    for method in ("assign", "replace"):
        rules.append(rule(f"Location.{method}", "navigation", "url",
                          rf"\b(?:window\.)?location\s*\.\s*{method}\s*\(", "location", method))
    for name in ("href", "src", "action", "formaction"):
        rules.append(rule(f"Element.setAttribute({name})", "url_attribute", "url",
                          rf"\.\s*setAttribute\s*\(\s*{QUOTE}{name}{QUOTE}\s*,", "setAttribute", name))
    for signature, receiver, prop in (
        ("HTMLAnchorElement.href", "(?:anchor|a)", "href"),
        ("HTMLIFrameElement.src", "(?:iframe|frame)", "src"),
        ("HTMLFormElement.action", "form", "action"),
        ("HTMLButtonElement.formAction", "(?:button|submitButton)", "formAction"),
        ("HTMLEmbedElement.src", "embed", "src"),
    ):
        rules.append(rule(signature, "url_attribute", "url",
                          rf"\b{receiver}\s*(?:\.\s*{prop}\b|\[\s*{QUOTE}{prop}{QUOTE}\s*\]){_ASSIGN}", prop))
    for name in _JQ_HTML_METHODS:
        rules.append(rule(f"jQuery.{name}", "jquery_html", "html",
                          _JQ + rf"{name}{_ARG}", name))
    for name in _JQ_BARE_HTML_METHODS:
        # Needle is `.name(` rather than the bare name: selective enough to anchor
        # on, and it is what the pattern actually requires.
        # `x.wrap(function` and `x.wrap((function` are the regenerator runtime, in every async bundle.
        receiver, reject = (_JQ_ANY, "") if name == "html" else (_JQ_BARE, r"(?!\(?\s*function\b)")
        rules.append(rule(f"jQuery.{name}(receiver)", "jquery_html_bare_receiver",
                          "candidate", receiver + rf"{name}{_ARG}{reject}", f".{name}("))
    for name in _HTML_PROPS:
        rules.append(rule(f"jQuery.prop({name})", "jquery_html_property", "html",
                          _JQ + rf"prop\s*\(\s*{QUOTE}{name}{QUOTE}\s*,", "prop", name))
    rules.extend([
        rule("HTMLIFrameElement[srcdoc]", "iframe_srcdoc", "html", rf"(?:\b(?:iframe|frame)\b|\bdocument\s*\.\s*querySelector\s*\(\s*{QUOTE}iframe{QUOTE}\s*\))\s*\[\s*{QUOTE}srcdoc{QUOTE}\s*\]{_ASSIGN}", "srcdoc"),
        rule("Window[location][href]", "navigation", "url", rf"\bwindow\s*\[\s*{QUOTE}location{QUOTE}\s*\]\s*\[\s*{QUOTE}href{QUOTE}\s*\]{_ASSIGN}", "window", "location", "href"),
        rule("Element.setAttributeNS(xlink:href)", "url_attribute", "url", rf"\.\s*setAttributeNS\s*\(\s*[^,)]{{1,100}},\s*{QUOTE}xlink:href{QUOTE}\s*,", "setAttributeNS", "xlink:href"),
        rule("Handlebars.SafeString", "framework_trust_bypass", "candidate", r"\b(?:new\s+)?Handlebars\s*\.\s*SafeString\s*\(", "Handlebars", "SafeString"),
        rule("TrustedTypes.createPolicy", "trusted_types_policy_candidate", "candidate", r"\btrustedTypes\s*\.\s*createPolicy\s*\(", "trustedTypes", "createPolicy"),
        rule("TrustedTypes.createHTML", "trusted_types_policy_candidate", "candidate", r"\.\s*createHTML\s*\(", "createHTML"),
        rule("AngularJS.$sce.trustAsJs", "framework_trust_bypass", "candidate", r"\$sce\s*\.\s*trustAsJs\s*\(", "$sce", "trustAsJs"),
    ])
    for name in ("Html", "Script", "Url", "ResourceUrl"):
        rules.append(rule(f"Angular.DomSanitizer.bypassSecurityTrust{name}", "framework_trust_bypass", "candidate",
                          rf"\.\s*bypassSecurityTrust{name}\s*\(", f"bypassSecurityTrust{name}"))
    for name in ("href", "src", "action", "formaction", "onerror", "onload"):
        for method in ("attr", "prop"):
            rules.append(rule(f"jQuery.{method}({name})", "jquery_attribute", "url" if not name.startswith("on") else "candidate",
                              _JQ + rf"{method}\s*\(\s*{QUOTE}{name}{QUOTE}\s*,", method, name))
    for event in _EVENT_NAMES:
        rules.append(rule(f"Element.setAttributeNS(on{event})", "event_handler", "candidate",
                          rf"\.\s*setAttributeNS\s*\(\s*[^,)]{{1,100}},\s*{QUOTE}on{event}{QUOTE}\s*,", "setAttributeNS", f"on{event}"))
    return tuple(rules)


SITE_RULES = _sites()
_SCRIPT_CREATE = re.compile(rf"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*document\s*\.\s*createElement\s*\(\s*{QUOTE}script{QUOTE}\s*\)\s*;")
_RAW_INTERPOLATION_HEAD = re.compile(r"\+\s*\(\s*null\s*!=\s*\(\s*([A-Za-z_$][\w$]*)\s*=")

# UNCAPPED BY DEFAULT. These were 200 and 8 until 2026-12-09, when a 1,621-body
# retail-program corpus showed what that costs: 856 sites silently dropped across
# 48 files, and the loss landed on exactly the files worth reading - one bundle
# shared by ~15 storefronts reported 108 of its 271 real sites (39%), another 36%,
# another 45%. `truncated: True` was set but carried no total, so 201 was
# indistinguishable from 271 and the gap had no symptom. A capped sink list reads
# like a census and gets inherited as one.
#
# Removing the cap measured free: selection runs AFTER candidate collection, so
# wall time was identical (22.2s both ways over the corpus) and the whole output
# grew 383 KB -> 479 KB across 1,621 files. There is no CPU argument for it.
#
# Pass an explicit max_hits/per_rule only where the output is printed into a
# prompt-budgeted review packet. That is a rendering limit; do not push it back
# into the scan and call the result a census.
DEFAULT_SINK_MAX_HITS = sys.maxsize
DEFAULT_SINK_PER_RULE = sys.maxsize
# Retained pointers are spread across text regions this wide. The default equals
# js_analyzer's default chunk size, because one region is what one review packet
# prints: a vendor library repeating a write early in a bundle must not consume
# the whole per-rule budget and leave later chunks reading as clean.
DEFAULT_SINK_REGION = 60_000
# Candidates held per rule before selection. Unlike the two caps above this is a
# real memory bound, not an output budget, so it stays - but it was 512, low enough
# to cut a dense bundle silently, and it was raised 2026-12-09 with the caps. On the
# six largest bodies of that corpus (0.9-1.7 MB) lifting it changed nothing
# measurable: 577 sites either way, 2.55s -> 2.68s, peak RSS flat at 38 MB. Keep a
# finite ceiling so a pathological anchor cannot allocate without limit.
_CANDIDATES_PER_RULE = 100_000
# Anchor occurrences examined per rule. Same reasoning: a guard against a
# pathological input, not an output budget. Was 10_000.
_MAX_ANCHOR_WINDOWS = 2_000_000
# Folded into a dedupe key with the match itself: enough of the value being
# written to tell an application write from a vendor one.
_DEDUPE_TAIL = 64
_DEDUPE_TOKEN = re.compile(
    rf"({QUOTE})(?:\\.|(?!\1)[\s\S])*?\1"  # string literal, however delimited
    r"|[A-Za-z_$][\w$]*"                   # identifier or keyword
    r"|\d[\w.]*"                           # numeric literal
    r"|\s+"                                # layout
)


def _fold_token(match: re.Match[str]) -> str:
    token = match.group(0)
    if token[0] in "'\"`":
        return "S"
    if token[0].isspace():
        return ""
    if token[0].isdigit():
        return "N"
    return "I"


def _dedupe_key(text: str, start: int, end: int) -> str:
    """Normalize a site and the value it writes so repeats of one shape collapse.

    Identifier, string and number *names* are folded away and the window is cut
    at the end of the written expression, because minified code puts the next
    statements inside any fixed-width window and that would make every repeat
    look unique. So a vendor library's `a.nextButton.innerHTML=x` and
    `a.prevButton.innerHTML=y` share one key (`.I=I`), while
    `o.value.innerHTML=Array.isArray(e)?e.join(", "):""` keeps its own.

    Folding runs first, which is what makes the cut safe: a literal has already
    become ``S``, so no punctuation inside a string is read as structure.
    """
    folded = _DEDUPE_TOKEN.sub(_fold_token, text[start:min(len(text), end + _DEDUPE_TAIL)])
    depth = 0
    for index, char in enumerate(folded):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return folded[:index]
            depth -= 1
        elif depth == 0 and char in ",;":
            return folded[:index]
    return folded


def _select_sites(text: str, candidates: list[dict], per_rule: int,
                  region_size: int) -> tuple[list[dict], bool]:
    """Choose which of one rule's hits to keep, in file order.

    Within budget nothing is dropped, because there is no budget to allocate.
    Over budget, near-identical sites inside one region collapse to a single
    slot and the surviving slots go round-robin across regions: taking the
    first N in file order instead lets one chatty vendor region consume the
    whole budget and leave every later chunk reporting zero pointers.
    """
    if len(candidates) <= per_rule:
        return candidates, False
    by_region: dict[int, list[dict]] = {}
    folded: set[tuple[int, str]] = set()
    for hit in candidates:
        region = hit["start"] // region_size
        key = (region, _dedupe_key(text, hit["start"], hit["end"]))
        if key in folded:
            continue
        folded.add(key)
        by_region.setdefault(region, []).append(hit)
    regions = sorted(by_region)
    retained: list[dict] = []
    depth = 0
    while len(retained) < per_rule:
        progressed = False
        for region in regions:
            bucket = by_region[region]
            if depth >= len(bucket):
                continue
            retained.append(bucket[depth])
            progressed = True
            if len(retained) == per_rule:
                break
        if not progressed:
            break
        depth += 1
    retained.sort(key=lambda hit: hit["start"])
    return retained, True


def _js_code_chars(text: str, start: int, limit: int):
    """Yield code positions, skipping quoted strings and JS comments conservatively."""
    index = start
    limit = min(len(text), limit)
    while index < limit:
        char = text[index]
        following = text[index + 1] if index + 1 < limit else ""
        if char in "'\"`":
            quote = char
            index += 1
            while index < limit:
                if text[index] == "\\":
                    index += 2
                elif text[index] == quote:
                    index += 1
                    break
                else:
                    index += 1
            continue
        if char == "/" and following == "*":
            end = text.find("*/", index + 2, limit)
            index = limit if end < 0 else end + 2
            continue
        if char == "/" and following == "/":
            end = text.find("\n", index + 2, limit)
            index = limit if end < 0 else end + 1
            continue
        if char == "/":
            # A closed slash-delimited token is conservatively treated as a
            # regex literal. Ambiguous division can cause a missed candidate,
            # never a claimed raw output based on regex contents.
            cursor = index + 1
            in_class = False
            while cursor < limit and text[cursor] not in "\r\n":
                if text[cursor] == "\\":
                    cursor += 2
                    continue
                if text[cursor] == "[":
                    in_class = True
                elif text[cursor] == "]":
                    in_class = False
                elif text[cursor] == "/" and not in_class:
                    index = cursor + 1
                    break
                cursor += 1
            if index == cursor + 1:
                continue
        yield index, char
        index += 1

def _matching_delimiter(text: str, opened: int, left: str, right: str, limit: int) -> int:
    """Find one balanced close in code; -1 means unknown."""
    depth = 0
    for index, char in _js_code_chars(text, opened, limit):
        if char == left:
            depth += 1
        elif char == right:
            depth -= 1
            if depth == 0:
                return index
    return -1

def _direct_return_append(text: str, template_start: int, begin: int) -> bool:
    previous_return = -1
    depth = 0
    brace_depth = 0
    for index, char in _js_code_chars(text, template_start, begin):
        if char == "{":
            brace_depth += 1
            continue
        if char == "}":
            brace_depth -= 1
            if brace_depth < 2:
                previous_return = -1
            continue
        if (char == "r" and text.startswith("return", index)
                and brace_depth == 2
                and (index == 0 or not (text[index - 1].isalnum() or text[index - 1] in "_$"))
                and (index + 6 == len(text) or not (text[index + 6].isalnum() or text[index + 6] in "_$"))):
            previous_return = index
            depth = 0
        elif previous_return < 0 or index < previous_return + len("return"):
            continue
        elif char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        elif char == ";" and depth == 0:
            previous_return = -1
    return previous_return >= 0 and brace_depth == 2 and depth == 0

def _discarded_by_comma(text: str, end: int) -> bool:
    """Reject a later top-level comma before the return expression ends."""
    depth = 0
    for _, char in _js_code_chars(text, end, end + 1024):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return False
            depth -= 1
        elif depth == 0:
            if char == ",":
                return True
            if char == ";":
                return False
    return False

def _compiled_raw_interpolations(text: str, per_rule: int) -> tuple[list[dict], bool]:
    """Bounded Handlebars precompile hint, not proof of a controlled HTML value."""
    if "template({" not in text or "lookupProperty" not in text:
        return [], False
    hits: list[dict] = []
    position = 0
    windows = 0
    template_start = -1
    template_end = -1
    while (position := text.find("null", position)) != -1:
        windows += 1
        if windows > _MAX_ANCHOR_WINDOWS:
            return hits, True
        start = max(0, position - 8)
        head = _RAW_INTERPOLATION_HEAD.search(text[start:position + 80])
        position += 4
        if not head or start + head.start() > position - 4:
            continue
        begin = start + head.start()
        alias = head.group(1)
        if not (template_start <= begin < template_end):
            template_start = text.rfind("template({", 0, begin)
            template_end = (_matching_delimiter(text, template_start + len("template("), "{", "}", len(text))
                            if template_start >= 0 else -1)
        if not (template_start <= begin < template_end) or not _direct_return_append(text, template_start, begin):
            continue
        if not any(index == begin for index, _ in _js_code_chars(text, template_start, begin + 1)):
            continue
        assignment_open = text.find("(", position, start + head.end())
        if assignment_open < 0:
            continue
        assignment_close = _matching_delimiter(text, assignment_open, "(", ")", position + 500)
        if assignment_close < 0:
            continue
        expression = text[start + head.end():assignment_close]
        if "invokePartial" in expression or ".call(" in expression:
            continue
        suffix = re.match(r"\s*\?\s*" + re.escape(alias) + rf"\s*:\s*({QUOTE})\1\s*\)", text[assignment_close + 1:assignment_close + 40])
        if not suffix:
            continue
        end = assignment_close + 1 + suffix.end()
        if _discarded_by_comma(text, end):
            continue
        context = text[max(template_start, begin - 8_000):begin]
        if "lookupProperty" not in context:
            continue
        call = re.match(r"\s*([A-Za-z_$][\w$]*)\s*\(", expression)
        if "escapeExpression" in expression or (call and re.search(
                rf"\b{re.escape(call.group(1))}\s*=\s*[\w$]+\.escapeExpression\b", context)):
            continue
        hits.append({"signature": "Handlebars.compiledRawInterpolation(candidate)",
                     "family": "framework_template_candidate", "tier": "candidate",
                     "start": begin, "end": end})
        if len(hits) > per_rule:
            return hits[:per_rule], True
    return hits, False


def scan_sink_sites(text: str, *, max_hits: int = DEFAULT_SINK_MAX_HITS,
                    per_rule: int = DEFAULT_SINK_PER_RULE,
                    region_size: int = DEFAULT_SINK_REGION) -> dict:
    """Find bounded site offsets in one artifact. Offsets are Unicode character indices.

    ``per_rule`` retained hits are chosen by folding near-identical sites inside
    one ``region_size`` region and then spreading the rest across regions, so a
    pointer survives in every region that has one rather than only the first.
    ``truncated`` stays true whenever any site the scan found was left out.
    """
    if max_hits < 1 or per_rule < 1 or region_size < 1:
        raise ValueError("sink-site limits must be positive")
    hits: list[dict] = []
    truncated = False
    has_jquery = bool(_JQUERY_MARKER.search(text))
    for item in SITE_RULES:
        if item.signature == "jQuery.constructor(candidate)":
            anchors = ("$(", "jQuery(")
            if not any(anchor in text for anchor in anchors):
                continue
        else:
            if not all(needle in text for needle in item.needles):
                continue
            if item.family in _JQUERY_PRESENCE_FAMILIES and not has_jquery:
                continue
            anchors = (max(item.needles, key=len),)
        # A write already reported from its `$(...)` head is not reported again.
        reported = ({hit["end"] for hit in hits if hit["family"] == "jquery_html"}
                    if item.family in _JQUERY_PRESENCE_FAMILIES else ())
        candidates: list[dict] = []
        spans: set[tuple[int, int]] = set()
        windows = 0
        for anchor in anchors:
            position = 0
            while (position := text.find(anchor, position)) != -1:
                windows += 1
                if windows > _MAX_ANCHOR_WINDOWS:
                    truncated = True
                    break
                begin = max(0, position - 600)
                fragment = text[begin:min(len(text), position + 400)]
                for match in item.pattern.finditer(fragment):
                    start, end = begin + match.start(), begin + match.end()
                    if not (start <= position < end) or (start, end) in spans or end in reported:
                        continue
                    spans.add((start, end))
                    candidates.append({"signature": item.signature, "family": item.family, "tier": item.tier,
                                       "start": start, "end": end})
                if len(candidates) >= _CANDIDATES_PER_RULE:
                    truncated = True
                    break
                position += len(anchor)
            if windows > _MAX_ANCHOR_WINDOWS or len(candidates) >= _CANDIDATES_PER_RULE:
                break
        candidates.sort(key=lambda hit: hit["start"])
        retained, capped = _select_sites(text, candidates, per_rule, region_size)
        truncated = truncated or capped
        hits.extend(retained)
    raw_sites, raw_truncated = _compiled_raw_interpolations(text, per_rule)
    hits.extend(raw_sites)
    truncated |= raw_truncated
    # Follow a literal script-element alias only inside a small window; a generic
    # appendChild/textContent call is not a script-content execution site.
    if "createElement" in text and "script" in text:
        for index, match in enumerate(_SCRIPT_CREATE.finditer(text)):
            if index >= per_rule:
                truncated = True
                break
            alias = re.escape(match.group(1))
            window = text[match.end():match.end() + 240]
            suffixes = re.finditer(
                rf"(?<![\w$.]){alias}(?![\w$])\s*\.\s*(?:(append|appendChild)\s*\(\s*document\s*\.\s*createTextNode\s*\(|(text|textContent|innerText|innerHTML|src)\s*=(?!=|>))",
                window,
            )
            for suffix in suffixes:
                prefix = window[:suffix.start()]
                # Do not infer binding identity across JS scopes or arrow bodies.
                # The remaining straight-line hint is deliberately non-exhaustive.
                if any(mark in prefix for mark in ("{", "}", "=>")):
                    continue
                if re.search(rf"\b(?:const|let|var)\s+{alias}\b|(?<![\w$.]){alias}(?![\w$])\s*=(?!=|>)", prefix):
                    continue
                method = suffix.group(1) or suffix.group(2)
                signature = (f"HTMLScriptElement.{method}(textNode)" if suffix.group(1)
                             else f"HTMLScriptElement.alias.{method}")
                start = match.end() + suffix.start()
                hits.append({"signature": signature, "family": "script_alias_candidate", "tier": "candidate" if method != "src" else "url",
                             "start": start, "end": match.end() + suffix.end()})
    hits.sort(key=lambda hit: (hit["start"], hit["signature"]))
    if len(hits) > max_hits:
        truncated = True
        hits = hits[:max_hits]
    return {"hits": hits, "truncated": truncated}
