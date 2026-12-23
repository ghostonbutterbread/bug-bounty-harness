"""Individual static XSS site seeds; none is source-to-sink or browser proof."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from agents import js_analyzer as J
from agents.js_literal_forms import QUOTE
from agents.xss_sink_sites import SITE_RULES, scan_sink_sites


@pytest.mark.parametrize(
    ("snippet", "site"),
    [
        ("document.write(value)", "document.write"),
        ("document['writeln'](value)", "document.writeln"),
        ("el.innerHTML = value", "Element.innerHTML"),
        ("el['outerHTML'] += value", "Element.outerHTML"),
        ("el.insertAdjacentHTML('beforeend', value)", "Element.insertAdjacentHTML"),
        ("frame.srcdoc = html", "HTMLIFrameElement.srcdoc"),
        ("document.querySelector('iframe').attributes.srcdoc.nodeValue = html", "HTMLIFrameElement.attributes.srcdoc.nodeValue"),
        ("document.querySelector('iframe').attributes.srcdoc.textContent = html", "HTMLIFrameElement.attributes.srcdoc.textContent"),
        ("iframe.setAttribute('srcdoc', html)", "HTMLIFrameElement.setAttribute(srcdoc)"),
        ("el.onclick = code", "Element.onclick"),
        ("el['onerror'] = code", "Element.onerror"),
        ("el.setAttribute('onload', code)", "Element.setAttribute(onload)"),
        ("script.textContent = code", "HTMLScriptElement.textContent"),
        ("script['src'] = url", "HTMLScriptElement.src"),
        ("const s = document.createElement('script'); s.appendChild(document.createTextNode(code));", "HTMLScriptElement.appendChild(textNode)"),
        ("const s = document.createElement('script'); s.append(document.createTextNode(code));", "HTMLScriptElement.append(textNode)"),
        ("const s = document.createElement('script'); s.textContent = code;", "HTMLScriptElement.alias.textContent"),
        ("const s = document.createElement('script'); s.src = url;", "HTMLScriptElement.alias.src"),
        ("eval(value)", "eval"),
        ("window.eval(value)", "window.eval"),
        ("new Function(value)", "Function"),
        ("jQuery.globalEval(value)", "jQuery.globalEval"),
        ("eval.call(null, value)", "eval.call"),
        ("Reflect.construct(Function, [value])", "Reflect.construct(Function)"),
        ("setTimeout('run()', 5)", "setTimeout(string)"),
        ("setInterval(code, 5)", "setInterval(candidate)"),
        ("importScripts(url)", "importScripts"),
        ("import(moduleUrl)", "import(dynamic)"),
        ("new Worker(workerUrl)", "Worker(url)"),
        ("$.getScript(url)", "jQuery.getScript"),
        ("$.ajax({url, dataType: 'script'})", "jQuery.ajax(script)"),
        ("location.assign(url)", "Location.assign"),
        ("location.replace(url)", "Location.replace"),
        ("window.open(url)", "window.open"),
        ("navigation.navigate(url)", "Navigation.navigate"),
        ("location.href = url", "Location.href"),
        ("Object.assign(location, {href: url})", "Object.assign(location,href)"),
        ("anchor.href = url", "HTMLAnchorElement.href"),
        ("iframe['src'] = url", "HTMLIFrameElement.src"),
        ("form.action = url", "HTMLFormElement.action"),
        ("button.formAction = url", "HTMLButtonElement.formAction"),
        ("embed.src = url", "HTMLEmbedElement.src"),
        ("a.setAttribute('href', url)", "Element.setAttribute(href)"),
        ("object.data = url", "HTMLObjectElement.data"),
        ("new DOMParser().parseFromString(html, 'text/html')", "DOMParser.parseFromString(text/html)"),
        ("Document.parseHTMLUnsafe(html)", "Document.parseHTMLUnsafe"),
        ("el.setHTMLUnsafe(html)", "Element.setHTMLUnsafe"),
        ("range.createContextualFragment(html)", "Range.createContextualFragment"),
        ("el.insertAdjacentHTML('beforeend', html)", "Element.insertAdjacentHTML"),
        ("document.execCommand('insertHTML', false, html)", "Document.execCommand(insertHTML)"),
        ("$.parseHTML(html)", "jQuery.parseHTML"),
        ("$(el).find('.result').html(user)", "jQuery.html"),
        ("$(el).find('.result').eq(0).append(user)", "jQuery.append"),
        ("$(el).html(html)", "jQuery.html"),
        ("$(el).append(html)", "jQuery.append"),
        ("$(el).before(html)", "jQuery.before"),
        ("$(el).wrapInner(html)", "jQuery.wrapInner"),
        ("$(el).insertAfter(html)", "jQuery.insertAfter"),
        ("$(el).prop('innerHTML', html)", "jQuery.prop(innerHTML)"),
        ("$(html)", "jQuery.constructor(candidate)"),
        ("$(location.hash)", "jQuery.constructor(candidate)"),
        ("$compile(template)(scope)", "AngularJS.$compile"),
        ("WinJS.Utilities.setInnerHTMLUnsafe(el, html)", "WinJS.Utilities.setInnerHTMLUnsafe"),
        ("unsafeHTML(value)", "Lit.unsafeHTML"),
        ("unsafeSVG(value)", "Lit.unsafeSVG"),
        ("html`${unsafeStatic(value)}`", "Lit.unsafeStatic(template)"),
        ("<div dangerouslySetInnerHTML={{__html: value}} />", "React.dangerouslySetInnerHTML"),
        # compiled/minified React emits the object-property form, not JSX `=`
        ("{dangerouslySetInnerHTML:{__html:x}}", "React.dangerouslySetInnerHTML"),
        ("<div v-html=\"value\" />", "Vue.v-html"),
        ("Vue.compile(template)", "Vue.compile"),
        ("<div x-html=\"value\" />", "Alpine.x-html"),
        ("{@html value}", "Svelte.@html"),
        ("<div set:html={value} />", "Astro.set:html"),
        ("renderer.setProperty(node, 'innerHTML', value)", "Angular.Renderer2.setProperty(innerHTML)"),
        ("$sce.trustAsHtml(value)", "AngularJS.$sce.trustAsHtml"),
        ("Object.assign(el, {innerHTML: value})", "Object.assign(innerHTML,candidate)"),
    ],
)
def test_individual_site_signatures(snippet: str, site: str):
    hits = scan_sink_sites(snippet)["hits"]
    assert site in {hit["signature"] for hit in hits}, (site, hits)
    assert all(hit["start"] >= 0 and hit["end"] > hit["start"] for hit in hits)
    assert site in {hit["signature"] for hit in J.extract_signals(snippet, "https://app.example/app.js")["sink_sites"]}


# esbuild and Vite rewrite string literals to backticks, which is the form most
# of a real bundle corpus ships. A rule that only accepts ' and " misses it.
@pytest.mark.parametrize(
    ("snippet", "site"),
    [
        ("document[`writeln`](value)", "document.writeln"),
        ("el[`innerHTML`] = value", "Element.innerHTML"),
        ("el[`outerHTML`] += value", "Element.outerHTML"),
        ("el[`insertAdjacentHTML`](`beforeend`, html)", "Element.insertAdjacentHTML"),
        ("document.execCommand(`insertHTML`, false, html)", "Document.execCommand(insertHTML)"),
        ("new DOMParser().parseFromString(html, `text/html`)", "DOMParser.parseFromString(text/html)"),
        ("iframe.setAttribute(`srcdoc`, html)", "HTMLIFrameElement.setAttribute(srcdoc)"),
        ("iframe[`srcdoc`] = html", "HTMLIFrameElement[srcdoc]"),
        ("document.querySelector(`iframe`).attributes.srcdoc.value = html", "HTMLIFrameElement.attributes.srcdoc.value"),
        ("el[`onerror`] = code", "Element.onerror"),
        ("el.setAttribute(`onload`, code)", "Element.setAttribute(onload)"),
        ("el.setAttributeNS(ns, `onclick`, code)", "Element.setAttributeNS(onclick)"),
        ("script[`src`] = url", "HTMLScriptElement.src"),
        ("const s = document.createElement(`script`); s.textContent = code;", "HTMLScriptElement.alias.textContent"),
        ("const s = document.createElement(`script`); s.appendChild(document.createTextNode(code));", "HTMLScriptElement.appendChild(textNode)"),
        ("$.ajax({url, dataType: `script`})", "jQuery.ajax(script)"),
        ("location[`href`] = url", "Location.href"),
        ("window[`location`][`href`] = url", "Window[location][href]"),
        ("a.setAttribute(`href`, url)", "Element.setAttribute(href)"),
        ("el.setAttributeNS(ns, `xlink:href`, url)", "Element.setAttributeNS(xlink:href)"),
        ("iframe[`src`] = url", "HTMLIFrameElement.src"),
        ("$(el).prop(`innerHTML`, html)", "jQuery.prop(innerHTML)"),
        ("$(el).attr(`href`, url)", "jQuery.attr(href)"),
        ("renderer.setProperty(node, `innerHTML`, value)", "Angular.Renderer2.setProperty(innerHTML)"),
        # the compiled object-key form, which is what a built Vue or JSX app ships
        ("createVNode(`div`, {innerHTML: o.content})", "CompiledVNode.innerHTML"),
        ("f(`div`, {class: `title`, innerHTML: t.title}, null)", "CompiledVNode.innerHTML"),
        ('h("div", {"innerHTML": raw})', "CompiledVNode.innerHTML"),
        ("createVNode(`div`, {outerHTML: raw})", "CompiledVNode.outerHTML"),
        ("createVNode(`iframe`, {srcdoc: raw})", "CompiledVNode.srcdoc"),
    ],
)
def test_minified_backtick_and_compiled_site_signatures(snippet: str, site: str):
    hits = scan_sink_sites(snippet)["hits"]
    assert site in {hit["signature"] for hit in hits}, (site, hits)
    assert site in {hit["signature"] for hit in J.extract_signals(snippet, "https://app.example/app.js")["sink_sites"]}


@pytest.mark.parametrize(
    ("snippet", "absent"),
    [
        # a ternary reading the property is not a prop write; every `outerHTML:`
        # in the validation corpus was this shape
        ("const h = isRoot ? node.outerHTML : node.innerHTML;", "CompiledVNode.outerHTML"),
        ("buf += node.nodeType === 1 ? node.outerHTML : node.data;", "CompiledVNode.outerHTML"),
        ("const html = cond ? innerHTML : fallback;", "CompiledVNode.innerHTML"),
        ("el.innerHTML = value", "CompiledVNode.innerHTML"),
        ("const n = el.innerHTML.length;", "CompiledVNode.innerHTML"),
        ("render(iframe.srcdoc)", "CompiledVNode.srcdoc"),
    ],
)
def test_compiled_object_key_sites_reject_reads(snippet: str, absent: str):
    assert absent not in {hit["signature"] for hit in scan_sink_sites(snippet)["hits"]}


def test_literal_matching_rules_accept_every_string_delimiter():
    """Guard against a new rule re-introducing the quote-only class.

    A rule that spells out ``['\\"]`` instead of using the shared
    :data:`agents.js_literal_forms.QUOTE` silently misses the backtick form that
    dominates esbuild/Vite output, and nothing else in the suite would notice.
    """
    offenders = [item.signature for item in SITE_RULES if "['\\\"]" in item.pattern.pattern]
    assert offenders == []
    assert "`" in QUOTE


@pytest.mark.parametrize(
    ("snippet", "absent"),
    [
        ("document.write === callback", "document.write"),
        ("el.innerHTML === html", "Element.innerHTML"),
        ("el.onclick === handler", "Element.onclick"),
        ("el['onerror'] === code", "Element.onerror"),
        ("img.attributes.alt.nodeValue = value", "HTMLIFrameElement.attributes.srcdoc.nodeValue"),
        ("el.attributes.srcdoc.nodeValue = value", "HTMLIFrameElement.attributes.srcdoc.nodeValue"),
        ("script.textContent === code", "HTMLScriptElement.textContent"),
        ("div.textContent = code", "HTMLScriptElement.textContent"),
        ("document.createElement('div').appendChild(document.createTextNode(code))", "HTMLScriptElement.appendChild(textNode)"),
        ("obj.eval(value)", "eval"),
        ("obj.Function(value)", "Function"),
        ("setTimeout(callback, 5)", "setTimeout(string)"),
        ("new Worker('/fixed.js')", "Worker(url)"),
        ("$.ajax({url, dataType: 'json'})", "jQuery.ajax(script)"),
        ("location.href === url", "Location.href"),
        ("Object.assign(obj, {href: url})", "Object.assign(location,href)"),
        ("router.execCommand('insertHTML', false, html)", "Document.execCommand(insertHTML)"),
        ("link.href === url", "HTMLAnchorElement.href"),
        ("stylesheet.href = url", "HTMLAnchorElement.href"),
        ("frame.src === url", "HTMLIFrameElement.src"),
        ("new DOMParser().parseFromString(xml, 'text/xml')", "DOMParser.parseFromString(text/html)"),
        ("node.find('.result').html(user)", "jQuery.html"),
        ("$(el).find('.result').html()", "jQuery.html"),
        ("$(el).html()", "jQuery.html"),
        ("$(el).attr('innerHTML', html)", "jQuery.prop(innerHTML)"),
        ("node.append(html)", "jQuery.append"),
        ("other.wrapInner(html)", "jQuery.wrapInner"),
        ("$(el)", "jQuery.constructor(candidate)"),
        ("$(node)", "jQuery.constructor(candidate)"),
        ("$('#known-id')", "jQuery.constructor(candidate)"),
        ("Vue.compile('<p>fixed</p>')", "Vue.compile"),
        ("unsafeStatic(value)", "Lit.unsafeStatic(template)"),
        ("Object.assign(obj, {innerHTML: value})", "Object.assign(innerHTML,candidate)"),
        ("WinJS.Utilities.setInnerHTMLUnsafe === helper", "WinJS.Utilities.setInnerHTMLUnsafe"),
        ("$sce.getTrustedHtml(value)", "AngularJS.$sce.trustAsHtml"),
    ],
)
def test_individual_site_false_positives(snippet: str, absent: str):
    assert absent not in {hit["signature"] for hit in scan_sink_sites(snippet)["hits"]}


def test_jquery_constructor_candidates_do_not_lose_html_to_dom_wrappers():
    scan = scan_sink_sites("$(el);" * 9 + "$(html);")
    assert [site["signature"] for site in scan["hits"]] == ["jQuery.constructor(candidate)"]
    assert scan["truncated"] is False

def test_precompiled_handlebars_raw_interpolation_is_a_candidate_without_framework_name():
    snippet = ('var x=e.template({0:function(e,t,r,n,o){var a,i=e.lambda,l=e.lookupProperty;'
               'return "<span>"+(null!=(a=i(null!=t?l(t,"name"):t,t))?a:"")+"</span>"}});'
               '$(el).html(x(t));')
    sites = scan_sink_sites(snippet)["hits"]
    raw = [s for s in sites if s["signature"] == "Handlebars.compiledRawInterpolation(candidate)"]
    assert len(raw) == 1
    assert raw[0]["tier"] == "candidate"
    assert snippet[raw[0]["start"]:raw[0]["end"]].startswith('+(null!=(a=i(')
    assert "framework_template_candidate" in J.extract_signals(snippet, "https://app.example/app.js")["sinks"]
    assert "jQuery.html" in {s["signature"] for s in sites}

def test_precompiled_handlebars_escaped_and_partial_output_are_not_raw_field_candidates():
    snippet = ('var x=e.template({0:function(e,t,r,n,o){var a,i=e.lambda,s=e.escapeExpression,l=e.lookupProperty;'
               'return "<span>"+s(i(null!=t?l(t,"name"):t,t))+'
               '(null!=(a=e.invokePartial(l(n,"part"),t,{name:"part"}))?a:"")+"</span>"}});')
    assert not any(s["signature"] == "Handlebars.compiledRawInterpolation(candidate)"
                   for s in scan_sink_sites(snippet)["hits"])
    assert "framework_template_candidate" not in J.extract_signals(snippet, "https://app.example/app.js")["sinks"]

def test_raw_ternary_without_compiled_template_context_is_not_labeled_handlebars():
    snippet = 'el.innerHTML = "<span>"+(null!=(a=getValue(user))?a:"")+"</span>";'
    assert not any(s["signature"] == "Handlebars.compiledRawInterpolation(candidate)"
                   for s in scan_sink_sites(snippet)["hits"])

def test_compiled_raw_candidate_cap_reports_actual_overflow():
    prefix = 'x.template({0:function(x,t){var a,l=x.lookupProperty;return "<p>"+'
    raw = '(null!=(a=l(t,"name"))?a:"")'
    exactly_two = prefix + '+'.join([raw] * 2) + '}});'
    assert scan_sink_sites(exactly_two + 'const unrelated = null;', per_rule=2)["truncated"] is False
    assert scan_sink_sites(prefix + '+'.join([raw] * 3) + '}});', per_rule=2)["truncated"] is True

@pytest.mark.parametrize("body", [
    'return "<p>"+(null!=(a=s(l(t,"name")))?a:"")',  # s=e.escapeExpression
    'return foo("<p>"+(null!=(a=l(t,"name"))?a:""))',
    'return "<p>"+(null!=(a=l(t,"name"))?b:"")+tail? a:""',
])
def test_compiled_raw_candidate_rejects_non_direct_or_escaped_output(body: str):
    snippet = ('x.template({0:function(x,t){var a,l=x.lookupProperty,s=x.escapeExpression;'
               + body + '}});')
    assert not any(s["signature"] == "Handlebars.compiledRawInterpolation(candidate)"
                   for s in scan_sink_sites(snippet)["hits"])

def test_compiled_raw_candidate_does_not_leak_beyond_template():
    snippet = ('x.template({0:function(x,t){var a,l=x.lookupProperty;return "<p>"}});'
               'el.innerHTML = "<p>"+(null!=(a=l(t,"name"))?a:"");')
    assert not any(s["signature"] == "Handlebars.compiledRawInterpolation(candidate)"
                   for s in scan_sink_sites(snippet)["hits"])

def test_compiled_raw_candidate_ignores_return_word_in_comment():
    snippet = ('x.template({0:function(x,t){var a,l=x.lookupProperty;/* return */'
               'var buf="<p>"+(null!=(a=l(t,"name"))?a:"");return buf}});')
    assert not any(s["signature"] == "Handlebars.compiledRawInterpolation(candidate)"
                   for s in scan_sink_sites(snippet)["hits"])

def test_compiled_raw_candidate_ignores_delimiters_in_comment():
    snippet = ('x.template({0:function(x,t){var a,l=x.lookupProperty;'
               '/*}*/ return /*(*/ "<p>"+(null!=(a=l(t,"name"))?a:"")}});')
    assert "Handlebars.compiledRawInterpolation(candidate)" in {
        site["signature"] for site in scan_sink_sites(snippet)["hits"]}

def test_compiled_raw_candidate_excludes_discarded_nested_function_return():
    snippet = ('x.template({0:function(x,t){var a,l=x.lookupProperty;'
               'return "<p>"+(function(){return "<b>"+'
               '(null!=(a=l(t,"name"))?a:"")},"</p>")}});')
    assert not any(site["signature"] == "Handlebars.compiledRawInterpolation(candidate)"
                   for site in scan_sink_sites(snippet)["hits"])

def test_compiled_raw_candidate_ignores_return_inside_regex_literal():
    snippet = ('x.template({0:function(x,t){var a,l=x.lookupProperty,r=/return /,'
               'buf="<p>"+(null!=(a=l(t,"name"))?a:"");return "<p>"}});')
    assert not any(site["signature"] == "Handlebars.compiledRawInterpolation(candidate)"
                   for site in scan_sink_sites(snippet)["hits"])

def test_compiled_raw_candidate_ignores_regex_delimiters_before_real_return():
    snippet = ('x.template({0:function(x,t){var a,l=x.lookupProperty,r=/[}/]/;'
               'return "<p>"+(null!=(a=l(t,"name"))?a:"")}});')
    assert "Handlebars.compiledRawInterpolation(candidate)" in {
        site["signature"] for site in scan_sink_sites(snippet)["hits"]}

def test_compiled_raw_candidate_excludes_discarded_comma_expression():
    snippet = ('x.template({0:function(x,t){var a,l=x.lookupProperty;'
               'return "<p>"+(null!=(a=l(t,"name"))?a:""),"<p>"}});')
    assert not any(site["signature"] == "Handlebars.compiledRawInterpolation(candidate)"
                   for site in scan_sink_sites(snippet)["hits"])

@pytest.mark.parametrize("body", [
    'return "<p>"/* +(null!=(a=l(t,"name"))?a:"") */ +"</p>"',
    'return "<p>+(null!=(a=l(t,\\"name\\"))?a:\\"\\")</p>"',
])
def test_compiled_raw_candidate_rejects_non_code_tokens(body: str):
    snippet = 'x.template({0:function(x,t){var a,l=x.lookupProperty;' + body + '}});'
    assert not any(site["signature"] == "Handlebars.compiledRawInterpolation(candidate)"
                   for site in scan_sink_sites(snippet)["hits"])


def test_script_alias_stops_at_rebinding():
    shadowed = 'const s = document.createElement("script"); { const s = document.createElement("div"); s.textContent = user; }'
    reassigned = 'const s = document.createElement("script"); s = document.createElement("div"); s.appendChild(document.createTextNode(user));'
    parameter = 'const s = document.createElement("script"); function render(s) { s.textContent = user; }'
    arrow = 'const s = document.createElement("script"); const render = (s) => { s.textContent = user; };'
    expression_arrow = 'const s = document.createElement("script"); const render = s => s.textContent = user;'
    first_param = 'const s = document.createElement("script"); const render = (s, x) => { s.textContent = user; };'
    middle_param = 'const s = document.createElement("script"); const render = (x, s, y) => { s.textContent = user; };'
    first_param_expression = 'const s = document.createElement("script"); const render = (s, x) => s.textContent = user;'
    middle_param_expression = 'const s = document.createElement("script"); const render = (x, s, y) => s.textContent = user;'
    object_method = 'const s = document.createElement("script"); const o = { f(s) { s.textContent = user; } };'
    class_method = 'const s = document.createElement("script"); class C { f(x, s) { s.textContent = user; } }'
    inner_reassignment = 'const s = document.createElement("script"); { s = document.createElement("div"); } s.textContent = user;'
    uninitialized = 'const s = document.createElement("script"); { let s; s.textContent = user; }'
    property_receiver = 'const s = document.createElement("script"); obj.s.textContent = user;'
    catch_parameter = 'const s = document.createElement("script"); try {} catch (s) { s.textContent = user; }'
    block_local = 'const s = document.createElement("div"); { const s = document.createElement("script"); } s.textContent = user;'
    empty_arrow = 'const s = document.createElement("script"); const f = () => { s.textContent = user; };'
    for snippet in (shadowed, reassigned, parameter, arrow, expression_arrow, first_param, middle_param,
                    first_param_expression, middle_param_expression, object_method, class_method,
                    inner_reassignment, uninitialized, property_receiver, catch_parameter, block_local, empty_arrow):
        assert not any(site["family"] == "script_alias_candidate" for site in scan_sink_sites(snippet)["hits"])


def test_script_alias_straight_line_only():
    snippet = 'const s = document.createElement("script"); s.textContent = user; s.src = url;'
    sites = [site for site in scan_sink_sites(snippet)["hits"] if site["family"] == "script_alias_candidate"]
    assert len(sites) == 2
    assert {site["signature"] for site in sites} == {"HTMLScriptElement.alias.textContent", "HTMLScriptElement.alias.src"}
    assert sites[0]["start"] == snippet.index("s.textContent")


def test_site_output_is_bounded_and_deterministic():
    text = "document.write(value);" * 1000 + "el.innerHTML = value;"
    first = scan_sink_sites(text, max_hits=6, per_rule=3)
    assert first == scan_sink_sites(text, max_hits=6, per_rule=3)
    assert first["truncated"] is True
    assert len(first["hits"]) <= 6
    assert [h["start"] for h in first["hits"]] == sorted(h["start"] for h in first["hits"])
    assert len({rule.signature for rule in SITE_RULES}) == len(SITE_RULES)
    assert all(h["tier"] in {"html", "code", "url", "candidate"} for h in first["hits"])


def test_sites_within_budget_are_all_kept_and_not_reported_capped():
    """Dedupe is budget allocation, not filtering: with slots to spare, nothing goes."""
    text = ";".join(f"el{index}.innerHTML = value" for index in range(8))
    scan = scan_sink_sites(text, per_rule=8)
    assert len([h for h in scan["hits"] if h["signature"] == "Element.innerHTML"]) == 8
    assert scan["truncated"] is False


def test_over_budget_near_identical_writes_share_one_slot():
    vendor = ";".join(f"bar.button{index}.innerHTML = label{index}" for index in range(12))
    app = ';o.value.innerHTML = Array.isArray(e) ? e.join(", ") : ""'
    scan = scan_sink_sites(vendor + app, per_rule=4, region_size=1_000_000)
    kept = [h for h in scan["hits"] if h["signature"] == "Element.innerHTML"]
    # Twelve `I.I.I=I` writes collapse into one slot, so the differently shaped
    # application write is not starved out of the remaining three.
    assert len(kept) == 2
    assert kept[-1]["start"] == (vendor + app).index(".innerHTML", len(vendor))
    assert scan["truncated"] is True


# Five distinct write shapes, so folding cannot collapse them and the test
# measures the spread rather than the dedupe.
_SHAPES = ("= value", "= `static`", "= render(user)", "= prefix + user", "= flag ? a : b")


def test_retained_sites_spread_across_regions_instead_of_the_first_one():
    region = 600
    head = ";".join(f"node{index}.innerHTML {shape}" for index, shape in enumerate(_SHAPES))
    filler = "/*" + "x" * (region - len(head) - 4) + "*/"
    later = ";".join(f"late{index}.innerHTML {shape}" for index, shape in enumerate(_SHAPES[:2]))
    text = head + filler + later
    assert len(head + filler) == region

    spread = scan_sink_sites(text, per_rule=4, region_size=region)
    kept = [hit["start"] for hit in spread["hits"] if hit["signature"] == "Element.innerHTML"]
    assert len(kept) == 4
    # One hit per region per pass, so the later region keeps pointers instead of
    # every slot going to the chatty head.
    assert len([start for start in kept if start >= region]) == 2
    assert spread["truncated"] is True

    # Treating the whole artifact as one region is the starvation this replaces.
    single = scan_sink_sites(text, per_rule=4, region_size=len(text) + 1)
    assert all(hit["start"] < region for hit in single["hits"] if hit["signature"] == "Element.innerHTML")


def test_sink_site_region_size_must_be_positive():
    with pytest.raises(ValueError):
        scan_sink_sites("el.innerHTML = value", region_size=0)


def test_site_offsets_reference_original_text():
    snippet = "before\ndocument.write(value)\nafter"
    hits = scan_sink_sites(snippet)["hits"]
    hit = next(h for h in hits if h["signature"] == "document.write")
    assert snippet[hit["start"]:hit["end"]].startswith("document.write")
    assert hit["start"] == len("before\n")


def test_source_map_packet_rows_carry_individual_sites(tmp_path: Path):
    record = J.JsRecord(url="https://app.example/app.js", status=200, content_type="text/javascript", byte_count=10, sha256="a" * 64, artifact_path=str(tmp_path / "app.js"))
    modules = [{"source_index": 0, "source": "src/widget.js", "source_root": "", "source_label": "src/widget.js", "has_content": True, "content": "document.write(value);"}]
    rows, _packets, _budget = J.write_source_map_modules(root=tmp_path, source_maps_dir=tmp_path / "maps", record=record, source_map_sha256="b" * 64, modules=modules, chunk_size=500, chunk_overlap=0, module_limit=10, max_packets=10, max_expanded_bytes=10000)
    assert rows[0]["sink_sites"][0]["signature"] == "document.write"
    assert rows[0]["sink_sites"][0]["start"] == 0
    assert rows[0]["sink_sites_truncated"] is False
    packet = Path(rows[0]["packet_paths"][0]).read_text()
    assert "document.write [html] at char 0" in packet
    assert json.loads(json.dumps(rows))[0]["module_path"].endswith(".js")


def _run_offline_inventory(tmp_path: Path, body: bytes, *extra: str, expected: int = 0) -> dict:
    url = "https://app.example.com/static/app.js"
    tmp_path.mkdir(parents=True, exist_ok=True)
    js_list = tmp_path / "jsfiles.txt"
    js_list.write_text(url + "\n", encoding="utf-8")
    with patch.object(J, "http_get", return_value=(body, 200, "application/javascript")):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(js_list),
            "--target-host", "example.com", "--output-root", str(tmp_path / "out"),
            "--library-root", str(tmp_path / "library"), "--run-id", "site-cap",
            "--chunk-size", "200", "--chunk-overlap", "0", *extra,
        ]) == expected
    return json.loads((tmp_path / "out" / "metadata.jsonl").read_text().splitlines()[0])


def test_inventory_sink_site_limits_are_tunable_from_the_cli(tmp_path: Path):
    # Distinct write shapes, so this measures the limits rather than the dedupe.
    body = ";".join(f"node{index}.innerHTML {shape}"
                    for index, shape in enumerate(_SHAPES + ("= o.k",))).encode()

    default = _run_offline_inventory(tmp_path / "default", body)
    assert len([s for s in default["sink_sites"] if s["signature"] == "Element.innerHTML"]) == 6
    assert default["sink_sites_truncated"] is False

    tightened = _run_offline_inventory(tmp_path / "tight", body, "--sink-per-rule", "2", expected=3)
    assert len([s for s in tightened["sink_sites"] if s["signature"] == "Element.innerHTML"]) == 2
    assert tightened["sink_sites_truncated"] is True

    capped = _run_offline_inventory(tmp_path / "capped", body, "--sink-max-hits", "1", expected=3)
    assert len(capped["sink_sites"]) == 1
    assert capped["sink_sites_truncated"] is True


def test_inventory_rejects_non_positive_sink_site_limits(tmp_path: Path):
    js_list = tmp_path / "jsfiles.txt"
    js_list.write_text("https://app.example.com/static/app.js\n", encoding="utf-8")
    for flag in ("--sink-per-rule", "--sink-max-hits"):
        with pytest.raises(SystemExit) as caught:
            J.main(["inventory", "demo", "--input", str(js_list), "--target-host", "example.com",
                    "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
                    flag, "0"])
        assert "sink-site limits must be positive" in str(caught.value)


def test_offline_inventory_persists_site_offsets_and_packet_route(tmp_path: Path):
    url = "https://app.example.com/static/app.js"
    js_list = tmp_path / "jsfiles.txt"
    js_list.write_text(url + "\n", encoding="utf-8")
    body = b"const x = location.hash; document.write(x); window.open(x);"
    with patch.object(J, "http_get", return_value=(body, 200, "application/javascript")):
        assert J.main([
            "inventory", "demo", "--source-map-wayback", "off", "--input", str(js_list), "--target-host", "example.com",
            "--output-root", str(tmp_path / "out"), "--library-root", str(tmp_path / "library"),
            "--run-id", "site-unit", "--chunk-size", "200", "--chunk-overlap", "0",
        ]) == 0
    metadata = [json.loads(line) for line in (tmp_path / "out" / "metadata.jsonl").read_text().splitlines()]
    row = metadata[0]
    sites = row["sink_sites"]
    assert {site["signature"] for site in sites} >= {"document.write", "window.open"}
    assert row["sink_sites_truncated"] is False
    assert row["signal_counts"]["sink_sites"] == len(sites)
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert manifest["sink_site_hits"] == len(sites)
    assert manifest["sink_site_capped_artifacts"] == 0
    original = body.decode()
    assert all(original[site["start"]:site["end"]] for site in sites)
    packet = next((tmp_path / "out" / "packets").glob("*.md")).read_text()
    assert "Individual XSS Sink Review Sites" in packet
    assert "document.write [html]" in packet
    assert "window.open [url]" in packet


# --- jQuery receiver coverage (2026-12-09) -----------------------------------
# The jQuery rules required an inline `$(...)` head, so a jQuery object held in a
# variable matched nothing. On one 1,621-body corpus 106 files had a jQuery-style
# HTML write and reported zero jQuery.* signatures; a storefront login bundle's
# `t.html(i.fields[e])` - a server validation error written as HTML - was missed.

@pytest.mark.parametrize(
    ("snippet", "site"),
    [
        # the exact shape that was missed
        ("var t = $('.x'); t.html(i.fields[e]);", "jQuery.html(receiver)"),
        ("var n = $('#a'); n.wrapInner(payload);", "jQuery.wrapInner(receiver)"),
        ("var n = $('#a'); n.wrapAll(payload);", "jQuery.wrapAll(receiver)"),
        ("var n = $('#a'); n.wrap(payload);", "jQuery.wrap(receiver)"),
        ("var n = $('#a'); n.replaceWith(payload);", "jQuery.replaceWith(receiver)"),
        # a chained call outside the old traversal allowlist
        ("$('.send-email-btn').empty().html(payload)", "jQuery.html"),
        ("$('#a').not('.b').siblings().html(payload)", "jQuery.html"),
    ],
)
def test_jquery_receiver_sites(snippet: str, site: str):
    assert site in {hit["signature"] for hit in scan_sink_sites(snippet)["hits"]}


@pytest.mark.parametrize(
    "snippet",
    [
        # DOM / Set / FormData lookalikes: these are why append, prepend, after,
        # before, add, insertBefore and insertAfter are NOT bare-receiver rules.
        "var fd = new FormData(); fd.append('a', b); $('#q');",
        "var s = new Set(); s.add(x); $('#q');",
        "var el = document.body; el.append(node); $('#q');",
        "var el = document.body; el.prepend(node); $('#q');",
        "parent.insertBefore(node, ref); $('#q');",
        # `.html()` with no argument is a READ, not a write
        "var t = $('.x'); var v = t.html();",
        "var h = $j('#hit-template').html() != undefined;",
    ],
)
def test_jquery_receiver_rejects_non_sinks(snippet: str):
    sigs = {hit["signature"] for hit in scan_sink_sites(snippet)["hits"]}
    assert not any(s.startswith("jQuery.") for s in sigs), sigs


def test_jquery_bare_receiver_needs_jquery_in_the_artifact():
    """A bare receiver is only a jQuery lead if the artifact ships jQuery."""
    without = "var t = obj; t.html(x);"
    assert not any(s["signature"].startswith("jQuery.")
                   for s in scan_sink_sites(without)["hits"])
    with_jq = "var $ = jQuery; var t = $('.x'); t.html(x);"
    assert "jQuery.html(receiver)" in {s["signature"]
                                       for s in scan_sink_sites(with_jq)["hits"]}


def test_sink_defaults_are_uncapped():
    """A census must not silently drop sites: the defaults dropped 856 of 4,242."""
    text = ";".join(f"el{i}.innerHTML = v{i}" for i in range(500))
    scan = scan_sink_sites(text)
    assert scan["truncated"] is False
    assert sum(h["signature"] == "Element.innerHTML" for h in scan["hits"]) == 500


@pytest.mark.parametrize("snippet", [
    "var $ = jQuery; t.serverErrorEl.html(t.serverError);",
    "var e = jQuery; e('#x').addClass('y').find('p').html(z);",
    "var $ = jQuery; (a.length ? a : b).html(r.price);",
    "var $j = jQuery.noConflict(); $j(name).html($j('.tpl').html());",
    "$j('#keyword').html(response);",
])
def test_html_write_is_seen_on_any_jquery_receiver(snippet: str):
    sites = [site["signature"] for site in scan_sink_sites(snippet)["hits"]]
    assert len(sites) == 1 and sites[0].startswith("jQuery.html")


@pytest.mark.parametrize("snippet", [
    "$('#q'); n += this.renderer.html(token); r = this.tokenizer.html(src);",
    "$('#q'); return o.wrap(function(e){for(;;)switch(e.prev=e.next){case 0:}});",
    "$('#q'); return regeneratorRuntime.wrap((function(e){for(;;)switch(e.prev=e.next){case 0:}}));",
    # `e$(` is a minified name, so nothing here says the file has jQuery
    "e$(1); t.html(a);",
])
def test_lookalikes_of_jquery_writes_are_not_sites(snippet: str):
    assert not [site for site in scan_sink_sites(snippet)["hits"] if site["signature"].startswith("jQuery.")]


@pytest.mark.parametrize(("snippet", "site"), [
    ('e.\u0275\u0275property("innerHTML",e.\u0275\u0275pipeBind2(3,3,i.label,"html"),e.\u0275\u0275sanitizeHtml)', "Angular.compiledBinding(innerHTML)"),
    ("Nm$2(`innerHTML`,e.headline,CI$3)", "Angular.compiledBinding(innerHTML)"),
    ('a("id",i.id)("innerHTML",i.name,s)', "Angular.compiledBinding(innerHTML)"),
    ("e.setProperty(r, 'innerHTML', css)", "Angular.Renderer2.setProperty(innerHTML)"),
    ("$.html(node, () => value)", "Svelte5.$.html"),
    ("frame.contentDocument.write(page)", "contentDocument.write"),
    ("document.implementation.createHTMLDocument('')", "Document.createHTMLDocument"),
])
def test_framework_writes_are_seen_after_the_build(snippet: str, site: str):
    assert site in {hit["signature"] for hit in scan_sink_sites(snippet)["hits"]}


@pytest.mark.parametrize("snippet", [
    'x.attr("innerHTML", y)', 'x.setAttribute("innerHTML", y)', 'p(createSimpleExpression(`innerHTML`, !0, l))',
    'style.setProperty("--x", "innerHTML")',
])
def test_other_calls_naming_innerhtml_are_not_bindings(snippet: str):
    assert scan_sink_sites(snippet)["hits"] == []
