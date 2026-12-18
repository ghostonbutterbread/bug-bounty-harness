# Sanitizer Library

Read this when a sanitizer or HTML/markdown renderer library is named in the target's JS, a bundle, a package manifest, or a response.

**Policy:** `injection-testing-policy` owns sanitizer, filter, and parser-split
testing; load it before the first deliberate probe. The selected XSS lane still
owns proof.

The findable bug is almost never the library itself. It's the configuration
(what the sanitizer is told to allow), the sink the output reaches (which it
never sees), or an edit made after sanitizing.

## Related terms

- DOMPurify bypass
- mXSS / mutation XSS
- sanitizer config foot-gun
- sink-contract change
- HTML renderer / markdown renderer XSS

## Detection keywords

```text
DOMPurify, purify.min.js, sanitize(, sanitize-html, xss(, filterXSS,
marked.parse, markdown-it, showdown, snarkdown, interweave,
html-react-parser, dangerouslySetInnerHTML, sanitizeHtml, createDOMPurify,
ADD_ATTR, ADD_TAGS, SAFE_FOR_TEMPLATES, SAFE_FOR_XML, ALLOWED_URI_REGEXP,
ALLOW_UNKNOWN_PROTOCOLS, CUSTOM_ELEMENT_HANDLING, IN_PLACE, WHOLE_DOCUMENT
```

## Try

1. **Pin the version before anything else.** Read it out of the bundle
   (`version="…"`, the package manifest, or the file's own banner). A CVE fixed
   at or below the deployed version isn't a lead. Current releases close every
   class the upstream catalogue documents, so the findable bug is usually the
   configuration, the sink contract, or the framework path that consumes the
   output. When the library or framework is the named control, first check
   `<lane-root>/xss/harnesses/README.md` for an existing harness and iterate on
   it; otherwise pull the exact shipped code and version and run it offline in
   a durable harness under `<lane-root>/xss/harnesses/<control-id>/` with each
   run's outputs in `runs/<run-id>/` there. Record the harness (own README plus
   the lane index row) and link it on the control card. When to build: the
   shipped library or framework path blocks the candidate and live testing
   cannot separate configuration/sink behavior from the code itself; don't
   build one from a black box you cannot extract.
2. **Read the call site, not just the import.** Find every `sanitize(` and
   record the options object. Each non-default flag needs a reason: does it
   widen tags or attributes, change URI validation, change the output type,
   change the parsing namespace or media type, disable DOM-clobbering
   protection, or let output reach another interpreter?
3. **Follow the return value to its sink.** This is where the findable bug
   lives. Sanitized output is safe only for the context it was tested for. Flag
   any of: `script.text = clean`, `clean` concatenated into an inline handler or
   a JS string, `setAttribute(…, clean)`, `svgEl.innerHTML = clean`, `clean`
   passed to a template engine, or `clean` re-wrapped in a rawtext/RCDATA
   element (`style`, `textarea`, `title`, `xmp`, `noembed`, `noscript`). Also
   check where else the same raw value goes: a view or field that skips the
   sanitizer entirely.
4. **Check for post-sanitize modification.** If the app edits, wraps, or
   re-serializes the string after `sanitize()` returns, that's an application
   composition bug, not a library bypass, and it's reportable.
5. **Test the live DOM, not the string.** Insert through the app's own sink and
   query the result (`querySelector('[onerror]')`, script nodes, `javascript:`
   in navigable attributes). A substring check on the returned string proves
   nothing.

Upstream catalogue of attack classes, defensive invariants, and per-class fix
versions: fetch the **raw markdown**, not the HTML page, and read it in ranges:
`https://raw.githubusercontent.com/wiki/cure53/DOMPurify/Attack-Classes-%26-Bypass-History.md`

## Proof

Controlled input reaches a live executable node or navigable `javascript:` URL
through the application's own sink, reproduced in a named browser and version.
Name which link in the chain failed: config, sink contract, post-sanitize
modification, or library.

## Stop

No reachable consumer for the sanitized output, and every writer and later
renderer your access can reach is tested. A library that holds on one sink or
renderer is a fact about that edge, not the surface. Historical payload shapes are
stale on their own: browsers now escape `<` and `>` inside attribute values, so
attribute-smuggled closing tags (`<p title="</textarea>…">`) no longer break out
on current engines. Verify any catalogue payload in the target's browser before
treating it as a candidate.
