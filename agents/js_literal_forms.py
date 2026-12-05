"""Regex fragments for JavaScript literal forms that survive minification.

A signature written against hand-authored source misses the shape a bundler
actually ships. Two normalizations matter enough to own in one place:

* esbuild and Vite rewrite string literals to **backticks**, so a rule that
  only accepts ``'`` and ``"`` never sees the dominant minified form.
* Build-compiled Vue and JSX emit a dangerous DOM property as an **object key**
  in vnode props (``createVNode("div", {innerHTML: value})``) instead of an
  assignment, so a rule that requires ``=`` never sees it at all.

Every literal-matching rule in :mod:`agents.xss_sink_sites`,
:mod:`agents.xss_source_sites` and ``js_analyzer.SINK_KEYWORDS`` points at the
fragments here so the accepted forms cannot drift apart again.

A lookahead that means "this argument is *not* a literal" needs the same three
delimiters; those spell the class out inline next to the lookahead they guard.
"""
from __future__ import annotations

# One JavaScript string-literal delimiter: single quote, double quote, backtick.
QUOTE = r"['\"`]"
# One character of a string literal's body, for a bounded "until the closing
# delimiter" match. Excluding the backtick matters as much as accepting it: a
# body class that still allows backticks runs past the end of a minified literal.
NOT_QUOTE = r"[^'\"`]"


def object_key(name: str) -> str:
    """Match ``name`` used as an object property key, quoted or bare.

    Requires an opening ``{`` or a preceding ``,`` so a property key is not
    confused with the ternary form ``cond ? innerHTML : other``.
    """
    return rf"[{{,]\s*(?:{name}|{QUOTE}(?:{name}){QUOTE})\s*:"
