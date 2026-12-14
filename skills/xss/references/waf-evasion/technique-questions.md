# XSS Filter Technique Questions

Read this when a filtered representation passes and the question is which later parser gives it executable meaning.

This is an on-demand **XSS consumer question matrix**, not a required mutation
sequence. General inspection, routing, normalization, exception, and challenge
questions live in `waf`'s `references/core-mechanisms.md`; this file doesn't
repeat them. For an XSS candidate, ask which later parser grants executable
meaning, whether the victim flow can carry it, and what negative control would
falsify the claim. The XSS lane owns browser proof, and the live policy owns
pace and stop decisions.

| Observed difference | Candidate family to derive | Minimum discriminating check | Invalid shortcut |
| --- | --- | --- | --- |
| A shared WAF representation passes, but the browser sees different syntax | HTML reference, JS/JSON/CSS escape, later HTML parse or DOM insertion | Find the first browser parse that gives the final value executable grammar | Treat an HTML entity in plain text (`&lt;`) or a Unicode lookalike as an HTML tag delimiter in the same parse. |
| HTML attribute or raw-text sink | Quote and ASCII separator grammar, raw-text closer, namespace/parser repair | Parse delivered markup in the claimed browser; compare DOM attribute/value and event binding | Infer an executable handler from a surviving attribute *name* alone. |
| Script, JSON island, template literal or URL sink | Grammar-matched boundary, scheme or parser normalization, later DOM reparse | Observe both the source string and the final browser operation, with delivered CSP | Substitute a generic `<script>` payload into any context. |
| Framework/renderer post-processes filtered text | Trusted HTML wrapper, template compilation, Markdown, mutation XSS, DOM-derived property | Reproduce the exact post-filter consumer and compare before/after DOM | Generalize a historical library bypass to a current version. |
| HTML is sanitized before later browser parsing | Sanitizer tree mutation, namespace, framework template compilation | Compare post-sanitizer markup with the delivered DOM under the deployed version and CSP | Call sanitizer acceptance browser execution. |
| An alternate ingress succeeds only in a tester-crafted request | Victim-reachable request construction and delivery | Reproduce the representation in the intended victim flow; otherwise report the self-only boundary | Treat a 200 on a crafted transport as proof of victim delivery. |

A reject-on-match application filter and a sanitizer that rewrites output are
separate branches. If the filter and the final consumer see the same decoded
value and grammar, stop renaming equivalent strings. Look instead at what the
filter doesn't read: a new route, a parameter it excludes, a later consumer, or
a parser stage, but only when evidence points to one. If the source is DOM-only and the
WAF never sees it, go back to `dom-xss` instead of trying edge encodings.

## Worked reasoning pattern (abstract, not a reusable payload)

A controlled JSON value is blocked in one byte encoding, but an accepted
alternate transport reaches the origin unchanged. That supports an
**inspection-versus-origin decoding** hypothesis. Before building XSS syntax,
establish (a) that the selected JSON field reaches an HTML-parsing or script
consumer and (b) that a victim-reachable caller can send the alternate
transport. If only a tester-crafted request can, the result may prove a filter
differential and self-only execution without proving victim delivery. Keep
those claims apart.

## Where related detail lives

Each of these is linked from its own skill:

- Parser/code-point details: `references/payload-engineering/parser-stage-character-variants.md` in the `xss` skill (load with `skill_view(name='xss', file_path='references/payload-engineering/parser-stage-character-variants.md')`).
- Initial XSS context ideas: `references/payload-selection.md` in the `xss` skill (load with `skill_view(name='xss', file_path='references/payload-selection.md')`).
- General WAF mechanism/source links: `references/core-mechanisms.md` in the `waf` skill (load with `skill_view(name='waf', file_path='references/core-mechanisms.md')`).
- XSS rule/browser/sanitizer links: `references/waf-evasion/vendor-and-mechanism-sources.md` in the `xss` skill (load with `skill_view(name='xss', file_path='references/waf-evasion/vendor-and-mechanism-sources.md')`).
- Exact target payloads/responses: the XSS Attempts stream, **not** a public
  ResearchMap card or a copied corpus in this skill.
