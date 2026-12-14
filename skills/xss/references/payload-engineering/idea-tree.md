# XSS Idea Tree — Choose a Consumer, Then a Branch

Read this when a mapped source, sink, surprising transform, or research clue suggests another mechanism and you want to pick which leaf note fits.

It's a navigation aid for a warm path or a concrete source/sink question, not
an instruction to test every leaf. Use it after `xss` and the observed
reflected/stored/DOM/blind lane. The selected lane keeps authorization,
execution proof, cleanup, and closure; `attempt-recording-policy` owns the exact
per-probe writer, and `references/lifecycle.md` owns later-consumer lineage.

```text
controlled source OR plausible consumer OR unexpected transform/clue
  └─ trace possible feeders/interpreters; check reachability to interpret results
       ├─ value changed across check/parse? → mechanism-ideation.md
       │    └─ actual decode/normalization? → parser-stage-character-variants.md
       ├─ client interprets text/config/media? → client-interpreters.md
       ├─ message, derived data or model output? → derived-consumers.md
       ├─ CSP/Trusted Types/sanitizer/filter is the acting control? → defense-edges.md
       ├─ unlisted/surprising mechanism? → owning XSS lane + exploratory queue
       └─ no controlled source, reachable consumer or owned fixture?
            → retain the idea with its missing link; do not claim a bypass
```

| Observed signal | Useful starting leaf and question (not an exclusive route) |
| --- | --- |
| Sanitized markup, separately checked fields, URL validator, DOM structure, later HTML parse | `references/payload-engineering/mechanism-ideation.md`: which **observed** transform changes the interpreter's input? Keep mXSS separate from application concatenation. |
| Encoding, case, Unicode, entity, charset or double-decode claim | `references/payload-engineering/parser-stage-character-variants.md`: which real decoder/normalizer runs before the final grammar? |
| Client template compiler, custom element, SVG/XML, CSS-to-script, import map, worker, WASM, MIME-sniffed document or developer-only view | `references/payload-engineering/client-interpreters.md`: what component actually evaluates the controlled value, and how does a victim reach it? |
| `postMessage`, event stream, GraphQL error, AI/Markdown output, prototype-sensitive object or later export | `references/payload-engineering/derived-consumers.md`: trace controlled field → handler/transform → render sink; don't mistake an upstream API or model for execution. |
| CSP, nonce/cache, Trusted Types, sanitizer configuration, WAF or polymorphic candidate | `references/payload-engineering/defense-edges.md`: find the delivered/acting policy and tell a changed representation apart from an executable browser result. |

These leaves live under `skills/xss/references/payload-engineering/`, and the
`xss` skill links each one directly. To open one by name,
use `skill_view(name='xss', file_path='references/payload-engineering/<leaf>.md')`.

Keep several materially different explanations of the same observation open,
and explore leaves together or in any order the clues suggest. The tree's
headings aren't a checklist, an idea quota, or a fence around new mechanisms.
An inert comparison narrows only the tested edge, not sibling feeders,
consumers, or untried interpretations. For an unlisted mechanism or an
unexpected result, go back to the selected XSS lane and its exploratory queue,
and record missing links instead of inventing execution. Prioritize live probes
by information gain and inherited testing limits, not by leaf count.
`references/technology-research.md` retrieves a bounded card for an observed
library or configuration; reusable source claims go to ResearchMap, target
facts to MapStore, and exact probes to canonical Attempts.

The upstream Advanced-XSS README inspired the *questions*, not the payloads.
`docs/xss-idea-tree.md` has the pinned-source intake audit, excluded examples,
and a human-readable full tree. A research lead is not a validated bypass on
this or any target.
