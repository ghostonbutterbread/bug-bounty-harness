# XSS Payload Engineering

Read this when a plausible executable consumer exists and you're selecting the first proof payload or the next family after a non-fire, after `xss` and the selected lane.

**Contents:**
- Capability profile, and which leaf note to read next
- Candidate queues: context-directed, exploratory
- Defense and research routing
- Completion

This turns observations (context, primitives, transforms, browser, framework,
defenses) into candidate payload families. A payload corpus is never an
exhaustive ceiling, and nothing here makes a vulnerability claim without
browser proof.

## Capability profile

Build this compact profile and keep it current while you test:

```text
source and render/sink context
surviving, blocked, escaped, and normalized primitives
encoding/decode and browser-reparse stages
framework, renderer, sanitizer/trust boundary, and CSP
edge/WAF versus origin behavior
raw HTTP versus browser result
delivered content type/disposition and the representation it selects
current consumer and any later-consumer branch
```

Use it to answer: **what language can this input still speak, and which
executable consumer could interpret it?**

If a live browser/renderer check shows no consumer parses this representation as
a document (the response is JSON, plain text, an image, or a download), stop
composing families for that representation; headers or content type alone can
mislead because browsers sniff. None of them fire against a parser that never
ran, and the inert result isn't sanitizer evidence. Work out which component
chose the type and whether it can choose another
(`references/content-type-coercion.md`), then rebuild this profile against the
new representation: a view that switches to HTML usually brings its own escaping.

Leaf notes for specific questions (all linked from the `xss` skill):

- A sanitizer, URL check, browser reparse, assembled field, or large inert
  matrix leaves the next idea unclear → `mechanism-ideation.md`
  (`references/payload-engineering/mechanism-ideation.md`). It gives a causal
  branching worksheet and small discriminators. It isn't a startup checklist,
  and a local fixture isn't target proof.
- An unusual interpreter, derived event or AI input, a defense-chain question,
  or a surprising mechanism not in the usual queue → the idea tree
  (`references/payload-engineering/idea-tree.md`). It points to existing XSS
  owners and the conditional idea notes. Start with the leaf closest to the
  current question; open others whenever another feeder, transform, consumer,
  defense, or new clue suggests a different explanation. Keep multiple
  hypotheses alive, including ones outside the tree; no leaf order or count
  limits ideation. This is not a second payload corpus or a required per-run
  checklist.
- Character encodings, Unicode variants, entity/escape representations, and
  parser-stage differentials →
  `references/payload-engineering/parser-stage-character-variants.md`. Treat it
  as a transformation map: test the decoder, normalizer, or reparse boundary you
  actually observed, not a generic list of lookalike characters.

## Candidate queues

Start each plausible path with the smallest context-fit executable proof payload
you can send—not only an inert marker. Fire or miss, read the actual status,
reflected bytes, DOM and browser result. If it doesn't fire, that result picks
the next queue or leaf; complex encodings, polyglots, framework and
parser-specific candidates are normal next steps here, not rewards reserved for
a hot vector. Keep both queues open.

### Context-directed queue

Pick families that answer the observed parser question: text/attribute/tag
breakout, URL scheme, script/JSON/template literal, markdown/XML/iframe,
DOM-source, storage/message, sanitizer, or framework trust-wrapper behavior.

### Exploratory queue

Use it when the vector stays plausible or a research, JS, or browser clue calls
for broader creativity: unusual parser/browser grammar, polyglots, mutation
XSS, DOM clobbering or structural influence, alternate namespace/event forms,
framework-specific primitives, and research-derived candidates.

An exploratory candidate can be surprising or model-generated. Record its
source/parent, mutation operations or generator seed when applicable,
placement, and browser/origin result. If it signals, reduce it with follow-up
comparisons until you understand which parser, transform, or consumer boundary
is responsible.

Build candidates **backward from the final interpreter** when that helps:
identify the needed DOM node, URL, or JavaScript grammar, its feeders and
transformations, and the primitives the source controls. Follow surprising
results forward into new consumers too. Generate and keep any materially
distinct, plausible ideas; comparisons or inert reachability checks help you
read a specific probe, they aren't permission you need before thinking of or
pursuing an idea. Before calling a result a bypass, establish the claimed
transform and browser consumer; before reading an inert result as a negative,
establish that this consumer ran.

## Defense and research routing

- When filtering, normalization, a challenge, or an edge differential becomes
  the interesting boundary, load `waf-live-policy`. Classify the boundary (what
  it reads, what it blocks, what it lets through) before choosing a materially
  different representation. If a plausible XSS consumer remains and building a
  bypass is now the question, load `waf` for its baseline → control →
  cards/research loop and see `references/waf-evasion.md` for the
  filter-to-executable-consumer reasoning. Neither the interceptor nor a vendor
  card stands in for browser proof.
- When an observed stack or defense fingerprint could change the candidate
  queue, see `references/technology-research.md`.
- When a controlled value gains a later consumer or a changed representation,
  go back to `references/lifecycle.md`.

## Completion

A payload family counts as covered only when its context/transform boundary is
understood from a live result, it branches to another consumer, or policy stops
the next probe. Never call a lane negative from source, a sanitizer name, CSP or
expected browser behavior without the live consumer result. Don't summarize a
lane as "blocked" without its family coverage, observed transform, browser
result, remaining hypothesis, and exact stop reason.
