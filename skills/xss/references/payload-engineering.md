# XSS Payload Engineering

Compose payload families from the observed context, primitives, transforms,
browser, framework and defenses. Load from the `xss` router when this is the
next question; formerly the `xss-payload-engineering` skill.

Load after `xss` and the selected reflected/stored/DOM lane when the next task
is payload selection, mutation, or reduction. This overlay turns observations
into candidate families; it does not treat a payload corpus as an exhaustive
ceiling or make a vulnerability claim without browser proof.

## Capability Profile

Build and update this compact profile while testing:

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

Use the profile to answer: **what language can this input still speak, and
which executable consumer could interpret it?**

If the honest answer is that no consumer parses this representation as a
document—the response is JSON, plain text, an image, or a download—stop
composing families. None of them fire against a parser that never ran, and the
inert result is not sanitizer evidence. Read
`references/content-type-coercion.md` for which component chose the type and
whether it can choose another, then re-derive this profile against the new
representation: a view that switches to HTML usually brings its own escaping.

When a sanitizer, URL check, browser reparse, assembled field, or large inert
matrix leaves the next idea unclear, read `references/payload-engineering/mechanism-ideation.md`.
It supplies a causal branching worksheet and small discriminators; do not load
it as a mandatory startup checklist or treat a local fixture as target proof.

For an observed nontraditional interpreter, derived event/AI input, or
defense-chain question—or a surprising mechanism not in the usual queue—read
`references/payload-engineering/idea-tree.md`. The tree routes to existing XSS owners and
conditional idea references. Start with the leaf closest to the current
question; open other relevant leaves whenever another feeder, transform,
consumer, defense, or new clue suggests a distinct explanation. Keep multiple
hypotheses alive, including ones outside the tree; no leaf order or count limits
ideation. This is not a second payload corpus or a required per-run checklist.

For character encodings, Unicode variants, entity/escape representations, and
parser-stage differentials, read
`references/payload-engineering/parser-stage-character-variants.md`. Treat it as a transformation
map: test the observed decoder/normalizer/reparse boundary, not a generic list
of lookalike characters.

## Candidate Queues

Keep both queues available for a plausible warm/hot vector.

### Context-Directed Queue

Select families that answer the observed parser question: text/attribute/tag
breakout, URL scheme, script/JSON/template literal, markdown/XML/iframe,
DOM-source, storage/message, sanitizer, or framework trust-wrapper behavior.

### Exploratory Queue

Use when the vector remains plausible or a research/JS/browser clue warrants
broader creativity: unusual parser/browser grammar, polyglots, mutation XSS,
DOM clobbering or structural influence, alternate namespace/event forms,
framework-specific primitives, and research-derived candidates.

An exploratory candidate may be surprising or model-generated. Record its
source/parent, mutation operations or generator seed when applicable, placement,
and browser/origin result. If it signals, reduce it through follow-up comparisons
until the responsible parser, transform, or consumer boundary is understood.

Build candidates **backward from the final interpreter** when that helps:
identify the needed DOM node, URL, or JavaScript grammar, its feeders and
transformations, and source-controlled primitives. Follow surprising results
forward into new consumers too. Generate and retain any materially distinct,
plausible ideas; comparisons or inert reachability checks help interpret a
specific probe, not grant permission to think of or pursue an idea. Before
calling a result a bypass, establish the claimed transform and browser consumer;
before reading an inert result as a negative, establish that this consumer ran.

## Defense And Research Routing

- Load `waf-live-policy` when filtering, normalization, challenge, or an edge
  differential becomes the interesting boundary. Classify the boundary before
  choosing a materially distinct representation. If a plausible XSS consumer
  remains and bypass construction is now the question, load `waf` for its
  baseline → control → cards/research loop and `references/waf-evasion.md` for the
  filter-to-executable-consumer reasoning. Neither the interceptor nor a vendor
  card substitutes for browser proof.
- Load `references/technology-research.md` when an observed stack or defense fingerprint
  could change the candidate queue.
- Return to `references/lifecycle.md` when a controlled value gains a later consumer or a
  changed representation.

## Completion

A payload family is covered only when its relevant context/transform boundary is
understood, it branches to another consumer, or policy stops the next probe.
Do not summarize a lane as "blocked" without its family coverage, observed
transform, browser result, residual hypothesis, and exact stop reason.
