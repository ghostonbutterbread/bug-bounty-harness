# XSS WAF Evasion

Read this when a plausible executable consumer meets a reproducible WAF or application-filter boundary, after `xss`, the observed lane, and `references/payload-engineering.md`.

`waf` owns the general adaptive blocker loop; `waf-live-policy` owns live rates,
challenge, and stop decisions; the XSS lane owns browser proof and impact. This
file connects **a candidate filter bypass** to **a value the actual consumer can
execute**. A filter hit without a plausible consumer doesn't make a warm
vector, and a WAF doesn't protect a DOM-only source that never crosses it.

If Cloudflare is observed during XSS work, load `cloudflare-xss` for the
shared knowledge shelf; its ideas are also useful without a WAF block.

## Name the control before you work around it

Before building a bypass, answer three things:

- **What does the filter read?** Which part of the request (path, query, body,
  header, cookie), raw or decoded, and whether it rejects on match or rewrites.
- **What does it prevent?** Test live whether the value can reach an executable
  consumer without the filter or through a path it doesn't cover; if the consumer
  is unreachable, record the observed missing link rather than inferring it from
  the filter label.
- **Where else does the same value go?** Another way in (API vs UI, import,
  edit vs create, mobile), a stored value rendered later, or a DOM-only source
  may never pass through this filter. A path it doesn't cover is a test in its
  own right.

## XSS handoff from the shared loop

`waf` owns the baseline, acting-control classification, `map-store`
`app-facts`/`dedupe` and relevant ResearchMap retrieval, sufficiency gate,
focused research trigger, controlled comparison, and learning destinations.
Don't repeat that loop here. Carry its observed control/representation
differential into this XSS-only packet and leave unknowns explicit:

```text
attacker-controlled source and request representation
plausible sink and HTML/attribute/URL/script/JSON/DOM grammar; later consumer
surviving primitives, exact value before/after sanitizer, decoder or reparse
browser, framework, delivered CSP, and who sends/encounters the result
```

A reject-on-match filter is different from a sanitizer that rewrites output. A
DOM-only source that doesn't cross the WAF belongs in `dom-xss`, not a WAF
bypass. If the layer is still unclear, go back to `waf` instead of assigning a
vendor trick.

## Class-specific candidate and proof

1. **Apply `waf`'s sufficiency gate to XSS:** a plausible bypass of the current
   blocker also needs a path from the altered representation to an executable
   parser in the real flow. Write one causal sentence: what the control sees,
   what the origin or browser interprets differently, and why the actual victim
   flow could carry it. The shared `skills/waf/references/core-mechanisms.md`
   (load with `skill_view`) answers general inspection and policy questions;
   `references/waf-evasion/technique-questions.md` asks the XSS parser and
   delivery questions. Neither is a payload bank.
2. **If no:** name the missing XSS-specific consumer, sanitizer/reparse,
   framework, or browser/CSP prerequisite. For focused XSS research use
   `references/technology-research.md` and
   `references/waf-evasion/vendor-and-mechanism-sources.md`; send any missing
   *general WAF* mechanism back to `waf`'s focused-research branch. Keep
   source-reported possibilities apart from this target's facts.
3. **If yes:** compose a context-matched candidate from the surviving grammar
   and an evidenced stage difference (`references/payload-engineering.md`).
   Character and encoding prerequisites are in
   `skills/xss/references/payload-engineering/parser-stage-character-variants.md`.
   Return the candidate and one negative control to `waf` for a controlled
   comparison; don't turn tool-generated strings into a live sweep.
4. **Compare four gates:** (a) the changed representation passes the same
   control, (b) the intended value reaches the origin or client source, (c) it
   reaches the claimed executable sink after transformations, and (d) it
   executes in the stated browser/consumer under delivered CSP. A 200 or a
   reflected string doesn't establish the later gates. Separately, ask whether
   the *victim's actual request and delivery path* can carry the
   representation; a tester-chosen transport may only support self-only
   execution. The parent XSS lane owns later-consumer and cross-user
   classification, not this file or the WAF counter.
5. **Return evidence:** name the first failed gate and what's still uncertain.
   Exact probes go in the XSS lane's Attempts writer; stable target facts and
   sanitized evidence pointers in MapStore; reviewed portable mechanisms in
   ResearchMap under the admission rule in `references/technology-research.md`.
   Keep untested ideas as hypotheses; never auto-promote a search hit or a
   site-specific payload to a portable card.

## Pitfalls and verification

- An encoded delimiter matters only if a later decoder produces syntax before an
  executable parser; an HTML entity in plain text doesn't create a tag in the
  same parse. A vendor-labelled retry isn't a browser result.
- Body charset, parameter shape, and content-type changes matter only where the
  origin accepts them **and** the claimed victim can make that same request.
  Shared WAF questions belong in `waf`, browser interpretation here.
- A vendor card that's valid today may not match another deployment's rules,
  exceptions, or version. Unknown WAFs follow the same measured loop.
- Finish with a compact packet: baseline/block signature, control confidence,
  app/card/research sources, sufficiency thesis, tested mutation and negative
  control, four gate results, victim-path question, remaining uncertainty, and
  Attempts/MapStore pointers. A browser execution proof belongs to the XSS
  lane, not the interceptor counter.
