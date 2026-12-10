---
name: error-intelligence
description: Use when errors reveal security-relevant behavior.
---

# Error Intelligence

Use this throughout authorized black-box mapping. Capture errors encountered in
normal use, and explore request, header, identifier, state, or browser behavior
when it helps explain the local application contract. An explicit error-focused
hunt raises priority; it is not required for this default evidence-driven work.

This skill records observed error behavior. It does not replace IDOR/BOLA,
injection, auth, header, or client-side specialist testing. For cited background
on interpreting error differentials, see `references/error-behavior-signals.md`;
the live-testing and store boundaries below remain authoritative.

## Boundaries

Follow the current scope, live-testing, rate, ownership, and attempt-recording
policies before active mutation. Let the observed surface decide how many
comparisons are useful. Keep material differentials interpretable by isolating a
changed dimension before drawing a conclusion. Stop or route on WAF/challenge,
rate limiting, non-owned evidence, destructive ambiguity, financial effect, or
service-degradation risk.

Never put cookies, authorization values, raw private bodies, tokens, secrets, or
unredacted stack traces in Error Store fields.

## Edge and Noise Gate

Do **not** record a routine CDN/WAF response just because it is an error. A
baseline Akamai block or stock AkamaiGHost/Reference response is WAF telemetry,
not Error Store evidence; retain it only in the WAF/block artifact path. The same
rule applies to other known branded edge blocks, standard CAPTCHA/challenge
pages, ordinary rate limits, and repeated identical validation errors.

Record an edge/server/application/client event only when there is a documented
**novelty basis**: it differs from the baseline or a known edge template; follows
a single controlled request/parameter/header/state change; discloses a safe
framework/version/service/parser/correlation detail; changes by owned role or
workflow state; or exposes a new endpoint, consumer, or trust boundary. Keep the
baseline and differential in the paired Attempt/artifact, and state that compact
basis in the sanitized `reason` or `details`.

If a branded edge page is materially different—for example it includes a new
upstream error signature, origin/service disclosure, request-correlation change,
or disappears after one controlled contract change—record the *differential*,
not the generic Akamai page. The CLI enforces `--novelty-basis` for every `edge`
record and persists that basis with the event; without it, nothing is written.
Otherwise classify it as noise and continue safely.

## Error-Aware Exploration

1. Capture the baseline: HTTP status, response shape and content type, relevant
   request/response headers, timing band, browser console state, and safe
   correlation ID. Completion: later work can identify a real differential.
2. Notice all layers: edge/server/application/dependency/workflow/client;
   errors may be represented in 2xx bodies, redirects, client exceptions, or
   failed browser resources rather than only 4xx/5xx responses.
3. Explore the local contract with comparisons that fit the observed request:
   omission/null/empty, type or cardinality changes, duplicate fields,
   parser/encoding boundaries, content negotiation, headers, state transitions,
   integration/async behavior, and client/server decoding differences. Completion:
   exact deliberate requests belong in Attempts.
4. Treat object-like identifiers as a separate object/access cue. When owned
   two-account prerequisites exist, hand that question to the IDOR/BOLA skill;
   Error Intelligence may separately characterize that request's contract.
5. Record each material new error observation. Promote durable behavior to
   MapStore; retain an exploit idea only as a private Hypothesis Ledger entry.
   An exception alone is never a Finding.

## Store Commands

Use the selected BBH lane's dispatcher:

```bash
bbh agents/error_store.py --family web_bounty --lane web record --program <program> \
  --producer <agent-or-skill> --subject "<normalized-url-or-surface>" \
  --reason "<sanitized observed behavior>" --layer application --channel http \
  --status-or-event 500 --fingerprint "<normalized-redacted-signature>" \
  --trigger-family type --input-location "body.ticket_id"

# Edge events require a compact controlled differential/disclosure basis.
bbh agents/error_store.py --family web_bounty --lane web record --program <program> \
  --producer <agent-or-skill> --subject "<normalized-url-or-surface>" \
  --reason "<sanitized differential>" --layer edge --channel http \
  --status-or-event 502 --fingerprint "<normalized-signature>" \
  --trigger-family contract --novelty-basis "new upstream service header after null input"

bbh agents/error_store.py --family web_bounty --lane web query --program <program> \
  --intent events --subject "<normalized-url-or-surface>" \
  --fingerprint "<known-fingerprint>"

bbh agents/error_store.py --family web_bounty --lane web query --program <program> \
  --intent dedupe
```

The Error Store is append-only at the resolved lane. `dedupe` summarizes repeated
fingerprints but does not discard individual observations. It is distinct from:

- Attempts: exact sanitized deliberate probe history.
- MapStore: durable, concise application facts.
- Hypothesis Ledger: private security-chain reasoning.
- Findings: reproducible security impact.

## Error Tagging

Use signal quality and error class as triage labels in your analysis; they are
not structured Error Store fields or query filters. Do not pass `--signal` or
`--class` to `error_store.py`. Query stored events by subject, fingerprint,
layer, or channel instead:

- **Signal (triage only):** high for disclosures/new trust boundaries; medium for meaningful validation, parser, state, or client/server differentials; low for routine errors (subject to the noise gate above).
- **Class (triage only):** e.g. stack trace, database error, parser differential, or upstream error; route to the relevant specialist rather than inventing a store tag.
- **Layer (`--layer`):** `application`, `client`, `dependency`, `edge`, `server`, `unknown`, `workflow`.
- **Channel (`--channel`):** `async-job`, `browser-console`, `http`, `network`, `proxy`, `unknown`.
  gRPC-web over HTTP uses the HTTP channel, not a gRPC-specific channel. Its status is normally in the body's trailer frame, not a header; read it as `references/error-behavior-signals.md` describes before classifying.

High-signal errors are priority routing: relevant specialist skill or Finding Capture. Medium-signal errors inform understanding and may combine into findings. Low-signal errors record boundaries for dedupe but don't drive continuation.

## Verification

A completed error characterization has a baseline, safe evidence for each
material differential, an Error Store event queryable by route or fingerprint,
and the correct MapStore/Hypothesis/Findings routing decision.

## Related skills

- If an error needs an immediate continue, route, back-off, or stop decision, load `error-triage`.
- If one URL needs a bounded parser/error probe set, load `error-mapper`.
