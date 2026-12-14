# XSS Lifecycle Expansion

Read this when a controlled value has signal and might persist, get transformed, or reach a later consumer, or when a later view shows the same marker in a changed form.

This file owns the **input-to-consumer graph**: tracing a value through
persistence, transforms, and later consumers. It doesn't choose payloads or
relax live-testing limits.

## When it applies

Any marker or controlled value that is reflected, stored, transformed, visible
in browser state, present in a downloaded artifact, or plausibly carried
through an app workflow. It doesn't need to reflect right away.

Examples: upload filename and metadata, profile fields, drafts, comments,
notifications, exports, emails, data islands, route state, storage, and
framework re-rendering.

## Build the lineage

Keep a compact lineage packet:

```text
producer / write primitive
marker or controlled-value identifier
observed representation and transform
current consumer(s)
possible next processors and owned consumers
account/resource ownership and cleanup state
```

Don't throw a canary away after its first response. A negative observation for
one consumer and fingerprint does not establish the behavior of other consumers.
Keep an evidence-backed, relevant open consumer question and its wake condition
with the producer lineage. It's a watch item, not a reason to keep a run alive
or create a lead for every stored value. When direct observation, browser
exploration, proxy evidence, JavaScript mapping, a changed app, or an owned
consumer shows a new relevant path, reopen or branch the concrete XSS
hypothesis with that evidence.

## Expansion loop

1. Find the processing transitions: validation, metadata extraction, storage,
   preview, feed, notification, moderation, email/export, router/state
   transfer, client decoding, and framework re-rendering.
2. Visit or map only relevant owned or approved consumers. Classify each render
   context on its own; one stored value can create reflected, stored, and DOM
   lanes at different consumers. Content sent to another user can render
   differently for them, so check it as the recipient with a second owned
   account.
3. Keep the original producer evidence linked to each later consumer. A new
   consumer is a branch, not proof that the original render point was unsafe.
4. Send each branch back to `reflected-xss`, `stored-xss`, or `dom-xss` with the
   concrete source, transform, consumer, and browser/raw evidence.

Done means every discovered consumer has a browser observation in this run, or a
recorded scope/ownership/rate/harm boundary with a wake condition. An
unobserved consumer goes out with its own packet as open work, not as done.

## Optional sidecars

Split only when the questions are independent and each worker has a concrete
packet:

- application mapper: framework, renderer, source-to-consumer/sink, trust
  helpers, client decoding, and bundle evidence;
- browser observer: rendered DOM, client routing, and raw-versus-browser delta;
- consumer mapper: downstream owned views and delayed workflow/render paths.

The parent XSS agent combines the observations and owns hypothesis branching,
payload selection, and closure.

## Boundaries

- Don't create artifacts you don't own or that are hard to clean up. Staff-facing and
  public artifacts follow `live-testing-policy` harm boundaries.
- Do not infer an executable sink from persistence alone.
- Don't close the original vector just because its first consumer is inert.
- Keep producer, consumer, transform, ownership, cleanup, and next-question
  evidence in the canonical Attempts stream.
