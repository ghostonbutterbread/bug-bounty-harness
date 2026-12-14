# Derived Inputs, Messages and Later Renderers

Read this when the value arrives through a message (`postMessage`), an API response, an event stream, a GraphQL error, AI/Markdown or other model output, an inherited (prototype-sensitive) property, or a later workflow such as an export, or when a plausible later renderer needs its feeder found.

Explore sink-first with the missing source named. For a claimed XSS path,
establish both attacker control and the reachable *render* consumer. `dom-xss`
owns browser-side tracing; `references/lifecycle.md` owns
producer-to-later-consumer lineage; `ai-tester`/`prompt-injection` own AI
instruction-following questions. A compromised transport or model response
isn't automatically XSS.

| Evidence-led idea | Distinguishing check and stop boundary |
| --- | --- |
| **Prototype pollution → XSS:** a parser/merge or setter may let a controlled property land on a prototype, then an observed renderer may read an inherited value as HTML, template, URL, or script config. Identify the pollution writer *and* the gadget consumer. | Compare a controlled inherited property with an own-property/clean-object control at that caller. No prototype write, property lookup, or executable sink → not a demonstrated XSS chain. A local `Object.prototype` assignment in attacker-run JavaScript already presupposes script execution; it isn't the entry vector. Keep the pollution primitive and the XSS impact evidence linked, without claiming one proves the other. |
| **`postMessage` / channels:** an owned frame or window can deliver controlled `event.data` to a handler; checks may compare `origin`, `source`, message shape, and destination window. | Trace the sender origin and the handler's *actual* field-to-sink path with an inert marker and a safe-text comparison. A missing origin check isn't XSS if the data never reaches an executable consumer; an app accepting a message from its own frame may not mean cross-origin attacker delivery. Use only scoped windows. |
| **GraphQL errors and extensions:** an error message, path, extension, or alias can contain controlled query/input text that a developer console, UI toast, or later report renders. | Compare the network JSON with the same controlled field in a mounted UI consumer. If the error is escaped text, goes only to the attacker's own API client, or is never shown to another user, keep it as a different or self-only lead. GraphQL parsing faults don't substitute for HTML proof. |
| **SSE / WebSocket events:** a real-time event may carry a stored field, topic, label, or error through a client handler to a dashboard. Arrival is not rendering. | Record the owned writer, subscribed event, handler, event-to-DOM transformation, and victim reachability; compare the event body with text-only rendering when useful. If only a WebSocket authentication/Origin flaw is present, route that separately (CSWSH is not XSS); if this event has no executable sink, retire that tested event-to-sink edge, not other subscribed consumers. Don't emit into public or staff feeds without permission. |
| **AI/model/Markdown output:** an attacker-controlled prompt, document, retrieved text, or metadata may influence generated text that a product inserts into Markdown/HTML or emits via a tool. Separate the model's instruction-following from the *consumer's* parsing. | Establish controlled influence, output provenance, mounted consumer, HTML/URL rendering, and browser result. Compare inert output in safe text and in the same renderer; if the model never emits the needed construct or the output stays text, name the missing edge. Don't infer model-mediated XSS from prompt injection or a raw transcript alone. Route tool misuse to `ai-tester`/`indirect-injection`. |
| **Async or delayed workflow:** previews, exports, notifications, drafts, email, logs, and activity feeds may transform the same stored input differently. | Reuse the original producer marker and owned fixture; keep several distinct downstream-consumer ideas open even if live probes go one at a time. `references/lifecycle.md` owns the graph. A missing entitlement, absent session, or unmounted panel is a prerequisite, not sanitizer success or proof about every later view. |

**For a selected event-to-render question (not a limit on ideas):**

1. Identify the controlled writer/field, the transport or producer, and a
   legitimate owned recipient. If one is unknown, mark it as the missing edge.
2. Trace the handler and the mounted renderer, using an inert marker or
   equivalent evidence where feasible. Record the intermediate representation
   and transforms, and any control on the way: what it checks and whether
   another route skips it.
3. Ask which final grammar parses the value; generate context-matched and
   exploratory candidates without a count limit. Use a contrasting observation
   when it helps tell a specific result apart; it isn't an admission gate. If
   the handler changes representation, also explore `mechanism-ideation.md` or
   `parser-stage-character-variants.md`.
4. Hand browser proof, the impact/delivery judgment, and cleanup back to the
   selected `xss` lane; load `attempt-recording-policy` for each exact probe
   record. Target-specific facts stay in MapStore or the Hypothesis Ledger, not
   a reusable card.

**Sources:** the pinned Advanced-XSS commit
`7d529fe86fe8bdef73b393db9274e427cf637182` supplies topic leads only; this file
explicitly separates transport, prompt injection, and prototype primitives from
proven browser execution. For a concrete renderer/parser/card see
`references/technology-research.md`; the selected live-testing owner governs
scope.
