---
name: error-triage
description: "Use when an error response needs a decision: investigate, route to a skill, back off, or stop."
---

# Error Triage

Use when an agent sees an error response and needs to decide whether to investigate, route to another skill, record a note, back off, or stop.

This is a RAG-style decision skill. It does not authorize broader testing by itself.
Its route list is a set of likely next moves, not an exhaustive policy table. If no
listed route fits, classify the ambiguity, preserve the evidence, and choose the
next step that answers the open question under the current goal.

## Load Order

1. Read program scope, owned-account context, current task goal, and live-testing policy.
2. If dispatcher diagnosis is needed, run `bbh --root`; do not select a checkout manually.
3. Read `prompts/error-triage-context-pack.md` — resolve with `bbh --print-command`.
4. Classify by current goal plus observed response. For a CAPTCHA-bearing `403`,
   follow `captcha-policy` before `/403`; keep applicable rate-control stops:
   - login/session/account setup errors -> `skills/error-triage/references/technique-packs/auth-errors.md`
   - `401`, `403`, ownership, or authorization errors -> `skills/error-triage/references/technique-packs/access-errors.md`
   - `500`, framework, server, or infrastructure errors -> `skills/error-triage/references/technique-packs/server-errors.md`
   - `400`, `415`, schema, content-type, or parser errors -> `skills/error-triage/references/technique-packs/parser-errors.md`
   - `405` or method mismatch -> `skills/error-triage/references/technique-packs/method-errors.md`
   - `429`, WAF, CAPTCHA, bot challenge, or temporary block -> `skills/error-triage/references/technique-packs/rate-limit-waf.md`
   - unclear, mixed, custom, or unhandled errors -> `skills/error-triage/references/technique-packs/unhandled-errors.md`
5. Read `prompts/error-triage-playbook.md` for deep review, stuck analysis, or report writing.
6. Route instead of duplicating:
   - concrete owned `403` without a CAPTCHA -> `/403`
   - CAPTCHA -> `captcha-policy`
   - WAF/rate-limit behavior -> `/waf`
   - auth boundary -> `/access-control`
   - object ownership -> `/idor`
   - parser/header behavior -> `/headers` or `/bypass`
   - route discovery -> `/fuzz` or `/live-map`
   - fresh token, browser-generated request, or one-shot action request -> `/single-request-grabber`

## Workflow

1. Capture the error response with full URL, method, auth state, account/resource ownership, status, headers, body length, and visible message.
2. Ask: under the current task, is this error expected evidence or a blocker?
3. Load one matching reference pack.
4. For an in-scope owned error with a possible differential, run the baseline-vs-variation pair first; a route, note, or stop without it records the exact reason. Then route to the next bounded skill, record a note, retry once with a minimal baseline, ask for a live capture, or stop.
5. Write a triage card before handing off.

## Proof Standard

Promote only when the error exposes security-relevant behavior: unauthorized data/action, internal route disclosure, framework/stack leakage with impact, parser differential, or policy bypass.

Do not promote generic errors, expected failed login, expected forbidden access, soft 404s, cache artifacts, or unsupported speculation.

## Stop Conditions

Stop blocked automation for rate limiting, including `429`, and obey its cooldown;
while a controller has an active `operator_review`, do not resume blocked automation.
For CAPTCHA decisions load `captcha-policy`; that route does not release either
stop. Stop for other bot protection, out-of-scope or destructive actions,
non-owned resources, or unclear credential/resource ownership.

If the error is ambiguous but still in scope and safe, do not stop just because the
status code is not mapped. Record the uncertainty and pick a bounded exploratory
move, such as one baseline retry, one request-shape comparison, `/live-map`,
`/fuzz`, `/headers`, or a manual handoff.

## Evidence

Record deliberate tests in the lane's Attempts stream (`attempt-recording-policy`), reusable behavior in `/map-store`, the handoff in `/bounty-notes`, and findings through `/ledger`; error fingerprints go through `/error-intelligence`.

Record the current task goal, full URL, status, auth state, owned resource decision, loaded reference pack, classification, route/stop decision, and next safe test.

## Related skills

- If one URL or route cluster needs a bounded parser/error probe set, load `error-mapper`.
- To record an error fingerprint that later agents can query, load `error-intelligence`.
