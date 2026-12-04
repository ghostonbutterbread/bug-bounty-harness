---
name: stored-xss
description: "Use when input is saved and shown later (profile, comment, admin view, export, email): stored XSS."
---

# Stored XSS

Use this lane when the interesting behavior is persistence plus later rendering.

Stored XSS work is two problems: finding the write primitive and finding the
render context. Treat both as first-class evidence.

## Load First

- `xss`
- `live-testing-policy`
- `account-testing-policy` before creating accounts or mutating owned state
- `waf-live-policy` if filtering or sanitizer behavior matters
- `skills/xss/references/payload-selection.md`
- `skills/xss/references/technique-packs/sanitizer-library.md` when a sanitizer
  or HTML/markdown renderer library is named in JS, a bundle, a manifest, or a
  response -- pin its version before testing it (resolve with `bbh --print-command`)

## Ownership And Blast Radius

Use owned, disposable, or explicitly approved resources.

Allowed examples:

- owned profile fields
- owned draft/private documents
- owned comments between owned accounts
- owned uploads
- owned notification/invite/comment flows where all recipients are owned

An owned profile or ordinary owned social post may hold a scoped execution
payload, even when its page/feed is public. Verify with owned viewers when
possible; do not drive real users to it, collect their data, or use a payload
with disruptive non-owned viewer effects. Restore the payload after the final
test and track the owned post under `public-artifacts` when applicable.

Staff/moderation/marketplace review follows `live-testing-policy` (one best
test, at most twice; ask if it opens a real support ticket or sales lead). Ask
before direct broadcasts or email/SMS/push to non-owned recipients, non-owned
resources, or hard-to-clean state. Public visibility alone is not a gate.

**Staff-read intakes take inert blind canaries.** The best test there is an
inert, attributed, correlated blind canary (silent beacon, disclosure prose in
the body, correlation token in the record, no cookie/storage/DOM capture):
load `blind-xss` and follow its blast-radius rules. Visible or disruptive
payloads stay on owned profiles and posts, and a program that prohibits
staff-facing testing wins.

## Discovery Targets

High-signal stored fields:

- title, name, display name, username
- profile bio/about fields
- comments, reviews, captions, descriptions
- file names and upload metadata
- notification title/body fields
- team/workspace/project names
- saved addresses, labels, tags
- chat/message content between owned accounts
- admin/support/moderation views
- exports, PDFs, emails, and receipts

## Testing Loop

1. Write an inert canary first.
2. Verify persistence at the storage point.
3. Find every render point that shows the canary.
4. Classify each render context separately.
5. Replace the canary with a context-matched payload on the owned profile,
   post, or other approved resource; verify with an owned viewer where possible.
   Separate passive public visibility from staff queues, direct notifications,
   or disruptive effects on non-owned users.
6. Verify in the render location with browser or target-owned checker.
7. After the final test, remove the active test payload and verify the owned
   state: restore benign profile/post content, privatize, or delete it. A benign
   owned post may remain for reuse; record any residue or cleanup blocker.

## Payload Strategy

Stored payloads should be deliberate. A noisy payload can affect future agents,
public surfaces, notifications, or moderation queues.

Use a progression:

1. inert canary
2. context probe containing safe delimiters
3. low-noise execution payload
4. mutation/bypass families only after render context is known

Step 3 is selected by the render context, not by the write primitive. Classify
the consumer's context first, then take the shape from the context table in
`reflected-xss`; the escape needed is a property of where the value lands, and
one stored value can land in a different context at each consumer. Delivery
differs here: a stored admin or notification view can assume a victim
interaction, so interaction-dependent handlers stay viable where a one-shot
reflected link could not use them.

Good stored XSS often comes from downstream consumers:

- safe-looking title becomes notification HTML
- escaped profile field becomes admin `innerHTML`
- filename becomes download page attribute
- markdown becomes sanitized HTML with a bypass
- JSON field becomes email/template HTML
- mobile and desktop render differently

## Multi-Account Proof

For cross-account stored XSS:

- identify sender and recipient aliases
- confirm both are owned
- keep raw cookies/tokens out of notes
- record only account aliases and request metadata
- stop after minimum proof of execution or reachability

## Residue Tracking

Record:

- object/resource ID or alias
- original value when relevant
- payload value class, not raw secrets
- cleanup or state-left-behind action taken
- whether remaining owned state may affect future testing

If payload residue remains, note it loudly in the run summary.

## Report

Include:

- write endpoint and field
- render endpoint/view
- viewer role/account
- stored context
- payload and mutation family
- execution proof
- interaction needed
- blast-radius assessment
- residue or state-left-behind status
