---
name: stored-xss
description: "Use when input is saved and shown later (profile, comment, admin view, export, email): stored XSS."
---

# Stored XSS

Use this lane when the interesting behavior is persistence plus a later render.
It's two problems, and both count as evidence: the write (getting a value saved)
and the render (where and how it comes back).

**Load with:** `xss`. Load it now, before your first payload; it's the shared
core (control questions, value tiers, dry run, blocker routing, pressure states,
status rules, scripts). Also load `live-testing-policy`,
`account-testing-policy` before creating accounts or changing owned state, and
`waf-live-policy` if filtering or sanitizer behavior matters.

## Stored XSS here

**Where to look.** Titles, names, display names, usernames; profile bio/about
fields; comments, reviews, captions, descriptions; file names and upload
metadata; notification titles and bodies; team, workspace and project names;
saved addresses, labels, tags; chat and messages between owned accounts. Then
the views that render them: admin, support and moderation views; exports, PDFs,
emails and receipts.

**Control questions** (`xss` *Control first*, applied here):

- Have you checked the saved value as the user who will actually see it? Open it
  from a second owned account as the recipient, member or viewer: their page,
  the notification, the email, a staff view or an export may use a different
  template or no escaping at all.
- Is it sanitized on save or encoded on render? On render, every view is its own
  control. On save, does every way in hit it: API as well as UI, import and
  bulk, edit as well as create, the mobile client?
- What does the sanitizer read (tags, attributes, schemes), and does the app
  change the value after it ran?

Good stored XSS often comes from downstream consumers: a safe-looking title
becomes notification HTML, an escaped profile field becomes admin `innerHTML`, a
filename becomes a download-page attribute, markdown becomes sanitized HTML with
a bypass, a JSON field becomes email or template HTML, and mobile and desktop
render differently.

## You see → read

| You see | Read |
| --- | --- |
| The saved value may show up elsewhere: export, email, feed, notification, admin view | [`lifecycle.md`](../xss/references/lifecycle.md) |
| The view that should render it is hidden, empty, flag-off, or needs a role or setup you don't have | [`consumer-reach.md`](../xss/references/consumer-reach.md) |
| A sink in JS or a template, but no field you control writes to it | [`source-acquisition.md`](../xss/references/source-acquisition.md) (*Finding a writer for an observed sink*) |
| You know the render context and want shapes for it | [`payload-selection.md`](../xss/references/payload-selection.md) (*Stored*) and the context table in `reflected-xss` |
| The value changes somewhere between save and render, and you don't know which layer did it | [`defense-chain.md`](../xss/references/defense-chain.md) |
| A sanitizer or HTML/markdown/rich-text renderer library (DOMPurify and the like) is named in JS, a bundle, a manifest or a response | [`technique-packs/sanitizer-library.md`](../xss/references/technique-packs/sanitizer-library.md); pin its version before testing it |
| Sanitized markup changes shape at a later parse, or the app edits it after sanitizing | [`payload-engineering/mechanism-ideation.md`](../xss/references/payload-engineering/mechanism-ideation.md) |
| An upload or stored object is served as an image, `text/plain`, or a download | [`content-type-coercion.md`](../xss/references/content-type-coercion.md) |
| The value comes back through a message, event stream, GraphQL error, or AI output | [`payload-engineering/derived-consumers.md`](../xss/references/payload-engineering/derived-consumers.md) |
| Only your own account sees it, or you're about to spend takeover effort on it | the dry run in [`xss-value.md`](../xss/references/xss-value.md) (ways to widen reach) |

## Next

**Lane changed?** The marker comes back in the same response → `reflected-xss`;
the saved value turns dangerous only after client-side JS reads it → `dom-xss`;
the render point is a staff or system view you can't see → `blind-xss`. The
shared core stays in `xss`. Once a finding is captured → `impact-escalation`.

## Ownership and blast radius

Use owned, disposable or explicitly approved resources: owned profile fields,
owned draft or private documents, owned comments between owned accounts, owned
uploads, and owned notification, invite or comment flows where every recipient
is owned.

An owned profile or ordinary owned social post may hold a scoped execution
payload, even when its page or feed is public. Verify with owned viewers when
you can; don't drive real users to it, collect their data, or use a payload with
disruptive effects on non-owned viewers. Restore the payload after the final
test, and track the owned post under `public-artifacts` when that applies.

Staff, moderation and marketplace review follows `live-testing-policy`: one best
test, at most twice, and ask first if it opens a real support ticket or sales
lead. Ask before direct broadcasts or email/SMS/push to non-owned recipients,
non-owned resources, or hard-to-clean state. Public visibility alone is not a
gate.

**Staff-read intakes take inert blind canaries.** The best test there is an
inert, attributed, correlated blind canary (silent beacon, disclosure prose in
the body, correlation token in the record, no cookie/storage/DOM capture): load
`blind-xss` and follow its blast-radius rules. Visible or disruptive payloads
stay on owned profiles and posts, and a program that prohibits staff-facing
testing wins.

## Testing loop

1. Write an inert canary first.
2. Check it persisted at the storage point.
3. Find every render point that shows the canary, including the ones only
   another user sees.
4. Classify each render context separately.
5. Swap the canary for a context-matched payload on the owned profile, post or
   other approved resource, and verify with an owned viewer where you can. Keep
   passive public visibility separate from staff queues, direct notifications,
   or disruptive effects on non-owned users.
6. Verify at the render location with a browser or a target-owned checker.
7. After the final test, remove the active payload and check the owned state:
   restore benign profile or post content, make it private, or delete it. A
   benign owned post can stay for reuse; record any residue or cleanup blocker.

**Payloads.** Be deliberate: a noisy stored payload can hit future agents,
public surfaces, notifications or moderation queues. Go in order: inert canary,
a context probe with safe delimiters, a low-noise execution payload, and
mutation or bypass families only once the render context is known. The execution
payload follows the render context, not the write: classify the consumer's
context, then take the shape from the context table in `reflected-xss`. One
stored value can land in a different context at each consumer. A stored admin or
notification view can also assume a victim interaction, so interaction-dependent
handlers stay viable where a one-shot reflected link couldn't use them.

## Proof, residue, report

**Cross-account proof.** Name the sender and recipient aliases and confirm both
are owned. Keep raw cookies and tokens out of notes; record only account aliases
and request metadata. Stop after the minimum proof of execution or reachability.

**Residue.** Record the object or resource ID or alias, the original value when
relevant, the payload value class (not raw secrets), the cleanup or
state-left-behind action taken, and whether remaining owned state may affect
future testing. If payload residue remains, say so loudly in the run summary.

**Report:** write endpoint and field; render endpoint or view; viewer role or
account; stored context; payload and mutation family; execution proof;
interaction needed; blast-radius assessment; residue or state-left-behind
status.
