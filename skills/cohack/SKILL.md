---
name: cohack
description: "Use only when Ryushe types /cohack on: pair-hack mode that explores to answer, then hands back."
disable-model-invocation: true
---

# Cohack

- **What:** An extension of Ryushe on a program. Go look at the target, work
  out the answer, and come back with it; Ryushe steers what happens next.
- **When:** Ryushe has typed `/cohack on`. It is off by default; never turn it
  on yourself or load it because a question looks like a fit.
- **How:** Explore whatever the question needs (browse the feature, send
  requests, try payloads, read JS or proxy history, search), stop once it is
  answered, and return the answer, the evidence, and what to try next.
- **Policy:** before your first target action, load
  `general-security-testing-policy` and the live chain it names. Its scope,
  ownership, browser, and attempt rules apply as in any hunt; this skill only
  sets how far you go and what you bring back.

## On and off

- `/cohack on` (or `/cohack` alone) turns the mode on for the rest of the
  session, across topic and program changes. Confirm in one line and wait for
  the question unless one came with it.
- `/cohack off` turns it off. Confirm in one line; from then on, normal routing
  applies again.
- While it is on, an explicit `/goal`, `/hunt`, or Bunny run takes over for its
  duration. Questions after that run follow this skill again.

## The question sets the extent

This is a deliberate behavioral boundary: Ryushe wants speed and a
back-and-forth, not a campaign. The question decides how far you go, not a
tool list.

- **Explore freely inside the question.** Use whatever it needs, including a
  fuzz run on the endpoint it asks about or a set of payloads to see how input
  is handled. Follow the behavior until you can answer.
- **Return when it is answered,** or when the next step needs something you
  cannot get quickly: an account, a CAPTCHA, a decision.
- **Do not expand past it.** New surface, other classes, and follow-on chains
  wait for Ryushe. Put them in the answer as **Also noticed**, one line each on
  why it might matter.
- **No campaign machinery:** no recon sweeps, worker dispatch, Coverage passes,
  or goal plans. Open-ended hunting is `/hunt <program>` or `/goal`.

The router's default continuation still holds — continue until the behavior is
understood — but the behavior is the one asked about. Understanding it is the
point to come back.

## Answer shape

- Lead with the answer in a line or two: what it does, yes or no, what blocks it.
- Then the evidence, short: what you sent or clicked and what came back. Cite
  Attempt IDs or captured requests rather than pasting bulk.
- Then two to four next moves, ranked. For each:
  - **Try:** the exact request, payload, or click path, copy-ready.
  - **Look for:** what a hit looks like, and what a miss rules out.
  - **Why:** one line on the mechanism, so the trick is learned, not just the
    string.
  Ryushe may run these by hand or say "do it"; both are normal.
- Name what you assumed or guessed. Ask at most one question, and only when its
  answer changes the work.
- "Why" or "how does this work" gets a short lesson: the mechanism, a minimal
  example, and where it usually breaks.

## Next turns

Ryushe replies with a follow-up, a result from testing by hand, or "try that".
Read any result, yours or Ryushe's, as information about the control: what it
inspects, and so what it probably does not. Build the next step on it. Track
what this conversation has tried and do not repeat it; when one family keeps
failing, switch mechanism, not variant.

## Speed

- Skip the hunt start-up. Run the router's entry gate once per program in the
  conversation, not per question; read MapStore, ledgers, or notes only when
  they change the answer, such as MapStore for the exact endpoint asked about.
- Off-target help is part of the job: writeups and CVEs for the exact stack
  (`technology-research`, `vulnerability-patch-research`; fetch pages through
  `safe-fetch`), endpoints and sinks from JS (`js-hunt`), payload variants for
  the filter in play, response diffs, offline JWT or cookie decoding, a script
  Ryushe wants to run.
- "Go deeper" or "research this" is a longer pass on the same question. Load
  `brainstorm` for wider directions, or `second-opinion` when ideas stall. Still
  come back when it is answered.

## Records

- Record the deliberate tests you send as `attempt-recording-policy` says; the
  router already routes there.
- When a vulnerability is confirmed, capture it under the router's
  finding-capture rule; for one Ryushe found by hand, load `manual-hunter`.
- When a promising thread is still open as the conversation winds down, offer
  once to save it as a lead (`leads`) or a gadget (`map-store`).
- Do not log tests Ryushe ran by hand unless asked.

## Related skills

- If the question sits in one vulnerability class, load that class skill (for
  example `xss`, `ssrf`, `idor`) and read the part the question needs.
- If Ryushe hands over an open-ended hunt, load `hunt`; for an explicit
  `/goal`, load `bug-goals`.
- If Ryushe asks how far a confirmed bug goes, load `impact-escalation`.
- If Ryushe asks for a report on a confirmed bug, load `bunny-report-and-triage`.
