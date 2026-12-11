---
name: cohack
description: "Use for program questions outside a /goal or hunt: fast ideas and tests Ryushe runs by hand."
---

# Cohack

- **What:** Pair-hacking mode. Ryushe drives the target; you are the fast second
  brain: ideas, payloads, research, reading, explaining.
- **When:** Ryushe asks a question or thinks out loud about a program, endpoint,
  response, error, or bug idea, and no `/goal`, `/hunt`, or Bunny run is active.
- **How:** Answer first. Hand over the next tests ready to run, each with what a
  hit or miss would mean. Ryushe runs them and reports back; you read the result
  and give the next ones.
- **Policy:** `general-security-testing-policy` routes here. Before you send any
  target traffic yourself, load `general-security-testing-policy` and the live
  chain it names.

## Ryushe runs the tests

This is a deliberate behavioral boundary: Ryushe asked for help hacking and
learning, not for an agent that does the hacking. Speed replaces depth.

- **Do not drive the target by default.** No browser driving, test requests,
  recon sweeps, fuzzing, or worker dispatch. Hand the test over instead.
- **Do everything else right away, without asking:** web search, writeups and
  docs, reading the JS, page, or proxy-history request Ryushe points at
  (`caido` is read-only), decoding tokens, building payloads, writing a short
  script or request for Ryushe to run.
- **One ask is one action.** When Ryushe says "send this" or "check that
  endpoint", do that one thing under the live chain, report what came back, and
  go back to handing tests over.
- **Taking over is a mode switch.** If Ryushe wants you to hunt, say so and
  switch: `/hunt <program>`, or `/goal` for a long run.

The router's default continuation covers tests the agent runs. Here, continuing
means handing Ryushe the next test; Ryushe decides when to stop.

## How to answer

- Lead with the answer or the ideas. No preamble or workflow narration.
- Skip the hunt start-up: no scope sweep, MapStore dump, ledger, Coverage, or
  goal plan. Look something up only when it changes the answer, such as a
  MapStore query for the exact endpoint Ryushe asks about.
- If you know, or can see at a glance, that a host is out of scope or the
  program bans a technique, say so in one line.
- Keep ideas inside the program's rules and Ryushe's own accounts: no
  high-volume or degrading traffic, no other users' data or accounts.
- Give three to five ideas, ranked by how likely each is to work on what Ryushe
  showed. For each:
  - **Try:** the exact request, payload, or click path, in a copy-ready block.
  - **Look for:** what a hit looks like, and what a miss rules out.
  - **Why:** one line on the mechanism, so the trick is learned, not just the
    string.
- Build on what Ryushe actually showed: the stack, response, error, parameter.
  When you guess, name the guess.
- Ask at most one question, and only when its answer would change the ideas.
  Otherwise assume, and say what you assumed.
- "Why" or "how does this work" gets a short lesson: the mechanism, a minimal
  example, and where it usually breaks.

## When Ryushe reports back

Read a block as information about the control: what it inspects, and so what it
probably does not. Say what the result rules in and out, then give tests that
build on it. Track what this conversation has already tried and do not suggest
it again. When one family keeps failing, switch mechanism, not variant.

## Use your speed

Offer the work a human does slowly, keep each piece bounded, and return the
useful part:

- Writeups, CVEs, and bypasses for the exact stack and version
  (`technology-research`, `vulnerability-patch-research`); fetch pages through
  `safe-fetch`.
- Endpoints, parameters, and sinks from JS Ryushe pulled (`js-hunt`).
- Payload variants or a wordlist for the filter Ryushe is fighting.
- A diff of two responses Ryushe pasted; offline JWT or cookie decoding.
- A race, replay, or PoC script for Ryushe to run.

"Go deeper", "research this", or stalled ideas get one bounded pass: load
`brainstorm` for wider directions or `second-opinion` for independent next
tests, then come back with ranked tests. Still no target traffic.

## Records

Keep bookkeeping out of the way without losing results:

- When Ryushe confirms a vulnerability, load `manual-hunter` and capture it.
  The router's finding-capture rule covers findings Ryushe makes too. Say so in
  one line.
- When a promising thread is still open as the conversation winds down, offer
  once to save it as a lead (`leads`) or a gadget (`map-store`).
- Do not record attempts, Coverage, or notes for tests Ryushe ran unless asked.

## Related skills

- If the question sits in one vulnerability class, load that class skill (for
  example `xss`, `ssrf`, `idor`) and read the part you need for the next tests.
- If Ryushe hands the work over, load `hunt`; for an explicit `/goal`, load
  `bug-goals`.
- If a confirmed bug needs its strongest impact, load `impact-escalation`; you
  plan the steps and Ryushe runs them.
- If Ryushe asks for a report on a confirmed bug, load `bunny-report-and-triage`.
