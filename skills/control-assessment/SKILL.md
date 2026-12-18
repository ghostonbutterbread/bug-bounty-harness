---
name: control-assessment
description: "Blocked by a control? Check door, baseline, observation."
---

# Control Assessment

- **What:** the judgement call before spending on a bypass: what door does this
  control guard, does the allowed path work without it, and how would a
  crossing show up? A lens, not a bypass playbook or score.
- **When:** a control stops a test, recon finds a gate in front of a promising
  surface, a bypass worked and you need to know what it bought, or you are
  choosing which control deserves depth.
- **How:** answer **Door**, **Baseline**, **Observation**, then weigh
  centrality, generality and risk. A canary or front-door check often settles
  a gate. **Unknown means send one bounded probe; only a known dead end stops.**
- **Policy:** load `general-security-testing-policy` → `live-testing-policy`
  before any live probe. `blocker-first-analysis` owns the blocked `BLOCKER`/
  `MATTERS`/`CARD` update. `map-store` (*Control records*) owns the control
  card; `bypass` owns the board and technique families.

## Model

A control is a decision point on a data path, not a class label: `input →
control (reads X, ignores Y) → consumer/sink ("the door")`.

- **Control** — what accepted, rejected, stripped, encoded, truncated or
  transformed the value; name the layer and what it reads.
- **Door** — the consumer, protected action, data, route or trust edge reached
  if the control yields. A 200, login page or static fallback is not a door; a
  handler, parser, protected view, state change or readable credential is.
- **Baseline** — an allowed request in the right owned session/client context
  reaches the door and produces the normal effect. A 400/401 from the wrong
  client or missing session is a prerequisite, not a control verdict.
- **Observation** — the downstream channel that differs between blocked and
  crossed: transformed vs raw bytes, handler body vs block page, owned state
  diff, browser execution in the claimed consumer, callback, read-back, error
  or timing oracle. An edge pass without a consumer effect is a WAF-pass, not
  a finding.

Weigh **centrality** (gate on the goal path/valuable surface? Door worth follows
`impact-fit-policy`), **generality** (many routes vs one-off; known vendor rules
are duplicate-prone, while unique complexity lives in custom/cross-layer
checks, parser/order mismatch, state/auth divergence or the delivery chain) and
**risk/cost** (rate, harm boundaries, prerequisite login/IdP/paid plan/staff
queue, closed observation, duplicate root cause). Harm boundaries are never
bypass targets.

## Three gates

### 1. Door: what would crossing this control reach?

Write the first request/effect after the bypass before writing the bypass. Name
the consumer, action, data or trust edge — or say "unknown; the bypass is how I
find out." Unknown is normal for blind, server-side, stored and access
bypasses; a bounded probe is the door test.

A **known dead end** is different: a fixed static fallback or 404, a
sandboxed/null-origin frame with no route out, an out-of-scope host with no
session, a request shape the victim cannot send, or a form of the payload that
already crossed and did nothing. Stop that line, record what would reopen it,
and hunt the missing piece (`waf-live-policy`, *Does this bypass matter?*).

If a pass lands on a static fallback, another layer's canned refusal,
auth-before-routing or a proxy allowlist, it did not open the door; move depth
to the layer still blocking the chain. Counterfactual: *if `<control>`
disappeared, `<attack>` would `<work / not work>` because `<link>`; remaining
gates: `<list>`.* Another independent gate means this control is not central
unless the same bypass crosses both.

### 2. Baseline: is the path real and is this control what blocks it?

Before testing bypasses, prove the allowed path works: owned session/client
context, expected request shape, normal effect at the door, repeatable. Use
that baseline for comparison. For cross-account checks, validate both owned
sessions/resources and prove the foreign object through its owner
(`idor-live-policy`). For a client-context gate, capture the real client's
shape; a headless login can get handler-level 400 while the real browser gets
200 — a prerequisite gap, not a control verdict. A status/response shell
without downstream effect is inconclusive (`assumption-testing`). If baseline
is invalid, fix the prerequisite (`account-testing-policy`,
`browser-session-policy`, or its owner) or record it; don't measure the wrong
layer.

### 3. Observation: how will you know it crossed?

Decide the channel before building a campaign: it must sit downstream and
differ between blocked and crossed. Say whether it sits at edge, origin or
consumer so an edge pass is not called an exploit (`waf-live-policy`, claim
gate). If the only channel is "if it worked, something would happen," try one
alternative consumer, error shape, timing, state or callback, then bound the
work and record what would open a channel. Deep payload grinding cannot fix a
closed oracle.

## Decide: go deep, probe first, spread, or park

Keep the choice a sentence with a reason, not a score; the `bypass` board ranks
candidates, these gates decide spend.

- **Go deep** when the door is real/on the goal path, baseline is valid, and a
  channel exists — especially custom/cross-layer or a unique-chain root cause.
  Spend depth on the closed link.
- **Probe first** if a cheap canary, front-door request or one-property
  differential can settle a gate. Unknown → one bounded probe, not a stop.
- **Spread** if the control is a generic edge rule with no tested door, an
  unfixable baseline prerequisite, a closed observation, or sibling-inherited
  behavior (`map-store` dedupe).
- **Park** only a known dead end with a wake condition; cap depth by a known
  dead end, closed oracle or `live-testing-policy` boundary, not payload count
  or difficulty.

Spread while depth is not justified; depth once these gates show the
bottleneck. **Recon → hunt:** recon maps controls cheaply (canary, front door,
error/fallback, sibling, prior card) and hands over a **control packet**; hunts
pick depth from it and send the first named discriminator live
(`general-security-testing-policy`'s `testing-posture.md`, *Live-first
validation*). Packets are leads, not assignments; update when the first probe
changes the picture.

## Class stacks and control packet

Class stacks belong to `injection-testing-policy`, `xss` and `idor-live-policy`:
ask whether the surviving representation reaches the consumer and an observable
effect. Same `(control_id, layer, parser boundary, consumer/sink, execution
context/trust boundary, fix)` tuple = same card/family; a new layer, consumer,
trust edge or fix = new depth.

Use this short block for recon→hunt notes or the top of a card. The durable
record is still the MapStore control card (`map-store` *Control records*:
`behind`, `consumer`/`payoff`/`gives`, `reach`, `delivery`, `feedback`/`gate`,
`next`, open `family` rows). Don't mint a second schema or score.

    Control packet
    - control: <card id or new> @ <host/route/input>
    - acts: <layer + mechanism; reads/ignores; canary verdict>
    - baseline: <allowed request + owned session/client shape; normal effect>
                | invalid: <missing prerequisite>
    - door: <consumer / action / data / trust edge behind>
            | unknown (probe first) | dead end: <evidence>
    - observe: <channel + where it sits>
               | none found: <what was tried>
    - weight: <central|peripheral> · <generalizes|one-off>
              · <custom/cross-layer|known vendor> · <dup note>
    - next: <one gate probe or first family; what result stops or changes the move>

Put the item that most changes the next decision first. `unknown` is a
legitimate value; don't fill it with confidence.

## Owners and limits

`blocker-first-analysis` owns the operator line; `map-store` owns the card;
`bypass` owns the board and enforcer index. `waf-live-policy` owns WAF/filter
interpretation and the claim gate; `injection-testing-policy` and class skills
own mutation families and proof; `impact-fit-policy` owns door worth;
`hypothesis-expansion-policy` owns chain branches; `assumption-testing` owns
server invariants; `idor-live-policy` is the baseline/state-diff exemplar;
`live-testing-policy` owns allow/ask/stop.

This is not a score or "prove the door first" gate on blind, server-side,
stored or access probing: black-box trial-and-error is the method. Harm
boundaries are never bypass targets; payload families, card schema and blocker
reporting stay with their owners.
