# Control-stack bypass campaigns

Use when any bypass campaign has open controls - XSS, IDOR/access control, SSRF,
LFI, WAF, or another class. This reference is owned by `bypass`; the selected
class skill owns the final consumer/guard proof. Inherit scope/rate/ownership
from `live-testing-policy`, load `bypass` and `control-assessment`, and load the
class skills for the controls and surface (add situation owners such as
`csp-bypass`, `waf-live-policy`, or `xss` when the observed control needs them).

## When to choose which

At campaign start and after each stack checkpoint, read the control board,
coverage and the stack's door/guard/trust edge, then choose:

| Situation | Track |
|---|---|
| Explicit `deep bypass` / control-depth objective | Deep stacks first, with an ordered fallback queue. Capture an execution/effect gem if it appears inside the work; surface-map only to fill a named missing link or when no evidenced stack exists. |
| Explicit `gem bypass` / quick-bypass objective | Quick gems first. When they park or run out, report and let the coordinator decide whether to open deep stacks. |
| Explicit `surface` / map objective | Map controls, routes, writers, consumers, guards, actors and objects; no payload campaign. Hand off stack candidates. |
| Plain `bypass campaign` or Bunny campaign, no mode named | The agent chooses from evidence: executable gems as quick wins plus a deep stack lease when a stack has a real door/guard/trust edge and depth. If the board is thin or no stack has a real door/edge, run surface mapping first and return with candidates. Record the pick and reason in the campaign record. |
| Stack is hot or candidate reproducible | Deepen, then verify; do not switch to surface breadth. |
| Stack parks on a missing writer, consumer, actor, object or link | Launch the bounded search for the missing link (mapper/knowledge sidecar or named live experiment) at this checkpoint; park with a wake condition only after the search result or when the piece is external, then activate the next fallback stack. |
| Gem yields a class-specific effect | Capture, verify and report; keep the deep stack running. |
| Board or coverage is cold, no real door/guard/trust edge | Surface mapping; do not manufacture a deep stack from weak cards. |

## Two tracks

1. **Quick gems.** Work open gem cards whose bypass gives the guarded effect or
   impact now. Do not skip them because they are easy: a working effect is worth
   taking and may be duplicate-prone, so record the root cause and move on; a
   quick gem does not replace the deep-stack queue.
2. **Deep stacks.** Group open cards by host/feature stack (shared handler,
   origin, template, client, consumer, authorization guard, workflow or trust
   edge). Lease one stack per owner, not one URL per owner. Put 1-3 stacks in
   flight depending on resources, plus an ordered fallback queue; include the
   next stack rather than ending when the first stack parks.

A stack is worth a campaign lease when its crossing buys something real
(`gives`/payoff known, or the door is a real guarded action, consumer or trust
edge), and at least one of these is true:

- two or more independent controls sit between the input and the guarded effect;
- a writer, consumer, actor, object, second principal or trust edge is still
  missing and finding it is the work;
- the stack spans edge, server, output encoder, authorization/query scope,
  parser, CSP/browser and a trust edge;
- the control is custom/cross-layer, versioned, or has a parser/transform-order
  mismatch worth modelling.

Do not rank stacks only by how easy one gem is. Do not treat difficulty as a
reason to exclude a stack. Still record the duplicate prior: same host + same
impact chain + same fix is overlap risk, while a distinct file, control,
representation, branch and fix is the depth we want to test.

## Stack lease

Give each stack owner:

- the leased stack (host/feature and the cards already linked to it);
- one Attempt stream and one worker scratch directory;
- the Load first / Read first packet from `bunny` when using Bunny;
- the baseline request shape, owned account/browser lease and aggregate rate;
- the stack's current `next` discriminator and any known blocker/wake condition;
- the instruction to send a context-fit proof attempt early once a plausible
  sink/guard exists, then deepen.

Keep one coordinator reconciling cards, Attempts, MapStore facts and coverage.
When a candidate becomes reproducible, route it to an independent verifier in a
clean owned context before capture; keep the hunter on its stack while the
verifier runs. A verified finding goes to the reporter, not back to the hunter.

## Bypass-chain worksheet

Write this worksheet once at the top of the stack's campaign section (the
campaign record is the audit trail; durable facts still belong in MapStore,
control cards and Attempts).

```text
Stack / lease:
Entry + baseline:
  request/method/fields + owned session/client shape + normal effect:

Controls in data-flow order:
  # | control card / layer | reads | ignores | transform | canary verdict | bypass representation/request | survives to next?
  1 |
  2 |
  3 |

Guarded consumer / action:
  sink, render/template/JS context, CSP/browser, authorization guard, object action, origin handler, real client/consumer:

Proof:
  payload/marker/request + same-shape negative control + independent clean-context verdict:
  (class proof: e.g. XSS browser execution; IDOR owned-account object read/write; WAF origin handler/protected effect)

Impact / trust edge:
  origin/actor/object/trust edge + what crossing buys + delivery + prior proof vs re-run:

Duplicate read:
  same root cause/fix already known? depth factors; prior-work check:

Status / next:
  open / verified / parked (missing edge + wake condition) / fallback stack:
```

The worksheet is not a new store. Put control verdicts and families on the
control card and Attempts (`control-assessment`, `attempt-recording-policy`,
`map-store` *Control records*), reusable target facts in MapStore, and the
campaign decision in the campaign record.

## Campaign record

Create `<campaign-dir>/CAMPAIGN.md` with a compact selection block before the
worker roster. The coordinator updates it at each checkpoint; the exact probes
stay in Attempts and target facts stay in MapStore.

```markdown
# Campaign: <program> <class> - <status> (<date> UTC)

Program / family / lane:
Run ID / run dir:
Objective (verbatim):
Selection mode: agent-selected mixed | deep bypass | gem bypass | surface map
Board snapshot: `<date>` / `controls.py board --program <program> [--class <class>]`
Scope / rules / rate / owned-fixture notes:

## Selection

- Quick gems: <card IDs + one-line reason; or none>
- Deep stack leases: <stack name, card IDs, door/guard/trust edge, owner, Attempt stream>
- Fallback queue: <ordered stacks and the wake/trigger to activate each>
- Surface mapping: <host/feature, question, owner, or none>
- Why this mix: <one or two evidence-grounded sentences>

## Stack worksheets

<one worksheet per leased stack; add parked/verified status updates in place>

## Coordinator decisions

- <timestamp> - <deepen|verify|activate fallback|surface for missing link|park>
  - Evidence: <Attempt/MapStore/control pointer>
  - Next decision point: <what would change the choice>

## Result

- Verified findings: <FIDs/reports>
- Parked stacks: <missing edge + wake condition + untried discriminator>
- Residual surface: <what remains unassessed>
- Report/campaign links:
```

A plain `bypass campaign` can start with an agent-selected mixed campaign; an
explicit user mode (`deep bypass`, `gem bypass`, `surface`) overrides the
selection and is recorded in `Selection mode`. Do not require a separate user
mode choice when the evidence already supports one.

## Control loop

- For each control, answer Door, Baseline and Observation (`control-assessment`)
  and record what the control reads and ignores. Send one-property
  differentiators and keep the resulting representation/request only if the next
  layer still consumes it.
- A bypass through one layer is a carrier, not a stack outcome. Re-trace the
  surviving representation through the next control in data-flow order and keep
  going until the guarded consumer/effect is proven or the next missing link is
  named and searched (endpoint, JSONP/upload/redirect or script gadget, writer,
  consumer, delivery path, actor).
- A blocked representation is evidence about one layer. Vary the
  representation or parser boundary; do not close the stack on one signature
  block. Use the class/situation skill for the observed control: `csp-bypass`
  for CSP, `waf-live-policy`/`waf` for filters, the class skill for the
  consumer/guard proof (for example `xss` or `idor-live-policy`), sanitizer
  packs for sanitizers, and `technology-research` for versions.
- Record every deliberate attempt in the worker's Attempt stream. When a control
  stops a test, file/update its card and keep the family open if a carrier is
  still plausible.
- Prove the class-specific effect at the final consumer or guarded action before
  calling it a finding. The proof needs a controlled effect and a same-shape
  negative control that runs the same page/guard path without the injected
  input or request.

## Stop, park and close

- **Stack verified:** final-consumer/guarded-action proof plus negative control,
  then independent verification in a clean owned context. Capture the finding
  and route the report; do not mark unrelated sibling stacks exhausted.
- **Stack parked:** name the exact missing edge and wake condition (writer,
  consumer, actor, object, second owned principal, tool/lease, rate boundary,
  etc.) and record the tested paths and what the bounded search covered. Launch
  that search before parking; when it cannot supply the link, park it and
  activate the next fallback stack. A missing link in one stack is not a
  campaign negative.
- **Campaign close:** no open stack remains, or every remaining stack has a
  named prerequisite/wake condition and its untried discriminators are recorded.
  State what was proved, what was parked, and what would reopen it. Do not claim
  class-wide exhaustion from one stack.

If a new path lands on an origin, actor or object already used by a verified
impact chain, name the trust edge and say whether that chain is prior verified
context or was re-run on the new path.
