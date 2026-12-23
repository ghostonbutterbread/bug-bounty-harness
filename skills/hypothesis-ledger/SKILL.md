---
name: hypothesis-ledger
description: "Use to capture your own hypotheses privately, keep their branches, and reclaim stale owner work."
---

# Hypothesis Ledger

Use during a hunt whenever an agent identifies a plausible, evidence-grounded
idea that it cannot test now because a boundary, a stronger selected branch, or
a recorded pause keeps its discriminator from being sent. This is BBH's
private-first continuation ledger; it is not MapStore and it is not a findings
ledger. MapStore keeps observed facts; Bounty Notes keeps human decisions and
handoffs; raw attempts stay in their scoped attempts artifact.

## Capture discipline

Before deepening one lead, preserve every distinct plausible angle as a private
candidate. Each record should name the observed basis (via non-secret evidence
pointer), proposed chain, surface/normalized URL when known, tags, next
safe discriminator or concrete blocker, and wake condition. Do not discard an
idea merely because it is not the current highest-information test. When the
idea's next discriminator is a permitted live action on the current surface,
send it first and capture the result; capture is the fallback.

## Core behavior

- Capture each distinct idea that cannot be tested now immediately as a private `candidate` owned by the
  current `agent_id` + `run_id`; capture the result of one that was sent.
- Renew the owner lease through the Hypothesis Store lifecycle hook. It uses
  Bounty Core's namespaced heartbeat primitive, so future modules can adopt the
  same atomic liveness semantics without depending on BaseTeam. The default
  private TTL is two hours. Time passing does **not** release an active agent's
  backlog; only a missing owner heartbeat makes unresolved work reclaimable.
- Do not automatically query another agent's unexpired hypotheses. There is no
  cold-start or default peer/app query: ordinary `list` remains private, and
  `continuation` remains counts-only.
- Delegate only one selected branch to one child. The child receives that branch
  only, not the parent agent's other private hypotheses.
- At a natural completion/pivot checkpoint, query `continuation` first. It
  returns counts only; do not inject candidate content unless the owner elects
  to review it.
- MapStore records observed facts. Link evidence through `--evidence-ref`, but
  do not write an untested hypothesis into MapStore as factual behavior. When a
  private candidate has a durable observed fact plus one bounded unresolved
  security question, create or update the sanitized `/leads` projection; it may
  link this hypothesis ID but must not copy private rationale.
- Ordinary `list` is private to the caller's exact `agent_id` + `run_id`.
  For deliberate follow-up, select a concrete public MapStore Lead ID/path and
  use `lead-followup`; it returns that public card plus only owner, released, or
  stale/reclaimable context linked to that exact Lead or a card it replaced. It never grants a broad
  peer-hypothesis feed.

## Retrieval modes

Use exactly one named mode only when its review purpose is explicit:

1. **Private continuation:** `list` and `continuation` are the normal owner
   retrievals. They never reveal active peers. `continuation` returns counts
   only.
2. **Exact public Lead follow-up:** `lead-followup` requires one exact public
   MapStore Lead ID/path and retains its legacy relative/absolute aliases. It
   is separate from broad review.
3. **Explicit review:** `peer-surface-review` deliberately exposes unresolved
   peer context only for one required normalized `--surface` plus `--url` and
   the literal `--review-intent current-surface-peer-history`. `operator-app-review`
   is the bounded program-wide operator view; it requires a named
   `--operator-request-id` and literal
   `--operator-intent application-thinking-review`.

Never invoke a peer or operator review as a default, a cold-start memory query,
or a fallback from `list`, `continuation`, or `lead-followup`.

## Commands

Use the selected lane's dispatcher:

```bash
bbh agents/hypothesis_ledger.py create <program> --family web_bounty --lane web \
  --agent-id <agent> --run-id <run> \
  --title "Worker may fetch signed export URL under a different auth context" \
  --surface export --url "https://app.example/export" \
  --tag export --tag worker --tag auth-boundary \
  --expected-chain "signed URL -> worker fetch -> cross-account object" \
  --next-discriminator "owned two-account export comparison" \
  --evidence-ref "mapstore:recon/maps/export/..." \
  --lead-id "<MapStore-relative-public-lead-path-or-legacy-absolute-path>"

bbh agents/hypothesis_ledger.py heartbeat <program> --agent-id <agent> --run-id <run>
bbh agents/hypothesis_ledger.py continuation <program> --agent-id <agent> --run-id <run> --surface export
bbh agents/hypothesis_ledger.py transition <program> H-... --agent-id <agent> --run-id <run> --status active
bbh agents/hypothesis_ledger.py list <program> --agent-id <agent> --run-id <run> --url "https://app.example/export" --tag worker
bbh agents/hypothesis_ledger.py release <program> H-... --agent-id <agent> --run-id <run>  # needs a hypothesis created with --lead-id; if yours wasn't, create it again with one and complete this one as combined
bbh agents/hypothesis_ledger.py lead-followup <program> --agent-id <agent> --run-id <run> --lead-id "<MapStore-relative-public-lead-path-or-legacy-absolute-path>"
bbh agents/hypothesis_ledger.py peer-surface-review <program> --agent-id <agent> --run-id <run> \
  --surface export --url "https://app.example/export" \
  --review-intent current-surface-peer-history [--tag worker] [--status candidate] [--limit 1..50] [--cursor <cursor>]
bbh agents/hypothesis_ledger.py operator-app-review <program> --agent-id <agent> --run-id <run> \
  --operator-request-id "<operator-request>" --operator-intent application-thinking-review \
  [--status candidate] [--limit 1..100] [--cursor <cursor>]
bbh agents/hypothesis_ledger.py delegate <program> H-... --agent-id <parent> --run-id <parent-run> --child-agent-id <child> --child-run-id <child-run>
bbh agents/hypothesis_ledger.py reclaim <program> H-... --agent-id <new-agent> --run-id <new-run>
bbh agents/hypothesis_ledger.py complete <program> H-... --agent-id <agent> --run-id <run> --status completed
```

## Tabletop and automation preflight

First inspect `bbh agents/hypothesis_ledger.py --help`; do not invent a
command surface. Offline exercises must use the real CLI and a task-scoped
`--root` (before or after the command, like `--family`/`--lane`), for example:

```bash
bbh agents/hypothesis_ledger.py --root /tmp/hypothesis-tabletop create <program> ...
```

Retain the temporary-root path plus sanitized command/result summaries. Never
write ledger records directly to SQLite or emulate a missing CLI. To choose an
active branch after preserving alternatives, run `transition ... --status active`
and verify it remains private to the current owner.

## Storage

The ledger is lane-local at:

```text
~/Shared/<family>/<program>/<lane>/hypotheses/hypothesis_ledger.sqlite
```

It stores non-secret coordination metadata only. The current access control is a
**trusted-cooperative agent protocol**, not a security boundary against arbitrary
same-OS-user processes: callers must use the BBH CLI and must not impersonate
another agent/run identity. Do not put cookies, tokens, credentials, raw
requests, or sensitive response bodies in titles, tags, evidence references, or
expected chains.

## Completion rule

A surface can be marked exhausted only after the owner receives the optional
continuation count and consciously decides whether to review remaining private
ideas. An agent is never required to clear every candidate before moving on, but
a candidate with a permitted discriminator is tested at the next checkpoint
before new mapping; a static read does not retire it, and capture does not either.
