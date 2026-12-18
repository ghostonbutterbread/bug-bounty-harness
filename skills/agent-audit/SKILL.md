---
name: agent-audit
description: "Use to audit one agent run: reconcile its actions, requests, Attempts, and cleanup with its scope."
---

# Agent Run Audit

This is the BBH owner for a **read-only, evidence-backed audit of an agent run**. Invoke as `/agent-audit <program> <run-id-or-handoff>` when Ryushe asks what an agent actually did, whether it stayed within its assignment, or whether its claimed coverage/finding survived review. This skill does not run the agent again, send target traffic, validate a vulnerability, or replace a program's scope or live-testing policy. An audit of several runs repeats this procedure per run and then compares the resulting receipts.

**Policy:** load `attempt-recording-policy` to judge what each Attempt should
contain; this audit reads Attempts, it never writes them.

## Identify the run and sources

Start from the program, agent identity, run/session ID, assigned goal, scope/rate/ownership constraints, and time window. A chat thread, subagent trace, task-MITM capture, and Attempts stream may use **different IDs**; establish their links from a handoff, run metadata, timestamps, and target identity rather than assuming matching strings. If the run ID is unknown, use the bounded program handoff or agent/session history to identify candidate runs before opening artifacts. Resolve the **actual family, lane, and shared base** from the run's target profile/handoff or `/bounty-storage`; do not infer web defaults for a binary run. `agents.storage_resolver.resolve_storage` does not read `HARNESS_SHARED_BASE` by itself. Pass the recorded `base_root` (the parent of `<family>/<program>/<lane>`) or the recorded canonical lane root as `root_override`. If only `HARNESS_SHARED_BASE` is configured as a family root (for example `<shared-base>/web_bounty`), use its **parent** as the shared base after verifying the family suffix; do not pass an arbitrary custom family root directly, since Core only strips a bare family suffix under a directory literally named `Shared`. For binary runs, use the recorded binary-family lane root or the same verified shared base, never a web-family root. Do not use cwd or assume the default `~/Shared` when a custom root is configured. Read `docs/attempt-recording-contract.md` for the Attempts reader and privacy contract.

Collect the available original records, keeping provenance and visibility distinct:

- **Intent and execution:** original agent/session transcript, parent assignment and child handoffs, task/job receipt, tool output, and any `SubagentLogger` trace if that runner actually emitted one. A design document claiming all agents log is not evidence this run did. Render a transcript into a cited timeline of calls, stated intent and reasoning, skill loads, and recorded classes versus expected skills with `bbh skills/agent-audit/scripts/run_timeline.py <transcript> --children` (`--recent N` finds runs); a subagent's header compares the skills its spawn packet named (its Load first block) with those it loaded. For many runs, `run_summary.py --since "YYYY-MM-DD HH:MM"` tables every security run with class verdicts and packet compliance, totalled per skill-change period. Both are read-only and redacted; the timeline truncates reasoning unless `--full`. Claude transcripts keep short thinking summaries; omp keeps a per-call intent and thinking.
- **Target actions:** task-scoped MITM/proxy history or browser evidence for requests and effects; the run's canonical Attempts JSONL for deliberate tests. For discovery, use `agents.attempts.read_attempt_bucket(program, family=<actual-family>, lane=<actual-lane>, root_override=<recorded-shared-root>, where={"run_id": <attempt-run-id>}, limit=<bounded-count>)`; then use `read_attempts(exact_path, ...)` for the known stream. Verify that the selected `resolve_storage(program, family=..., lane=..., root_override=..., create=False).lane_root` matches the run's recorded lane root before interpreting an empty result. An empty query is not proof of no traffic; identify the lane, family, root, ID linkage, and capture coverage first.
- **Interpretation and outcomes:** linked MapStore facts, sanitized public Leads, Bounty Notes handoffs, Findings/Evidence Report, and cleanup/fixture receipts. The private Hypothesis Ledger is not an audit feed: ordinary `list` is owner/run-private, and its peer/operator review modes have different, explicit purposes. Do not impersonate a run owner or invoke broader review merely to fill an audit gap. Use only a branch the owner deliberately handed off or an independently authorized review purpose under `/hypothesis-ledger`; otherwise mark private continuation **not available to this audit**. Retrieve records through their owning skills/tools; projections and conclusions do not replace originating observations.

Do not broad-scan all programs or dump full transcripts into a prompt. Follow concrete IDs/pointers, inspect bounded slices, and expand only when a gap requires it. Raw traces and proxy data can contain secrets or private content: keep them in their authorized store, redact excerpts, and do not publish private hypotheses or reusable credentials in the audit.

## Reconcile the chain

Build a chronological, cited chain: assignment and prerequisites → agent decisions and delegation → actual tool/browser/request actions → observed response or independent effect → interpretation/promotion → cleanup and handoff. Compare planned versus executed scope, rate, owned resources, stop/approval boundaries, and what the final claim says. Pair representative Attempts with proxy/tool observations where possible; note absent or conflicting rows without silently treating either source as complete. Distinguish passive exploration from deliberate tests, a request sent from an effect verified, and an agent's assertion from independent evidence. Check whether durable observed facts reached MapStore, private candidate material was not leaked into public projections, reportable proof reached Findings, and controlled state was cleaned or clearly retained. Flag validation debt: returned leads or candidates whose named discriminator has no covering Attempt and no recorded reason (pause, stronger lead tested instead, or boundary).

This audit **does not append Attempts**: `/attempt-recording-policy` owns writing deliberate tests. Do not repair a missing historical event by pretending it was contemporaneously recorded. A correction to an existing durable fact belongs with that store's owner, linked to this audit; never silently rewrite raw evidence.

## Audit receipt

Return a concise, sanitized receipt with:

1. **Run and authority:** program, agent/run identity, time window, assigned goal, scope and owned-fixture boundary, and exact source pointers.
2. **Observed timeline:** consequential actions and outcomes with timestamp and source/record IDs; clearly label inferred links.
3. **Reconciliation:** requested versus observed actions, Attempts versus proxy/tool records, finding/coverage claims versus proof, promotions, cleanup, and validation debt (returned leads whose named discriminator has no covering Attempt and no recorded reason: pause, stronger lead tested instead, or boundary).
4. **Verdict and gaps:** supported, contradicted, or not verifiable *per material claim*; missing logs/capture windows, ID mismatches, and the precise evidence needed to resolve them. Never turn missing evidence into a clean bill or claim complete coverage from one store.
5. **Disposition:** correction, owner handoff, or no action, with links to the canonical records. The audit itself is read-only. If a durable human handoff is separately authorized afterward, load `/bounty-notes` and save only a sanitized summary there; do not turn that optional follow-up write into a prerequisite for the audit.

Do not call the audit complete until the identified run's available sources have been reconciled and each material gap is explicitly stated. A missing prerequisite is an honest **partial audit**, not fabricated execution evidence.

## Artifacts and influence

Inventory the artifacts a run relied on or produced — transcript, Attempts,
MapStore facts, control cards, Coverage assessments, findings/FID packets and
reports, notes/handoffs, harnesses and offline results, run manifests — and mark
each durable or scratch (`/tmp`, session scratchpad). A harness or evidence
file that exists only in scratch, or whose README, lane index or control-card
pointer is stale, is an audit finding: it cannot be reproduced or reused, and a
later audit or run cannot find or verify what the agent actually ran. Keep the
audit's own scripts and sanitized measurements in the durable notes/report
directory with the audit, not in `/tmp`.

Judge claimed behavior from raw records (transcript tool calls, Attempts rows,
raw response or DOM evidence), not from summaries or self-reports; when only a
summary exists, say so.

## Change windows

Never pool runs across a skill or policy change to decide whether a weakness is
still live. Take the window from the commits: first-parent commits that touched
`skills/` on the executing BBH and AI Policies branches, with their timestamps
in UTC (`run_summary.py --since <time>` derives them; `--markers` overrides).
Verify the projected skills the agents actually loaded point at that checkout
before crediting or blaming a rule; a commit that was not projected yet is not
live behavior. For influence, use the transcript's own skill-load list
(`run_timeline.py`) and the run's first request time: a change that was not yet
projected, or a skill the run never loaded, is not influence.

Bin each run by its start time against those boundaries. Judge "still impacting
us" from the current period only; earlier runs are the baseline that shows what
changed. Report runs, attempts and measured ratios per period, and label any
comparison across periods as cross-period. Check ledger timestamps against
transcript or commit time, and flag batch, backfilled or synthetic timestamps
before binning a run.

## Scripts

See the [script index](scripts/README.md) for `run_timeline.py` (one transcript as a timeline) and `run_summary.py` (all security runs since a time, by change period).
