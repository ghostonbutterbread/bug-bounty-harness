---
name: bounty-notes
description: "Use for durable hunt narrative: timeline, decisions, handoffs, blockers, and next-agent guidance."
---

# Bounty Notes

Bounty Notes is the human investigation journal. It answers: "What happened in
this hunt, what did we decide, and what should the next agent do?"

It is not the primary app-memory store. If a note describes what an app, URL,
endpoint, parameter, auth flow, or defense actually does, write that observation
to `/map-store` first, then link or summarize it here when it affects the hunt.

Bounty Notes may point to verbose artifacts, but it should not become the only
place where tested endpoint state or deductions live. If a Markdown or JSON
probe summary says what was tried, what response was observed, why a hypothesis
was killed, or which condition gates further testing, promote the factual part
to `/map-store` and use Bounty Notes only for the hunt narrative, handoff, or
next-step decision.

Exact payload and probe history belongs in the canonical Attempts stream, not
directly in Bounty Notes. Use Bounty Notes to explain why the agent kept
pressure, pivoted, paused, or killed a hypothesis, then link the MapStore entry
and Attempts artifact.

## Fast Routing

- URL/app/surface behavior -> `/map-store`.
- Private live-agent candidate, branch, reclaimable follow-up, or continuation checkpoint -> `/hypothesis-ledger`.
- A reusable observed fact with one bounded unresolved security question -> `/leads`;
  keep private candidate rationale in `/hypothesis-ledger`.
- Deliberately published human hypothesis/decision record, timeline, handoff, or blocker -> `/bounty-notes`.
- Bulk URL queue/review state -> `/url-ingest`.
- Mapped/reviewed coverage -> `/coverage` (live surfaces and static source-file review).
- Exact payload/probe attempts -> the resolved lane's
  `<lane>/attempts/_runs/<run-id>/attempts.jsonl`, created through
  `resolve_attempts_path(...)` and written through `append_attempt(...)`, with
  MapStore pointers. Vulnerability class and surface stay redacted event metadata.
- Concrete findings and proof packets -> `manual_hunter.py` / `/findings`.

If both are true, split it: factual behavior in `/map-store`; private reasoning in
`/hypothesis-ledger`; and, when that fact leaves one bounded unresolved security
question, its public lifecycle projection in `/leads`. Keep the human handoff
here, linked by full URL and shared tags.

## MapStore vs Bounty Notes

- `/map-store`: structured memory for URL/domain/surface/app facts, including
  positive and negative test outcomes, parser behavior, auth gates, reusable
  deductions, and artifact pointers.
- `/bounty-notes`: human-readable hunt narrative, chronology, why a path was
  prioritized or paused, what a future agent should do next, and links to the
  MapStore entries or sanitized artifacts.

Before finishing, check whether every artifact-backed conclusion has a
corresponding MapStore entry at the right scope. A note can say "we paused video
export until an account with create_video is available"; MapStore should say the
specific endpoint returned `ACL_PERMISSION_DENIED`, which variants were tested,
and what evidence file contains the proof.

## Live Hypothesis Boundary

A newly generated agent hypothesis belongs in `/hypothesis-ledger`, not
`notes/hypotheses/`. Keep the ledger creator-private while its owner is live.
Use a Bounty Notes hypothesis only when an agent or Ryushe deliberately
publishes a human coordination decision/handoff that links back to the ledger
ID and non-secret evidence pointers; never mirror a private queue into Notes.

## Canonical Buckets

Default lane root: `~/Shared/{family}/{program}/{lane}/`

- `notes/timeline/YYYY-MM-DD.md` - chronology and decisions
- `notes/hypotheses/<slug>.md` - deliberately published human hypothesis or coordination decisions, linked to ledger IDs
- `notes/handoffs/<run-id>.md` - takeover-ready summaries (pass `--slug <run-id>`; without it the title names the file); `/manual-places-to-hunt`
  ranks the run's evidence into a manual inspection queue for the handoff
- `notes/faq/<slug>.md` - stable solved target facts
- `notes/_index/` and `notes/index.md` - generated lookup/pointers
- `<lane>/attempts/_runs/<run-id>/attempts.jsonl` - exact payload/probe attempts,
  transformations, evidence, block reasons, and next mutations; search them
  across runs with `bbh scripts/read_attempts.py --program <program> --lane <lane>`
  (`--host`, `--class`, `--text`, or `--run-id` for one run)
- `working/scratch/<run-id>/` - durable-but-unpublished quick notes and
  sanitized artifacts promoted from `~/workdir/`
- `scripts/` - reusable program-specific helper scripts, PoCs, repro tools, or
  retest utilities

Do not leave reusable hunt knowledge only in ad hoc scratch notes.

## Commands

```bash
bbh agents/bounty_notes.py init <program> --family web_bounty --lane web
bbh agents/bounty_notes.py note <program> --family web_bounty --lane web --bucket hypotheses --title "Title" --status untested --agent codex --run-id <run-id> --url "https://target.example/path" --tag xss --body "Hypothesis..."
bbh agents/bounty_notes.py artifact <program> --family web_bounty --lane web --run-id <run-id> --agent codex --source /tmp/sanitized.json --note "Sanitized baseline"
bbh agents/bounty_notes.py search <program> --family web_bounty --lane web --url "target.example/path"
bbh agents/bounty_notes.py link <program> --family web_bounty --lane web --source hypotheses/example.md --target ../reports/D01-owned-xss/EVIDENCE.md --relationship report
```

Open `references/bounty-notes-reference.md` for examples, load order, artifact
rules, and the exit checklist. A name another note or artifact already uses is refused, not replaced: pick another `--slug` or file name, or pass the first note's `--run-id` to update it.
