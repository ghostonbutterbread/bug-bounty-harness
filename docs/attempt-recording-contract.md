# Attempt Recording Contract

## Purpose

**Attempts are the append-only record of what an agent deliberately sent to an
target or exercised against a target.** They answer:

> What exact techniques, payload families, representations, comparisons, and
> request outcomes have we tried on this application surface?

They are not a general stream of every live observation. Do not turn Attempts
into an application-facts store, a private reasoning log, a finding queue, or a
human handoff journal.

The practical future question is:

```text
How deep did we test this endpoint/input/flow, what did we send, what changed
between variants, and what happened?
```

## Ownership and routing

| Record type | Canonical destination | What belongs there |
| --- | --- | --- |
| Deliberately sent payload, representation, parameter mutation, method/body/header variation, browser action, or controlled request comparison | **Attempts** | Exact attempt, target/input, payload family, meaningful changed dimension, response/outcome, and stop/pivot reason. |
| Agent's plausible but untested branch, next discriminator, ownership/continuation state | **Hypothesis Ledger** | Private candidate reasoning, anticipated chain, future test, blocker, and attempt/artifact reference. |
| Reusable observed fact plus one bounded unresolved security question | **Leads** | Sanitized public MapStore projection with lifecycle state, next discriminator or blocker, and pointers; do not copy private rationale. |
| Durable target fact or reusable tested-state conclusion | **MapStore** | Concise observed behavior, defense/parser/auth boundary, representative families, pressure state, and Attempts pointer. |
| Human-facing chronology, decision, handoff, or blocker | **Bounty Notes** | Why the hunt prioritized, pivoted, paused, or handed off work; link MapStore and Attempts. |
| Evidence-backed reportable impact/proof | **Findings** | Report lifecycle, reproducible proof, impact, and links to the supporting Attempts/MapStore artifacts. |

An attempt may cause a MapStore fact or generate a Hypothesis, but it does not
replace either. Link records with a redacted `attempt_id` or sanitized artifact
path; do not duplicate every payload into MapStore, Notes, or the Hypothesis
Ledger.

## When an agent must write an Attempt

Write one Attempt for every **deliberate target-directed test**, including:

- each LFI/SSRF/SQLi/XSS/path-traversal/deserialization/etc. payload;
- each meaningful encoding, parser, transport, context, method, parameter,
  body, header, role, object, timing, or browser-state variation;
- baseline/canary requests that establish the comparison;
- blocked, challenged, rate-limited, request-error, reflected-but-inert, and
  not-reflected outcomes when they result from a deliberate attempt;
- a deliberate retest of a named historical attempt or family.

Do **not** write an Attempt for passive reconnaissance, a static inference, an
untested idea, routine UI navigation with no target-directed test, or a general
observation that does not identify what was attempted. Route those records using
the table above.

A sequence is encouraged when each next request tests a named uncertainty or
changes a meaningful dimension. Stop/pivot when variants are materially
equivalent or no longer provide information.

## Required writer and stable fields

BBH agents must use the compatibility writer rather than appending JSONL
manually.

From a shell, record one Attempt with the indexed command. `bbh` runs it with
the selected checkout's interpreter and Bounty Core, so it needs no
`PYTHONPATH`, `cd`, or virtualenv activation:

```bash
bbh scripts/append_attempt.py --program <program> --lane <lane> --run-id <run-id> --timestamp-now <<'JSON'
{"tool": "lfi-tester", "target": "https://app.example/download?file=REDACTED",
 "outcome": "blocked", "stop_reason": "normalizer removed traversal separators",
 "vuln_class": "lfi", "payload_family": "traversal-encoding", "input_location": "query:file"}
JSON
```

It reads one JSON object from stdin (or `--json`), writes to the existing
program lane's `<lane>/attempts/_runs/<run-id>/attempts.jsonl`, and prints the
stored `attempt_id`, `run_id`, and `path`. To record every attempt sent in one
turn with a single call, pass a JSON array of objects instead: each is checked
before any is written (one bad entry writes nothing and names its position),
`--timestamp-now` stamps each, and the receipt lists `attempts` (one
`attempt_id`/`run_id` per entry) with the shared `path`. When a `stop_reason`
or `outcome` names a block (`blocker`, `denied`, `403`, `waf`, ...) or a signal
(`confirmed`, `executed`, `bypassed`, ...), the receipt starts with `next`: the
skill to load next.
Use `--path <attempts.jsonl>`
instead of program/lane/run when a packet hands over the exact stream,
`--family` for a custom lane, and `--agent-id`/`--model-id` for the optional
`ai_reviewed_by` tag. Keep the quoted `'JSON'` heredoc delimiter so the shell
does not expand `$` or backticks inside payloads. `--timestamp-now` supplies the
required timestamp at recording time; put an explicit `"timestamp"` in the JSON
instead when recording later. Run IDs use letters, digits, `.`, `_`, and `-`;
omit `run_id` from the JSON (or make it equal the destination run). A missing
or non-string required field, missing or invalid JSON, a conflicting `run_id`,
or an uninitialized program lane is rejected with exit status 2 and no Attempt
is written. `python -m agents.attempts` is deliberately not a CLI.

For an inline import or a task-owned Python script, use the **same checkout and
interpreter** selected by `bbh`. The system Python and a different checkout's
virtualenv may import an older or missing Bounty Core; `agents.attempts` then
fails with an `ImportError` naming the interpreter, the loaded `bounty_core`,
and these remedies. Check the writer without writing an Attempt:

```bash
( cd "$(bbh --root)" && .venv/bin/python -c 'from agents.attempts import append_attempt; print("attempts-ready")' )
```

Run a task-owned Python script with that checkout's `.venv/bin/python` from its
root (or use `bbh <repository-relative-script>` for an existing BBH tool).
If the selected checkout's virtualenv is missing or has the wrong installed Core
revision, provision **that checkout** with `./setup.sh --install-python-deps`;
do not inject another checkout into `PYTHONPATH`. This import check proves the
writer is available, not that a Hoster run recorded an Attempt.

```python
from agents.attempts import append_attempt, utc_timestamp

stored = append_attempt(attempts_path, {
    # Stable BBH contract
    "timestamp": utc_timestamp(),
    "tool": "lfi-tester",
    "target": "https://app.example/download?file=REDACTED",
    "outcome": "blocked",
    "stop_reason": "normalizer removed traversal separators",

    # Shared Core enrichment
    "run_id": "run-...",
    "vuln_class": "lfi",
    "event_type": "probe",
    "payload": "../.../REDACTED",
    "payload_family": "traversal-encoding",
    "input_location": "query:file",
    "variable_changed": "double URL encoding",
    "comparison_to": "A-previous-attempt-id",
    "expected_information": "distinguish pre-routing decode from backend path validation",
    "http_status": 403,
})
```

For an axis ladder, add a flat top-level `axes` object to each Attempt (for
example `{"char": "backtick", "context": "title"}`) and keep one
`payload_family`; `variable_changed` is the fallback. Render the filled and
missing cells with `bbh scripts/render_grid.py --program <program> --lane <lane>
--run-id <run-id> --axis char=lt,gt --axis context=attr` (override the declared
values to match the ladder). Don't put `authorization`, `cookie`, `token`,
`secret`, `password`, `nonce`, `state`, `csrf` or `api_key` in an axis or field
name when its value is only a label: the writer stores anything under such a
name as `REDACTED`, so `absent` and `other-user` end up looking the same. Call it
`tok`, `jar`, `xsrf` or `auth_as` instead, and never put a real value there. The
receipt's `redacted` list names every field the writer wiped. Rows the grid
can't read are counted as `Skipped (invalid)`. Grid output is streamed
incrementally, and
oversized Cartesian grids are refused with an error instructing the caller to
narrow with `--axis` or the filters instead of allocating the full grid.

The writer validates the five required compatibility fields and **does not fill
missing compatibility fields**: callers must supply `timestamp` (for example,
with `utc_timestamp()`), `tool`, `target`, `outcome`, and `stop_reason` for every
Attempt. It normalizes generic Core fields, assigns a schema version and
`attempt_id`, locks the append, and redacts common secret-bearing material
before persistence. Use the returned `stored` row's
`attempt_id` when linking another record.

Hybrid workers that cannot import BBH must still produce one valid JSON object
per line with the five stable BBH fields above. Add the Core enrichment fields
when available. Never hand-write a generated index or projection.

## Minimum useful attempt content

Every record must identify:

1. **Target and input:** target URL/operation plus parameter, body field,
   header, object, browser action, or other input location.
2. **What was sent:** payload/canary or safe representation, payload family, and
   request/browser mechanism.
3. **Why this variant:** baseline, changed dimension, comparison target, or
   question it was intended to distinguish.
4. **What happened:** outcome, status/error class, observed transform/context,
   and stop or pivot reason.
5. **Attribution:** tool/agent, timestamp, and run when available. When a model
   made the interpretation, add the optional `ai_reviewed_by` tag through
   `append_attempt(..., agent_id=..., model_id=...)` (or equivalent event
   fields); do not invent a model ID for legacy or unknown work.

Use open-world top-level fields or `details` for class-specific information; a
new class never needs an adapter before it can record attempts.

A canary or payload that a control stopped is also a **sighting** of that
control: add `control_id` (its control card's ID) and `verdict` (`encoded`,
`stripped`, `rejected`, `raw`, `truncated` or `transformed`). The shell writer
refuses a `control_id` without a verdict from that list, or with no card in the
lane;
the card counts its sightings (`skills/map-store/references/control-records.md`).

## Reading without noise

A run file is the forensic view for one execution. Agents do **not** need to
know an exact run ID to review a program/lane broadly. From a shell, use
`bbh scripts/read_attempts.py --program <program> --lane <lane> --host <host> --class <class>`
(`--run-id <run> --json` for one run's full records). From Python, use
`read_attempt_bucket(program, lane=..., where=..., limit=...)` for a bounded
newest-first query across that lane's run files (add `family=` outside
`web_bounty`), then use `read_attempts(exact_path, ...)` only when a
specific run needs inspection. The bucket is a read-time view of canonical run
JSONL—not a second writable evidence store.

Filter with generic event fields such as `vuln_class`, `producer`/`tool`,
`subject`/`target`, `outcome`, `run_id`, or class-specific top-level metadata
when present. MapStore keeps concise promoted facts and representative Attempt
references; it is not an exhaustive payload index.

## Safety and redaction

Never put raw cookies, bearer values, CSRF/nonce/state values, passwords, API
keys, reset links, private headers, or unredacted private request/response bodies
in an Attempt. Use opaque references or `[REDACTED]` values. The writer redacts
known forms, but agents must not rely on redaction as permission to submit
secrets into their inputs.

## Promotion rule

At a natural test/pivot/completion checkpoint:

- promote a concise reusable target conclusion to **MapStore**, with the
  Attempts path/ID and representative payload families;
- preserve untested but plausible next branches in the private **Hypothesis
  Ledger**, with Attempt/MapStore references;
- when a reusable observed fact leaves one bounded unresolved security question,
  create or update its sanitized public **Leads** projection with its next
  discriminator or blocker; do not copy private candidate rationale;
- write **Bounty Notes** only when a human-facing decision or handoff is needed;
- promote reportable proof through **Findings**.

Raw attempt history remains canonical in Attempts.