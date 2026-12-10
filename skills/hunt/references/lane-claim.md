# Lane claim for independent runs

Bunny campaigns lease surfaces, but two independent runs (separate `/hunt` or
`/goal` sessions) only see each other through Coverage. One crawler-CORS lane
was swept twice in parallel, 44 hosts each, and the duplicate surfaced only when
the second run wrote its lead.

## Before live work on a class and host

```bash
bbh agents/coverage.py brief --program <program> --family <family> --lane <lane> \
  --class-name <class> --host <host>
```

Look for another run's recent `in_progress` item: its `agent`,
`assessment_run_id` and `updated_at` say who holds the lane and since when. If
one is live, read that run's handoff in `/bounty-notes` and either pick another
lane or coordinate; do not duplicate it. An old `in_progress` row whose run has
ended is open work, not a claim; continue it from its evidence.

## Record your own claim early

After your first deliberate test on a mapped surface, assess it `in_progress`
with your identity and that Attempt as evidence, instead of waiting for a pivot:

```bash
bbh agents/coverage.py assess --program <program> --family <family> --lane <lane> \
  --surface-id S-... --class-name <class> --expected-fingerprint '<from brief>' \
  --status in_progress --reason '<what you are testing>' \
  --agent <agent-id> --run-id <run-id> --evidence-ref attempt:<run-id>:<attempt-id>
```

`assess` needs an existing Attempt as evidence, so send and record the first
test before you claim. This is the normal `/coverage` assessment, not a new
store; `in_progress` still means work remains, never a negative result.
