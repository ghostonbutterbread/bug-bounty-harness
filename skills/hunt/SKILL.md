---
name: hunt
description: "Use for the /hunt entry on a program: explore a current surface through normal browser use."
---
# Hunt — Start a Bug Bounty Hunt

For a live application behavior question, explore the relevant feature using
its normal browser behavior and task-proxy requests; use `live-map` for
class-neutral runtime understanding and complementary source/technology lenses.
`browser-session-policy` also permits direct HTTP for small, known-shape
questions. Start from the current surface or a strong lead and connect
observations as you go; a complete map, code inventory, or research sweep is not
a prerequisite. Explicitly offline or collection-only work stays in scope.
When an actual research question needs outside ideas or technical context, load
`research-knowledge-management` and its source map to select useful sources;
existing policy still owns research and conclusion gates. **Lane claim:** before live work on a class and host, run `bbh agents/coverage.py brief --program <program> --family <family> --lane <lane> --class-name <class> --host <host>`; another run's recent `in_progress` row (its `agent`, `assessment_run_id`, `updated_at`) means the lane is taken, so read its handoff and pick another lane or coordinate instead of duplicating it. After your first deliberate test on a mapped surface, `assess` it `in_progress` with `--agent`, `--run-id` and that Attempt as `--evidence-ref`, so parallel runs see your claim; do not wait for a pivot.

## Invocation
```
/hunt <program> [tasks]
/hunt superdrug xss,sqli
/hunt superdrug fuzz --parallel
```

## Examples
```
/hunt superdrug xss
/hunt superdrug xss,sqli,ssrf --parallel
/hunt superdrug fuzz
```
