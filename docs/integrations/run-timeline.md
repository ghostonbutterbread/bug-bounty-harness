# Run timeline integration dossier

- **Status:** review-ready
- **Owner:** BBH (Agent Audit)
- **Branch:** `feat/run-timeline`
- **Base commit:** `8a9ada439f34145f466ffd53cd227340b332414e`
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-03
- **Owning feature branch/ref:** `feat/run-timeline`
- **Latest immutable recovery checkpoint:** the commit that adds this dossier
- **Feature implementation commit(s):** same commit
- **Inspiration / canonical references:** Juice Shop skill-discovery lab: hunters
  tested classes without loading the skill that covers them, and auditing that
  took ad-hoc scripts. `skills/agent-audit/SKILL.md`, `scripts/append_attempt.py`.

## Intent

Give `/agent-audit` a standard, read-only way to see one run's methodology:
numbered calls with stated intent and reasoning, skill loads, and the classes
the agent recorded versus the skills expected for them. No change to Attempts,
transcripts, or any runtime behavior.

## Implemented contract

- `skills/agent-audit/scripts/run_timeline.py <transcript> [--children] [--full]
  [--out FILE] [--meta-dir DIR]` and `--recent N`. Claude Code and omp formats
  detected per file and streamed line by line.
- Calls are numbered from Claude `type: assistant` lines only; `api-request-blob`
  lines replay earlier calls and are not counted.
- Classes come only from `"vuln_class"` in commands that run `append_attempt`
  directly or through a wrapper an earlier call wrote (cat/tee/Write).
  Expectations live in `skills/agent-audit/references/class_skills.json`.
- Never prints shell commands, tool inputs beyond intent or file path, or tool
  results; all printed text goes through `redact_attempt_value` plus a bare-JWT
  scrub; raw HTML is escaped. `--out` refuses `.jsonl` targets and writes `0600`.
- Non-claim: pattern-based (`exhaustive: false`); a missing load or class is unknown.

## Evidence and review

- Tests: `tests/test_run_timeline.py` (12 passed, synthetic fixtures);
  `tests/test_skill_hygiene.py` and `tests/test_agent_audit_skill.py` pass.
  Full `tests/`: 2403 passed, 16 failed, all known environment-only
  (`tests/test_safety_incident.py` needs a worktree venv;
  `test_task_proxy_incident_capture.py::...test_managed_capture_must_be_private_and_held_for_write`
  also fails on beta).
- Mutation check: disabling the JWT scrub, the `clean()` call in truncation, or
  the `type: assistant` filter each fails a test.
- Manual: Claude run-3 hunter and newest superdrug omp session render in under
  0.3 s; output kept out of the repository.
- Independent review: not yet; Ryushe reviews before merge.

## Blockers and deferred work

None blocking. Deferred, by choice: an opt-in flag to print redacted commands;
more class aliases (`missing-reauthentication`, `user-enumeration`, `-chain`
suffixes stay "no expectation" until Ryushe maps them).

## Interruption / resume handoff

- **Exact resume point:** review the diff, then merge into a clean beta worktree.
- **Working-tree state at handoff:** clean.

## Decision gates

- **Integration gate:** Ryushe review; suite green apart from the known
  environment-only failures.
- **Activation / cohort gate:** none; skills sync publishes the script and pointer.
- **Promotion gate:** normal beta → main promotion.

## Decision record

- 2026-12-03 — created; implementation and tests committed for review.
