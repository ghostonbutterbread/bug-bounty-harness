# Agent Audit Scripts

## `run_timeline.py`

- **Purpose:** Render one agent transcript as a Markdown audit timeline: every
  tool call numbered from 1 with its stated intent and timestamp, the thinking
  and visible text that followed it, skill loads (first load per skill), the
  vulnerability classes the agent recorded through `append_attempt.py` versus
  the policy and technique skills expected for them, and spawned subagents.
- **Inputs:** a Claude Code transcript (`~/.claude/projects/<cwd>/<session>.jsonl`
  or `<session>/subagents/agent-<id>.jsonl`) or an omp transcript
  (`~/.omp/agent/sessions/<cwd>/<ts>_<id>.jsonl`), detected per file and read
  one line at a time. `--children` also renders each subagent (Claude:
  `agent-<id>.meta.json` `parentAgentId`; omp: `.jsonl` files in the directory
  named after the session). `--meta-dir` points a copied Claude transcript at
  its original `subagents/` metadata. `--recent N` lists the N most recent main
  sessions of both runtimes with their first prompt.
- **Expectations:** [`../references/class_skills.json`](../references/class_skills.json)
  maps class labels and aliases to policy and technique alternatives; any one
  loaded counts. A compound label such as `xss/ssti` is checked per part.
  Verdicts: `✓ before`, `late @N`, `never`, or `no expectation` for unknown labels.
- **Detection:** Claude `Skill` calls, omp `read skill://<name>`, reads or shell
  commands naming `skills/<name>/SKILL.md`, and `for s in a b; do cat
  .../skills/$s/SKILL.md; done` loops. Classes come only from `"vuln_class"` in
  commands that run `append_attempt` directly or through a wrapper an earlier
  call wrote with `cat >`/`tee`/Write.
- **Outputs:** Markdown on stdout, or `--out FILE` (created `0600`; refuses any
  `.jsonl` path). Reasoning is cut to 300 characters unless `--full`.
- **Mutates:** nothing; transcripts are opened read-only.
- **Privacy:** shell commands, tool inputs beyond intent or file path, and tool
  results are never printed. Printed text passes through
  `agents.attempts.redact_attempt_value` plus a bare-JWT scrub, and raw HTML is
  escaped so a rendered report cannot run recorded payloads.
- **Example:** `bbh skills/agent-audit/scripts/run_timeline.py <transcript.jsonl> --children`
- **Verification:** `python -m pytest -q tests/test_run_timeline.py` (synthetic fixtures only).
- **Owner/scope:** Agent Audit skill.
- **Last verified:** 2026-12-03.
- **Coverage:** pattern-based (`exhaustive: false`). A skill read some other way
  or an Attempt written without `append_attempt` is not seen; a missing load or
  class is unknown, not proof of absence.
