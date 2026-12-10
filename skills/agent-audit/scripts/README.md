# Agent Audit Scripts

## `run_timeline.py`

- **Purpose:** Render one agent transcript as a Markdown audit timeline: every
  tool call numbered from 1 with its stated intent and timestamp, the thinking
  and visible text that followed it, skill loads (first load per skill), the
  vulnerability classes the agent recorded through `append_attempt.py` versus
  the policy and technique skills expected for them, spawned subagents, and,
  for a subagent, packet compliance: the skills its parent's spawn prompt named
  versus the skills it loaded.
- **Inputs:** a Claude Code transcript (`~/.claude/projects/<cwd>/<session>.jsonl`
  or `<session>/subagents/agent-<id>.jsonl`) or an omp transcript
  (`~/.omp/agent/sessions/<cwd>/<ts>_<id>.jsonl`), detected per file and read
  one line at a time. `--children` also renders each subagent (Claude:
  `agent-<id>.meta.json` `parentAgentId`; omp: `.jsonl` files in the directory
  named after the session). `--meta-dir` points a copied Claude transcript at
  its original `subagents/` metadata. `--recent N` lists the N most recent main
  sessions of both runtimes with their first prompt.
- **Expectations:** [`agents/class-skills.json`](../../../agents/class-skills.json),
  the canonical class table Bunny packets also use, maps class labels and
  aliases to policy skills and to a technique skill with its `lanes` and
  `situational` sub-skills; any one policy and any one technique, lane, or
  situational skill loaded counts. A compound label such as `xss/ssti` is
  checked per part. Verdicts: `✓ before`, `late @N`, `never`, or
  `no expectation` for unknown labels.
- **Packet compliance:** shown in a subagent's header with `--children`, or for
  a subagent rendered alone when its parent is found (Claude: meta `toolUseId`
  and `parentAgentId`; omp: `parentSession` or the sibling session file). Names
  come from the spawn prompt's **Load first** block (heading or label; every
  backticked name, plus bare known skill names) when present; otherwise from
  known skill names in backticks anywhere plus bare ones in a clause after
  "load". The line reads `packet named (…): …; loaded: … @N; not loaded: …`.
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
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest -q tests/test_run_timeline.py` (synthetic fixtures only).
- **Owner/scope:** Agent Audit skill.
- **Last verified:** 2026-12-03.
- **Coverage:** pattern-based (`exhaustive: false`). A skill read some other way
  or an Attempt written without `append_attempt` is not seen; a missing load or
  class is unknown, not proof of absence.

## `run_summary.py`

- **Purpose:** Summarize every security agent run since a local time: one
  Markdown row per run (start and end, runtime, harness, project, agent, calls,
  skills loaded, class verdicts ✓/late/never, packet loaded/named for
  subagents, running) and totals per period between skill-change markers.
- **Inputs:** `--since "YYYY-MM-DD HH:MM"` (local). Scans Claude Code
  `~/.claude/projects/*/*.jsonl` and `*/*/subagents/agent-*.jsonl` and omp
  `~/.omp/agent/sessions/*/*.jsonl` and `*/*/*.jsonl` (never `changes*`)
  modified since then. A security run loaded `general-security-testing-policy`,
  recorded a vuln_class, spawned a Bunny worker, or is one.
- **Change markers:** first-parent commits that touched `skills/` on BBH
  `beta` (the executing checkout's repository) and AI Policies
  `beta/grant-policies` (the git toplevel of
  `~/.claude/skills/general-security-testing-policy`), falling back to
  `origin/<branch>`. `--markers "YYYY-MM-DD HH:MM[=label],..."` overrides them;
  `--markers ""` gives one period. Runs fall in the period where they started;
  runs that started before `--since` fall in the first.
- **Outputs:** Markdown on stdout, or `--out FILE` (created `0600`; refuses any
  `.jsonl` path). A run is `running` if its transcript changed in the last 10
  minutes.
- **Mutates:** nothing; transcripts are opened read-only and git is only read
  (`rev-parse`, `log`).
- **Privacy:** same as `run_timeline.py`, whose parser and `clean()` it uses:
  no command, tool input, or tool result is printed. The agent column shows a
  subagent's type and description, an omp title, or a redacted 60-character
  preview of a main session's first prompt.
- **Example:** `bbh skills/agent-audit/scripts/run_summary.py --since "2026-12-03 00:00"`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest -q tests/test_run_summary.py` (synthetic
  transcripts in a temporary HOME and throwaway git repositories).
- **Owner/scope:** Agent Audit skill.
- **Last verified:** 2026-12-03.
- **Coverage:** pattern-based (`exhaustive: false`), as `run_timeline.py`.
