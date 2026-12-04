# Playbook path resolution

**Branch:** `fix/playbook-path-resolution` · **Worktree:** `/home/ryushe/worktrees/bbh-playbook-paths`
**Base:** `8d18fcacf779d95a0c410ce05c497216af972e49` (beta) · **Target:** `beta`

## Intent

Agent transcripts (1,594 omp sessions) show 94 failed reads of
`skill://<name>/prompts/<name>-playbook.md` against 112 successful reads of the
same playbooks by absolute path — a 45% failure rate on playbook access. The
cause is a read instruction written as a repo-root-relative `prompts/x.md` while
the agent's cwd is a target lane, so the path cannot resolve. A denied playbook
is a skipped method, not just a wasted call: 65 KB+ of workflow silently unread.

## Contract

A skill cites a repo-owned playbook through its own reference namespace:
`references/prompts/<file>.md`, backed by a per-skill
`references/prompts -> ../../../prompts` symlink. This is the skill-relative
shape agents already resolve for every other reference, keeps `prompts/` as the
single source of truth, and stays repo-relative and portable (no absolute path,
per `policy-authoring`'s portable-paths boundary).

Preserved deliberately:
- `bbh --print-command prompts/<file>.md` arguments (2, in `mullvad` and
  `parameter-mining`): that option takes a repo-relative path and already works.
  It remains the documented fallback.
- `SKILL_REGISTRY.md` rows: repo-root paths are correct in a repo-root index.
- `Supersedes:` notes naming retired playbooks (`skills/ato/references/`): those
  are history, not read instructions.

## Evidence

- 45 skills, 83 references rewritten, 45 symlinks; all 83 resolve.
- `tests/test_skill_hygiene.py::test_playbook_references_are_skill_relative`
  added as the regression guard, with `--print-command` and `Supersedes`
  exemptions. It found 6 refs in `references/*.md` that a SKILL.md-only sweep
  missed, including `skills/xss/references/payload-selection.md`.
- Rewritten refs are now covered by the pre-existing
  `test_reference_paths_resolve`, which never inspected `prompts/` before.
- Full suite from the worktree: 1,949 passed. Two failures are not from this
  change: `test_skill_size_does_not_regress` (`pullscope`, fails on the beta tip
  too — recorded in `BUGFIXES.md`) and
  `test_safety_incident.py::test_explicit_env_does_not_read_file` (the worktree
  has no `.venv`, so its `bbh` shell-out exits 2).

## Deferred

`test_safety_incident.py::test_explicit_env_does_not_read_file` must be re-run
on the beta worktree after merge, where `.venv` exists, as the real receipt.

## Activation

Skills are projected into `~/.omp/agent/skills` and `~/.claude/skills` by
symlink to this checkout, so merging to beta activates immediately for every
agent. No separate rollout step.

## Next

Pending, separate: the XSS sanitizer technique pack and its router row (held so
it cannot contaminate the lab control/treatment arms), and routes added inline
to existing DOMPurify mentions.
