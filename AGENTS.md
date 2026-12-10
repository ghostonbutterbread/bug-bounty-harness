# Bug Bounty Harness — Agent Instructions

Read [`agents/index.md`](agents/index.md) before ordinary BBH runtime work. It
is the compact entry card: shared AI Policies own live-testing judgment, while
BBH skills own the selected runner, command, packet, and artifact mechanics.

When adding, renaming, or retiring a vulnerability-class escalation skill in
BBH, update the explicit class-overlay route list at the bottom of the shared
`impact-escalation` skill in AI Policies as part of the coordinated change.
Verify the listed skill resolves in the intended agent runtime. Keep the
maintainer reminder here; the route list and escalation behavior belong in
`impact-escalation`, not in this contributor guide.

## Recon-Ry ownership boundary

`agents/recon_ry.py`, `skills/recon-ry/`, and `prompts/recon-ry-playbook.md` are
BBH wrappers and integration guidance. They own only:

- saved-scope and exact-origin validation;
- safe auth-seed handoff, rate configuration, remote launch/status, and artifact ingest;
- how BBH agents call the installed Hoster-side Recon-Ry tool.

They do **not** own Recon-Ry profiles, stages, CLI flags, tool behavior, or
output filtering.

Make implementation changes to the actual Recon-Ry tool in the canonical
repository:

```text
~/tools/recon-ry/
remote: ghost-fork (ghostonbutterbread/recon-ry)
```

Examples: adding `recon --exact-urls`, changing profile stage lists, changing
crawler/archive behavior, adding tool integrations, or changing project output
behavior must be implemented and tested in `~/tools/recon-ry/` first. Only then
update the BBH wrapper if its invocation, scope guard, or ingest contract needs
to change.

Before assuming a BBH wrapper flag works, verify the matching Hoster-side
Recon-Ry checkout is updated to the required Recon-Ry main commit.

## Branch and execution workflow

For any source branch, worktree, merge, push, or promotion decision, load the
shared `branch-lifecycle` policy. This repository section applies that policy's
main → beta → feature-worktree topology locally and is a required operational
boundary, not optional documentation.

Use `main` as the reviewed stable lane, `beta` as the sole integration/testing
lane, and a dedicated local worktree plus named `feat/`, `fix/`, or `docs/`
branch for every coherent change. Every coding handoff must state the task,
worktree path, feature-branch name, base beta commit, and intended merge target.
Agents implement in their dedicated feature worktree—not directly in a `beta`
or `main` checkout, and never in a live runtime checkout that agents load skills
from—and put those task and worktree details in the handoff.

A fresh feature worktree has no `.venv`, and plain `python3` lacks pytest and the
pinned `bounty_core`. To test there, either run `./setup.sh --install-python-deps`
in the worktree, or link the runtime checkout's environment and use it read-only:

```bash
ln -s "$(bbh --root)/.venv" .venv
.venv/bin/python -c 'import agents; print(agents.__file__)'   # must print this worktree
.venv/bin/python -m pytest -q <tests>
```

The link also lets `bbh` and the tests that dispatch through `scripts/bbh` run in
the worktree. Never install packages through it (no `pip install`, no
`setup.sh --install-python-deps`): that changes the shared runtime environment.
Do not point `PYTHONPATH` at a separate bounty-core clone; the venv already has the
pinned revision.

Before branching or merging, fetch `origin/beta`. If beta does not yet exist,
create it once from the reviewed stable branch and publish it as the shared
integration lane; do not create unrelated agent-specific integration branches.
Every feature worktree begins from the current beta tip. Merge a reviewed feature into
a clean, current local beta worktree; run its checks; then push beta only from
that beta integration worktree with `git push origin beta`. Feature branches may
push only their own ref for backup/review. Never push `HEAD:beta`, force-push
beta, or merge directly into `main`. A non-fast-forward beta push is a stop and
intentional reconciliation condition, never permission to overwrite history.

Hermes is the repository manager and may make authorized code, skill, and policy
changes through the normal branch, approval, independent review, and release
workflow. This manager role does not bypass scope or protected-file safeguards.

Other agents, including agents on Hoster, may perform explicitly authorized
script maintenance when their current GitHub credential passes a non-mutating
write check for this repository. Their skill-edit permission is limited to
adding a script-map pointer at the bottom of the main `SKILL.md` and maintaining
the associated script map/index in the repository's existing documentation,
references, or skill-local README layout. Creating a script must update that map
in the same change. Unrelated skill-body and policy changes go to Hermes as a
proposal or skill seed.

Follow `SCRIPT_POLICY.md`, `coding-agent-operations-policy`, and
`branch-lifecycle`; those owners define script maintenance, branch handling,
independent release review, integration, and cleanup. If write access is
unavailable, use `coding-proposal-packets-policy`.
