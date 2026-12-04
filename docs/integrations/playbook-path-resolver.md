# Playbook path resolution via the bbh resolver

**Branch:** `fix/playbook-path-resolver` · **Base:** `a07695fd` (beta) · **Target:** `beta`

## Intent

Supersedes the mechanism shipped in `3cd39400`. That change made playbook
citations resolve by giving 48 skills a `references/prompts -> ../../../prompts`
symlink. Ryushe's decision: use `bbh --print-command` instead, because the
symlinks get messy quickly. Evidence that they already did: `grep -R` over
`skills/` followed them into `prompts/` and counted the same files 45 times,
reporting 2,528 cross-skill references where the real number is 80.

## Contract

A skill cites a repo-owned playbook by its canonical repo-relative path,
`prompts/<file>.md`, and names the resolver that turns it into a real path from
any cwd: `bbh --print-command prompts/<file>.md`. The resolver selects the
caller's own lane, which an absolute path cannot do -- verified from a lane cwd,
it returned the beta checkout's copy.

The whole `SKILL.md` enters context when the Skill tool loads it, so one mention
of the resolver per skill reaches every citation in that skill. The hint is
appended to an existing line, never added as a new one, because
`tests/skill_size_budget.json` is an exact ratchet: every skill's budget equals
its current line count, so one added line would trip 45 budgets.

## Evidence

- 48 symlinks removed, 27 now-empty `references/` dirs cleaned, 86 references
  restored to `prompts/<file>.md`.
- 45 skills carry the resolver: 38 appended to a standalone list item, 7
  annotated in prose where no standalone line exists. No skill citing a playbook
  lacks it.
- `tests/test_skill_hygiene.py::test_playbook_citations_carry_the_resolver`
  replaces the symlink-era guard and enforces this contract.
- Line counts unchanged: the size ratchet reports only the pre-existing
  `pullscope` entry.
- End to end from `/mnt/bounty/dompurify-lab/web`:
  `bbh --print-command prompts/chromium-test-playbook.md` ->
  `/home/ryushe/projects/bug_bounty_harness-runtime-beta/prompts/chromium-test-playbook.md`,
  20,621 bytes read.

## Deferred

Full suite from the worktree: 2,415 passed. 15 failures are
`test_safety_incident` reporting "BBH virtual environment is missing" because a
worktree has no `.venv`; the 16th is the pre-existing `pullscope` ratchet
(recorded in `BUGFIXES.md`). Re-run on the beta worktree after merge.

## Next

Separate and newly measured: 80 cross-skill `skills/<name>/references/...`
citations have the identical cwd defect (57 same-skill, which can simply become
`references/...`; 23 cross-skill, which need the resolver). The four XSS lane
skills' shared route to `skills/xss/references/payload-selection.md` is one of
them, so the sanitizer technique-pack routing depends on it.
