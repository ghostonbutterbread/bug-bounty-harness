# Papercuts R3a (accounts, auth seeds, public artifacts) integration dossier

- **Status:** feature (in progress)
- **Owner:** repair agent R3a (papercut repair pass)
- **Branch:** `fix/papercuts-R3a`
- **Worktree:** `~/worktrees/bbh-papercuts-R3a`
- **Base commit:** `1cc505cd802eb1115b34b61ee620c6f7c6e48934` (`origin/beta` at start)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R3a`
- **Latest immutable recovery checkpoint:** see `git log fix/papercuts-R3a`
- **Feature implementation commit(s):** listed per cause below
- **Companion bounty-core branch:** local `fix/papercuts-R3a` in
  `~/worktrees/bounty-core-papercuts-R3a` (from bounty-core `origin/master`
  `9db8b23`; no push access). BBH's pinned bounty-core revision is unchanged.
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` entries named
  below; unmerged `origin/fix/auth-seed-liveness-metadata` (see Overlap).

## Intent

Remove the open papercuts assigned to package R3a: account inventory and auth
resolver friction, auth-seed freshness and identity, temporary email,
create-account, and public-artifact cleanup recording. Each cause is fixed at
its owning surface with a focused regression test; no live target traffic.

## Overlap with `origin/fix/auth-seed-liveness-metadata`

That branch (reviewed once, never merged) already implemented seed capture and
verification metadata for PC-20261124-084457-704ab0ed and
PC-20261124-055718-f99c12e5. Its account-management part (resolver, inventory,
`agents/auth_seed_health.py`, tests, reference doc) is ported here unchanged
apart from doc wording, so the later R3a resolver fixes build on it instead of
conflicting with it. Its consumer changes in `chromium_test.py` and
`browser_profile_lease.py` (owned by packages R1a/R1b) are **not** ported.
Integrating this branch supersedes the old branch's account-management part;
merging the old branch afterwards would conflict, so retire it or carry over
only its chromium-test consumer commits.

## Implemented contract

Filled in per cause as commits land (see Decision record).

## Evidence and review

- Tests and commands: `PY=~/projects/bug_bounty_harness-runtime-beta/.venv/bin/python; $PY -m pytest -q <files>`
- Independent review: not performed (coordinator integrates).

## Blockers and deferred work

Recorded per cause in the Decision record.

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/papercuts-R3a`
- **Exact resume point:** next cause in the package not yet listed below.
- **Working-tree state at handoff:** clean after each commit.

## Decision gates

- **Integration gate:** coordinator review of the branch diff against base.
- **Activation / cohort gate:** BBH beta fast-forward; bounty-core fixes need a
  bounty-core merge plus a BBH pin bump.
- **Promotion gate:** beta to main only on operator direction.

## Decision record

- 2026-12-10 — created.
