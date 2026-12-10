# Papercuts R3a (accounts, auth seeds, public artifacts) integration dossier

- **Status:** review-ready
- **Owner:** repair agent R3a (papercut repair pass)
- **Branch:** `fix/papercuts-R3a`
- **Worktree:** `~/worktrees/bbh-papercuts-R3a`
- **Base commit:** `1cc505cd802eb1115b34b61ee620c6f7c6e48934` (`origin/beta` at start)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R3a`
- **Latest immutable recovery checkpoint:** see `git log fix/papercuts-R3a`
- **Feature implementation commit(s):** 9315399a, 3d1c39e2, 183ee344, d4ea9e7e, 6f037c63, df1ee81d, 034dea81, e7f2efc1, review fixes 48529230 (revert of 337858b1) and 24a83b8a (bounty-core: f13f46b, eefd085, d1e0898, review fix c9322e2)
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

| Commit | Papercuts | Change |
| --- | --- | --- |
| 9315399a | PC-20261124-084457-704ab0ed, PC-20261124-055718-f99c12e5 | Port of the seed liveness metadata (captured_at, auth_seed_status with last_verified_*, cached/HTML checks inconclusive, material-less seeds unusable, `show` seed state). |
| 3d1c39e2 | PC-20261126-192619-9d867da2 (+dup PC-20261205-013206-33fdc456), PC-20261208-223356-bcf93ea3 | add-account: destructible/source/auth-check-method defaults and lifecycle=unknown apply only on create; auth_check merges per key. |
| 337858b1 (reverted by 48529230) | PC-20261208-223356-bcf93ea3, PC-20260925-172252-4aa44c69 | Lease refusal hunks duplicated R1a 23aca906 and R1b 4362f06f in their files; reverted so the owners' versions win. These IDs close with those commits plus 3d1c39e2. |
| 183ee344 | PC-20260927-193428-461b9c0b | Secret guard names its trigger word and position, never the value. |
| d4ea9e7e | PC-20260830-182926-4dfde789 (+dup PC-20260831-191448-606a08d8), PC-20260830-175419-80c7a5d5 (+dup PC-20260831-000607-7c868a9c), PC-20261205-022558-724c126c, PC-20261006-190927-3eea3a22, PC-20260909-043105-fe0ca5c7, PC-20261105-191639-23350152, PC-20260828-203936-3eb3d9d5 (+dups PC-20260906-234327-3302920e, PC-20260908-213622-48ca68d8), PC-20260911-230122-eef150b0, PC-20260830-175419-92054108, PC-20260906-234327-cbfc61d4 | auth_resolver: full-line PwnFox filter + value recheck; credential-header preference, static skip, no-downgrade guard; hashed principal tells with refresh refusal (`--replace-principal`) and resolve `principal_check`; candidate verification before install (`stale-source`, opt-in `--auth-check` since 24a83b8a); `resolve --no-auth-check`; Caido MCP timeouts -> `ryushe-proxy-unresponsive`; active Caido project reported; out-of-enum session mode warns and fails closed; remote helper fetches only (selection local); `--json` doc drift removed with a parity test. |
| 6f037c63 | PC-20261124-064357-66a80676, PC-20261021-210215-23e467a3, PC-20261126-015913-e6b690f6 | public_artifacts: direct hard-delete recording (`--cleanup-method`, recorded visibility) and `--previous-url` URL moves (needs bounty-core eefd085). |
| df1ee81d | PC-20260914-225804-5c47ae1b, PC-20261126-181857-ae1c0543 | temporary-email wrapper `scripts/agent_email.py`: locates the CLI, read-only `show`. |
| 034dea81 | PC-20260824-210956 | Never sign a captured session out for a second identity (plus a burn rule appended to `~/Shared/scopes/soundcloud/auth-contract.md`, outside git). |
| e7f2efc1 | PC-20261126-202305-e26c1d89 | hypothesis_ledger `link-lead` (needs bounty-core d1e0898). |
| 24a83b8a | review of d4ea9e7e | Refresh auth check is opt-in (`--auth-check`); default refresh, including chromium-test's launch-time refresh, sends no target request, as at base. `get_project_info` HTTP errors read as project unknown. `Sec-*` headers are not identity tells. |

bounty-core (local branch, no push): f13f46b evidence redaction (PC-20261124-092158-ad440a02,
PC-20261125-233711-b166c0b0) plus review fix c9322e2 (print-style `name= value`, URL values,
and values with `\`/`<`/`>` are redacted again; cookie continuation is non-recursive and
cookie-only; key affixes and the URL scheme are length-capped; JSON-escaped values,
Playwright name/value entries and quoted cookie values are redacted; a base-vs-head test
pins that nothing base redacted is kept); eefd085 public-artifact URL move; d1e0898
HypothesisLedger.link_lead. Dup PC-20261126-021558-af3d83ef (`secret= patterns` in prose)
is not fixed: that over-redaction was accepted for leak safety.

Not fixed: PC-20260930-012033-3b5670a9 (program alias map; design plus operator data
consolidation; proposal in the papercut output).

Touched shared files (other packages' areas, minimal edits): `scripts/README.md` (index
link), `skills/pwnfox/SKILL.md` and `prompts/account-management-playbook.md` (colour
filter line), `skills/ryushe-proxy/SKILL.md` (one line). The lease/provisioner/create-account
edits were reverted (48529230), so the branch net-changes none of R1a/R1b's files.

Claim scope: a refresh never replaces a seed with a capture of the wrong colour, without
the stored credential header, or of a different principal. It does not verify liveness
unless `--auth-check` is passed; the default path and `resolve --refresh` install the
capture unverified, as at base (resolve re-checks afterwards unless `--no-auth-check`).

Non-claims: principal tells are heuristic (JWT `sub`, `X-*-User`-style headers,
Cognito LastAuthUser, top-level ids); a seed without tells is not compared. Hard
refusal happens only when the stored seed's same-kind tell differs or the capture
matches another alias. Caido `get_project_info` output shape is assumed to carry
`name` (or `project.name`); otherwise the project reads as unknown.

## Evidence and review

- Tests and commands: `PY=~/projects/bug_bounty_harness-runtime-beta/.venv/bin/python; $PY -m pytest -q <files>`
  (synthetic fixtures and scratch registries only; no target traffic).
  - Each new regression was run against the pre-fix code and failed there.
  - BBH focused sweep (resolver x2, seed health, inventory, lease, provisioner,
    chromium launcher, recon_ry, public artifacts, hypothesis ledger, temporary
    email, skill hygiene, script policy, attempts, append_attempt): see Decision
    record for counts. Known red at base: `tests/test_skill_hygiene.py::test_skill_size_does_not_regress`
    (artifact-decomposition-preflight, bug-goals, chromium-test, js-hunt, js-pull,
    map-store, xss over budget; none touched here) and
    `tests/test_run_timeline.py::test_lane_and_situational_skills_count_as_the_class_technique`.
  - bounty-core: full suite 425 passed, 22 skipped. BBH consumers run with
    `PYTHONPATH`/`BOUNTY_CORE_TEST_SOURCE` pointing at the bounty-core worktree.
- Independent review: not performed (coordinator integrates).

## Blockers and deferred work

- **bounty-core activation:** `--previous-url` (public artifacts), `link-lead`
  (hypothesis ledger) and the redaction fixes need the local bounty-core branch
  merged into bounty-core **beta** (not master; BBH's pin `5f5a66a` is on beta)
  before BBH bumps its pin. Nobody can push bounty-core from here. Until then the
  two CLI options exit with a clear message and their BBH tests skip.
- **Live smoke:** resolver/refresh changes were verified only with fixtures. First
  authenticated Hoster run after activation should exercise `resolve` and
  `refresh-from-ryushe-proxy` against a real (owned) inventory.
- **chromium_test.py (R1b):** unchanged and unaffected since 24a83b8a: its
  launch-time refresh passes no `--auth-check`, so it stays offline.
- **R1a/R1b raw-lifecycle summary:** `account_summary` still defaults a missing
  `lifecycle` key to "active" (browser_profile_lease.py, R1a/R1b's file). New
  accounts now store `lifecycle: unknown` (3d1c39e2), so only hand-written records
  without the key are affected.
- **Old branch:** `origin/fix/auth-seed-liveness-metadata` is superseded for its
  account-management part; only its chromium-test consumer commits remain.

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/papercuts-R3a`
- **Exact resume point:** none; coordinator review and integration.
- **Working-tree state at handoff:** clean after each commit.

## Decision gates

- **Integration gate:** coordinator review of the branch diff against base.
- **Activation / cohort gate:** BBH beta fast-forward; bounty-core fixes need a
  bounty-core merge plus a BBH pin bump.
- **Promotion gate:** beta to main only on operator direction.

## Decision record

- 2026-12-10 — created.
- 2026-12-10 — all package causes handled (one not_fixed); review-ready. Focused sweep: 495 passed, 2 skipped (bounty-core-gated CLI tests; pass with the overlay), 1 known-red size-budget failure (other skills).
- 2026-12-10 — independent review: "merge after fixes". Fixed in new commits (no amend/rebase): BBH 48529230 (revert duplicated lease hunks), 24a83b8a (opt-in refresh auth check, project HTTPError, Sec-* headers); bounty-core c9322e2 (redaction regressions, recursion, backtracking, escaped/jar/cookie leaks).
