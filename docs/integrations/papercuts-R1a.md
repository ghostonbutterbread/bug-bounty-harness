# Papercuts R1a (browser lease pool, reaper, MITM allocator) integration dossier

- **Status:** review-ready
- **Owner:** repair agent R1a (papercut repair pass, 2026-12-10)
- **Branch:** `fix/papercuts-R1a`
- **Worktree:** `~/worktrees/bbh-papercuts-R1a`
- **Base commit:** `1cc505cd802eb1115b34b61ee620c6f7c6e48934` (`origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R1a`
- **Latest immutable recovery checkpoint:** branch tip (`git log origin/beta..fix/papercuts-R1a`)
- **Feature implementation commit(s):** see "Per-cause summary"
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` entries named below;
  triage package `R1a.jsonl` (29 canonical causes, 60 duplicates).

## Intent

Repair the present R1a papercut root causes in `browser_provisioner.py`,
`proxy_store.py`, `hoster_mitm_lane.py` (and one minimal `chromium_test.py`
edit) at the owning surface. Boundaries kept: no live browser, lease, MITM lane
or unit was stopped, released or reaped; the reaper was never run against live
state; no host unit was installed; no package was installed.

## Per-cause summary

| Commit | Papercut IDs (canonical; duplicates close with it) | Change |
|---|---|---|
| `bc81b9cd` | PC-20260927-194446-2f4b6822 (+18), PC-20261106-091422-db9a67a5 (+1) | Reap-only owner/clock/runtime evidence on task_proxies; failed finish no longer resets the ownerless clock; dead unit is stop proof despite a foreign listener; finish indexes with the recorded mitmdump; orphan index failure releases the port and keeps the capture; reaper unit/timer shipped (not installed). |
| `8617c0a4` | PC-20261020-021756-adc41ee2, PC-20260901-181544-9b2b73ff | Read-only `audit` subcommand (rows vs units vs canonical leases, task proxies, standalone leases, orphan units, free ports; `idle-headed-live-owner` flag). |
| `c5c62d92` | PC-20260908-000218-627be462 (+5), PC-20260920-202754-0833a268, PC-20261104-213109-d5f4c2db, PC-20261104-212514-a0abdc17, PC-20260821-204012-8bac9737 (+2) | lease-acquire skips listeners and task reservations and reclaims lapsed rows with no listener; task allocator honours active standalone leases; acquire-start retries the next port; agent-proxy/nebula docs. |
| `23aca906` | PC-20261124-000016-5b1b8a38, PC-20260925-064259-2c7e79b7 (+1), PC-20260925-171134-05c85af7 | account-unavailable reason/next; flag-prefixed, collected request validation and help text. |
| `687e6cff`, `d75bf4d9` | PC-20260924-215145-5c31a9e8 (+1), PC-20260925-064259-dc6b0a3f (+7), PC-20260901-190642-160e9c69 (+5) | Units use the checkout venv; dependency preflight; early launcher-exit detection with unit result and diagnostic phase; default-on diagnostics; wait extends while the launcher progresses. |
| `70564654` | PC-20260830-181211-994d8474 (+3) | Fenced release accepts this start's unreachable registration once proven stopped; auth-seed-unusable fails before registration. |
| `ab6b832f` | PC-20260927-193740-07a45bb0 (+1), PC-20260901-225335-41d05ead (+1) | started/already-running/status carry profile_dir, CA status/fingerprint, sanitized auth_application and auth_warning. |
| `840026a7` | PC-20260925-171134-034b2316 (+6) | Owner-gated `control-url`; docs name it. |
| `de58d084` | PC-20260920-183455-884a5c1e (+1) | Pipe-fenced unit exits with its launcher. |
| `86f03a25` | PC-20261104-204843-43cc2efa (+1), PC-20261104-204732-eb39733d, PC-20260928-195534-9559e8fa (+3) | Fixed startup failure categories; capture free-space preflight; full pool is a retryable wait. |
| `ef48079b` | PC-20261108-025201-b0b957ef | flows.mitm buffering note (SKILL.md, in place). |
| `ae0de6ca` | PC-20261125-033129-49114a37 (+1) | Team attestation/grant/consume reasons. |
| `9b40f2f3` | PC-20260928-190759-a4377d2d (+1) | Launcher records the effective proxy; route table from the installed policy skill. |
| `997106fe` | PC-20260925-190509-4bb5e726 | Reuse refuses graphics/display backend mismatches. |
| `ec784f5c` | PC-20261002-200748-251fb8d6 (+1) | maintain reclaims expired manager leases with no live browser (proven unit/CDP/lock absence); reap reports leases_reclaimed. |
| `8d7ee5a6` | PC-20260924-212316-2c9d39dc (+1) | Shifted history rows judged on their real fields with a terminal + profile-in-use check. |

## Review round (independent review: "merge after fixes", 1 blocker)

`origin/beta` (with R1b, `9aeab271`) was merged in as `8f0858de` (merge, no rebase,
no conflicts). New commits, no amends:

| Commit | Review item | Change |
|---|---|---|
| `5e0a8dfa` | 1 (blocker), 2a | control-url under node lock; refuses during team grant/pending or pending_transfer; canonical cdp_url must equal the record; healthy browser; recorded owner process must match the caller (agent ancestor or `--owner-pid`). One test per case. |
| `5667f7e2` | 6 | Launcher's resolved display_backend no longer overwritten; omitted/auto display request matches any browser. |
| `995a9926` | 7 | account-unavailable reuses R1b's `profiles.ineligibility()`; never suggests reviving inactive/suspended/disabled accounts. |
| `63e6c5de` | 2b, 10 | audit omits run_id; survives a failed adapter-client import. |
| `526fe1b1` | 3, 4, 5 | Reclaim write phase catches sqlite3.Error; launcher-exited needs an affirmatively inactive unit; preflight only for start/request/resume/watch. |
| `011db4bc` | 8 | StartupDiagnostics creates its dir once and never recreates it after removal (minimal `browser_lifecycle.py` edit); failed-start dirs older than 7 days pruned. |
| `94db8c5f` | 9 | Ad-hoc forward range 9700-9799 (outside CDP 9223-9500 and handoff 9501-9599); reaper PATH derived from BBH_ROOT. |

The owner-process match (item 2a) is applied to control-url only, the one command
that reveals a control secret; release/touch/status keep their existing gates so a
resumed agent can still clean up.

## Touched shared files

- `skills/chromium-test/scripts/chromium_test.py` (R1b area): route-table path and
  recorded `runtime_route.browser_proxy` only (`9b40f2f3`).
- `skills/chromium-test/SKILL.md` (R1b docs area): in-place rewrites only, no net lines.
- `skills/chromium-test/scripts/browser_lifecycle.py`: StartupDiagnostics directory creation only (`011db4bc`).
- `skills/agent-proxy/SKILL.md`, `skills/nebula-browser-lane/SKILL.md`: one line each, in place.
- `agents/test_browser_team_control.py`, `agents/test_proxy_store.py`,
  `agents/test_browser_provisioner.py`: assertions updated to the new contracts.

## Evidence and review

- Tests: `$PY -m pytest -q` over the chromium-test/provisioner/proxy set (71 files
  plus the launcher and the new R1a test files), `TMPDIR` set.
- Baseline before any change: 8 failed, 1257 passed, 66 skipped. Pre-existing
  failures (not R1a): `test_browser_startup_diagnostics.py::test_adapter_pipe_timeout_records_own_boundary`
  (AF_UNIX path too long), `test_browser_transfer_end_uncertainty.py` (1),
  `test_browser_transfer_source_end_uncertainty.py` (6). Without `TMPDIR`,
  `test_browser_auth_site_contract.py` fails on `KeyError: 'TMPDIR'`.
  `tests/test_skill_hygiene.py::test_skill_size_does_not_regress` was already red
  (7 skills over budget); R1a adds no SKILL.md lines.
- Read-only evidence: `browser_provisioner.py audit` run once against live state
  reproduced the triage picture (14 of 15 task ports reserved, 6 stopped-retained,
  2 running rows with dead units, 3 foreign listeners on retained ports, 2 expired
  standalone leases overlapping task rows, 3 idle headed browsers of live owners).

## Blockers and deferred work

- **Reaper activation:** `skills/chromium-test/systemd/bbh-browser-reaper.{service,timer}`
  are shipped, not installed. Coordinator/user decision; steps in
  `skills/chromium-test/scripts/README.md` "Periodic reaper". Until then
  `reap-idle` runs only when invoked.
- **Live units not exercised:** unit-shell, publication-wait and reaper changes are
  verified with fake units/temp DBs only (by rule).
- **Existing live rows:** the 6 stopped-retained and 2 dead-unit task-proxy rows
  become reclaimable on the first `reap-idle` once their 24h clock (`updated`
  for legacy rows) passes; the 5 ownerless rows with live units still need their
  owners (no owner evidence exists for them).

## Interruption / resume handoff

- **Exact resume point:** all 29 causes handled; coordinator review/merge.
- **Working-tree state at handoff:** clean.

## Decision gates

- **Integration gate:** coordinator review and merge into `beta`.
- **Activation / cohort gate:** install/enable the reaper timer (user decision).
- **Promotion gate:** normal beta -> master lifecycle.

## Decision record

- 2026-12-10 — created; all package causes fixed on the branch.
- 2026-12-10 — review round: merged origin/beta (R1b); 7 follow-up commits for review items 1-10.
