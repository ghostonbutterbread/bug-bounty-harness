# Papercuts R1b integration dossier

- **Status:** review-ready
- **Owner:** repair agent R1b (papercut repair pass)
- **Branch:** `fix/papercuts-R1b`
- **Base commit:** `1cc505cd802eb1115b34b61ee620c6f7c6e48934` (`origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R1b` (worktree `~/worktrees/bbh-papercuts-R1b`)
- **Latest immutable recovery checkpoint:** branch tip (the commit carrying this dossier)
- **Feature implementation commit(s):** listed per cause below
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` entries named below;
  `~/.claude/skills/papercuts/references/repair.md`

## Intent

Repair the R1b papercut package: the chromium-test launcher (`chromium_test.py`),
the pipe CDP adapter (`browser_control.py`), the profile CA helper, the CDP and
Tailscale handoff (`chromium-handoff`), and chromium-test / agent-proxy docs. The
lease/pool/MITM lane (`browser_provisioner.py`, `proxy_store.py`,
`hoster_mitm_lane.py`, `mitm_lane.py`) belongs to R1a and is not edited here.

## Implemented contract

Per cause (papercut ID, commit, change):

- **PC-20260930-082846-cfa2c2b8** (security), `17d3bfc2`. Auth-seed headers are
  no longer set page-wide with `Network.setExtraHTTPHeaders`.
  - Fetch interception adds them only to requests for the seed's own origins
    (`origin`, `source_host`, cookie URL or domain), else the target URL's
    origin, else they are not applied.
  - Each paused request is re-checked by origin.
  - The receipt reports `extra_header_scope` and `extra_header_origin_count`
    (no values, no origins).
- **PC-20261020-225657-fcd68ef8**, `bddec6e5`. `cdp_handoff_server.js` matches
  whole space-delimited arguments in Chromium's single-field (rewritten title)
  `/proc` cmdline. Multi-field matching and the identity, profile and raw-port
  checks are unchanged.
- **PC-20260827-223415-4f73b1c2, PC-20261126-184011-a130b723**, `a2cfd77b`.
  - CDP exceptions during seed application yield `auth_application.status:
    error` with `stage` and `error_class`, and a receipt is still published.
  - `cookies_offered`/`cookies_applied`/`cookies_expired` give `partial` unless
    every offered cookie applied; already-expired cookies are skipped.
  - A non-applied result sets `auth_next_step: verify-auth`.
- **PC-20260903-185839-0b09933a** (+5 dups), `0c459d89`. `--display-backend
  auto` falls back to the default display only with `DISPLAY` or
  `WAYLAND_DISPLAY`; otherwise it tears down its own display and browser and
  exits with a reason. The KasmVNC readiness wait is up to 20 s and ends early
  if Chrome exits.
- **PC-20260827-223415-6b22b41a** (+2 dups), `0e841a08`. Before launch,
  `SingletonLock`/`Socket`/`Cookie` are removed only when the lock names this
  host and a dead PID. The receipt field `profile_singleton` records the outcome.
- **PC-20260914-221118-30a0b9f7** (+9 dups closed, 1 split), `beeea071`.
  - With the default `~/.mitmproxy` CA, a loopback proxy resolves to the single
    running local lane CA recorded for that port; an 8080 loopback or hoster
    proxy resolves to the shared lane CA.
  - `proxy_cert_status.listener_ca` reports `caller-supplied`, `listener-lane`
    or `default-unmatched`.
  - The provisioner reuses the same function for its match check.
- **PC-20261008-170931-33a281f3, PC-20260915-231627-0dce1faa**, `bdef494d`.
  The adapter:
  - refuses client `Browser.close`/`crash`/`crashGpuProcess`;
  - answers a command that misses its 60 s reply deadline with a CDP error and
    keeps the session;
  - drops late replies instead of forwarding them as events.

  The opt-in stopped-clone canary now ends its own root with SIGTERM.
- **Docs**, `595c7649`. `references/cdp-clients.md` and
  `references/bot-signals.md`, pointed to from line-neutral SKILL.md edits.
  They cover:
  - CDP endpoint lookup;
  - Playwright reconnect pattern;
  - single-cookie deletion;
  - error URL hygiene;
  - cookie evidence;
  - `raw_history_search.py`;
  - webdriver and MITM TLS signals.

  Closes PC-20260903-223220-d3dc9d7a, PC-20260914-220258-5fc2dc51,
  PC-20261202-005100-0ff87841, PC-20261123-191152-0f1ae385,
  PC-20260927-205659-15a45b75, PC-20261123-213948-0161bdfb,
  PC-20260925-175022-31a3276c and PC-20261124-040417-d6c3bff5.
- **PC-20261019-021015-6bfa6220**, `88d891ba`. Startup diagnostics record the
  errno symbol of an OSError.
- **PC-20261007-173209-21989f52**, `011ea02c`. CA cleanup parses every PEM block
  under a nickname and removes only this task's CA (re-importing the others).
  Preparation clears every same-nickname cert.
- **PC-20260827-223657-2072358a, PC-20260925-182332-1d32eea3**, `db60c257`.
  `handoff_transport.sh stop` needs only the route identity and exits non-zero
  if `tailscale serve status --json` still shows the route.
- **PC-20260924-215145-d4d1813b, PC-20260920-181804-2753ef97**, `4362f06f`.
  Lease refusals carry `reason` (`lifecycle-not-eligible`,
  `browser-lease-disabled`, `last-release-<health>`) and a matching `next`,
  including the signup path. create-account SKILL.md is updated line-neutrally.
- **PC-20260925-060131-b07431f3**, `ad2dfa34`. The lowercase `--instance-key`
  rule is stated in the README and in the lease helper's flag help.
- **PC-20261002-183304-44a6af7b**, `a617d2fb`. Workflow step 0 is now status,
  then provisioner request.
- **PC-20260907-182809-e6ca3e83**, `bcb5406c`. ryushe-proxy says Hoster's
  local Caido is not Ryushe's proxy.
- **PC-20260923-234716-e79b0389**, `3b604f5c`. Documentation slice only (see
  blockers).

Security review follow-ups (review verdict "merge after fixes"; new commits, no
amend or rebase):

1. `af19d489` (blocking item; lease refusals):
   - Self-service next steps appear only for unset states: `lifecycle-unknown`
     (the add-account default) and `browser-lease-unset`.
   - Inactive, suspended or deleted lifecycles (`lifecycle-not-leasable`) and an
     explicit lease `false` (`browser-lease-disabled`) are owner decisions. The
     reply says the account is deliberately not leasable, must not be changed,
     and needs the owner's decision. Tests cover suspended, deleted, inactive and
     explicit-false records.
2. `4cc38780` (singleton cleanup): the second readlink/unlink is guarded, so a
   replaced lock or a directory entry gives `retained`/`partial` instead of a
   crash. The refusals that actually block profile recovery live in the
   provisioner and were not edited: `stale_singleton_lock` and its callers at
   `browser_provisioner.py:2495/5002`, and the lock check at
   `browser_manager_row_repair.py:114`. That lane belongs to R1a.
3. `61fd3326` (lane CA):
   - `lane_ca_for_proxy` reads state through `mitm_lane.read_state` and needs a
     live recorded PID and a listening port, so a crashed lane's stale
     `running` record is ignored.
   - The 8080 port-convention fallback is now `shared-lane-assumed`, not
     `listener-lane`.
   - `resolve_mitm_ca` returns `(path, origin)`; `resolve_mitm_ca_cert` keeps
     its signature for the provisioner.
4. `b96b123f` (seed receipt):
   - `extra_header_requests` counts header-carrying `Fetch.continueRequest`
     calls that Chrome acknowledged.
   - A rejected `Fetch.enable` sets `extra_header_error` and turns injection
     off.
   - A seed with headers is `partial` (so `verify-auth`) when the count is 0.
5. `14042085` (flattened cmdline):
   - The single-field form must be the executable followed by exactly
     `receipt.command[1:]`, with no extra flags before them. Flag checks use the
     recorded elements, and the raw-port exclusion also scans the whole title.
   - A receipt without `command` fails closed.
   - Three of the new refusal cases (spaced argument, unrecorded command,
     different command) were accepted by the previous matcher.
6. `a7e19163` (adapter):
   - Child-session refusal replies carry `sessionId`.
   - `PipeBrowser.REPLY_DEADLINE` lets tests drive the real `call()`. One test
     shows a missed deadline raises `ReplyTimeout` and frees its pending slot,
     while a pipe write deadline stays plain `TimeoutError`. An end-to-end test
     covers a slow child command: an error reply with `sessionId`, the session
     keeps serving, and the late reply is dropped.
7. `1b350438` (SKILL.md size):
   - Pointer edits re-applied from base with normal wrapping (no new line over
     80 characters) and the blank line restored.
   - SKILL.md is 827 lines and 49,909 bytes, against base's 827 and 49,929.
   - The detail about a manual acquire answering `managed-by-provisioner` moved
     to the scripts README.

Non-claims:
- No real browser, systemd unit, tailscale or target traffic was used.
- The adapter and handoff behaviors are verified with fakes and stubs only.

## Evidence and review

Tests and commands, run with `~/projects/bug_bounty_harness-runtime-beta/.venv/bin/python -m pytest`:
- Final combined run after the review follow-ups (27 test files): 528 passed,
  14 skipped, 1 failed. The failure is pre-existing (below). Before the
  follow-ups, 23 files gave 488 passed.
- Focused suites for every touched script: `agents/test_chromium_test_launcher.py`,
  `agents/test_cdp_handoff_receipt.py`, `agents/test_browser_control_client_safety.py`
  (new), `agents/test_browser_startup_diagnostics.py`,
  `agents/test_browser_profile_lease.py`, `tests/test_handoff_transport_cleanup.py`.
- Neighbour suites:
  - provisioner, lease recovery, team control and transfer races/quarantine;
  - pipe exec, safe resume and proxy receipt review;
  - managed proxy review regressions, recovery extension legacy, kasm boundary;
  - account inventory;
  - skill hygiene, captcha routing and profile migration.
- Regression tests were checked to fail on the pre-fix code: seed header scoping,
  flattened cmdline, CA duplicate nickname, handoff stop, adapter client safety.
- Pre-existing failures (not caused here): `tests/test_skill_hygiene.py::
  test_skill_size_does_not_regress` (chromium-test stays at 827 lines and
  chromium-handoff, agent-proxy, ryushe-proxy and create-account are unchanged
  in line count). At base, `agents/test_cdp_handoff_receipt.py::
  test_private_bridge_identity_is_passive` failed on a stale fixture; it is
  repaired in `bddec6e5`.
- Independent review: a coordinator-run security review returned "merge after
  fixes". All seven items are addressed in the follow-up commits listed under
  Implemented contract.

## Blockers and deferred work

- **PC-20261202-005035-a3daa09f** (dup of the pipe-bridge cause): the mid-session
  drop is fixed. The permanent wedge after a client disconnect is unproven.
  - Lead for R1a: maintain's idle-0 freeze and control rotation for a terminal
    owner identity.
  - Needs a disposable live repro under `BBH_LOCAL_BROWSER_SMOKE=1`.
- **PC-20261208-224953-65b9f769**: which launch condition sets
  `navigator.webdriver` needs a disposable live launch. The launcher passes no
  `--enable-automation`, and `--remote-debugging-pipe` is the likely cause.
- **PC-20260923-234716-e79b0389**: enforcing program-required headers and pacing
  belongs in the task MITM addon (R1a lane files).
- **PC-20260921-195549-1c80f92b**: the CA half is fixed. The stale `proxy_leases`
  IntegrityError and a lane CA that diverged on disk are R1a lane causes.
- **PC-20261127-025539-a9438fda**: inventory `session_health` seed expiry lives on
  unmerged `origin/fix/auth-seed-liveness-metadata` (6c5a2c0e), which needs a
  coordinator review and merge.

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/papercuts-R1b`
- **Latest immutable recovery checkpoint:** branch tip
- **Feature implementation commit(s):** see Implemented contract
- **Exact resume point:** package complete; integration review next
- **Working-tree state at handoff:** clean

## Decision gates

- **Integration gate:** coordinator review and merge into `beta`.
- **Activation / cohort gate:**
  - Skills deploy once `beta` is pulled into the runtime-beta checkout.
  - Already-running pipe adapters keep the old `browser_control.py` until their
    browsers are relaunched.
  - No unit, timer or dependency changes.
- **Promotion gate:** normal BBH beta -> main promotion.

## Decision record

- 2026-12-10: created; P1 auth-seed header scoping landed.
- 2026-12-10: full package handled (16 commits); review-ready.
- 2026-12-10: security review follow-ups landed (7 commits); review-ready again.
