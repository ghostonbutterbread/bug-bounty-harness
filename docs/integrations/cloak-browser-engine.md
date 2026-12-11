# CloakBrowser engine integration dossier

- **Status:** feature
- **Owner:** Claude (session for Ryushe)
- **Branch:** `feat/cloak-browser-engine`
- **Base commit:** `0a09c847` (fetched `origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `feat/cloak-browser-engine`
- **Latest immutable recovery checkpoint:** see branch history
- **Feature implementation commit(s):** see branch history
- **Inspiration / canonical references:** skill seed
  `Shared/skill_seeds/2026-12-10-chromium-test-cloakbrowser-opt-in.md`;
  superseded trial `feat/cloak-browser-trial` (`bd3c3e5c`, cloak-by-default,
  312 commits behind beta); upstream `cloakbrowser` 0.7.3 wrapper conventions
  (cache dir, `CLOAKBROWSER_BINARY_PATH`, `.cloakbrowser-seed`, license exit codes 76-79).

## Intent

Ryushe (2026-12-10): remove the chromium-test blocker on stealth browsers and
build CloakBrowser into the provisioner so agents prefer stock Chromium and can
provision CloakBrowser; the current plan allows one running session at a time.
Unchanged: admission, leases, task MITM/CA import, CDP fencing, lifecycle,
captcha-policy ownership of challenge recovery, rate rules, the no-solver rule.

## Implemented contract

- `request`/`start --browser-engine chromium|cloak`, default `chromium`, forwarded
  to the launcher and by `resume` from the recipe.
- Launcher `cloak`: binary from `CLOAKBROWSER_BINARY_PATH` or newest
  `<CLOAKBROWSER_CACHE_DIR|~/.cloakbrowser>/chromium-*/chrome`; per-profile
  seed file; `--fingerprint-platform=windows`; strips `--enable-automation` and
  `--enable-unsafe-swiftshader`; license only in the browser env; refuses
  `--chrome-binary`; never adds `--no-sandbox`.
- Receipts, `status` and recipes carry `browser_engine`; cloak recipes are
  version 2 so older provisioners refuse to resume them as Chromium.
- Running browsers never satisfy the other engine (`browser-engine-mismatch`).
- One live cloak browser per node (`CLOAK_MAX_SESSIONS = 1`): a second request
  is `queued`/`cloak-seat-busy` with holders, before any lease or display.
- License exit codes 76-79 map to `cloak_reason`; other cloak start failures
  get `cloak_next` (sandbox prerequisite).
- `apparmor/bbh-cloakbrowser`: userns profile mirroring the host's Playwright one.
- Skill text: chromium-test guardrail rewritten (stock first, cloak on a
  bot/fingerprint block or on request), bot-signals, create-account step 5;
  AI Policies `captcha-policy` client-posture rung (separate repo).

## Evidence and review

- Tests and commands: `agents/test_browser_cloak_engine.py` (35 passed);
  launcher/startup-diagnostics/lifecycle-systemd/provisioner (237 passed with
  it); browser set: same 25 failures as base, 0 new.
- Independent review: fresh general-purpose subagent, two rounds; second round
  found one remaining risk (dead-unit rows), fixed.
- Replay/cohort/fixture evidence: real-path resolution on Hoster found
  `chromium-158.0.8127.36.1-pro/chrome` and the license file; AppArmor profile
  compiles with `apparmor_parser -Q -K -T`.
- Merge/ancestry evidence: branched from fetched `origin/beta` `0a09c847`.

## Blockers and deferred work

- **Missing test or evidence:** live provisioner smoke: task-owned
  `--browser-engine cloak --url about:blank`, in-page `webgl`/renderer/
  `navigator.webdriver`, seat gate with a second request, clean release.
- **Command / fixture / environment needed:** root installs
  `skills/chromium-test/apparmor/bbh-cloakbrowser` on Hoster
  (`sudo install -m 0644 … /etc/apparmor.d/` + `sudo apparmor_parser -r …`).
- **Trigger to run it:** profile installed.
- **Why it blocks integration, activation, or promotion:** blocks claiming
  real-browser activation, not offline integration; without the profile a cloak
  request fails with `cloak_next` and stock Chromium is unaffected.
- **Next completion step / successor reference:** run the smoke, record it here
  or in the merge commit.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/cloak-browser-engine`
- **Latest immutable recovery checkpoint:** see branch history
- **Feature implementation commit(s):** see branch history
- **Exact resume point:** review findings → beta merge in a detached test tree →
  ff-only beta → live smoke after AppArmor install.
- **Working-tree state at handoff:** clean after checkpoint commit

## Decision gates

- **Integration gate:** focused + browser suites pass with no new failures;
  independent review findings resolved.
- **Activation / cohort gate:** AppArmor profile installed; live smoke passes.
- **Promotion gate:** separate stable-promotion decision.

## Decision record

- 2026-12-10 — created from `origin/beta` `0a09c847`; default engine stays
  `chromium`; supersedes `feat/cloak-browser-trial`.
- 2026-12-10 — independent review (fresh subagent, two rounds) of `1c26e624`:
  fixed unobservable license exit codes (launcher `browser-exit` event + 5 s
  settle window), unforwarded install env vars (key stays file-only), seat gate
  blind to unpublished starts (lifecycle metadata) and to dead units
  (`unit_dead`), gate placed after takeover retire (now first, always
  retryable), stock reuse of cloak profiles (`profile_warning`), doc nits.
  Browser set vs base `0a09c847`: 25 pre-existing failures, none new.
