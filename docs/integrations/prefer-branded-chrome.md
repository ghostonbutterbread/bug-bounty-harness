# Prefer branded Chrome integration dossier

- **Status:** review-ready
- **Owner:** Claude Code session on Hoster, at Ryushe's direction (2026-12-11)
- **Branch:** `feat/prefer-branded-chrome`
- **Base commit:** `ba6939bc` (`origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-11

## Intent

Ryushe installed `google-chrome-stable` (159) on Hoster; the launcher should
prefer it so provisioned browsers carry the "Google Chrome" brand, codecs and
Widevine (rebrowser's last red flag was "Google Chrome is not presented").

## Implemented contract

- `find_branded_chrome()` accepts `google-chrome-stable` only when `--version`
  says `Google Chrome N` (Chrome for Testing links are rejected).
- Order: `--chrome-binary` / `CHROMIUM_TEST_CHROME`, branded Chrome, Playwright
  Chromium, system list. `--load-extension` requests use Playwright Chromium
  first (branded 137+ ignores the flag); the existing refusal stays when only
  branded Chrome exists.

## Evidence and review

- Unit tests for version gating, order, overrides and the extension fallback;
  launcher, cloak and extension-legacy test files pass (176).
- End-to-end from this branch: provisioner launched `/usr/bin/google-chrome-stable`
  headed under KasmVNC; in-page brands "Google Chrome 159", H.264 "probably",
  NVK WebGL, `webdriver` false, TZ America/Chicago (Houston exit);
  deviceandbrowserinfo "human"; rebrowser `useragent` green. Lease released.
- Observed (not changed here): main-world `evaluate` via `attach()` trips
  rebrowser `sourceUrlLeak` (UtilityScript in stack); isolated does not.

## Blockers and deferred work

- Named profiles upgraded by Chrome 159 may not reopen in Chromium 148.

## Interruption / resume handoff

- **Exact resume point:** compare tests vs beta, merge, push.
