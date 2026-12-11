# Browser fidelity defaults integration dossier

- **Status:** review-ready
- **Owner:** Claude Code session on Hoster, at Ryushe's direction (2026-12-11)
- **Branch:** `feat/browser-fidelity-defaults`
- **Base commit:** `4e1032dd` (`origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-11
- **Owning feature branch/ref:** `feat/browser-fidelity-defaults`
- **Latest immutable recovery checkpoint:** `f0551922`
- **Feature implementation commit(s):** `92ad74a1`, `f0551922`
- **Inspiration / canonical references:** `skills/chromium-test/references/bot-signals.md`
  (updated here with the 2026-12-11 measurements).

## Intent

Make provisioned browsers carry fewer automation tells by default, per Ryushe:
remove `navigator.webdriver`, make the attachment invisible, and keep the
browser timezone matched to the exit IP, including after exit rotation. The
task MITM and its TLS fingerprint, IP choice, headless team browsers, and input
are out of scope.

## Implemented contract

- `chromium_test.py` adds `--disable-blink-features=AutomationControlled` to
  stock-Chromium launches (not CloakBrowser, which patches this natively).
- `chromium_test.py --timezone auto|system|<IANA>` (default `auto`, env
  `CHROMIUM_TEST_TIMEZONE`): `auto` resolves the host's live egress zone via
  `egress_timezone.py` (ipinfo.io, then ipapi.co; direct, no ambient proxy) at
  each real launch and starts Chrome with `TZ`. A non-loopback proxy leaves the
  host zone. The receipt records `timezone`. Dry runs do no lookup.
- `browser_provisioner.attach_driver()` / `team_browser(..., driver=)`: attach
  with Patchright by default; `driver='playwright'` opts back in; a missing
  Patchright falls back to stock Playwright with a stderr warning.
- `browser_provisioner.attach(cdp_url, driver='patchright')`: the one-line
  attach for an agent's own provisioned browser (disconnects on exit).
  `attach()` and `team_browser` default Patchright's 11 `evaluate`-family
  methods to the page's main world (stock Playwright semantics); Patchright's
  own isolated default made page globals read `undefined` silently.
  `isolated_context=True` remains available per call.
  `control-url` replies carry an `attach` hint naming it. chromium-test
  `references/cdp-clients.md` and the Nebula lane attach line say Patchright.
- `requirements.txt` adds `patchright>=1.64,<2`.
- Not converted: BBH tools that launch their own headless browser
  (`screenshot_tool`, `autonomous_recon`, `browser_block_fix`, XSS tools).
  Patchright 1.64 expects its own uninstalled browser build, headless is a
  larger tell than the attach leaks, and the XSS tools need console events and
  init scripts.
- Non-claims: running browsers keep their launch zone after a rotation; no
  change to console-dependent XSS tooling, which stays on stock Playwright.

## Evidence and review

- Tests and commands: `agents/test_browser_fidelity_defaults.py` (13 pass);
  opt-in `BBH_LOCAL_BROWSER_SMOKE=1` real-Chrome team grant/handover smoke
  passes under Patchright. `pytest agents/test_chromium_test_launcher.py
  agents/test_browser_*.py tests/test_skill_hygiene.py`: 26 failures on beta
  `4e1032dd` and the identical 26 on this branch (none new). The pre-existing
  skill-size ratchet failure includes chromium-test (885 > 823 on beta; 887 here).
- End-to-end: provisioner `request --task-owned --proxy none` from this branch
  (headed KasmVNC, pipe adapter) attached with Patchright: `webdriver` false
  (frames too), page zone `America/Chicago` on the Houston exit (receipt source
  ipinfo.io), deviceandbrowserinfo "human" with no CDP/worker flags, rebrowser
  14 green / 1 red (`useragent`: no "Google Chrome" brand; needs branded Chrome,
  out of scope). Lease released, unit inactive.
- Attach helper: unit tests plus opt-in real-Chrome smoke (page global reads
  `7` by default, `undefined` only with `isolated_context=True`, browser still
  running after detach); the unchanged team smoke passes through
  `team_browser`; control-url test asserts the hint. 64 pass.
- Independent review: self-review (proportional, see coding-reliability-policy).
- Replay/cohort/fixture evidence: 2026-12-11 detector measurements in the
  session scratchpad; summarized in `bot-signals.md`.
- Merge/ancestry evidence: pending.

## Blockers and deferred work

- **Missing test or evidence:** runtime `.venv` lacks Patchright until the
  merged manifest is installed.
- **Command / fixture / environment needed:** `./setup.sh --install-python-deps`
  in the runtime checkout after merge.
- **Trigger to run it:** the beta merge of this branch.
- **Why it blocks integration, activation, or promotion:** without it,
  `team_browser` falls back to stock Playwright (warned) and agents cannot
  import Patchright.
- **Next completion step / successor reference:** MITM pass-through for strict
  hosts (TLS fingerprint) is a separate follow-up.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/browser-fidelity-defaults`
- **Latest immutable recovery checkpoint:** `f0551922`
- **Feature implementation commit(s):** `92ad74a1`, `f0551922`
- **Exact resume point:** merge into `beta`, run the full suite, push, then
  `./setup.sh --install-python-deps` in the runtime checkout.
