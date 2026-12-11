# Nebula two slots integration dossier

- **Status:** review-ready
- **Owner:** Claude Code session on Hoster, at Ryushe's direction (2026-12-11)
- **Branch:** `feat/nebula-two-slots`
- **Base commit:** `f37b22b2` (`origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-11
- **Owning feature branch/ref:** `feat/nebula-two-slots`
- **Latest immutable recovery checkpoint:** this commit
- **Feature implementation commit(s):** this commit
- **Inspiration / canonical references:** Ryushe: two agents or two teams on Nebula at once; a team counts as one.

## Intent

Let two independent holders (an agent or a team each) use Nebula concurrently.
Slot 1 stays byte-compatible with the original lane so running older holders
remain mutually exclusive with it.

## Implemented contract

- `hold_lane.py --slot 1|2` (default: first free). Slot 1: `/tmp/nebula-lane.lock`,
  port 9333, base state dir. Slot 2: `/tmp/nebula-lane.lock.2`, port 9334 (remote
  and local forward), `slot-2/` state dir. Readiness prints slot and CDP URL.
- Receipts record `slot` and `cdp_url`; control and browser commands follow the
  receipt (pre-slot receipts are slot 1). The remote script takes the slot as an
  optional leading argument; Chrome gets `--window-name=Nebula lane N`.
- Skill: single-owner lock per slot; a team holds one slot; handoffs name the window.

## Evidence and review

- Tests: existing Nebula tests pinned to `--slot 1` (39 pass, unchanged intent);
  new `tests/test_nebula_two_slots.py` (6 pass): auto fill 1→2→refuse, explicit
  slot no fall-through, legacy flock on slot 1 leaves slot 2, per-slot handoff
  state, slot-2 browser port and window title. Captcha routing and script policy pass.
- Live (2026-12-11): with a Vimeo agent's older-code holder on slot 1, this
  code auto-selected slot 2, started Chrome on 9334 ("Nebula lane 2") beside the
  9333 browser, Patchright `attach()` read `webdriver` false; stop/release clean,
  the slot-1 holder and browser untouched.
- Independent review: self-review.

## Blockers and deferred work

- None for integration. Nebula profiles still accumulate (pre-existing).

## Interruption / resume handoff

- **Exact resume point:** integrate into `beta` with the chromium-test trim branch.
