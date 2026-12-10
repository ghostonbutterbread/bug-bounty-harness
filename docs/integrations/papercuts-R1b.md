# Papercuts R1b integration dossier

- **Status:** feature
- **Owner:** repair agent R1b (papercut repair pass)
- **Branch:** `fix/papercuts-R1b`
- **Base commit:** `1cc505cd802eb1115b34b61ee620c6f7c6e48934` (`origin/beta`)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R1b` (worktree `~/worktrees/bbh-papercuts-R1b`)
- **Latest immutable recovery checkpoint:** see branch tip
- **Feature implementation commit(s):** listed per cause below
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` entries named below;
  `~/.claude/skills/papercuts/references/repair.md`

## Intent

Repair the R1b papercut package: the chromium-test launcher (`chromium_test.py`),
the pipe CDP adapter (`browser_control.py`), the profile CA helper, the CDP and
Tailscale handoff (`chromium-handoff`), and chromium-test / agent-proxy docs. The
lease/pool/MITM lane (`browser_provisioner.py`, `proxy_store.py`,
`hoster_mitm_lane.py`) belongs to R1a and is unchanged here unless listed under
touched shared files.

## Implemented contract

Per cause (papercut ID -> change):

- PC-20260930-082846-cfa2c2b8 (security): auth-seed headers are no longer set
  page-wide with `Network.setExtraHTTPHeaders`. `apply_auth_seed_via_cdp` enables
  Fetch interception only for the seed's own origins (`origin`, `source_host`,
  cookie URLs/domains; else the target URL's origin; else not applied) and
  re-checks the origin per paused request, so cross-origin, look-alike and
  scheme-changed requests continue untouched. `auth_application` reports
  `extra_header_scope` and `extra_header_origin_count` (no values, no origins).
  Agent-driver pattern documented in `skills/chromium-test/references/cdp-clients.md`.

## Evidence and review

- Tests and commands: see the per-commit list in the decision record.
- Independent review: none yet (coordinator integrates).
- Replay/cohort/fixture evidence: fake CDP websocket fixtures only; no real
  browser, systemd unit or target traffic.
- Merge/ancestry evidence: branch is based on `origin/beta` at the base commit.

## Blockers and deferred work

- None recorded yet.

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/papercuts-R1b`
- **Latest immutable recovery checkpoint:** branch tip
- **Feature implementation commit(s):** see decision record
- **Exact resume point:** next unhandled cause in the R1b package
- **Working-tree state at handoff:** clean

## Decision gates

- **Integration gate:** coordinator review and merge into `beta`.
- **Activation / cohort gate:** BBH skills deploy from the runtime-beta checkout
  once `beta` is pulled there; no unit or dependency activation unless listed.
- **Promotion gate:** normal BBH beta -> main promotion.

## Decision record

- 2026-12-10 — created; P1 auth-seed header scoping landed.
