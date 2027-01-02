# Nebula Browser Lane Scripts

## `hold_lane.py`

- **Purpose:** Hold one of two single-owner slot locks and its CDP SSH tunnel with a live stdin
  pipe, confirm remote acquisition, expire after 900 seconds without explicit
  renewal, reap the exact local SSH child on exit, and start/stop an isolated
  generation-owned remote browser unit.
- **Invocation:** `bbh skills/nebula-browser-lane/scripts/hold_lane.py` as a
  foreground command in a task-owned Hoster user-systemd service. Read its
  printed receipt path. Run `bbh skills/nebula-browser-lane/scripts/hold_lane.py
  renew --receipt <path>` across tool calls; use `begin-handoff`,
  `complete-handoff`, `browser-start`, `browser-stop`, `save-login`, `load-login`
  (home browser's `control-url` output on stdin), and `release` as documented
  in the [lane skill](../SKILL.md).
  Use `--help` for all options.
- **Inputs:** SSH configuration/key; optional `--timeout SECONDS`,
  `--receipt PATH` and `--slot 1|2` (default: the first that is unlocked and
  has no browser left on its port). Control operations
  require the private generation receipt, which records its slot.
- **Outputs:** Reports readiness (slot, local CDP URL), receipt path, and state/errors.
  When SSH drops or never connects, the error also says to carry on from your
  usual machine if Nebula is offline.
  Slot 1 is the original lane (`/tmp/nebula-lane.lock`, port 9333, the base state
  directory); slot 2 uses `/tmp/nebula-lane.lock.2`, port 9334 and `slot-2/`.
- **Mutates:** Opens the existing remote flock and loopback port forward; writes
  a private local receipt, coordination and operation locks, durable handoff and
  uncertain-start/stop markers, and remote generation tombstones and stop-operation
  receipts under `~/AI/nebula-lane`; `save-login` keeps an owner-only copy of the
  browser's cookies and page storage beside the receipt until `browser-stop`; starts or stops only the receipt's remote
  user-systemd browser unit. Stopping permanently fences that browser ID; a new
  start requires a new lease.
  Never removes the remote lock inode, browser profile, or VPN state.
- **Verification:** `pytest tests/test_nebula_browser_isolation.py tests/test_nebula_abandoned_lock_regression.py tests/test_nebula_disconnect_lock.py tests/test_nebula_browser_lane_skill.py tests/test_nebula_two_slots.py tests/test_nebula_carry_login.py -q` (local disposable SSH/lock and systemd fixtures, no live hosts).
- **Owner/scope:** Nebula Browser Lane; one named SSH session and slot lock per holder.
- **Limits:** Explicit renewal only; no in-flight detection, global SSH/CDP
  fencing, or retroactive timeout. SSH/network disconnect may be delayed. Handoff
  recovery requires the original receipt and the same local state directory.
  `release` is refused until the receipt's own browser is stopped, but lease
  expiry still leaves it running; an occupied CDP port blocks startup in that slot
  until exact-receipt cleanup or legacy-owner reconciliation. Profiles remain.
- **Last verified:** 2027-01-01 (offline fixture; two slots, unreachable host; login move on local Chrome).
