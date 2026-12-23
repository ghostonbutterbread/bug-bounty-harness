# Browser ownership, takeover, holds and recovery

Detail behind `SKILL.md` (*Task-owned browsers and lifecycle recovery* and
*Workflow*). The full mechanics are in the
[provisioner record](../scripts/README.md#browser_provisionerpy) (*Activity*,
*Idle claim*, *Run-end ownership*, *Reservations*, *Cleanup*); this file is the
agent-facing summary.

## Control claim and idle takeover

Fresh provisioner requests default to agent-driven control, including headed
security browsers. Meaningful managed browser activity protects the control
claim; health checks, automatic heartbeats and a living agent PID do not reset
idle age. Agents still request the explicit account/color (for example Blue);
only the browser instance slot is automatic. Reuse the matching agent/run's
browser or allocate a distinct instance when policy permits and node admission
has room. Do not take another agent's idle browser merely to reuse it.

Idle takeover is eligible after five minutes (300 seconds by default), only
under the resolved program/account/domain single-browser policy, legacy
exclusive-profile contract, or insufficient node headroom. The old owner's
configured threshold cannot be shortened by the requester. Active, in-flight,
held or unobservable browsers remain protected; unavailable capacity/ownership
queues rather than changing account. Explicit slots and legacy profiles are not
silently migrated. The separate two-hour request-triggered cleanup still
retains profile state.

## Owner binding

Optional `--owner-pid <local-task-supervisor-pid>` is an explicit terminal task
signal covering the task lifetime on the browser node (not this command, a
remote process or a shared daemon). Without it, a new browser binds to its
nearest local agent ancestor and stops via the verified path when that agent
exits; set an `awaiting-input` hold (max 3600 s) **before** exiting or handing
off. Legacy ownerless records stay conservative; missing telemetry is not
idleness.

## Live transfer and fencing

A reclaimable healthy matching headless profile may transfer without restarting
Chromium after its configured inactivity window. The provisioner fences old
controller sockets and URLs before transferring the lease. In-flight operations
and bounded intervention holds protect against takeover and cleanup. Live
transfer requires explicitly browser-owned fixed proxy routing; task-owned
proxy routes, all headed/native displays (including non-Kasm sessions), and
legacy unfenced browsers require verified restart instead.

Do not relabel a task proxy as browser-owned to obtain live reuse. Preserve the
full generation-path control URL (`control-url`, from the private launch
record); a bare port is not a usable replacement. Fencing is an operational
boundary, not isolation against hostile same-UID processes.

`touch`, `status`, `release` and `control-url` answer `already-stopped`, with
the recorded `disposition`, when the browser is yours but has stopped.
`cancelled` there usually means the watcher closed it, for example because the
owner process exited. `not-owner` means the agent or run ID does not match.

## Awaiting-input holds

Use provisioner `touch --work-state awaiting-input --awaiting-seconds N` for a
bounded manual wait (default 1800 seconds, maximum 3600). Repeated waiting
touches do not extend the absolute deadline. An agent-driven (activity-tracked)
browser returns to normal idle policy at the deadline. A manual-mode browser
(`--driving-mode manual`) whose owner is still live keeps it for one further hold
ceiling (3600 s, `MANUAL_RESUME_GRACE`) past that deadline, so the owner can
still resume with `touch --work-state active`; after
that window the hold is expired and the browser is reclaimable like any other
expired owner. Staying parked does not hold a profile slot indefinitely.
Explicit release still supports early task completion; persistent profile state
survives browser cleanup.

## Queued requests, cleanup and resume

On `queued`/`queued-timeout`, preserve the exact task and account. Admission
already covers a swap shortfall with available RAM when memory PSI is healthy
(`swap_gate: covered-by-available-ram`). For other `reason: no-capacity`, read
`admission.reason`: if **only** the free-swap gate fails and
`/proc/pressure/memory` is healthy, retry with `--min-swap-free-mib 0` (it
never bypasses RAM admission). Otherwise prepare without a browser, retry with
backoff, and never relax RAM or launch `chromium_test.py` to evade admission.

For `reason: no-capacity`, release your own browsers that have finished their
work: `status --agent-id <agent>` lists them, and `release` or `release-run`
closes them. If you have none to give up, wait. Then retry the **same** request
arguments and agent/run identity. Do not expect `cleanup` to make room: it stops
only headless browsers whose owner has exited and that sat idle for two hours,
and the watcher normally closes those first. Headed/native displays (including
KasmVNC), active, attached, manual, held, in-flight and uncertain owners are
never capacity to borrow.

To reconnect, use
`resume --browser-id <exact-id> --agent-id <agent> --run-id <run>`; healthy
compatible ownership returns the same ID with `browser-control-only` scope. Do
not promise an interactive viewer handoff without separately verifying that
viewer is available. A stopped exact ID with a verified versioned private
launch recipe can request a replacement through normal admission: same physical
profile/slot/account/domain and proxy/CA, new browser and lease IDs,
`replaces_browser_id`, and `about:blank` only. Legacy or uncertain records
refuse. `state_lost: true` indicates a missing task-owned profile; never infer
authentication from an existing one. Always perform the site's browser-native
auth check before target work.
