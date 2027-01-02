# Chromium Test Scripts

## Inventory

- `browser_manager_row_repair.py` — read-only cohort plans and explicitly gated
  repair of historical positional/idle-stopped manager rows and of rows whose
  browser died without a stop; see below.
- `browser_provisioner.py` — canonical admission, profile-lease, and Chromium
  request path. Requests and starts do not sweep stored profiles. For deliberate
  stale-profile cleanup, `sweep-stale` reports a dry run by default;
  `sweep-stale --confirm` applies eligible removals (default age: 14 days).
  `team-status --lease-id ID --agent-id COORDINATOR --run-id RUN`
  checks the exact coordinator owner and adapter activity, reports the current
  granted worker/run and meaningful command count on that grant's CDP generation
  (not authenticated per-command worker identity or an idle expiry).
  `team-grant --lease-id ID --agent-id COORDINATOR --run-id RUN --worker-agent-id WORKER
  --worker-run-id RUN` fences the existing headless pipe-controlled Chrome at a
  detached checkpoint and returns a **private reference path**, not a CDP URL.
  Deliver that path only to the named worker run via a trusted coordinator channel.
  The worker uses `team-consume --reference PATH --worker-agent-id WORKER
  --worker-run-id RUN` as a safe preflight, then the `team_browser(PATH, WORKER,
  RUN)` Python context manager to drive Playwright without printing a CDP URL.
  Close the context before `team-return` with the same reference and worker/run.
  A subsequent grant requires that return; detachment or idle time alone is
  not permission to supersede a working agent. A lost grant reply can be retried
  with the same coordinator and worker/run to recover the same verified private
  reference; another worker remains busy. Return revokes the old reference
  and CDP generation. A dead coordinator does not retire an outstanding grant;
  explicit return or exact terminal browser proof clears it. Browser,
  profile, canonical lease and task proxy remain coordinator-owned. The private
  manager state and reference directories must be on the same trusted node;
  mode-0700 directories and mode-0600 references are capability delivery within
  a **trusted same-UID boundary**, not hostile same-UID worker isolation. A worker
  label alone is not authentication. Headed/native KasmVNC input is unsupported;
  occupied/inflight/reserved or changed owner/process is refused. No idle-age
  handoff or worker-triggered browser/proxy release is implied. On an uncertain
  fence/publication, the adapter stays closed and an exact same-request retry
  recovers its recorded transition. Owner/runtime drift blocks recovery; preserve
  the browser and investigate rather than regranting or using stale refs.
  Worker-side Python (inside the selected BBH checkout) uses the delivered path:
  ```python
  from browser_provisioner import team_browser
  with team_browser(reference_path, worker_agent_id, worker_run_id) as browser:
      page = browser.contexts[0].pages[0]
      title = page.title()
  ```
  This does not create or release a Chrome process; the coordinator separately
  releases its original provisioner lease and task proxy at run completion.
  `team_browser` attaches with Patchright by default (`driver='patchright'`),
  so the page cannot see the attachment; `evaluate` keeps Playwright's
  main-world semantics (page globals, including state one worker leaves for the
  next). Console and page-error events do not fire under Patchright; for a
  proof that needs them, use `driver='playwright'` on a separate browser.
- `chromium_test.py` — isolated Chromium launcher used by the provisioner.
- `request_queue.py` — the queue every task proxy sends through: `limit` shows or
  sets a program's rate, `race` lets one proxy skip it for a few seconds, `status`
  lists running proxies with their holds, off-scope hosts and dropped requests.
  The launchers load it into mitmdump through `request_queue_addon.py`, which keeps
  the proxy running if the queue can't start. State is in `/run/user/<uid>/bbh-queue`
  (`BBH_QUEUE_DIR` moves it); `BBH_REQUEST_QUEUE=off` starts a proxy without it.
- `egress_timezone.py` — resolves the IANA timezone of this host's live egress
  (geo-IP lookup) so each launch starts Chrome with a matching `TZ`; run it
  directly to print what the next launch would use.
- `browser_profile_lease.py` — exclusive owned-account/profile lease registry.
- `browser_control.py` — internal Chromium pipe/CDP adapter and control fencing.
  Private `/team/fence` is only the manager's detached barrier, never a standalone
  managed-browser handoff: it leaves the new generation closed until the manager
  has published both URL records and grant state and calls `/team/activate`.
  Its private mode-0600 Unix socket also provides read-only `GET /identity`:
  exact `process_identity`, current generation `cdp_url`, and `available`
  (false during freeze/rotation or pending team publication). This is for exact local handoff validation,
  not a public status endpoint: the URL is a capability and must not be logged
  or exposed by consumers. It makes no CDP call and does not update activity.
  The existing same-UID trust boundary is unchanged. Deterministic verification:
  `agents/test_cdp_handoff_receipt.py::test_private_bridge_identity_is_passive`.
- `browser_lifecycle.py` — node-local process identity, locking, atomic private records,
  and bounded opt-in startup metadata (contract below).
- `kasmvnc_session.py` — task-owned headed display lifecycle.
- `task_proxy_incident.py` — **offline-fixture-only; live admission is closed**.
  Its `record`/`compare` interface binds a private incident to one local
  provisioner task-proxy generation and compares a fixed IP endpoint through
  that listener. It is not a blocker detector, rotation controller, host-direct
  observation, or coverage for `hoster_mitm_lane.py`. See the record below.
- `mitm_lane.py` — local task MITM lane lifecycle.
- `hoster_mitm_lane.py` — bounded Hoster-backed MITM lane lifecycle.
- `proxy_store.py` — sanitized SQLite index for captured lane traffic.
- `raw_history_search.py` — read-only, occurrence-oriented retained raw capture
  search, independent of the collapsed request index (see below).
- `mitm_chromium_profile.py` — imports the selected MITM CA into one Chromium
  profile.
- `install.sh` — explicit package-manager installer for the required `certutil`
  dependency; review before running because it invokes system package tooling.

Use the detailed records below for supported invocation and safety boundaries.
Each helper owns deterministic mechanics only; lane availability, account
selection, target scope, and browser state still require agent verification.

For ordinary headed requests, the provisioner's launcher probes for a discrete
Mesa NVK Vulkan device and selects ANGLE/Vulkan and that device for **this
browser process only**. If unavailable, it retains the ANGLE/GL default. A
session-level `CHROMIUM_TEST_CHROME` wrapper is not needed for Hoster GPU use;
the provisioner masks that inherited setting in ordinary auto browser units,
even when the user manager still has an old session value. Explicit
binaries, wrapper-backed sessions, `--graphics-backend external`, and
headless launches retain their own backend choices. CDP readiness alone does
not prove hardware rendering: verify WebGL and its renderer inside the page.

`request`/`start --browser-engine cloak` launches CloakBrowser instead of stock
Chromium (default `chromium`); see `SKILL.md`, *CloakBrowser engine*, for when.
The engine keeps the same headed graphics probe without SwiftShader, is recorded
as `browser_engine` in receipts, status and launch recipes (a cloak recipe is
version 2, so an older provisioner refuses to resume it as Chromium), and never
reuses a running browser of the other engine. Before any takeover stop or
lease, the provisioner checks the install (`cloak-not-installed`) and admits one
live cloak browser per node (`CLOAK_MAX_SESSIONS`, the plan's seat count; a
start that never published counts through its lifecycle metadata, and a row whose
unit is affirmatively dead counts as no seat); a second
request queues as `cloak-seat-busy` and names the holders. The launcher records
a refusing browser's exit code (`browser-exit` diagnostics event, also after a
`CLOAKBROWSER_SETTLE_SECONDS` post-handshake window, default 5), which the
provisioner reports as `cloak_reason`: `cloak-session-limit` (exit 76, a seat
is in use elsewhere; a crashed session frees it within about 4 minutes),
`cloak-license-invalid` (77), `cloak-license-unverified` (78) or
`cloak-local-config` (79). Any other cloak start failure reports `cloak_next`.
`CLOAKBROWSER_CACHE_DIR` and
`CLOAKBROWSER_BINARY_PATH` are forwarded to the browser unit; the license key
never is, so the unit reads `<cache>/license.key`. A stock receipt on a profile
holding `.cloakbrowser-seed` carries `profile_warning:
profile-has-cloak-identity`.

For a live browser request, invoke the selected lane's
`bbh skills/chromium-test/scripts/browser_provisioner.py request ...`, **not**
system Python or the script directly.
`bbh --root` and
`bbh --print-command skills/chromium-test/scripts/browser_provisioner.py`
show which checkout supplies the command; Python tools then use that checkout's
`.venv`. If it is missing, provision it with `./setup.sh --install-python-deps`
in the intended checkout rather than trying system Python. The `.venv/bin/python`
and `uv ... python -m pytest` examples below are **test verification commands**,
not alternative browser launch commands.

## `task_proxy_incident.py`

- **Purpose:** compare one fixed HTTPS endpoint's observed address through a
  provisioner-owned local task proxy, tied to exact task and service generation.
- **Inputs:** Action (`record` or `compare`), agent ID, run ID, expected lane,
  incident ID, private state directory, and the selected provisioner state.
  Command shape (currently always blocked):
  `bbh skills/chromium-test/scripts/task_proxy_incident.py record --agent-id AGENT --run-id RUN --expected-lane LANE --incident-id ID --state-dir PRIVATE_DIR`;
  use `compare` with the same arguments to compare against that incident.
- **Outputs:** A blocked JSON status in the current live-gated implementation;
  isolated fixtures exercise recorded, changed, and unchanged statuses and a
  private generation-bound incident record.
- **Mutates:** In isolated fixtures, recording creates a new 0700 local
  directory and immutable 0600 incident record; comparisons are read-only
  after directory validation. The live gate prevents that publication. The
  record contains a per-incident keyed address digest and generation metadata,
  not the raw address.
  The key is stored with the digest: this is not encryption and a reader can
  enumerate low-entropy IPv4 candidates. The proxy's restricted raw capture
  can itself contain the IP response; do not assume the index/capture is redacted.
  Never place the incident directory on Shared or an untrusted filesystem; handle
  capture and index under their applicable storage rules. IDs are locally
  selected; reusing an ID fails instead of overwriting the baseline. A failed
  directory fsync after rename leaves publication uncertain: inspect the exact
  private record rather than assuming it is absent or overwriting it.
- **Boundary:** live calls remain blocked before a network request. The
  preflight takes the provisioner's cooperative lock (which may create its
  lock file), reads the exact generation and validates its recorded capture
  and writer descriptor before reaching the closed gate. It does not attest
  the executable, effective configuration, upstream TLS, DNS, Mullvad route,
  or host-wide protection. A comparison is not permission to rotate or evade controls.
  The separate Hoster MITM entrypoints, external proxies and remote namespaces
  are unsupported. This fixture evidence is not live proxy or VPN verification.
  The five-second socket timeout is per blocking network operation, not a total
  observation deadline; certificate/state loading and repeated reads are not
  bounded by it. A public IPv4 or IPv6 literal can be returned, but its family
  and classification do not prove the proxy's ultimate route or location.
- **Verification:** from the repository root, with Docker and the locally available
  `python:3.12-slim` image (the command never pulls):
  ```sh
  docker run --rm --pull=never --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges \
    --tmpfs /fixture:rw,exec,uid=1000,gid=1000,mode=0700,size=128m \
    --user 1000:1000 -e HOME=/fixture -e TMPDIR=/fixture \
    -e XDG_CONFIG_HOME=/fixture/config -e XDG_CACHE_HOME=/fixture/cache \
    -e XDG_DATA_HOME=/fixture/data -e XDG_STATE_HOME=/fixture/state \
    -e BROWSER_PROVISIONER_STATE=/fixture/manager.sqlite \
    -e HARNESS_SHARED_BASE=/fixture/shared -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$PWD:/repo:ro" -w /repo python:3.12-slim \
    python -m unittest tests.test_task_proxy_incident -v
  ```
  Local TLS proxy and systemd identity substitutions are synthetic; test actual
  services only after review and explicit authorization.
- **Owner/scope:** Chromium task-proxy lane; experimental offline fixture only,
  with live admission closed.
- **Last verified:** 2026-11-17 (isolated fixture).

## `browser_manager_row_repair.py`

- **Purpose:** Plan and, only after exact cohort and terminal-state proof, repair eligible browser-manager rows: historical positional or idle-stopped ones, and `running`/`starting` ones whose browser is proven dead.
- **Inputs:** Private browser-manager database, exact `--program` and `--account`, canonical lease database, runtime-probe state; gated apply additionally requires the reviewed plan hash and private backup directory.
- **Outputs:** Redacted cohort classifications, blocked reasons, plan hash, and (for apply) a guarded repair receipt and paired database backups.
- **Mutates:** Planning is read-only. `--apply` writes only eligible manager rows after independent liveness checks and transactionally consistent snapshots of both databases under the manager lock and attached-DB transaction. The snapshots are sequential; caught failures clean up incomplete pairs, but a process crash can leave one snapshot. It does not modify canonical leases or browser profiles.
- **Verification:** `.venv/bin/python -m pytest agents/test_browser_manager_row_repair.py -q`
- **Owner/scope:** Chromium Test historical browser-manager repair on the browser node; not an ordinary browser launch path.
- **Last verified:** 2026-10-05 (script-index contract).
- **Coverage:** Exact legacy layout and selected owned cohort only; refuses uncertain runtime or changed plans. Detailed invocation and safeguards follow below.
  Rows already `stopped` are outside its scope: a stopped legacy profile that
  `request` refuses as `legacy-profile-not-quiescent` or
  `legacy-profile-history-mismatch` is decided by the provisioner's own
  absence evidence (see `browser_provisioner.py` Instances), not by editing rows.

## Historical manager-row repair (offline first)

`bbh skills/chromium-test/scripts/browser_manager_row_repair.py --manager-db ~/.local/state/ghost/browser-profile-leases/browser_provisioner.sqlite --program <program> --account <account> --probe-runtime`
reads the manager table (the old appended-column layout or today's; only the
old one can hold shifted rows) and the canonical lease database in the same
directory. It emits counts, `complete`/`sparse`/`missing`/`idle-stopped`/`running`/`starting`
classifications for eligible opaque lease-ID hashes, blocked reasons, the
full selected-cohort row count and a plan hash; never raw launch records,
paths, CDP URLs or account credentials. The hash binds every manager row in
that exact cohort (including excluded rows), blocked reasons and eligible row
projections; any changed exclusion or row forces a new reviewed plan.
The exact program/account pair selects rows; other accounts/programs are excluded.
Only canonical released or expired leases with exact ID, ownership, unit and
launch path can be candidates. For a `running` or `starting` row, a lease that is
still `active` but ran out also counts, and the browser must be proven dead: its
recorded root process is gone, or no root was recorded and the node restarted
after the row last changed. Anything less is `browser-death-unproven`; a
person has to check that row, or repeat this after the next restart. Such a
browser's own leftover SingletonLock and reused PID don't block it, nor does its
old CDP port once another live browser is recorded on that port. **Expired is not evidence of shutdown**: the
runtime probe still requires inactive units, terminated owner/root where known,
no profile lock/process and a closed CDP port. Reconstructed shifted rows and
verified ordinary `idle-stopped` rows become `stopped` after proof. Sparse or
missing receipts are not invented: any present fields must match. Active leases,
physical-directory aliases held by another active owner, and unknown state are
quarantined.

Only after independently verifying the selected cohort's owner is terminal and
its manager/watchers are quiescent on the browser node, create a private mode-0700
backup directory, rerun `--probe-runtime`, and supply that plan's hash to
`--apply --program <program> --account <account> --owner-terminal-confirmed
--plan-hash HASH --backup-dir DIR`. The apply operation re-runs all probes under
the manager node lock and an attached-DB `BEGIN IMMEDIATE`, snapshots both DBs
while writers are excluded, and updates manager fields only; no canonical lease,
profile or owner is changed. Each attempt uses fresh backup filenames. If either
snapshot fails, neither file is retained; after a later refused apply, successful
backup pairs remain for recovery and a retry creates another pair. Uncertain or
active unit/watcher, owner/root where recorded, profile process/PID,
SingletonLock or CDP port blocks that row. A changed eligible set refuses the
whole cohort, so replan rather than forcing its hash. Quarantined rows remain
untouched; a partial success does **not** open migration. The next `reap-idle`
gives back a lapsed lease and the task proxy port of a repaired row. SQLite locking does
not stop external processes or systemd from starting after the liveness probe.

## Private startup diagnostics (default on)

Each start writes metadata under
`<BROWSER_PROVISIONER_STATE parent>/startup/<browser UUID>/`; a successful start
removes it unless `BROWSER_STARTUP_DIAGNOSTICS=1` asks to keep it, `=0`
disables it, and failed-start directories older than 7 days are pruned at the
next start. The manager passes its task-owned directory via internal
`BROWSER_STARTUP_RECEIPT_DIR`. While waiting (up to 45 s) for the launcher's
private record, the manager polls the unit: if it exits first, `launch-failed`
returns at once with `reason: launcher-exited`, systemd's `unit_result` and
`exit_status`, and the last launcher/exec `startup_phase` with its fixed
`startup_error_category` (`launcher-not-entered` when no launcher receipt
exists). The wait extends (at most to double) while the live launcher's
diagnostics keep advancing; only a launcher still running without progress
reports `publication-timeout` and suggests raising `BROWSER_LAUNCH_WAIT_SECONDS`.
Units run `chromium_test.py` (and the lifecycle watcher) with this checkout's
`.venv/bin/python`, not the caller's interpreter; start/request and the other
adapter-client commands first check that `aiohttp` and `httpx` import and
otherwise return `dependency-missing` naming the module, before any lease.
The owning `browser_lifecycle.py` helper writes atomic mode-0600 snapshots in
mode-0700 attempt directories (manager, launcher and exec components, maximum
32 events each). Events contain fixed phase/outcome/error categories, monotonic
start/elapsed times and, where available, a numeric process return code. An
`os-error` event also records its errno symbol (for example `ENOSPC`, `EACCES`,
`ENAMETOOLONG`); the phase names the operation. Exception text is never kept.

Chromium stderr is drained in 4-KiB chunks and counted up to 64 KiB. **No stderr
content is collected**: byte counts prove output occurred, not why it failed.
There is no regex-redaction claim or persistence of command lines, URLs, tokens,
cookies, credentials, exception text, or protocol bodies. Missing/failed metadata
writes do not replace the launch result. An absent launcher receipt can still
mean failure before launcher entry; metadata is diagnostic evidence, not a root
cause or a liveness guarantee. Snapshots are bounded per attempt, not an automatic
retention service; remove task-owned receipts after investigation as appropriate.

The opt-in disposable systemd fixture enables this automatically. It retains a
schema-projected receipt in a separate private `bbh-startup-evidence-*` directory,
including on failure, before deleting any profile. It stops only UUID units
found in its own disposable registry/launch/startup files, including attempts
that failed before registration. Unit inactivity, recorded root death, recorded
loopback CDP closure, and absence of processes referencing its disposable root
are checked before deletion; failed cleanup retains the root and evidence.

Verification: `agents/test_browser_startup_diagnostics.py` covers timeout,
malformed publication, dispatch/registration failure, real exec failure,
saturated stderr, private modes, disabled/unwritable diagnostics, failure-evidence
survival and failed-stop retention. Run the existing disposable fixture with
`BBH_LOCAL_BROWSER_SMOKE=1`; it never needs a live site or account.
Last verified: 2026-09-21. Owner/scope: Chromium Test startup/lifecycle plumbing.

## Disposable native KasmVNC boundary probe

`agents/test_kasm_native_boundary.py` owns the opt-in stock-server boundary test.
Extract a matching official package with `dpkg-deb -x PACKAGE TASK_ROOT`, without
installing it or running maintainer scripts. Set `BBH_KASMVNC_ROOT=TASK_ROOT` and
optionally `BBH_KASMVNC_RECEIPT=/private/receipt.json`, then run
`.venv/bin/python -m pytest agents/test_kasm_native_boundary.py -q`.
The root must contain `usr/bin/Xkasmvnc` (1.5) or `usr/bin/Xvnc` (older), with
resolved shared libraries, plus the packaged web assets. The runtime test uses
loopback-only, unauthenticated **disposable test content**, not production server
auth configuration. It creates its own display/profile, forces Chromium X11,
sends Kasm RFB keyboard/mouse input, verifies DOM effects and closes only those
children/listeners before removing the profile. No Tailscale publication.

This is a **negative capability probe**: native input survives CDP freeze and
rotation, including a concurrent freeze/input ordering. It is not native cleanup
authorization. Stock KasmVNC has no integrated input admission/drain hook here;
headed activity tracking stays disabled and live native cross-owner reuse is
not enabled. No clipboard or full browser-client/Tailscale acceptance is claimed.
Runtime setup, failures, teardown and exact source boundary are in
`docs/integrations/browser-lease-recovery.md` and its Kasm JSON receipt.
Owner: Chromium Test native display boundary. Last verified: 2026-09-21.

The session helper now prefers `kasmvncserver` when installed, preserving the
legacy `vncserver` fallback for starts/stops. Normal KasmVNC browser spawns force
`--ozone-platform=x11`; `DISPLAY` alone can select ambient Wayland instead.
No host environment, sandbox, installed package or existing route is changed.

## `kasmvnc_session.py`

- **Purpose:** Starts, checks, and stops one task-owned KasmVNC display for a
  headed Chromium manual handoff. The helper selects a free local HTTP port
  when requested with `--web-port` omitted and records only display/port
  metadata under the supplied state directory.
- **Inputs:** `start`, `status`, or `stop`, display/port controls, and the
  task-owned state directory.
- **Outputs:** JSON session status and loopback KasmVNC metadata. `stop` only
  stops a display recorded in its `--state-dir`; otherwise it answers
  `not-recorded` and exits 2.
- **Mutates:** The selected task-owned display process and state directory for
  `start` and `stop`; `status` is read-only.
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest agents/test_chromium_test_launcher.py -q`
- **Owner/scope:** Chromium Test skill.
- **Last verified:** 2026-09-10.
- **Security:** The KasmVNC endpoint is loopback-only (`127.0.0.1`) and uses
  HTTP. When remote access is required, publish that local port through a
  task-specific Tailscale **Serve** route, which terminates HTTPS; never use
  Funnel or a public/LAN listener. CDP remains loopback-only and is not
  published through KasmVNC.
- **Walkthrough:**

  ```bash
  bbh skills/chromium-test/scripts/kasmvnc_session.py start --display 20 --web-port 8463 --json
  bbh skills/chromium-test/scripts/kasmvnc_session.py status --display 20 --json
  bbh skills/chromium-test/scripts/kasmvnc_session.py stop --display 20 --json
  ```

  The browser provisioner owns the bug-bounty engagement browser start path. It
  performs node-local admission and, for named color/account profiles, exact
  profile leasing before it invokes the Chromium launcher:

  ```bash
  bbh skills/chromium-test/scripts/browser_provisioner.py request \
    <program> <account> --agent-id <agent-id> --run-id <run-id> \
    --purpose "manual handoff" --url https://target.example/
  ```

  Every real Chromium Test browser run must use the provisioner. Hermes ordinary
  browsing uses its managed browser provider rather than Chromium Test. Direct
  calls reject before Chromium is created; `--dry-run` remains available for
  planning and focused launcher tests. Engagement handoff settings belong in the
  provisioner rather than creating a second direct-launch path.

  Its JSON result includes the loopback `kasmvnc.web_url` and an exact scoped
  `kasmvnc.stop_command`. `--display-backend auto` (the default) starts KasmVNC
  first and waits up to 20 s for a page target, stopping early if Chrome exits.
  It falls back to the default display (recording `display_fallback`) only when
  the launcher has a `DISPLAY` or `WAYLAND_DISPLAY`. Provisioner units have
  neither, so there it fails with an explicit reason in the unit journal instead
  of starting a Chrome that exits at once. `--display-backend kasmvnc` never
  falls back.

## `browser_profile_lease.py`

Explicit `--instance-key` acquisitions add isolated parallel slots without
migrating legacy single-profile leases. For a manager-proven stopped unkeyed
profile, named-account `--recover-profile` may inherit its existing directory
when older pre-manager lease history has `manager_id=NULL` only on released or
expired rows with stopped browser status, no CDP URL, and the same physical
profile and auth domain. The selected source still needs its matching manager
identity and released status; active or uncertain history remains locked. This
is admission of terminal history, not a rewrite of canonical leases or a
replacement for the provisioner's quiescence check. `browser_manager_row_repair.py`
repairs malformed or dead manager rows only, not missing lease-manager provenance.
For a non-global auth domain, pre-domain (`auth_domain=NULL`) unkeyed history
no longer blocks that inheritance when it is released/expired, has no service
unit, names a different (or missing) physical directory, and any recorded CDP
endpoint is not ready; such a row cannot alias or hold the domain-scoped
profile. NULL history that names the same directory, might be live, or belongs
to the `legacy-global` domain still constrains inheritance as before.
A provisioner `acquire --recover-profile` (with `--manager-id`) adopts the
caller's own exact unlaunched standalone recovery lease; see the provisioner
section.

For a new node-local identity, the default `/mnt/bounty` is selected only when
it is a writable, mounted local filesystem. Otherwise profiles use
`~/.local/bounty/browser-runtime/<program>/...` beneath a private `0700`
root. A configured local `HARNESS_BOUNTY_ARTIFACT_ROOT` still works; Shared or
network-backed choices fall back to the local root. Filesystem detection uses
`findmnt` and the same conservative local types as the browser preflight. If
local storage cannot be verified, acquisition reports `profile-unavailable`.
Recorded identities retain their recorded path after the root changes; conflicting
history and recorded Shared, network or unverified filesystems are refused, not
relocated. Paths resolving beneath `/mnt/bounty`, including symlink aliases,
require the actual mount and a local profile filesystem. Restore the original
mount first. Unwritable custom roots fail before a new lease is issued.
This mount-presence check does not attest the identity of the mounted device;
legacy custom-root records likewise lack historical device identity, and the
node-local database cannot establish absence of a profile on another host.
The launcher still requires its normal exact-path preflight.

Manual policy and passive reporting:

```sh
bbh skills/chromium-test/scripts/browser_profile_lease.py --state-dir <state> \
  set-browser-policy <program> <account> --auth-domain <domain> --mode single
bbh skills/chromium-test/scripts/browser_profile_lease.py --state-dir <state> \
  set-program-browser-policy <program> --mode single --source agent --evidence observed-session-limit
bbh skills/chromium-test/scripts/browser_profile_lease.py --state-dir <state> \
  show-program-browser-policy <program>
bbh skills/chromium-test/scripts/browser_profile_lease.py --state-dir <state> \
  report-logout --lease-id <lease> --agent-id <agent> --reason user-observed
```

`single` is enforced transactionally for new acquisitions of the resolved
program/account/domain; `multiple` allows explicit independent slots. Program
policy applies to every account/domain within that program, but not other programs
(even when they use the same color). Program `single` wins over exact `multiple`;
exact `single` wins over program `multiple`. Without a program row, existing exact
policy semantics remain unchanged. `show-program-browser-policy` returns a null
policy if unset. `--source` accepts only `agent` or `operator`; `--evidence`
accepts only `program-rules`, `observed-session-limit`,
`observed-parallel-sessions`, or `operator-direction`. These are categorical
non-secret labels, not free-form URLs, logs, cookies, or tokens; do not infer
program `single` from a logout alone. Policy writes affect future admission
only and do not kill existing browsers or retry authentication. Reasons are
`user-observed`,
`signed-out-ui`, or `session-rejected`; reports store no content, secrets or
URLs and never infer single-session behavior, change policy, retry auth or
create browsers. Released/handoff leases clear stale CDP/service metadata.
The older account-level views below remain conservative summaries, not a
multi-instance pane registry.

- **Purpose:** Coordinates one persistent Chromium profile per `program/auth-domain/account`
  on the machine that hosts that browser. It prevents two agents from driving the
  same account profile concurrently while exposing non-secret account capability
  metadata and explicitly available alternative accounts.
- **Inputs:** Program slug; owned account alias or PwnFox color; agent/run IDs;
  non-secret `account_inventory.json`; a local state directory on the profile
  host.
- **Outputs:** JSON lease/status records only. It never emits auth-seed paths,
  cookies, tokens, passwords, or private headers.
- **Mutates:** A local SQLite lease database under
  `~/.local/state/ghost/browser-profile-leases/` by default and, when needed,
  creates the private fallback root. It does not modify browser profiles or the
  account inventory.
- **Scope:** Run on the persistent-profile host (normally Hoster), not on a
  machine that merely forwards CDP to it.
- **Walkthrough:**

  ```bash
  # Ask by global principal tier; owner roles map to admin. Anonymous slots are
  # durable unauthenticated browser profiles, not account fixtures.
  bbh skills/chromium-test/scripts/browser_profile_lease.py status <program> --tier admin
  bbh skills/chromium-test/scripts/browser_profile_lease.py status <program> --anonymous

  # Request an exact anonymous profile to retain carts and other browser-only
  # state. It is exclusively leased but has no account record or auth seed.
  bbh skills/chromium-test/scripts/browser_provisioner.py request \
    <program> anon1 --agent-id <agent-id> --run-id <run-id> \
    --purpose "anonymous cart investigation"

  # Ask first for a named profile. This reports role, program-specific org/plan
  # access, capabilities, lock state, and probes a registered local CDP endpoint.
  bbh skills/chromium-test/scripts/browser_profile_lease.py status <program> --account green --auth-domain videogp.superdrug.com

  # Request exactly the selected account; the provisioner leases it and never
  # falls back to another color. It starts/reuses only the matching owned run.
  bbh skills/chromium-test/scripts/browser_provisioner.py request \
    <program> green --auth-domain videogp.superdrug.com --agent-id <agent-id> --run-id <run-id> \
    --purpose "owned IDOR comparison"

  # Check the exact provisioner lease from the request receipt (not status <program>):
  # browser_healthy is the CDP liveness check; unit_active alone is not.
  bbh skills/chromium-test/scripts/browser_provisioner.py status --lease-id <lease-id> --agent-id <agent-id>

  # Your own browser's full generation-path CDP URL (owner-only secret: pass it
  # to the CDP client, never log or share it; a bare port is not a substitute).
  # Attach with Patchright: `with attach(cdp_url) as browser:` (browser_provisioner):
  bbh skills/chromium-test/scripts/browser_provisioner.py control-url --lease-id <lease-id> \
    --agent-id <agent-id> --run-id <run-id>

  # The provisioner registers the browser and renews identified task owners.
  # Declare a bounded manual wait, rather than releasing pending work:
  bbh skills/chromium-test/scripts/browser_provisioner.py touch --lease-id <lease-id> --agent-id <agent-id> \
    --work-state awaiting-input --awaiting-seconds 1800

  # Optional early terminal cleanup (automatic when the task supervisor exits):
  bbh skills/chromium-test/scripts/browser_provisioner.py release --lease-id <lease-id> --agent-id <agent-id> \
    --disposition completed --profile-health healthy

  # At run end, release every browser recorded for this exact agent/run
  # (dry-run first; add --apply to stop and release):
  bbh skills/chromium-test/scripts/browser_provisioner.py release-run --agent-id <agent-id> --run-id <run-id> \
    --disposition completed --profile-health healthy
  ```

  Omit `--auth-domain` only when the inventory's `auth_host_filter` identifies
  the intended auth surface. Pass it explicitly when one account/color has
  independent auth state for multiple domains. A lock applies to that exact
  auth-domain/account pair; a pre-migration active lease without a domain is a
  conservative global lock until it is released.

  `browser_lease_enabled=no` and lifecycle `deleted`/`disabled`/`suspended` are
  never offered as account alternatives. Account writers use lifecycle `active`;
  legacy `live` records remain leasable during migration. `anon`, `anon1`, and
  `anon2` are the default durable anonymous slots, and an exact `anon<N>` slot
  may be requested without adding a fake account record. Record global principal
  tier as `admin` (the owner-equivalent) or `user`; anonymous browser slots are not
  accounts.
  Record program-specific organization access with
  `--organization-access ORG[:TIER[:PLAN]]`, and program-specific permission
  labels through repeatable `--capability`. These are shown so the caller can
  choose a compatible fixture rather than merely an unlocked color.

  A locked response may list **explicitly available alternatives**. An agent must
  select and acquire one of them itself; the script never switches identities.
  Every listed account is checked in its own auth domain. `status` reports its
  CDP probe in `browser_probe` but does not save a failed one, so asking about
  someone else's browser cannot get in the way of its release. `acquire` exits 2
  whenever it granted no lease, and any command that cannot get the database
  within five seconds returns `busy`; retry it.
  Use browser capture for stateful flows, then send bounded IDOR/BOLA replays
  through the task MITM lane using the deliberately selected account's approved
  auth seed/session bridge.
- **Verification:**

  ```bash
  uv run --python .venv/bin/python --with pytest python -m pytest agents/test_browser_profile_lease.py -q
  ```
- **Owner/scope:** Bug Bounty Harness / Chromium Test
- **Last verified:** 2026-09-10

## `browser_provisioner.py`

On `request` `queued/no-capacity`, keep the **same** program/account, agent/run,
proxy and display constraints. Release your own finished browsers, or wait, and
then repeat the request; never use a different account, raw launcher or broad
process kill:

```sh
bbh skills/chromium-test/scripts/browser_provisioner.py status --agent-id <agent>  # your browsers and their leases
bbh skills/chromium-test/scripts/browser_provisioner.py release --lease-id <lease-id> --agent-id <agent> --disposition completed --profile-health healthy
bbh skills/chromium-test/scripts/browser_provisioner.py request <same original arguments>
bbh skills/chromium-test/scripts/browser_provisioner.py resume --browser-id <exact-browser-id> --agent-id <agent> --run-id <run>
```

`cleanup` defaults to dry-run with admission and per-browser refusal reasons;
`--apply` rechecks canonical ownership, exact unit, runtime, terminal task
owner, tracked activity, hold and in-flight work under the node lock. It stops
only a proven terminal owner with an explicitly headless, non-KasmVNC receipt
idle for at least two hours. Headed/native displays are protected even with no
attached CDP client: this is not evidence that a viewer is idle. Four active owners
release **zero** browsers even when CDP has been idle for two hours. Missing
task-owner evidence, manual mode, active/attached owners, held commands and
uncertain runtime are protected. Existing request-triggered idle cleanup now
also requires a proven terminal owner. Stopping keeps the persistent profile
and does not finish the task proxy; run the normal proxy lifecycle separately.

`resume` binds the exact browser ID and original agent/run. A healthy running
process reconnects only after canonical lease, unit/CDP, activity and proxy/CA
checks (`reconnect_scope: browser-control-only`; separately verify interactive
viewer availability). A stopped browser created with a versioned private launch
recipe and verified release/stop proof may be re-provisioned through ordinary
request/start admission under the node lock. The original physical profile,
instance, account/domain policy and proxy/CA are rechecked before acquisition;
a replacement gets new browser/lease IDs and `replaces_browser_id`. It opens
`about:blank`, never the previous target. `authentication:
browser-native-check-required` is a required follow-up, **not** a logged-in
claim. `state_lost: true` means a task-owned profile is absent and starts fresh.
An old/ambiguous record, changed named profile, foreign ownership, missing CA,
changed auth source or proxy, and uncertain stop proof refuse without launching.
A repeated exact-ID resume returns only the verified live successor; otherwise
it blocks rather than selecting an account-equivalent browser. The private
recipe stores no cookie, seed value or previous URL. Keep it owner-only.
Do not use this command to bypass a refusal with a different account/slot.

- **Purpose:** Node-local browser admission, profile/instance leasing,
  activity-aware ownership, verified cleanup and fenced live handoff.
- **Inputs:** Existing program/account selectors or `--task-owned`; agent/run,
  purpose, explicit `--proxy mitm|external|none` (default task MITM),
  display settings; optional `--instance-key <slot>` (1-64 lowercase letters,
  digits, `_` or `-`, starting with a letter or digit; `Slot-A` is rejected),
  `--idle-seconds N` (claim window, default 300), `--owner-pid` (diagnostics and
  legacy lifecycle), `--recover-profile` and repeatable `--load-extension DIR`
  (both below). Headless task mode does not require a PID; headed task
  mode does, because native input is untracked.
- **Unavailable reasons:** `account-unavailable` carries a `reason` and a
  matching `next`. Only unset states get a self-service step:
  `lifecycle-unknown` (the add-account default; a new account signs up in a
  `--task-owned` or anon browser first, then is recorded with `--lifecycle
  active --browser-lease-enabled yes`) and `browser-lease-unset`. Recorded
  owner decisions (`lifecycle-not-leasable` for inactive, suspended or deleted,
  and `browser-lease-disabled` for an explicit no) must not be changed; they need
  the owner's decision. `last-release-<health>` is repaired as below.
- **Profile recovery:** a non-healthy last release makes ordinary requests
  return `account-unavailable` (its `next` names this path). Retry the same
  request with `--recover-profile` to launch that exact profile for repair. If
  the same agent/run already holds an unlaunched standalone
  `browser_profile_lease.py acquire --recover-profile` lease for the exact
  account/domain/slot (no manager, no CDP URL or unit), the provisioner adopts
  that lease instead of returning `managed-by-provisioner`; foreign, launched or
  non-recovery leases are never adopted. An ordinary manual
  `browser_profile_lease.py acquire` before the request is therefore never
  adopted: the request answers `managed-by-provisioner` until that lease is
  released, so let the provisioner acquire. Release with the observed health
  (`healthy` only once repaired). A start that fails before registration now
  preserves the previous health instead of recording `healthy`.
- **Unpacked extensions:** `--load-extension DIR` (repeatable) requires an
  absolute existing directory with `manifest.json` and no comma; paths are
  resolved (Chromium derives the unpacked extension ID from the resolved path)
  and deduplicated. The launcher swaps `--disable-extensions` for
  `--disable-extensions-except=` plus `--load-extension=` with exactly those
  directories; there is no generic Chrome-flag passthrough. Admission, leasing,
  proxy/CA and cleanup are unchanged. Receipts and the private launch recipe
  carry `load_extensions` (resolved path, manifest SHA-256, name/version/
  manifest_version when parseable); `start` fails closed if the launcher record
  does not echo the set back. That echo means the launcher accepted the flags,
  not that Chrome loaded each extension (a bad manifest or a branded binary
  passed via `--chrome-binary`/`CHROMIUM_TEST_CHROME` is skipped silently);
  verify a `chrome-extension://<id>` target over CDP before relying on it. A running browser with a different set is
  `locked/extension-mismatch`, live transfer requires an equal set, and `resume`
  replays it. Headless uses `--headless=new`, which loads extensions (verified
  offline with Chrome for Testing 148, the Playwright build Hoster uses);
  branded Google Chrome 137+ ignores the flag; the launcher refuses an
  automatically selected binary whose `--version` identifies such a build
  (explicit `--chrome-binary`/`CHROMIUM_TEST_CHROME` wrappers are not executed
  for this probe, so verify loading there).
- **Run-end ownership:** without `--owner-pid`, a browser that `start` launches
  or takes over records the exact process identity of the nearest ancestor that
  is a known agent runtime (`claude`, `codex`, `hermes`, `pi`, `omp`,
  `opencode`, …; metadata `owner_source: agent-ancestor`). When that agent
  exits without `release`, the watcher/`maintain` sees a terminal owner and
  performs the existing verified unit/root/CDP stop and lease release (an
  unexpired `awaiting-input` hold, in-flight command, or an activity-tracked
  browser's outstanding team grant still protects it).
  Requests with no such ancestor (for example a one-shot SSH command from
  another host) stay ownerless, and existing ownerless rows are never adopted
  or retired by age. The derived owner is a default, not a claim: a later
  same-agent/run request with an explicit `--owner-pid` replaces it (as it
  adopts onto an ownerless browser) instead of returning
  `owner-process-mismatch`; only a conflicting *explicit* owner locks. The
  derived owner is not applied to the task MITM listener.
  **Residual:** this fixes the leak when the owning agent process *exits*. It
  does not stop a browser whose agent is still alive but idle (an interactive
  session left open in tmux, or a long-lived Hermes host/gateway process): the
  watcher keeps renewing it exactly as before. Release those explicitly
  (`release` or `release-run`).
- **Run-scoped release:** `release-run --agent-id <agent> --run-id <run>
  --disposition completed --profile-health healthy [--apply]` releases every
  running browser recorded for that exact agent/run (dry-run by default). It
  selects by the manager's recorded identity, never by comparing systemd unit
  names; each stop re-proves the canonical lease, unit invocation, terminal root
  and closed CDP. The receipt lists selected units as `<name>.service` and the
  `kept_running` count, and reports (never stops) this run's `starting` rows,
  whose startup is in progress or was interrupted before identity was proven;
  finish the task MITM separately with
  `task-proxy-finish`. Do not hand-roll `systemctl list-units` keep/stop
  comparisons: manager rows store bare unit names, and a missing `.service`
  suffix once stopped live browsers that were meant to be kept.
- **Admission:** RAM below `--min-ram-available-mib` always queues. If only free
  swap is below `--min-swap-free-mib`, the request is admitted when available
  RAM also covers the swap shortfall and memory PSI is healthy (`some avg10 <=
  10`, `full avg10 <= 1`); the receipt carries `swap_gate:
  covered-by-available-ram`. Unreadable PSI never admits. A rejection carries a
  `reason` (`ram-below-minimum`, `swap-below-minimum-memory-pressure`,
  `swap-below-minimum-pressure-unknown`,
  `swap-below-minimum-ram-cannot-cover-shortfall`).
- **Outputs:** Safe receipts with `instance_id`, `pane_id`, `instance_key`,
  `account_color`, activity and watcher-health metadata. IDs remain stable
  across live handoff, differ for concurrent browsers and change on restart.
  This is **pane identity metadata, not an implemented pane UI**. Private launch
  records retain full generation-path CDP URLs.
- **Mutates:** Selected local lease/manager databases, profile paths, owned
  browser/display units, watcher, and task-scoped MITM listener/CA/flow.
  `BROWSER_PROVISIONER_STATE` isolates both
  databases. No new authentication retry or alternate-account selection.
- **Instances:** Keys use separate
  `<program>/web/browser-instances/<domain>/<account>/<slot>` trees. Omitted
  keys on ordinary request/start select an automatic isolated slot **after the
  caller explicitly selects an account/color**, e.g. Blue. Reuse the exact live
  agent/run; otherwise, with multiple-browser policy and admission headroom,
  reuse a stopped automatic slot or allocate a distinct slot. Another owner's
  idle running slot is considered only when the resolved program/account/domain
  policy is single-browser or this node rejects a new process. Claim requires
  canonical lease identity and the existing atomic activity freeze. Private
  selection provenance excludes explicitly named slots even
  with an `auto-` prefix; an active transferee's slot is never selected merely
  because its key matches the original owner's hash. Canonical account
  single-browser policy still applies.
  A healthy, manager-owned, running unkeyed legacy browser may authorize an
  exact-path migration marker in the canonical lease DB under the node lock and
  only after admission. For a stopped legacy browser, the first request keeps
  the original profile (and its old authentication), provided every historical
  manager row for that slot is stopped, its unit inactive, its recorded root/CDP
  terminal where observable, no live SingletonLock exists, and no process command
  names that profile. A SingletonLock is accepted as stale only when its
  `<host>-<pid>` target equals the recorded process identity of a manager row for
  that same physical profile, that identity is terminal, and the PID no longer
  exists; the lock is not removed (Chromium unlinks an orphaned same-host lock).
  A manager row whose record lacks `instance_key` (a start interrupted before
  registration, or a missing record) belongs to the slot its profile path names
  when that path ends exactly in `web/browser-instances/<domain>/<account>/<slot>`;
  it is no longer mistaken for the unkeyed legacy profile. Other unannotated
  rows stay legacy. Missing launch receipts are permitted only under those
  independent checks; an observable live root or ambiguous lock fails closed.
  None of this stops a unit or edits a row: it only stops treating proven-absent
  resources as live owners. Age or idleness alone is never evidence.
  Once that first browser runs, a second agent receives a fresh isolated auto
  slot when multiple-browser policy and capacity permit. No profile or
  authentication data is copied: the new slot needs its own login/auth seed.
  Historical unkeyed leases must all have the exact same domain and profile
  path, with no active unkeyed lease for stopped migration or foreign active
  manager for running migration; unknown disk-only, old NULL-domain, unhealthy,
  or unregistered live profiles remain exclusive. Once all auto peers stop, the
  next request prefers the original legacy profile. Historical unkeyed
  persistent profiles are retained by the explicit age sweep; ordinary requests
  do not automatically sweep stopped profiles. Canonical
  acquisition/transfer still serialize conflicts: only manager-marked automatic
  leases (including transfers) can use the exemption; the manager issues a
  short-lived, one-use, per-account/domain/slot/owner proof stored hashed in
  SQLite and sent to the lease subprocess on stdin. Forging CLI flags and
  manager ID without this proof does not select automatic provenance. This is a
  same-UID manager-vs-direct-CLI guard, not isolation from an attacker able to
  read/write the manager's own SQLite state or execute arbitrary Python as that
  same user. Explicit `auto-`-prefixed keys, unkeyed callers, and pre-schema
  records cannot bypass the marker, and the account/domain single-browser
  policy overrides it. `--legacy-profile`
  explicitly retains exclusive selection. Explicit keys and task-owned
  namespaces are not automatically migrated. Unresolved account selectors do
  not opt into pooling.
- **Displays:** Under the same node start lock, auto/KasmVNC launch selects an
  unused X display and loopback web port, excluding running registered displays/
  ports, X sockets/locks and bound ports. Explicit occupied choices queue before
  lease acquisition. This serializes this manager's callers, not unrelated X
  server launchers. Same-owner incompatible headed/headless or strict-KasmVNC
  retries report `display-mode-mismatch` rather than silently returning a
  non-graphical browser. Existing Tailscale transport is unchanged.
- **Activity:** New managed pipe browsers default to `--driving-mode agent-driven`
  in both ordinary request/start and the launcher. Headed/KasmVNC display alone
  does not disable activity management. These browsers track caller CDP work (navigation,
  input, evaluation and screenshots). Discovery/version checks, domain
  enablement, open sockets, events, live PID and watcher/touch heartbeats do not
  count. Arbitrary evaluation is counted as work, not semantically inspected.
  **Native input remains untracked**, deliberately outside this release's
  agent-driven contract. `--driving-mode manual` opts out of activity reclamation.
  Omitted request/start retries that reuse a running browser preserve its mode;
  a fresh process after verified stop defaults to agent-driven unless explicit.
  Explicit same-owner mismatches
  return `locked/driving-mode-mismatch` before start cleanup, not a silent migration.
  Legacy untracked records stay conservative; use verified release/restart to
  adopt agent-driven mode. Manual task-owned starts require a supervisor PID.
  An explicitly supplied supervisor dying still triggers automatic cleanup;
  bounded operations and reservations win the atomic recheck first.
- **Idle claim:** The existing owner's 1–7199-second window (default **300**)
  controls claim
  eligibility. The adapter atomically freezes command admission only if no
  in-flight command, reservation or newer activity wins the recheck. Compatible
  fixed browser-owned proxy routes permit same-process generation-fenced headless reuse;
  task routes and non-revocable control retain verified restart fallback.
  The requester cannot shorten the old owner's threshold. Legacy exclusive
  profiles retain their single-profile behavior. Explicit slots are not pooled;
  a different owner of an explicit idle slot with ample capacity and multiple
  policy remains queued, rather than being evicted or silently moved. A request
  attempts at most one takeover retirement: if capacity/display/canonical
  acquisition still blocks after verified stop, `queued` carries
  `retryable=false` and the request loop returns instead of evicting another
  candidate. This bound does not alter the separate two-hour cleanup sweep.
  The node lock covers selection through admission and launch, and the shared
  canonical SQLite transaction arbitrates single-policy acquisitions/transfers.
  A stale projection or grandfathered conflicting single-policy lease cannot
  justify revoking control. A rejected admission never acquires a new profile.
- **Cleanup:** Request/start checks tracked browsers unused for at least 7200
  seconds before admission. It verifies unit/root/CDP termination and retains
  the profile. `reap-idle` uses that same fixed stop threshold; its legacy
  `--idle-seconds` cannot lower it. Failed stop keeps the lease and reports an
  error. Control is restored only for a freshly verified healthy exact runtime;
  partial or unverifiable stops remain frozen pending explicit reconciliation.
  Browser `release` leaves the task MITM running for replay. Run
  `task-proxy-status --agent-id <agent> --run-id <run>` to inspect its lease and
  `task-proxy-finish --agent-id <agent> --run-id <run> --expected-lane <original-lane>` after browser release and
  replay completion. Finish verifies stop, removes only the matching task CA
  from stopped profiles (skipping a nickname replaced by a different CA), and
  indexes private flows; incomplete cleanup retains the reservation.
  New managed task captures prefer the existing exact program directory on the
  local `/mnt/bounty` mount, under `web/proxy/flows/<capture>/flows.mitm`; an
  unavailable or unsuitable mount uses a private local task directory instead.
  No program slug or Shared directory is used. The selected path and physical
  generation are recorded before startup: if the mount or capture disappears or
  changes, finish/recovery reports `proxy-capture-unavailable` and retains the
  reservation until the recorded capture is restored. Older rows without a
  recorded capture continue to use their original `run_dir/flows.mitm`. The CA
  and global index remain in their existing private local stores.
  `task-proxy-recover --agent-id <agent> --run-id <run> --expected-lane <original-lane>` retries interrupted
  startup/cleanup after the browser stops; stopping a still-live unit requires
  matching invocation, 7200 seconds of quiet flow and no replay clients. Finish retries
  stop/CA/index phases and is idempotent for completed runs (14-day receipt).
  Retain `task_proxy.lane` from the original provisioning receipt: the expected
  lane fences active rows and latest receipts against stale retries. Without
  it, finish refuses (`proxy-conflict`, naming the lane to pass) once the run has
  finished an earlier lane; recovery is not fenced. Status reports the
  current lane, not proof of ownership after a lost startup receipt; independently
  establish ownership before recovering an unreceipted startup.
  A recovered start that never reached admission returns `status: aborted` and
  its attempted lane, not a previous finished lane; retries report the same
  result. For legacy interrupted rows where admission cannot be established,
  cleanup returns `admission-unknown` instead of inventing a finish receipt.
  The prior finished receipt is retained, even past its normal 14-day expiry,
  until a newer admitted lane finishes; unrelated expired receipts still expire.
  Reuse of a listener with a recorded process owner requires the same verified
  owner identity, including when a caller omits `--owner-pid`.
  `reap-idle` additionally closes task listeners after 7200 seconds only with
  terminal recorded owner, quiet flow, no live browser, and no connected replay
  client. Without `--owner-pid` the requesting agent process is recorded as
  reap-only evidence (never for reuse matching). A lane with no owner evidence
  is reclaimed once its recorded unit is affirmatively inactive and it started
  more than `--abandoned-after-seconds` (24h) ago; a failed finish or recover no
  longer restarts that clock (`live_at`). A socket on the port of a dead unit is
  another process (`foreign_listener` in the receipt) and does not pin the
  reservation. Finish indexes with the mitmdump that wrote the capture
  (recorded at start; legacy rows use PATH) and reports a fixed `category`
  (`flow-format-unsupported`, `dependency-missing`, `disk-full`, ...). When an
  orphan's index still fails, reap releases the port, keeps the capture and
  lists it under `proxy_unindexed` for a later `proxy_store.py index-lane`.
- **Audit (read-only):** `browser_provisioner.py audit` lists every running or
  starting manager row with `<unit>.service`, its systemd ActiveState, the
  canonical lease status, owner state/source, display mode and idle age; every
  task proxy with port, state, unit state, listener, owner and age; standalone
  leases (expired, listener, overlap with a task port); loaded `browser-*` /
  `task-mitm-*` units with no row; and the free task ports. Flags are facts
  (`row-running-unit-dead`, `canonical-lease-not-active`, `owner-terminal`,
  `reservation-retained`, `foreign-listener`, `idle-headed-live-owner`), not
  reap decisions. `idle-headed-live-owner` marks a headed browser idle 2h+
  whose owner is alive: it is never reclaimed automatically, so the owner or
  operator releases it. Use this instead of hand-comparing `systemctl` output.
- **Stuck manager leases:** `maintain` (and so `reap-idle`) releases this
  manager's canonical leases that are past expiry with no running/starting
  row, an affirmatively inactive recorded unit, no answering CDP, a missing or
  dead SingletonLock, and no reservation or worker grant, keeping the prior
  profile health; `reap-idle` lists them under `leases_reclaimed`, and under
  `dead_rows` the accounts whose rows only `browser_manager_row_repair.py` can
  close, once a person confirms that the owner is gone. A sibling
  blocked by such a lease runs `reap-idle` (or waits for the timer) instead of
  overriding the lease.
- **Periodic reaper (shipped, not installed):** `skills/chromium-test/systemd/`
  holds `bbh-browser-reaper.service` and `.timer`, an hourly `reap-idle` run.
  Installation is an operator decision. To activate: copy both into
  `~/.config/systemd/user/`, edit `BBH_ROOT` if the runtime checkout is
  elsewhere (PATH is derived from it), then `systemctl --user daemon-reload` and
  `systemctl --user enable --now bbh-browser-reaper.timer`. Inspect first with
  the read-only `browser_provisioner.py audit`.
  Browser reuse requires a reachable external proxy and the same imported CA
  fingerprint; changed CA bytes at the same path reject reuse.
- **Reservations:** `touch --work-state awaiting-input --awaiting-seconds N`
  grants an absolute 1–3600-second reservation; repetition cannot slide it.
  `touch --work-state active` cancels it but does not manufacture activity.
  Late waiting renewals are rejected. Before human KasmVNC intervention, obtain
  a successful hold, pause agent commands, then use the unchanged full Tailscale
  KasmVNC view. The hold blocks automatic cleanup and takeover, not CDP commands
  or explicit owner release. Finish native input before resuming `active`.
  On expiry an agent-driven browser's normal idle policy resumes immediately
  (a manual-mode browser with a live owner gets one further 3600 s,
  `MANUAL_RESUME_GRACE`; see `references/ownership-and-holds.md`); native
  typing does NOT extend the hold. If more time is needed, stop human input and explicitly resume
  then reserve again while still owner; never assume an expired hold protects
  the browser. Continuous/co-driving native use must select manual mode.
- **Retention:** The explicit `sweep-stale` command defaults to a dry run and
  considers manifest-only stopped profiles older than 14 days, including instance
  trees. `--confirm` applies eligible removals; ordinary requests do not run it.
  It never discovers arbitrary profile directories.
- **Verification:** `.venv/bin/python -m pytest agents/test_browser_selection.py agents/test_browser_resources.py agents/test_browser_provisioner.py agents/test_browser_profile_lease.py agents/test_browser_lease_recovery.py agents/test_browser_lifecycle.py agents/test_browser_run_lifecycle.py -q`.
  Opt-in real fixtures: `BBH_LOCAL_BROWSER_SMOKE=1 .venv/bin/python -m pytest agents/test_browser_driving_mode.py agents/test_browser_lifecycle_systemd.py agents/test_browser_lifecycle.py -q`.
- **Owner/scope:** Chromium Test scripts; Linux/user-systemd browser node.
  Native-input telemetry is a deferred non-core follow-up. Local headed
  fixture coverage uses private Xvfb and CDP, not KasmVNC input telemetry. Do not
  infer native idleness or revocation from X event observation, display refresh,
  socket liveness or these passing tests. Agent-driven headed idle eviction is
  enabled with the bounded intervention contract above. Cross-owner native
  sessions still require verified restart (including headed non-Kasm displays);
  a CDP generation fence does not revoke native sockets. No Tailscale routing,
  full KasmVNC transport, or fallback UI approval gate is changed.
- **Last verified:** 2026-09-21; loopback/about:blank fixtures only.
- **Generic example**, no account inventory:

  ```sh
  bbh skills/chromium-test/scripts/browser_provisioner.py request \
    --task-owned --headless --agent-id <agent> --run-id <run> \
    --purpose '<authorized security task>' --instance-key research
  ```

  The profile preserves task-specific ordinary site state, grants no program
  authorization and never silently transfers another task's proxy.

## `browser_control.py`

- **Purpose:** Per-browser CDP transport over Chromium's private debugging pipe;
  no raw Chromium debugging TCP listener. Generation rotation detaches sessions,
  closes old WebSockets, rejects old URLs, and acknowledges a protocol barrier.
- **Activity:** Private Unix activity/freeze/reservation operations serialize
  with command admission. Discovery and passive events do not reset idle time.
  Pipe backpressure is bounded to 60 seconds; an incomplete frame fails only
  the owned browser closed. Dispatch bounds include queuing and cancellation.
- **Client limits:** a client's `Browser.close`, `Browser.crash` and
  `Browser.crashGpuProcess` get a CDP error and never reach Chromium; the
  provisioner release ends the browser. A command Chromium does not answer
  within 60 s gets a CDP error for that command only, and the client's session
  stays up. A late reply is dropped rather than forwarded as an event.
  Reconnect patterns: `../references/cdp-clients.md`.
- **Inputs:** Internal `PipeBrowser` API from `chromium_test.py`;
  internal `pipe-exec` child adapter. Not an alternate browser launch interface.
- **Outputs:** Private generation-path CDP URL and a private Unix control socket.
  Supports version/list discovery and browser/page WebSockets, not every Chrome
  debugging UI/HTTP endpoint.
- **Mutates:** Only the owned process, its CDP sessions, and loopback/Unix sockets.
- **Verification:** The focused and opt-in fixture commands above.
- **Owner/scope:** Chromium Test transport, Linux; operational isolation between
  cooperating same-UID controllers, **not** protection against hostile processes
  that can read owner files or access the control socket.
- **Last verified:** 2026-09-20.

## `browser_lifecycle.py`

- **Purpose:** Shared process identity (PID/start ticks/boot/node), conservative
  liveness classification, serialized node mutations, and atomic private JSON.
- **Inputs:** Import-only helper for the provisioner; no public CLI.
- **Outputs:** Active/terminal/unknown identity evidence and local lock contexts.
- **Mutates:** Explicit state-lock files and selected owner-only JSON records;
  process discovery itself is read-only.
- **Verification:** `agents/test_browser_lease_recovery.py` and
  `agents/test_browser_lifecycle.py` in the commands above.
- **Owner/scope:** Chromium Test lifecycle; no remote PID inference or profile
  migration. Missing lifecycle evidence never proves task death.
- **Last verified:** 2026-09-20.

## `chromium_test.py`

- **Purpose:** Launch or reuse the isolated Chromium process selected by the
  browser provisioner.
- **Inputs:** Profile, CDP, proxy, certificate, display, and target URL controls;
  repeatable validated `--load-extension DIR` (provisioner-forwarded);
  `--browser-engine chromium|cloak` (provisioner-forwarded, default `chromium`).
  `cloak` resolves `CLOAKBROWSER_BINARY_PATH`, else the newest
  `chromium-*/chrome` under `CLOAKBROWSER_CACHE_DIR` (default `~/.cloakbrowser`);
  pins the profile's seed in `<profile>/.cloakbrowser-seed` (upstream format,
  never written by `--dry-run`); adds `--fingerprint-platform=windows`; drops
  `--enable-automation`/`--enable-unsafe-swiftshader`; and passes the license
  (`CLOAKBROWSER_LICENSE_KEY` in its own environment, else
  `<cache>/license.key`) only in the browser's environment. It refuses
  `--chrome-binary` and never adds `--no-sandbox`; a host restricting user
  namespaces needs `../apparmor/bbh-cloakbrowser`. A stock launch on a profile
  holding `.cloakbrowser-seed` records `profile_cloak_identity: true`.
- **Outputs:** Browser launch/status receipt with owned process and endpoint
  metadata, `browser_engine` and `browser_engine_info`, plus `load_extensions`
  when extensions were requested.
- **Proxy CA:** `proxy_cert_status.status: trusted` means the CA was imported
  into the profile, not that the listener signs with it. `listener_ca` says
  which CA it is: `caller-supplied` (the provisioner's task CA, or an explicit
  `--mitm-ca-cert`), `listener-lane` (the default `~/.mitmproxy` CA was replaced
  by the CA of the one live local lane serving that loopback port: running per
  mitm_lane's state reader, recorded PID alive, port listening),
  `shared-lane-assumed` (an 8080 proxy got the shared lane CA by port convention
  only, not by observing the listener), or `default-unmatched` (still
  `~/.mitmproxy`; pages may fail `ERR_CERT_AUTHORITY_INVALID`).
  For `--proxy external`, pass the listener's own `mitmproxy-ca-cert.pem`.
- **Mutates:** The selected task-owned browser profile and processes. Before
  launch it removes `SingletonLock`/`SingletonSocket`/`SingletonCookie` only when
  the lock names this host and a PID that no longer exists; the receipt's
  `profile_singleton` records `absent`, `removed-stale`, `retained` (another
  host, live or reused PID, unreadable or changed lock) or `partial` (an artifact
  was replaced mid-cleanup). Provisioner-side refusals that block profile
  recovery (`stale_singleton_lock` in `browser_provisioner.py`, the row-repair
  lock check) are separate and unchanged.
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest agents/test_chromium_test_launcher.py agents/test_browser_recovery_extension_legacy.py agents/test_browser_cloak_engine.py -q`
- **Owner/scope:** Chromium Test skill.
- **Last verified:** 2026-12-10.

## `mitm_lane.py`

- **Purpose:** Create, inspect, and stop a task-owned local mitmproxy lane.
- **Inputs:** Lane identifier, local port/state root, and lifecycle subcommand.
- **Runtime:** For an implicit shared-default 8080 start only, a PATH selection
  of this checkout's `.venv/bin/mitmdump` is replaced with
  `/usr/bin/mitmdump`, the runtime supported by the shared observer. Missing
  system executables fail instead of falling back; explicit overrides and other
  PATH selections retain the observer's existing validation. Task proxy writer
  and reader discovery is unchanged.
- **Outputs:** JSON lane state and proxy endpoint metadata.
- **Mutates:** The selected local lane process and state directory; new flows
  use the exact existing `<BOUNTY_ARTIFACT_ROOT>/<program>/web` on an eligible
  local mount, otherwise a private local generation. General and absent program
  remain local. Config/CA and the global SQLite index remain in their existing
  locations. Completed generation receipts are retained on lane reuse; retry
  an older generation with `index-store --flow-file <recorded-absolute-path>`
  or `replay-flows --flow-file <recorded-absolute-path>`. Receipt-associated
  missing or replaced captures fail closed instead of redirecting to a new path.
  An explicit unassociated `replay-flows --flow-file` is operator supplied and
  cannot be authenticated against managed indexed identity; not all direct
  replay has verified provenance. Indexing a
  legacy symlink records the descriptor's resolved file path, checked against
  the opened inode; that path is provenance at indexing time, not a durable
  guarantee that the name cannot later be changed. Readback pins an inode, not
  its contents: indexing and replay are allowed while a capture is active, so
  concurrent appends or in-place writes may be observed and are not an immutable
  snapshot. Stop the capture before readback when a quiescent file is required.
- **Stop:** signals the recorded PID only when its command and start time are
  the ones this lane recorded. A PID it cannot match is left alone and reported
  as `stop-failed` with `reason: process-identity-unverified`; look at that
  process yourself before ending it. `stop --agent-id` refuses a lane that
  another agent started (`not-owner`).
- **Verification:** fenced `agents/test_standalone_fd_independent_review.py`, `agents/test_standalone_exact_mount.py`, `agents/test_mitm_lane.py`, and `agents/test_hoster_mitm_lane.py`.
- **Owner/scope:** Chromium Test skill.
- **Last verified:** 2026-11-07.

## `request_queue.py`

- **Purpose:** Every task proxy and script sends through this queue (scripts by `pace_requests.py`), so all agents on a program share one rate limit. Also
  holds an area after a 429, reminds an agent that it's off scope, and gives race tests a few seconds without the limit.
- **Inputs:** `limit --program P [--rps N] [--day N] [--per total|host] [--browser N] [--race yes|no]`,
  `race [--lane L] [--seconds N] [--reason TEXT] [--off]`, `status [--program P]`. The limit is the program's
  `rate_limit.conf`. If there's none and `program-policy.md` states a rate, starting a proxy (or a scope pull) saves it
  there. Otherwise it's 15 a second per host. A proxy that doesn't know its program uses the limit of whichever program
  owns the host. `--browser N` is for browser traffic on any proxy, told apart by the headers only browsers send.
- **Outputs:** Text for the agent. Notices come up as `bbh notice:` lines on its next `bbh` command; nothing is
  added to responses, because captures are evidence. A limit file it can't read means 2 a second, and it says so.
- **Order:** what the agent asked for (tool requests, pages it opens) goes before what pages send by themselves. A
  request the browser cancels gives up its place.
- **Mutates:** `limit` with a value writes the program's `rate_limit.conf`. Queue state is in
  `/run/user/<uid>/bbh-queue` (`BBH_QUEUE_DIR` moves it); lane files older than 14 days are removed.
- **Not covered:** the shared 8080 lane, `--proxy none`, a `mitmdump` started by hand, and proxies that were already
  running before the queue was installed.
- **Verification:** `.venv/bin/python -m pytest tests/test_request_queue.py -q`
- **Owner/scope:** Chromium Test skill.
- **Last verified:** 2027-01-01.

## `request_queue_addon.py`

- **Purpose:** The small file mitmdump loads with `-s`. If the queue can't start, the proxy still does, and says so.
- **Inputs:** The mitmproxy option `bbh_queue_lane`, set by `mitm_lane.py` and `browser_provisioner.py`. Not run by hand.
- **Outputs:** Queue errors in the proxy's own log and as a notice to the agent.
- **Mutates:** Only what `request_queue.py` writes.
- **Verification:** `.venv/bin/python -m pytest tests/test_request_queue.py -q`
- **Owner/scope:** Chromium Test skill.
- **Last verified:** 2026-12-31.

## `hoster_mitm_lane.py`

- **Purpose:** Lease and manage one Hoster-backed mitmproxy lane through bounded
  SSH dispatch.
- **Inputs:** Lane/account identity, remote connection, port, and lifecycle
  controls.
- **Outputs:** Sanitized lane lease and status receipts. Exit code 2 means the
  lane was not started, or not stopped, indexed and released. If a start fails
  after launching mitmdump, `acquire-start` stops it before giving the lease
  back; when it cannot, it keeps the lease and says so. `index-stop-release`
  needs the `--agent-id` that started the lane and touches nothing without it.
- **Mutates:** The selected Hoster lane and local lease metadata for explicit
  lifecycle operations.
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest agents/test_hoster_mitm_lane.py -q`
- **Owner/scope:** Chromium Test skill.
- **Last verified:** 2026-09-10.

## `raw_history_search.py`

- **Purpose:** Search retained raw proxy captures for individual occurrences without relying on the collapsed request index.
- **Inputs:** Exact program/lane and byte search term, optional index or explicitly selected capture, and optional raw output.
- **Outputs:** JSON-lines matches and an explicit completeness summary; decoder failures produce a source-error and incomplete summary.
- **Mutates:** Nothing it reads: the index is opened read-only and captures are never written. SQLite itself may create or mark the `-shm` file (and an empty `-wal`) beside the index, as for any reader.
- **Owner/scope:** Chromium Test / local proxy history; retained content and explicit captures only.
- **Last verified:** 2026-11-18 (script-index contract); raw-history reader verification is described below.
- **Invocation:** `bbh skills/chromium-test/scripts/raw_history_search.py --program <program> --lane <lane> --contains <text>`; use `--contains-hex <hex>` for arbitrary bytes and `--db <path>` for a nondefault index. Search terms in command arguments may be visible to other local processes; do not use secret terms in argv.
- **Inputs and output:** the existing index (including WAL), read in place as one snapshot, plus retained capture files named by exact program/lane index metadata. JSON lines report source byte bounds, match occurrence and byte offsets, matching field names, then a summary. If a decoder raises an ordinary exception while reading a record, a `source-error` event identifies its source and starting byte offset with a fixed reason, never parser text or capture data; matches before that record remain valid and the process exits 2 after the incomplete summary. Memory exhaustion, interrupts, and exit signals are not converted to decoder errors; exceptions outside the decoder retain their existing behavior. Source paths and metadata can themselves be sensitive. Only with explicit `--show-raw` are full fields emitted in base64: these can include credentials and bodies; handle output as secrets. Search covers reconstructed request/status lines, URL, headers and raw bodies as separate fields; terms cannot span fields. Start lines use mitmproxy's retained byte components with synthetic separators, and status codes are serialized as decimal; the URL is reconstructed. These are not guaranteed wire-exact, particularly for HTTP/2 and HTTP/3, which do not have HTTP/1 start lines. Search does not reconstruct the entire original wire message. Body search uses stored raw content bytes, not decompressed bodies.
- **Limitations:** the index is source discovery, not a per-occurrence authority: legacy UIDs collapsed duplicates, lane metadata can have been overwritten, and historical files have no original fingerprint. Every result is therefore `incomplete` as to historical provenance and coverage; a zero match never proves absence. Relative indexed paths and sources shared across program/lane owners (including hardlinks and symlinks) are not searched; malformed indexed paths fail discovery. `--capture <path>` searches an explicitly selected file with unknown provenance and never associates it with the selected program or lane. Missing, truncated, malformed, changed, or unretained content is reported incomplete. Each capture is bounded to its size at open; source identity and metadata are checked, but these checks cannot eliminate all concurrent/adversarial changes or establish original provenance. Offsets/timestamps describe the present file, not an attested historical time. Verify the final summary even after receiving matches. A summary with only the two historical uncertainty reasons retains exit 0 for compatibility; other incomplete conditions exit 2.
- **Mutation boundary:** never writes captures, the database or its WAL contents. The index is not copied; one read-only transaction reads which capture each lane and request came from, so indexing can continue during a search. It has to look at every owner, because a capture that another lane or program also names is ambiguous. No allocator, indexer, replay, network, browser, or service is touched. Run with a compatible installed mitmproxy; if the BBH interpreter lacks it, the command uses the interpreter named by the installed `mitmdump` shebang, with user site disabled.
- **Verification:** `/usr/bin/python3 -s agents/test_raw_history_search.py -v` with a private pre-import HOME/TMPDIR. Tests use mitmproxy's real reader/writer and the historical index producer; independent review remains required.

## `proxy_store.py`

- **Purpose:** Build and query a sanitized SQLite index of task MITM lane
  traffic.
- **Inputs:** Captured lane flows, query filters, and configured store path.
  The checkout's single root `requirements.txt` includes the mitmproxy reader;
  run `./setup.sh --install-python-deps` to refresh an existing checkout venv.
  The default is the existing local
  `~/.local/share/ghost/proxy-store/proxy_store.sqlite`. This must be a real
  private directory, not an alias to the artifact mount. The opener rejects
  symlink components, untrusted ancestors, and group/world-writable parent
  directories; it does not move or copy SQLite data. Explicit `--db` remains
  available for another private, non-symlinked store.
- **Outputs:** Sanitized indexed request metadata and query results.
  `lease-acquire` exits 2 whenever it granted no lease. `lease-release` needs
  the `--agent-id` recorded in the lease; otherwise it answers `not-owner`, names
  the holder and exits 2. A lease that isn't there is `not-found`, also exit 2.
- **Capture identity:** Descriptor-based indexing records the opened file's
  device and inode alongside the logical path, per lane and per request. Query
  labels this `recorded-not-checked`; packet export verifies an opened capture
  descriptor and fails with `capture-unavailable` if it is missing or replaced.
  Old rows and pathname-only indexing are `unavailable-legacy`, not attested.
  Indexed raw-history search checks recorded identity before reading; ambiguous
  old/new identities are not searched. Explicit `--capture` is unassociated.
  New captures also record the filesystem's own ID, so they are still found when
  the disk gets another device number at a reboot. Older records hold only the
  device number and are refused then (`source-replaced`, `capture-unavailable`).
  Device/inode checks do not detect in-place writes, inode reuse, or create an
  atomic transaction spanning the filesystem and SQLite. Direct path replay via
  `mitm_lane.py replay-flows --flow-file` is a separate standalone consumer:
  without a matching standalone receipt it does not consult the managed index.
- **Clearing old requests:** `proxy_store.py prune --before YYYY-MM-DD` says how
  many requests were captured before that day, and `--apply` deletes them with
  their packets. There is no undo. The file keeps its size: new captures fill the
  freed space. It reads the whole store, which takes minutes, so run it in the background.
- **Mutates:** The selected SQLite store for ingest/update/prune operations; queries
  are read-only.
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest agents/test_proxy_store.py -q`
- **Owner/scope:** Chromium Test skill.
- **Last verified:** 2026-09-10.
- **Coverage:** Indexed fields and secret classifiers are non-exhaustive; absent
  records do not prove absent traffic.

### Operator preflight for an existing local store

Inspect without changing live state:

```bash
name="$HOME/.local/share/ghost/proxy-store"
stat -c '%F %a %u:%g %n' "$HOME/.local" "$HOME/.local/share" \
  "$HOME/.local/share/ghost" "$name" "$name/proxy_store.sqlite"
test -d "$name" && test ! -L "$name"
```

The host's existing real directory is owned by UID 1000 and currently has mode
`2770`; its DB is already `0600`. The private opener refuses that group-writable
parent **before SQLite opens** and does not silently chmod it. After confirming
that this is the local, owned directory (not a symlink, mount alias, or another
writer's shared access path), the authorized operator can change **only** its
mode to `0700`: `chmod 0700 "$name"; chmod g-s "$name"` (some filesystems
preserve the setgid bit on directory chmod). Verify `stat -c %a "$name"`
prints `700`. Do not change the DB path, copy the DB,
or unlink the alternate-name symlink backup. Check all ancestors remain trusted
and non-writable by other users. The directory-mode change is atomic and does
not require freezing same-UID SQLite writers or checkpointing WAL; however,
confirm no different-UID/group-based producer relies on access before removing
its group permissions. Keep code deployment separate from this live preflight.
Once both are approved, verify existing requests and active reservations from
the same default path. If an independent DB already exists at the rejected
state-path default, reconcile it before activating two allocators; do not merge
or discard rows automatically.

## `mitm_chromium_profile.py`

- **Purpose:** Prepare one Chromium NSS profile to trust the selected mitmproxy
  CA certificate.
- **Inputs:** Profile directory, CA certificate path, and certificate label.
- **Outputs:** JSON certificate-import status.
- **Mutates:** Only the selected Chromium profile's NSS certificate database.
  NSS keeps same-subject CAs under one nickname. Preparing a profile removes
  every certificate under the nickname before importing the task CA. Task
  cleanup removes only this task's CA and re-imports any other CA stored under
  that nickname.
- **Verification:** `agents/test_chromium_test_launcher.py -k ca_removal` (includes a real `certutil` duplicate-nickname case).
- **Owner/scope:** Chromium Test skill.
- **Last verified:** 2026-09-10.

## `egress_timezone.py`

- **Purpose:** Resolve the IANA timezone of this host's live egress so each
  browser launch starts Chrome with a matching `TZ` (bot managers compare the
  browser zone with their geo-IP zone for the exit).
- **Inputs:** None when run directly; the launcher passes its `--timezone` mode
  (`auto`, `system`, or an IANA zone) and browser proxy.
- **Outputs:** JSON `{status, zone, source, city}` or `{status: unavailable, reason}`.
- **Mutates:** Nothing. Sends one HTTPS request to ipinfo.io (then ipapi.co if
  needed) directly, without any ambient proxy.
- **Verification:** `agents/test_browser_fidelity_defaults.py`.
- **Owner/scope:** Chromium Test skill.
- **Last verified:** 2026-12-11.

## `install.sh`

- **Purpose:** Install the `certutil` dependency through a supported system
  package manager when it is absent.
- **Inputs:** Host package-manager availability and explicit operator execution.
- **Outputs:** Installed `certutil` command or an actionable unsupported-manager
  error.
- **Mutates:** System packages and therefore requires explicit operator review;
  it is never an automatic script-maintenance step.
- **Verification:** `bash -n skills/chromium-test/scripts/install.sh`
- **Owner/scope:** Chromium Test skill / explicit dependency setup.
- **Last verified:** 2026-09-10.


For the shared 8080 listener, `ensure-default` observes or starts under user-systemd supervision; uncertain outcomes require inspection without retry or stop. Existing task-proxy commands retain their legacy behavior; no allocator safety migration is implied.
