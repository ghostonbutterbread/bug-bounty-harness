---
name: chromium-test
description: "Use to launch an isolated Chromium test browser with CDP and task proxy for scoped web testing."
---

# Chromium Test

Use when an authorized security-testing task needs a fresh Chromium/Chrome
instance with remote debugging, an isolated profile, and its task-owned MITM
proxy. Ordinary browsing, documentation lookup, and unrelated UI automation
use Hermes's managed browser provider without a security proxy.

**Policy:** load `browser-session-policy` now, before launching; it owns
browser-first mapping, profile leases, and session cleanup.

Use this for scoped live application exploration, not as the default replay
transport. A generic request to look up a URL is ordinary browsing, not an
implicit security engagement. For a scoped security flow, request the browser
through the provisioner; it starts the task MITM and imports its exact CA
before launching Chrome, so the agent can inspect its own traffic.

Also use this when a deep-map, URL-list, or raw replay run hits
Cloudflare/managed challenge pages, browser-only tokens, TLS/header fingerprint
issues, or other bot-defense behavior before app content is visible. A plain
403/401 is not enough by itself; classify normal app/server forbidden responses
with `/403`, `/error-triage`, auth, access-control, or header reasoning first.
For real challenge/fingerprint/browser-only cases, escalate into a proxied
browser context instead of treating raw HTTP as app-layer coverage.

The launcher prefers Playwright's bundled Chromium when Playwright is installed, then falls back to system Chromium/Chrome.
Stock Chromium is the default engine; `--browser-engine cloak` selects the
fingerprint-patched CloakBrowser instead (see [CloakBrowser engine](#cloakbrowser-engine)).

## Required browser admission

Codex, Claude, and other Ghost Home task agents must request every real
security-testing browser through `browser_provisioner.py`. It gives each run capacity admission, a
recorded owner, and a terminal lifecycle; named color/account profiles
additionally receive their exact lease. The alias must resolve exactly from the
program inventory—never derive an alias by adding a suffix such as `green2`.

`chromium_test.py` is exclusively the provisioner's implementation launcher.
Every real direct invocation fails before allocating a port, profile, or
Chromium process. `--dry-run` remains available for implementation planning and
focused launcher tests. Hermes ordinary browsing uses its own managed browser
provider rather than Chromium Test.

IDOR is replay-first after a browser-derived session/request has been captured:
stop and release the browser/profile at that point unless further browser work
is necessary, then build and run bounded direct replays through the task MITM
lane. A stored session supports replay; it is not a reason to leave a browser
or its profile lease running.

## Hoster GPU-Backed Headed Escalation

When a genuine bot challenge or browser-fingerprint block prevents normal scoped
coverage, Hoster is the preferred escalation target: it has a GTX 1070 Ti
exposed through Mesa/Nouveau and can run a real, **headed** Chromium process.
Use this to reduce automation/fingerprint mismatch; it is not a guarantee of
passing a challenge and must not be used to evade program rules or access
controls.

Do not revisit a CAPTCHA before following `captcha-policy` for the authorized
attempt and bounded recovery. A 429 cooldown remains a stop, and repeated
CAPTCHAs put automated traffic under `adaptive-rate-control`'s
`operator_review`; do not resume blocked automation on another device or
egress, or treat handoff as an authorized reset.

CAPTCHA alone is not evidence of an IP-related block. If independent evidence
makes an IP-related block plausible, load `mullvad` to record the incident and
inspect the actual path separately from CAPTCHA handling. A host snapshot does
not establish proxy egress; the task-proxy incident prototype is offline-only
and is not a live coordinator. Do not rotate to beat a CAPTCHA. Preserve the
eligible browser for handoff; 429 cooldowns, account and program limits remain
in force.

1. Keep the default headed mode: do **not** pass `--headless`. Connect to the
   returned CDP endpoint with Patchright (`patchright.sync_api`: Playwright's
   API without its detectable attach leaks; see [how the client
   attaches](references/bot-signals.md#how-the-client-attaches)) or a permitted
   manual display workflow. Completion: the launch plan has no `--headless` flag.
2. **Route to Hoster deliberately.** If the agent is already on Hoster, launch
   locally only from a Hoster user-systemd service. If it is on another machine,
   use the canonical `hoster-ssh` dispatch helper—not a raw remote launcher or
   interactive SSH shell. Completion: the launcher reports `runtime: hoster`,
   a Hoster-local profile/CDP endpoint, and a ControlGroup outside
   `ssh.service`.
3. Request via the canonical provisioner *on Hoster*, with a unique run ID and
   Hoster-local proxy (`http://localhost:<leased-port>`). Use an ephemeral
   profile only where the engagement does not need a named account profile. Do
   not launch raw Chrome, reuse an existing Chrome process/profile, or invoke
   `chromium_test.py` directly from an SSH cgroup: bypassing engagement
   admission and ownership is unsafe.
4. Before treating the run as GPU-backed, verify its recorded browser PID owns
   `/dev/dri/renderD128` and that `eglinfo -B` reports `NV134`, rather than
   `llvmpipe`. `nvidia-smi` is not the verification path here: this host uses
   the Nouveau driver and may not provide it.

5. For a CAPTCHA, load `captcha-policy` for CAPTCHA recovery decisions before
   any revisit. For other blocks, revisit the blocked URL once only when rules
   and applicable stops permit, and capture only sanitized observations
   (challenge/app content visible, request shape, screenshots). If it remains
   blocked, record that outcome and do not retry indiscriminately; the next
   steps are the in-page GPU/WebGL checks below, then the
   [CloakBrowser engine](#cloakbrowser-engine).
6. If the policy selects an existing-session handoff, preserve the eligible
   browser for handoff with its session and egress unchanged. At terminal task
   completion follow the normal Hoster lifecycle contract: stop the recorded
   browser root, confirm CDP is closed, remove the disposable run profile, and
   release its MITM lane.

### GPU/WebGL in-page verification and re-provisioning on bot blocks

Process-level GPU checks are **not sufficient**: a run can hold
`/dev/dri/renderD128` with `eglinfo -B` reporting `NV134` while the page itself
still has **zero WebGL** (`canvas.getContext('webgl')`/`'webgl2'` both `null`,
`chrome://gpu` empty). Bot-scoring SDKs treat "no WebGL whatsoever" as a
headless/automation signal, because almost no real desktop browser presents it.
Observed consequence: a bot-score style rejection — token issued through a
fully clean flow (`/init`, `/init/execute`, captcha `getcaptcha`, batch all
2xx) and then silently rejected with `403 Captcha token validation failed`, no
challenge displayed — purely because the provisioned browser had no WebGL.
The same flow passed in Ryushe's ordinary browser, and went **403 → 201** in
the provisioned browser once WebGL was exposed as the only changed variable.

CAPTCHA handling is governed by `captcha-policy`, not this GPU workflow. Do not
make WebGL verification a prerequisite for the policy's normal attempt or
same-browser handoff, and do not use this workflow to replace that browser.
For a non-CAPTCHA bot blocker, managed challenge, or that silent bot-score
rejection pattern, when program rules and rate limits allow continued work:

1. **Suspect missing GPU/WebGL first.** Verify **in-page**, not at process
   level, via CDP:
   ```js
   const c = document.createElement('canvas');
   const gl = c.getContext('webgl2') || c.getContext('webgl');
   const d = gl && gl.getExtension('WEBGL_debug_renderer_info');
   ({webgl: !!gl, renderer: d && gl.getParameter(d.UNMASKED_RENDERER_WEBGL)})
   ```
   If `webgl` is `false`, the environment — not the request shape or payload —
   is the likely cause.
2. **Use the provisioner's normal headed request first.** On a host with a
   probed discrete Mesa NVK Vulkan device, the launcher chooses ANGLE/Vulkan
   and selects that device only for the spawned browser; no user-manager or
   session `CHROMIUM_TEST_CHROME` setting is needed. The provisioner masks an
   inherited wrapper setting for ordinary auto requests (even if the user
   manager retains it), while explicit `--graphics-backend external` keeps the
   selected wrapper. Without that device (or if
   the bounded probe fails), it retains the normal ANGLE/GL flags; verify the
   actual renderer in-page. An explicit `--chrome-binary` retains control of
   its own flags. A custom GL/Vulkan wrapper selected through the environment
   must use `--graphics-backend external` on the provisioner request; this
   task-scoped opt-out preserves its backend without guessing from the wrapper
   filename. An auto-mode provisioner request masks the inherited wrapper;
   a direct implementation-only launcher call with an environment wrapper but
   without `external` receives the default ANGLE/GL flags. Do not set a shared
   user-manager environment variable merely to enable ordinary WebGL. If
   in-page WebGL is absent, inspect the recorded Chrome command and display and
   treat the environment as blocked rather than mutating identity requests to
   compensate. For a CAPTCHA, preserve the eligible browser while following
   `captcha-policy`, including any later same-session handoff; otherwise release
   the exact browser through its lifecycle when it is no longer needed.
   A control write in a WebGL-less browser is confounded and says nothing about
   payload validity.
3. **Verify in-page before retrying a blocked flow.** Require `webgl: true` and a
   present renderer string before retrying the blocked flow (a truthful
   `llvmpipe` software renderer is acceptable; it is what KasmVNC GLX
   provides). If it still rejects, stop this GPU escalation and record it; see
   `references/bot-signals.md`. For CAPTCHA recovery follow
   `captcha-policy`. For other bot blocks, the next step is a CloakBrowser
   browser ([CloakBrowser engine](#cloakbrowser-engine)) or, for an
   interactive flow, the eligible KasmVNC handoff to Ryushe.
4. **Repair stock Chromium; don't patch it.** This workflow exposes the
   GPU/WebGL capability the machine actually has and reports a truthful
   renderer string. Do not bolt stealth plugins, init scripts or faked renderer
   strings onto stock Chromium: each fixes one signal and leaves the rest
   contradicting it. When the browser's own signals are the block, use the
   CloakBrowser engine, which patches them coherently in the binary. No
   CAPTCHA-solving services. This is not permission for direct IP rotation;
   CAPTCHA recovery decisions belong to `captcha-policy`.

### CloakBrowser engine

CloakBrowser is a Chromium build with source-level fingerprint patches
(`navigator.webdriver`, GPU, canvas, platform). The provisioner runs it as a
second engine with the same admission, lease, task MITM, CA import, CDP
control and cleanup as stock Chromium:

```bash
bbh skills/chromium-test/scripts/browser_provisioner.py request <program> <account> \
  --agent-id <agent> --run-id <run> --purpose <purpose> --browser-engine cloak
```

- **Stock first.** Request the default engine. Switch to `cloak` when a bot
  challenge or fingerprint block still stops scoped coverage in a headed stock
  browser with real WebGL (`navigator.webdriver: true`, a Turnstile retry
  loop, an Akamai `_abck` flip, a silent bot-score rejection), or when Ryushe
  asks for it. `captcha-policy` still owns challenge recovery. Program rules,
  pace, `adaptive-rate-control` back-off and the no-solver rule are unchanged.
- **One seat per node.** The current CloakBrowser plan runs one session at a
  time. A second cloak request returns `queued`/`cloak-seat-busy` with the
  holder's browser, agent and run IDs. Keep working in stock Chromium or wait
  with `--wait-seconds N`. Release a cloak browser as soon as the blocked flow
  is done; never park it.
- **One engine per profile.** A running browser never satisfies a request for
  the other engine (`browser-engine-mismatch`). Each profile keeps one
  CloakBrowser identity in `<profile>/.cloakbrowser-seed`. Before reopening a
  named account profile in the other engine, drop its `cf_clearance`/`__cf_bm`
  and vendor equivalents, which are bound to the old UA and fingerprint. Prefer
  `--task-owned` or a dedicated `--instance-key` for cloak work: the CloakBrowser
  build is usually a newer Chromium than stock, and stock Chromium can fail to
  open profile databases a newer build has written. A stock receipt on such a
  profile carries `profile_warning: profile-has-cloak-identity`.
- **Verify in-page** as for stock Chromium: `webgl: true`, a renderer string,
  and `navigator.webdriver` false.
- **Prerequisites.** The binary at `~/.cloakbrowser/chromium-*/chrome`
  (`CLOAKBROWSER_CACHE_DIR` or `CLOAKBROWSER_BINARY_PATH`, forwarded to the
  browser unit, select another install; a missing one fails early as
  `cloak-not-installed`). The license in `<cache>/license.key`: a shell's
  `CLOAKBROWSER_LICENSE_KEY` does not reach the provisioned unit, and the key
  is passed only in the browser's environment, never in a receipt. On a host
  that restricts unprivileged user namespaces, the AppArmor profile
  [`apparmor/bbh-cloakbrowser`](apparmor/bbh-cloakbrowser), installed by root,
  so Chromium's sandbox works; the launcher never adds `--no-sandbox`.
- **Startup refusals.** A cloak start waits about 5 seconds for a license
  refusal before it publishes. A refused start reports `cloak_reason`:
  `cloak-session-limit` (exit 76, a seat is in use elsewhere; a crashed session
  frees it within about 4 minutes), `cloak-license-invalid` (77),
  `cloak-license-unverified` (78) or `cloak-local-config` (79). Any other cloak
  start failure reports `cloak_next`.

### Remote CDP Navigation from Ghost

The remote browser and the agent navigation client are separate processes:

1. Start the headed Chromium process on Hoster under its recorded task owner
   (the launcher/supervisor). It survives a one-shot SSH launch command; the
   SSH process that starts it does **not** need to remain open.
2. Chromium deliberately binds CDP to `127.0.0.1:<remote-cdp-port>` on Hoster.
   From Ghost, create one tracked SSH local-forward for the active navigation
   period, mapping `127.0.0.1:<local-cdp-port>` to that remote endpoint:
   ```bash
   ssh -i ~/.ssh/hoster -N -T \
     -o BatchMode=yes -o ConnectTimeout=10 -o ControlMaster=no \
     -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
     -L 127.0.0.1:<local-cdp-port>:127.0.0.1:<remote-cdp-port> \
     ryushe@hoster
   ```
   Start this as a tracked background process, record its local PID, and keep
   it only while Ghost needs to drive the browser. Never bind CDP to `0.0.0.0`.
3. Connect the Ghost-side CDP-aware browser client (or a local Playwright
   client) to `http://127.0.0.1:<local-cdp-port>`. For Hermes native CDP tools,
   establish the forward before the new session or use `/browser connect` to
   attach it. Completion: `http://127.0.0.1:<local-cdp-port>/json/version`
   is reachable from Ghost, using the recorded generation path in the forwarded URL for fenced browsers.
4. If the forward drops, the Hoster browser may still run but Ghost can no
   longer navigate it; create a replacement forward to the same recorded CDP
   port, rather than launching a second browser. On completion, close the
   tunnel by its recorded local PID, then perform normal Hoster browser/lane
   cleanup.

Example preflight (read-only; never inspect or terminate unrelated browsers):

```bash
ssh -i ~/.ssh/hoster -o BatchMode=yes -o ConnectTimeout=10 \
  -o ControlMaster=no -T ryushe@hoster \
  'eglinfo -B | grep -E "renderer|NV134"; fuser -v /dev/dri/renderD128'
```

## Task-owned browsers and lifecycle recovery

For ordinary website browsing and authentication outside a security engagement,
use Hermes's managed browser provider with no security proxy. If an authorized
BBH task specifically requires a provisioner-owned general-purpose browser,
request `--task-owned` without program/account selectors and explicitly pass
`--proxy none` for non-security use. This isolates the profile by agent/run; it
does not select inventory credentials or combine authorization scopes. A
security-testing `--task-owned` request keeps the default task MITM. See
[provisioner commands and lifecycle](scripts/README.md#browser_provisionerpy).

Fresh provisioner requests default to agent-driven control, including headed
security browsers. Meaningful managed browser activity protects the control claim;
health checks, automatic heartbeats and a living agent PID do not reset idle age.
Agents still request the explicit account/color (for example Blue); only the
browser instance slot is automatic. Reuse the matching agent/run's browser or
allocate a distinct instance when policy permits and node admission has room.
Do not take another agent's idle browser merely to reuse it. Idle takeover is
eligible after five minutes (300 seconds by default), only under the resolved
program/account/domain single-browser policy, legacy exclusive-profile contract,
or insufficient node headroom. The old owner's configured threshold cannot be
shortened by the requester. Active, in-flight, held or unobservable browsers
remain protected; unavailable capacity/ownership queues rather than changing
account. Explicit slots and legacy profiles are not silently migrated.
The separate two-hour request-triggered cleanup still retains profile state.

Optional `--owner-pid <local-task-supervisor-pid>` is an explicit terminal task
signal covering the task lifetime on the browser node (not this command, a
remote process or a shared daemon). Without it, a new browser binds to its
nearest local agent ancestor and stops via the verified path when that agent
exits; set an `awaiting-input` hold (max 3600 s) **before** exiting or handing
off. Legacy ownerless records stay conservative; missing telemetry is not idleness.

A reclaimable healthy matching headless profile may transfer without restarting
Chromium after its configured inactivity window. The provisioner fences old
controller sockets and URLs before transferring the lease. In-flight operations
and bounded intervention holds protect against takeover and cleanup. Live
transfer requires explicitly browser-owned fixed proxy routing; task-owned
proxy routes, all headed/native displays (including non-Kasm sessions), and
legacy unfenced browsers require verified restart instead.
Do not relabel a task proxy as browser-owned to obtain live reuse. Preserve the
full generation-path control URL (`control-url`, from the private launch record); a bare port is
not a usable replacement. Fencing is an operational boundary, not isolation
against hostile same-UID processes.

Use provisioner `touch --work-state awaiting-input --awaiting-seconds N` for a
bounded manual wait (default 1800 seconds, maximum 3600). Repeated waiting
touches do not extend the absolute deadline. A manually driven browser whose
owner is still live keeps it for one further hold ceiling (3600 s) past that
deadline, so the owner can still resume with `touch --work-state active`; after
that window the hold is expired and the browser is reclaimable like any other
expired owner. Staying parked does not hold a profile slot indefinitely. Explicit release still supports
early task completion; persistent profile state survives browser cleanup.

## Invocation

Run Chromium Test Python tools through the **selected lane's `bbh` command**,
not system Python or a bare script invocation. `bbh` selects its own checkout and that checkout's `.venv`;
system Python can miss the provisioner's dependencies even when the script is
present. Check `bbh --root` and
`bbh --print-command skills/chromium-test/scripts/browser_provisioner.py`
before provisioning if the active lane is uncertain. If the intended checkout's
`.venv` is missing, use its `./setup.sh --install-python-deps` rather than
falling back to system Python. Do not substitute a stable-lane `bbh` for beta.

### Profile filesystem preflight on the browser node

Let the provisioner select the profile location: a fresh profile falls back to
the private local browser-runtime root when `/mnt/bounty` is unavailable or
network-backed. Do not stop just because the artifact root is SMB. Existing
identities retain their recorded paths and unsafe ones are refused, not moved.
Request `--url about:blank` first. Before target traffic, check the **selected
profile path** from the private owner record on the browser node:

```bash
profile_probe="${CHROMIUM_PROFILE_PROBE:?Set CHROMIUM_PROFILE_PROBE to the selected profile path}"
shared_base="${HARNESS_SHARED_BASE-"$HOME/Shared/web_bounty"}"
case "$shared_base" in
  '~') shared_base="$HOME" ;;
  '~/'*) shared_base="$HOME/${shared_base#\~/}" ;;
esac
lexical_profile="$(realpath -ms -- "$profile_probe")" || exit 1
resolved_profile="$(realpath -m -- "$profile_probe")" || exit 1
for shared_root in "$HOME/Shared" "$shared_base"; do
  lexical_shared="$(realpath -ms -- "$shared_root")" || exit 1
  resolved_shared="$(realpath -m -- "$shared_root")" || exit 1
  for pair in lexical resolved; do
    if [ "$pair" = lexical ]; then
      candidate="$lexical_profile"; root="$lexical_shared"
    else
      candidate="$resolved_profile"; root="$resolved_shared"
    fi
    case "$candidate" in
      "$root"|"${root%/}"/*)
        printf 'FAIL: profile path is under Shared: %s\n' "$profile_probe" >&2
        exit 1
        ;;
    esac
  done
done
while [ ! -e "$profile_probe" ]; do
  if [ -L "$profile_probe" ]; then
    printf 'FAIL: unresolved profile symlink: %s\n' "$profile_probe" >&2
    exit 1
  fi
  parent="$(dirname -- "$profile_probe")"
  if [ "$parent" = "$profile_probe" ]; then
    printf 'FAIL: no existing ancestor for %s\n' "$profile_probe" >&2
    exit 1
  fi
  profile_probe="$parent"
done
resolved_probe="$(realpath -e -- "$profile_probe")" || {
  printf 'FAIL: cannot resolve profile path: %s\n' "$profile_probe" >&2
  exit 1
}
case "$resolved_probe" in
  /mnt/bounty|/mnt/bounty/*)
    mountpoint -q /mnt/bounty || {
      printf 'FAIL: /mnt/bounty is not mounted; do not use this profile\n' >&2
      exit 1
    }
    ;;
esac
profile_fstype="$(findmnt -T "$resolved_probe" -o FSTYPE -n)" || {
  printf 'FAIL: cannot identify profile filesystem: %s\n' "$resolved_probe" >&2
  exit 1
}
case "$profile_fstype" in
  ext2|ext3|ext4|xfs|btrfs|f2fs|zfs)
    printf 'PASS: local profile filesystem (%s) at %s\n' "$profile_fstype" "$resolved_probe"
    ;;
  *)
    printf 'FAIL: profile filesystem %s at %s is network or unverified; do not launch or use this profile\n' \
      "${profile_fstype:-unknown}" "$resolved_probe" >&2
    exit 1
    ;;
esac
```

Run this on the **browser node** (Hoster for a Hoster browser, not the Hermes
control node). Paths lexically under or resolving into `$HOME/Shared` or the
configured `HARNESS_SHARED_BASE` are refused even on a local filesystem. A
nonzero exit, including CIFS/SMB, unknown filesystem, failed
resolution, or failed mount lookup, is a stop: do not use that profile for
target traffic. The allowlist is deliberately conservative; inspect an unrecognized
local filesystem before adding support rather than treating it as local.

For an existing named profile, inspect its exact leased profile directory with
`CHROMIUM_PROFILE_PROBE="$profile_dir"` before the request if its recorded path
is known; a root PASS cannot override an exact-path FAIL. Do not infer the
profile path from a color alone: use the provisioner/lease's recorded path.
The initial check uses the nearest existing ancestor when a new profile root
does not exist yet; a PASS there is provisional, not proof that a deeper path
has no symlink or separate mount. After the provisioner creates a profile,
rerun the entire snippet with `CHROMIUM_PROFILE_PROBE="$profile_dir"` (the actual
profile path from its private owner record) on the browser node before target
traffic; require a PASS on that actual path. The provisioner opens `--url` during
startup, before its owner record can be inspected. When the final profile path
needs this post-creation check, request `--url about:blank` (including for a
named profile), complete the filesystem and normal MITM/CA readiness checks,
and only then use the owner-recorded control path before navigating to any
target URL. Do not put a target URL in the initial request and call a later
filesystem check a preflight. On a final-path FAIL, release the exact browser
without target navigation, finish its task proxy through the normal lifecycle,
and choose the local-profile host instead. Do not delete a named profile or
bypass its lease.

On the Hermes control machine, `/mnt/bounty` can be a CIFS/SMB mount of
Hoster's storage even though the same path is local ext4 on Hoster. A Chrome
profile is hot database/cache/lock state, not a large evidence artifact. A
provisioner request with its profile on that network mount can fail before CDP
readiness; do not diagnose this as a GPU problem just because Hoster has a
discrete GPU. The headed `auto` graphics path already probes for NVK and falls
back to ANGLE/GL when absent. A headless launch does not use those headed
flags. Keep reports and captured evidence on the configured bounty artifact
store.

If this node's resolved live-profile location is CIFS/SMB or another network
filesystem, prefer a browser node where that path is host-local. For a **fresh
task-owned disposable** browser on this node, the existing artifact-root
resolver can be overridden for the single provisioner request, for example:

```bash
HARNESS_BOUNTY_ARTIFACT_ROOT="$HOME/.local/bounty/browser-runtime" \
  bbh skills/chromium-test/scripts/browser_provisioner.py request \
  --task-owned --agent-id <agent-id> --run-id <run-id> \
  --purpose '<task>' --url about:blank
```

First verify that the override resolves to a local filesystem. Pass it
**per-request**, not as a global shell or user-manager setting: it changes the
harness artifact root for that process, not only Chrome's profile. Require the
usual provisioner lease, task MITM/CA receipt for security testing, live CDP
readiness, and exact-owner release; remove only that stopped disposable profile.
Do not use this example's `about:blank` as proof of target authentication.

For a **named persistent** account/profile, inspect its current physical path
and lease history before changing locations. Do not copy or relabel an active
profile, bypass an existing lease, or silently create a second same-account
session under a new root. Prefer the exact named account on Hoster when its
profile is local there; use the normal `hoster-ssh` provisioner path and verify
browser-native authentication. A stopped-profile migration needs a separately
verified no-restart fence and identity/CA checks; a per-request override is not
a migration.

### From Ghost or another machine

For every request example below that shows `--url <url>` or a target URL,
substitute `--url about:blank` while the final profile path is unverified;
inspect the resolved profile and CA receipt before navigating to the target.
Do this on the actual browser node, not by checking the control host's mount.

Use `hoster-ssh` to place the provisioner request in a named Hoster
user-systemd service. The provisioner starts the browser under its own recorded
user-systemd unit; a `queued` result is normal admission control, not a reason
to bypass it with a direct launcher invocation.

Use the portable `hoster-ssh` skill interface to create the named remote
user-systemd unit. Do not substitute a machine-local helper path or directly
invoke an unrecorded remote launcher. The unit must run:

```bash
bbh skills/chromium-test/scripts/browser_provisioner.py request <program> <account> \
  --agent-id <agent-id> --run-id <run-id> --purpose '<task>' --url '<url>'
```

Read the provisioner result from the recorded request unit. It returns safe
lease/browser metadata only; use the owner-recorded local control path rather
than printing or sharing CDP endpoints:

```bash
ssh -i ~/.ssh/hoster -o BatchMode=yes -o ConnectTimeout=10 -o ControlMaster=no -T \
  ryushe@hoster "export XDG_RUNTIME_DIR=/run/user/\$(id -u); export DBUS_SESSION_BUS_ADDRESS=unix:path=\$XDG_RUNTIME_DIR/bus; journalctl --user -u '$unit' --no-pager -n 40"
```

After dispatch, verify the unit ControlGroup is outside `ssh.service` before
opening a temporary CDP forward. Reuse a healthy matching run when its recorded
run ID, CDP endpoint, profile, and unit all match; do not launch a duplicate
browser merely because a prior task's process is old.

### Local Hoster invocation

```text
bbh skills/chromium-test/scripts/browser_provisioner.py request \
  <program> <account> --agent-id <agent-id> --run-id <run-id> \
  --purpose "<task>" --url <url>
```

### KasmVNC manual-display handoff

**Manual-authentication selection rule:** for a user-operated login, password
entry, MFA, OAuth popup, wallet connection, CAPTCHA, or other interactive
browser flow, launch or reuse an isolated browser with `--display-backend auto`
**before** creating any handoff. `auto` attempts the required KasmVNC graphical
handoff first and produces a receipt if it must fall back; use strict
`--display-backend kasmvnc` only when a KasmVNC-only failure is intended. A
screenshot/CDP handoff is not an acceptable default
because it is materially worse for focus, popups, password managers, and other
interactive UI. Do not first launch Xvfb/headless and then retrofit a screenshot
handoff just because the browser is already running.

A screenshot/CDP handoff is otherwise limited to a non-login visual inspection.
For an interactive authentication flow, it is allowed only when **KasmVNC is
unavailable or its required CDP readiness check fails**. Retain the launch
receipt's `display_fallback` failure reason and verify the same task MITM gate:
`proxy_cert_mode: import` and `proxy_cert_status.status: trusted`. Do not use a
stale non-graphical browser, a convenience preference, or prior approval as a
substitute for that recorded KasmVNC failure. This creates a dedicated KasmVNC
display and a loopback-only HTTP viewer while CDP remains on `127.0.0.1`:

```bash
bbh skills/chromium-test/scripts/browser_provisioner.py request \
  <program> <account> --agent-id <agent-id> --run-id <run-id> \
  --purpose "manual handoff" --url https://target.example/ \
  --display-backend kasmvnc --kasmvnc-display 20 --kasmvnc-web-port 8463
```

The JSON record includes `kasmvnc.web_url` (`http://127.0.0.1:<port>/`) and a
scoped `kasmvnc.stop_command`. Use only a task-specific **Tailscale Serve**
route to terminate HTTPS in front of that local HTTP endpoint; never use
Funnel or a public/LAN listener. On same-task resume, retain the display and
browser; stop the recorded KasmVNC display alongside browser and profile cleanup
at terminal task end.

## MITM Proxy Certificate Handling

The provisioner defaults to `--proxy mitm`: it reserves a task/run-specific
loopback listener in 8081–8095 (8091–8095 are reserved task-proxy overflow;
Proxy Store `lease-acquire` excludes them even for custom standalone port
requests), waits for its private CA, and passes both to
the launcher before Chromium spawns. The launcher imports that CA into the
isolated profile; readiness requires a trusted import receipt. Browser release
does **not** stop the task proxy: direct replay may continue through the
returned `task_proxy.proxy_server` using `task_proxy.ca_cert` as the origin CA
(`curl --cacert`, not `--proxy-cacert`). Save the original provisioning
receipt's `task_proxy.lane` for this generation; use it for finish and recovery:

```bash
bbh skills/chromium-test/scripts/browser_provisioner.py task-proxy-status --agent-id <agent-id> --run-id <run-id>
bbh skills/chromium-test/scripts/browser_provisioner.py task-proxy-finish --agent-id <agent-id> --run-id <run-id> --expected-lane <original-task-proxy-lane>
bbh skills/chromium-test/scripts/browser_provisioner.py task-proxy-recover --agent-id <agent-id> --run-id <run-id> --expected-lane <original-task-proxy-lane>
```

The expected lane fences stale retries against newer generations, including
receipts. The legacy syntax without it remains accepted but is **not** fenced.
Status shows the current lane, not proof that it belongs to an earlier caller;
if startup was interrupted before a lane receipt, independently establish the
current generation's ownership before recovery rather than adopting it blindly.
Finish rejects an active/starting browser, verifies listener stop, removes only
matching task CA trust from stopped persistent profiles, then indexes the
private flow. Stop/index/CA errors retain the reservation for recovery (`capture-disk-full`: free space, then `task-proxy-recover`). If
startup was interrupted or cleanup failed, `task-proxy-recover` retries after
the browser stops. A live listener additionally needs its recorded unit
generation, 7200 seconds of quiet flow and no connected replay clients; an
unverified live listener is never stopped. Finish is retryable after stop, CA cleanup,
or indexing failure and returns `already_finished` for a completed run.
`reap-idle` closes an orphan listener after 7200 s quiet flow, terminal owner
(or a dead unit 24h after start), no active browser and no replay client; see
`scripts/README.md` for the shipped-but-uninstalled timer, `audit` view and expired-lease takeover.
Reuse probes the live external endpoint and compares imported CA fingerprints,
not merely the recorded CA path. If a
later task replaced the NSS nickname with its different CA, finishing the older
task skips that nickname without deleting later trust. Use
`--proxy external --proxy-server <listener> --mitm-ca-cert <its CA>` for managed
external routing (`listener_ca`); `--proxy none` for direct traffic (Chromium
receives `--no-proxy-server`). Neither mode consumes a task listener. A running
browser cannot be hot-rerouted. No shared Caido/default proxy fallback is
permitted for a failed task listener. Verify browser-origin HTTPS flow capture
(`flows.mitm` is buffered: parse it after a short delay or after stop; a zero-size file right after traffic does not prove no capture) and the root/renderer cgroup before declaring a host runtime active.

The launcher should trust the proxy CA inside each isolated Chromium profile.
Do not use blanket certificate-ignore mode as the normal path.

Default behavior:

- `--proxy-cert-mode import` is the default: require the mitmproxy CA import and fail before launch if it cannot be prepared.
- `--proxy-cert-mode auto`: explicit disposable debugging mode only; it may fall back to `--ignore-certificate-errors` when `certutil` or the CA file is missing.
- `--proxy-cert-mode ignore`: explicit disposable debugging mode.
- `--proxy-cert-mode none`: attach the proxy without CA setup or ignore flags.

Standalone CA preparation is implementation/recovery only. Use the exact
lease-recorded profile path on the browser node; never create profiles in
Shared or guess a named account's profile directory. Normal tasks use the
provisioner, which imports its task CA before launch.

Legacy standalone Hoster proxy tooling (implementation/recovery only, not the
agent's security-browser route):

- `http://hoster:8080` may exist as a legacy shared listener, but agents must
  not use it for active security browser or direct replay traffic. Its explicit
  legacy maintenance command is:
  ```bash
  bbh skills/chromium-test/scripts/hoster_mitm_lane.py --json ensure-default
  ```
- `http://hoster:8081` through `http://hoster:8090` are leased per-agent MITM
  lanes. Acquire a lease before starting a task-specific proxy and release it
  after indexing the lane into the central proxy store.
- On Ryushe's PC (`abommie`/`ryushespc`), prefer the local MITM proxy lane
  unless the task explicitly asks for Hoster routing.

Lease-backed mitmproxy lane smoke:

```bash
bbh skills/chromium-test/scripts/hoster_mitm_lane.py --json acquire-start \
  --agent-id <agent-id> \
  --run-id <run-id> \
  --program <program> \
  --task "<task>" \
  --account-label <account-label>
```

The internal Chromium launcher is **not** an agent entry point: its real-launch
guard rejects direct calls. Task agents request, inspect, and release browsers
through `browser_provisioner.py` as shown above; direct launcher dry-runs belong
only in implementation tests.

## Required Preflight

The node-local profile filesystem check in **Invocation** is mandatory on the
chosen path before target traffic. Request `about:blank` first when the chosen
path is not yet known; do not use a different path to bypass a named lease.

1. Read program scope/rules and the interpreted rate limit before live interaction.
2. Read `prompts/chromium-test-playbook.md` — resolve with `bbh --print-command`.
3. Check existing program context under `$HARNESS_SHARED_BASE/{normalized-program}/`.
4. Resolve browser/account state from explicit task context or a locked-down auth seed file. Do not query external profile services during browser launch.
   - If `--auth-seed-file` is not provided, `--account <alias-or-color>` or
     `--account-label <alias-or-color>` may resolve
     `$HARNESS_SHARED_BASE/{normalized-program}/credentials/account_inventory.json`.
     `normalized-program` lowercases the selected program and converts
     separators to `-`; it is not a browser-lane or general inventory path.
   - Account inventory entries are non-secret pointers only. They may include
     `credential_ref` or `auth_seed_ref` values such as
     `auth-seed:/absolute/path/to/seed.json`, but never cookie/token/header
     values.
   - When a selected account needs authentication and has no usable stored auth
     seed, automatically refresh only that exact account when its program record
     permits `auth_refresh_source=ryushe-proxy`. Existing auth seeds are never
     reset or replaced merely because the launcher starts.
   - If the proxy is unavailable or has no matching usable evidence, lease and
     provision the exact account's browser profile for its existing session or
     browser-native login. If that cannot establish a usable session, retain the
     exact lease as `awaiting-input`, publish only its loopback UI through
     task-scoped Tailscale Serve with the SSH-loopback fallback, and pause for
     Ryushe. The handoff message must identify the resolved session account,
     state the attempted safe login/auth-check failure, include the actual
     Tailnet URL and scoped SSH fallback, and list freshly queried safe account
     availability (use `status {program} --idor` for IDOR/BOLA). Never print or
     persist raw values outside the locked-down seed file.
5. If Ryushe names an account/profile, for example "use blue to go look at X", use that scoped account context. If the needed account/profile is unclear, ask before borrowing or creating auth state.
6. If the task needs live intercept/modify/forward behavior, read
   `intercepted-proxy` before launching. The default provisioner listener is
   capture-only; require a verified temporary interception mechanism or use
   bounded replay/stop. Do not assume Caido Tamper is available on task MITM.
7. Confirm the MITM proxy setup:
   - For an authorized security-browser request, the provisioner defaults to
     `--proxy mitm`; use the returned task-owned proxy URL and CA on that
     browser node. Do not pass a legacy route-table/shared-8080 proxy.
   - Require `proxy_cert_mode: import` and `proxy_cert_status.status: trusted`
     before traffic. Explicit certificate-ignore mode is disposable debugging
     only, never an automatic fallback.
   - Ordinary browsing uses Hermes's managed browser without MITM. An explicit
     provisioner `--proxy none` forces direct Chrome routing but is not the
     default for security testing.
8. For curl-failure escalation, inject only approved agent-owned or auth-seed
   auth/session material into the browser context. Use it in memory only; never
   print, store, or summarize raw cookies, bearer tokens, CSRF tokens, or
   private headers.

## Canonical Files

- Playbook: `prompts/chromium-test-playbook.md`
- Launcher: `skills/chromium-test/scripts/chromium_test.py`
- Persistent profile lease/status: `skills/chromium-test/scripts/browser_profile_lease.py`
- Script walkthrough: `skills/chromium-test/scripts/README.md`
- Profiles: the provisioner's lease-recorded profile path on the browser node
- MITM profile helper: `skills/chromium-test/scripts/mitm_chromium_profile.py`
- MITM lane helper: `skills/chromium-test/scripts/mitm_lane.py`
- Hoster lane helper: `skills/chromium-test/scripts/hoster_mitm_lane.py`
- Sanitized proxy store: `skills/chromium-test/scripts/proxy_store.py`
- Dependency installer: `skills/chromium-test/scripts/install.sh`
- Historical manager-row repair (offline plan, terminal-history apply gated):
  `skills/chromium-test/scripts/browser_manager_row_repair.py`; see
  [`scripts/README.md`](scripts/README.md#historical-manager-row-repair-offline-first).
- Notes/evidence: `/bounty-notes` and `/map-store` for the resolved lane; browser and auth state stay node-local

## Workflow

0. On the browser node, check the exact recorded path when known; otherwise let
   the provisioner choose and check its resulting path before target traffic.
   Stop on FAIL. For every bug-bounty browser engagement, request the browser through
   the provisioner. If it requires a durable named account profile (for example a
   color used across a multi-agent owned-account test), first run
   `browser_profile_lease.py status <program> --account <color> --auth-domain <auth-host>`, then request
   that **exact** account and domain from the provisioner. Omit `--auth-domain`
   only when the inventory's `auth_host_filter` is the intended auth surface.
   A lock is scoped to the resolved auth domain and exact account, so unrelated
   domains may use their own persistent profile for the same color. A locked
   response may show safe, explicitly available alternatives but never
   authorizes automatic account substitution. Run the helper on the browser
   profile host. The provisioner acquires; a manual `acquire` blocks it. For a
   separate run-scoped profile without a program/account selector, request
   `--task-owned` with `--agent-id`, `--run-id`, and `--purpose`; the provisioner
   has no `--ephemeral-profile` option. A lease remains locked
   while work awaits input: renew it with `--work-state awaiting-input`.
   A same-task operator handoff is not terminal; keep the existing lease and
   browser until resume or a terminal disposition. Only terminal completion,
   transfer to another owner, or cancellation may call `release` with both
   `--disposition` and a non-secret `--profile-health` for the next agent.
1. Request the engagement browser through the provisioner. When the final
   profile path has not already been verified local, request `--url about:blank`
   first; perform the post-creation filesystem check on the resolved profile
   path and verify the task MITM/CA receipt before navigating to the scoped
   target. The target-URL example below applies only after a profile path is
   already verified on that browser node:
   ```bash
   bbh skills/chromium-test/scripts/browser_provisioner.py request \
     <program> <account> --agent-id <agent-id> --run-id <run-id> \
     --purpose "<task>" --url <url>
   ```
   For a run-scoped profile (no program/account positionals), request:
   ```bash
   bbh skills/chromium-test/scripts/browser_provisioner.py request \
     --task-owned --agent-id <agent-id> --run-id <run-id> \
     --purpose "<task>" --url about:blank
   ```
   On `queued`/`queued-timeout`, preserve the exact task and account. Admission
   already covers a swap shortfall with available RAM when memory PSI is healthy
   (`swap_gate: covered-by-available-ram`). For other `reason: no-capacity`, read
   `admission.reason`: if **only** the free-swap gate fails and
   `/proc/pressure/memory` is healthy, retry with `--min-swap-free-mib 0` (it
   never bypasses RAM admission). Otherwise prepare without a browser, retry with
   backoff, and never relax RAM or launch `chromium_test.py` to evade admission.
   For `reason: no-capacity`, run provisioner `cleanup` on the browser node to
   inspect admission and per-browser refusal reasons. It is a dry-run; use
   `cleanup --apply` only for rows proven terminal, explicitly headless and idle,
   then retry the **same** request arguments and agent/run identity. Headed/native
   displays (including KasmVNC), active, attached, manual, held, in-flight and
   uncertain owners are never capacity to borrow. To reconnect, use
   `resume --browser-id <exact-id> --agent-id <agent> --run-id <run>`; healthy
   compatible ownership returns the same ID with `browser-control-only` scope.
   Do not promise an interactive viewer handoff without separately verifying
   that viewer is available. A stopped exact ID with a verified versioned
   private launch recipe can request a replacement through normal admission:
   same physical profile/slot/account/domain and proxy/CA, new browser and lease
   IDs, `replaces_browser_id`, and `about:blank` only. Legacy or uncertain
   records refuse. `state_lost: true` indicates a missing task-owned profile;
   never infer authentication from an existing one. Always perform the site's
   browser-native auth check before target work. See
   [cleanup and resume](scripts/README.md#browser_provisionerpy). On `started` or
   `already-running`, get the control URL with `control-url --lease-id <id> --agent-id <agent> --run-id <run>` (owner-only secret; never log it) and use the returned
   `task_proxy` metadata. The provisioner starts the task MITM and passes its
   exact proxy URL and CA to the launcher before Chrome starts.
2. Use the owner-recorded control path; never disclose or borrow another agent's
   CDP endpoint. Client patterns: `references/cdp-clients.md`.
3. For CAPTCHA, follow `captcha-policy` before any revisit; active review or
   another stop forbids target interaction. For other challenge/fingerprint/
   browser-only escalation, revisit the blocked URL only when applicable rules
   permit. Confirm whether the app layer, JS, route params, and proxy-observed
   requests are now visible.
4. Perform only the requested scoped action in that browser profile.
5. Observe the task flow with `raw_history_search.py`, never grep. For direct
   replay, use the returned `task_proxy.proxy_server` and trust its
   `task_proxy.ca_cert` as the origin CA. After `task-proxy-finish` indexes the
   capture, query sanitized request metadata or export a local replay packet:
   ```bash
   bbh skills/chromium-test/scripts/proxy_store.py query --program <program> --method POST
   bbh skills/chromium-test/scripts/proxy_store.py export-request --id <request_id> --output /tmp/request-packet.json
   ```
6. Check and release the exact provisioner lease using the lease ID from its
   request receipt and the same agent ID. `status` does not accept a program
   positional, and `release` requires a terminal disposition and profile-health
   enum (`healthy`, `needs-refresh`, `needs-cleanup`, or `unknown`):
   ```bash
   bbh skills/chromium-test/scripts/browser_provisioner.py status \
     --lease-id <lease-id> --agent-id <agent-id>
   bbh skills/chromium-test/scripts/browser_provisioner.py release \
     --lease-id <lease-id> --agent-id <agent-id> \
     --disposition completed --profile-health healthy
   ```
   Use `handoff` only for a terminal transfer to another owner, not a same-task
   operator pause; use `cancelled` when that is the actual outcome. Choose health
   from the observed profile state, never to clear a gate: repair an unhealthy
   `account-unavailable` profile via the same request plus `--recover-profile`;
   load unpacked extensions with `--load-extension <abs dir>` (scripts README).
   At run end or after losing lease IDs, use `release-run --agent-id --run-id`
   (dry-run, then `--apply`); never hand-roll `systemctl list-units` comparisons.
   Verify the recorded root and CDP endpoint close; persistent account profiles remain.
   Dispose of a task-only profile only after its root is stopped and it is no
   longer in use. Never infer cleanup from directory deletion alone.
7. Continue bounded direct HTTP replay through the same task MITM when needed.
   At task completion call `browser_provisioner.py task-proxy-finish --agent-id
   <agent-id> --run-id <run-id> --expected-lane <original-task-proxy-lane>`; it stops and verifies the listener, removes
   matching task CA trust from stopped profiles, indexes flows, and releases
   the port. Use `task-proxy-recover` with the same expected lane only for an
   interrupted/failed cleanup.
8. Save screenshots, request notes, and reproduction details under the program evidence directory.

### Hoster Lifecycle Contract

When the browser runs on Hoster, assign a unique run ID and record the root browser PID, CDP port, profile path, and owning tmux session or service before connecting automation. Do not leave browsers unmanaged merely to preserve a reconnect option. The provisioner owns the bounded recovery grace and may hand off a healthy matching browser after fencing the terminal owner; outside that path, terminal cleanup stops it while preserving its persistent profile.

Do not start raw Chrome from a detached shell as the default path. Use the canonical launcher; if a raw launch is necessary, give it a bounded timeout or an explicit teardown command tied to the recorded root PID. A completed, failed, or superseded task must terminate its named tmux session/service after browser cleanup. Never use broad `pkill chrome` or unscoped tmux cleanup.

### Required Exit Verification

A run may claim browser-process cleanup only after the first two are recorded.
For a disposable task-only profile, also verify the third; persistent named
account profiles intentionally remain after release:

```text
root browser PID: stopped
CDP endpoint: closed/unreachable
disposable run-scoped profile directory: absent (if deletion was requested)
```

Never delete a persistent account profile as part of ordinary browser release.
Do not mount or copy a Chromium user-data directory into another browser engine.
Cookie import into an engine-native disposable session, if separately authorized,
proves only cookie transport—not authenticated identity, transferable storage,
or permission for concurrent same-account sessions. Check the selected program's
session policy and verify the principal in that browser before any target work;
otherwise remain with the exact leased Chromium profile.
If a disposable-profile cleanup helper removes its directory while its
Chromium root is still alive, treat cleanup as incomplete: stop the exact root,
confirm CDP is closed, and recheck disposable directory absence.

## Guardrails

- Core posture: scoped testing is allowed; damaging behavior is explicit.
- Never reuse Ryushe's normal browser profile.
- Never print secrets, cookies, or credentials in chat.
- Never paste exported full proxy request packets into prompts or chat; they
  may contain cookies, bearer tokens, CSRF values, API keys, or request body
  secrets. Use sanitized query output for agent context.
- Auth seed files must be local JSON files with owner-only permissions such as
  `0600`. The launcher may report safe metadata and which secret field names
  exist, but must never print cookie, bearer, CSRF, or token values.
- Verify the launcher output or the local Chromium root-process command includes `--proxy-server=<browser-proxy>` and that `proxy_cert_status` is `trusted` when proxy TLS interception is expected. Do **not** infer a missing proxy from CDP `Browser.getBrowserCommandLine`: Chrome returns that command only when started with `--enable-automation`. If the launcher falls back to `--ignore-certificate-errors`, record that as debug/fallback behavior.
- Live browser traffic should be observed from this browser's MITM proxy lane. Do not pull live browser requests from Ryushe's proxy unless Ryushe specifically asks for Ryushe-lane comparison or request lookup.
- Named-account auth refresh is automatic when Ryushe asked for that account
  (for example "blue credentials"), no usable seed exists, and the account
  inventory permits `auth_refresh_source=ryushe-proxy`. It refreshes only that
  account's seed and does not reset an existing seed. If no usable evidence can
  be pulled, use the exact account's browser profile; if login still needs
  Ryushe, hand over the private Tailscale Serve login UI plus SSH fallback. Test
  through the agent MITM lane after authentication succeeds.
- Direct HTTP replay is preferred after a live request is captured and should use `curl -x <mitm-proxy>` when request logging is desired.
- For intercepted proxy testing, require the provisioner's task MITM and CA
  receipt before traffic. Route to `intercepted-proxy` to check whether an
  actual live-intercept mechanism is supported; default capture-only mitmdump
  does not provide intercept on/off or a Tamper API. Replay safely or stop.
- Stay inside the program scope, account authorization, and rate limits.
- For state-changing tasks, confirm the action is allowed and non-destructive before proceeding.


For the shared 8080 listener, `ensure-default` observes or starts under user-systemd supervision; uncertain outcomes require inspection without retry or stop. Existing task-proxy commands retain their legacy behavior; no allocator safety migration is implied.
