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
issues, or other bot defense before app content is visible: escalate into a
proxied browser context instead of treating raw HTTP as app-layer coverage. A
plain 403/401 is not enough by itself; classify normal forbidden responses with
`/403`, `/error-triage`, auth, access-control, or header reasoning first.

Stock Chromium is the default engine; `--browser-engine cloak` selects the
fingerprint-patched CloakBrowser instead (see [CloakBrowser engine](#cloakbrowser-engine)).

**At a glance:** [preflight](#required-preflight) (scope, account, profile
filesystem check) → [request, attach, work, release](#workflow) through
`browser_provisioner.py`, headed by default → [hold with `touch`](#task-owned-browsers-and-lifecycle-recovery)
while input is pending → [exit verification](#required-exit-verification) and
`task-proxy-finish`. **Page acting up in headless** (429s, a blank or half-loaded
page, a login that won't stick)? Switch to headed before you blame the site or
back off for longer. Requests wait in a shared queue that keeps to the program's
rate (`agent-proxy`). Bot block or CAPTCHA: [headed GPU escalation](#hoster-gpu-backed-headed-escalation);
interactive login: [KasmVNC handoff](#kasmvnc-manual-display-handoff).

## Required browser admission

Codex, Claude, and other Ghost Home task agents must request every real
security-testing browser through `browser_provisioner.py`. It gives each run
capacity admission, a recorded owner, and a terminal lifecycle; named
color/account profiles additionally receive their exact lease. The alias must
resolve exactly from the program inventory—never derive an alias by adding a
suffix such as `green2`.

`chromium_test.py` is exclusively the provisioner's implementation launcher.
Every real direct invocation fails before allocating a port, profile, or
Chromium process; `--dry-run` remains only for implementation planning and
focused launcher tests.

Run Chromium Test Python tools through the **selected lane's `bbh` command**,
not system Python or a bare script invocation: `bbh` selects its own checkout
and that checkout's `.venv`. Check `bbh --root` and
`bbh --print-command skills/chromium-test/scripts/browser_provisioner.py`
before provisioning if the active lane is uncertain. If the intended checkout's
`.venv` is missing, use its `./setup.sh --install-python-deps` rather than
falling back to system Python. Do not substitute a stable-lane `bbh` for beta.

IDOR is replay-first after a browser-derived session/request has been captured:
stop and release the browser/profile at that point unless further browser work
is necessary, then build and run bounded direct replays through the task MITM
lane. A stored session supports replay; it is not a reason to leave a browser
or its profile lease running.

## Required Preflight

1. Read program scope/rules and the interpreted rate limit before live interaction.
2. Read `prompts/chromium-test-playbook.md` — resolve with `bbh --print-command`.
3. Check existing program context under `$HARNESS_SHARED_BASE/{normalized-program}/`.
4. Resolve browser/account state from explicit task context or a locked-down
   auth seed file; do not query external profile services during browser
   launch. Without `--auth-seed-file`, `--account <alias-or-color>` (or
   `--account-label`) may resolve
   `$HARNESS_SHARED_BASE/{normalized-program}/credentials/account_inventory.json`,
   whose entries are non-secret pointers only (`credential_ref`,
   `auth_seed_ref`), never cookie/token/header values. An account Ryushe asked
   for ("blue credentials") with no usable seed is refreshed automatically, that
   account only, when its record permits `auth_refresh_source=ryushe-proxy`; existing auth seeds
   are never reset or replaced merely because the launcher starts. If that
   yields no usable evidence, use the exact account's browser profile (existing
   session or browser-native login). If login still needs Ryushe, retain the
   exact lease as `awaiting-input`, publish only its loopback UI through
   task-scoped Tailscale Serve with the SSH-loopback fallback, and pause with
   the playbook's *Failed-login handoff message* (resolved session account,
   attempted safe login/auth-check failure, actual Tailnet URL and SSH
   fallback, freshly queried availability; `status {program} --idor` for
   IDOR/BOLA). Never print or persist raw values outside the locked-down seed
   file. After authentication succeeds, test through the agent MITM lane.
5. If Ryushe names an account/profile, for example "use blue to go look at X",
   use that scoped account context. If the needed account/profile is unclear,
   ask before borrowing or creating auth state.
6. For live intercept/modify/forward behavior, read `intercepted-proxy` before
   launching. The default task listener is capture-only (no intercept on/off or
   Tamper API; do not assume Caido Tamper): require a verified temporary
   interception mechanism, use bounded replay, or stop.
7. Use the provisioner's default `--proxy mitm` and its returned task-owned
   proxy URL and CA on that browser node; do not pass a legacy
   route-table/shared-8080 proxy. Require `proxy_cert_mode: import` and
   `proxy_cert_status.status: trusted` before traffic. Explicit
   certificate-ignore mode is disposable debugging only, never an automatic
   fallback; `--proxy none` is not the default for security testing.
8. For curl-failure escalation, inject only approved agent-owned or auth-seed
   auth/session material into the browser context, in memory only; never
   print, store, or summarize raw cookies, bearer tokens, CSRF tokens, or
   private headers.
9. The profile filesystem check below is mandatory on the chosen path before
   target traffic; do not use a different path to bypass a named lease.

### Profile filesystem preflight on the browser node

Let the provisioner select the profile location: a fresh profile falls back to
the private local browser-runtime root when `/mnt/bounty` is unavailable or
network-backed, so an SMB artifact root alone is not a stop. Existing
identities retain their recorded paths and unsafe ones are refused, not moved.
Request `--url about:blank` first. Before target traffic, run this on the
**browser node** (Hoster for a Hoster browser, not the Hermes control node)
against the **selected profile path** from the private owner record:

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

- A nonzero exit (CIFS/SMB, unknown filesystem, failed resolution or mount
  lookup, or a path in `$HOME/Shared`/`HARNESS_SHARED_BASE`) is a stop: do not
  use that profile for target traffic.
- Probe the provisioner/lease's recorded path, never one inferred from a color;
  a root PASS cannot override an exact-path FAIL. A PASS on a new path's
  nearest existing ancestor is provisional: after the provisioner creates the
  profile, rerun with `CHROMIUM_PROFILE_PROBE="$profile_dir"`, require a PASS on
  that actual path, and finish the MITM/CA checks before navigating to any
  target URL. A target URL in the initial request is not a preflight.
- On a final-path FAIL, release the exact browser without target navigation,
  finish its task proxy normally, and use the local-profile host. Do not delete
  a named profile or bypass its lease.
- A CIFS/SMB profile can fail before CDP readiness; do not diagnose this as a
  GPU problem. Prefer a node where the path is host-local (Hoster, for a named
  profile local there). Only a fresh task-owned disposable browser may use a
  per-request `HARNESS_BOUNTY_ARTIFACT_ROOT` override. For a named persistent
  profile, never copy or relabel an active profile, bypass its lease, or create
  a second same-account session under a new root
  ([profile storage](references/profile-storage.md)).

## Workflow

0. Run the profile filesystem check above; stop on FAIL. For a durable named
   account profile, first run
   `browser_profile_lease.py status <program> --account <color> --auth-domain <auth-host>`
   on the browser profile host, then request that **exact** account and
   domain. Omit `--auth-domain` only when the inventory's `auth_host_filter` is
   the intended auth surface. A locked response may show explicitly available
   alternatives but never authorizes automatic account substitution. The
   provisioner acquires; a manual `acquire` blocks it. For a run-scoped profile
   use `--task-owned`; the provisioner has no `--ephemeral-profile` option.
1. **Request** the engagement browser through the provisioner. Until the final
   profile path is verified local on that browser node, request
   `--url about:blank`, then perform the post-creation filesystem check on the
   resolved profile path and verify the task MITM/CA receipt before navigating
   to the scoped target:
   ```bash
   bbh skills/chromium-test/scripts/browser_provisioner.py request \
     <program> <account> --agent-id <agent-id> --run-id <run-id> \
     --purpose "<task>" --url <url>
   # run-scoped profile (no program/account positionals):
   bbh skills/chromium-test/scripts/browser_provisioner.py request \
     --task-owned --agent-id <agent-id> --run-id <run-id> \
     --purpose "<task>" --url about:blank
   ```
   On `queued`/`queued-timeout`, keep the exact task, account and agent/run.
   Never relax RAM admission, launch `chromium_test.py`, or borrow a headed,
   active, attached, manual, held, in-flight or uncertain browser to evade
   admission. For `reason: no-capacity`, release any browser of yours that has
   finished its work (`status --agent-id <agent>` lists them), or wait; then
   retry the **same** request. `cleanup` rarely has anything it may stop.
   Reconnect with `resume --browser-id <exact-id> --agent-id <agent> --run-id <run>`
   (browser control only; verify a viewer before promising a handoff). Never
   infer authentication from an existing profile; perform the site's
   browser-native auth check before target work. Swap-gate retry, backoff and
   replacement rules: [queued requests](references/ownership-and-holds.md#queued-requests-cleanup-and-resume).
2. **Attach.** On `started` or `already-running`, get the control URL with
   `control-url --lease-id <id> --agent-id <agent> --run-id <run>` (owner-only
   secret; never log it) and use the returned `task_proxy` metadata. Attach with
   Patchright, the default (`attach(cdp_url)`; see
   [attach with Patchright](references/cdp-clients.md#attach-with-patchright-default));
   other client patterns are in [CDP clients](references/cdp-clients.md). Use
   the owner-recorded control path; never disclose or borrow another agent's
   CDP endpoint.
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
6. **Release** the exact lease using the lease ID from its request receipt and
   the same agent ID (`status` takes no program positional; `release` needs a
   terminal disposition and a profile-health of `healthy`, `needs-refresh`,
   `needs-cleanup` or `unknown`):
   ```bash
   bbh skills/chromium-test/scripts/browser_provisioner.py status \
     --lease-id <lease-id> --agent-id <agent-id>
   bbh skills/chromium-test/scripts/browser_provisioner.py release \
     --lease-id <lease-id> --agent-id <agent-id> \
     --disposition completed --profile-health healthy
   ```
   A lease remains locked while work awaits input: renew it with
   `--work-state awaiting-input`. A same-task operator handoff is not terminal;
   keep the existing lease and browser until resume or a terminal disposition.
   Only terminal completion, transfer to another owner (`handoff`, never for a
   same-task pause), or cancellation (`cancelled`) may call `release`, with
   both `--disposition` and a non-secret `--profile-health` chosen from the
   observed profile state, never to clear a gate. Repair an unhealthy
   `account-unavailable` profile via the same request plus `--recover-profile`;
   load unpacked extensions with `--load-extension <abs dir>` (scripts README).
   At run end or after losing lease IDs, use `release-run --agent-id --run-id`
   (dry-run, then `--apply`); never hand-roll `systemctl list-units`
   comparisons. Verify the recorded root and CDP endpoint close
   ([exit verification](#required-exit-verification)); persistent account
   profiles remain. Dispose of a task-only profile only after its root is
   stopped and no longer in use; never infer cleanup from directory deletion
   alone.
7. Continue bounded direct HTTP replay through the same task MITM when needed.
   At task completion run `task-proxy-finish --expected-lane <original-task-proxy-lane>`
   ([commands](#mitm-proxy-certificate-handling)): it stops the listener,
   removes matching task CA trust, indexes flows, and releases the port. Use
   `task-proxy-recover` with the same lane only for an interrupted/failed cleanup.
8. Save screenshots, request notes, and reproduction details under the program evidence directory.

## Task-owned browsers and lifecycle recovery

- Ordinary browsing and authentication outside a security engagement use
  Hermes's managed browser provider with no security proxy. If an authorized
  BBH task needs a provisioner-owned general-purpose browser, request
  `--task-owned` without program/account selectors and explicitly pass
  `--proxy none` for non-security use; it isolates the profile by agent/run but
  selects no inventory credentials and combines no authorization scopes. A
  security-testing `--task-owned` request keeps the default task MITM.
- Control defaults to agent-driven, headed included: only meaningful managed
  browser activity protects the claim (heartbeats and a living PID do not).
  Request the explicit account/color; only the instance slot is automatic.
  Reuse your own agent/run's browser; do not take another agent's idle browser
  merely to reuse it. Unavailable capacity/ownership queues rather than
  changing account.
- Without `--owner-pid`, a new browser binds to its nearest local agent
  ancestor and stops when that agent exits: set an `awaiting-input` hold
  **before** exiting or handing off. For a bounded manual wait, use
  `touch --lease-id <id> --agent-id <agent> --work-state awaiting-input --awaiting-seconds N`
  (default 1800, maximum 3600); resume with `touch --work-state active`.
  Repeated waiting touches do not extend the absolute deadline, and staying
  parked does not hold a profile slot indefinitely.
- Do not relabel a task proxy as browser-owned to obtain live reuse. Preserve
  the full generation-path control URL (`control-url`); a bare port is not a
  usable replacement.

Takeover windows, owner binding, transfer fencing and hold expiry:
[ownership and holds](references/ownership-and-holds.md).

### Hoster Lifecycle Contract

On Hoster, assign a unique run ID and record the root browser PID, CDP port,
profile path, and owning tmux session or service before connecting automation.
Do not leave browsers unmanaged merely to preserve a reconnect option. Do not
start raw Chrome from a detached shell as the default path; a necessary raw
launch needs a bounded timeout or teardown tied to the recorded root PID. A
completed, failed, or superseded task must terminate its named tmux
session/service after browser cleanup. Never use broad `pkill chrome` or
unscoped tmux cleanup ([Hoster and remote CDP](references/hoster-remote.md)).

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
If a disposable-profile cleanup helper removes its directory while its
Chromium root is still alive, treat cleanup as incomplete: stop the exact root,
confirm CDP is closed, and recheck disposable directory absence.

Do not mount or copy a Chromium user-data directory into another browser engine.
Cookie import into an engine-native disposable session, if separately authorized,
proves only cookie transport—not authenticated identity, transferable storage,
or permission for concurrent same-account sessions. Check the selected program's
session policy and verify the principal in that browser before any target work;
otherwise remain with the exact leased Chromium profile.

## Hoster GPU-Backed Headed Escalation

When a genuine bot challenge or browser-fingerprint block prevents normal scoped
coverage, escalate to a real **headed** Chromium on Hoster's GPU. It reduces
automation/fingerprint mismatch; it does not guarantee passing a challenge and
must not be used to evade program rules or access controls.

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
   returned CDP endpoint with Patchright, the default (`attach(cdp_url)`; see
   [attach with Patchright](references/cdp-clients.md#attach-with-patchright-default)),
   or a permitted manual display workflow.
2. **Route to Hoster deliberately**: on Hoster, request only from a Hoster
   user-systemd service; elsewhere, through the canonical `hoster-ssh`
   dispatch helper, not a raw remote launcher or interactive SSH shell. Never
   launch raw Chrome, reuse an existing Chrome process/profile, or invoke
   `chromium_test.py` from an SSH cgroup. Verify `runtime: hoster`, a
   ControlGroup outside `ssh.service`, and the GPU before calling the run
   GPU-backed ([route to Hoster](references/hoster-remote.md#route-the-request-to-hoster)).
3. For a CAPTCHA, load `captcha-policy` for CAPTCHA recovery decisions before
   any revisit. For other blocks, revisit the blocked URL once only when rules
   and applicable stops permit, capturing only sanitized observations
   (challenge/app content visible, request shape, screenshots). If still
   blocked, record it and do not retry indiscriminately; next come the in-page
   GPU/WebGL checks below, then the [CloakBrowser engine](#cloakbrowser-engine).
4. If the policy selects an existing-session handoff, preserve the eligible
   browser for handoff with its session and egress unchanged. At terminal
   completion follow the [Hoster lifecycle contract](#hoster-lifecycle-contract)
   and [exit verification](#required-exit-verification), releasing its MITM lane.

### GPU/WebGL in-page verification and re-provisioning on bot blocks

Process-level GPU checks are **not sufficient**: a page can still have **zero
WebGL**, which bot-scoring SDKs treat as an automation signal (an observed
silent `403` bot-score rejection became `201` once WebGL was the only change;
see [no WebGL](references/bot-signals.md#no-webgl)).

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
   is the likely cause. A control write in a WebGL-less browser is confounded
   and says nothing about payload validity.
2. **Use the provisioner's normal headed request first**; it picks the GPU path
   itself. Do not set a shared user-manager environment variable merely to
   enable WebGL; a custom GL/Vulkan wrapper needs `--graphics-backend external`
   ([graphics selection](references/bot-signals.md#no-webgl)). If in-page WebGL
   is absent, inspect the recorded Chrome command and display and treat the
   environment as blocked rather than mutating identity requests to compensate.
   For a CAPTCHA, preserve the eligible browser while following `captcha-policy`,
   including any later same-session handoff; otherwise release the exact
   browser through its lifecycle when it is no longer needed.
3. **Verify in-page before retrying a blocked flow.** Require `webgl: true` and
   a present renderer string (a truthful `llvmpipe` software renderer is
   acceptable; it is what KasmVNC GLX provides). If it still rejects, stop this
   GPU escalation and record it; see [bot signals](references/bot-signals.md).
   For CAPTCHA recovery follow `captcha-policy`. For other bot blocks, the next
   step is a CloakBrowser browser ([CloakBrowser engine](#cloakbrowser-engine))
   or, for an interactive flow, the eligible KasmVNC handoff to Ryushe.
4. **Repair stock Chromium; don't patch it.** Expose the GPU/WebGL the machine
   actually has, with a truthful renderer string. Do not bolt stealth plugins,
   init scripts or faked renderer strings onto stock Chromium: each fixes one
   signal and contradicts the rest. When the browser's own signals are the
   block, use CloakBrowser, which patches them coherently. No CAPTCHA-solving
   services. This is not permission for direct IP rotation; CAPTCHA recovery
   decisions belong to `captcha-policy`.

### CloakBrowser engine

CloakBrowser is a Chromium build with source-level fingerprint patches
(`navigator.webdriver`, GPU, canvas, platform). Add `--browser-engine cloak` to
the normal provisioner `request`; it runs as a second engine with the same
admission, lease, task MITM, CA import, CDP control and cleanup as stock
Chromium.

- **Stock first.** Request the default engine. Switch to `cloak` when a bot
  challenge or fingerprint block still stops scoped coverage in a headed stock
  browser with real WebGL (`navigator.webdriver: true`, a Turnstile retry
  loop, an Akamai `_abck` flip, a silent bot-score rejection), or when Ryushe
  asks for it. `captcha-policy` still owns challenge recovery. Program rules,
  pace, `adaptive-rate-control` back-off and the no-solver rule are unchanged.
- **One seat per node.** A second cloak request returns
  `queued`/`cloak-seat-busy` naming the holder. Keep working in stock Chromium
  or wait with `--wait-seconds N`. Release a cloak browser as soon as the
  blocked flow is done; never park it.
- **One engine per profile.** A running browser never satisfies a request for
  the other engine (`browser-engine-mismatch`). Before reopening a named
  account profile in the other engine, drop its `cf_clearance`/`__cf_bm` and
  vendor equivalents, which are bound to the old UA and fingerprint. Prefer
  `--task-owned` or a dedicated `--instance-key` for cloak work: stock Chromium
  can fail to open profile databases the newer CloakBrowser build has written
  (a stock receipt then carries `profile_warning: profile-has-cloak-identity`).
- **Verify in-page** as for stock Chromium: `webgl: true`, a renderer string,
  and `navigator.webdriver` false.
- **Prerequisites.** The binary at `~/.cloakbrowser/chromium-*/chrome`
  (missing: `cloak-not-installed`); the license in `<cache>/license.key` (a
  shell's `CLOAKBROWSER_LICENSE_KEY` does not reach the provisioned unit; the
  key never appears in a receipt); and, where unprivileged user namespaces are
  restricted, the root-installed AppArmor profile
  [`apparmor/bbh-cloakbrowser`](apparmor/bbh-cloakbrowser). The launcher never
  adds `--no-sandbox`. A refused start reports `cloak_reason` or `cloak_next`;
  reasons, exit codes and install overrides: [script map](scripts/README.md#inventory).

### Remote CDP Navigation from Ghost

Chromium binds CDP to `127.0.0.1` on Hoster; never bind it to `0.0.0.0`. From
Ghost, run one tracked SSH local-forward for the navigation period, record its
PID, and close it by that PID before browser/lane cleanup. If it drops, recreate
it to the same recorded CDP port rather than launching a second browser
([CDP forward](references/hoster-remote.md#drive-it-from-ghost-over-a-cdp-forward)).

## KasmVNC manual-display handoff

**Manual-authentication selection rule:** for a user-operated login, password
entry, MFA, OAuth popup, wallet connection, CAPTCHA, or other interactive
browser flow, launch or reuse an isolated browser with `--display-backend auto`
**before** creating any handoff. `auto` attempts the required KasmVNC graphical
handoff first and produces a receipt if it must fall back; use strict
`--display-backend kasmvnc` only when a KasmVNC-only failure is intended. A
screenshot/CDP handoff is not an acceptable default (it is materially worse for
focus, popups and password managers). Do not first launch Xvfb/headless and
then retrofit a screenshot handoff because the browser is already running.

A screenshot/CDP handoff is otherwise limited to a non-login visual inspection.
For an interactive authentication flow, it is allowed only when **KasmVNC is
unavailable or its required CDP readiness check fails**. Retain the launch
receipt's `display_fallback` failure reason and verify the same task MITM gate:
`proxy_cert_mode: import` and `proxy_cert_status.status: trusted`. Do not use a
stale non-graphical browser, a convenience preference, or prior approval as a
substitute for that recorded KasmVNC failure. The request below creates a
dedicated KasmVNC display and a loopback-only HTTP viewer; CDP stays on `127.0.0.1`:

```bash
bbh skills/chromium-test/scripts/browser_provisioner.py request \
  <program> <account> --agent-id <agent-id> --run-id <run-id> \
  --purpose "manual handoff" --url about:blank \
  --display-backend auto   # picks a free display and viewer port
```

The JSON record includes `kasmvnc.web_url` (`http://127.0.0.1:<port>/`) and a
scoped `kasmvnc.stop_command`. Use only a task-specific **Tailscale Serve**
route to terminate HTTPS in front of that local HTTP endpoint; never use
Funnel or a public/LAN listener. On same-task resume, retain the display and
browser; stop the recorded KasmVNC display alongside browser and profile cleanup
at terminal task end.

## MITM Proxy Certificate Handling

The provisioner defaults to `--proxy mitm`: a task/run loopback listener whose
private CA it imports into the isolated profile before Chromium spawns;
readiness requires a trusted import receipt. Verify browser-origin HTTPS flow
capture (`flows.mitm` is buffered; a zero-size file right after traffic proves
nothing) and the root/renderer cgroup before declaring a host runtime active.
No shared Caido/default proxy fallback is permitted for a failed task listener.
Do not use blanket certificate-ignore mode as the normal path:
`--proxy-cert-mode import` is the default; `auto`/`ignore` are explicit
disposable debugging modes only.

Browser release does **not** stop the task proxy: direct replay may continue
through the returned `task_proxy.proxy_server` using `task_proxy.ca_cert` as
the origin CA (`curl --cacert`, not `--proxy-cacert`). Save the original
provisioning receipt's `task_proxy.lane` for this generation; use it for finish
and recovery (without it, a retry can hit a newer proxy of the same run):

```bash
bbh skills/chromium-test/scripts/browser_provisioner.py task-proxy-status --agent-id <agent-id> --run-id <run-id>
bbh skills/chromium-test/scripts/browser_provisioner.py task-proxy-finish --agent-id <agent-id> --run-id <run-id> --expected-lane <original-task-proxy-lane>
bbh skills/chromium-test/scripts/browser_provisioner.py task-proxy-recover --agent-id <agent-id> --run-id <run-id> --expected-lane <original-task-proxy-lane>
```

Status shows the current lane, not proof that it belongs to an earlier caller:
if startup was interrupted before a lane receipt, independently establish the
current generation's ownership before recovery rather than adopting it blindly.
`--proxy external --proxy-server <listener> --mitm-ca-cert <its CA>` selects an
owned external listener; a running browser cannot be hot-rerouted.

Standalone CA preparation and legacy standalone Hoster proxy tooling are
implementation/recovery only. Never create profiles in Shared or guess a named
account's profile directory. Agents must not use the legacy shared
`http://hoster:8080` listener for active security browser or direct replay
traffic. For the shared 8080 listener, `ensure-default` observes or starts
under user-systemd supervision; uncertain outcomes require inspection without
retry or stop. On Ryushe's PC (`abommie`/`ryushespc`), prefer the local MITM
proxy lane unless the task explicitly asks for Hoster routing.

Finish/recover/reap semantics, all cert modes and the legacy lane commands:
[task proxy](references/task-proxy.md).

## Guardrails

- Core posture: scoped testing is allowed; damaging behavior is explicit. Stay
  inside the program scope, account authorization, and rate limits; for
  state-changing tasks, confirm the action is allowed and non-destructive first.
- Never reuse Ryushe's normal browser profile. Never print secrets, cookies, or
  credentials in chat. Never paste exported full proxy request packets into
  prompts or chat (they may hold cookies, bearer tokens, CSRF values, API keys
  or body secrets); use sanitized query output for agent context.
- Auth seed files must be local JSON files with owner-only permissions such as
  `0600`. The launcher may report safe metadata and which secret field names
  exist, but must never print cookie, bearer, CSRF, or token values.
- Verify the launcher output or the local Chromium root-process command
  includes `--proxy-server=<browser-proxy>` and that `proxy_cert_status` is
  `trusted` when proxy TLS interception is expected. Do **not** infer a missing
  proxy from CDP `Browser.getBrowserCommandLine`: Chrome returns that command
  only when started with `--enable-automation`. If the launcher falls back to
  `--ignore-certificate-errors`, record that as debug/fallback behavior.
- Observe live browser traffic from this browser's MITM proxy lane. Do not pull
  live browser requests from Ryushe's proxy unless Ryushe specifically asks for
  Ryushe-lane comparison or request lookup. After a live request is captured,
  prefer direct HTTP replay, using `curl -x <mitm-proxy>` when request logging
  is desired.

## Canonical Files

- Playbook: `prompts/chromium-test-playbook.md` (resolve with `bbh --print-command`)
- Profiles: the provisioner's lease-recorded profile path on the browser node
- Notes/evidence: `/bounty-notes` and `/map-store` for the resolved lane; browser and auth state stay node-local
- Script map (every helper, provisioner commands and internals):
  [`scripts/README.md`](scripts/README.md); historical manager-row repair
  (offline plan, terminal-history apply gated) is
  [there too](scripts/README.md#historical-manager-row-repair-offline-first)

## Related skills

- If a human must finish a CAPTCHA, login or other interactive step in the
  existing browser, load `chromium-handoff` (after `captcha-policy` for a
  CAPTCHA).
