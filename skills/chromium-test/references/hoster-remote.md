# Hoster browsers and remote CDP

Detail for running a provisioned browser on Hoster and driving it from Ghost or
another machine. The rules that apply on every run (provisioner only, headed
default, lifecycle and exit duties) stay in `SKILL.md`.

## Why Hoster for a bot block

Hoster has a GTX 1070 Ti exposed through Mesa/Nouveau and can run a real,
**headed** Chromium process. Use it to reduce automation/fingerprint mismatch;
it is not a guarantee of passing a challenge and must not be used to evade
program rules or access controls.

## Route the request to Hoster

1. **Route deliberately.** If the agent is already on Hoster, launch locally
   only from a Hoster user-systemd service. If it is on another machine, use the
   canonical `hoster-ssh` dispatch helper—not a raw remote launcher or
   interactive SSH shell. Completion: the launcher reports `runtime: hoster`, a
   Hoster-local profile/CDP endpoint, and a ControlGroup outside `ssh.service`.
2. Request via the canonical provisioner *on Hoster*, with a unique run ID and
   Hoster-local proxy (`http://localhost:<leased-port>`). Use an ephemeral
   profile only where the engagement does not need a named account profile. Do
   not launch raw Chrome, reuse an existing Chrome process/profile, or invoke
   `chromium_test.py` directly from an SSH cgroup: bypassing engagement
   admission and ownership is unsafe.
3. Before treating the run as GPU-backed, verify its recorded browser PID owns
   `/dev/dri/renderD128` and that `eglinfo -B` reports `NV134`, rather than
   `llvmpipe`. `nvidia-smi` is not the verification path here: this host uses
   the Nouveau driver and may not provide it. A process-level pass is not
   enough on its own; also verify WebGL in the page (`SKILL.md`,
   *GPU/WebGL in-page verification*).

Example preflight (read-only; never inspect or terminate unrelated browsers):

```bash
ssh -i ~/.ssh/hoster -o BatchMode=yes -o ConnectTimeout=10 \
  -o ControlMaster=no -T ryushe@hoster \
  'eglinfo -B | grep -E "renderer|NV134"; fuser -v /dev/dri/renderD128'
```

## Dispatch from Ghost or another machine

For every request below that shows `--url <url>` or a target URL, substitute
`--url about:blank` while the final profile path is unverified; inspect the
resolved profile and CA receipt before navigating to the target. Do this on the
actual browser node, not by checking the control host's mount.

Use the portable `hoster-ssh` skill interface to place the provisioner request
in a named Hoster user-systemd service. Do not substitute a machine-local helper
path or directly invoke an unrecorded remote launcher. The provisioner starts
the browser under its own recorded user-systemd unit; a `queued` result is
normal admission control, not a reason to bypass it with a direct launcher
invocation. The unit must run:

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

## Drive it from Ghost over a CDP forward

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
   is reachable from Ghost, using the recorded generation path in the forwarded
   URL for fenced browsers.
4. If the forward drops, the Hoster browser may still run but Ghost can no
   longer navigate it; create a replacement forward to the same recorded CDP
   port, rather than launching a second browser. On completion, close the
   tunnel by its recorded local PID, then perform normal Hoster browser/lane
   cleanup.

## Lifecycle on Hoster

When the browser runs on Hoster, assign a unique run ID and record the root
browser PID, CDP port, profile path, and owning tmux session or service before
connecting automation. Do not leave browsers unmanaged merely to preserve a
reconnect option. The provisioner owns the bounded recovery grace and may hand
off a healthy matching browser after fencing the terminal owner; outside that
path, terminal cleanup stops it while preserving its persistent profile.

Do not start raw Chrome from a detached shell as the default path. Use the
canonical launcher; if a raw launch is necessary, give it a bounded timeout or
an explicit teardown command tied to the recorded root PID. A completed,
failed, or superseded task must terminate its named tmux session/service after
browser cleanup. Never use broad `pkill chrome` or unscoped tmux cleanup.
