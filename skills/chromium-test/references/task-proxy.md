# Task MITM proxy: lifecycle, CA modes and legacy lanes

Detail behind `SKILL.md` (*MITM Proxy Certificate Handling*). The provisioner
record in [`scripts/README.md`](../scripts/README.md#browser_provisionerpy)
(*Cleanup*) is the full contract; this file is the agent-facing summary.

## Listener and CA

The provisioner defaults to `--proxy mitm`: it reserves a task/run-specific
loopback listener in 8081–8095 (8091–8095 are reserved task-proxy overflow;
Proxy Store `lease-acquire` excludes them even for custom standalone port
requests), waits for its private CA, and passes both to the launcher before
Chromium spawns. The launcher imports that CA into the isolated profile;
readiness requires a trusted import receipt.

One agent/run has one listener, for one program, account and purpose. Another
browser in that run shares it by repeating the same `--purpose`; to work with a
second account, use a separate run ID for it. Otherwise the request returns
`proxy-conflict`, and `differs` names what did not match.

Reuse probes the live external endpoint and compares imported CA fingerprints,
not merely the recorded CA path. If a later task replaced the NSS nickname with
its different CA, finishing the older task skips that nickname without deleting
later trust.

`--proxy external --proxy-server <listener> --mitm-ca-cert <its CA>` selects
managed external routing (`listener_ca`); `--proxy none` sends direct traffic
(Chromium receives `--no-proxy-server`). Neither mode consumes a task listener.
A running browser cannot be hot-rerouted.

`flows.mitm` is buffered: parse it after a short delay or after stop; a
zero-size file right after traffic does not prove no capture. Verify
browser-origin HTTPS flow capture and the root/renderer cgroup before declaring
a host runtime active.

## Certificate modes

The launcher should trust the proxy CA inside each isolated Chromium profile.
Do not use blanket certificate-ignore mode as the normal path.

- `--proxy-cert-mode import` is the default: require the mitmproxy CA import
  and fail before launch if it cannot be prepared.
- `--proxy-cert-mode auto`: explicit disposable debugging mode only; it may fall
  back to `--ignore-certificate-errors` when `certutil` or the CA file is
  missing.
- `--proxy-cert-mode ignore`: explicit disposable debugging mode.
- `--proxy-cert-mode none`: attach the proxy without CA setup or ignore flags.

Standalone CA preparation is implementation/recovery only. Use the exact
lease-recorded profile path on the browser node; never create profiles in
Shared or guess a named account's profile directory. Normal tasks use the
provisioner, which imports its task CA before launch.

## Finish, recover and reap

Browser release does **not** stop the task proxy. Save the original
provisioning receipt's `task_proxy.lane` for this generation; use it for finish
and recovery (`task-proxy-status`, `task-proxy-finish`, `task-proxy-recover`;
commands in `SKILL.md`).

- The expected lane fences stale retries against newer generations, including
  receipts. Without it, finish refuses once this run has finished an earlier
  lane, and names the lane to pass. Recovery without it is **not** fenced.
- Status shows the current lane, not proof that it belongs to an earlier
  caller; if startup was interrupted before a lane receipt, independently
  establish the current generation's ownership before recovery rather than
  adopting it blindly.
- Finish rejects an active/starting browser, verifies listener stop, removes
  only matching task CA trust from stopped persistent profiles, then indexes
  the private flow. Stop/index/CA errors retain the reservation for recovery
  (`capture-disk-full`: free space, then `task-proxy-recover`). Finish is
  retryable after stop, CA cleanup, or indexing failure and returns
  `already_finished` for a completed run.
- If startup was interrupted or cleanup failed, `task-proxy-recover` retries
  after the browser stops. A live listener additionally needs its recorded unit
  generation, 7200 seconds of quiet flow and no connected replay clients; an
  unverified live listener is never stopped.
- `reap-idle` closes an orphan listener after 7200 s quiet flow, terminal owner
  (or a dead unit 24h after start), no active browser and no replay client. The
  provisioner record covers the shipped-but-uninstalled timer, the `audit` view
  and expired-lease takeover.

## Legacy standalone Hoster proxy tooling

Implementation/recovery only, not the agent's security-browser route:

- `http://hoster:8080` may exist as a legacy shared listener, but agents must
  not use it for active security browser or direct replay traffic. Its explicit
  legacy maintenance command is:
  ```bash
  bbh skills/chromium-test/scripts/hoster_mitm_lane.py --json ensure-default
  ```
  It observes or starts under user-systemd supervision; uncertain outcomes
  require inspection without retry or stop.
- `http://hoster:8081` through `http://hoster:8090` are leased per-agent MITM
  lanes. Acquire a lease before starting a task-specific proxy and release it
  after indexing the lane into the central proxy store.
- On Ryushe's PC (`abommie`/`ryushespc`), prefer the local MITM proxy lane
  unless the task explicitly asks for Hoster routing.

Lease-backed mitmproxy lane smoke (`hoster_mitm_lane.py acquire-start`, then
`index-stop-release`) is in `prompts/chromium-test-playbook.md` (*MITM Proxy*).
