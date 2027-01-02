---
name: agent-proxy
description: "Lease and use the task-scoped agent MITM listener that captures active agent traffic."
---

# Agent Proxy

Use this when an agent needs to send active browser/API traffic or inspect the agent’s own proxy history.

**Policy:** load `proxy-routing-policy` now, before routing traffic; it owns the
task-MITM transport and the host-direct diagnostic exception.

## Rule

The agent lane is a task-scoped local `mitmproxy`/`mitmdump` listener—not Caido—except when the agent is actually executing on **Abommie**, where local Caido is permitted. Outside Abommie, Ryushe’s Caido is a read-only source-history lane; load `ryushe-proxy` only when Ryushe explicitly asks to inspect/compare his traffic or refresh a named approved auth seed.

## Lease Before Traffic

For each task, record a unique run ID, local/leased MITM host:port, flow-file path, CA/profile path, account boundary, and stop/cleanup condition.

On Hoster, lease and start the listener in one step with `bbh skills/chromium-test/scripts/hoster_mitm_lane.py --json acquire-start --agent-id <agent> --run-id <run> --program <program> --task <task>` (or let `browser_provisioner.py request` own a Chromium task proxy); stop with `index-stop-release --lane <lane> --agent-id <agent>`, which refuses a lane another agent started. Never launch a bare `mitmdump`: the system `/usr/bin/mitmdump` fails under user-site packages unless run as `python3 -s` (the BBH launchers already isolate it). Ports `8081-8095` are reserved for leased MITM lanes, so SSH forwards and other tools must use another range (for example `9700-9799`; `9223-9500` is Chromium CDP and `9501-9599` handoff); the allocator skips ports with a live listener or a task-proxy reservation and reclaims expired leases nothing listens on. Ports `8091-8095` are the Chromium task-proxy overflow: Proxy Store rejects them even in a custom standalone range. Do not use port `8080`; it is not the agent MITM lane. Keep the MITM service and flow file owner-restricted because captured flows can contain session material.

Route active work through that listener; for the narrowly permitted host-direct
IP diagnostic, follow `proxy-routing-policy` instead. It does not authorize
sending target traffic outside the task proxy:

```text
curl/httpx/scripts: http://127.0.0.1:<leased-port>
browser: --proxy-server=http://127.0.0.1:<leased-port>
```

## Just send: the queue handles the rate

Task proxies, scripts you run with `bbh`, and `bbh curl` (curl, after its turn) put
their requests in one queue that all agents share, so nobody has to split the
program's limit by hand. Send as you normally would and requests wait their turn.

```bash
bbh skills/chromium-test/scripts/request_queue.py limit --program P            # what applies right now
bbh skills/chromium-test/scripts/request_queue.py limit --program P --rps 5    # set it (also --day 10000, --per host, --browser 5, --race no)
bbh skills/chromium-test/scripts/request_queue.py race --lane L --seconds 15 --reason "double redeem"
bbh skills/chromium-test/scripts/request_queue.py status                       # running proxies and what the queue saw
```

- **Where the limit comes from:** the program's `rate_limit.conf`. A rate or daily
  cap on its policy page is saved there for you; if there's none, it's 15 a second
  per host. Set it if `limit` shows we missed one. Past a daily cap nothing is sent.
- **Browser result says `request_queue: off`?** That proxy was started by hand, so
  nothing paces it. Start one with `mitm_lane.py start --program P`.
- **Race tests:** turn on race mode right before the burst, or it goes out one
  request at a time and proves nothing (`race-live-policy`). A script without a
  proxy: `BBH_RACE="double redeem" bbh ...`.
- **429:** the queue holds that part of the site for every agent, then lets one
  request go first. Don't work around it.
- **Waiting is normal.** Give tools a longer timeout or send fewer at once. If a
  tool gives up before its turn, that request is never sent; run it again.
- **Read the `bbh notice:` and `bbh pacing:` lines.** They tell you about a 429
  hold, dropped requests, or that you're off scope. Off scope doesn't block you:
  carry on if it's a step toward an in-scope bug.
- **Not queued:** plain `curl`, system `python3`, scanners like `ffuf` (set their
  rate yourself, `bounty-tools`), and images, styles and scripts a page loads.

Trust the task MITM CA in the isolated browser profile. Search agent history with chromium-test's `scripts/raw_history_search.py` (match metadata and byte offsets; `--capture <flow-file>` for a task flow not yet indexed); never `grep`/`strings` a flow file, which prints session material. Then stop the task-owned listener and securely retain/reject its capture at completion.

## Source vs Replay

A request from Ryushe’s Caido is source evidence only. Rebuild its non-secret shape with the agent’s owned account/session and replay it through the task MITM listener. Label artifacts `source: Ryushe Caido` and `replay: agent MITM`.

## Guardrails

- Never send active agent traffic through Caido or a Caido MCP endpoint unless the agent is executing locally on Abommie.
- Never treat an MCP endpoint as an HTTP proxy.
- Do not use a shared listener without a recorded lease.
- Do not print or store raw cookies, tokens, authorization headers, or private request bodies outside locked-down auth seeds/flow artifacts.
