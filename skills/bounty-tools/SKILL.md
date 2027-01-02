---
name: bounty-tools
description: "Use when running external tools (nmap, ffuf, nuclei, httpx, katana...) so outputs land canonically."
---

# Bounty Tools

Use this skill before running external security tools for recon, mapping,
fuzzing, probing, or vulnerability-lane discovery. It owns the common run
contract: output directory, run metadata, raw artifacts, parsed artifacts,
rate/concurrency defaults, stop conditions, and ingest handoff.

## When To Load

Load `/bounty-tools` whenever an agent will run a tool such as:

- network and service discovery: `nmap`, `naabu`, `httpx`
- content and parameter discovery: `ffuf`, `dirbuster`, `gobuster`, `arjun`
- crawlers and URL collectors: `katana`, `gau`, `waybackurls`
- vulnerability helpers: `dalfox`, `dursgo`, `ssrfmap`, `nuclei`, `sqlmap`
- any custom script that emits reusable recon, fuzz, or mapping artifacts

Specialist skills still own their proof standards. `/bounty-tools` only
standardizes tool execution and artifact handling.
If implementing an adaptive scheduler rather than operating an existing tool,
load `/adaptive-rate-control` for bucket-local controller design and tests;
this skill's published rate ceiling and live stop rules still govern runs.

## Required Preflight

1. Resolve `program`, `family`, and `lane`. For normal web bounty work, use:
   `family=web_bounty`, `lane=web`.
2. Read `prompts/bounty-tools-playbook.md` — resolve with `bbh --print-command`.
3. Check program scope, auth state, and interpreted rate limits before live
   traffic.
4. Pick a bounded tool goal, target, and stop condition.
5. For tools emitting reusable URL-like recon data, use `tool-run <program> --
   <command>`: run root, manifest, and promotion are handled consistently.
6. A missing tool is an install step, not a blocker: `references/tool-install.md`.

## Long-running startup qualification

Before committing a substantial scanner, crawler, mapper, or custom-tool run,
name the expected **first useful signal**, not just a PID: a baseline/error,
relevant output row, or an observable source-to-consumer edge for the selected
tool. Preflight its actual executable, nonempty scoped input, output directory,
effective rate/concurrency, auth reference when needed, and dependencies in
the interpreter that will run it. Use an available offline fixture or dry plan;
record its absence rather than claiming a passing test. A failed preflight
blocks that run until repaired.

Where the selected runner exposes safe early logs/output, inspect the first
bounded work item and decide whether to continue, repair, narrow, or stop.
Do not send an extra live control request merely to satisfy this checkpoint.
`tool-run --first-output-timeout <s>` stops a run that writes no result row in
time, and it flags an exit-0 run with no rows as `suspect-empty`, which is not a
negative. Read `references/scanner-pitfalls.md` (httpx, subfinder, ffuf, wpscan,
DNS under VPN) before a sweep. Detached runs need approved Hoster supervision.
Receipt questions: `prompts/bounty-tools-playbook.md`; specialists own proof.

## Canonical Run Root

Default web run root:

```text
~/Shared/web_bounty/<program>/web/recon/tools/<tool>/runs/YYYY-MM-DD/<run-id>/
```

Tool-level cumulative root:

```text
~/Shared/web_bounty/<program>/web/recon/tools/<tool>/global/
```

Cross-tool service inventory:

```text
~/Shared/web_bounty/<program>/web/recon/services/
```

Cross-tool aggregate front door: query it through Recon Bus, which resolves
`$HARNESS_SHARED_BASE`:

```bash
bbh scripts/recon_bus.py query <program> --artifact <urls|alive|params|params_raw|jsfiles|dirs|hosts|wild> --format path
```

Use the same pattern for other families/lanes:

```text
~/Shared/<family>/<program>/<lane>/recon/tools/<tool>/runs/YYYY-MM-DD/<run-id>/
```

## Required Run Files

Every tool run should write:

- `manifest.json` — tool, version, command, target, scope/rate source, paths,
  status, started/finished timestamps, and counts.
- `command.txt` — exact sanitized command and working directory.
- `raw/` — original tool output, unmodified.
- `parsed/` — parsed JSONL/CSV/TXT extracted from raw output.
- `normalized/` — normalized URL/host/param lists ready for ingest.
- `summary.md` — what ran, why, rate/concurrency, findings/leads, stop reason,
  and next handoff.
- `handoff.json` — optional route packets for specialist agents.

Never store live cookies, bearer tokens, passwords, API keys, private headers,
or full sensitive proxy dumps in these artifacts. Use credential references and
sanitized command examples.

## Rate And Scheduling Defaults

Program policy wins: use the published program rate limit, lower or higher than
`15 rps`; if silent, `15 rps` is the default maximum live HTTP budget for the
host or app area—a bound to adapt below, not a target.

- default ceiling: published `program_rate_limit` if any, else `15 rps`, per host or app area,
  shared by every live agent/process on it; three concurrent agents split it (~5 rps each), never 15 each.
  Task proxies, `bbh` scripts and `bbh curl` split it by themselves (`agent-proxy`); for scanners, set each one's share
- default scheduler: one noisy live tool at a time per host or app area; a sweep left running (tmux, or past a tool timeout) still holds it, so send no other target traffic until it ends
- separate root domains or clearly independent app areas may run in parallel when each has its own rate budget and run root
- passive/offline parsers can run in parallel because they do not touch the target
- stable read-only or payload-probe loops may use the ceiling, signed in or not; state-changing or fragile flows start at `1-3 rps`, and from there you can raise the rate as you see fit, up to the ceiling; slow below it on app pressure
- fuzzing tools: set explicit flags such as `ffuf -rate <rps>`
- crawlers: depth `1-2`, concurrency `1-3` until the map proves safe
- `nmap`: avoid aggressive timing; use scoped hosts and non-disruptive scripts

Use a run lock before starting live target traffic:

```text
~/Shared/<family>/<program>/<lane>/recon/tools/.locks/<host-or-area>.lock
```

`tool-run --lock <host-or-area>` holds that lock (flock) for the whole run and
refuses with the holder's run dir (exit 75) while another run holds it, or waits
with `--lock-wait`. The kernel frees it on exit, so no stale lock remains.

Do not stop on a single noisy response. Slow down, add better scoping, or switch
mode when appropriate. Stop and report when the run hits a repeated-block
threshold: persistent `429`, CAPTCHA, WAF/bot challenge, account friction,
elevated `5xx`, or messy responses that make hundreds of requests produce no
usable signal. Record what was tried, whether cookies/headed mode/proxy context
would likely help, and the recommended next step. Route WAF/rate behavior to
`/waf` or ask Ryushe before continuing.

## Ingest Handoff

After preserving raw output:

1. Prefer `tool-run <program> -- <command>` for spawned tools. The wrapper
   creates the canonical run root, captures stdout/stderr, writes a manifest,
   and promotes known output files when the command exits successfully. Plain
   stdout is kept but not promoted, and `promoted` in the manifest says so.
2. Write URL-like artifacts into `normalized/` using known names such as
   `urls.txt`, `alive.txt`, `params_raw.txt`, `jsfiles.txt`, `hosts.txt`, and
   `dirs.txt`. Treat `params_raw.txt` as the only canonical parameter write
   target; `params.txt` is regenerated from it with URO.
3. For immediate agent discoveries, run `scripts/recon_bus.py append` so new
   URLs, alive URLs, params, JS URLs, dirs, and hosts land in the aggregate
   store without waiting for a full tool run. Values outside saved scope are left
   out and the rest goes in; read `quarantined` in the output for how many and where.
4. For completed tool run directories that were not launched through
   `tool-run`, run `scripts/recon_bus.py promote-run <program> --run-root
   <run-root>`. For long-running or delayed jobs, use
   `scripts/recon_bus.py watch-runs <program> --root <recon-or-tool-root>`.
5. Keep tool-specific global files under `tools/<tool>/global/`, except
   service and port facts. Normalize producer-owned port facts from tools such
   as `naabu` into `recon/services/ports.*`, then append/dedupe those same rows into
   `recon/aggregated/ports.*` so target scoring and agents have one front-door inventory.
   `promote-run` recognizes `ports.txt`, `ports.jsonl`, and `naabu.jsonl` and performs both writes.
6. Use specialist lanes for validation and findings. Tool output alone is not a
   confirmed vulnerability.

## Related Skills

- `references/recon-maintenance-automation.md` — **proposed, offline-review-only**
  design gates for future recurring recon; no implemented scheduler or live
  activation follows from this reference.
- `/url-ingest` — triage large URL lists, narrow scope, queue agent review, and
  answer whether a URL or parameter has already been inspected for a given
  lane, skill, or test family.
- `/bounty-notes` — durable notes, scratch artifacts, hypotheses, and handoffs.
- `/use-wordlists` and `/fuzz` — wordlist composition and fuzz campaign rules.
- `/waf` and `/error-triage` — rate-limit, WAF, CAPTCHA, and block handling.
