---
name: recon-ry
description: "Use to run Ryushe's recon-ry on Hoster and ingest its outputs into canonical recon directories."
---

# Recon Ry

Use when Ryushe asks to run `recon-ry`, install/check the Hoster recon box, find recon-ry artifacts for a program, or import/index a completed `recon-ry` project into the Ghost bounty pipeline.

This skill is a long-running recon wrapper and directory map. Recon-Ry is the
canonical broad URL/archive collector for `/recon`, including its GAU and
Wayback stages. Start scans and return the PID/log path; do not watch the scan
until completion. When agents need recon data, point them to the recon-ry
project location and artifact map instead of copying bulk output.

## Load Order

1. Read `prompts/recon-ry-playbook.md` — resolve with `bbh --print-command`.
2. Confirm target scope/rate policy from program notes or `/pullscope` artifacts.
3. Use Hoster via `ryushe@hoster` and `~/.ssh/hoster`.
4. Use `agents/recon_ry.py` for start/status/ingest actions.
5. Treat recon-ry project directories as durable recon storage; do not write high-volume output into the findings ledger.

## Commands

Start a remote run and return immediately:

```bash
bbh agents/recon_ry.py start <program> --url <scoped-domain-or-url>
```

`start` defaults to Recon-Ry's `snap` profile (reduced stages; still active
wildcard recon). Request `--profile full` explicitly when its additional stages
are approved. The start command rejects a missing saved scope or out-of-scope
seed host, but its host-granular scope file does not enforce scheme, port, or path on every
request. Read the playbook's mixed-scope preflight before `snap` or `full`, and its
exact-host versus origin/path-limited gate before `exact-urls`. It writes a
project-local `rate_limit.conf` before launch.
Use `--rate-limit-rps` only after checking program policy (the program's own
`rate_limit.conf` still wins when it is lower); use
`--allow-unscoped` only after explicit Ryushe approval.

Authenticated runs are opt-in:

```bash
bbh agents/recon_ry.py start <program> --url <host-wide-approved-url> --profile exact-urls --auth blue --remote-project <hoster-home>/bounties/<program>/exact/<host-key>
```

`--auth <alias-or-color>` resolves through `/account-management` and PwnFox
metadata, stages a locked-down auth seed on Hoster, and only passes auth to
supported active HTTP tools. Credentialed starts require `--profile exact-urls`;
credentialed multi-host `queue` is refused rather than sharing a seed across
hosts. Manual `--auth-seed-file`, repeatable `--header`, and `--cookie` are
available for approved single-host testing; `--auth-header` remains a
compatibility alias. The header-capable profile omits tools without verified
header forwarding (including EyeWitness); its filters are not a universal
request-level egress guarantee. Raw values must not be pasted into chat or
committed. Dry-run output is redacted.

Before launch, the wrapper stages recon seed files into the selected remote
project (`<hoster-home>/bounties/{program}/` by default, or the explicit
`--remote-project` for a permitted exact-host run):

- `<remote-project>/urls.txt`
- `<remote-project>/wild.txt`

`urls.txt` receives exact URLs and exact host/domain entries. `wild.txt`
receives wildcard base domains with `*.` removed.

Both seed files are **read-only inputs** during a run (enforced since recon-ry
`65189ed`): recon-ry routes tool output to a run-local temp copy and never
writes the project `urls.txt` or `wild.txt`. If either file contains deep
discovered subdomains, that came from outside recon-ry and should be treated as
contamination, not as normal state — `wild.txt` holds roots only.

Check remote status/log names:

```bash
bbh agents/recon_ry.py status
```

Ingest a completed Hoster project. Use the `project=` path recorded by that
run: the program root for a broad run, or **each** completed exact-host
project separately. Give each exact-host ingest a distinct `--target` so its
manifest and counts are attributed to that host; the helper does not search
nested `exact/` directories from the program root.

```bash
bbh agents/recon_ry.py ingest <program> \
  --source ryushe@hoster:~/bounties/<program>/exact/<host-key> \
  --target <approved-host>
```

For a broad program-root run, use
`--source ryushe@hoster:~/bounties/<program>` and a separate
program-root target. Never ingest the root as a substitute for a completed
exact-host project; follow `prompts/recon-ry-playbook.md` for the per-host
completion sequence.

## Recon-Ry Project Location

Two different roots; keep them apart. The **canonical artifact store** is the
ingested copy under the program's recon root, which is what other skills read:

```text
<recon_root>/recon-ry/
```

Print `<recon_root>` with
`bbh agents/storage_resolver.py <program> --lane <lane> --key recon_root`.

The **remote working project** on Hoster is where a run executes and stages its
seeds; it is scratch for the run, not the durable location:

```text
<hoster-home>/bounties/{program}/
<hoster-home>/bounties/{program}/exact/{host-key}/  # approved exact-host run
```

Ingest copies the completed remote project into the canonical store. Legacy
local data may still exist at `~/Shared/bounty_recon/{program}/`.

Use the completed run's `project=` path before reading data: the program root
for a broad run, or the recorded `exact/` project for each approved host. Use
**that project's** newest `history/` snapshot for a specific run and its root
files for the latest deduped current state; never substitute program-root data
for an exact-host run.

## Artifact Map

```text
{project}/
├── urls.txt          # all known URLs and exact host/domain seed entries; deduped current state
├── wild.txt          # READ-ONLY roots input: scope wildcard bases, `*.` stripped. Never a tool output.
├── hosts.txt         # host inventory: scope roots + discovered subdomains. Input for URL discovery.
│                     #   (pending: lands with recon-ry `fix/subdomain-enum-all-roots`; before that
│                     #    merges, enum output reaches `urls.txt` via the run-local aggregate)
├── alive.txt         # live HTTP(S) hosts/URLs after probing; primary list for browser/live-map/nuclei follow-up
├── params_raw.txt    # raw parameterized endpoint candidates from discovery tools
├── params.txt        # normalized/deduped URLs with parameters; primary list for XSS, SQLi, SSRF, redirect, IDOR-style endpoint review
├── jsfiles.txt       # JavaScript URLs extracted from parameter/url discovery; primary list for JS/secrets/sink analysis
├── secrets.txt       # secret-scanner findings; treat as sensitive until manually validated and sanitized
├── dorks.txt         # dork/query leads; source-derived candidates, not live facts
├── dirs.txt          # directory/content discovery results when present
├── rate_limit.conf   # per-project rate configuration written by the wrapper
├── history/
│   └── {timestamp}/  # per-run snapshots; newest timestamp is the most recent run
└── screenshots/ or eyewitness/  # visual artifacts when present
```

Recon-ry merges line-based outputs into the selected project's root files
during runs; `history/{timestamp}/` beneath the same project preserves its
snapshots. Separate exact-host projects do not merge into the program root.

## Finding The Latest Data

On Hoster, select the `project=` path recorded by the completed run. For an
exact-host example:

```bash
PROJECT=$HOME/bounties/<program>/exact/<host-key>
ls -1t "$PROJECT/history" | head -1
```

For a broad run, set `PROJECT=$HOME/bounties/<program>` instead.

For legacy local data:

```bash
PROJECT=~/Shared/bounty_recon/<program>
ls -1t "$PROJECT/history" | head -1
```

If `history/` does not exist, read the selected project's root files directly.

## Output Indexing

Ingest writes:

```text
~/Shared/web_bounty/{program}/web/recon/recon-ry/{target}/runs/{YYYY-MM-DD}/{run_id}/
├── command.txt
├── stdout.txt
├── stderr.txt
├── raw/
├── parsed/
└── manifest.json
```

Ingest copies only small result lists into `parsed/`. It never copies `secrets.txt`, `history/` or `eyewitness/` into Shared: `manifest.json` `kept_out_of_shared` records each one's count and its recon-ry source path, so read them in place there.

## Role In The Advanced Recon Baseline

For a permitted `/recon --mode full` baseline or a separately selected deep
recon campaign, launch Recon-Ry with `snap` by default (this mode does not
require Recon-Ry's `full` profile); request `--profile full` explicitly when its
extra stages are justified and approved. Use the approved profile and target
set as the durable broad collector: a wildcard baseline may use one broad run, while
approved exact-host-only scope requires one distinct project per eligible host,
started sequentially after the previous detached run completes. A grant
limited to one origin or path does not authorize that active profile, and any saved path or host-glob (`dev-*.example.com`) exclusion makes the wrapper refuse the whole run (vimeo, epicgames, zooplus, early_warning and krisp after a `/pullscope` re-pull; fail-closed by design). Recon-Ry
already owns GAU/Wayback/archive URL collection and its own aggregate promotion
path; do not start overlapping GAU, Wayback, or archive-URL jobs against the same
scope merely because those tools are available.

After Recon-Ry returns, `/recon` may select only evidence-gap-driven companion
lanes: DNS/IP/certificate correlation for approved wildcard hosts, permitted
service/vhost mapping for attributable assets or declared CIDRs, and modest
target-specific search/dork discovery. Those lanes return candidates to the
parent for scope validation and Recon Bus promotion; they do not change
Recon-Ry profile stages or create competing aggregate files.

Recon-Ry establishes the initial durable baseline. Later browser navigation,
task-scoped agent-proxy observations, new JavaScript hashes, request shapes, and
route/parameter discoveries enrich their owning stores incrementally. Run a
Recon-Ry delta only for a material deployment/scope change, a concrete coverage
gap, or freshness uncertainty—not for every later application discovery.

## File Contracts

Keep these distinct. Collapsing them is what silently zeroed out subdomain
enumeration on epicgames (a deep leaf sorted to line 1 of `wild.txt`, and the
enum stage used `head -n 1` as its only domain).

| File | Direction | Holds |
|---|---|---|
| `wild.txt` | read-only input | scope wildcard base domains, `*.` stripped. Roots only. |
| `hosts.txt` | tool output + input | scope roots plus every discovered subdomain. What URL discovery crawls. |
| `alive.txt` | tool output | hosts/URLs that answered the most recent probe. Never write unprobed discoveries here. |

Do not add a tool whose `outputs:` is `wild.txt`, and do not point a tool's
`required_files:` at `wild.txt` when it wants the full host list.

## Rules

- Treat `recon-ry` outputs as recon artifacts, not confirmed vulnerabilities.
- Promote to the findings ledger only after a separate high-confidence validation step.
- Keep Hoster logs and bulk raw artifacts on Hoster unless Ryushe explicitly asks to archive them elsewhere.
- Prefer root project files for current deduped state; prefer `history/{timestamp}/` for run-specific snapshots.
- Stop before running high-volume recon on a target without explicit scope/rate approval.
- Never bypass the saved-scope check unless Ryushe explicitly approves the target and rate limit.
- Do not treat an IP, ASN, co-hosted domain, historical DNS record, or public
  search result as scope expansion. Preserve unattributed records as labelled
  evidence until current attribution and saved-scope validation permit follow-up.
- Documentation and public code are retrieved later only for a concrete
  endpoint, technology, integration, or behavior-comparison question; they are
  not default broad-collection lanes.
- Auth is never default. It is applied only to active HTTP-capable tools such as
  Katana, httpx/http_fingerprinting, param_recon's Katana path, ffuf, and nuclei.
  Passive recon, DNS/IP enrichment, naabu, nmap/service enrichment, dorking, and
  local filesystem secret scanning remain unauthenticated.
