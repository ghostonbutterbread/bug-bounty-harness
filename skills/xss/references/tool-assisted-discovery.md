# Tool-Assisted XSS Discovery

Read this when you want broad parameter or reflection screening, or an SPA, route-cluster, or authenticated mapping pass: Dalfox, Dursgo, and the BBH `xss_framework.py`/`xss_hunter.py` harnesses.

**Contents:**
- Before the first run
- When to use Dalfox
- When to use Dursgo
- Hybrid agent workflow
- BBH XSS harnesses
- Agent rules

Canonical sources:

- Dalfox: `https://github.com/hahwul/dalfox`
- Dursgo: `https://github.com/roomkangali/dursgo`

Use Dalfox for broad parameter/reflection discovery and Dursgo for route or
browser-rendered mapping, when those are the current questions. Don't put off a
known source-to-sink path for a broad scan. Tool output is triage evidence, not
confirmation; each lead still needs source, sink/context, and browser proof
through the matching XSS lane.

Before running either tool, load `/bounty-tools` for the shared output
directory, manifest, raw/parsed/normalized artifact, rate-limit,
stop-condition, and ingest contract.

## Before the first run

```bash
command -v dalfox || echo "dalfox missing"
command -v dursgo || echo "dursgo missing"
```

Either one missing is an install step, not a blocker:
`bounty-tools/references/tool-install.md` has the packaged installs, the Go
build, the Chrome/Chromium prerequisite for DOM mode, and the verify commands.
Record the tool version and install method in the lane notes, and don't let
install work eat the hunt.

## When to use Dalfox

Dalfox is for parameter-centered discovery:

- Large URL lists from recon, archives, crawlers, or proxy history.
- Hidden parameter mining on routes with few or no visible params.
- Reflection screening before expensive browser or deep payload work.
- Collecting clues about injectable characters, filters, and WAFs.
- Structured JSONL/JSON/TOML/Markdown/SARIF output for a later lane handoff.

Typical command shapes:

```bash
# URL list reflection and parameter mining pass
dalfox scan urls.txt --format jsonl --output dalfox.jsonl

# Pipeline mode with auth or proxy headers
cat urls.txt | dalfox scan --headers "Cookie: session=REDACTED" --format jsonl --output dalfox.jsonl

# Custom payload corpus for a focused route family
dalfox scan urls.txt --custom-payload ~/Shared/word_lists/xss/payloads.txt --format jsonl --output dalfox.jsonl
```

Store output using the `/bounty-tools` run contract:

```text
~/Shared/web_bounty/<program>/web/recon/tools/dalfox/runs/YYYY-MM-DD/<run-id>/
```

## When to use Dursgo

Dursgo is for application-centered mapping:

- Route clusters where forms, links, and endpoints need crawling first.
- SPAs and DOM-heavy surfaces where browser-rendered routes matter.
- Authenticated app areas where cookies, bearer tokens, or custom headers are in
  scope.
- Broad XSS lead discovery with `xss`, `xss-reflected`, `xss-stored`, or
  `domxss`.
- Crawl-only maps with `-s none` to collect endpoints before assigning
  specialist agents.

Typical command shapes:

```bash
# Crawl-only application map
dursgo -u https://target.example -s none -c 5 -d 2 -output-json dursgo-map.json

# Reflected/stored XSS discovery
dursgo -u https://target.example -s xss -c 5 -d 2 -output-json dursgo-xss.json

# DOM-heavy SPA discovery
dursgo -u https://spa.target.example -s domxss -render-js -c 3 -d 2 -output-json dursgo-domxss.json
```

For authenticated runs, use a target-local `config.yaml` with sanitized notes.
Never write real credentials or long-lived tokens into shared docs; save only
artifact paths and credential references.

Store output using the `/bounty-tools` run contract:

```text
~/Shared/web_bounty/<program>/web/recon/tools/dursgo/runs/YYYY-MM-DD/<run-id>/
```

## Hybrid agent workflow

Tools map broadly; agents reason deeply.

1. Start from existing recon, URL ingest, proxy history, or live-map artifacts.
2. Use Dalfox when the unknown is "which params reflect or accept dangerous
   characters?"
3. Use Dursgo when the unknown is "what routes, forms, browser-rendered pages,
   or authenticated surfaces exist?"
4. Keep the raw run, write `manifest.json`, and normalize URL-like output the
   way `/bounty-tools` says.
5. Turn tool output into route packets: full URL, method if known, params,
   source clue, sink/context clue, auth state, WAF/filter clue, tool output
   path.
6. Hand packets to `reflected-xss`, `stored-xss`, or `dom-xss` agents.
7. Agents map from each lead themselves instead of trusting the tool finding:
   resend inert markers, classify source/sink, inspect the browser-rendered DOM
   where needed, choose payload families, and stop when the boundary is clear.
8. Mark tool-only results `Potential`; mark `Confirmed` only after browser or
   equivalent execution proof.

For a long-running XSS mapper, `/bounty-tools` owns its bounded startup check.
The first useful result should identify an input/source, observed
representation, plausible render/sink context, and transform or defense state;
otherwise classify it as discovery-only. A source and sink mentioned in the
same static bundle are not a proven data-flow edge. A reflected marker alone
isn't browser execution proof, and the selected XSS lane still owns the
source-to-consumer and browser verification decision.

Good packet shape:

```json
{
  "tool": "dalfox",
  "program": "target",
  "url": "https://target.example/search?q=test",
  "method": "GET",
  "params": ["q"],
  "source_clue": "query param reflected",
  "sink_clue": "HTML attribute candidate",
  "auth_state": "anonymous",
  "filter_clue": "quotes encoded, angle brackets reflected",
  "output_path": "raw/dalfox.jsonl",
  "next_lane": "reflected-xss",
  "status": "Potential"
}
```

## BBH XSS harnesses

Use `agents/xss_framework.py` for a broad reflected/stored/DOM pass, or
`agents/xss_hunter.py` for a narrower parameter-focused pass. Check their
current CLI flags in the selected checkout and keep scope bounded. Neither
harness caps how many parameters, scripts, or payloads it covers; pace is the
bound, and both default to the host ceiling: `xss_framework` reads and sends
payloads at 15 rps (`--rate-limit` / `--payload-rate`), and `xss_hunter`, which
injects on every request, defaults to 15. Lower a rate for a program that
publishes a smaller limit or an authenticated/fragile flow; raising one above a
published limit is out of scope.

```bash
bbh agents/xss_framework.py --target 'https://target.example/search?q=test' --program target --mode full
bbh agents/xss_hunter.py --target 'https://target.example/search?q=test' --program target --depth deep

# A program that publishes 2 rps:
bbh agents/xss_framework.py --target 'https://target.example/search?q=test' --program target --mode full --rate-limit 2
```

A harness result from an HTTP response is a reflection/candidate signal, not
browser execution; `confirmed` is set only after `--browser-verify` sees a
dialog. Entity-escaped payloads aren't intact markup reflections. Discovered
parameters keep their route, so review each candidate URL and scope before any
follow-up. Run `xss_framework.py --browser-verify` (or the lane's browser check
for `xss_hunter.py` output) on every in-scope candidate the harness emits before
the run pivots; when the browser slot is unavailable, record each one as
`Likely` with the rendered check owed. A harness lead still needs the selected
lane's source-to-consumer and browser proof. Don't run a broad harness just to
put off a vector that's already warm. Read the status line first: exit 2 with
`not measured` means the target never answered, so zero candidates says nothing,
and `incomplete` names what was refused or could not be read.

## Agent rules

- Don't treat Dalfox or Dursgo findings as final reports by themselves.
- Don't run broad `-s all` Dursgo scans on large live targets by default; scope
  by route cluster and scanner.
- Keep concurrency and depth conservative unless Ryushe explicitly asks for a
  broad run.
- Use full URLs in notes and reports.
- Keep auth states separate: anonymous, owned user A, owned user B, admin, or
  unknown.
- Record install/version, command/config, output file, rate/depth/concurrency,
  and stop reason in the resolved canonical Attempts stream
  (`<lane>/attempts/_runs/<run-id>/attempts.jsonl`) or `summary.md`.
