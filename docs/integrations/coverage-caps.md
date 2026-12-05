# Integration dossier: fix/coverage-caps

- Task: remove built-in item caps from BBH scripts; bound volume with pace
- Kanban: no card (task came straight from Ryushe; AGENTS.md requires none)
- Worktree: `~/worktrees/bbh-coverage-caps`
- Branch: `fix/coverage-caps`
- Base (origin/beta): `465c55dd`
- Merge target: beta

## Why

Ryushe: scripts must never cap how many items they find; rate limiting is the
control for high-volume work, default 15. An audit of the 597 tracked scripts
found the inverted pattern in the hunting path: hard count caps on discovery,
and in two places (`xss_hunter`, `ParameterDiscovery`) no pacing at all. A
capped run reports success in the same words as a complete one, so the loss is
invisible.

## What changed

Caps removed (every discovered item is now processed):

- `agents/xss_framework.py` — JS params read every `<script src>` (was 15) and
  DOM analysis every JS file (was 20); WAF variants keep every bypass payload
  (was 5 per category); the Wayback CDX query no longer sends `limit=500`.
  `ParameterDiscovery` and `DOMTester` now pace their loops, which they did not
  before; `_fuzz_params` paces its 78-word sweep.
- `agents/xss_hunter.py` — `_extract_script_urls` returns every script (was 10)
  and the configured `--rate-limit` is now actually enforced, on the main
  request path and the JS loop. It was stored and ignored.
- `agents/subdomain_agent.py` — parses every collected JS file (was 100) using a
  new target limiter (`SUBAGENT_TARGET_RPS`, default 15). Third-party recon
  providers keep their own slow limiter (`SUBAGENT_RPS`, default 5).
- `agents/google_dorker.py` — `run()` has no dork budget by default (was 50),
  Brave pages through the whole result set at its 20-per-page maximum (was one
  10-result page), and both HTML parsers keep every parsed result (was 10).
  A passed budget now reports `stopped_early` and `dorks_unrun`.
- `agents/ai_recon.py` — every generated dork is executed (was 20), the
  Perplexity fallback batches 10 dorks per prompt instead of dropping the rest,
  Tavily asks for 20 results per query (was 5), and the report lists every dork.
- `agents/apk_analyzer.py` — `scan_smali` scans every smali file (was 500) and
  reports every pattern hit per file (was 3). The result span now carries
  `files_total`, `files_unscanned` and `truncated`.
- `agents/xss_types/webhook.py` — tests every payload (was 6) against every
  discovered endpoint (was 5), paced.
- `agents/xss_bypasses/postmessage.py` — reads every `<script src>` (was 5) and
  builds PoCs from every payload (was 4), paced.
- `agents/hunter_memory_adapter.py` — ingests every attempt and claim row
  (was 100 each).
- `agents/js_analyzer.py` — `summarize_provenance` keeps every deduplicated
  pointer (was 50, and 100 related requests).
- `program_config.py` — keeps every parsed in-scope domain (was 20).
- `threat_map.py` — loads every dork finding (was 20) at Tavily's full page
  size (was 5). Prompt samples stay bounded but now print `showing N of M`.
  Two `[:N]` slices here were cosmetic and are noted as such: `queries[:4]` cut
  a hardcoded 4-element list, and `run_threat_map`'s `domains[:10]` feeds only
  a `print` count and a parameter `fetch_public_reports` never reads — removing
  them changed no behaviour.
- `scripts/research_map.py` — `query --limit 0` (the new default) returns every
  matching card; the old default returned 8 and `--limit 0` was rejected.
- `skills/xss/scripts/xss_canary_mapper.py` — `--max-requests` defaults to `0`
  (no budget, was 20). A budget that stops the run writes the unsent plan to
  `pending_requests.jsonl`; the file is always written, empty when nothing is
  left. Silent-program pace is now 1/15s (was 0.5s).

Pace owner: `agents/rate_limiter.py` gains `DEFAULT_TARGET_RPS = 15.0` /
`DEFAULT_TARGET_BURST = 30`, carrying the `bounty-tools` ceiling of
`min(program_rate_limit, 15 rps)`. `create_http_limiter`'s unknown-program
default moves 5 → 15 rps; the `hackerone`/`bugcrowd` platform-API entries stay
at 2 rps. `program_config.ProgramConfig.rate_limit_rps` defaults to the same
constant (was 5.0) and a published program limit still wins.
`config.env.example`'s `DEFAULT_RATE_LIMIT` is 15 (was 10).

Policy: `SCRIPT_POLICY.md` § Coverage-Preserving Resource Safety gains
"Pace bounds volume; item counts do not" — an explicit, mechanically checkable
requirement, with the opt-in-budget-plus-pending-artifact shape and the list of
limits that are *not* item caps (body bytes, concurrency, timeouts, loud
refusals, labelled samples, documented crawl stop conditions).

## Review round 2 (independent review of 8f585d89)

An independent reviewer read the whole diff and found five defects worth
blocking on. Fixes, in its ranking:

1. **Uncapped Wayback CDX could return fewer params than the old cap** — an
   unbounded `resp.json()` plus `except Exception: return found` meant one slow
   or large response produced *zero* params, silently. `_fetch_wayback` now uses
   the CDX pagination API: `showNumPages` then every `page`, so one response is
   bounded by `pageSize` while every archived URL is still read. A failed page,
   or a pagination API that does not answer, prints a warning and is listed in
   `ParameterDiscovery.partial_sources`; the fallback request is explicitly
   bounded and announced as partial.
2. **Payload-bearing phases must not run at the host ceiling** — `bounty-tools`
   keeps authenticated and fragile flows at 1-3 rps, and the first commit moved
   `XSSScreener`/`ReflectedTester`/`StoredTester` from 1.0 to 15.0. New
   `rate_limiter.DEFAULT_PAYLOAD_RPS = 3.0`: reading the app uses `--rate-limit`
   (15), payload-bearing and stored phases use `--payload-rate`
   (`min(--rate-limit, 3)`). The same split applies in `webhook.py`.
3. **Pacing now goes through `agents/rate_limiter.py`**, as this branch's own
   policy clause requires — `ParameterDiscovery`, `DOMTester` and `XSSHunter`
   used a bare `time.sleep`, so they had no 429/`Retry-After` backoff and no
   per-host bucket. They now use the limiter (sleep stays as the fallback when
   `rate_limiter` is not importable) and call `adapt_to_response`.
4. **`scan_smali` could stall on one file** — `setJavaScriptEnabled\(Z\)V.*addJavascriptInterface`
   with `re.DOTALL` is quadratic: I measured 2.11s at 200KB and 8.28s at 400KB,
   the reviewer 1.41s and 5.59s rising to 92.13s at 1.6MB.
   The gap is now bounded (`.{0,4000}?`, which also matches the rule's "same
   method" intent): 0.14s at 200KB, 2.58s at 4MB, linear. A file over
   `--max-file-bytes` (4MB default) is refused loudly and named in
   `oversized_skipped`. Identical (file, line, rule) hits dedupe.
5. **Brave control flow and quota** — the pagination rewrite had made a
   successful empty page fall through to scraping DuckDuckGo once per dork
   (hundreds per run). A 200 now returns its results, empty or not. Brave is
   quota-metered, so it gets its own 1 rps provider limiter (new
   `rate_limiter._API_LIMITS` entry) rather than a target pace, and a refusal is
   recorded in `stats["provider_errors"]` instead of silently changing source.

Also fixed from the same review: `webhook.discover_endpoints` probed a random
impossible path and compares against it, so an SPA catch-all no longer turns all
14 path hints into "endpoints" (that cap was masking a weak predicate, and
removing it would have meant 126 payload POSTs at non-webhook pages); every
payload POST and delivery read is paced individually rather than once per pair;
`ai_recon`'s Perplexity batch loop is paced like its Tavily sibling and a
`max_dorks` budget now records `report.dorks_unrun`; `hunter_memory_adapter`
bounds the *error strings* it returns (20 plus a count) while still ingesting
every row; `threat_map.py` constants moved out of the import block and a
pre-existing doubled-brace f-string two lines from an edited line now prints the
snippet instead of the expression.

The reviewer also proved by mutation that three of the first round's tests
pinned nothing: deleting `XSSHunter._pace()` and restoring `--max-requests 20`
both left the suite green. `tests/test_coverage_cap_contracts.py` now asserts
that the main request path and the JS loop each pace once per request, that
discovery and DOM analysis pace every fetch, that the limiter (not a sleep) is
the pacer, and that every module's literal pace fallback equals the canonical
value; the canary-mapper case uses 25 rows (> the old default of 20) and asserts
the parser default is 0.

Escalated, not fixed here: `threat_map.py:43` carries a live-format Tavily API
key as a committed `os.getenv` default, on `beta` and in history. Recorded in
`BUGFIXES.md`; it needs rotation at the provider, which is Ryushe's call.

## Tests

New: `tests/test_coverage_cap_contracts.py` (33 cases) pins the pace default,
all-scripts JS discovery, enforced hunter pacing, scan-everything smali with an
honest truncation record, every-dork sweeps with budget reporting, and the full
scope-domain list. Extended `skills/xss/scripts/test_xss_canary_mapper.py` with
the pending-plan and no-budget cases.

Round 3 verification. Focused set: 115 passed (98 before the new cases). Mutation checks I
ran myself on 11 reverts of the fixed behaviour — the pagination call, the
zero-page branch, the Brave `answered` flag, the smali gap bound, the webhook
baseline, webhook payload pacing, the saved `partial_sources`, the hunter's
injection default, the payload phases' class defaults, the hunter's `_observe`,
and a drifted pace literal: **all 11 caught**. Before the new cases, the first
seven of those reverted with the suite still green, which is how the reviewer
found them. End to end on a real local HTTP server: discovery read 31 of 31
requests at 14.5 rps and DOM analysis the same, while `XSSScreener` at its
default sent 7 requests at 2.6 rps — the read/payload split working on live
sockets, not in a mock. `--help` is clean on all five changed CLIs.

Focused run (worktree): `tests/test_coverage_cap_contracts.py`,
`tests/test_script_policy.py`, `agents/test_xss_framework.py`,
`agents/test_rate_limiter.py`, `agents/test_ai_recon.py`,
`agents/test_xss_hunter_signal.py`,
`skills/xss/scripts/test_xss_canary_mapper.py` — 125 passed.
`py_compile` on every touched module; `git diff --check` clean.

Touched-area sweep, run on this worktree and on the untouched base checkout
with the same selection and `-p no:randomly`: 2988 passed, 10 failed. The
failure sets match the base's except two, both checked individually on the base
checkout and failing there too: `agents/test_manual_places_to_hunt_skill.py`
(pre-existing, and only selected once the sweep's filter widened) and
`agents/test_report_source_cli.py`, which fails because a fresh worktree has no
`.venv`. No regression is attributable to this change.

Pre-existing failures on the base, not caused by this change:
`tests/test_skill_hygiene.py::test_skill_size_does_not_regress` (already in
`BUGFIXES.md`) and `agents/test_proxy_reconcile_regressions.py` (3 cases, added
to `BUGFIXES.md` by this branch). The broad `-k` sweep's 264 failures reproduce
identically on the base and are the test-ordering pollution already recorded in
`BUGFIXES.md`; one extra worktree-only failure
(`agents/test_report_source_cli.py`) is the missing `.venv` in a fresh worktree.

## Not changed, deliberately

Prompt-context and display samples that keep the full set in the artifact:
`agents/shared_brain.py`, `agents/app_mapper.py` agent packets,
`agents/apk_team.py`, `agents/brainstorm.py`, `agents/zero_day_team.py`
(`patterns[:6]`), `agents/retard_collaboration.py`. Response-body and field
byte caps. Concurrency caps (`MAX_PARALLEL_AGENTS`). Loud refusals
(`scope_validator.CLASSIFY_MAX_TARGETS`). The documented crawl stop condition
`autonomous_recon.CRAWL_URL_LIMIT`. Datastore query `--limit` defaults that page
(`agents/coverage.py`, `agents/map_store.py`, `agents/url_ingest.py`,
`agents/bounty_notes.py`, `agents/error_store.py`, `agents/blockers.py`) —
worth a follow-up pass to confirm each exposes a total or cursor.

End-to-end (real entry points, local only): a 30-script page served from
`127.0.0.1` — `ParameterDiscovery._extract_from_js` fetched 30 of 30 in 2.06s,
i.e. paced at 15 rps, not truncated. `research_map.py query` returns all 12
indexed cards by default and 3 with `--limit 3`. `ProgramConfig.load` over the
real `~/Shared/web_bounty` tree: unpublished programs resolve to 15 rps, and
`krisp`, which publishes 5 rps, still resolves to 5. `--help` on each changed
CLI shows the new defaults. Not exercised live: Wayback CDX paging, Brave,
Tavily and Perplexity (no external calls were made from this task).

## Review round 3 (re-review of the corrections)

The same reviewer re-read `8f585d89..ccfdd2eb` and confirmed all five blocking
findings resolved, nothing newly broken, and the four mutations it had asked for
now caught. It then listed six residuals, one of them live-traffic safety. All
six are fixed here:

1. **`xss_hunter` was still injecting at 15 rps.** It is a pure injection tool —
   every request it sends carries a payload — so `--rate-limit` now defaults to
   `DEFAULT_PAYLOAD_RPS`. Two of three payload-bearing tools had the split; this
   was the third.
2. **A Brave quota refusal mid-pagination returned a truncated set unlabelled.**
   `provider_errors` is now appended before the `answered` return, with
   `partial` and `results_before_refusal`, so a 429 on page 1 is reported
   instead of reading as a clean run.
3. **`pages == 0` from the CDX pagination API returned nothing silently.** Zero
   is not evidence of an empty archive, so it takes the same bounded fallback as
   an unavailable count and records `wayback:zero-pages`.
4. **`partial_sources` never reached an artifact.** The saved report now carries
   it, so a later agent reading the JSON can tell "nothing there" from "we could
   not see all of it".
5. **The payload phases had pace but no backoff.** `XSSScreener`,
   `ReflectedTester` and `StoredTester` now pace through the limiter and call
   `adapt_to_response`, like the read loops. Pacing also moved from the loop to
   each request site, so a phase that sends two requests per iteration paces
   twice. One `_PacedPhase` base class now owns pace and 429 adaptation for all
   five phases instead of three near-copies.
6. **The fixes were undefended.** See Tests.

Also from that round: the landing-page fetch in discovery and DOM analysis is
paced and observed (it is the response most likely to carry the first
`Retry-After`); Wayback paces on `create_api_limiter("web.archive.org")` and
Tavily/Perplexity on their own new provider entries, rather than on a target
pace; the scraping limiter no longer double-paces the Brave API path; webhook
reports how many path hints its catch-all baseline suppressed; the smali rule's
evidence line says "within 4000 chars" rather than claiming "same method", which
the regex approximates; and the pace-literal test no longer breaks on a trailing
comment, counts a second literal in the same file, and asserts its own sweep
found at least 8.

Two reviewer notes recorded rather than acted on: `WEBHOOK_PAYLOADS`'
`WebhookXSS` and `PostMessageBypass` still have no caller anywhere in the repo,
so their behaviour is pinned only by the new tests; and `hunter_memory_adapter`'s
claim loop has its `except` outside the `for`, so one bad claim row still aborts
the rest — pre-existing, now in `BUGFIXES.md`.

## Round 5 (the per-host halving, and round 4's remaining notes)

Round 4 returned "mergeable as-is" and verified the `_PacedPhase` refactor by
instrumentation (no pace dropped, none doubled, no call count changed; where it
changed it went up, and in both those places the old code was under-pacing).
It raised one new defect, two leftovers and one measurement note. Fixing the
measurement note turned up the branch's own worst self-throttle:

- **`wait_for_host` halved the configured rate, so "default 15" meant 7.5.**
  `_host_bucket` created each per-host bucket at `max(rps / 2, 0.5)`, so a
  single-host run — the normal case for one program — delivered half the rate
  its config, help text, `SCRIPT_POLICY.md` and this file all advertise. The
  ceiling `bounty-tools` publishes is *per host or app area*, so the per-host
  bucket now carries the configured rate and the global bucket bounds the total
  across hosts. **This raises outbound rate against a single host from 7.5 to 15
  rps** (and payload phases from 1.5 to 3), which is what the config always
  said. One line in `_host_bucket` reverts it.
  How a published limit actually wins, stated precisely because the first
  version of this paragraph got it wrong: a caller has to thread it in
  (`--rate-limit`, `ProgramConfig.rate_limit_rps`). `_PROGRAM_DEFAULTS` holds
  only `default`, `hackerone` and `bugcrowd`, so `create_http_limiter("krisp")`
  returns 15 even though krisp publishes 5 — and `create_http_limiter` has no
  production caller at all, so both its 10→15 default and this per-host change
  are inert through it. Every live pace comes from a tool's own
  `RateLimiter(...)`. `agents/subdomain_agent.py` is the one host-paced caller
  that never consults a published limit; it reads `SUBAGENT_TARGET_RPS`.
  While there: `_set_rate` now propagates to existing host buckets. Before, a
  429 backoff reached only the global bucket, so an already-created host bucket
  kept its pre-backoff rate; for a *lowering* the global bucket still bound the
  result, so that half was latent.
- **Adaptation can only lower the rate now.** `adapt_to_response` sets the rate
  from `X-RateLimit-Limit`, which is a *target-supplied* header, and nothing
  clamped it: measured on the previous commit, one `X-RateLimit-Limit: 999999`
  took a 15 rps limiter to **13,333 rps**, and a program publishing 2 rps to 80.
  The halved, un-propagated host bucket had been the only thing holding that
  back, and the fix above removed both halves of that accidental clamp at once —
  so an in-scope target, or anything on the path, could have made BBH speed up
  without limit, against the clause this branch itself added. `_set_rate` now
  takes `min(new_rate, self._configured_rps)`. Backoff still works: three
  consecutive 429s take 10 rps to 5 on both buckets. The root cause predates
  this branch; what is new is that per-host traffic would have followed it.
- **The per-host burst stays narrower than the global burst.** The first version
  of the fix set host capacity to the full `burst`, which both doubled the
  opening burst (15→30 reads, 3→6 payloads) and left the host bucket imposing no
  constraint at all on a single-host run. Capacity is `burst // 2` again: the
  rate carries the ceiling, the burst does not widen with it.
- **`subdomain_agent`'s JS loop had pace but no backoff** — it is not one of the
  files that call `adapt_to_response`, so a 429 only metered it. It observes its
  responses now.
- **A Brave transport error mid-pagination discarded the pages that had
  succeeded** and fell back with nothing recorded — the same shape as the 429
  case fixed in round 3, left open for a reset or read timeout, which is likelier
  across a 10-page sweep over 107 dorks. It now records
  `status: "error:<ExceptionName>"`, keeps the collected results and marks them
  partial.
- **`_adaptive_bypass` was a sixth payload loop outside the pace system**: its
  baseline request had no pace and no observe at all, and its variants used a
  bare sleep with no backoff — in a loop that runs *only* after a WAF block has
  been detected, i.e. when the target is already pushing back. `XSSFramework` is
  now a `_PacedPhase` itself and that loop paces and observes like the rest.
- **Two pace sites were still undefended**: deleting `self._pace(url)` from
  `XSSScreener._fetch` or `StoredTester._find_render` left the suite green,
  because the payload-phase assertions tested truthiness, not counts. They
  assert counts now.
- Minor, from the same round: `webhook` paces with `wait_for_host` like the rest
  instead of `wait()`, and `DOMTester` uses the inherited `_observe` instead of
  an inline `adapt_to_response`.

One consequence of the clamp, stated here so that whoever later wonders why a
run never speeds up finds the answer: **nothing in the codebase can raise a
limiter's rate.** The header path was the only upward caller and it is clamped,
and there is no public setter. If a provider ever publishes a higher allowance
than we construct with, we will not take it — going faster means constructing
faster (`--rate-limit`, `--payload-rate`, `ProgramConfig.rate_limit_rps`,
`SUBAGENT_TARGET_RPS`). For a bounty tool that is the right default, and it is
what the clause this branch added asks for.

Round 5 was reviewed in turn; its one blocking finding — the unclamped
target-driven rate raise — is the second bullet above, and the burst and
`subdomain_agent` points are the ones after it. Verified for this round: focused
set 125 passed; the clamp holds at 15 and at a program's 2 rps while three
consecutive 429s still lower both buckets; 6 mutation reverts of round 5's
fixes, all caught; a 4-thread concurrency test (now in the suite) and an
18-thread stress run by the reviewer over 130k adapt calls, neither deadlocking.

Measured again on the local server, with enough requests to pass the burst:
121 read requests in 6.07s and 31 payload requests in 8.34s. Those averages
(19.9 and 3.7 rps) are above the configured rates because a token bucket starts
full: 30 free then 15/s sustained, and 6 free then 3/s. The arithmetic matches
to a hundredth of a second, so what is configured is what is delivered — which
was the point of the halving fix. Round 4's note that the earlier 31- and
7-request runs were burst-dominated was right.

## Review

Independent review: four rounds with the same reviewer. Round 1 against
`8f585d89` returned "accept with fixes" (five blocking findings). Round 2 against
`ccfdd2eb` confirmed those fixed, nothing newly broken, 1344 tests passing, and
listed six residuals. Round 3 is this branch tip. The reviewer's evidence
included a base-checkout run proving the new cases failed pre-change, and 11
mutation tests; its figures for the old quadratic smali pattern were 1.41s at
200KB, 5.59s at 400KB, 23.45s at 800KB and 92.13s at 1.6MB (the numbers quoted
earlier in this file as the reviewer's were mine). Round 4 against `129749d3`
returned "mergeable as-is" with one new defect and three notes, all fixed above;
it verified the refactor by instrumenting pace and request counts per phase, and
compared all 18 smali patterns across commits by AST (identical). Round 5 is
this tip. Mutation evidence across rounds: 11 reverts caught at round 3, the two
survivors it found at round 4 now caught, and 6 more on this round's fixes — all
caught.

## Next

The shared rule belongs in `script-manager` (general-skills-beta); that edit is
on `docs/no-item-caps` in `~/worktrees/gs-no-item-caps` because that repo's beta
checkout holds another task's uncommitted egress work.
