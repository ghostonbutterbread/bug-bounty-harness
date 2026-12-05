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
- `threat_map.py` — loads every dork finding (was 20) and every scope domain
  (was 10); runs every public-report query (was 4) at Tavily's full page size
  (was 5). Prompt samples stay bounded but now print `showing N of M`.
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

## Tests

New: `tests/test_coverage_cap_contracts.py` (9 cases) pins the pace default,
all-scripts JS discovery, enforced hunter pacing, scan-everything smali with an
honest truncation record, every-dork sweeps with budget reporting, and the full
scope-domain list. Extended `skills/xss/scripts/test_xss_canary_mapper.py` with
the pending-plan and no-budget cases.

Focused run (worktree): `tests/test_coverage_cap_contracts.py`,
`tests/test_script_policy.py`, `agents/test_xss_framework.py`,
`agents/test_rate_limiter.py`, `agents/test_ai_recon.py`,
`agents/test_xss_hunter_signal.py`,
`skills/xss/scripts/test_xss_canary_mapper.py` — 104 passed.
`py_compile` on every touched module; `git diff --check` clean.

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

## Review

Independent review: pending.

## Next

The shared rule belongs in `script-manager` (general-skills-beta); that edit is
on `docs/no-item-caps` in `~/worktrees/gs-no-item-caps` because that repo's beta
checkout holds another task's uncommitted egress work.
