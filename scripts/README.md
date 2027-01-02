# Harness Scripts

Cross-skill BBH command-line helpers live here. The repository-specific
placement and maintenance owner is [`../SCRIPT_POLICY.md`](../SCRIPT_POLICY.md).
Before adding another script, search this index, the linked skill indexes below,
and established `agents/` modules.
For invocation and lane resolution, follow the canonical owner in
[`../agents/index.md`](../agents/index.md) and
[`../docs/bbh-launcher.md`](../docs/bbh-launcher.md).
The examples below use the checkout-local `scripts/bbh` shim so feature-worktree
verification executes that checkout. Installed skill commands must use
`bbh <repository-relative-path> ...` as required by the canonical launcher
guidance; do not copy the checkout-local form into a skill.

Script output follows
[`../docs/executable-harness-template.md`](../docs/executable-harness-template.md):
deterministic mechanics are reusable, but regexes, signatures, classifiers, and
hardcoded lists are non-exhaustive seeds unless a closed input universe and
complete parser are proven. Agents inspect cited evidence and keep unknowns
open. If a script emits no coverage declaration, treat it as
`exhaustive: false`; missing metadata never upgrades confidence.

Before running verification commands, create this checkout's dependency
environment with `./setup.sh --install-python-deps`. The commands below use that
checkout-local interpreter.

## Skill-owned script indexes

- [Account Management](../skills/account-management/scripts/README.md)
- [Agent Audit](../skills/agent-audit/scripts/README.md)
- [Analyze Endpoint](../skills/analyze-endpoint/scripts/README.md)
- [Android ADB](../skills/android-adb/scripts/README.md)
- [APK Testing](../skills/apk-testing/scripts/README.md)
- [Bounty Tools categories](../skills/bounty-tools/scripts/README.md)
- [BountyLens](../skills/bountylens/scripts/README.md)
- [Chromium Handoff](../skills/chromium-handoff/scripts/README.md)
- [Chromium Test](../skills/chromium-test/scripts/README.md)
- [Nebula Browser Lane](../skills/nebula-browser-lane/scripts/README.md)
- [Payload Hosting](../skills/payload-hosting/scripts/README.md)
- [Proxy Curl](../skills/proxy-curl/scripts/README.md)
- [Stack to Program](../skills/stack-to-program/scripts/README.md)
- [Temporary Email](../skills/temporary-email/scripts/README.md)
- [Trust Map](../skills/trust-map/scripts/README.md)
- [XSS](../skills/xss/scripts/README.md)

## `append_attempt.py`

- **Purpose:** Record one deliberate target-directed Attempt from a shell
  through the canonical `agents.attempts.append_attempt` writer, using the
  selected checkout's interpreter and pinned Bounty Core. Replaces hand-appended
  JSONL and improvised `PYTHONPATH`/system-Python imports.
- **Inputs:** One JSON object on stdin or `--json` with nonempty string
  `timestamp` (or `--timestamp-now`; a null timestamp counts as absent),
  `tool`, `target`, `outcome`, `stop_reason`, plus optional Core enrichment
  fields; a JSON `run_id` must equal the destination run or be omitted. A
  control sighting adds both `control_id` (normalized to the card ID; in
  program/lane mode or a lane-shaped `--path` it must name a control card in
  that lane) and its `verdict` (`encoded`, `stripped`, `rejected`, `raw`,
  `truncated`, `transformed`); a `control_id` without a valid verdict is
  refused. A `verdict` with no `control_id` is an ordinary open-world field.
  Destination `--program`, `--lane` (plain names, not `.`/`..`/paths),
  `--run-id` (`[A-Za-z0-9][A-Za-z0-9._-]*`), optional `--family` for custom
  lanes and `--root` shared base; or an exact `--path`. Optional
  `--agent-id`/`--model-id` attribution.
- **Outputs:** JSON `{attempt_id, run_id, path}` (absolute path) on stdout, plus
  `redacted` (fields the writer wiped) and `redacted_fix` (how to respell a
  wiped axis label) when that happened; diagnostics on stderr.
- **Mutates:** Appends one redacted row to
  `<lane>/attempts/_runs/<run-id>/attempts.jsonl` (or `--path`), creating only
  that run directory; it never rescaffolds the lane or rewrites
  `context/target_profile.json`. Program/lane mode refuses a missing lane
  instead of creating a program tree. Missing/closed/invalid input, missing or
  non-string required fields, a conflicting `run_id`, path-like names, an
  unknown `control_id` or its invalid verdict, and option conflicts exit 2 without
  writing an Attempt. No target traffic.
- **Example:** `scripts/bbh scripts/append_attempt.py --program example --lane web --run-id xss-search-20261124 --timestamp-now --json '{"tool": "xss-probe", "target": "https://app.example/search?q=REDACTED", "outcome": "inert", "stop_reason": "marker HTML-encoded"}'`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_append_attempt_cli.py agents/test_attempts.py agents/test_control_gems.py -q`
  (disposable shared root; fake-runtime `bbh` dispatch with a stale
  `PYTHONPATH`; sightings against a synthetic control card; no target traffic).
- **Owner/scope:** Bug Bounty Harness CLI adapter / `agents/attempts.py` and
  Bounty Core evidence writer; contract in
  [`../docs/attempt-recording-contract.md`](../docs/attempt-recording-contract.md).
- **Last verified:** 2026-12-11.

## `read_attempts.py`

- **Purpose:** Show what was already tried on a host, URL or class: past Attempts across every run in a lane, with payload and outcome.
- **Inputs:** `--program` and `--lane` (required), then any of `--host`, `--url` (and everything under it), `--class` (aliases work), `--text`, `--run-id`; `--limit` (default 20, `0` for all), `--offset`, `--json`.
- **Outputs:** Newest first, with `N of M recorded attempts match`. When the list is cut it also counts what was sent across all matches. It says how many rows were unreadable and how many had no class.
- **Mutates:** Nothing. No target traffic. A lane with no Attempts store exits 2 instead of reading as empty.
- **Example:** `scripts/bbh scripts/read_attempts.py --program example --lane web --host app.example --class xss`
- **Verification:** `.venv/bin/python -m pytest tests/test_read_attempts_cli.py -q`
- **Owner/scope:** Bug Bounty Harness / `data-store-guidance`; reads through `agents/attempts.py`.
- **Last verified:** 2026-12-22.

## `bbh`

- **Purpose:** Portable executable shim that forwards to `bbh.py` using the
  current interpreter.
- **Inputs:** The same repository-relative helper path and arguments as
  `bbh.py`.
- **Outputs:** The same dispatch or diagnostic output as `bbh.py`.
- **Mutates:** Only through the selected helper; diagnostic modes are read-only.
- **Example:** `scripts/bbh --root`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_bbh_launcher.py -q`
- **Owner/scope:** Bug Bounty Harness / portable dispatcher shim.
- **Last verified:** 2026-09-10.

## `bbh.py`

- **Purpose:** Dispatch a repository-owned helper from the same selected checkout
  and Python environment as the `bbh` launcher.
- **Inputs:** Repository-relative helper path and its arguments; `--root` and
  `--print-command` provide diagnostics.
- **Outputs:** Executes the selected helper or prints a resolved path/root.
- **Mutates:** Only through the selected helper; diagnostic modes are read-only.
- **Example:** `scripts/bbh --print-command agents/js_analyzer.py`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_bbh_launcher.py -q`
- **Owner/scope:** Bug Bounty Harness / cross-skill lane-safe dispatch.
- **Last verified:** 2026-09-10.

## `closure_audit.py`

- **Purpose:** Read-only audit of closed live-coverage assessments
  (`bounded_review` or legacy `exhausted`) across programs to surface shallow
  closure candidates for manual reopening. Closure classification is a
  keyword heuristic and every output marks `exhaustive: false`; nothing is
  written or reopened automatically.
- **Inputs:** Optional `--family` (default `web_bounty`), `--lane` (default
  `web`), `--root` (default `~/Shared`), repeatable `--program P` filter
  (default scans every program with that lane's store), `--max-axes` (default
  `2`), comma-separated `--class CLASS[,CLASS...]`, and `--json` for JSON
  output. `--browser "Chrome 156"` instead lists closures that rest on a browser
  rule and don't record a test in that browser (newest first, `--limit` default
  `20`), for when an app or client ships another engine. Each scanned program store is
  `<root>/<family>/<program>/<lane>/ledgers/surface_coverage.sqlite`, opened
  read-only (`?mode=ro`).
- **Outputs:** Markdown by default (coverage note, summary counts, candidate
  table); with `--json`, `{coverage: {exhaustive: false, ...}, summary, counts,
  candidates}`, plus `browser_recheck: {browser, total, limit, shown}` with
  `--browser`. Candidates are closed rows with reasoning/enforcer
  classification and `axes_count <= max_axes`, sorted by `(program, host,
  class_name, surface_key, input_key)` and uncapped. JSON parse failures in
  `axes_json` count as `axes_count: 0`. Missing/empty family root, missing
  requested program store, or malformed input exits 2 with one stderr line.
- **Mutates:** Nothing. SQLite stores are opened read-only with
  `PRAGMA query_only`; no database rows, files, or new stores are created.
  No target traffic.
- **Verification:** `.venv/bin/python -m pytest tests/test_closure_audit.py -q`
  (synthetic tmp lane SQLite stores; classification, shallow/class/program
  filters, legacy schema defaults, malformed axes, read-only row/file checks,
  JSON/Markdown output, exit-2 errors).
- **Owner/scope:** Bug Bounty Harness / `agents/closure_audit.py` and
  `scripts/closure_audit.py`; closure audit across existing family/lane
  surface-coverage stores.
- **Last verified:** 2026-12-15 (focused offline tests; independent review
  pending).

## `goal_router.py`

- **Purpose:** Classify an explicit `/goal` objective and create a small,
  policy-neutral routing brief, including the close-to-bug gadgets and ranked
  leads the run works first.
- **Inputs:** Program, objective, and optional URL, class, mode, or run directory.
- **Outputs:** JSON planning output or explicit run-state files.
- **Mutates:** `init` writes only the declared run directory; no target traffic.
- **Example:** `scripts/bbh scripts/goal_router.py plan --program example --objective "Find a new vulnerability"`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_goal_router.py tests/test_close_gadget_opening.py -q`
- **Owner/scope:** Bug Bounty Harness / goal routing mechanics.
- **Last verified:** 2026-12-02.

## `preview_mcp.py`

- **Purpose:** Query Preview's curated security-write-up retrieval API without
  placing its API key in artifacts.
- **Inputs:** Search query, retrieval controls, and external credential source.
- **Outputs:** Cited JSON search results on stdout.
- **Mutates:** No repository or target state; performs the requested API search.
- **Example:** `scripts/bbh scripts/preview_mcp.py search --query "DOM clobbering"`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_preview_mcp.py -q`
- **Owner/scope:** Bug Bounty Harness / external research retrieval adapter.
- **Last verified:** 2026-09-10.

## `program_init.py`

- **Purpose:** Initialize a program's canonical Bounty Core Shared lane and its
  non-secret mounted-artifact lane before first work or a stale-program refresh.
- **Inputs:** Program slug, required `--platform` for a scope pull or explicit
  `--skip-scope`; optional repeatable `--lane`; optional Shared/artifact roots.
  Artifact-root precedence is `--artifact-root`, `BOUNTY_ARTIFACT_ROOT`, then
  `/mnt/bounty`. Export the variable for later JS inventory/observe processes,
  or pass the handoff's explicit paths; the flag does not persist configuration.
  Writes under `/mnt/bounty` require that mount to be present. Set the variable
  or flag to an explicit host-local root when it is unavailable and record the
  actual host/path; never silently fall back to Shared. Reinitializing a lane
  with a root different from its existing `program-init.json` fails before
  scope or layout writes; web and API lanes are checked together because they
  share the JS library. Preserve and reconcile the old pointer first. The
  returned `artifact_host_receipts` identify each host's selected path without
  overwriting curated maps; existing maps are preserved with a warning.
  Non-basic handoffs include the host whose paths they name; snapshot the
  host and paths into run-bound packets rather than rereading a refreshed plan.
  `--mode basic` is the default. `--mode full|js|api|params` requires platform,
  non-empty saved scope and a web/api lane. All non-basic modes ensure `/recon`;
  full runs the authenticated app drive (`app-drive`, owned by `/live-map`) plus
  JS/API/docs/params, while focused modes ensure their prerequisites.
  `--auth <alias>` records the approved owned-account alias for the drive; it
  refuses `basic`, and a missing alias emits the ask-Ryushe-once login step
  instead. It is an alias, never a credential.
  Docs discovery defaults on in full/api/params (`--include-docs` adds it to JS).
  Non-basic platform pulls reject custom `--shared-root` because scope reads
  use `~/Shared/scopes`; basic retains its custom-root behavior.
- **Outputs:** Shared layout/context, scope-derived recon seeds, initialization
  manifest, artifact pointer and mounted directories. Non-basic modes write
  deterministic pending stage packets under `<Shared>/web_bounty/<program>/
  <web|api>/recon/_meta/`: `full-recon-handoff.json` for full, or
  `init-<mode>-handoff.json` for focused modes.
- **Mutates:** Creates missing directories/front-door metadata only; never
  deletes or overwrites existing program files in basic mode. Non-basic modes
  refresh only their changed handoff on reinitialization; receipts live in
  producer run capsules. Platform scope pull may contact the platform, but the
  CLI makes no target requests and launches no subagents.
- **Example:** `scripts/bbh scripts/program_init.py example --platform bugcrowd --lane web --lane apk`
- **Preview:** `scripts/bbh scripts/program_init.py example --skip-scope --dry-run --json`
- **Focused preview:** `scripts/bbh scripts/program_init.py example --platform bugcrowd --mode params --dry-run --json` (requires saved scope).
- **Full preview:** `scripts/bbh scripts/program_init.py example --platform bugcrowd --mode full --dry-run --json` (requires saved scope).
- **Execution:** The owning agent follows the dependency/receipt contract in
  [`../skills/recon/SKILL.md`](../skills/recon/SKILL.md). Each producer promotes
  attributed scoped URLs/JS/parameterized URLs through Recon Bus as evidence
  arrives; no hand-edited competing corpus. The CLI does not dispatch.
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_program_init.py -q`
- **Owner/scope:** Bug Bounty Harness / cross-program bootstrap.
- **Dependencies:** Python 3 and the checkout-local Bounty Core environment;
  network access only when `--platform` pulls scope.
- **Last verified:** 2026-09-10.

## `recon_bus.py`

- **Purpose:** Expose Recon Bus append, query, run promotion, repair, mirror,
  verification, and one-shot watcher commands through the selected BBH lane.
- **Inputs:** Program and subcommand-specific artifact, run, and output controls.
- **Outputs:** Structured receipts and canonical artifact paths.
- **Mutates:** `query` and `verify` are read-only; write subcommands mutate only
  their declared Recon Bus stores and projections.
- **Example:** `scripts/bbh scripts/recon_bus.py query example --artifact urls --format path`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_recon_bus.py -q`
- **Owner/scope:** Bug Bounty Harness / canonical recon artifact bus.
- **Last verified:** 2026-09-10.

## `research_map.py`

- **Purpose:** Initialize, validate, index, and query the
  Markdown-authoritative ResearchMap corpus.
- **Inputs:** Corpus root, command, query terms, and optional class/technology
  filters.
- **Outputs:** Corpus layout, validation receipt, SQLite FTS index, or cited
  query briefing.
- **Mutates:** `init` and `index` write only under the selected corpus root;
  `validate` and `query` are read-only.
- **Example:** `scripts/bbh scripts/research_map.py query --terms "custom protocol parser" --class xss`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_research_map.py -q`
- **Owner/scope:** Bug Bounty Harness / portable AppSec research cards.
- **Last verified:** 2026-09-10.

## `safety_incident.py`

- **Purpose:** Forward explicit agent-reported safety incidents to the pinned
  Bounty Core store; this is not request interception or automatic detection.
- **Inputs:** `--program`, `--lane`, required `--profile` (absolute path to the
  selected lane's `context/target_profile.json`), optional `--family` and
  `--root` (must match the profile), then
  `record` with producer, run ID, category, optional severity (unknown by
  default; low/medium/high/critical for colored alerts), action, subject, impact,
  and containment; `--no-notify` disables delivery. Provider also supports manual
  `notify <incident_id>` (may duplicate ambiguous delivery). `retry` resends every
  alert that never arrived, across all programs, and `retry --dry-run` lists them;
  it needs no `--program`. `record` also retries its own alert, then older ones. For this command
  only, `DISCORD_SAFETY_WEBHOOK_URL` takes precedence; if unset, the CLI reads
  `$HOME/.config/bounty-core/safety-webhook-url` (regular, current-user-owned,
  owner-only permissions (mode 0600 recommended), no symlink, at most 4096
  bytes). Keep this credential off-repo;
  do not put it in program Shared or pass it as a command-line argument.
- **Outputs:** JSON incident and optional notification receipt on stdout; a
  bounded saved-ID/action status on stderr after durable write and before delivery;
  lane-local `safety_incidents/events.jsonl` and notification attempts when enabled.
- **Mutates:** Validates profile identity and canonical storage path before any
  provider call; missing/inconsistent profile fails closed, without a default
  Shared or cwd/environment-root fallback. Appends to the selected program/lane store; notification may send
  a Discord alert unless `--no-notify` is passed. Stop and contain unsafe work
  independently; avoid secrets in input fields. An absent, unsafe, or invalid
  secret file emits a generic warning, still records the incident, and yields
  the provider's `not-configured` notification receipt (exit 1). `--no-notify`
  skips secret loading and has no notification receipt.
- **Example:** `scripts/bbh scripts/safety_incident.py --program example --lane web --profile /path/to/Shared/web_bounty/example/web/context/target_profile.json record --producer agent --run-id run-1 --category other --action "Stopped task" --subject "Owned fixture" --impact "None observed" --containment "No further action" --no-notify`
- **Verification:** `.venv/bin/python -m pytest tests/test_safety_incident.py -q`
  (disposable profile/HOME, fake secret and nondefault shared base; no live send).
- **Owner/scope:** Bug Bounty Harness CLI adapter / Bounty Core storage and delivery.
- **Coverage limit:** Only incidents explicitly reported by callers are recorded.
- **Last verified:** 2026-10-15.

## `scratch_scripts.py`

- **Purpose:** Create indexed, program-lane scratch Python scripts; update their
  descriptions, list them, record helper-mediated uses, and prepare promotion.
- **Inputs:** The selected lane's `context/target_profile.json` as a path, not a
  program name (`--profile` before or after the subcommand; print the directory
  with `bbh agents/storage_resolver.py <program> --lane <lane> --key context_root`),
  run ID, short script name (the helper adds `.py`; a trailing `.py` is dropped)
  and description, and optional script arguments. Check maintained BBH
  and program script indexes first; scratch entries are unreviewed. `--run-id`
  names the actual `working/_runs/<run-id>/` folder: reuse the current run's
  exact ID. For a new run, choose a recognizable class + surface/objective +
  unique suffix (for example `xss-editor-sinks-20261023`), not `run-1` or just
  `xss`; do not rename an existing run to fit an example.
- **Outputs:** `<lane>/working/_runs/<run-id>/_scratch/scripts/<name>.py` and
  `README.md`; `<lane>/scripts/SCRATCH.md` discovery index, per-script records,
  and per-invocation use receipts. The displayed count is **recorded helper
  invocations**, not all direct uses. `list` rebuilds the index from records.
- **Mutates:** `create` writes a non-overwriting stub and both indexes
  (`create --adopt` indexes a script already written at the expected path and
  leaves its content unchanged);
  `describe` changes a description; `run` executes the selected script and
  records its exit (including failures). `promote --to bbh` writes a proposal
  only; `promote --to program` requires a review reference and verification,
  plus reviewed inputs/outputs/mutations/invocation/coverage, then copies to
  the maintained program home and indexes its hash. No BBH
  repository modification or automatic script approval.
- **Example:** `bbh scripts/scratch_scripts.py --profile "$PROFILE" create --run-id xss-editor-sinks-20261023 --name parse-js --description "Extract named JS fields"`
- **List:** `bbh scripts/scratch_scripts.py --profile "$PROFILE" list`
- **Run:** `bbh scripts/scratch_scripts.py --profile "$PROFILE" run --run-id xss-editor-sinks-20261023 --name parse-js -- input.json`
- **Promote:** `bbh scripts/scratch_scripts.py --profile "$PROFILE" promote --run-id xss-editor-sinks-20261023 --name parse-js --to bbh` (proposal); for a reviewed program-only helper choose `--to program --review-ref <review-id> --verification <test-receipt> --inputs <actual-inputs> --outputs <actual-outputs> --mutates <actual-mutations-or-none> --invocation <tested-command> --coverage <limit>`.
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_scratch_scripts.py -q`
  (disposable Shared fixture; no target traffic).
- **Owner/scope:** BBH script manager adapter; selected Shared program/family/lane.
- **Coverage limit:** Direct executions are not counted; scratch candidates are
  not maintained or safe by virtue of being indexed. The helper does not inspect
  code for secrets or validate a promotion's review claim.
- **Last verified:** 2026-10-23 (focused offline tests; independent review pending).

## `script_catalog.py`

- **Purpose:** Find a BBH script by the job it does. Builds a catalog of every
  runnable script under `scripts/`, `agents/` and `skills/*/scripts/` from the
  checkout itself, so nothing has to be registered by hand.
- **Inputs:** `bbh --list`, or `bbh --find <words>`; add `--all` for every match
  and `--json` for structured output.
- **Outputs:** Path, purpose, subcommands and owning skills on stdout, best match
  first. Scripts that no skill or index names come last under their own heading.
  Matching is by words in the description and path, so no match does not prove
  that no script does the job.
- **Mutates:** Nothing; reads repository files only.
- **Example:** `bbh --find diff json snapshots`
- **Verification:** `.venv/bin/python -m pytest tests/test_script_catalog.py tests/test_bbh_launcher.py -q`
- **Owner/scope:** Bug Bounty Harness / script discovery for every skill.
- **Last verified:** 2026-12-22.

## `surface_packet.py`

- **Purpose:** Build one bounded, read-only decision packet for a selected
  surface by joining existing lane stores: MapStore application behaviors,
  control matches (including closed cards), live surface coverage, open leads,
  and matching recorded Attempts (URL prefix, parsed host, or matched control).
  No new store is created.
- **Inputs:** `--program`, optional `--family` (default `web_bounty`), `--lane`
  (default `web`), `--root`; at least one selector of `--url`, `--location`, or
  `--host`; optional `--class`, `--limit` (default 10, 1-200; bounded display
  sample per section), `--run-id` (restrict Attempts to one exact run stream),
  and `--json`. Missing stores read as zero counts.
- **Outputs:** Deterministic Markdown decision packet with per-section
  `showing X of Y` counts and store/stream pointers, or the structured JSON
  packet with `--json` (full behavior bodies in JSON, excerpts in Markdown).
- **Mutates:** Nothing. Read-only over existing stores; no target traffic, no
  network calls, and no lane scaffolding.
- **Example:** `bbh scripts/surface_packet.py --program example --lane web --url https://app.example/comments/new --location composer-preview --class xss --limit 5`
- **Verification:** `.venv/bin/python -m pytest tests/test_surface_packet.py -q`
  (tmp_path lane fixtures using real MapStore, ControlStore, SurfaceCoverageStore,
  lead, and Attempt writer APIs; no target traffic).
- **Owner/scope:** Bug Bounty Harness CLI adapter / `agents/surface_packet.py`;
  selected program/family/lane stores.
- **Last verified:** 2026-12-15.

## `inventory_refresh.py`

- **Purpose:** Run or inspect a lane's configured automatic inventory
  refreshers so Surface Index queries do not depend on manual proxy-scan,
  chunk-merge, or rebuild commands.
- **Inputs:** `run` or `status` with `--program/--family/--lane` or `--root`;
  optional `--json` and (for `run`) `--force`. Reads
  `<lane>/recon/inventory_refresh.json` (version 1, ordered `steps` list:
  built-in `proxy_provenance`, `js_chunk_locations`, and `command` kinds) and
  `<lane>/recon/inventory_refresh_state.json`; relative paths resolve against
  the lane root while absolute paths are preserved, and command `argv` entries
  substitute `{root}` with cwd at the lane root.
- **Outputs:** JSON or concise text run/status report with per-step status,
  input/output signatures, summary, warnings, and bounded errors; per-step
  state persisted atomically with timestamps, successful-step skip checks, and
  retryable failures. Missing config returns a disabled no-op.
- **Mutates:** Writes configured step outputs/caches (including
  `recon/js/chunk_locations.jsonl` or proxy-provenance TSVs only when content
  changed), the state JSON, and `<lane>/recon/inventory_refresh.lock` under an
  fcntl lock; runs only local artifacts/commands configured for the lane, no
  target traffic. Invalid config or failed steps are reported, not fatal to
  Surface Index queries.
- **Example:** `bbh scripts/inventory_refresh.py run --program example --lane web --json`
- **Verification:** `.venv/bin/python -m pytest tests/test_inventory_refresh.py tests/test_js_proxy_provenance.py tests/test_js_chunk_locations.py tests/test_surface_index.py -q`
- **Owner/scope:** Bug Bounty Harness / `agents/inventory_refresh.py` and
  `scripts/inventory_refresh.py`; configured per-lane `recon/` artifacts and
  state, invoked explicitly or by Surface Index auto-refresh.
- **Last verified:** 2026-12-21.

## `js_chunk_locations.py`

- **Purpose:** Normalize JS route-chunk closure TSVs, chunk-origin TSVs, and/or
  a `js_provenance` SQLite table into the canonical chunk -> route/page mapping
  JSONL consumed by Surface Index (`js_chunk` locations and `loads_js_chunk`
  edges).
- **Inputs:** `build` with one or more `--route-chunks FILE`,
  `--chunk-origin FILE`, or `--provenance-sqlite FILE`; `--route-chunks`
  accepts both route-chunk closure TSVs and proxy-provenance TSVs from
  `js_proxy_provenance.py build` in any order (merge is priority-based);
  optional `--program/--family/--lane` or `--root`, `--output FILE` (default
  `<lane>/recon/js/chunk_locations.jsonl`), `--default-host HOST`, and `--json`.
- **Outputs:** Canonical JSONL with `route_url`, `route_host`, `route_path_key`,
  `chunk_url`, `chunk_host`, `chunk_path_key`, `chunk_sha256`, build/chunk ids,
  site counts, evidence kind, and provenance pages; summary counts on stdout.
  The output is only rewritten when its rendered content changes.
- **Mutates:** Writes only the output JSONL atomically; reads local artifacts
  offline; no target traffic.
- **Example:** `bbh scripts/js_chunk_locations.py build --program example --lane web --route-chunks route-chunk-candidates.tsv --route-chunks proxy-route-chunks.tsv --chunk-origin chunk-origin.tsv --json`
- **Verification:** `.venv/bin/python -m pytest tests/test_js_chunk_locations.py tests/test_surface_index.py -q`
- **Owner/scope:** Bug Bounty Harness / JS chunk location normalization; Surface
  Index reads `recon/js/chunk_locations.jsonl` and never writes it.
- **Last verified:** 2026-12-21.

## `js_proxy_provenance.py`

- **Purpose:** Extract offline JS chunk -> page/route provenance from captured
  mitmproxy `*.mitm` flow files and write a `route-chunk-candidates`-compatible
  TSV for `js_chunk_locations.py build`.
- **Inputs:** `build` with one or more `--flows FILE|DIR` (directories recurse
  through sorted `*.mitm` files) and required `--output FILE`; optional
  repeatable `--known-chunks JSONL` (fills `sha256` by `chunk_url` when the flow
  response body is absent), `--cache PATH` (SQLite incremental per-file cache
  supporting append resume and pruned files), `--force` (rescan all flow files),
  repeatable `--page-host-suffix`/`--chunk-host-suffix` (empty = all hosts),
  `--sequence-window SECONDS` (default 300), `--workers N` (default 2, clamped
  1-8), `--max-chunk-url BYTES` (default 2048), `--max-html-bytes BYTES`
  (default 2097152), and `--json`.
- **Outputs:** Deterministic TSV with the `route-chunk-candidates.tsv` columns
  (`page_key`, `route`, `evidence_kind`, `build_id`, `runtime_file`, `chunk_id`,
  `closure_role`, `chunk_url`, `sha256`, `bytes`, `sink_sites`, `source_sites`,
  `sink_families`, `source_families`, `metadata_present`, `narrowed_from`) and
  evidence kinds `proxy_html_script > proxy_referer > proxy_sequence`. Summary
  JSON/text reports `status` (`completed` or `completed_with_failures`),
  `failed_files`, counts, evidence-kind totals, `changed` (whether the output
  TSV content changed), and cache hit/resumed/scanned counts; output emits
  path-only page/chunk URLs (userinfo, query, and fragment stripped),
  skips/counts Cloudflare challenge documents and `/cdn-cgi/` scripts, and
  contains no cookies, tokens, raw headers, or bodies.
- **Mutates:** Writes `--output` and optional `--cache` SQLite atomically only
  when content/state changes; reads flow files and optional known-chunks JSONL
  read-only with no network calls or target traffic. Failed or partial flow
  files are listed in `failed_files`, force `completed_with_failures`, and keep
  the last complete-flow cache checkpoint for a later grown-file resume.
- **Example:** `bbh scripts/js_proxy_provenance.py build --flows <flows-dir> --cache recon/js/proxy_cache.sqlite --page-host-suffix example.com --chunk-host-suffix example.com --known-chunks recon/js/chunk_locations.jsonl --output proxy-route-chunks.tsv --json`
- **Verification:** `.venv/bin/python -m pytest tests/test_js_proxy_provenance.py tests/test_js_chunk_locations.py -q`
- **Owner/scope:** Bug Bounty Harness / offline mitmproxy flow provenance
  extraction; feeds `js_chunk_locations.py` into
  `recon/js/chunk_locations.jsonl`.
- **Last verified:** 2026-12-21.

## `surface_index.py`

- **Purpose:** Build and query a derived, read-only, vulnerability-neutral Surface
  Index over a lane's canonical stores. It joins locations, fields, API/RPC
  operations, flows, objects, edges, MapStore observations/behaviors, coverage,
  hypotheses, live-map surface nodes and DOM controls, tested-state detail, and
  source gaps into a SQLite snapshot plus JSONL exports.
- **Inputs:** `build`, `query`, `packet`, `brief`, `csp`, or `sources`; `--program`
  with `--lane`/`--family`, or an explicit `--root` lane path; optional
  `--index`, `--view`, filters, `--no-refresh`, and `--json`; `csp` accepts
  `--host`, `--url`, `--class`, `--limit`, and `--format md|json`, and reads
  exact raw CSP header rows from `recon/headers/header_observations.jsonl`.
  Queries use compact cards by default; `--details` expands source details.
  Auto-refresh first runs the lane's configured
  `recon/inventory_refresh.json` steps (incremental caches) before rebuilding
  stale `LATEST`; refresh errors/warnings go to stderr. `--no-refresh` skips
  both inventory refresh and rebuild; an explicit `--index` is immutable;
  `sources` stays read-only.
- **Outputs:** SQLite index, manifest, source status, brief, JSONL exports, and
  JSON/Markdown query or packet output under the lane's
  `recon/surface_index/` tree; `LATEST` points to the latest snapshot.
- **Mutates:** `build` and auto-refreshing queries write derived
  `recon/surface_index/` artifacts and the build lock; auto-refresh may also
  invoke configured inventory steps (their outputs/caches, refresh state/lock,
  or configured local commands). No target traffic; `sources` and `--no-refresh`
  remain read-only.
- **Example:** `bbh scripts/surface_index.py brief --program example --lane web --json`
- **Example (raw CSP):** `bbh scripts/surface_index.py csp --program example --lane web --host example.com --json`
- **Example (chunk -> route):** `bbh scripts/surface_index.py packet --program example --lane web --seed 'https://static.example.com/web/chunk.js' --json`
- **Example (surface -> controls):** `bbh scripts/surface_index.py packet --program example --lane web --seed SN-1234567890ab --json`
- **Verification:** `.venv/bin/python -m pytest tests/test_surface_index.py tests/test_js_chunk_locations.py tests/test_inventory_refresh.py -q`
  (tmp_path lane fixtures for URL-index, API/RPC, live-map, MapStore, coverage,
  and CLI auto-refresh/inventory refresh; no target traffic).
- **Owner/scope:** Bug Bounty Harness / `agents/surface_index/` and
  `scripts/surface_index.py`; derived view over selected program/family/lane
  stores. Source specs use generic globs; missing optional stores appear as gaps.
- **Last verified:** 2026-12-22 (updated surface/dom_control ingestion; focused tests).

## `state_diff.py`

- **Purpose:** Normalize and diff local authoritative owned-world JSON state
  snapshots deterministically for server-state readback, without network
  access or target traffic.
- **Inputs:** `normalize --input FILE [--output FILE]`; `diff --before FILE
  --after FILE [--json]`; repeatable `--ignore-field PATTERN` (case-insensitive
  fnmatch on object keys), `--ignore-path POINTER` (exact/prefix pointer
  subtree), `--no-default-ignore` (keep preset volatile keys); diff assertions
  `--expect-changed POINTER` and `--expect-unchanged POINTER`. All pointers
  must start with `/`.
- **Outputs:** `normalize` emits canonical key-sorted JSON with preset volatile
  keys (timestamp, server_time, request_id, trace_id, csrf, csrf_token, nonce)
  dropped, sensitive keys and credential-shaped scalar values (JWT, bearer/basic
  token, URL userinfo) replaced by `[REDACTED]` with key presence kept, ignored
  fields/paths removed, and object keys recursively sorted. `diff`
  emits Markdown by default (summary, assertions, `before -> after` changes) or
  JSON `{ok, assertions, changes, summary}` with `--json`; `already_redacted`
  lists paths masked before the diff (a change there would not show), and an
  assertion carries a `reason` when nothing could be compared. A changed secret
  is a change, with both sides redacted. Keyed arrays with a
  shared unique scalar identity key (`id`, `_id`, `key`, `uuid`, `name`,
  `slug`) compare order-insensitively as paths like
  `/readers/sessions/[id=abc]/role`; other arrays index-compare. Exit 0 when
  assertions pass (or none), 1 when an assertion fails, and 2 for
  usage/parse/missing-input errors with one-line stderr and no traceback.
- **Mutates:** `diff` is read-only; `normalize` is read-only unless
  `--output FILE` is given, which writes only that file. No target traffic or
  network calls.
- **Example:** `scripts/bbh scripts/state_diff.py diff --before before.json --after after.json --expect-changed /readers/sessions/[id=abc]/role --json`
- **Verification:** `.venv/bin/python -m pytest tests/test_state_diff.py -q`
  (disposable `tmp_path` JSON fixtures; no target traffic).
- **Owner/scope:** Bug Bounty Harness CLI adapter / `agents/state_diff.py`;
  local owned-world JSON state readback normalization and comparison.
- **Last verified:** 2026-12-15.

## `tool_run.py`

- **Purpose:** Run a recon tool into a canonical per-tool run directory and
  preserve command, stdout, stderr, manifest, and optional promotion evidence.
- **Inputs:** Program, wrapper controls, `--`, and the exact tool command.
- **Outputs:** Run directory, immutable execution artifacts, JSON receipt, and
  optional Recon Bus promotion.
- **Mutates:** Creates the declared tool run and may promote successful output;
  use `--no-promote` for collection-only behavior.
- **Example:** `scripts/bbh scripts/tool_run.py --help`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_recon_tool_run.py -q`
- **Owner/scope:** Bug Bounty Harness / provenance-preserving recon tool runs.
- **Last verified:** 2026-09-10.
## `verify_skill_test_conversion.py`

- **Purpose:** Prove a skill-markdown test converted to normalised matching
  still guards what it claims: passes as-is, survives a reflow of the markdown
  it reads, and fails when a negative assertion's phrase is injected.
- **Inputs:** One or more repository-relative test paths.
- **Outputs:** A per-file PASS/FAIL line for each check and a VERIFIED verdict;
  non-zero exit if any file is not verified.
- **Mutates:** Nothing. Every check runs in a throwaway copy of the repository.
- **Example:** `bbh scripts/verify_skill_test_conversion.py tests/test_xss_idea_tree.py`
- **Verification:** `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_skill_hygiene.py -q`
- **Owner/scope:** Bug Bounty Harness / skill-test conversion review tooling.
- **Last verified:** 2026-11-23.

## `render_grid.py`

- **Purpose:** Render a class-agnostic, read-only grid of filled and missing
  probe-ladder cells over Attempts, with declared or inferred axes, without
  materializing the full Cartesian product in memory.
- **Inputs:** `--path FILE`, or `--program` + `--lane` + `--run-id` with
  optional `--family` (default `web_bounty`) and `--root`. Optional filters:
  `--target-contains TEXT`, `--payload-family NAME`, `--control-id ID`, and
  repeatable `--where KEY=VALUE`. Axis expectations are optional repeatable
  `--axis NAME=VAL1,VAL2,...`; otherwise axes are inferred from `axes`,
  `variable_changed`, `payload_family`, or `unlabeled`.
- **Outputs:** Default Markdown header (counts and axes/values) plus a
  one-axis table, two-axis pivot, or three-plus-axis pivot with remaining
  values and a missing-cells list. When inferred axes differ between attempts,
  a missing dimension appears as `(absent)`; rows with no axis data count as
  `unlabeled` unless nothing else has axes. `--json` emits the complete view
  with `stream`, `filters`, `axes`, `values`, `cells`, counts, and `unlabeled`.
  Markdown and JSON are streamed incrementally to stdout; only compact
  observed cells and attempt projections are stored, while missing cells are
  rendered lazily. Every valid row is read with no item caps; damaged or incomplete rows are
  left out and counted as `skipped_invalid`. Cartesian grids over `MAX_GRID_CELLS` (1,000,000 cells)
  are refused before allocation with exit 2 and a single stderr line naming the
  cell count/limit and how to narrow with `--axis` or the filters.
- **Mutates:** Nothing. Missing streams, invalid axes, oversized grids, and bad
  usage exit 2 with a single stderr line and no traceback; a closed stdout pipe
  exits quietly.
- **Verification:** `.venv/bin/python -m pytest tests/test_render_grid.py -q`
  (disposable `tmp_path` streams and storage; no target traffic).
- **Owner/scope:** Bug Bounty Harness CLI adapter / read-only Attempts view.
- **Last verified:** 2026-12-16.

## `class_scripts.py`

- **Purpose:** Find a program's own helper scripts that fit a vulnerability class or a page. `legwork.py` imports it for the
  class lookup; it has no command of its own.
- **Inputs:** the lane root, a class with its `class_words` from `agents/legwork.json`, and optionally the page's address.
- **Outputs:** lines to print: each helper's path, what it is for (the folder's README, else the file's opening text, else what
  a scratch script was registered for), whether the README names it, how many more there are, and what couldn't be read.
- **Mutates:** nothing. It reads the top of each file and never runs one. Files it can't read are counted, not skipped quietly.
- **Coverage:** `<lane-root>/scripts/`, one folder deep, and registered scratch scripts. Not exhaustive: a helper kept elsewhere
  isn't in it, and one that never says what it is for shows only with `--all`.
- **Verification:** `.venv/bin/python -m pytest tests/test_class_scripts.py -q`.
- **Owner/scope:** Bug Bounty Harness / Bunny; every lane and class.
- **Last verified:** 2026-12-28.

## `legwork.py`

- **Purpose:** Find and run the scripts that fit a vulnerability class and a page, and print the results ready to paste into
  a hunter's packet. Bunny runs the quick lookups and hands the rest out. Works for every class; `agents/legwork.json` says
  who runs each BBH script (Bunny, the hunter, recon, or nobody).
- **Which script fits:** `bbh --class <class> [--program P] [--lane L] [--url <page>] [--all]` (the same as `table --class`)
  lists what fits, each with what it does, when to use it, whether it sends anything and the command, plus the program's own
  helpers. Those are read from `<lane-root>/scripts/` each time (`scripts/class_scripts.py`): the folder's README, each
  file's opening text and the registered scratch scripts. They are matched on `class_words` and on words from the page's
  address, so a helper that never says what it is for shows only with `--all`. It runs nothing.
- **Inputs:** `run|plan --program <program> [--lane web] [--class <class>] [--url <page>]`, plus what you have:
  `--flows`, `--har`, `--cdp` (`--already-identified`), `--js`, `--apk`, `--routes`, `--header`. `--job <name>` runs one
  job, `--with name=value` fills anything else it asks for, `--quick` runs only the lookups, `--again` ignores a fresh result, `--wait-minutes` is how
  long to wait for memory. `results` takes the same options and shows what
  ran on a page, also while it runs. `table` prints who runs what.
- **Leads and verdicts:** each thing a script finds has an id, what we have (HAVE), what's missing (NEED) and what to do
  next (NEXT). The id stays the same from run to run. `leads --program <program> [--class] [--url] [--job] [--all]` lists
  what nobody has settled, and `leads <id>` shows one with every verdict and Attempt on it. `verdict <id>
  worked|failed|blocked|dropped --why "..." [--saw V] [--payload P | --attempt ID]` ends one: `--payload` logs the Attempt too,
  `blocked` says what would bring it back, `dropped` means nothing was sent. Later runs and packets show it as settled,
  until the lead itself changes: then it's open again, with the old verdict next to it. Every run keeps its own leads in
  `leads.json`, so an id from an older packet still works. If the lead didn't read the same in every run,
  `verdict` saves nothing and asks which version you tested (`--saw`). Without `--lane`, an id is looked up in
  every lane of the program. A lead that was already saved (a chain, a gadget, a `leads.py` lead) also prints the command that closes it there. How to read each script is under `leads` in
  `agents/legwork.json`; answers with a shape of their own have a reader in `agents/script_leads.py`.
- **Outputs:** Markdown on stdout: per script how it went, the top of its output and where the rest is. The lookups come
  first, then what else can run and what each one needs, then the slow scripts as they finish. Full output, stderr and `run.json` go to
  `<lane-root>/legwork/<job>/<page>-<key>/<time>/`, verdicts to `<lane-root>/legwork/verdicts.jsonl`. Exit 0 all finished, 3 something had gaps, failed or couldn't run,
  1 nothing finished, 2 usage.
- **Pacing:** lookups run together and every time. Slow scripts run one at a time on this machine at low priority, after
  `memory_guard.py` says there's room, and a result under 24 hours old is shown again unless an
  input file or the script itself changed (recorded `--flows` may still be growing, so those don't count). Stopping it
  stops the script it runs. If only legwork is killed, the script keeps its turn. No room in time means `not run`.
- **Mutates:** its own folder in the lane, plus whatever a script it runs writes to its own store. Sends nothing to the
  target for lookups. Loads a page only when the saved scope allows it and the label the program wants is on the request.
  Payload sweeps run only with `--job`; log those as Attempts. Logins and tokens stay out of `run.json`, not out of a
  script's own output.
- **Coverage:** as good as the scripts it runs. A quiet result says nothing about a clean page.
- **Verification:** `.venv/bin/python -m pytest tests/test_legwork.py -q` (the table covers every script and only uses
  options that exist; exit codes, reuse, taking turns, stopping, scope, labels, secrets) and
  `tests/test_script_leads.py` (every script's leads, read from output its own code wrote, and the verdicts), and
  `tests/test_sweep_exit_codes.py` (a sweep whose requests failed doesn't exit like a clean one).
- **Owner/scope:** Bug Bounty Harness / Bunny; every lane and class. `bunny` says when to run it.
- **Last verified:** 2026-12-28.

## `storage_tidy.py`

- **Purpose:** Moves finished browser captures and the bulky parts of finished run
  folders to the big drive, under their own program, and leaves links behind.
  Also keeps those links working, and cleans up old captures, by hand only.
- **Inputs:** `move` shows the plan and changes nothing; `move --apply` moves.
  `--only captures|runs`, `--program`, `--capture-days` (3), `--run-days` (7),
  `--minutes`, `--verbose`. `old-captures --days 30` lists captures that are old
  and not mentioned in any record, campaign or run folder, in `web_bounty` or
  `bounty_recon`. `--check` also reads each one and compares every request with
  the proxy database; `--delete` deletes the ones that pass. `links` checks that
  every link into the big drive opens; `--repair` re-links what was renamed there,
  `--alert` sends an `agent-outreach` notice about links that stay broken.
- **Outputs:** A plan or a summary on stdout; the moved files under `/mnt/bounty/<program>/`.
- **Mutates:** With `--apply` only: copies, compares each copy with its original,
  updates `raw_flow_file` and the file identity in the proxy database, swaps in a
  link, then removes the original. `old-captures` deletes only with `--delete`,
  which is Ryushe's call each time: the responses are gone for good. Each deleted
  capture is named in `~/.local/state/storage-maintenance/deleted-captures.log`.
  `links --repair` changes a link only when exactly one renamed file or folder has the
  size and timestamp it had at the last check, and updates the proxy database for captures.
- **Leaves alone:** Captures with a browser lease, anything a process or container
  has open, attempts, saved scripts, proof folders, and files up to 1 MB.
  `--delete` also keeps any capture with a request missing from the database, a
  WebSocket message we sent, files a proxy didn't write, or an unreadable end.
- **Exit codes:** 0 done, 1 could not run, 3 some items failed (each is named and
  still in its old place). A stopped run is finished by the next one.
- **Runs from:** `~/.local/bin/storage-maintenance.sh`, daily; its logs are
  `~/.local/state/storage-maintenance/last-run.log` and `history.log`.
- **Example:** `scripts/bbh scripts/storage_tidy.py move --program example --verbose`
- **Verification:** `.venv/bin/python -m pytest tests/test_storage_tidy.py -q`
  (temporary folders and database only).
- **Owner/scope:** Bug Bounty Harness / `bounty-storage`.
- **Last verified:** 2026-12-30.

## `pace_requests.py`

- **Purpose:** Every script's requests take turns in the same queue as the task proxies, so a program's rate limit and
  daily cap hold without anyone thinking about them. There's nothing to call: `memory_limit.py`'s startup file turns it
  on in every Python of this environment, and it catches requests, urllib, urllib3 and httpx where they send.
- **Inputs:** `bbh curl <curl arguments>` is curl after its turn. `bbh scripts/pace_requests.py URL` shows which limit
  applies to a URL. `BBH_RACE="<what you're racing>"` sends without waiting for up to two minutes, unless the program
  bars races. `BBH_REQUEST_QUEUE=off` turns pacing off.
- **Outputs:** `bbh pacing:` lines on stderr, each said once: a long wait, a request dropped before its turn, a 429 hold,
  a race that wasn't one, a used-up day, or why requests aren't paced. A used-up day fails the request (`OSError`); `bbh curl`
  exits 75.
- **Mutates:** The queue's state, and the program's `rate_limit.conf` when it has none and its policy page states a limit.
- **Not covered:** aiohttp, raw sockets, system `python3`, plain `curl`, and scanners. `bbh curl` can't see a 429.
  Requests to local addresses and through a task proxy aren't counted here.
- **Example:** `bbh scripts/pace_requests.py https://app.example.com/`
- **Verification:** `.venv/bin/python -m pytest tests/test_pace_requests.py -q`
- **Owner/scope:** Bug Bounty Harness / `agent-proxy`; `request_queue.py` owns the limits and the queue.
- **Last verified:** 2027-01-01.

## `memory_limit.py`

- **Purpose:** Pace memory like a rate limit, so a script can finish any job
  without taking the machine down. `bbh` and pytest give each run its own memory
  group; there's nothing to call. Up to its RAM budget a script runs at full
  speed, past it the extra goes to disk, and only a script that fills that too is
  stopped. The kill stays in its group, so no agent session ends with it.
- **Inputs:** `show`, `report`, or `install` (which `setup.sh
  --install-python-deps` runs). `BBH_MEMORY_LIMIT_MB=<MB>` gives one run another
  RAM budget; `0` gives it the whole pool.
- **Outputs:** `show`: the budget (a quarter of the machine's memory, at least
  2048 MB, and half as much again on disk), the pool all scripts share (half of
  the machine's memory), and what runs in it. `report`: the scripts that held
  more than 1 GB, biggest first. A stopped script's result is incomplete, so
  don't read it as clean.
- **Mutates:** `show` and `report` nothing. Every `bbh` start makes a temporary
  systemd user scope in `bbh.slice`. A script over 1 GB adds a line to
  `~/.local/state/ghost/memory-peaks.jsonl`. `install` writes
  `bbh_memory_limit.pth` into the environment's `site-packages`.
- **Example:** `bbh scripts/memory_limit.py show`.
- **Verification:** `.venv/bin/python -m pytest tests/test_memory_limit.py tests/test_memory_pool.py tests/test_script_policy.py -q`
- **Owner/scope:** Bug Bounty Harness / memory per script. Without systemd user
  groups, and for `.venv/bin/python` started directly, only the plain limit
  holds: a `MemoryError` at the RAM budget. A script that starts `claude` passes
  `preexec_fn=lift`, because one session reserves more than it uses. System
  `python3` and tools started outside `bbh` are not in the pool.
- **Last verified:** 2026-12-23.

## `memory_guard.py`

- **Purpose:** Read-only host memory headroom check and bounded backoff wait for
  unguarded intensive runs (Docker containers, large local scans, parallel
  child-agent waves). Tools with their own admission, such as the browser
  provisioner, keep their gate.
- **Inputs:** `check`; or `wait` with optional `--timeout-seconds` (default 120)
  and `--poll-seconds` (default 15).
- **Outputs:** One JSON object with `status` (`ok`, `soft`, `hard`),
  `mem_available_mib`, `swap_free_mib`, `swap_total_mib`, `memory_pressure`
  (`some_avg10` and `full_avg10` or null), `reasons`, `retry_after_seconds`, and
  `actions`;
  `wait` adds `attempts`, `waited_seconds`, and `timed_out`. Exit 0 when `ok`,
  1 when pressure remains or `wait` times out, 2 for invalid usage.
- **Mutates:** Nothing; `wait` sleeps with the status retry delay bounded by the
  timeout.
- **Example:** `bbh scripts/memory_guard.py check` or
  `bbh scripts/memory_guard.py wait --timeout-seconds 300`.
- **Verification:** `.venv/bin/python -m pytest tests/test_memory_guard.py tests/test_script_policy.py -q`
  (fixture parsing, threshold classes, injected-clock wait backoff, and
  read-only local CLI calls).
- **Owner/scope:** Bug Bounty Harness / node memory pressure guard; it stops no
  processes and does not replace a tool's own admission.
- **Last verified:** 2026-12-17.
