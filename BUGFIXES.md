# Known defects awaiting their own task

## skills/xss/SKILL.md is over its recorded size budget, from before 2026-12-09 — resolved

**Location:** `skills/xss/SKILL.md`, budget in `tests/skill_size_budget.json`.

**Evidence:** `tests/test_skill_hygiene.py::test_skill_size_does_not_regress` fails
with `xss: 350 lines, budget 311` and `chromium-test: 827 lines, budget 823`. At
`HEAD` the xss file is already **330 lines against a 311 budget**, so the
regression predates the 2026-12-09 deterministic-surface-pass edit; that edit put
its depth in `references/deterministic-surface-pass.md` and adds a net handful of
router lines. `chromium-test` is likewise untouched by it.

**Impact:** a red hygiene test that no longer identifies who broke it, so the next
real regression reads as pre-existing noise. Fix by moving depth out of both
SKILL.md files into `references/` rather than raising the numbers in
`tests/skill_size_budget.json` - the budget is the forcing function, and editing
it to match the file removes the only signal. Do not bundle this into an
unrelated change.

**Fix (2026-12-23):** Out of date: the file is inside its budget and the hygiene test passes.

## Source-site vocabulary has no "server response field" family, so server-data flows cannot be ranked

**Location:** `agents/xss_source_sites.py` (`SOURCE_RULES`); limits
`agents/xss_source_sink_join.py` and the manifest's `top_source_sink_artifacts`.

**Evidence:** the eight source families are all *named browser* inputs -
`url_param`, `url_fragment`, `route_param`, `form_field`, `cookie`,
`web_storage`, `dom_data`, `postmessage`. Nothing represents a value arriving in
a server response and rendered by the client. Measured on one retail-program
corpus (2026-12-09): an Angular checkout chunk reports **5 sink sites and 0
source sites**, and the chunk defining its sanitizer-bypass helper reports
**2 sink sites and 0 source sites**. Both are therefore absent from the ranked
join entirely, scoring nothing - and they were the two halves of the strongest
chain found by hand in that corpus, whose shape was: a reusable framework
trust-bypass pipe, reused by nine chunks, fed a response field through an i18n
interpolation parameter into a raw-HTML binding. The input was an API response
field, which no browser-source rule can match.

**Impact:** any stored or server-reflected XSS whose input arrives as a response
field is invisible to the ranking, and reads as "no sources" rather than as "the
vocabulary does not cover this". That is the silent-zero shape the preflight
exists to prevent, one level up. The highest-value XSS on an API-driven SPA is
usually exactly this shape. Fix: add a response-data family (fetch/XHR/axios
response destructuring, framework store/selector reads, hydration and bootstrap
JSON reads, template-interpolation parameters) and tier it below a URL source,
since server data usually needs a second write primitive to control. Until then,
treat `source_sites: 0` on a sink-bearing artifact as unmeasured and read it by
hand - and keep that caveat in the packet text.

**Partly fixed (2026-12-23, `49a3969d`):** jQuery response callbacks count as a source. `.json()`, `responseText`, HttpClient and page state don't, because they would flood the ranking (1,158 `.json()` reads in 500 bundles, 2 near an HTML write). `sinks_without_named_input` lists the files to read by hand.

## jQuery sink rules miss every call on a variable-held jQuery object — resolved

**Location:** `agents/xss_sink_sites.py`, the `_JQ` prefix pattern (near line 30)
used by every `jQuery.*` rule in `_sites()`.

**Evidence:** `_JQ` requires a literal `$(...)` / `jQuery(...)` head plus up to two
traversal calls from a fixed allowlist (`find|filter|eq|first|last|closest|parent|
children|end|addBack`). A call on a variable already holding a jQuery object does
not match, and neither does a chain through a method outside the allowlist such as
`.empty()`. Minified code almost always holds the object in a variable, so the rules
are near-blind there. Measured on one retail-program corpus (1,621 bodies,
2026-12-09, with caps already removed): **106 files contain a jQuery-style HTML
write and report zero `jQuery.*` signatures.** In one storefront login bundle the
scan reported `jQuery.html: 0` against 8 real `.html(` call sites, one of them
writing a server-supplied field-validation error as HTML - the strongest lead in
that corpus, found only by hand. A `$(sel).empty().html(...)` chain in the same
file is missed for the allowlist reason.

**Impact:** on any jQuery-heavy target (commerce-platform storefronts,
shared byte-identical across ~15 international sites) the sink pass under-reports
HTML writes and the gap is silent — the file still returns other signatures, so it
does not look empty. Fix: let the jQuery rules anchor on a receiver that may be a
bare identifier, and widen or drop the traversal allowlist; guard against the
obvious false positives (`.html()` with no argument is a read, and a non-jQuery
object with a `.html(` method is not a sink) with fixtures for both.

**Fix (2026-12-23):** `1915c7b4`: calls on variables that hold a jQuery object are found; missed `.html(value)` writes on 1,621 retail bundles went from 41 to 0.

## Ledger readers raise on a legacy stored submission state (`raw`, `unsubmitted`) — resolved

**Location:** `agents/finding_visibility.py` (`is_closed_finding`, `submission_state`,
via `normalize_submission`) and `agents/me_ledger.py` (`visible_for_default_work`
call near line 496, `normalize_submission` near line 551).

**Evidence:** these readers pass the stored `submission` through the strict
validator, so a finding stored as `{"state": "raw"}` raises `ValueError invalid
submission state: raw` and the whole lane read fails. Four real findings carry
such states (`raw` x2, `unsubmitted` x2). `set_submission` no longer checks the
stored state (fix/submission-legacy-state), so each finding clears once a new
state is recorded; until then the `me_ledger` prior-work and default-work reads
fail for those lanes.

**Impact:** agent prior-work lookups on an affected lane error instead of
answering. Fix: a lenient read for stored records (unknown state read as
`not_submitted`, unknown result ignored), strict validation kept for writes.

**Fix (2026-12-23):** `d5240781`: old states are read; copies of 61 real ledgers all list.

## Failed-review CLI output stored in the ledger (`review_error`) — resolved

**Location:** `agents/base_team/review.py` (`review_single_finding`, `stage2_review`).

**Evidence:** each failed review stored the whole Codex session output in
`review_error`; one real lane ledger reached 94 MB, 14 findings × ~6.6 MB
(about 550 KB without those values). Nothing reads the field back.

**Fix:** the full text goes to `~/.local/state/bug_bounty_harness/logs/review/...`
(override: `BBH_LOG_DIR`; `XDG_STATE_HOME` honored). The finding keeps a
summary of at most 2000 characters plus `review_log`. Existing ledgers:
`manual_hunter.py <program> --lane <lane> --compact-review-errors [--apply]`.
See `docs/base-team-architecture-spec.md` § Failed-review logs.

## test_portable_import_paths pollutes scope_validator for later recon-ry tests — resolved

**Location:** `agents/test_portable_import_paths.py` (sys.modules handling) and
`tests/test_recon_ry_start_ports.py`.

**Evidence:** `pytest agents/test_portable_import_paths.py tests/test_recon_ry_start_ports.py`
gives 264 failed, 346 passed on beta 1cb7071e and on feat/scope-check-ingest
alike; `tests/test_recon_ry_start_ports.py` alone passes (608). The start-ports
tests resolve `sys.modules[recon_ry.ScopeValidator.__module__]` and expect its
`ScopeFileReadError`, but the earlier test leaves a different `scope_validator`
module object in `sys.modules`, so the raised error is from another class.

**Impact:** any combined run that orders these files together reports 264
false failures and can hide a real regression in the recon-ry scope-read path.
Fix the isolation (restore `sys.modules` entries after the import-path tests)
as a separate task.

**Fix (2026-12-23):** `cff73d0b`: the tests put the shared modules back.

## Legacy-row CDP probe runs inside the lease write transaction — resolved

**Location:** `skills/chromium-test/scripts/browser_profile_lease.py`,
`retired_pre_domain` (called from `cmd_acquire`).
**Evidence:** independent review of `fix/browser-recovery-extension-stale-rows`
(5c443d43): the up-to-2-second loopback HTTP probe of a pre-auth-domain row's
recorded CDP endpoint runs while the lease database holds its immediate write
transaction. A port that accepts but never answers holds the write lock for the
probe timeout; concurrent writers give up after SQLite's default busy timeout.
**Impact and follow-up:** rare stalls/`database is locked` under contention.
Probe candidate endpoints before `BEGIN IMMEDIATE` and re-check row identity
inside the transaction, or shorten the probe. Related pre-existing gap: `start()`
never takes `node_lock` although `automatic_instance` documents "Select under the
node lock"; exclusion currently relies on the lease database and Chrome's
single-instance lock.

**Fix (2026-12-23):** `54830e26`: ports are checked before the lease store is locked.

## Legacy unfenced task-proxy finish can affect a newer generation — resolved

**Location:** `skills/chromium-test/scripts/browser_provisioner.py`,
`finish_proxy` and the `task-proxy-finish`/`task-proxy-recover` parsers.
**Evidence:** independent offline review on receipt base `75515046` sent a
finish identified only by agent/run while a newer lane existed and observed
that newer lane finished. The compatible `--expected-lane` fence protects only
callers that retain and supply their original lane; legacy syntax still permits
the old behavior. An interrupted startup may leave no receipt for the caller.
**Impact and follow-up:** migrate remaining external clients to the lane fence;
consider a separately coordinated breaking change to require it. An operator
must establish ownership independently before recovering an unreceipted startup.

**Fix (2026-12-23):** `c258d628`: without a lane, finish works only while one generation is known.

## Stack-to-program script index and upload assertion drift — resolved

**Location:** `skills/stack-to-program/scripts/README.md:11`, its script record,
and `tests/test_upload_surface_skill.py:34`.

**Evidence:** unchanged beta `2f5a204` reproduces the command-lane check's
rejection of a direct checkout invocation, the script-index check's missing
`**Outputs:**` / `**Mutates:**` fields, and the upload test's obsolete
`Before even a baseline upload` expectation (the skill says `Before a baseline
upload`). Deserialization-depth focused checks do not touch those paths.

**Impact:** three documentation/contract assertions prevent an unfiltered green
`tests/` run. Repair under their owners in a separate bounded task; do not
weaken the lane or script-index checks to release an unrelated skill change.

**Fix (2026-12-23):** Out of date: all three checks pass.

## Legacy report-layout assertions fail against stable FID packets — resolved

**Location:** two tests in `agents/test_sync_reports.py`, one in `agents/test_base_team_ledger_writes.py`, one in `agents/test_base_team_review.py`.
**Evidence:** all four expect `reports/findings/...` while the canonical writer now uses `reports/<FID>/REPORT.md`; they fail identically on unchanged BBH beta when tested with the same installed Bounty Core revision.
**Impact:** related reporting suites remain red despite a working FID packet. Update the tests to assert canonical paths in a separate bounded task; do not revive legacy duplicate report files.

**Fix (2026-12-23):** Out of date: the named test files pass.

## ScopeManager does not load explicit exclusions — resolved

**Location:** `agents/scope_manager.py:17-27`, `_load_domains`, `_load_urls`,
and `is_in_scope`.

**Evidence:** initialization loads only allow domains/URLs and policy metadata;
its candidate scope filenames omit `out-of-scope.txt` and `excluded.txt`.
`is_in_scope` returns on allow matches without checking any exclusion collection.

**Impact:** an explicitly excluded host can still be accepted by ScopeManager
when it matches an allow. This is separate from ScopeValidator's annotation
parsing defect and is intentionally not fixed in that bounded parser task.

**Resolution:** ScopeManager now builds a ScopeValidator over the same canonical
and legacy roots and refuses any target `is_out_of_scope` reports, so exclusion
files, canonical-over-legacy precedence, annotations, wildcard/URL-path deny-wins
matching and invalid-exclusion deny-all are shared rather than reimplemented.
Allow files and the `domains`/`urls` attributes are unchanged. An unreadable
exclusion file now raises `ScopeExclusionReadError` at construction. Regression:
`tests/test_scope_gate_exclusions.py`.

## `agents/sync_reports.py` — FILE_HINT_RE matches an extension inside a longer word — resolved

**Resolution:** branch `fix/manual-hunter-markdown-parse` appends the trailing
`(?![A-Za-z0-9_])` boundary and adds
`TestLooseFallbackFileHint` (hostname note returns no loose finding; dotted
directories and `jquery.min.js`-style stems still resolve). This matters because
`_flexible_findings_for_file` sends any manual-hunter `ValueError` (for example
"missing File") to `_loose_markdown_fallback`. The patterns stay separate: the
manual-hunter pattern rejects dotted file stems to avoid matching hostnames,
which would drop the loose importer's existing `vendor/jquery.min.js` support.
A hostname with a source-like TLD (`example.py`) can still match the loose
pattern. **Identity change:** the old pattern stopped at the first matching
extension. Plain names (`config.json`, `index.html`, `main.cpp`) were already
resolved by manual_hunter's own pattern first, but multi-dot names reaching the
loose fallback (for example `vendor/app.config.json` stored as
`vendor/app.config.js`) get the full name, and so a new ledger identity, on
their next re-sync. Reconcile any duplicate by FID; do not hand-edit the ledger.

**Location:** `agents/sync_reports.py:52` (its own copy of the pattern, independent of
`agents/manual_hunter.py`).

**Evidence:** the alternation includes bare `c`/`h`/`go`/`rs` with no trailing boundary, so
`www.example.com` matches as the path `www.example.c`:

```python
re.search(FILE_HINT_RE, "Asset: www.example.com")   # -> 'www.example.c'
```

**Impact:** a note whose only "path-shaped" text is a hostname gets a corrupted `file`
value instead of being rejected, and `file` feeds finding identity/dedup. Observed in
`manual_hunter` as finding D03 (superdrug), whose asset was stored as
`www.superdrugmobile.c`.

**Fix shape:** same one applied to `manual_hunter.FILE_HINT_RE` — append
`(?![A-Za-z0-9_])` after the extension group. Better still, share one pattern between the
two modules rather than keeping duplicate copies.

Originally deferred from the first manual_hunter ingest-parser fix.

## `manual_hunter.FILE_HINT_RE` truncates leading-dot directories — resolved

**Location:** `agents/manual_hunter.py` `FILE_HINT_RE` (unlabelled file inference
in `parse_finding_text`, shared by manual ingest and `sync_reports`).
**Evidence:** "Observed in .webpack/renderer/preload.js:4" infers
`renderer/preload.js`. The `(?<![\w.-])` lookbehind rejects a match starting at
`.webpack`, so the match starts at the next segment.
**Impact:** an unlabelled dotted path gets a truncated `file` identity. A fix
(`(?:\.?[\w-]+/)*`) changes identity for already-imported raw reports on
re-sync, so it needs its own compatibility decision. It was taken out of the
manual-hunter Markdown parse fix for that reason.

**Fix (2026-12-23):** `db7d5673`.

## `manual_hunter.FIELD_URL_RE` drops parenthesised paths and IPv6 hosts — resolved

**Location:** `agents/manual_hunter.py` `FIELD_URL_RE` / `_declared_url`
(manual-note URL, Endpoint, and Asset values).
**Evidence:** the token class excludes `()[]`, so
`https://host/wiki/A_(b)` is cut to `https://host/wiki/A_`, and
`http://[::1]:8080/x` yields no URL.
**Impact:** such a declared route is stored truncated or refused as "missing
File". Parentheses were excluded so that `(in scope)` annotations and Markdown
links are dropped; a fix must keep those cases.

**Fix (2026-12-23):** `db7d5673`.

## `_infer_class` matches keyword tokens inside longer words — resolved

**Location:** `agents/manual_hunter.py` `_infer_class` (also used by
`agents/sync_reports.py` `_loose_markdown_fallback` and `_normalize_candidate`).
**Evidence:** tokens are plain substrings, so `"rce"` matches `source`,
`resource`, and `force`; `"shell"` matches `PowerShell`. A note with no class token
except "the API returns another user's resource" infers `exec-sink-reachability`.
**Impact:** binary-lane manual notes and every sync_reports import without an
explicit class can store a specific wrong class (still flagged `class_inferred`
by manual_hunter). Web/api manual notes no longer use keyword inference. A fix
needs word boundaries for acronyms while keeping identifier prefixes such as
`readFileSync`.

**Fix (2026-12-23):** `db7d5673`: whole words only. A re-synced report keeps the class its finding has, so nothing is imported twice.

## Runtime dependency test expects a different Bounty Core revision — resolved

**Location:** `tests/test_runtime_dependencies.py:18` and
the former split runtime manifest (now `requirements.txt`).

**Evidence:** the focused test expects Bounty Core
`f3d02453f26a4e221632466c26742dfb55368f28`, while the runtime manifest pins
`1bba64b557aa3b604092b5bad47689fcb40cc0f7`. The failure reproduces on unchanged
beta `5ef9b5b304fa3ce995e3700d32f3e7d4789539ee`.

**Resolution:** single-manifest packaging preserves the existing manifest's
`1bba64b557aa3b604092b5bad47689fcb40cc0f7` pin and updates the regression to assert
the complete preserved dependency set. No Bounty Core upgrade or downgrade is
part of this fix.

## Recon-Ry scope-filter and containment limitations

**Location:** `agents/recon_ry.py`, `start_remote` and `queue_remote`.

**Evidence:** The cached `origin/master` source at immutable
`7c2194a1eff3a100e53a90a9302980441f5f10e0` stages host scope files for
`start` when `--allow-unscoped` is not set and usable allow lines exist; it adds
the out-scope argument only when deny lines exist. `queue` does not stage these
files. The separate local `master` at `b046e03a0105a218db5effaeab23c19e3e37a26d`
lacks start scope-file arguments. These are local refs, not a fresh remote check.

**Impact:** filters and seed checks are not request-level containment; redirects,
browser subresources and nested tools can contact unauthorized destinations.
Queue's host-oriented behavior does not establish exclusion enforcement.
Separately verify request containment before active use. Reconcile affected
branches deliberately; do not describe host filters as a full egress fix.

**Partly fixed (2026-12-23, `7207aa1e`):** `queue` now sends the saved scope files. Containing redirects, subresources and nested tools per request is still open and belongs in the recon-ry repository.

## urlparse accepts a backslash-userinfo host that Go tooling rejects — resolved

**Location:** `agents/scope_validator.py` `_extract_host`, via `urlparse`.

**Evidence:** `https://login.epicgames.com\@api.epicgames.com` parses with
hostname `api.epicgames.com`, so scope says in-scope, while the visually
leading host is the explicitly excluded `login.epicgames.com`. Go-based tools
reject the backslash; browsers treat `\` as `/`. Pre-existing: reproduces
identically before the scope normalization change.

**Impact:** a parser differential between the scope gate and the tools it
gates. Not exploitable through the current corpus, but the gate should agree
with whatever actually issues the request. Needs its own task.

**Resolution:** ScopeValidator's `_extract_host` already refuses backslashes,
userinfo, percent escapes, control characters and malformed ports (`db9f27dc`).
ScopeManager kept its own `urlparse` copy with the same differential; it now
uses the shared `_extract_host`, as do the two checks in the next entry.
Regression: `tests/test_scope_gate_exclusions.py`.

## Suffix scope checks outside the subdomain agent use unparsed hosts — resolved

**Location:** `harness_core.py` `HarnessConstraints.is_in_scope` / `enforce`;
`agents/recon/asset_intelligence.py` `host_from_value` / `scope_matches`.

**Evidence:** found while auditing PC-20261030-002207-67d5e107 on beta
`3f72ed81` (the subdomain agent itself is fixed; see
`tests/test_subdomain_suffix_scope_matrix.py`). `HarnessConstraints` suffix-matches
`urlparse(url).netloc`, so `https://evil.test\.target.com/` is in scope for
`target.com`, while `requests`/urllib3 2.7 prepare it as
`https://evil.test/%5C.target.com/`. No in-repo `enforce()` caller was found
(docstring example only). `scope_matches('*.target.com', v)` splits non-URL
values only on `/` and `:`, so `evil.test?x=.target.com` and
`evil.test#.target.com` are labeled in-scope; that module sends no
per-candidate requests.

**Impact:** conditional. An external caller that gates `requests` traffic with
`enforce()` can reach another authority. Asset-graph records can carry a wrong
`in-scope` label. Fix each under its own task by reusing the parsed-host check
(`scope_validator._extract_host` / `subdomain_agent.is_target_host`).

**Resolution:** both use ScopeValidator's `_extract_host`/`_safe_host`.
`HarnessConstraints` keeps its contract (http(s) in any letter case, port
80/443, suffix match) and lets a scope-module import failure propagate instead
of denying silently. Asset labels read a bare value as an http authority, so
`host:port` keeps its label and `evil.test?x=.target.com` labels as
`evil.test`; an unparseable URL/host labels out-of-scope when exclusions exist.

The real fuzz caller was also ungated: `run_campaign.py run --agent fuzz` built
`FuzzAgent(campaign)` without a program, so `FuzzAgent.is_in_scope` returned
True and `HarnessConstraints` (campaign domain list, no exclusions) was the only
check; `in-scope.txt` `x.com` plus `out-of-scope.txt` `admin.x.com` let
`https://admin.x.com` through. Even with a program, only the target was checked:
wordlist entries such as `admin` reached ffuf under a `https://x.com/admin`
exclusion, and a target with `?query`/`#fragment` put `FUZZ` beside, not under,
an allowed path. `run_fuzz` now passes the campaign's recorded
`program_config.program` and refuses to run (exit 1, no requests) without a
valid one; `FuzzAgent` without a program raises; an empty saved scope raises
from `run()`. The program's ScopeValidator (allows and exclusions, path
exclusions case-insensitively) now checks the target and each concrete URL
handed to ffuf (`<target path>/<entry>`, query/fragment dropped), and
HarnessConstraints checks the target's domain. What ffuf does after sending a
URL (redirects) is not gated; see the ffuf redirect entry. A campaign without a
recorded program needs a new campaign (`init --campaign <new-id> --program
<program>`); `--force` on the old one resets its findings and fuzz state.
Regression: `tests/test_scope_gate_exclusions.py`.

## Proxy-store private-ancestor fence can never pass under `/tmp` — resolved

**Location:** `skills/chromium-test/scripts/proxy_store.py:60-78`,
`_open_private_parent`.

**Evidence:** the loop reads each ancestor's mode *before* descending, and raises
`PermissionError: Proxy store ancestor is group/world writable` when
`mode & 0o022` and `private_fence` is still unset. `/` is `0755` so it does not
set the fence (`mode & 0o011` is nonzero); the next component is `/tmp` at
`1777`, which trips the check. The `0700` directory that would set the fence
(e.g. `/tmp/pytest-of-ryushe`) is deeper and never reached. Confirmed by reading
the traversal and by `stat /tmp` = `1777`. Introduced by `5fbb569` / `a0717c4`;
reproduces on unchanged beta, independent of the XSS sink-inventory fix.

**Impact:** `agents/test_proxy_store.py` fails against pytest's own basetemp, and
**any real run whose proxy store resolves under `/tmp` is blocked**, however
private the store directory itself is. The default store at
`~/.local/share/ghost/proxy-store/` is unaffected. Needs its own task: either set
the fence from a later `0700` component or evaluate the final directory rather
than failing on the first world-writable ancestor.

**Fix (2026-12-23):** Out of date: it works under `/tmp`, and a test shows it.

## Canonical findings file not written where sync_reports asserts — resolved

**Location:** `agents/test_sync_reports.py:787`; writer under the manual
finding-tiers path.

**Evidence:** import reports success (`ADDED D01`, `Imported: 1 new findings`)
but `canonical_reports` is empty, so the canonical findings `.md` is absent from
the asserted location. Reproduces on unchanged beta; distinct from the legacy
report-layout assertions already recorded above, which are path-expectation
failures rather than a missing write.

**Impact:** a successful-looking import can leave no canonical report on disk,
so a finding may be silently unrecoverable from the reports tree. Needs its own
task on the owning branch.

**Fix (2026-12-23):** Out of date: the test passes.

## Recon-Ry start-port suite fails after the portable-import test in one run — resolved

**Location:** `agents/test_portable_import_paths.py:31-42` and
`tests/test_recon_ry_start_ports.py:109`.

**Evidence:** the portable-import test pops `scope_validator` from
`sys.modules`; a later start-port test reads
`sys.modules[recon_ry.ScopeValidator.__module__]` and raises
`KeyError: 'scope_validator'`. Running both in one pytest session on beta
`3f72ed81` gives 264 start-port failures; the start-port file alone passes 608.

**Impact:** combined scope-suite receipts show 264 false failures that can mask
a real regression. Fix the test isolation (restore the popped module or resolve
the class's module without `sys.modules`) in its own task.

**Fix (2026-12-23):** `cff73d0b`: same cause as the portable-import entry.

## HarnessConstraints never matches wildcard campaign scope entries — resolved

**Location:** `harness_core.py` `HarnessConstraints.is_in_scope`;
`program_config._load_in_scope_domains` feeds it `in-scope.txt` host lines.

**Evidence:** an entry such as `*.example.com` is compared as a literal host
or `.*.example.com` suffix, so it grants nothing; only bare-domain entries
grant subdomains. `agents/fuzz_runner.py` therefore raises `HarnessViolation`
for a wildcard-only target that ScopeValidator accepts (same on beta `3f72ed81`).

**Impact:** fails closed (lost fuzz coverage, not a scope escape). Decide
whether `*.` entries should grant subdomains before changing it.

**Fix (2026-12-23):** `b5031f37`.

## Asset-intelligence URL-path exclusions are bypassed by path spellings — resolved

**Resolved 2026-12-22:** `classify_scope` uses ScopeValidator's exclusion
matching, and every URL spelling below is labelled `out-of-scope`. Only the bare
`user@admin.x.test` form still labels `unknown`, which grants nothing.

**Location:** `agents/recon/asset_intelligence.py` `scope_matches` (URL-pattern
branch), used by `classify_scope`.

**Evidence:** with in-scope `*.x.test` and exclusion `https://x.test/admin`,
`https://x.test:443/admin`, `https://x.test//admin`, `https://x.test/%61dmin`,
`http://x.test/admin`, `https://x.test/admin;x` and bare `x.test/admin` are all
labeled `in-scope` (lexical prefix match on the raw string). ScopeValidator's
exclusion matching treats these as excluded.

**Impact:** labels only (the module sends no per-candidate requests), but
`target_intel` can rank an excluded path as in scope. Reuse ScopeValidator's
URL-pattern exclusion matching in its own task. Relatedly, exotic spellings of an
excluded host that are not URL/domain-shaped (e.g. bare `user@admin.x.test`)
label `unknown` rather than `out-of-scope`.

## ffuf redirect following is not scope-contained — resolved

**Location:** `agents/fuzz_runner.py` `_execute_ffuf` (`-r` when
`rate_limit_events > 0`).

**Evidence:** after any rate-limit event the fuzz agent passes `-r`, so ffuf
follows each response's redirects itself. Only the URLs BBH hands to ffuf are
scope-checked; a redirect from an in-scope URL to an excluded or third-party
destination is followed without a check.

**Impact:** request containment gap during rate-sensitive fuzzing. Drop `-r`
(record 3xx `Location` as a finding instead) or verify ffuf's redirect behavior
under a scope-enforcing proxy, in its own task.

**Fix (2026-12-23):** `98cb5fc0`: the fuzz agent follows no redirects.

## ScopeValidator accepts only lowercase http(s) schemes — resolved

**Location:** `agents/scope_validator.py` `_extract_host` (`startswith("http://")`).

**Evidence:** `HTTPS://api.example.com/` yields no host, so ScopeValidator,
ScopeManager and every consumer refuse it even when `api.example.com` is in
scope. HarnessConstraints and asset labels lowercase the scheme first.

**Impact:** fails closed (lost coverage for uppercase-scheme inputs, no escape).
Lowercase the scheme in `_extract_host` in its own task if those inputs matter.

**Fix (2026-12-23):** `28a48987`, and the scope file helpers too.

## ScopeManager URL allows ignore the port — resolved

**Location:** `agents/scope_manager.py` `is_in_scope` (base-URL check).

**Evidence:** with allow `https://app.x.org`, ScopeManager accepts
`https://app.x.org:8443/` because the base URL is rebuilt from scheme and host
only; ScopeValidator refuses it (allows do not extend to another port).

**Impact:** the two gates disagree on allows. No production caller uses
`ScopeManager.is_in_scope` (`scripts/program_init.py` reads only
`domains`/`urls`), so this is latent.

**Fix (2026-12-23):** `28a48987`.

## ScopeManager mixes canonical and legacy allow files — resolved

**Location:** `agents/scope_manager.py` `_load_domains` / `_load_urls` /
`_candidate_files`.

**Evidence:** ScopeManager unions allows from canonical and legacy
`in-scope.txt`/`domains.txt`/`scope.txt`; ScopeValidator uses only the first
present allow file. With canonical `in-scope.txt` plus legacy `domains.txt`
`legacy.x.io`, ScopeManager accepts `legacy.x.io` and ScopeValidator refuses it.

**Impact:** the gates can disagree on allows; latent, since no production caller
uses `ScopeManager.is_in_scope`. `program_init` recon seeds also include the
legacy allows. Decide whether ScopeManager should adopt ScopeValidator's
allow-file selection.

**Fix (2026-12-23):** `28a48987`.

## Further pre-existing browser/task-proxy suite failures on beta `3f72ed81` — resolved

**Location:** `agents/test_browser_selection.py` (15),
`agents/test_browser_resources.py` (10), `agents/test_cdp_handoff_receipt.py` (1),
`agents/test_task_proxy_mount_selection.py` (1), `tests/test_task_proxy_incident.py`
(9), `tests/test_task_proxy_incident_fence.py` (3),
`tests/test_task_proxy_incident_process.py` (12).

**Evidence:** an unchanged detached `origin/beta` 3f72ed81 worktree, run per
module with the BBH `.venv` and a short scratch `--basetemp` (longer basetemps
add `AF_UNIX path too long` failures), produced exactly these failures; the
`fix/browser-leak-swap-admission` branch produced the identical failing test
IDs. Several selection/resources cases receive `status: profile-unavailable`
from `require_safe_running_profile` where the test expects selection or
`driving-mode-mismatch`; others fail with `PipeBrowser` lacking
`meaningful_count`. Cause not separated (fixture drift vs. environment).

**Impact:** these modules cannot currently gate browser changes by an
unfiltered green run; compare failing IDs against the base instead. Repair in a
separate task on the owning branch.

**Fix (2026-12-23):** Out of date: all named modules pass.

## Malformed `ledger.json` is silently replaced by an empty ledger on write — resolved

**Resolution:** Bounty Core beta `5f5a66ac` (merge `c943ad3`, reviewed) makes every ledger read fail closed with `LedgerReadError` on unreadable, malformed or unsupported-schema storage before any write, preserving the bytes; BBH now pins that revision.

**Location:** Bounty Core `bounty_core/ledger.py` `_read_payload` /
`_locked_payload` (pinned revision `9db8b23d`), reached from every exclusive
writer: `patch_finding_by_fid` (`manual_hunter.py --edit-finding`,
`--set-submission`), `import_finding`, `ledger_add`, team reservations.
**Evidence:** on synthetic storage, a truncated `ledger.json` followed by one
`patch_finding_by_fid` call returned `None` and rewrote the file as
`{"version": 2, ..., "findings": []}`. `_read_payload` maps a JSON decode error
to the default payload and `_locked_payload` writes it back atomically.
**Impact:** one Board edit on a partially synced or corrupted ledger erases every
finding in that lane. `manual_hunter.py --delete-finding` checks the raw file
under the lock and fails closed (`agents/ledger_tombstones.py`), but the other
writers do not. Fix in Bounty Core (raise on an unparseable existing ledger),
then bump the BBH pin; tracked separately from the ledger-delete feature.

## Bounty Core appends `findings.jsonl` rows outside the ledger lock

**Location:** Bounty Core `bounty_core/ledger.py` `add_finding`, EVIDENCE_ONLY
branch (`ledger.py:1831-1832` at pin `9db8b23d`): `_append_jsonl_event` runs
after `_locked_payload` has been released.
**Evidence:** reviewer repro `e.py` (section B), on synthetic storage. A row
appended during `manual_hunter --delete-finding` was dropped by the sidecar
rewrite before the rewrite started re-reading the file just ahead of
`os.replace`.
**Impact:** BBH now re-plans from the file's current bytes immediately before
the replace (`agents/ledger_tombstones.py` `_apply_sidecar_scrub`), which leaves
only a sub-millisecond read-to-rename window. A row appended in that window
can still be lost. Fix upstream by appending under the ledger lock; there are
no BBH callers of this path today.

## Bounty Core storage normalizers accept `.` and `..` program/lane names

**Location:** Bounty Core `bounty_core/storage.py` `normalize_program` and
`normalize_lane` (pinned `9db8b23`), reached through `resolve_storage` and BBH's
`agents.storage_resolver` / `agents.attempts.resolve_attempts_path`.
**Evidence:** both normalizers keep `.` in their allowed set, so
`normalize_program("..") == normalize_lane(" .. ") == ".."`. In a disposable
root, `resolve_storage("..", lane="web", create=True)` scaffolded
`<root>/web/{reports,ledgers,context,...}` and `<root>/shared` beside
`web_bounty/`; `resolve_storage("example", lane="..", create=True)` scaffolded
lane directories directly inside `web_bounty/example/`.
**Impact:** any BBH caller passing an unchecked program or lane can scaffold or
write outside the program tree (for example `~/Shared/shared`). The
`scripts/append_attempt.py` CLI now rejects empty, `.`, `..`, and path-like
values before resolving, but other callers remain exposed. Repair in Bounty Core
(reject dot-segment names in both normalizers) with a BBH pin bump; do not
patch around it per caller.

**2026-12-23, `383ae009`:** BBH refuses both names itself. Core still accepts them.

## `append_attempt` counts null required fields as present — resolved

**Location:** `agents/attempts.py`, `append_attempt` required-field check.
**Evidence:** `str(None).strip()` is `"None"`, so `{"tool": None, ...}` passes the
BBH check; Bounty Core then rejects the alias with
`event missing required fields: producer`, naming the Core field rather than
the BBH one. Non-string values such as `5` or `[]` pass both checks and are
stored. The shell CLI rejects null and non-string required fields itself.
**Impact:** Python callers get a confusing error for null fields and can store
non-string required fields (schema drift). Decide in a separate task whether
the library should require nonempty strings for the five fields.

**Fix (2026-12-23):** `5b4d38bc`: null and empty required fields are refused by their own name.

## Dormant-split navigation assertion expects a bare-FID packet link — resolved

**Location:** `agents/test_dormant_split.py:586`,
`TestSharedDormantSubtierPreservation.test_promotion_and_reporting_preserve_dormant_subtier_labels`.
**Evidence:** fails identically on unchanged beta `0821e438` and on
`fix/ledger-write-hot-path` with Bounty Core at the requirements pin `9db8b23d`.
The test asserts `D01/EVIDENCE|D01]]`, but the reserved packet is
`D01-<title-slug>/` and the navigation link is
`[[../../D01-dormant-active-dom-sink/EVIDENCE|D01]]`.
**Impact:** one red test in the ledger-adjacent suites. Update the assertion to
match the titled packet in a separate bounded task. Do not change packet naming
to satisfy it.

**Fix (2026-12-23):** Out of date: the test passes.

## MapStore consumers do not follow supersede chains — resolved

**Location:** Application Behavior `observation_paths` in `agents/map_store.py`
(`write_behavior`, `query_behaviors`).
**Evidence:** found in review of `fix/mapstore-update-in-place`. A titled MapStore
re-write archives the prior entry with `superseded_by`. Behavior records keep the archived path in
`observation_paths`; only `behavior show` displays the forward link.
**Impact:** a behavior lookup can start from superseded evidence.
In a separate task, decide whether it should resolve or surface
`superseded_by` (for example a warning naming the current path), without
rewriting stored IDs implicitly.

**Fix (2026-12-23):** `0aa35279`: lookups name the current entry; stored IDs aren't rewritten.

## Proxy incident-capture test needs `TMPDIR` set — resolved

**Location:** `tests/test_task_proxy_incident_capture.py` line 18
(`tempfile.TemporaryDirectory(dir=os.environ['TMPDIR'])`).
**Evidence:** `CapturePreflight::test_managed_capture_must_be_private_and_held_for_write`
raises `KeyError: 'TMPDIR'` when the variable is unset; reproduced on beta e6de1b81
during feat/close-to-bug-plan.
**Impact:** the full suite reports a false failure on hosts without `TMPDIR`. Fix:
use `tempfile.gettempdir()` or `os.environ.get('TMPDIR')`.

**Fix (2026-12-23):** `5084811e`.

## manual-places-to-hunt skill test expects removed wording — resolved

**Location:** `agents/test_manual_places_to_hunt_skill.py` line 30 and
`skills/manual-places-to-hunt/SKILL.md`.
**Evidence:** `test_skill_preserves_canonical_owners_and_live_action_gate` looks
for "perform it only after\nthe user requests it", which the skill no longer
contains; fails on beta e6de1b81.
**Impact:** a red skill test hides real regressions in that skill. Decide whether
the live-action gate wording moved on purpose, then update the test or the skill.
**Fix:** it moved on purpose (`d8c49d36`, live-first validation), so the test now
checks the current gate.

## `HARNESS_SHARED_BASE` is documented but the storage resolver ignores it — resolved

**Location:** `bounty_core.storage.resolve_storage` (installed package; BBH imports
it through `agents/storage_resolver.py`), used by `scripts/program_init.py` and
`agents/me_ledger.py`.

**Evidence:** skills such as `account-management` tell agents to resolve
`$HARNESS_SHARED_BASE`, but `resolve_storage` reads only `root_override` and
otherwise uses `Path.home() / "Shared"`. With `HARNESS_SHARED_BASE` pointed at a
scratch directory, `program_init.py ledger-repro --lane web --skip-scope` and a
`me_ledger.py add` both wrote under the real `~/Shared/web_bounty/ledger-repro/`
(found and removed 2026-12-03). Browser and task-proxy code does honor the variable.

**Impact:** a run that sets the variable to isolate itself (tests, labs, another
host's mount) still writes program state into the real shared tree. Fix in Bounty
Core's resolver (honor the variable when no `root_override` is given) or correct
the skills to name `--root`; pick one owner.

**Fix (2026-12-23):** `383ae009`: `agents/storage_resolver.py` applies it for every BBH store; `recon_docs.py` and `live_needs.py` followed in the merge.

## Most stores ignore program aliases, so one program's data sits in two trees

**Location:** every caller of `resolve_storage()` directly (`map_store`, `leads`,
`controls`, `coverage`, `blockers`, `me_ledger` and others).
`agents/storage_resolver.py` has `canonical_program()`, which follows a
`scopes/<alias>` symlink, but only `resolve()` applies it.

**Evidence:** `scopes/anduril` links to `anduril_industries` and
`scopes/livenation` to `live_nation`. `~/Shared/web_bounty/` has separate
`anduril` and `anduril_industries` trees, and Live Nation's data is under the
alias `livenation` (checked 2026-12-22).

**Impact:** an agent that uses the other spelling sees none of the program's
leads, controls or coverage. Merge the split trees first: turning the alias on
before that would hide whatever is in the tree it stops reading.

**2026-12-23, `383ae009`:** a program with two trees now names the other one on stderr. Merging the two Anduril trees is Ryushe's decision: they share 14 paths, 9 of them differ, and `anduril` holds 9 map entries that following the alias would hide.

## JS deep-review packets name Canva as the in-scope owner for every program — resolved

**Location:** `agents/js_analyzer.py`, `build_packet` Review Goals ("Keep scope
boundaries explicit: Canva-owned endpoints can become test targets ...").

**Evidence:** the line is a fixed string, so every program's packet tells review
workers that "Canva-owned" endpoints are the testable set. Seen while adding the
vendor-script packet header (fix/js-vendor-scripts-on-scoped-origin, 2026-12-03).

**Impact:** low but misleading scope wording in every non-Canva packet. Fix: say
"in-scope endpoints" (or the program's scope hosts) instead of a program name.

**Fix (2026-12-23):** `7b00ceea`.

## skills/pullscope/SKILL.md exceeds its recorded size budget — resolved

**Resolved:** the skill is back at its 60-line budget (checked 2026-12-22).

`tests/test_skill_hygiene.py::test_skill_size_does_not_regress` fails on the beta
tip (`pullscope: 74 lines, budget 60`), independent of any pending change.
Observed 2026-12-04 while adding `test_playbook_references_are_skill_relative`;
`skills/pullscope/` was not touched by that work. Either trim the skill back under
60 lines or re-ratchet `tests/skill_size_budget.json` deliberately.

## _infer_review_tier downgrades confident findings on substring matches — resolved

`agents/manual_hunter.py:_infer_review_tier` substring-matches its `blocked` and
`vague` word lists against a blob that includes `description` and `review_notes`,
with no negation handling. Confident findings are therefore downgraded:

```
DORMANT_ACTIVE        <- "DOM XSS fires on page load with no user interaction at all."
DORMANT_HYPOTHETICAL  <- "The attacker may read any note on the origin."
CONFIRMED             <- "DOM XSS fires on page load via autofocus onfocus."
```

The first matches `"user interaction"` while *denying* that it is needed; the
second matches the hedge `"may"` while using it as a capability claim. Both are
strength statements scored as weakness. Observed 2026-12-04 when a lab hunt's
confirmed DOM XSS was tiered DORMANT_ACTIVE for saying it needs no interaction.

**Impact:** real findings mis-tiered at ingest, which changes review routing.
Fix direction: match preconditions in the `Attacker needs`/`blocked_reason`
fields rather than free prose, and require word boundaries plus negation
awareness for any description-level hedge match.

**Fix (2026-12-23):** `db7d5673`: whole words, with negation. "The attacker may read any note" still counts as doubt on purpose, because it can mean either.

## 49 same-skill references use a repo-root path that an agent's cwd cannot resolve — resolved

`skills/<name>/**.md` cites 49 of its own skill's references as
`skills/<name>/references/<file>.md`. That is repo-root-relative, so it does not
resolve from an agent's cwd (a target lane) -- the same defect fixed for
`prompts/` in `413e2135`. Verified from `/mnt/bounty/dompurify-lab/web`:
`cat skills/xss/references/payload-selection.md` -> No such file or directory.
All four XSS lane skills route through that exact path.

Shortening them to the skill-relative `references/<file>.md` was attempted on
2026-12-04 and **reverted**, because it is not safe as a blanket rewrite:

- `tests/test_js_hunt_skill.py::test_js_router_references_resolve_from_bbh_root`
  documents the repo-root form as deliberate for `js`, whose workflow runs from
  the BBH repository root (`bbh agents/js_analyzer.py`). It asserts the literal
  `skills/js/references/offline-fanout.md` is present and that the
  double-prefixed path does not exist.
- 8 further occurrences are `**Canonical path:**` / `Supersedes:` declarations,
  which name a location rather than instruct a read, and must not change.

Fix direction: audit the 49 per skill rather than sweeping. Where the skill does
not declare a repo-root working context, the skill-relative form is correct;
where it does, keep the repo-root path and name `bbh --print-command` beside it.

**Fix (2026-12-23):** `2b9cb360`: 39 read-this paths open from the skill's folder, and a hygiene test checks new ones. `js` keeps the repo-root form on purpose.

## Compiled-framework and minified blind spots left in the XSS site rules

**Location:** `agents/xss_sink_sites.py` (`_sites`) and
`agents/js_analyzer.py` (`SINK_KEYWORDS`).

**Evidence:** audited on `fix/xss-site-minified-coverage` (2026-12-04) against
`/mnt/bounty/sumsub-mbb-og/web/recon/js/_library/` — 1989 Vite/esbuild Vue
bundles plus one Next.js app — after that branch fixed the backtick literal
class, the compiled vnode prop-key form, and the per-rule cap ordering. Each
item below is confirmed by a literal corpus search, not assumed:

- **Source-text-only directive rules cannot fire on a built bundle.**
  `Vue.v-html` (`\bv-html\s*=`), `Alpine.x-html`, `Astro.set:html` and
  `Svelte.@html` (`\{@html\s+`) scored 0 hits across the corpus. The one
  `v-html` literal present is Vue's compiler error-message table
  (`cockpit.sumsub.com/checkus/assets/chunk-i3el5lu7.js` @4101177). Vue and JSX
  are now covered by `CompiledVNode.innerHTML`; Svelte 4 compiles `{@html x}` to
  `.innerHTML =` (covered), but Svelte 5 compiles it to a `$.html(node, …)`
  runtime call that no rule matches. Alpine and Astro directives live in server
  HTML, not in a JS bundle. Fix direction: add the Svelte 5 compiled form, and
  re-scope or retire the attribute-text rules so a zero is not read as absence.
- **`Angular.Renderer2.setProperty(innerHTML)` requires a receiver literally
  named `renderer`/`renderer2`,** which a bundler renames. 13 corpus files
  contain `setProperty(`; every one is `CSSStyleDeclaration.setProperty` for a
  CSS custom property, and 0 are Angular. (`$compile`, `$sce` and
  `bypassSecurityTrust*` keep their names through minification, so those rules
  are fine; they scored 0 only because this corpus has no Angular.)
- **A computed member write through a variable holding the property name is
  unmatched.** Vue's runtime patchProp is
  `if(t===`innerHTML`||t===`textContent`){…e[t]=…}` —
  `chunk-kmcj13ib.js` @109856 and `websdk2/static/2FU9adyvt.js` @111669. Not
  fixed because the only cheap seed (`t===`innerHTML``) fires on every Vue
  runtime bundle and names the framework rather than the application; it needs
  one-hop constant propagation to be worth a pointer.
- **`document.implementation.createHTMLDocument()` has no rule.** 7 corpus
  files; 5 are DOMPurify's own feature detection and 2 are real inert-parse
  construction (`entry-d4v1qda6.js` @228390, `chunk-c0hhlxfd.js` @155021).
  Worth an `html_parse` / `candidate` signature beside
  `DOMParser.parseFromString`: low volume and a reliable fingerprint of an
  in-bundle HTML sanitizer worth reviewing.
- **`document.write` through an iframe handle is unmatched**
  (`document.write`/`writeln` require the literal receiver `document`, so
  `frame.contentDocument.write(x)` is missed). No corpus evidence: 2 files read
  `.contentDocument` for iframe traversal and neither calls `.write` on it, so
  this is recorded rather than fixed.

**Ruled out, do not add:** `insertAdjacentElement` (1 file,
`websdk2/static/2FU9adyvt.js` @1197906 — it takes an Element, parses no markup,
and is not an HTML-injection sink); `XSLTProcessor` (0 files);
`shadowRoot.innerHTML` (already covered, since `Element.innerHTML` matches
`.innerHTML=` on any receiver; 11 files mention `shadowRoot`, none assign to its
`innerHTML`); object-key URL props `href:` / `src:` / `action:` /
`formaction:` as a `url`-tier rule (measured 269/103/96/0 files and
1715/391/421/0 sites, dominated by `({href:t})=>` router-slot destructuring
reads, `<img src>` and the domain word "action" — a rule that noisy would bury
the 8-file `innerHTML:` signal).

**Impact:** a zero sink-site count on a built bundle of these frameworks is not
evidence of absence, and the four directive-text rules make the catalog look
broader than it behaves. Fix each as its own task; sequence the Svelte 5 and
`createHTMLDocument` additions first, since both are cheap and corpus-bounded.

**Partly fixed (2026-12-23, `1915c7b4`):** Angular bindings, renamed `setProperty` and `contentDocument.write` are found. Still open: a write through a computed name (`e[key] = x`), and Svelte 5's `$.html()` after minifying.

## test_proxy_reconcile_regressions: 3 failures on the beta tip — resolved

**Resolved:** the whole file passes (checked 2026-12-22).

`agents/test_proxy_reconcile_regressions.py` fails 3 of 4 cases on the beta tip
(`465c55dd`), independent of any pending change:
`test_shared_index_preserves_explicit_empty_transport` and
`test_shared_index_defaults_to_browser_when_transport_is_absent` get
`index_store(...)['status'] == 'index-failed'` instead of `'indexed'`, and
`test_raw_search_resolves_logical_and_generated_lanes` fails with them.

Observed while verifying `fix/coverage-caps`, which touches none of
`skills/chromium-test/scripts/proxy_store.py`, the raw-history search, or their
fixtures. Fix direction: run the one failing case with `-x` and read the
`index-failed` reason the store returns; the status is swallowed into the
assertion rather than reported.

## threat_map.py ships a live-format Tavily API key as a committed default

**Location:** `threat_map.py:43` — `TAVILY_KEY = os.getenv("TAVILY_KEY", "<58-char tvly-dev-... literal>")`.

**Evidence:** the fallback value has Tavily's live key shape (`tvly-dev-` prefix,
58 characters) and is tracked in Git, so it is in the history of `beta` and
`main`, not only the working tree. Found while auditing that file for item caps
on 2026-12-04; the value is not reproduced here.

**Impact:** anyone with repository read access can use the key, and `fix/coverage-caps`
raises this file's Tavily `max_results` 5 → 20 and runs every public-report query,
so it is now exercised harder. **Rotate the key at Tavily first** — removing the
literal does not revoke it. Then drop the default to `""`, require the env var,
and check the same file's other `os.getenv` defaults. A history rewrite is a
separate decision; rotation makes the committed value worthless either way.

**2026-12-23, `a364d5ba`:** the key is out of the code. It is still in Git history, so it must be revoked at Tavily.

## hunter_memory_adapter aborts the remaining claim rows on one bad row — resolved

**Location:** `agents/hunter_memory_adapter.py` — in the claims branch the
`except Exception` sits outside the `for` loop, unlike the attempts branch,
where it is inside.

**Evidence:** found during review of `fix/coverage-caps` on 2026-12-04; present
on the base commit too, so it predates that branch. The attempts loop records
one error per bad row and continues; the claims loop records one error and stops.

**Impact:** a single malformed claim row silently drops every later claim of that
run, and the returned `errors` list shows one message, so the loss looks like one
skipped row. Fix by moving the `try` inside the loop to match the attempts path.

**Fix (2026-12-23):** `5b4d38bc`: a bad row is skipped and counted.

## agents/test_js_analyzer.py spends ~2 minutes blocked, not computing — resolved

**Location:** `agents/test_js_analyzer.py` (347 cases).

**Evidence:** observed while verifying `fix/coverage-caps` on 2026-12-04: the
file alone takes ~117s, around 43% of a 273s touched-area run, while every file
that exercises the rate limiters takes 2-4s. CPU use during it is near zero
(~3s of CPU at ~5%), so it is blocked on I/O or a sleep rather than working.
~0.34s per test points at a per-test subprocess spawn or an unmocked wait.

**Impact:** pre-existing CI cost, not caused by that branch — the same file on a
clean base checkout ran past 540s without finishing. Likely a cheap fix once the
blocking call is identified; worth its own task.

**Fix (2026-12-23):** `64dfe6cd`: it was waiting on real requests to web.archive.org. It sends none now.

## Smali pattern tuples carry an `evidence` field nothing reads — resolved

**Location:** `agents/apk_analyzer.py` — `SMALI_PATTERNS` tuples' fifth element.

**Evidence:** the loop unpacks `evidence` but `add()` is passed
`snippet[:200]` instead, so the per-rule evidence string never reaches output.
Found on 2026-12-04 when correcting one of those strings, which revealed the
correction can have no visible effect.

**Impact:** cosmetic but misleading: the strings read like output and are
maintained as if they were. Either pass them to `add()` or delete the field.

**Fix (2026-12-23):** the field is gone.

## The fenced absence CLI test reads the host's shared proxy lane — resolved

**Location:** `agents/test_shared_default_absence.py`,
`test_fenced_cli_unavailable_supervisor_returns_unknown`.

**Evidence:** it runs `mitm_lane.py --lane hoster-default-8080
classify-default-absence` with the caller's `HOME` and `PATH`, so it reads the
real lane state and queries the real systemd. Found 2026-12-22 while fixing the
same flaw in `test_shared_default_attestation.py`, where the command also sent a
TLS probe through the live proxy.

**Impact:** read-only, but the result depends on the host: `unknown-state` is
what a running shared lane gives, not proof that an unavailable supervisor was
handled. Give it a temporary `HOME` and an empty `PATH`, as the attestation test
now does.

**Fix (2026-12-23):** `bccfed10`.

## Host note: user-site cryptography breaks system mitmproxy

**Location:** host environment, not the tree:
`~/.local/lib/python3.12/site-packages/cryptography` (50.0.2).

**Evidence:** `/usr/bin/python3 -c "from mitmproxy import http"` fails with
`AttributeError: module 'lib' has no attribute 'GEN_EMAIL'` from
`/usr/lib/python3/dist-packages/OpenSSL`; the same import succeeds with `-s`.
System mitmproxy is 8.1.1 and writes/reads an older flow format than the venv's.

**Impact:** anything invoking system python for mitmproxy without `-s` fails on
this host, and a capture written by the newer mitmproxy cannot be indexed by
the system one. Production guards this with `-s` and
`scrub_user_site_for_mitmproxy`; keep new callers on that convention, or remove
the user-site package. A fixture that indexes through a particular mitmdump
must write its capture with that install's interpreter:
`agents/test_standalone_index_review.write_flow_with` does this, and holds a
pre-patch `Popen` so it still runs in suites that stub subprocess.

## The ancestor-safety walk is implemented three times — resolved

**Location:** `skills/chromium-test/scripts/proxy_store.py`
(`_open_private_parent`), `skills/chromium-test/scripts/mitm_lane.py`
(`_safe_existing_directories`) and `agents/browser_auth_site_contract.py`.

**Evidence:** all three rejected a group/world-writable ancestor without
considering the sticky bit, so every path under `/tmp` was refused; the same
one-line correction had to be made in each on 2026-12-07.

**Impact:** a security-relevant rule with three owners drifts silently, and the
next correction has to find all three. Worth one owner with three callers.

**Fix (2026-12-23):** There are four copies, and their last step differs on purpose. `c7a92a5c` holds all four to one table of cases.

## Released-lease rows still report `canonical-owner-unverified` forever

**Location:** `skills/chromium-test/scripts/browser_provisioner.py`, `maintain`
and `canonical_owner`.

**Evidence:** of the 9 stranded running rows on this node on 2026-12-07, 4 held
an `expired` lease and 2 an already `released` one. The expired case is now
reclaimed; the released case is still refused, because `3e93b799` (2026-10-27)
deliberately kept it manual and its own review left an unresolved concern about
the canonical check not being atomic with the stop across the two stores.
`test_maintain_refuses_stopped_browser_with_released_canonical_owner` and
`test_released_lease_is_still_refused` both pin that refusal.

**Impact:** low for capacity, since a released lease has already given its
profile slot back, but those rows stay `running` in the manager projection and
re-report the same refusal on every reap, which is what made the real leak hard
to see. Resolving it needs the manager-authoritative task reconciliation that
dossier called for, not a wider status allowance.

**2026-12-23, `4bc19c82`:** they are still refused automatically, on purpose, but now name the repair command.

## The profile-directory sweep reclaims nothing, and age is the wrong rule there — resolved

**Location:** `skills/chromium-test/scripts/browser_provisioner.py`,
`sweep_rows`.

**Evidence:** a dry run on 2026-12-07 examined 1,399 profile directories and
found none eligible: 610 `legacy-auth-retained`, 564 `profile-in-use`, 117
`profile-identity-unverified`, 108 `browser-profile-lock`. `removed` was empty,
and since `sweep_rows` records what it would delete when `--confirm` is absent,
`--confirm` would also have deleted nothing.

**Impact:** disk only, and deliberately left alone: the largest bucket is
retained *because the profiles hold logged-in sessions*, so an age-based rule
there would delete the authenticated state that browser-first testing depends
on. The `profile-in-use` count is worth a look on its own -- 564 directories
held in use while 9 browsers were running, because one unstopped sibling row
pins a whole profile family.

**Fix (2026-12-23):** `dd265868`: a row for a missing folder no longer keeps every profile.

## mitmdump processes outlive their unit and their lane row — resolved

**Location:** host runtime, surfaced through
`skills/chromium-test/scripts/browser_provisioner.py` `reap` / `proxy_quiet`.

**Evidence:** on 2026-12-07, after the owner gate stopped refusing lanes whose
owner was never recorded, lane `task-cb796c36...` (169 h old, systemd unit
affirmatively inactive) still could not be reclaimed: `replay_clients_absent`
is false because a live `mitmdump` (pid 1007535) is still listening on its port
8083. `ss -ltnp` also showed a `mitmdump` on 8086 with no `task_proxies` row at
all, and 14 `mitmdump` processes against 10 recorded lanes.

**Impact:** the lane bookkeeping can now be reclaimed, but a process that
outlives both its unit and its row keeps the port, so `proxy_quiet` refuses --
correctly, since something is listening. Reclaiming these means reconciling by
process rather than by record, which is a riskier change than the record fix:
the port is the only link back to the lane, and ports are reused. Needs an
explicit decision before anything stops a process by port.

**Fix (2026-12-23):** Out of date: on 2026-12-22 every listener had an owner.

## Four skill-metadata tests fail on beta, unrelated to any one change — three resolved

**Location:** `tests/test_skill_hygiene.py::test_skill_size_does_not_regress`,
`tests/test_run_timeline.py::test_lane_and_situational_skills_count_as_the_class_technique`,
`tests/test_skill_triage_routes.py::test_exact_host_ingest_uses_its_own_project_and_distinct_target`,
`tests/test_skill_triage_routes.py::test_recon_current_data_routes_select_the_completed_project`.

**Evidence:** observed 2026-12-09 while verifying `fix/close-to-bug-reliability`.
All four fail identically on a clean `beta` checkout at `7409efe2` with no
working-tree changes, so they are not caused by that branch. Reproduce with
`pytest tests/test_run_timeline.py tests/test_skill_hygiene.py
tests/test_skill_triage_routes.py -k "hygiene or skill or lint or doc"`
(4 failed, 22 passed).

**Impact:** these are the repository's guards on skill size and triage routing,
so while they are red they cannot report a real regression in either -- any
branch that touches a skill gets the same four failures and has no baseline to
compare against. Deliberately not fixed alongside an unrelated change; each
needs its own look at whether the skill grew or the expected route moved.

**Fix:** the size and recon-ry tests are repaired. Recon-ry's paths moved on
purpose (`647991dd`); the sizes are covered in the budget entry below. The
`test_run_timeline` one has its own entry next.

**Fix (2026-12-23):** Out of date: they pass.

## `test_run_timeline` pins the xss class-skill count, so every class-table addition breaks it — resolved

**Location:** `tests/test_run_timeline.py::test_lane_and_situational_skills_count_as_the_class_technique`.

**Evidence:** on beta `1cc505cd` it fails with `assert '+5 more' in '... +6 more ...'`;
the xss class in `agents/class-skills.json` already lists one more lane/situational
skill than the test expects. Adding `trust-map` (branch `feat/xss-impact-first`)
moves the rendered text to `+7 more`.

**Impact:** a permanently red test that says nothing about the timeline renderer.
Fix by computing the expected overflow count from `class-skills.json` instead of
hardcoding it. Do not bundle into a skill change.

**Fix (2026-12-23):** Out of date: the count is computed.

## Three skill-route tests are red on beta `3e20dd54` and not logged elsewhere — resolved

**Location:** `tests/test_lead_closure_guidance.py::test_closure_owner_route_and_negative_cases[coverage]`,
`tests/test_methodology_promotion.py::MethodologyPromotionTest::test_research_synthesis_is_on_demand_and_recon_schedule_is_inactive`,
and four tests in `tests/test_research_source_routes.py`.

**Evidence:** on clean beta `3e20dd54` (found while testing `feat/bunny-reference-gifting`, which
does not change their outcome):
- the coverage closure test expects `` `references/testing-posture.md` `` in `skills/coverage/SKILL.md`;
- the methodology test expects ``consult `/bounty-tools` `` in `skills/recon/SKILL.md`;
- the research-source tests report `` `references/research-source-map.md` `` and the
  `intake-to-owner` route as missing.

Each skill's text moved, and its test still pins the old wording.

**Impact:** permanently red tests hide real regressions in these routes. Fix each by checking
whether the route itself was lost (restore it) or only reworded (update the test). Do not
bundle into an unrelated skill change.

**Fix:** no route was lost. `1cc505cd` put the owning skill in each path, and the tests now
expect that form.

## Four more SKILL.md files are over their size budget on beta `ae2941e8` — resolved

**Location:** `tests/skill_size_budget.json`; `skills/artifact-decomposition-preflight/`,
`skills/bug-goals/`, `skills/js-hunt/`, `skills/js-pull/` (`xss` is logged above).

**Evidence:** on clean beta `ae2941e8`, `tests/test_skill_hygiene.py::test_skill_size_does_not_regress`
fails with `artifact-decomposition-preflight: 214 lines, budget 194`, `bug-goals: 364, budget 362`,
`js-hunt: 222, budget 200`, `js-pull: 207, budget 195` (and `xss: 337, budget 311`). Seen while
building `feat/bypass-board`, which does not touch those five files.

**Impact:** the ratchet is permanently red, so a new regression reads as noise. Move depth into
`references/` (preferred, per the xss entry above) or re-ratchet deliberately. Do not bundle
into an unrelated change.

**Fix:** the preflight, `js-hunt` and `js-pull` are back under their unchanged budgets.
Measurements and the queue SQL moved to references; `bug-goals` was already under.

## Bounty Core evidence writer and reader: three defects BBH works around

**Location:** `bounty_core` `redact_event_value`, `read_events` and
`append_event` (pinned library; needs a Core change and a pin bump).

**Evidence (2026-12-22):**
- `redact_event_value` wipes a value by its key name whatever it says, so an
  Attempt axis such as `token=missing` is stored as redacted and the grid loses
  the label. `append_attempt.py` now names the wiped fields and suggests a
  spelling that survives.
- `read_events(limit=N)` returns the oldest N matches. `read_attempt_bucket`
  reads them all and keeps the newest.
- `append_event` doesn't end a last line that lacks its newline, so a
  hand-written row swallows the next one. `append_attempt` ends it first.

**Impact:** callers that use Core directly still lose labels, get old rows, or
hide a row.

**Also open in Core (2026-12-23):** `read_events`, `BlockerStore.query` and `ErrorStore.query` return the oldest rows under a limit, not the newest; skipped damaged rows aren't counted; `ledger_list` and `ledger_get` create the folder and lock they read from.

## Attempts path and findings-ledger reads still guess or create a lane — resolved

**Location:** `agents/attempts.py` `resolve_attempts_path` (default lane
`recon`); `agents/me_ledger.py` reads through the ledger adapter.

**Evidence (2026-12-22):** a caller that omits the lane writes to `recon`. An
`me_ledger.py` read with a wrong family or lane creates
`<lane>/ledgers/ledger.lock`.

**Impact:** attempts filed in the wrong lane, and stray lane directories after a
typo.

**Fix (2026-12-23):** `5b4d38bc`, `9115a883`: a lane is required, and reads create nothing.

## Port promotion writes `ports.txt` without a scope check — resolved

**Location:** `agents/recon/promote_run.py` `promote_ports`.

**Evidence (2026-12-22):** URLs, hosts, params and JS go through the Recon Bus,
which quarantines out-of-scope values. Ports are appended straight to
`services/ports.*` and `aggregated/ports.*`.

**Impact:** a port scan that wandered out of scope puts those hosts in the
stores later runs read. Live tools still check scope before sending.

**Fix (2026-12-23):** `cabd77c4`: ports and waiting URLs are checked; what is out of scope is quarantined.

## Scope inventory doesn't show every enforced exclusion as enforced — resolved

**Location:** `agents/scope_inventory.py` `_candidates`.

**Evidence (2026-12-22):** `scope_puller.py` now splits comma lists and reads
paths without a scheme when it saves exclusions. `_candidates` doesn't build
those forms, so the inventory can call such an exclusion unenforced.

**Impact:** a false warning in the inventory. The saved scope is right.

**Fix (2026-12-23):** `1db9321d`.

## Dead browser rows keep their port and account

**Location:** the provisioner's manager DB; `browser_manager_row_repair.py`.

**Evidence (2026-12-22):** four rows still say `running` or `starting` though
their browser is gone: `2b2c5762` (vimeo primary, port 8088), `ac65a71d` (sumsub
blue, port 8083), `18de97e5` (canva blue) and `435398d7`. The repair script only
takes the old shifted-column damage and `idle-stopped` rows with no tabs, so it
refuses all four.

**Impact:** those ports and account slots look taken. Clearing them needs the
same decision as the released-lease entry above.

**2026-12-23, `61a00466`, `cb606dac`:** `browser_manager_row_repair.py` can close rows whose browser is proven dead. It has not been run: 4 rows (vimeo, sumsub-mbb-og, canva) wait for Ryushe. `435398d7` holds port 8083, not `ac65a71d`. Port 8084's capture folder is gone, so its proxy can't be finished; that needs a way to give up a capture.

## A capture stops matching its record when the drive is mounted again

**Location:** `capture_dev` in `browser_provisioner.py`, `mitm_lane.py`,
`proxy_store.py` and `raw_history_search.py`.

**Evidence (2026-12-22):** a capture is identified by device number and inode.
The device number can change on a remount or reboot, and the file is then refused
as a different one.

**Impact:** older proxy history can't be searched after a remount. New captures
could record the filesystem UUID instead. Old records hold only the device
number, so they need a one-time migration that a person confirms; accepting any
device would also accept a replaced file.

**Partly fixed (2026-12-23, `f0970459`):** new captures also record the filesystem ID. The 121 older lanes and port 8089 are still refused; they need a one-time command that adds the ID after a person confirms.

## Surface index leaves out hosts with a port, and ignores exclusions — resolved

**Location:** `agents/surface_index/build.py`, `agents/surface_index/query.py`.

**Evidence (2026-12-22):**
- Rows whose host carries a port are skipped and only counted as a gap: about
  16,600 for epicgames and 806 for anduril.
- The index reads allow rules only. For epicgames, 280 rows on 17 excluded hosts
  are listed like any other.
- Editing the scope file alone doesn't mark an index stale.

**Impact:** surfaces on other ports are missing from every view, and an excluded
host can be suggested as a surface. The live scope gate still refuses it.

**Fix (2026-12-23):** `51f073fa`: Epic Games went from 8,067 to 17,082 locations, and 4 excluded hosts left the index.

## domtaint has no pacing or scope check — resolved

**Location:** `skills/xss/scripts/domtaint.py`.

**Evidence (2026-12-22):** it opens every route it is given, as fast as pages
load, and never reads the program's saved scope or rate limit.

**Impact:** a long route list can exceed a program's limit or leave its scope.
Direction: add `--program`, pace each navigation through
`agents/rate_limiter.py`, skip routes `ScopeValidator` puts out and count them in
the status line; without `--program`, allow loopback only.

**Fix (2026-12-23):** `1fa63320`.

## js_analyzer exits 0 when only part of the scripts were collected — resolved

**Location:** `agents/js_analyzer.py` `inventory`.

**Evidence (2026-12-22):** the manifest and the last line say `incomplete`, but
the exit code is 0. The other measuring scripts use 3. 54 existing tests expect 0.

**Impact:** a caller that reads only the exit code takes a partial run as whole.

**Fix (2026-12-23):** `7b00ceea`: exit 3 when anything is still pending.

## Nebula interrupt test fails about 1 time in 60 under load — resolved

- Where: `tests/test_nebula_browser_isolation.py::test_interrupted_control_returns_failure`
- Seen 2026-12-22: once in a full suite run, then 1 of 60 repeats on plain beta (`c728b4fb`) with 12 at a time.
- What happens: the test sends SIGHUP while `renew` waits for a reply. Sometimes `renew` answers "lease unavailable or
  expired" instead of saying the result is unknown. The exit code is still a failure.
- Impact: a false red in the suite. If the same race happens live, the holder is told to re-acquire a lease that may
  still be held.

**Fix (2026-12-23):** `01a67cbb`: a stop signal is no longer lost.

## ssrf_escalation confirms internal services from the app's own response — resolved

**Location:** `agents/ssrf_escalation.py`, `try_redis_escalation`,
`try_docker_escalation`, `try_vault_escalation`.

**Evidence (2026-12-22, from reading the code):** every probe goes to the
vulnerable app, and the check looks only at the app's status code. Any answer
below 500 counts as "Redis accessible"; any 200 counts as Docker or Vault. An app
that answers 200 or 404 to every URL is reported as three confirmed High or
Critical escalations. It also sends its probes without the shared rate limiter.

**Impact:** false confirmations. Direction: compare against a baseline probe to a
closed port and require service-specific content. No skill names this script; the
`ssrf-impact-escalation` skill covers the same job.

**Fix (2026-12-23):** `5d7a197c`.

## XSS payload testers count markup the page already had as a hit — resolved

**Location:** `_test` in `agents/xss_bypasses/attribute_injection.py`,
`dangling_markup.py`, `encoding.py`, `polyglot.py` and `script_context.py`.

**Evidence (2026-12-22, from reading the code):** a payload counts as reflected when
the response contains `<script`, `onerror`, `onload` or similar anywhere. Nearly
every normal page has a `<script` tag, so nearly every payload is returned as a
finding, whether or not it was echoed.

**Impact:** false candidates for anyone importing these classes. Direction: look for
the payload itself, and compare with the same page without it. No skill or script
calls them today; prompts only use the payload lists.

**Fix (2026-12-23):** `717a20e7`: only markup from the tester's own payload counts.

## Three tests fail now and then on an overloaded machine — resolved

- `tests/test_recon_tool_run.py::ReconToolRunTests::test_holder_names_the_run_when_only_a_grandchild_scanner_holds_the_lock`:
  2026-12-22, 24 at a time, 1 of 48 runs on plain beta (`c32f5608`) and 2 of 48 on the next version. The lock message
  sometimes leaves out "descendant of pid".
- `tests/test_js_chunk_locations.py::JsChunkLocationsTests::test_empty_sha_merge_scales_with_many_rows` (5 second limit,
  took 51) and `tests/test_nebula_abandoned_lock_regression.py::test_handoff_completion_live_resumes_timer` ("lane owner
  state is ambiguous"): once each in one full run at load 61, then 0 of 48 on both versions.
- Impact: a false red in the suite. For the scaling test, compare two sizes instead of using a fixed time limit.

**Fix (2026-12-23):** `d8ab5dea`, `3d0c00dc`, `733f3ea1`: each had a real cause and is fixed.

## Rate limits are saved only as prose, so scripts can't follow them

**Location:** the rules files the scope pull writes under `~/Shared/scopes/`.
**Evidence:** none of the 86 saved rules files has a numeric rate limit (2026-12-23).
**Impact:** a script can only use the default pace, even where a program states a
lower one in a sentence. The scope pull should save the number in its own field.

## `chain_matrix.py` never chains two kinds of dormant findings

**Location:** `agents/chain_matrix.py`, `get_chainable_findings`.
**Evidence:** only CONFIRMED and DORMANT pass. 216 real findings are marked
DORMANT_ACTIVE or DORMANT_HYPOTHETICAL. A test fixes this for DORMANT_ACTIVE but
gives no reason.
**Impact:** `--chain` skips them without saying so. Waiting for Ryushe's decision.

## `recon/bus.py append` holds its whole input, and probes by default

**Location:** `agents/recon/bus.py`, `_append` and `read_file_lines`.
**Evidence:** measured 2026-12-23: 200,000 new URLs took 235 MB and 10 seconds, so
memory grows by about 1 KB per new URL. Adding one URL to a list of 3.1 million
took 63 MB. `--liveness` defaults to `probe`, which sends a request to every new
URL with httpx, without the program's own User-Agent. If the run is stopped, the
answers so far are lost and nothing says which URLs were requested.
**Impact:** a very large append is slow but fits the memory budget. The default
sends live traffic from a command that reads like a local one. Decide whether
`known` should be the default, and save probe results as they come in.

## `payload-hosting` has a script but no script index

**Location:** `skills/payload-hosting/scripts/` (added in `b6986a52`).
**Evidence:** seen 2026-12-24 on beta `02724253`: four tests in
`tests/test_script_policy.py` fail with `FileNotFoundError` on
`skills/payload-hosting/scripts/README.md`.
**Impact:** agents can't find `host_payload.py` through the script index, and the
failures hide any new problem in those four tests.

## `niche_xss.py` can miss a string when another one on the page has to keep its real value

**Location:** `agents/niche_xss/hunt.py`: `sweep` (the second look), `closable`.

**Evidence:** found in review on 2026-12-27 with three lab pages. The version before the
script leads misses the same strings.

- A date that has to parse stands before 24 raw strings, inside a `try`, on a page with
  200 other elements. The second look puts silent strings in 12 groups, so 2 of the 24
  share a group with the date again and are never drawn. With four such dates it's 8 of 24.
- A string is drawn escaped in a heading, and then unescaped in a `title` after such a
  date. The heading counts as "reached", so it gets no second look.
- A string lands in two `title`s through the same kind of write, and a neighbour's quote
  stops the second write. `closable` sees the first one and closes both.

**Impact:** a real XSS on such a page shows as "escaped" or not at all. The progress line
gives the lower number ("22 reached a sink") but doesn't name the ones that were missed.

**Fix idea:** repeat the second look with other groups until it finds nothing new, and list
in the report what stayed silent. In `closable`, ask a hit once alone before closing it if
it shared a page. Measure the extra replays on a big page first.

## `mitm_lane.py` can read the shared lane's state while it's half written

**Where:** `write_state` in `skills/chromium-test/scripts/mitm_lane.py`, the `DEFAULT_SHARED_LANE`
branch. It uses `path.write_text`, which empties the file before filling it. Every other lane
writes a temp file and renames it.

**Seen:** 2026-12-28, once under load: `test_concurrent_cooperative_starts_spawn_once` got
`corrupt-state` where it expects `unknown-state` or `start-cleanup-failed`. 24 reruns passed.

**Impact:** small. A second start that reads in that moment is still refused and only one proxy
starts, but the reason it gives ("unreadable or malformed") sends someone looking for damage
that isn't there.

**Fix idea:** write the shared lane the same way as the others, after checking what "the
supervisor's pre-submission publication protocol" in the comment there needs.
