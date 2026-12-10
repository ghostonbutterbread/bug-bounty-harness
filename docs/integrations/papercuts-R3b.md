# Papercuts R3b integration dossier (scope safety and recon tooling)

- **Status:** review-ready
- **Owner:** repair agent R3b (papercut repair pass)
- **Branch:** `fix/papercuts-R3b`
- **Worktree:** `~/worktrees/bbh-papercuts-R3b`
- **Base commit:** `1cc505cd` (origin/beta)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R3b`
- **Latest immutable recovery checkpoint:** the review-fix dossier commit (see Decision record)
- **Feature implementation commit(s):** e984a2e1 3da8a4da a5b14a59 d01e5715 f2de0211 2a382ce1 59a68f5a 0fe169de aa4be1f6 d39d3b1a f9f9e1bf b32933ef 39355a5a c87c4765 1901cbb4; review fixes d985303b fede0de7 839f78b2 fdeeb76f 90e76553 plus the docs commit
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` entries in package R3b;
  `~/.claude/skills/papercuts/references/repair.md`

## Intent

Close the R3b papercut package: scope-safety gaps first (secrets_finder network
paths, xss_canary_mapper `--allow-host`, recon-ry ingest copying secrets into
Shared), then recon tooling friction (tool-run silent empty output and hangs,
pullscope exclusion and text extraction, cross-process pacing, Wayback budget,
DNS under VPN, BountyLens docs). No traffic to targets; every test is offline.

## Implemented contract (per cause)

### Scope safety (triage findings, priority 1-3)

1. `agents/secrets_finder.py` (PC-20261029-193742-561d42a0): Wayback and nuclei
   network paths now require the program's saved scope and fail closed. No
   program or an allow-less scope raises `ValueError`; an excluded or unscoped
   domain or nuclei target raises `OutOfScopeError`; CDX rows outside saved
   scope are skipped and counted. `is_in_scope()` returns False with no scope.
   The CLI exits 2 on refusal. Local file scans are unchanged.
2. `skills/xss/scripts/xss_canary_mapper.py` (PC-20261029-193742-11ca259f):
   `allowed_by_live_scope()` checks the saved scope's exclusions before
   `--allow-host`, so an allow-host can only add hosts the saved scope does not
   list. Help text and the scripts README say so.
3. `agents/recon_ry.py` ingest (PC-20261105-183743-1df80c5b): copies only the
   small result lists plus `dirs_status/` (the promote_run dir queue), once,
   into `parsed/`; nothing is duplicated into `raw/`. `secrets.txt`,
   `history/` and `eyewitness/` are never copied into Shared; the manifest's
   `kept_out_of_shared` records each one's line or file/byte count and its
   recon-ry source path (plus the fetched copy when `--keep-fetched`).
   `counts.secrets` is counted at the source and no longer summed into
   `parsed_records`. The recon-ry skill note changed in place (no net lines).

### Recon tooling

4. `agents/recon/tool_run.py` (d01e5715): output streams to files; opt-in
   `--first-output-timeout <s>` stops a run (process group) with no stdout row
   or non-empty file in time (`status: stalled-no-output`, exit 124, no
   promotion); an exit-0 run with no rows gets `output_check: suspect-empty`
   plus a stderr warning. Papercuts PC-20260913-212229-d493f6d7 (+dup
   PC-20261003-012652-80e12e5a), PC-20261003-011138-85e60ed8,
   PC-20260916-013147-382eb6b1, PC-20261003-013909-a019dcd2 (+dup
   PC-20261124-034101-088b1b7c), PC-20261003-012652-c879b98e.
   Non-claim: no automatic CT-log fallback for subfinder; the pitfalls note
   names crt.sh/certspotter as the manual cross-check.
5. Docs: `skills/bounty-tools/references/scanner-pitfalls.md` (new) covers
   httpx (`-t` not `-c`, `-timeout`, `-r`, `-tls-grab`, `-stats`), subfinder,
   ffuf control word and `-fc 000`, wpscan without a token, DNS under Mullvad
   (`-r 127.0.0.53`, DoH, zone transfer off-VPN), and host pre-resolution
   (cap ~30, SERVFAIL/timeout is `unresolved-unknown`). bounty-tools, fuzz and
   mullvad SKILL.md changed in place with zero net lines (all at budget);
   `prompts/bounty-tools-playbook.md` updated. Papercuts
   PC-20260903-232926-3f0a7f03, PC-20260915-232003-129af4e1 (+dups
   PC-20260927-231750-a9cb8714, PC-20261003-011138-920d550f),
   PC-20260916-000342-f3ad7c9c.
6. `agents/scope_puller.py` `save_scope` (PC-20261208-225659-c8c69f50): a
   non-Bugcrowd exclusion with a path is now saved as a URL entry (scheme and
   host lowercased) instead of its host; a bare origin still reduces to the
   host. ScopeValidator already enforces URL path exclusions (scheme-agnostic,
   port-wide). Bugcrowd exclusions are unchanged. Decision on Recon-Ry: keep
   refusing. `validate_recon_scope_containment` (72241f1f) refuses
   path-restricted exclusions by design, pinned by
   `tests/test_recon_ry_handoff_safety.py`, so a program whose re-pulled scope
   has a path exclusion gets a Recon-Ry refusal instead of a silent whole-host
   deny. A read-only scan found 3 saved programs with such exclusions (vimeo,
   epicgames, zooplus). Follow-up if Recon-Ry coverage is wanted there: widen
   path exclusions to a host deny only in the Recon-Ry host-filter files, which
   is stricter, and rework those tests. Saved scope data was not re-pulled
   (`~/Shared/scopes` is off limits); vimeo needs a `/pullscope` re-pull.
7. `agents/scope_puller.py` `TextExtractor` (PC-20261124-045941-108a828f):
   drops text inside `style`, `script`, `noscript`, `svg` and `template`;
   `save_scope` warns when `program-policy.md` exceeds 100 KB. Non-claim: the
   Intigriti rules text is still extracted from the whole page, not from a
   policy container. That is no longer polluted by CSS/JS, and the size
   warning catches the remaining chrome.
8. Wayback budget (PC-20260914-184357-ec09ca34): the `wayback` and
   `web.archive.org` presets in `agents/rate_limiter.py` drop from 5 rps/burst 10
   to 0.2 rps/burst 1. TOOLS.md and recon SKILL.md (edited in place) now say one
   request at a time, about one per 5 s, with 429 lockouts lasting 15+ minutes.
   secrets_finder's Wayback path now uses that preset instead of a 5 rps limiter.
9. Cross-process pacing (PC-20260928-193035-f82dc0ab,
   PC-20261125-074816-89cf1573): `agents/rate_limiter.py` adds `SharedPacer`
   (flock'd per-key stamp under `$BBH_PACER_DIR` or `~/.cache/bbh/pacer`,
   atomic replace, a garbled or future stamp means a full wait),
   `RateLimiter(shared_key=...)` (sync, per-host and async paths), and a
   `bbh agents/rate_limiter.py pace --key <program>/<host> --rps N` CLI.
   TOOLS.md, adaptive-rate-control and bounty-tools document it; bounty-tools
   also says a backgrounded sweep still holds the host's budget. Non-claims:
   opt-in, so existing callers are unchanged; Bunny multi-worker packets (owned
   by R3c) do not reference it yet.
10. BountyLens (PC-20260920-174315-8803a023, PC-20261124-032256-484c1a86):
    `bountylens_api.py --check` now loads config, then makes one authenticated
    `GET /stats`: `auth OK` exits 0, 401/403 exits 2 with recovery steps (stop
    BountyLens, use `/pullscope`, operator rotates `BOUNTYLENS_API_KEY` in
    `~/.env`), and a network error exits 1 as "not verified". The skill's
    workflow step and Unauthorized stop condition were edited in place (at
    budget). Tested only with a faked urlopen; the live API was not called.
11. tool-run run lock (PC-20261003-011138-43cf2a40): `--lock <host-or-area>`
    takes an flock on `recon/tools/.locks/<area>.lock` before the run dir is
    allocated, writes the holder (pid, tool, run dir, start), records it in the
    manifest, refuses with the holder (exit 75) when busy, or waits with
    `--lock-wait`. The kernel releases it on exit. bounty-tools SKILL.md (in
    place) and the playbook describe it. Non-claims: opt-in per run; Bunny
    worker packets (R3c) do not mention it yet; flock is per machine, so it does
    not coordinate across hosts that sync `~/Shared`.
12. js_analyzer inventory `--target-host` (PC-20260930-045212-f56fe6c7, late
    add): repeatable (`action=append`, comma-joined in records). URLs dropped
    as off-scope context are counted per host in manifest `excluded_off_scope`
    and summarized on stderr. js-pull SKILL.md was edited in place (it was
    already over budget at base, 207/195, so no net lines were added).
13. js_analyzer page mode (PC-20260913-190402-a357b855), smallest slice:
    `--page` also collects `<link rel=modulepreload>` and `<link rel=preload
    as=script>` hrefs (in-scope only; preloads never admit an off-scope vendor
    host), and the manifest's `coverage_state.page_mode_limitation` records
    `page_mode_initial_scripts_only` with the `--input`/`--provenance-input`
    remedy. The js playbook and js-pull (in place) say so. Non-claim: no
    `_buildManifest.js` or webpack chunk-map parsing.
14. Program alias split (PC-20260930-011648-f86f374f), code half:
    `agents/storage_resolver.py` `canonical_program()` follows a
    `scopes/<alias>` symlink to a sibling program directory (for example
    `anduril -> anduril_industries`), warns on stderr, and also warns when a
    separate alias tree still exists. `storage_resolver.resolve()`, tool-run
    and recon_docs use it. Not done (operational, needs approval): merging
    `~/Shared/web_bounty/anduril/` into `anduril_industries/` and leaving a
    symlink. Until then, readers that go through `resolve()` see only the
    canonical tree, and the warning names the leftover one. `bounty_core`'s
    own `start_run`/`resolve_storage` (a pinned dependency used directly by
    recon_ry and others) is unchanged.
15. www/apex (PC-20261119-scope-validator-www-wildcard, late add), partial:
    `agents/scope_validator.py` now reads a schemeless `host/*` or `host/` row
    as the bare host rule. Before, it classified as an invalid glob, so as a
    grant it matched nothing and as an exclusion it refused every target. Not
    done, by design: treating `www.<apex>` as equivalent to `<apex>` widens
    authorization, so it needs a per-program decision. Proposal: after the
    operator confirms the www host belongs to the named website asset, record
    it through the existing operator-reviewed `scope-review.json` mapping (or
    an explicit `www.` row) rather than with a validator rule.

### Review fixes ("merge after fixes")

R1. tool-run orphaned scanner (blocking, `d985303b`): `run_command` stops the
    child, and its whole session when it has one, on any BaseException before
    re-raising, and blocks repeat interrupts during cleanup. `main` turns
    SIGTERM/SIGHUP into SystemExit. The child inherits the `--lock` fd, so the
    lock is held until tool-run **and** the scanner are gone, even if tool-run
    is SIGKILLed. Tests send SIGTERM/SIGINT/SIGHUP to tool-run's group, and
    SIGTERM to tool-run alone with and without the watchdog and lock, then
    assert no child survives and the lock is free. A SIGKILL test asserts the
    lock stays held while the orphan runs. Non-claim: after SIGKILL of
    tool-run, the scanner itself keeps running, because SIGKILL is
    uncatchable; it still holds the lock.
R2. asset_intelligence labels (blocking, `fede0de7`): exclusions are now also
    matched with `_ScopeEntry(rule, exclusion=True)`, the validator's matcher.
    `https://www.example.test/blog/x`, `http://www.example.test/blog?x=1`,
    `http://www.example.test/blogpost` and the bare host are labelled
    out-of-scope again. A grep found no other consumer that hand-matches
    `out-of-scope.txt`; `scope_inventory` only labels enforcement.
R3. secrets_finder CLI (`839f78b2`): `SavedScopeRefused` (a ValueError),
    `OutOfScopeError` and `ScopeFileReadError`, including at construction,
    now print `refused: ...` and exit 2.
R4. secrets_finder `run_trufflehog(scan_type="git")` (`839f78b2`): a non-local
    repository URL must pass the saved scope.
R5. `--lock` area normalization and stale holder (`d985303b`): case, scheme,
    port and path reduce to one host lock. The record carries `child_pid`, is
    cleared on release, and a dead recorded holder is reported as unknown.
R6. `_whole_host_rule` (`fdeeb76f`): an IP-literal head on an exclusion
    (`10.0.0.0/*`, `2001:db8::/*`) stays as written and refuses broadly.
R7. Script mode (`d985303b`): `python agents/recon/tool_run.py` works again
    (tested with `--help` and no PYTHONPATH).
R8. recon_docs (`90e76553`): aliases resolve against the scopes of the
    `--root` in use, not the live `~/Shared/scopes`.
R9. Recon-Ry refusal, stated plainly (docs commit): any saved path exclusion
    makes `agents/recon_ry.py` refuse the whole run. After a `/pullscope`
    re-pull that is vimeo, epicgames and zooplus. This is intended
    fail-closed behavior with no code change. Stated in
    `skills/recon-ry/SKILL.md` (in place), `prompts/recon-ry-playbook.md`, and
    `skills/bounty-tools/references/scanner-pitfalls.md`.

### Re-check follow-ups (verdict "merge")

F1. tool-run always starts the scanner in a new session and stops the whole
    session on cleanup, with or without the watchdog. Before, with the
    watchdog off, a signal to tool-run reached only the direct child, so a
    scanner started by `sh -c` survived and the lock freed while it ran.
    `test_interrupting_tool_run_leaves_no_scanner_running` now has four
    wrapper cases, two of which fail on the previous code.
F2. `RunLock.holder()`: when the recorded pids are dead but the lock is held,
    it reports "a descendant of pid X (tool, run)" and says to check with
    `fuser <lockfile>` and stop that process. It never suggests removing the
    file. New test: SIGKILL tool-run and its wrapper shell, leaving only the
    grandchild scanner holding the lock.

## Evidence and review

- Tests and commands: `PY=~/projects/bug_bounty_harness-runtime-beta/.venv/bin/python; $PY -m pytest -q <files>`
  - `tests/test_secrets_finder_scope_gate.py`: 6 passed (6 failed before the fix).
  - `skills/xss/scripts/test_xss_canary_mapper.py`: 18 passed (new deny test failed before the fix).
  - `agents/test_recon_ry.py` + `agents/test_scope_path_normalization.py`: all pass, including
    the new `test_ingest_keeps_secrets_and_bulky_dirs_out_of_shared`.
  - `tests/test_recon_tool_run.py`: 12 passed (5 watchdog/suspect-empty tests failed
    before d01e5715; 2 lock tests added with the lock).
  - `agents/test_rate_limiter.py`: all pass, including a 3-process `pace` test and
    garbled/future-stamp cases.
  - `skills/bountylens/scripts/test_bountylens_api.py`: 4 passed (4 failed before).
  - js suites (`agents/test_js_*.py`, `tests/test_js_hunt_skill.py`): 724 passed,
    including the new multi-host test (fails at base).
  - Scope + recon-ry suites after the host/* change: 2003 passed; failures are the
    known base set (fuzz_runner import x3, duplicate-chart guidance).
  - Scope suites (`agents/test_scope_puller_seed_files.py`, `test_scope_inventory.py`,
    `test_bugcrowd_scope_review_regressions.py`, `test_scope_review_*.py`,
    `test_scope_path_normalization.py`, `test_url_ingest.py`,
    `tests/test_recon_ry_handoff_safety.py`): 854 passed, 1 pre-existing failure
    (`test_duplicate_chart_guidance_preserves_inferred_count_meanings`, fails at base).
  - `tests/test_methodology_promotion.py`: the scanner-qualification assertion now
    checks the new watchdog wording (the old "does not implement a mid-run
    progress gate" claim became false).
- Known red at base (not ours): 4 `tests/test_scope_import_safety.py` fuzz_runner
  import tests (R2b owns); `tests/test_skill_hygiene.py::test_skill_size_does_not_regress`
  (xss, chromium-test); 2 `tests/test_skill_triage_routes.py` route-text tests
  (`test_exact_host_ingest_uses_its_own_project_and_distinct_target`,
  `test_recon_current_data_routes_select_the_completed_project`) fail at base on
  `~/bounties` vs `/home/ryushe/bounties` wording;
  `tests/test_methodology_promotion.py::...::test_research_synthesis_is_on_demand_and_recon_schedule_is_inactive`
  fails at base (`consult /bounty-tools` missing from recon SKILL.md); the size
  ratchet also fails at base for artifact-decomposition-preflight, bug-goals,
  js-hunt, js-pull and map-store besides xss and chromium-test.

- Pre-existing order dependency (not introduced here): any test module that
  imports `agents.recon` or `agents.recon_ry` (both put `agents/` on
  `sys.path`) before `agents/test_scope_inventory.py` in one session makes
  15 of its tests fail, because `scope_inventory` then loads a second
  `scope_puller` copy. Reproduce at base with
  `pytest agents/test_recon_ry.py agents/test_scope_inventory.py`. Run alone,
  it passes (48/48).

- Review-fix test runs: `tests/test_recon_tool_run.py` 16 passed + 5 signal
  subtests (the signal, orphan-lock, normalization and script-mode tests fail
  on the pre-fix code); `tests/test_secrets_finder_scope_gate.py` 10 passed (4
  new, all failing before); `agents/test_recon_asset_intelligence.py` +
  `tests/test_scope_gate_exclusions.py` 132 passed; scope + recon-ry handoff
  suites 1055 passed; `agents/test_program_alias.py` 5 passed.

## Blockers and deferred work

- **PC-20261002-181217-e2256c5f (blocked):** the five aswatson Intigriti
  program-policy.md files are still polluted 2026-10-02 copies. Fixing them
  means a `/pullscope` re-pull, which needs network and writes to
  `~/Shared/scopes`, both outside this pass. Trigger: after merge, the
  coordinator or operator re-pulls theperfumeshop, watsons, marionnaud,
  kruidvat and iciparisxl, checks the asset lists, and retires the
  `*.POLLUTED-20261002` copies.
- **PC-20261119-scope-validator-www-wildcard (not_fixed, partial):** the
  host/* half landed. The www/apex alias needs a per-program operator decision
  (see cause 15).
- **Operational follow-ups (not code):** re-pull vimeo (path exclusion),
  innogames and other polluted policies (html_to_text); merge
  `~/Shared/web_bounty/anduril/` into `anduril_industries/` (approval).
- **Doc follow-ups owned by R3c (Bunny):** worker packets should pass
  `tool-run --lock` and use `bbh agents/rate_limiter.py pace` instead of
  ad-hoc gap files.

## Touched shared files

- `tests/test_methodology_promotion.py`: one assertion updated to the new
  tool-run watchdog wording.
- `tests/test_skill_triage_routes.py`: `copy_recon_outputs` call updated to the
  new signature.
- `agents/storage_resolver.py`: new `canonical_program()`; `resolve()` uses it.
- `agents/scope_validator.py`: schemeless `host/*` normalization (IP-literal
  exclusions kept broad).
- `agents/recon/asset_intelligence.py`: exclusion labels use the validator's
  matcher.

## Activation

No timers, dependencies or releases. Merging to `beta` activates everything:
the skills symlink to the runtime checkout. `SharedPacer` writes state under
`~/.cache/bbh/pacer` (or `$BBH_PACER_DIR`) on first use.

## Interruption / resume handoff

- **Exact resume point:** none; every package ID has an outcome.
- **Working-tree state at handoff:** clean.

## Decision gates

- **Integration gate:** coordinator review and merge into `beta`.
- **Activation / cohort gate:** none beyond merge unless noted per cause.
- **Promotion gate:** normal beta-to-main flow.

## Decision record

- 2026-12-10 — created.
- 2026-12-10 — all 28 package IDs handled (26 fixed, 1 blocked, 1 not_fixed);
  a trial merge into the current origin/beta (8747e39b) is clean.
- 2026-12-10 — independent review said "merge after fixes"; R1-R9 addressed in
  new commits (no amend or rebase).
- 2026-12-10 — re-check said "merge"; follow-ups F1-F2 landed as new commits.
