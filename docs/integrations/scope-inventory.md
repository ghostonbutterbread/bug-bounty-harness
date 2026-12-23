# Integration dossier: feat/scope-inventory

- Task: typed scope inventory and change history on every pull, a
  release-changed signal for apps and executables, offline backfill, and
  refresh-when-a-week-old for agents
- Worktree: `~/projects/bbh-feat-scope-inventory`
- Branch: `feat/scope-inventory`
- Base (origin/beta): `cfd1c9bd031a66a3425ad02958ea88bd0fe20072`
- Merge target: beta (Hermes merges after independent review)
- Companion: Bounty Board builder (separate repo) reads the three files

## Intent

Ryu, verbatim:

> we want to be able to see when scope and apps update scope and to be able to
> track the inscope etc items
> a) Track what the program lists in scope (apps, exes, source code) and show
> when that changes.
> b) Also notice new app or exe releases, so the binaries lane gets refreshed.

> [weekly re-pull] i like this but i dont think we really have the things in
> place to be able to do so since i believe that agents pull scope primiarily,
> so what we could od is instead have the agent update scope if the scope is a
> week old (if it starts to work on the prograom) instead of having the board
> do so

> then on the read these yourself, thats more program policy so you can just
> put the program policy there

> release changed is good enough for now (mobile apps and such) and ya build
> it out

BBH's part: write the inventory files on every pull, backfill them offline,
check release signals during real pulls, and let agents refresh stale scope
without blocking on a failed pull. The Board renders the unchanged
`program-policy.md` instead of a "read these yourself" list.

## What changed

Files: new `agents/scope_inventory.py`, `agents/scope_puller.py`,
`agents/url_ingest.py` (one flag), new `agents/test_scope_inventory.py`,
`skills/pullscope/SKILL.md`, new `skills/pullscope/references/scope-inventory.md`.

### 1. Inventory on every pull

`save_scope` writes the existing files exactly as before (`write_if_changed`
unchanged), then calls `scope_inventory.write_inventory(base, source="pull")`.
The inventory is built **from the saved files** (`assets.json`,
`out-of-scope.json`, `in-scope.txt`, `out-of-scope.txt`, `scope-review.json`),
so a pull and an offline rebuild share one normalizer. An inventory error
prints a warning and never fails a saved pull.

- `scope-items.json` and `scope-pull.json`: temp file in the same directory,
  fsync, `os.replace`. `scope-history.jsonl`: one `write` of one complete line
  in append mode, fsync.
- Normalizer (`iter_asset_records` + `normalize_record`) walks every saved
  shape: H1 groups of `targets` with `asset_type`, Bugcrowd groups of
  `targets` with `category`, Bugcrowd flat target lists, Intigriti
  `tier-N` groups, raw H1 nodes (`asset_identifier`, `eligible_for_submission`),
  hand-made dicts (`assets: [{type, identifier}]`, `target_groups`,
  `mobile`/`web`), and plain strings.
- Kind: a known platform type decides (`TYPE_KINDS`); web-ish types
  (`URL`, `website`, `api`, `WILDCARD`, `CIDR`) and untyped or `OTHER`
  records are classified from the value shape (`infer_from_value`): Play and
  App Store URLs, hosted-repo URLs (`source_code`), download URLs by file
  extension (`executable`), URL, CIDR, IP, wildcard, host,
  `<host> Web Apps`, and the `<words> - <rule>` export shape. Anything else is
  `other` keyed by the normalized name.
- `enforced`: an item's candidate forms (raw values, the puller's
  `routable_scope_entry` forms, reviewed grant/exclusion entries) are matched
  against the rule-shaped lines of `in-scope.txt` (in-scope items) or
  `out-of-scope.txt` and `excluded.txt` (out-of-scope items). An exclusion that
  names several hosts counts only when every line it produces is saved. Lines with whitespace are prose the
  checker skips, so they never make an item enforced.
- A dir with no typed in-scope record falls back to (a) re-reading a saved
  `raw/intigriti-page.html` with the existing Intigriti parser, then (b) the
  rule lines themselves (`platform_type: null`).
- History: first inventory writes one `baseline` line listing every item.
  After that a line is appended only for added, removed, changed
  (`in_scope`, `tier`, `max_severity`, `eligible_for_bounty`, `name`) or
  `release_changed` entries.

### 2. Offline rebuild

`bbh agents/scope_puller.py --rebuild-inventory <program>` and
`--rebuild-inventory --all`. No network (the release check never runs on
`rebuild`), and only the three inventory files are written. `--all` skips
symlinked alias dirs and dot dirs and continues past a failing dir (exit 1 if
any failed). Rebuild timestamps: `first_seen`/`last_seen` keep previous values;
a new item uses the mtime of `assets.json` (else `in-scope.txt`) as its
observation time. `scope-pull.json` keeps its pull fields; a fresh one has
`pulled_at: null`.

### 3. Release-changed signal

Real pulls only, in-scope `ios_app`, `android_app`, `executable` items, one
request each, 15 s timeout, sequential:

| Kind | Method | Signal |
|---|---|---|
| `ios_app` numeric id / bundle id | `itunes_lookup` GET `itunes.apple.com/lookup?id=` / `?bundleId=` | `version currentVersionReleaseDate`; `version` recorded |
| `android_app` package id | `play_page` GET `play.google.com/store/apps/details?id=…&hl=en_US&gl=US` | `Updated on <date>` text |
| `android_app` `.apk`/`.aab` URL, `executable` http(s) URL | `download_head` HEAD (redirects keep HEAD) | `etag=…; last-modified=…; content-length=…` |

Failures (timeout, HTTP error, unparseable page) set `release.error` and keep
the last known `signal`, so the next successful check compares against it.
No checkable identifier: `method: null`, `error` = `no download URL` /
`no package id` / `no App Store id`. `--no-release-check` skips all requests
and carries the previous `release` unchanged. `url_ingest`'s fallback pull now
passes `--no-release-check`: it runs under a 90 s subprocess timeout and only
needs the scope files.

### 4. Refresh when a week old

`bbh agents/scope_puller.py <program> --if-older-than DAYS`:

- age = now − `scope-pull.json` `pulled_at`, else mtime of `assets.json` /
  `in-scope.txt`. Fresh: print `scope fresh (pulled N days ago)`, exit 0,
  **write nothing**.
- Stale and `last_failed_at` within 24 h: record `skipped_backoff`, print a
  one-line warning with the retry time, exit 0.
- Otherwise pull. Any exception, or the fetch returning nothing, records
  `failed`, `last_error`, `last_failed_at`, prints a one-line warning and
  exits 0. Scope files are untouched: `save_scope` builds every body before
  writing, and a parse failure raises before that.
- Missing scope dir: normal first pull. A failed first pull exits 1 and
  creates nothing (there is no saved scope to continue on, and an empty dir
  would turn `classify`'s `missing` into `empty`).

Plain pulls (no `--if-older-than`) also record `failed` when a scope dir
exists, and now exit 1 when the fetch returns nothing (it exited 0 before).

**Saved origin (review round 1, blocker).** Every CLI pull of an existing scope
dir (plain or `--if-older-than`) reads the recorded platform (`scope-pull.json`
`platform`, else `rules-of-engagement.json` `platform`) and source URL (the
first http(s) `source_url`, else legacy `source`, of the same two files;
`scope_inventory.saved_source_url`):

- no `--platform`: pull the recorded platform from the recorded source URL,
  and write into **this** dir (`pull_scope(..., slug=<dir>)`; `program` in the
  saved rules is pinned to the dir name). Platform auto-detection is never used
  for a dir with a recorded platform;
- `--platform` equal to the recorded one: same as above;
- `--platform` different: refuse, exit 1, write nothing, unless
  `--force-platform` (then the given program and platform are used as typed);
- recorded platform the puller cannot pull (`yeswehack`): no request; record
  `failed` with `last_error` naming the platform, keep every scope file; exit 0
  under `--if-older-than`, 1 for a plain pull. Backoff then applies as usual.

Real data (read-only): 49 of 56 dirs record a supported platform with a source
URL; 5 of those do not map back to their dir name (3 dirs renamed by hand,
2 Intigriti URLs ending in `/detail`), which is why the refresh pins the
output dir instead of re-deriving it from the URL. 4 Bugcrowd dirs record no
`source_url` and refresh from the handle as typed; 2 dirs have no rules file
and keep the old auto-detect behaviour; 1 is YesWeHack. (Superseded for the
4 Bugcrowd and 2 origin-less dirs by the legacy-source fix below.)

**Legacy Bugcrowd source (fix, 2026-11-26).** The 4 Bugcrowd dirs without
`source_url` record the engagement URL as `source` (older format). Refreshing
them "from the handle as typed" fetched `engagements/klaviyo` (a 404 page) for a
dir whose engagement is `klaviyo-og`, and `vinted` would fetch the wrong code too.
Now:

- `saved_source_url` reads `source_url`, then `source`; both the refresh and
  `write_inventory` (so `--rebuild-inventory` fills `scope-pull.json`
  `source_url`) use it;
- an existing dir with no saved source URL is not pulled from its name (no
  request; `failed` recorded with the reason; exit 0 under `--if-older-than`,
  1 otherwise). It is checked after the freshness skip, the backoff and the
  unsupported-platform check, so a fresh dir still prints `scope fresh` and a
  refused dir backs off for 24 h like any failure. `--platform P
  --force-platform` pulls it by name into the same dir; a page URL as program
  pulls into the dir named by the URL's handle;
- the `url_ingest` empty-scope fallback (`--platform P`, no force) is refused
  for such a dir, so the import continues unfiltered with the usual warning;
  pulling by name there would be the same guess this fix removes;
- a Bugcrowd page without a brief endpoint names the URL fetched.

## Decisions

1. **`scope-pull.json` gains `last_failed_at`** (additive). The backoff keys on
   it, so a `skipped_backoff` record does not erase when the failure happened.
2. **`skipped_fresh` is never written**: fresh runs write nothing, as preferred.
3. **An asset listed both in and out of scope is `in_scope: false`**
   (exclusion wins, as in the checker). Bugcrowd lists out-of-scope targets in
   both `assets.json` and `out-of-scope.json`; they merge into one item.
4. **`items_hash`** is sha256 of the compact JSON of the sorted items limited to
   `key, kind, identifier, name, in_scope, tier, max_severity,
   eligible_for_bounty, enforced, platform_type, description` (no timestamps,
   no release), so it changes only when the listed scope changes.
5. **Baseline** only when `scope-history.jsonl` is absent or empty (review
   round 1). A missing or unreadable `scope-items.json` with history present
   replays the history (added/removed/changed) to get the last logged state,
   recovers `first_seen` from the first logged `added`, prints a warning and
   appends one `source: "rebuild"`, `resync: true` line with `items`, a `note`
   and the diff against the replayed state (only fields the history logged are
   compared). Release state is not in history, so `previous_signal` restarts.
6. **A rebuild-then-pull can log one spurious diff** where the saved files and
   a fresh platform response normalize differently (e.g. a hand-made
   `assets.json` replaced by a real pull). That is the real file change.
7. **Store URLs in Bugcrowd `uri` fields are already in `in-scope.txt`** (the
   puller adds every in-scope URI), so those app items show `enforced: true`.
   That is truthful: the checker would match the store URL.
8. **Play `Updated on` text** is the signal as-is (not hashed); it is short and
   readable on the Board. An `android_app` with a non-file URL (a landing page)
   gets `no package id` rather than a HEAD on a page whose ETag changes with
   every deploy.
9. **A scheme-only exclusion excludes the host item.** In-scope
   `https://a.x` plus out-of-scope `http://a.x` becomes one
   `web_host:a.x` with `in_scope: false`. That matches the checker, because
   `out-of-scope.txt` reduces an exclusion URL to its host.
10. **`executable` download URL** comes only from the item's identifier or `uri`,
   not from prose descriptions, which often link to docs pages.
11. **Lock plus history tail check** (review round 1). `write_inventory` and
   `record_attempt` hold the program's lock for read → append → replace (30 s
   bounded wait; then `InventoryLockTimeout`, nothing written; `save_scope`
   keeps the saved scope files and prints a warning). A lock alone does not
   help when a writer diffs a stale items file, so a non-baseline line whose
   added/removed/changed/release_changed equal the last history line is not
   appended: the same transition twice in a row cannot be real.
12. **Release values are sanitized** (review round 1): one helper drops
   U+0000–U+001F, U+007F and U+0080–U+009F, trims, and caps `signal` at 200 and
   `version` at 64 characters, applied inside `fetch_release_signal` (per
   header and per iTunes field, then the whole signal) and to the stored
   previous signal before comparing.

## Read-only survey (shapes and counts only)

56 scope dirs copied (scope files only, no SQLite) to a scratch dir;
`--rebuild-inventory --all` ran on the copy: 56 inventories, 0 failures, 56
baseline lines, 8 empty inventories (dirs with no assets and no rule lines).

| Platform (dirs) | Assets shapes seen |
|---|---|
| hackerone (25) | 12 group/`targets` with `asset_type`; 6 hand-made dicts (`assets: [{type, identifier}]`, `target_groups`); 7 empty lists |
| bugcrowd (21) | 52 nested groups with `targets[]` + `category`; 84 flat target records with `group`/`tags`/`rewardRange` |
| intigriti (9) | 3 tiered `targets` lists; 5 empty lists with a saved rendered page (re-read: 64 app items); 1 hand-made `web`/`mobile`/`tiers` dict |
| yeswehack (1), unknown (2) | `scope_type`/`asset_value` records; rule lines only |

Kinds after the rebuild: `web_host` 765, `web_wildcard` 190, `web_url` 64,
`cidr` 69, `ip` 9, `android_app` 74, `ios_app` 75, `executable` 15,
`source_code` 11, `other` 74 (1,346 items). Items with no platform type: 28
(untyped records plus rule-line fallbacks), all classified from the value. In-scope web items not enforced: 28 (scheme-less
`host/path` records and URI forms that differ from the saved rule line).

## Tests

```bash
PYTHONPATH=$PWD .venv/bin/python -m pytest -q -p no:cacheprovider <files>
```

New: `agents/test_scope_inventory.py` (26 tests): per-platform normalization
(H1 through `save_scope`, Bugcrowd nested, Intigriti tiers and saved-page
re-read, untyped, hand-made and rule-line fallback), `enforced`, stable keys
and `first_seen`, history baseline/added/removed/changed/no-change/append-only,
release methods with mocked responses including timeout, HTTP 404, URLError,
bad payloads and `--no-release-check`, offline rebuild touching only the three
files (network guard armed), `--if-older-than` fresh/mtime fallback/failed pull
keeps files and exits 0/backoff/retry after 24 h/missing dir, success clears
failure state, atomic write on crash, inventory failure isolation.

New file after review: 30 tests. Results:

- Full run (19 files touching `scope_puller`/`scope_validator`/`scope_seed_files`/`url_ingest`,
  plus the new file, `tests/test_program_init.py`, `tests/test_skill_hygiene.py`,
  `tests/test_recon_ry_start_ports.py`) on d62194bc: 2052 passed, 12 failed, 27 subtests passed (24 min).
  The failures came from two test assumptions: `url_ingest` tests read the platform as the
  last argv item (fixed by putting `--no-release-check` before `--platform`), and two puller
  tests patch `save_scope` with a two-argument lambda (lambdas now accept `**_kw`).
- After the fixes: `test_scope_puller_seed_files`, `test_scope_inventory`, `test_url_ingest`,
  `test_scope_review_file`, `test_bugcrowd_scope_review_regressions`, `test_skill_hygiene`:
  153 passed, 26 subtests passed. `test_base_team_storage`, `test_recon_store`,
  `test_program_init`, `test_bbh_launcher`: 70 passed. `agents/test_portable_import_paths.py`
  run on its own (see `BUGFIXES.md`): 2 passed.

## Gaps

- The inventory lock is a per-host `fcntl.flock`. It lives in
  `~/.cache/bbh/scope-locks/` (one fixed per-user path, so interactive shells and
  cron/ssh/systemd jobs share it regardless of `XDG_RUNTIME_DIR`),
  keyed by sha256 of the resolved scope dir path, so nothing is added to the
  Syncthing-shared tree and no ignore rule is needed. It does not serialize
  writers on two different Syncthing hosts; the history tail check (decision
  11) still drops a repeated transition, but two hosts can still produce a
  Syncthing conflict copy of the JSON files.
- Release checks are sequential; a program with many apps adds up to 15 s per
  unreachable item.
- The Play page format can change; that shows up as `release.error`, not a
  crash. Region-restricted apps may return 404 from the US Play page.
- Intigriti, Bugcrowd and YesWeHack carry no `eligible_for_bounty` or
  `max_severity` per target, so those stay null.
- History records `tier` changes only where a tier can be read from the group
  name (`Tier 1`, `tier-2`).

## Review

### Builder-side review (fresh subagent, before hand-off)

Five findings, fixed in the review commit with regression tests:

1. A malformed hand-made `web` block (string or int instead of a list) made
   per-character junk items or crashed the rebuild. Now non-lists are ignored,
   and a single-program rebuild reports one line and exits 1 instead of
   printing a traceback.
2. Duplicate records (the same host in several Bugcrowd groups) merged in file
   order, so reordering `assets.json` logged a false tier/name change. Records
   are now sorted before merging (lowest tier label first).
3. `http://` exclusion vs `https://` grant: kept, see decision 9.
4. If the inventory write failed, `pulled_at` was never updated and every
   `--if-older-than` run pulled again. The except branch now records `ok`
   and `pulled_at`.
5. `scope-items.json` was replaced before the history append, so a failed
   append lost the change. History is appended first; a failure after it
   repeats a line on the next run rather than dropping one.

Minor: a non-ISO `first_seen`/`last_seen` in a hand-edited items file is
replaced.

### Tests after review round 1 (on f593c6d4 + docs)

- 23 files touching `scope_puller`, `scope_inventory`, `scope_validator`,
  `scope_seed_files`, `url_ingest`, `program_init`, plus `tests/test_skill_hygiene.py`
  and the reviewer's repro file: **1499 passed, 36 subtests passed** (3 min 39 s).
- `agents/test_portable_import_paths.py` alone: 2 passed.
- `tests/test_recon_ry_start_ports.py` alone: 608 passed.
- `agents/test_scope_inventory.py`: 39 tests (9 new); reviewer repros: 5 passed (all failed on 74a46b7d).
- Offline rebuild survey re-run on a fresh copy: 56 inventories, 1,346 items,
  same kind split. Per platform: hackerone 557, bugcrowd 425, intigriti 359,
  yeswehack 3, no rules 2. Running the 74a46b7d code on a second copy gave
  identical items and `items_hash` for all 56 dirs. Scratch copies were deleted.

### Independent review round 1: BLOCK

Verbatim findings: `bbh-review-findings-full.md` (Hermes scratch). All four fixed
in the round-1 commit; the reviewer's 5 repros are copied into
`agents/test_scope_inventory.py` and pass (they failed on 74a46b7d).

1. Blocker: `--if-older-than` without `--platform` refreshed Bugcrowd and
   Intigriti dirs from HackerOne under the same handle. Fixed by saved-origin
   reuse (section 4), `--force-platform`, unsupported-platform refusal.
2. Release values stored uncapped with control characters: decision 12.
3. Second baseline and `first_seen` reset when the items file was lost:
   decision 5.
4. Concurrent pulls duplicated history lines: decision 11 and the lock gap note.

### Independent re-review round 1: ACCEPT, two minors fixed (Hermes)

- Lock path depended on `XDG_RUNTIME_DIR` (interactive vs cron/ssh contexts did
  not contend). Now `~/.cache/bbh/scope-locks/` for every context. Test:
  `test_lock_dir_is_independent_of_xdg_runtime_dir`.
- A pull through an alias dir name recorded the alias as the program. A refresh
  through a symlink that resolves to a sibling dir under the scopes root now
  uses the canonical dir name. Test: `test_alias_refresh_records_canonical_program`.
- Both tests fail with 172c71bd's `scope_inventory.py`/`scope_puller.py` and pass
  on the fix. `agents/test_scope_inventory.py` plus the reviewer's two repro
  files: 50 passed.
- Note, unchanged from base: a dir that records no platform (only
  `in-scope.txt`) still uses platform auto-detection on refresh.
