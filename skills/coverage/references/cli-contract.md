# Coverage CLI contract details

Detail for `agents/coverage.py`. The `me_ledger.py surface-*` aliases share its
subcommands, but they still print errors only to stderr. The workflow lives in
`../SKILL.md`.

## Selectors and empty stores

- `--family` and `--lane` are required on every command. There is no default
  lane: an omitted selector used to read the `binaries/apk` store and return an
  empty brief that looked like "no coverage".
- `brief` prints `family`, `lane`, `coverage_path`, and `ledger_exists`. When
  `ledger_exists` is `false`, that lane has no store. Check the selectors before
  treating it as unmapped.
- `discover` refuses a program or lane that doesn't exist yet instead of creating
  it, so a typo can't start an empty tree. `bbh scripts/program_init.py` creates one.
- `--class-name` on `brief`, `history` and `verify` matches every spelling and alias
  in `agents/class-skills.json`, so `xss` also finds a stored `dom-xss`. Each row
  keeps the name it was stored under. `assess` takes another spelling
  (`access-control` for `access_control`) but not an alias, because closing
  `dom-xss` doesn't close `xss`; its error names the surface's own classes.
- A host is stored and matched without `http://` or `https://`. A port stays part of it.
- `brief --unclassified` lists the surfaces that `unclassified_surfaces` counts.
  Rediscover one with `--class-name` to give it a question.

## Errors and exit status

- A rejected command exits `2` and prints `{"ok": false, "error": "..."}` on
  **both** stdout and stderr, so `2>/dev/null` or stdout-only parsing still sees
  it. Argument errors (missing flags) also print that JSON on stdout.
- Check the exit status. Do not pipe a write into `jq`/`head` without
  `set -o pipefail`, because the pipe's status hides exit `2`.
- A successful command writes only JSON to stdout and nothing to stderr, so
  `2>&1 | jq` still parses. Warnings travel in the JSON `warning` field.
- Pass long `--reason`/`--boundary` text through a shell variable or a quoted
  heredoc, never inline text that the shell can split.

## Fingerprint, reviewed version, agent

- `--expected-fingerprint` is the surface's current `fingerprint`, as shown by
  `brief --surface-id S-...`. It is an optimistic-concurrency check. For
  unversioned inventory (`fingerprint` is `''`), `''` and that row's current
  `@mapper-run:<run>` value (shown as `assessed_fingerprint`) are both accepted.
  A mismatch error names the current value.
- `--reviewed-version` records the build or version actually reviewed when it
  differs from the mapped fingerprint. `brief`, `history`, and `verify` show it.
  Indexes created before this field gain the column on their next write. Reads
  never migrate.
- `--agent` takes the form `role` or `role:worker-id` (letters, digits, `. _ -`;
  no spaces or parentheses), for example `bunny-hunter:w7`. It is required
  unless `ME_AGENT` is set. Nothing is attributed to a hard-coded default.

## What a close needs

`bounded_review` is refused, and nothing is written, unless the call has:

- `--boundary`, at least one `--axis`, and evidence;
- `--reopen-when`: a new build or browser, a gadget that supplies the missing
  link, another consumer, account or role. If you can't name one yet, save
  `in_progress`;
- the browser and version, such as `Chrome 159`, in `--boundary`, `--reason`,
  an `--axis` or `--reviewed-version`, when the boundary names a browser rule
  (CSP, `strict-dynamic`, Trusted Types, SameSite, CORB/ORB, same-origin policy,
  a sandboxed iframe). "No CSP" doesn't count as one.

This is a wording check, so it can't tell whether the test was any good. Older
rows without these fields stay readable and unchanged.

## Evidence references

- Typed forms: `attempt:<attempt-run-id>:<A-id>` and `map:<maps-relative-path>`.
  They are parsed by shape, so a run ID or map path that contains a word like
  `accesstoken` is a name, not a secret. A JWT-shaped part is still refused.
- Normalized on write: an absolute path inside this lane's `recon/maps/` (what
  `map_store.py write` prints) becomes `map:<relative>`. A bare `A-...` that
  resolves in the `--run-id` Attempt stream becomes
  `attempt:<run-id>:<A-...>`.
- Any other untyped ID is still accepted as a legacy reference. The output lists
  it in `unverified_refs` and adds a `warning`, because `verify` cannot resolve
  it.
- `assess` output echoes the stored `evidence_refs`.

## Identifier fields

`kind`, `host`, `surface_key`, `input_key`, `consumer`, `source_ref`, `run_id`,
and `fingerprint` may name a security field (`Cookie header`,
`Authorization header`, cookie flag names). They may not carry a value
(`Cookie: <value>`, `cookie name=<value>`, `password=<value>`, a long token after
`bearer` or `authorization`, a JWT shape). A rejection names the matched key
without echoing the value: reword or drop the value.

## Read-back

- `history --event-id N` and `verify --event-id N` need no `--surface-id` or
  `--class-name`. If you supply them and they do not match the event, the command
  errors.
- `verify` returns the event's stored `status`, `fingerprint`,
  `reviewed_version`, `agent`, `run_id`, `recorded_at`, `reason`, `boundary`,
  `axes`, `reopen_when`, and the pointer audit.

## Near matches on discover

`discover` lists `near_matches` when a surface on the same host and class looks
like a respelling of an existing one. That means one surface key's word set is
contained in the other's (method, scheme, and host words are ignored), or the
two share a key and input but differ in kind. This is a hint only: nothing is
merged. Reuse the existing tuple for the same question. These are distinct
questions and are not flagged: distinct inputs on one key (siblings), a
sub-route (`/orders` and `/orders/{id}`), and keys that name different HTTP
methods (`GET /api/orders` and `POST /api/orders` can differ in access control).

## Legacy ad-hoc `coverage.json`

The static store expects `{version, program, target_id, snapshots}`. Some lanes
have a hand-seeded live-rows file instead (`rows`, `status_legend`, no
`snapshots`). The static store moves that file, unchanged, to
`coverage.legacy-rows.json` (or `.1.json`, `.2.json`, ... if that name is
taken), logs a warning, and starts empty static coverage. It never merges the
rows or reads them as static reviews. The move happens when `CoverageStore` is
constructed, which includes read-only callers. Construction first requires the
lane's `shared_brain/index.json`, so a lane without an index keeps its file
until it has one. `me_ledger.py`'s own coverage readers still read such a file
as empty.

Those rows are live surface statuses, and they belong in
`ledgers/surface_coverage.sqlite`. Reconcile them deliberately with `discover`
and `assess`. They lack the boundary, axes, and typed evidence that a review
needs, so they are not imported automatically.
