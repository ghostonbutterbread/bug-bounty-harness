---
name: coverage
description: Use when registering mapped surfaces or assessing scoped review.
---

# BBH Coverage

Coverage answers: **what was mapped, what has no assessment, and what exact
surface/class was reviewed?** It is not the findings ledger. Load this skill
when a bounded mapping run produces inventory, when selecting a current mapped
surface/class, or when recording a scoped review at a pivot or handoff. Do not
load it for every payload; deliberate tests go to `attempt-recording-policy`,
and reusable observed behavior goes to `/map-store` as it is established.
This applies to **every BBH agent** doing that work, whether solo, a generic
specialist, Bunny, or an explicit goal worker. Register only an actually mapped
and relevant question; if no question or review is justified, do not synthesize
one from an Attempt count, URL list, or missing Coverage database. At a meaningful
pivot/handoff, check the scoped `brief` and state mapped-but-unassessed gaps.

## Two distinct coverage stores

- **Live application inventory:** the lane-local `ledgers/surface_coverage.sqlite`
  indexes semantic route/action/input/consumer × relevant vulnerability class.
  Discovery creates `no_assessment` questions, not test results. Assessments are
  explicit, evidence-linked, and limited to the reviewed path/class/fingerprint.
- **Static source-file review:** `ledgers/coverage.json` is tied to an indexed
  `shared_brain/index.json` source snapshot and file/class pair. It cannot
  represent a live URL, GraphQL argument, browser action, or workflow state.

Neither URL Ingest's URL/parameter review status nor MapStore's tested-state
facts are the live denominator. Never edit either coverage store by hand. An
empty live brief can mean mapping/import is incomplete, not that the app was
exhaustively reviewed.

For **explicit goal runs only**, `/bug-goals` owns the parent continuation
checkpoint. Give it the current class/lane `brief` plus source-attributed
inventory pointers where available. This store describes mapped questions and
scoped assessments; it cannot establish that all services, parameters,
consumers, native entry points, or archived URLs were mapped. A missing/empty
ledger calls for mapping reconciliation, not a negative goal decision.

## Live surface workflow

Use the installed `bbh` launcher with the resolved program/family/lane.
`agents/coverage.py` owns these commands; the former
`me_ledger.py surface-*` commands remain compatibility aliases for older runs,
not a reason to load the findings `/ledger` skill.

1. **Discover** a mapped path with a stable semantic key, source reference and
   mapper run ID. Add a class only when it is a relevant question (repeat
   `--class-name` per class). Supply an input key and consumer when known, so
   sibling paths are not collapsed. Brief the host first and reuse an existing
   tuple for the same question; discover's `near_matches` names likely respellings.

   ```bash
   bbh agents/coverage.py discover --program {program} --family web_bounty \
     --lane web --kind graphql_argument --host api.example \
     --surface-key Checkout.placeOrder --input-key comment \
     --consumer order-preview --class-name xss \
     --source-ref recon/api/operations.jsonl --run-id <mapper-run> \
     --fingerprint <source-version>
   ```

   For bounded mapper output use `--input-jsonl <file>` with one object per
   mapped surface (`kind`, `host`, `surface_key`, optional `input_key` and
   `consumer`, `class_names`, `source_ref`, `run_id`, optional `fingerprint`).
   For the **actual XSS canary mapper** `plan` output, use its `sources.jsonl`
   through the explicit adapter, not as generic inventory:

   ```bash
   bbh agents/coverage.py discover --program {program} --family web_bounty \
     --lane web --xss-canary-sources <plan-dir>/sources.jsonl \
     --source-ref recon/xss/<mapper-run>/sources.jsonl
   ```

   Keep `--source-ref` a sanitized lane-relative provenance reference to the
   retained producer artifact, not the absolute local/scratch `sources.jsonl`
   path; the latter is not portable to a later reviewer.

   It creates one `no_assessment` XSS question per literal method/route/input,
   retaining each source ID when multiple mapper rows name that same question
   (`brief` displays up to 20 with `source_count`/`sources_truncated`). It does
   not copy the mapper's canary/nonce columns or query values. A planned input
   has **no verified consumer or source fingerprint**.
   Route paths are stored literally (not normalized or secret-scanned beyond
   common key/value patterns): inspect sensitive or dynamic path components and
   approved scope before import. Do not infer a browser result from `plan`, or
   treat `edges.jsonl` as a complete inventory.
   The import is atomic. Retain mapper method/limits in its run artifact:
   missing inventory is not evidence of absence. Reimport of the same mapper
   run preserves reviewed state; a changed fingerprint or a new mapper run for
   unversioned inventory makes old assessments `stale` (history remains intact).
   A previously seen older unversioned mapper run cannot replace the current run.

2. **Brief** after observing/selecting a current path, not as a broad historical
   opening move. Filter by class (any spelling or alias) and host, or `--surface-id S-...`
   for one surface's identity, current `fingerprint` and class rows; `--unclassified` lists
   surfaces with no class question yet. Follow `next_offset` for more pages (`--limit` 1–200). `--family`/`--lane`
   are required; `ledger_exists: false` means that lane has no store (check the selectors), not that nothing was mapped.

   ```bash
   bbh agents/coverage.py brief --program {program} --family web_bounty \
     --lane web --class-name xss --host api.example
   ```

3. **Assess** only after a deliberate review. Pass the surface ID, brief's current
   `fingerprint` as `--expected-fingerprint` (a concurrency check; for unversioned rows
   `''` or the current `@mapper-run:<run>`), the build actually reviewed as
   `--reviewed-version` when it differs, `--agent <role>:<worker-id>` (required unless
   ME_AGENT is set), and typed non-secret Attempt/MapStore pointers. `in_progress`
   means work remains; `blocked` requires a concrete prerequisite and `--reopen-when`;
   `bounded_review` requires the exact tested `--boundary`, at least one `--axis`,
   `--reopen-when` (what would bring someone back), and supporting evidence; when a
   browser rule such as CSP held, name the browser and version. Before
   `bounded_review`, run `bbh scripts/render_grid.py --program {program} --lane {lane}
   --run-id <run>` (add `--target-contains`/`--axis`). Name the acting control/enforcer
   in `--boundary`, cite the rendered grid/Attempt IDs, and keep `in_progress` while an
   axis is still unwalked. It describes only that path/class/version, **not** a
   negative vulnerability verdict or permission to stop XSS specialist work. An inert
   HTTP reflection is not a bounded XSS review or a generic blocker. Name the axes
   actually reviewed and material untested siblings in the reason or handoff;
   distinguish evidence about a specific consumer from an unresolved later consumer. A
   run or packet stopping does not turn `in_progress` into a negative result. Use the
   observation appropriate to the claim: browser evidence for browser behavior, or the
   class-specific server, callback, state, or tool evidence for its claim. For the
   chain-closure decision, load `general-security-testing-policy` and
   `general-security-testing-policy/references/testing-posture.md`; for
   browser-mediated work, also follow `browser-session-policy`.

   ```bash
   bbh agents/coverage.py assess --program {program} --family web_bounty \
     --lane web --surface-id S-... --class-name xss --agent bunny-hunter:<worker> \
     --expected-fingerprint '<brief fingerprint>' --status in_progress \
     --reason "$REASON" --evidence-ref attempt:<probe-run>:A-...
   ```

   `no_assessment` is created by discovery; `stale` is a read-time version or
   unversioned mapper-run mismatch. Use a new mapper run ID for a fresh mapping.
   A finding or Attempt never closes a class, sibling input, role, or consumer
   automatically. Class-specific pressure such as XSS `warm` is optional via
   `--pressure` and does not replace review status. Use `history` with the
   surface ID/class when assessing a previously reviewed path. Existing SQLite
   `untested`/`exhausted` read as `no_assessment`/`bounded_review` without rewriting
   rows; old `--status exhausted` is a deprecated alias writing `bounded_review`.
   XSS pressure `exhausted` is a separate specialist state.

   Use typed pointers that resolve within the selected family/lane:
   `--evidence-ref attempt:<attempt-run-id>:<attempt_id>` and
   `--evidence-ref map:<maps-relative-path>` (relative to `recon/maps/`). The
   writer checks them before changing status or history and rejects a missing
   one: use the **returned** `attempt_id` (`A-...`) from the exact
   `_runs/<attempt-run-id>/attempts.jsonl` stream, not a display/media ID, run
   nickname, or another lane, and correct the pointer rather than falling back to
   an untyped invented ID (untyped IDs are listed in `unverified_refs`). Keep
   probes in Attempts and app facts in MapStore; coverage stores only the scoped
   decision and pointers. After the write, run
   `bbh agents/coverage.py verify --program {program} --family <family>
   --lane <lane> --event-id <returned-event-id>`: it returns that **exact event's**
   stored status, fingerprint, agent, boundary and pointer audit, even if another
   worker has since updated the surface/class (surface ID/class without
   `--event-id` audit the latest). Save the returned `event_id` in receipts.
   `resolved` means the ID/path exists in that lane; `missing` means a fully
   specified pointer was not found; `invalid` means the Attempt row lacks a required
   field, so no reader shows it; `unverified` means a legacy/unsupported ref or
   incomplete evidence stream. This read-only audit does not copy evidence bodies or
   rewrite historic assessments; refs that disappear later can be flagged. Legacy opaque references remain accepted
   for compatibility but are `unverified`, not proof of a completed review.

Never put payloads, tokens, raw requests, or sensitive responses in coverage
fields. Free text (`--reason`, `--boundary`, `--pressure`, `--axis`, `--reopen-when`)
keeps security words, queries and `#`, masking secret values as `[REDACTED]`.
Verify the lane-resolved `coverage_path`. Exit status, `{"ok": false}` errors, ref
normalization, identifier rules, and legacy files: `references/cli-contract.md`.

## Static source-file review

For deliberate source-file/class review in the matching shared-brain snapshot,
the existing compatibility command is `bbh agents/me_ledger.py cover --program
{program} --family <family> --lane <lane> --file <indexed-relative-path>
--class-name <class> --agent <agent>`. It writes `coverage.json` and exits 2 when the
file isn't in that index; do not pass a URL or use it for live app behavior. Finding import through `manual_hunter.py`
or `sync_reports.py` does **not** complete a static file/class review: a
single vulnerability proves a finding, not that the entire class was examined.
Legacy entries with `method=manual-hunter` or `method=sync-reports` may still
say `done` from earlier runs; do **not** count them as reviewed without
independent review evidence. They require a separately reviewed data
reconciliation before claiming historical coverage. The static CLI location is
legacy implementation coupling, not ownership by the findings ledger.
