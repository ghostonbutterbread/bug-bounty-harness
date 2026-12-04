# JS vendor scripts on scoped origins integration dossier

- **Status:** accepted for `beta` (Ryushe approved commit and merge, 2026-12-03)
- **Owner:** Claude (for Ryushe)
- **Branch:** fix/js-vendor-scripts-on-scoped-origin
- **Base commit:** 8a9ada43 (origin/beta)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-03
- **Owning feature branch/ref:** fix/js-vendor-scripts-on-scoped-origin
- **Latest immutable recovery checkpoint:** 87cae6c6
- **Feature implementation commit(s):** 87cae6c6
- **Inspiration / canonical references:** campaign retro (SoundCloud Extole/Statsig
  findings lived in vendor code on in-scope origins); `live-testing-policy`
  `references/boundaries.md` "Third-Party Delivery And Processing".

## Intent

`agents/js_analyzer.py inventory` dropped every off-host script before analysis,
so vendor code running on an in-scope origin (widgets, tag-manager tags) never
reached source/sink review. Keep it when an in-scope document executed it; keep
vendor hosts themselves out of scope.

## Implemented contract

- Off-host script kept only with execution evidence: a `<script src>` on the
  in-scope `--page`, or an `--input` URL with a `--provenance-input` browser row
  whose executing document (`frame_url`, else `document_url`, else `page_url`)
  is in scope, passing `has_browser_script_provenance`, with `--target-host`.
- Kept scripts: `JsRecord.vendor_on_scoped_origin = true`; packet header line;
  page row `vendor_script_count`; summary `vendor_scripts_on_scoped_origin`.
- Vendor fetches: public hosts only (no loopback/private/link-local/single-label
  or .local/.internal names), no program `--header` values, JavaScript MIME
  required; executable or consent-gated (`text/plain`) script types only;
  relative request paths resolve against the executing page.
- Checkpoint identity includes scope hosts and the vendor map only when vendor
  scripts are present, so earlier checkpoints without them still resume.
- Non-claims: no source-map or Wayback retrieval from vendor hosts (unchanged
  guards); crawled vendor URLs without evidence still dropped; `--page` reads raw
  HTML only, so loader-injected scripts need browser provenance export; DNS names
  that resolve to private addresses are not resolved or blocked; `about:blank` /
  `srcdoc` frames fail closed; `--skip-cached-processing` undercounts the summary.
- Skills `js`, `js-pull`, `js-hunt` reworded within existing line budgets;
  detail in `prompts/js-playbook.md`.

## Evidence and review

- Tests and commands: 917 passed across analyzer, offline campaign, XSS
  source/sink, skill hygiene and route tests (`.venv/bin/python -m pytest ...`).
  New positive tests fail on the base analyzer (2 failed / 6 boundary passed).
- End-to-end: real `inventory` CLI against a local server (127.0.0.1 in scope,
  localhost as vendor): vendor script analyzed and marked, its declared map not
  requested; crawled vendor URL without provenance never requested.
- Independent review: complete-diff review found 1 high (program headers sent to
  vendor hosts), 2 medium (non-public srcs fetched; relative paths resolved
  against the vendor host) and low items; all fixed with tests except the noted
  non-claims.
- Merge/ancestry evidence: recorded at integration.

## Blockers and deferred work

- None blocking. Deferred decision: whether to fetch source maps that vendor
  scripts declare (one public GET each); left unfetched pending Ryushe.

## Interruption / resume handoff

- **Owning feature branch/ref:** fix/js-vendor-scripts-on-scoped-origin
- **Exact resume point:** merged; dossier removed from `beta` in the merge commit.
