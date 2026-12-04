---
name: pullscope
description: Use when pulling scope or recording target duplicate risk.
---
# Pullscope — Fetch Bug Bounty Scope

Fetches and parses scope from HackerOne, Bugcrowd and Intigriti.

**Policy:** load `program-testing-policy` now, before testing the program; it
owns scope freshness and program rules.

**Agent rule:** before starting work on a program, run
`bbh agents/scope_puller.py <program> --if-older-than 7`. It pulls only when the saved
scope is 7+ days old; a failed refresh keeps the saved scope, warns and exits 0 (no retry for 24 h).
An existing scope dir is always refreshed from the platform and source URL it records, into the same
dir; omit `--platform`. A different `--platform` refuses unless `--force-platform` (it would replace
the program's scope). A recorded platform the puller cannot pull (e.g. `yeswehack`) is not pulled:
the reason is recorded and the saved scope stays as it is. A saved dir with no recorded source URL is
not pulled either (the dir name may not be the platform handle): `--platform P --force-platform` pulls it by
name, or pass the program page URL (that writes the dir named by its handle).

```
/pullscope superdrug --platform hackerone      # also: h1/superdrug, canva --platform bugcrowd
bbh agents/scope_puller.py <program> [--platform P] [--if-older-than DAYS] [--no-release-check]
bbh agents/scope_puller.py <program-url> --html-file <rendered.html>   # client-side asset lists
bbh agents/scope_puller.py --rebuild-inventory <program>|--all   # offline, inventory files only
```

## Output
```
~/Shared/scopes/{program}/
├── in-scope.txt                 # All in-scope domains/URLs
├── out-of-scope.txt             # Strict host/CIDR exclusions for scope filters
├── out-of-scope.json            # Complete platform exclusion records, including prose
├── assets.json                  # Normalized target groups/assets
├── rules-of-engagement.json     # Platform, source URL, rules text, machine tags
├── program-policy.md            # Human-readable policy summary
├── scope-items.json             # Typed inventory: apps, exes, source, hosts; enforced flag, release signal
├── scope-history.jsonl          # Append-only: added/removed/changed items, release_changed
├── scope-pull.json              # Last pull: pulled_at, last_attempt_status, last_error
├── asset-descriptions.md        # What each asset is for, when the platform says; reference only
├── duplicate-intelligence.md    # Manual, non-authoritative risk observations
└── raw/                         # Raw platform response snapshots
```

Scope readers prefer `~/Shared/scopes/{program}/` and fall back to legacy `~/Shared/bounty_recon/{program}/scope/`.
Only `in-scope.txt`/`out-of-scope.txt` feed the scope checker; inventory `enforced: false` items
(apps, exes, prose) are not host-checked. A pull also makes one public release request per in-scope
app/exe (iTunes lookup, Play page, download HEAD); `--no-release-check` skips them. Contract and kinds:
`references/scope-inventory.md`.

For Bugcrowd, public `/engagements/<program>` scraping is the default. Intigriti uses public rendered program pages (normally `owner/program` or a full program URL), not an authenticated API.

An Intigriti program may group its assets into **category cards** whose name is a
product label ("Elvenar", "Backend/Non-Game") and whose hosts live in the card
description, one bullet per host. Those descriptions are rendered client-side, so
a plain fetch of such a program sees the labels and no hosts, and the pull fails
naming this requirement. Render the program page in the task browser, expand the
assets, save the DOM, then pull with `--html-file <saved.html>` and the program
URL. The bullets' "what it does" text is written to `asset-descriptions.md`;
`in-scope.txt` stays hosts-only. A `host-a / host-b` bullet records both hosts,
and an `xs(1-3).example.com` bullet expands to the hosts it names; anything that
does not resolve to a host is listed in the pull's `needs_review` for manual
reading instead of being added to scope. Use `--api` only when an authenticated API path is intentionally implemented and configured.

## Manual duplicate intelligence

When the operator supplies competition, known-issue, duplicate, accepted-report, or disclosure information, record it in `duplicate-intelligence.md` under the canonical scope directory reported by the puller. The puller uses the final handle as the directory slug (for example, `owner/demo` uses `~/Shared/scopes/demo/`); verify the program identity before using an existing directory. The puller initializes this file only if absent and never replaces it on refresh. For an existing scope without it, create it when needed. Remove the initial no-observations sentence once facts are recorded. Recording supplied observations is local only: do not fetch a platform, call an API, or start a scope refresh just to enter them.

Keep program totals separate from exact target or wildcard and vulnerability-category observations. For each entry preserve the supplied asset, count and its exact meaning, category when known, source or operator attribution, observation date if known, and any limitations; use `unknown` for missing fields. Keep distinct snapshots rather than silently replacing historical numbers. Add relevant disclosed-report links and an explicitly labeled risk assessment with its reason if supported. Do not manufacture data, a rate, or a low-risk rating from missing observations. Do not infer a subdomain-specific count from a wildcard or equate accepted, unique, total, and duplicate counts. Apply program confidentiality and storage rules; never store credentials, session material, or unapproved private report content here.

For a pair Ryu identifies as accepted and total submissions, use the chart's labels when visible: labels override layout. Ryu may present accepted first (left or top) and total second (right or bottom). If labels are missing and both counts cover the same target and period, the larger count is a useful clue for total submissions (for example, `5 1000` suggests 5 accepted and 1000 total); record that mapping as inferred, not confirmed. If the pair, cohort, or mapping is ambiguous, preserve the raw values and ask for clarification. Total minus accepted is not the duplicate count: submissions can have other outcomes.

Use this record to inform target selection and report triage, not as scope authorization or proof that a finding is a duplicate. Do not abandon a strong signal solely because a target is crowded; compare functionality and root cause. Pass relevant observations and provenance to hunting children.
