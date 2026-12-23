# Manual duplicate intelligence

Load when the operator supplies competition, known-issue, duplicate,
accepted-report, or disclosure information. Entering it needs no platform fetch
or scope refresh. `agents/duplicate_intel.py` owns the marked *Platform pull*
block and overwrites it, so write supplied facts outside the markers.

## Where it goes

Record it in `duplicate-intelligence.md` under the canonical scope directory
reported by the puller. The puller uses the final handle as the directory slug
(for example, `owner/demo` uses `~/Shared/scopes/demo/`); verify the program
identity before using an existing directory. The puller initializes this file
only if absent and never replaces it on refresh. For an existing scope without
it, create it when needed. Remove the initial no-observations sentence once
facts are recorded.

## What each entry preserves

Keep program totals separate from exact target or wildcard and
vulnerability-category observations. For each entry preserve the supplied asset,
count and its exact meaning, category when known, source or operator
attribution, observation date if known, and any limitations; use `unknown` for
missing fields. Keep distinct snapshots rather than silently replacing
historical numbers. Add relevant disclosed-report links and an explicitly
labeled risk assessment with its reason if supported.

Do not manufacture data, a rate, or a low-risk rating from missing
observations. Do not infer a subdomain-specific count from a wildcard or equate
accepted, unique, total, and duplicate counts. Apply program confidentiality and
storage rules; never store credentials, session material, or unapproved private
report content here.

## Reading an accepted/total pair

For a pair Ryu identifies as accepted and total submissions, use the chart's
labels when visible: labels override layout. Ryu may present accepted first
(left or top) and total second (right or bottom). If labels are missing and both
counts cover the same target and period, the larger count is a useful clue for
total submissions (for example, `5 1000` suggests 5 accepted and 1000 total);
record that mapping as inferred, not confirmed. If the pair, cohort, or mapping
is ambiguous, preserve the raw values and ask for clarification. Total minus
accepted is not the duplicate count: submissions can have other outcomes.

## How it is used

Use this record to inform target selection and report triage, not as scope
authorization or proof that a finding is a duplicate. Do not abandon a strong
signal solely because a target is crowded; compare functionality and root cause.
Pass relevant observations and provenance to hunting children.
