---
name: leads
description: Use to query and reconcile evidence-backed cross-run vulnerability leads for one program.
---

# Cross-Run Leads

Use when asked what unresolved leads exist across a program, where to push
harder, what recurring weakness patterns are evidenced, or what blockers need
operator help:

```text
/leads <program> [--class <vuln-class>]
/leads <program> --push
/leads <program> --blocked
/leads <program> --needs-you
/leads <program> --weaknesses
```

This is a cross-run evidence-synthesis skill, not a live-testing lane and not XSS-specific. `/manual` remains the current-run manual inspection queue.

## Ownership and visibility

MapStore is the public lead projection. A reusable observed fact that leaves an
unresolved, bounded security question must be written to MapStore with `lead`,
the vulnerability-class tag, lifecycle status, pressure/blocker metadata, and
sanitized evidence pointers. Attempts retain exact probes. The Hypothesis Ledger
retains the owning agent's unfinished branches and wake conditions.

Do not expose another live agent's private hypotheses. A caller may incorporate
only its own private hypotheses plus explicit delegated or reclaimable branches.
A lead card may link a hypothesis ID without copying private rationale into the
public projection.

## Lead CLI

Use the BBH wrapper rather than hand-writing MapStore bodies:

```bash
bbh agents/leads.py create --program <program> --class <vuln-class> --surface <surface> \
  --title "<concise lead>" --observed-basis "<fact>" --candidate-chain "<chain>" \
  --exact-unknown "<one question>" --next-discriminator "<safe check>" \
  --evidence-ref "<sanitized pointer>" [--impact <high|medium|low>] --relative-id
bbh agents/leads.py search --program <program> --rank [--class <vuln-class>]
bbh agents/leads.py summary --program <program> [--class <vuln-class>]
bbh agents/leads.py update-status --program <program> --path <MapStore-relative-or-legacy-absolute-path> \
  --status needs_recheck --reason "<evidence-backed blocker>"
```

For a question about getting past a control, pass `--control <control-id>`; the
lead appears on its card (`map-store`), which keeps the matrix and families.

`create` keeps printing its legacy absolute path by default. Pass `--relative-id`
to print the portable MapStore-relative public Lead ID for
`hypothesis_ledger.py lead-followup`; follow-up and status updates accept either
form for compatibility. `search` reads only public lead projections, and
`update-status` appends a lifecycle annotation without deleting evidence. Do not
use this CLI to copy another live agent's private hypotheses into MapStore.
`--impact` on `create` stores the `impact-<level>` tag that goal plans rank by;
`search --rank` lists open leads in goal-opening order; `summary` counts them
for `/status`.

## Retrieval

Use MapStore's existing lead intent and tag/status filters. For example:

```bash
bbh agents/map_store.py query --program <program> --family web_bounty --lane web \
  --surface <vuln-class> --intent old-leads --tags lead,<vuln-class> \
  --status active,candidate,needs_recheck
```

`--class` is optional: a lead is class-neutral and may concern XSS, IDOR, SSRF, authz, CSRF, race,
upload, AI, or another scoped class. It takes in the class's aliases (`xss` finds `stored-xss`). Use only concrete
surface, class, URL, role, feature, or blocker filters; do not preload a broad
historical queue at the start of a new live hunt. Goal and campaign starts are
the exception: `goal_router.py plan` carries the ranked backlog (ten at most)
and the run works it first — each lead by being re-observed live and having its
next discriminator sent, never by being read.

## Lead card

Synthesize evidence into this shape:

```text
Rank and state: <Push now | Strengthen | Needs you | Waiting | Archived>
Class and surface: <class> — <route/API/feature>
Observed basis: <demonstrated reusable behavior>
Candidate chain: <control/condition -> trust boundary -> consequence>
Exact unknown: <one question preventing proof>
Blocker: <none | account | role | fixture | browser | artifact | challenge | scope | rate>
Next discriminator: <next permitted discriminator>
Wake condition: <specific event or resource that reopens work>
Evidence: <MapStore, Attempts, report, and permitted hypothesis pointers>
Impact: <high | medium | low> — distance to a meaningful trust boundary (the `--impact` tag)
Why ranked: <information gain and impact distance>
```

Do not call a lead a finding without proof of execution and meaningful impact.
Do not label a whole class closed because one representation, endpoint, or
consumer failed.

## Ranking

`--push` prioritizes proven control, proximity to a meaningful trust boundary,
a known transform/consumer, one bounded unknown, and a permitted next action.
Mechanically, `--rank` and the goal plan order `active` before `candidate` before
`needs_recheck` (operator-blocked, last), then impact high, medium, untagged,
low; the card's reasoning decides within a tier.
`--blocked` shows lead cards with an explicit blocker. `--needs-you` shows only
blockers requiring an operator action or decision, ordered by the appropriate
operator unblock: account/role, owned fixture, normal browser recovery, missing artifact,
specific scope decision, or cooldown. Do not list agent-resolvable work there.

`--weaknesses` groups observed lead cards by recurring trust-boundary pattern
(such as second consumer/context shift, authorization seam, server fetcher,
parser boundary, or role gate). Label the result as observed pattern, not a
vulnerability claim.

## Lifecycle reconciliation

A lead is a current projection, not a write-only note. Update the same public
lead when material evidence changes; retain attempts and prior evidence pointers
rather than overwriting history. A run ending for time, packet budget, rotation,
or handoff is a pause, not evidence that a lead is negative or archived. Preserve
the exact lead ID, remaining question, next discriminator or prerequisite, and
wake condition in the handoff; keep its existing evidence linked. Scope a negative
conclusion to the chain link, actor, action, consumer, and version actually observed
as applicable; a static read never sets a lead negative, archived, or exhausted, and
unchecked siblings remain open. For the chain-closure and live-first decisions, load
`general-security-testing-policy` and its `references/testing-posture.md`.

Every lead touched during a run receives a disposition:

- **strengthened** — record new evidence and retain `active` or `candidate` as the MapStore lifecycle status;
- **active/candidate** — a safe next action remains. Leads do not choose the target,
  but once a current observation selects a surface, its `active` and `candidate` leads
  with a permitted discriminator are validated in this run before it is left; at run end
  the card records why any was not sent (pause, a stronger lead tested instead, or
  a named boundary), which puts it first in line when the surface is next opened;
- **needs_recheck** — an explicit account, role, fixture, browser, artifact, or
  environment prerequisite remains after the remediation-first pass and is
  operator-only (`blocker-first-analysis`, `account-testing-policy`);
- **control-specific enforcement established** — record the demonstrated control in the fact body; do not apply a blanket lifecycle state to adjacent paths;
- **stale** — the app, route, account state, or consumer changed;
- **finding linked** — proof became a linked finding; retain the appropriate lifecycle status and evidence pointer;
- **archived** — meaningful reachable variants are covered by live results and
  their permitted discriminators, with a concrete evidence-backed reason and wake condition.

A rate limit pauses only its affected lead until the recorded cooldown/stability
wake condition. A persistent CAPTCHA or bot challenge may be classified with a
normal owned-browser baseline, but is not permission for an evasion campaign;
an edge challenge or IP block may get an egress refresh under `captcha-policy`,
then record the operator handoff if it still blocks. Continue independent leads.

## Completion check

Before returning, verify every card is evidence-backed, class-neutral, current
as of its last observation, tied to one next discriminator or blocker, and does
not disclose secrets, raw private requests, cookies, tokens, or another live
agent's private hypotheses.
