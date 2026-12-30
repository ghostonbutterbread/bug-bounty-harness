---
name: map-store
description: "Use when you learn app behavior or find a gadget, or need one: ask what we have and what it opens."
---

# Map Store

MapStore is the canonical structured app memory and source layer for App
Stories. It answers: "What is true about this app, URL, endpoint, parameter,
flow, role, surface, or defense?"

Use it whenever an agent learns reusable behavior about an endpoint, page, API
route, auth/session flow, CSRF/CSP/framework clue, sandbox, negative test,
tested state, or vulnerability lead.

## Fast Routing

- App/URL/surface fact future agents should query -> `/map-store`.
- Private live-agent hypothesis, branch, reclaimable follow-up, or continuation checkpoint -> `/hypothesis-ledger`.
- A control (defined in *Control Records*) that stopped a test -> its control card.
- A reusable observed fact plus one bounded unresolved security question -> `/leads`;
  retain the private branch in `/hypothesis-ledger` and do not publish its rationale.
- Hunt chronology, decisions, handoffs, blockers -> `/bounty-notes`.
- Bulk URL intake, parameter inventory, queue state, per-lane reviewed/tested
  status -> `/url-ingest`.
- Concrete findings, reports, proof packets -> `manual_hunter.py` / `/findings`.
- Storage destination for artifacts -> `/bounty-storage`.
- Program-specific application-behavior model—how this app uses an SDK,
  provider, protocol, object/role model, callback, workflow, or architecture
  -> `/docs`. Link a concise MapStore pointer when a concrete target fact exists;
  do not manufacture one solely to save source-backed program research.
- Replay-grade request templates, permission gates, and retest matrices ->
  `docs/mapstore-request-contracts.md` plus a MapStore pointer.
- Exact payload/probe history -> the resolved lane's canonical Attempts stream:
  `<lane>/attempts/_runs/<run-id>/attempts.jsonl`. Use
  `resolve_attempts_path(...)` and `append_attempt(...)`; vulnerability class,
  payload family, target, parameter, and input location are redacted event
  metadata, never path components. MapStore stores the stable conclusion and a
  sanitized artifact pointer.

If a discovery is both fact and next-step idea, split it: factual behavior here,
private hypothesis in `/hypothesis-ledger`, linked by the same full URL, tags,
and a non-secret MapStore evidence pointer. Put the hunt narrative in
`/bounty-notes` only when it affects a handoff or decision.

Rule of thumb: if an agent would want it while standing at a specific URL,
domain, app surface, role, or defense, write it to MapStore. When that fact
establishes a named, user-influenceable application capability—such as a parser,
upload pipeline, renderer, fetcher, or transform—also create/update the linked
Application Behavior record. It is a factual capability map, not a lead.
For a stateful/browser-backed capability, use the mapping evidence checklist in
`references/application-behavior-mapping.md` before calling the boundary mapped.

## Live Agent Flow

1. Load this skill early so the agent knows MapStore is available, but do not
   ingest broad MapStore contents by default.
2. Start from the user goal and a selected route, feature, component, or field.
   Do not rediscover its known inventory from scratch: if you have a concrete
   location, use a bounded `behavior query --location <name>` or `--url <full-url>`
   to orient on existing factual capabilities. For a compact current view run
   `bbh scripts/surface_packet.py --program <program> --lane <lane> --url <url>`
   with `--location`/`--class` when known. Do not make a broad MapStore or
   findings-ledger read the opening move for creative live testing.
3. Query MapStore only when you have a concrete URL, endpoint, surface,
   parameter, role boundary, or vuln class and need targeted tested-state,
   duplicate avoidance, reusable app facts, coverage, or gadget context.
   Every live query should have an explicit intent.
4. Treat `app-facts`, `dedupe`, and `coverage` as the default allowed intents
   during normal find-vulnerability goals. `gadget` reads are allowed for an
   active candidate and at a composition checkpoint: after recording a residual
   on a trust plane that already has one, before a lens rotation caused by a
   prerequisite blocker, or at session end. `gadget` writes are always allowed.
   `old-leads` is disabled unless the user asked for retest, repass, cleanup,
   duplicate triage, or old-lead review.
5. Verify relevant mapped edges against current behavior. A map is a starting
   point, not an assigned queue: explore outside it and add newly observed
   edges. Missing records mean unknown, not absent; a tested result covers only
   its recorded source, consumer, conditions, and family. Treat MapStore results
   as constraints and prior observations, not as the hypothesis generator. If
   prior notes are narrow, pivot to adjacent untested
   classes instead of inheriting their tunnel vision. When a targeted result has
   `ai_reviewed_by` tags and the current agent/model pair is absent, a different
   model may independently revisit the same surface or re-parse linked evidence
   when it has a concrete bounded question or alternate interpretation. A
   missing tag alone is not a reason to duplicate an identical attempt or start
   broad re-testing; preserve normal scope, rate, lifecycle, and dedupe rules.
6. Do the work.
7. Write back important positive and negative observations. Give each distinct
   fact its own `--title`; only titled writes supersede. To correct one, re-write
   the same title, tags and location; the old entry is archived and linked.
8. Use `--scope app` for app-wide and `--scope surface` for surface-wide facts.
9. Add vuln-class/status tags so specialist agents can filter. For a
   stack-grounded pre-probe class decision, add `class-derivation` and, only for
   a defensible low/not-applicable conclusion, `declined` plus the relevant
   class/stack tags.
10. Link relevant Attempts artifacts when the observation came from a deliberate
    probe or mutation family. Find them, across runs, with
    `bbh scripts/read_attempts.py --program <program> --lane <lane> --host <host> --class <class>`;
    `--run-id <run> --json` gives one run's full records.
11. If the observation changes hunt direction, add the narrative/handoff to
    `/bounty-notes` too.

### Pull-based surface orientation

For a named user-influenceable capability, write a URL-backed observation first,
then `behavior write` with a factual one-line `--summary` and repeatable
`--anchor` names for the feature, component, or input field an agent may encounter.
In the body describe **observed** input → transform → consumer/sink edges and
mark unknown links unknown. Link the observation path(s); do not turn a source
name alone into a proven sink or copy private hypotheses into this public map.
For a tested direction, the linked MapStore observation describes representative
families, exact kill stage, tested conditions, untested boundary, next
discriminator and redacted Attempt pointer. Keep raw payloads in Attempts. When
a control stopped the direction, its families and next checks go on the control
card (*Control Records*) and the observation links it.

```bash
bbh agents/map_store.py behavior query --program <program> --location CourierInbox --limit 10
bbh agents/map_store.py behavior query --program <program> --url 'https://app.example/inbox' --kind renderer --limit 10
bbh agents/map_store.py behavior show --program <program> --id courier-inbox-actions
bbh agents/map_store.py query --program <program> --url 'https://app.example/inbox' --intent dedupe --limit 10
```

`behavior query` returns short indexed summaries and evidence pointers; `show`
opens exactly one selected behavior plus linked observation statuses. Drill into
the exact observation or Attempts only if needed. Queries are optional on an
unselected area and are not a campaign-wide ingest gate. Before declaring a
*selected* direction novel or exhausted, inspect its targeted tested state.
If a component anchor occurs on multiple hosts, location-only lookup refuses
to mix them; add the exact `--url` for the current host/route. Existing behavior
updates that omit `--anchor` and `--summary` retain those fields; supply new
values explicitly when the mapping changes.
Lifecycle status is not a coverage verdict. A cut list says `showing N of M`;
narrow the location/kind/URL or deliberately raise the limit.

## Class-Derivation Decisions

Use this record only with `class-derivation-policy` after first mapping. It
represents a class considered from an evidenced technology fingerprint or an
explicit program rule **before** a specific live probe; it is distinct from a
correctly enforced control (`defended`), an attempt-specific miss (`failed`),
and an impact waiver after a capability was proven.

For `basis_type: stack`, write a considered-and-declined entry only when the
stack gives a falsifiable reason for a low or not-applicable prior. Do not create
taxonomy stubs or write "no passive signal" as a conclusion. A missing or
guessed stack fact is an incomplete derivation, not a decline.

For `basis_type: program-rule`, record only a class or scope boundary the
published ROE/scope actually names. It is not an application-security claim.
State what the exclusion does **not** cover so a blocked class does not suppress
adjacent in-scope work; use `none adjacent` when appropriate.

Use `--scope app` for a program-wide stack fact or `--scope surface` when the
fingerprint is genuinely scoped to one host/domain/feature. This is specifically
the **declined-record** shape, so its `prior` enum deliberately permits only
`low | not-applicable`; for `elevated | baseline`, follow the top-level
`class-derivation-policy` and record the class-derivation tag plus the resulting
hypothesis/attempt pointer instead. Use the tags
`class-derivation,declined,<vuln-class>,<stack-tag>` for a stack decline, or
`class-derivation,declined,program-rule,<vuln-class>` for a program-rule decline,
and include the applicable fields below:

```text
Class Derivation:
- class: <vulnerability class>
- basis_type: stack | program-rule
- stack_basis: <specific evidenced fingerprint fact; required for stack>
- program_basis: <quoted/cited ROE or scope rule; required for program-rule>
- basis_source: observed | source-derived (must be source-derived for program-rule)
- prior: low | not-applicable
- reason: <one causal sentence>
- excluded_scope: <what the program rule does NOT cover; required for program-rule>
- would_reopen_if: <specific discovery/change plus cheap named check; stack only>
```

For `program-rule`, `basis_source: source-derived` is mandatory because the
record rests on the cited published ROE/scope. `would_reopen_if: program updates
its published ROE/scope` is sufficient: the changed policy is the reopening
event, so do not manufacture an empirical check. `excluded_scope` is mandatory
instead. Keep it specific—for example, an exclusion of rate-limit testing does
not by itself exclude race/concurrency, double-submit, or TOCTOU work when those
remain authorized.

For an elevated or baseline prior, do not write a `declined` entry. Record the
class-derivation tag with the resulting hypothesis/attempt pointer, or keep the
hypothesis in `/bounty-notes` until it has a durable app fact to promote.

A class-derivation record is revisitable context. Keep the normal lifecycle
status (`active` unless current evidence supports another existing status); do
not invent a `declined` lifecycle status. Future agents should reopen it when
`would_reopen_if` becomes true rather than treating it as a permanent closure.

## Linked Program Documentation

Keep MapStore entries concise and queryable. When an observation needs a longer
program-specific explanation—an SDK/provider integration, object or authorization
model, callback flow, architecture, or reconstructed program documentation—use
`/docs`.

1. Create or update the formatted `docs/<topic>.md` entry with
   `bbh agents/program_docs.py write`.
2. Write the compact target fact to MapStore and include the script's printed
   `docs/<topic>.md` pointer in the MapStore body.
3. Add the MapStore observation path to the documentation entry when known.

Do not create docs for a single response, raw tool output, copied vendor content,
or unlabelled speculation. A future agent retrieves the matching document only
when a concrete technology, integration, URL, or surface calls for it; it does
not ingest the docs directory at startup.

For candidate-only/offline workflows, workers propose the documentation details
in their candidate packet. The promotion stage writes the final MapStore and
documentation links.

## Impact Waivers And Dead Ends

Use MapStore to steer future agents away from scoped but non-reportable rabbit
holes. An impact waiver is not an out-of-scope marker; it is a record that the
surface was considered, the program-payable impact is missing, and the agent
should pivot unless a specific wake condition appears.

Write a waiver when the stable lesson is about reportability or hunting
direction, for example:

- a vulnerability pattern is isolated to a context with no account, data,
  action, victim-binding, or trusted-boundary impact
- behavior looks like a vulnerability class but is the intended purpose of the
  feature and does not cross a protected boundary
- a domain, feature family, or input path has already been tested for a pattern
  the program does not pay for or explicitly deprioritizes

Use broad scope when broad guidance is intended:

- `--scope surface` for one domain, feature family, or vuln class
- `--scope app` for program-wide triage rules or recurring false positives
- `status archived` for clear dead ends hidden from default lead queries
- `status needs_recheck` when account state, environment, or program policy is
  still ambiguous

Recommended tags: `impact-waiver`, `dead-end`, `low-impact`,
`no-bounty-impact`, `intended-behavior`, plus the relevant class or surface tag.

Put this block near the top of the body:

```text
Impact Waiver:
- intended_behavior: <what the feature/domain is meant to do>
- attacker_capability: <what control was proven>
- impact_blocker: <why this does not bind to account/data/action/security impact>
- program_fit: <HackerOne/Bugcrowd/program rule or VRT/CVSS reasoning>
- status: dead_end|hold_for_chain|needs_recheck
- wake_when: <specific primitive or app change that should reopen the trail>
```

Keep the block concise. Move detailed attempts, screenshots, and raw responses
to artifacts or the canonical Attempts stream, then link them from the waiver.

See `references/map-store-reference.md` and `references/routing-examples.md`
for impact-waiver examples.

An impact waiver says a surface is not worth pursuing for its own impact. It
does not mean the surface disclosed nothing: if it left an observed residual,
also write a `gadget` + `residual` entry per **Gadget Entries**. This preserves
chain material while the waiver still steers agents away from the rabbit hole.
If intended feature behavior may become useful later, record it as
`intended-behavior` plus `hold_for_chain` or `impact-waiver`, not as a
vulnerability.

## Query Intent Modes

Use intent modes to keep MapStore as lazy retrieval instead of prompt baggage.

- `app-facts`: "What is true about this app/URL/surface?" Use for technology
  stack, JavaScript/app behavior, auth/session model, defenses, framework
  quirks, consumers, and trust boundaries.
- `dedupe`: "Have we tested this, and what did we test it for?" Returns the tested-state, tested-for
  labels, status counts and pointers, closed (archived) entries included. `no test recorded` means all
  we have is an open lead or a recon fact, so it still needs testing.
- `coverage`: "What is thin or already covered for this chosen surface?" Use
  after the agent selected a current surface or route cluster.
- `gadget`: "What confirmed gadgets and observed residuals could compose?" Use
  for an active candidate or at a composition checkpoint; do not use it as a
  broad historical-lead feed.
- `old-leads`: "Show historical leads." Use only for retest/repass/cleanup,
  duplicate triage, report work, or explicit user approval.

CLI example for the two common questions:

```bash
bbh agents/map_store.py query --program <program> --family web_bounty --lane web \
  --url "https://app.example/path" --surface xss --intent dedupe
```

Expected shape:

```text
Intent: dedupe
Tested: partial
Tested for: csrf, xss-reflected
Observations: 2
Pointers:
- failed | xss-reflected | reflected search negative | xss/app.example_s_search/...
```

## Goal-Run Tunnel Guard

For a new-finding hunt **when historical leads start choosing targets instead
of current app observations**, load
`hunter-loop/references/freshness-and-memory.md` to re-ground the next target choice. Do not
load it for ordinary targeted `app-facts`, `dedupe`, or `coverage` queries, or for
retest, repass, cleanup, duplicate triage, evidence capture, or status review.

## Opportunistic Lifecycle Hygiene

Do not run a background cleanup pass over MapStore before hunting. Update entry
status only when current testing gives you evidence.

Lifecycle statuses:

`confirmed` is a proof **tag**, not a lifecycle status: use `--tags confirmed`
with a supported `--status` such as `active`, not `--status confirmed`.

- `active`: default; still useful as a current observation or gadget.
- `candidate`: promising, not yet proven reusable. A source/static vulnerability signal is recorded as a
  `/leads` card or Hypothesis Ledger item, not promoted as a MapStore gadget or fact.
- `defended`: a control was exercised and correctly enforced. This is a durable
  fact about the application, not an attempt failure. Record the enforcing
  component, what was tried (for a control, on its card, which the observation
  links), and any material residual it disclosed. Use this rather than `failed`
  when the target behaved correctly. If a load-bearing
  component, version, default, or derivation remains only self-sourced, use
  `needs_recheck` and record the source check required instead.
- `failed`: the attempt did not work for attempt-specific reasons, such as a
  wrong technique, bad fixture, stale session, or unmet precondition. Include
  what was tried and why. Do not use it for correctly enforced controls.
- `needs_recheck`: useful enough to revisit, but current evidence is
  incomplete, ambiguous, or environment-dependent.
- `stale`: app behavior appears to have changed since the note was written.
- `archived`: do not present as an active lead unless the agent explicitly
  reviews archived material.

When a gadget/note fails, do not immediately bury it after one weak attempt.
Write the attempt context or mark `failed`/`needs_recheck`. Use `stale` or
`archived` when repeated testing or clear app behavior proves it should stop
appearing as an active lead.

Every lifecycle downgrade must include an evidence-backed reason. Good reasons
say what was tested, where, and why the observation no longer applies. Avoid
generic reasons such as "old" or "did not work".

## Gadget Entries

Call these **gadgets** with Ryushe and in summaries; he prefers that word to
"primitive". Older ledger `DORMANT_ACTIVE` entries are gadgets too. `gadget`
entries have two evidence tiers. Both use the capability block below.

- **Confirmed gadget:** a reproducible conditional primitive, even without
  victim delivery or another prerequisite. Use `chain_status: ready` or `deferred`.
- **Residual:** a material observed capability, oracle, trust anchor,
  reachability fact, format fact, or enforcement point disclosed while a control
  correctly rejects a request. Tag it `gadget,residual` and use
  `chain_status: watch`. A residual needs no active candidate, known chain, or
  confirmed exploit.

A residual must be demonstrated, material application behavior—not a theory. It
must be worth another agent's attention on its own. Do not tag hypotheses,
untested guesses, generic leads, unconfirmed sink shape, or a plain negative
with no extracted residual as `gadget` or `residual`.

Every `gadget` body must include this capability block:

```text
Capability:
- grants: <access/effect this primitive gives>
- requires: <preconditions, auth/resource state, user interaction, plan gate>
- crosses: <short source->destination boundary label>
- crosses_detail: <optional target-specific nuance>
- chain_status: ready|deferred|watch
- chain_watch: <what future primitive or condition should wake this gadget>
```

A confirmed gadget also carries its promotion record from `impact-escalation`,
so the operator can see what would make it submittable:

```text
- tried: <escalation links proven or tested-negative, with Attempt pointers>
- untried: <each remaining link, with its next discriminator or why it waits>
- blocked: <each link a boundary stops, naming the boundary>
```

Tag a confirmed gadget `close-to-bug` when that record leaves exactly one link
to a submittable finding, its live test needs only access we can get ourselves
(owned accounts, public signup) or a gadget already in MapStore, and that test
has not run yet (`impact-escalation` runs it when it can). Goal plans and Bunny
packets list unlocked chains first, then these gadgets; the board filters on
them. MapStore refuses
the tag on an entry without `gadget`. It is a marker: set or clear it in place,
with the remaining link as the reason, and remove it when that test comes back
negative or the finding is recorded. A titled re-write keeps it only if
`--tags` includes it again, so updating the promotion record clears it. A `write`
that carries `close-to-bug` in `--tags` has no reason field, so it must state the
remaining link in the body as an `- untried:` line; MapStore refuses the write
without one, because the board would otherwise list the gadget with nothing to run.

```bash
bbh agents/map_store.py tag --program <program> --family web_bounty --lane web --path <path> --add close-to-bug --reason "<remaining link and its test>"
```

For a `residual`, also include:

```text
- residual_class: reachability|format|enforcement-point|trust-anchor|oracle|capability
- disclosed_by: <defended control and what it enforced>
- composes_with: <known residual/gadget, or "none known">
```

`composes_with: none known` is normal. It records that the residual was checked
against the current ledger rather than silently skipped. A residual that cannot
name the control that disclosed it is a theory; do not write it.

Use stable `crosses` labels where possible, for example
`attacker-content->victim-browser`, `client->server`,
`anonymous->authenticated`, `same-account->cross-account`,
`sandboxed-iframe->root-origin`, or `user-input->server-fetch`. Keep messy
target-specific explanation in `crosses_detail`.

Use `chain_status` and `chain_watch` as soft synthesis state, not as gadget
retirement: a gadget that did not chain last time can matter when a new
primitive appears. `ready` stays in normal synthesis; `deferred` was reviewed
against known gadgets and waits for its `chain_watch` condition; `watch` is
especially relevant if the named future primitive or app condition appears.

Write every gadget with `--needs` and `--gives`; MapStore refuses a gadget
without them. They index the Capability block in a fixed word list, so the board
and `query --needs xss --gives payout` (known impact from XSS) or `--gives xss` (what gets us XSS)
find it: `+` joins what is all needed, `|` separates alternatives, and `@host`
names where a capability must exist. `xss + one-click` needs both; if a click
alone is enough, write just `one-click`. Title the gadget by what is
broken, in plain words, at most 70 characters, no FID prefix or path; the board
shows needs → gives beside it. Words, hosts, examples: `references/map-store-reference.md`.

**Unlocked chains are worked out for you, from what we really have:** gadgets that
stand alone (one `needs` group is only preconditions), live findings on a known
host, controls bypassed through to their payoff, and anything those feed. A
converter nothing feeds doesn't count: "HTML injection → XSS" isn't XSS until we
have the HTML injection. So `needs` says what's still missing; leaving it out
claims we have it. **The last line of every gadget `write` or `chain` update says
what you just opened:** how many doors, how many NEW, and the best one; prove it
next. The full list is above it, on stderr. `--class` keeps a chain that touches the
class at either end. If one hostless card is behind several, set its real host.

**Say how a chain ended,** or the next run tests it again: `chain-result` takes
`proven` end to end, or `dead` with `--wake`, what would make it worth another
try. A dead pair leaves every list until either card's needs or gives change.
`--supplier any`: nothing we have today feeds this; whatever we get later reopens it.

**Default supplier query.** When you name a missing capability, ask MapStore
before searching the app or parking: `query --gives <capability> --intent gadget
--class <class>` (`@host` checks the host; `--needs` finds what it would unlock).
`supply` splits what we `have` now from `converters` that'd give it once fed. One
we have on the right host means the chain is already unlocked — work it. Report
`suppliers: ...` or `suppliers: none` in the missing-link handoff; delegate a
bounded missing-gadget search when it's none.

```bash
bbh agents/map_store.py unlocked --program <program> --family web_bounty --lane web --class xss
bbh agents/map_store.py query --program <program> --family web_bounty --lane web --gives xss@www.example.com --class xss --intent gadget --json
bbh agents/map_store.py chain-result --program <program> --family web_bounty --lane web --supplier <path> --waiter <path> --result dead --reason "<what the test showed>" --wake "<what would reopen it>"
bbh agents/map_store.py write --program <program> --family web_bounty --lane web --url <url> --surface auth --title "Email change skips OTP" --tags gadget,auth --needs "xss@www.example.com | victim-session@www.example.com" --gives ato --body-file <body.md>
bbh agents/map_store.py chain --program <program> --family web_bounty --lane web --path <path> --needs "<needs>" --gives "<gives>" --reason "<why>"
```

`chain` corrects needs, gives or a `--headline` (a plain name for an old,
unclear title) in place; the path, timestamp and marker tags stay. For gadget
matching and promotion, load `references/map-store-reference.md`; query:

```bash
bbh agents/map_store.py query --program <program> --family web_bounty --lane web --tags gadget --intent gadget --limit 20
```

## Control-Gap and Enforcement Facts

MapStore contains demonstrated application behavior, enforcement outcomes, and
material residuals. It does not contain the private conclusion that a control is
missing or a full exploit rationale; preserve that candidate chain in Hypothesis
Ledger until a bounded question and evidence justify a Lead.

Useful factual records include a UI-versus-server boundary with an observed
allow/deny result, a revocation denial plus separately observed non-sensitive
metadata residual, an enforced workflow prerequisite with its tested variation,
an async job’s actor/object/state transition, or a defended authorization result
that exposes a stable reachability/format/oracle residual. State the observed
actor, object, action/state, and server-side outcome; link the sanitized Attempts
artifact. Use `defended` only when the control was exercised and enforced, and
use `failed` for attempt-specific problems rather than correct enforcement.

## Control Records

A **control** is a defense that decides which input gets through: an edge or
WAF rule, route matcher, validator or allowlist, sanitizer, encoder or length
cap, CSP or other browser/framework rule, model guard, third-party escaper, or
an authorization check tested between owned accounts (`idor-live-policy`). A 403
on a non-owned user's object is never a control target. Each control gets one card, an
Application Behavior of kind `control` kept by `agents/controls.py`; other
records point at it instead of restating it. This is an explicit record requirement, because a
control described only in prose or a bare `defended` note drops out of every
queue: when it stops you, log it in one call (rule: `general-security-testing-policy` *Control capture*; the Attempt's `control` field or `controls.py add` match before filing), give each canary
Attempt its `control_id` and `verdict`, classify it on its card, add input -> outcome and bypass-family rows
rather than rewriting, and link any `defended` observation of it (`write --behavior <control-id>`). Commands,
triage, the store split and campaign use: `references/control-records.md`. Record the exact raw observed control value on the card with `--raw-control-file` or `--raw-control` (see that reference); inspect it with `controls.py show --json`, and append CSP header values to `recon/headers/header_observations.jsonl` for `/surface-index` `csp` queries.

Every turn that learns a control, parser boundary, gadget, or reusable app fact
syncs the card and MapStore before yielding: add input -> outcome (`observe`)
and family (`family`) rows, update fields (`record`), write the linked
observation (`bbh agents/map_store.py write`), and leave
`bbh agents/controls.py reconcile --program <program> --run-id <run>` clean
(`references/control-records.md`; `general-security-testing-policy` *Control
capture* → references/testing-posture.md, *End-of-turn store sync*). Reconcile
at campaign close is not enough.

## Promotion Requirement

Raw Markdown, JSON, screenshots, callback logs, proxy exports, and tool output
may live in the artifact lane, but they are not a substitute for MapStore. Use
`~/workdir/` for disposable WIP and lane `working/scratch/<run-id>/` for
durable-but-unpublished artifacts or quick notes that are worth keeping but are
not themselves app observations. Every turn that learns a control, parser
boundary, gadget, or reusable app fact promotes it here in the same turn, not
at run end; before an agent finishes a bug bounty run, every reusable
observation must be promoted here:

- URL-specific behavior, tested payloads, response codes, parser results, auth
  gates, negative outcomes, and deductions -> `--scope url`.
- Domain or subdomain behavior such as shared headers, WAF/CDN behavior,
  upload-host behavior, or cross-route auth patterns -> `--scope surface` or
  `--scope app` with the relevant host/domain in the body.
- Program-wide behavior such as plan/role limits, common CSRF/session patterns,
  global rate limits, recurring false positives, or reusable target assumptions
  -> `--scope app`.

Write what was tried and what was learned, not just that "testing happened".
Useful negative observations prevent repeated work, so record them with tags
such as `investigated`, `negative`, `false-positive`, `acl-gated`,
`parser-tested`, `ssrf-negative`, or the relevant vuln-class prefix.

For manual-hunter attempts, do not paste every payload into MapStore. Store:

- durable app behavior
- defense or parser boundary
- pressure state: `cold`, `warm`, `hot`, or `exhausted`
- representative payload families tried
- concise block reason or bypass clue
- attempts artifact path for exact payloads/responses
- next discriminating probe, if any

Example body:

```text
Search param `q` reflects into an HTML attribute in the React preview. Double
quotes are entity-encoded, single quotes and spaces survive, angle brackets are
encoded, and DOMPurify strips event handlers after client reparse. Pressure
state: warm. Attempts: `<lane>/attempts/_runs/<run-id>/attempts.jsonl`.
Next probe:
check markdown/link URL sink from the same value before more attribute payloads.
```

If verbose evidence remains elsewhere, include a sanitized artifact pointer in
the MapStore body. If a reusable program-specific helper script was created,
promote it from `~/workdir/` into the lane `scripts/` directory and include that
script path in the MapStore body when it helps future agents retest or
reproduce. Do not put raw secrets, cookies, CSRF tokens, bearer tokens, API
keys, or full proxy dumps into MapStore.

Exit gate: if a future specialist would need the fact to avoid retesting the
same URL/domain/surface, the run is not complete until that fact is in MapStore.

## Replayable Request Contracts

When an observation records a request that future agents should retest with a
new auth context, role, SDK token, company account, plan, or parser hypothesis,
do not rely on free-form tags alone. Create or update a request contract under
the mounted bounty root and point MapStore to that artifact.

Use `docs/mapstore-request-contracts.md` for the canonical schema. Key rules:

- When a model produced or materially updated the observation, pass its exact
  `--model-id` with `--agent`. The optional `ai_reviewed_by` index/header tag
  records each supplied agent/model pair without backfilling unknown history.

- Store replay shape and source request provenance, not raw cookies, CSRF
  tokens, bearer values, SDK tokens, or API keys.
- Put local request artifacts under `recon/requests/<host>/`.
- Include structured `gate`, `retest_matrix`, `retest_notes`, and
  `next_retest_when` fields.
- Retest matrix keys may be target-specific, but must be lowercase snake_case
  and use `true`, `false`, or `null` values.
- Generate search tags from controlled fields such as `gate.type`,
  `gate.reason`, status, and retest matrix state instead of inventing
  near-duplicate free-form tags.
- Use `agents/map_request_tags.py explain` to normalize custom retest fields and
  generate canonical tags before writing request-contract metadata.

## Commands

Use the selected lane's `bbh`; it supplies the BBH checkout and its local
virtual environment, including the installed Bounty Core dependency.

```bash
bbh agents/map_store.py init --program <program> --family web_bounty --lane web
bbh agents/map_store.py query --program <program> --family web_bounty --lane web --host app.example --surface xss  # whole host; --url is one exact URL
bbh agents/map_store.py query --program <program> --family web_bounty --lane web --agent-id <current-agent> --run-id <current-run> --limit 20
bbh agents/map_store.py query --program <program> --family web_bounty --lane web --tags gadget,confirmed
bbh agents/map_store.py query --program <program> --family web_bounty --lane web --tags gadget --status active,candidate
bbh agents/map_store.py query --program <program> --family web_bounty --lane web --tags gadget --include-archived
bbh agents/map_store.py write --program <program> --family web_bounty --lane web --url "https://app.example/path" --surface xss --scope url --tags "xss-sandbox,investigated" --agent "<agent>" --body-file /tmp/mapstore-body.md
bbh agents/map_store.py update-status --program <program> --family web_bounty --lane web --path "xss/app.example_s_path/example/index.md" --status archived --reason "Retested against current preview flow twice; title no longer reaches the victim preview context." --agent "<agent>"
bbh agents/map_store.py rebuild-crossref --program <program> --family web_bounty --lane web
```

Prefer `--body-file` or `--body-stdin` for Markdown observations; with inline
`--body`, the shell can interpret backticks and other metacharacters.

Open `references/routing-examples.md` for MapStore vs Bounty Notes examples.
Open `references/map-store-reference.md` for scope levels, surfaces, tags,
storage layout, family/lane selection, and cross-family pointers.
Open `docs/mapstore-request-contracts.md` for replayable request contracts,
source request IDs, retest matrices, and normalized tag generation.
