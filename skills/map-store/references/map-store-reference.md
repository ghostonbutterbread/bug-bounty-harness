# MapStore Reference

## Application Behaviors

Application Behaviors are the named capability layer inside MapStore. They record
what the target **has**—for example an XML parser, attachment pipeline, document
renderer, URL fetcher, or template renderer—and the concrete locations where it
was observed. They are not vulnerability claims, lead lifecycle records, or a
replacement for URL observations.

Create or update a behavior as soon as a mapper sees an evidence-backed,
user-influenceable capability. Keep the body factual: observed transforms,
consumers, controls, and unknowns belong there; exploit rationale stays in the
private Hypothesis Ledger and a bounded unresolved security question goes to
Leads only when appropriate.

```bash
bbh agents/map_store.py write \
  --program canva --url "https://app.example/api/attachments" --surface api \
  --title "request observation" --body-file /tmp/request-observation.md

# The observation write prints an absolute path. Use its path relative to the
# resolved MapStore maps root as evidence for the behavior. The path below is
# valid only if the preceding write printed that path; otherwise use the
# actual printed path, not a slug guessed from the title or URL.
bbh agents/map_store.py behavior write \
  --program canva --family web_bounty --lane web \
  --name "Attachment processing" \
  --kind upload --kind file-transform \
  --observation "api/app.example_s_api_s_attachments/request-observation/index.md" \
  --body-file /tmp/attachment-behavior.md \
  --tags "attachment,user-controlled"

bbh agents/map_store.py behavior query \
  --program canva --family web_bounty --lane web --kind upload
```

Link ordinary URL observations to their behavior with `--behavior`; the name is
normalized to the behavior ID and must already exist. This does not add the
new path to the Behavior's `observation_paths`: update the Behavior with the
complete existing-plus-new supporting-path list to retain all locations. A
`behavior write` replaces that list rather than appending to it:

```bash
bbh agents/map_store.py write \
  --program canva --url "https://app.example/api/attachments" --surface api \
  --behavior "Attachment processing" --body-file /tmp/request-observation.md
```

Behavior records are stored separately under `recon/maps/_behaviors/` with their
own index, so a behavior cannot accidentally be presented as an active security
lead or projected into URL-review coverage. The canonical MapStore still owns
both record types.

## Scope Levels

| Scope | Use | Visible to |
|---|---|---|
| `url` | URL-specific behavior | Agents querying that URL |
| `surface` | Behavior applying to one surface type | Agents querying that surface |
| `app` | App-wide behavior | Every agent and URL |

## Common Surfaces

`js`, `api`, `auth`, `forms`, `xss`, `ssrf`, `idor`, `sqli`, `recon`,
`electron`, `bac`, `fuzz`

## Tag Conventions

- Descriptive: `csrf`, `no-csp`, `sourcemap`, `rate-limit`, `jwt`
- Vuln-class: `xss-reflected`, `xss-stored`, `ssrf-webhook`, `idor-user-id`
- Cross-surface: `xss-relevant`, `ssrf-relevant`
- Status: `investigated`, `low-impact`, `confirmed`, `false-positive`,
  `ownership-enforced`
- Impact waivers: `impact-waiver`, `dead-end`, `no-bounty-impact`,
  `intended-behavior`, `sandboxed`
- Chain synthesis: `gadget`, `residual`

Use lowercase hyphenated tags. `query --surface xss` also finds entries filed
elsewhere that are tagged `xss` or anything starting with `xss-`. Pass several
tags as `--tags a,b` or by repeating the option.

## Lifecycle Status

Lifecycle status is separate from tags. Use tags for classification and
filtering; use status for whether an observation should appear as an active
lead.

Statuses:

- `active`: default current observation.
- `candidate`: promising but not proven reusable.
- `defended`: a control was exercised and correctly enforced; record the
  enforcing component, tested context, and any observed residual.
- Use `needs_recheck`, not `defended`, when the conclusion depends on an
  unverified assumed library, version, default, or derivation; record the
  missing source or target check.
- `failed`: the attempt did not work for an attempt-specific reason, not because
  a target control correctly enforced its boundary.
- `needs_recheck`: ambiguous or environment-dependent; revisit when useful.
- `stale`: app behavior likely changed.
- `archived`: keep searchable, but hide from default query results.

Archived entries remain in MapStore. Query them explicitly with
`--include-archived` or `--status archived`.

**Corrections supersede.** Only titled writes supersede. A `write` with the
same `--title`, scope, surface, URL, and exact tag set is the same fact; case,
whitespace, tag order, run ID, agent, the `impact-high|medium|low` rating and
marker tags such as `close-to-bug` do not distinguish it (punctuation does). The new entry becomes the one current entry and lists `supersedes`.
Each prior current entry is archived with `superseded_by` and a lifecycle note;
its file stays on disk as history. A Behavior or control card that cites the old
path keeps it and names the current one: read that. Untitled writes always add a separate entry,
so give each distinct fact its own title; at surface/app scope include the
host or domain in the title (or pass `--url`), since body text is not part of
the identity. If a correction changes the title or tags, archive the old entry
with `update-status`, naming the new path in the reason. Marker tags
(`close-to-bug`) change in place with `map_store.py tag --path <path>
--add|--remove close-to-bug --reason "<why>"`; any other tag defines the fact.
MapStore refuses `close-to-bug` on an entry without `gadget`, since the board
and goal plans only list `gadget,close-to-bug`. Gadget-intent query lines end the
title with `[close-to-bug]`. A goal plan's `close_gadgets` shows each tagged
gadget's remaining link (the tag reason, else its `untried:` line) and
`days_tagged`, and reports tagged non-gadgets as `not_gadget` drift. A `write`
carrying the marker must supply that `untried:` line, since it has no reason to
read. The plan also reports `promoted`: entries whose tag outlived the finding
they became, recognised by a `finding-linked`/`finding-<id>` tag or a title
leading with the finding ID. Remove the marker from those rather than reworking
submitted work; the board does not count them as remaining work.

Use `archived` plus `impact-waiver`/`dead-end` tags when a surface is still
searchable but should not be selected as an active hunt target without a named
wake condition. Use `needs_recheck` when the impact depends on unknown account
state, environment, program-policy ambiguity, or behavior that may change.

Update status when an agent has evidence from the current surface:

```bash
bbh agents/map_store.py update-status \
  --program canva \
  --family web_bounty \
  --lane web \
  --path "xss/app.canva.com_s_report/stored-preview-gadget/index.md" \
  --status stale \
  --reason "Retested current report preview twice; title is escaped before render." \
  --agent xss-worker
```

### Gadget Capability Convention

Use `gadget` for either a reproducible primitive with a demonstrated conditional
effect that might compose into an attack, or an observed residual that can be
considered in future chain synthesis. A primitive need not have a victim-delivery
path to be a gadget, but its unproven prerequisite must be explicit. Tag the
second class as `gadget,residual`. Do not use either tag for hypotheses,
untested guesses, generic leads, unconfirmed sink shape, or a plain negative
with no material observation.

When writing a `gadget` entry, include a compact capability block near the top
of the body:

```text
Capability:
- grants: same-origin JS execution in victim session
- requires: attacker can create a published report; victim visits report page
- crosses: attacker-content->victim-browser
- crosses_detail: stored attacker-controlled title renders in a victim-owned
  report preview context
- chain_status: watch
- chain_watch: revisit if another gadget grants notification delivery,
  cross-account share injection, report auto-open, or trusted embed navigation
```

Fields:

- `grants`: what access, effect, or primitive this finding gives.
- `requires`: preconditions such as auth level, account tier, object ownership,
  user interaction, processing delay, or plan gate.
- `crosses`: a short, stable boundary label using `source->destination` form
  when possible, such as `attacker-content->victim-browser`,
  `anonymous->authenticated`, `client->server`, `same-account->cross-account`,
  `sandboxed-iframe->root-origin`, or `user-input->server-fetch`.
- `crosses_detail`: optional free text for target-specific nuance.
- `chain_status`: soft synthesis state. Use `ready`, `deferred`, or `watch`.
  This is not a permanent exhausted/retired flag.
- `chain_watch`: the future primitive, app condition, or capability crossing
  that should make agents reconsider this gadget.

Keep `grants` limited to the demonstrated effect and put an unproven delivery,
writer, victim, role, or consumer in `requires`; a local header rewrite proves
only header-conditional execution, not victim-deliverable XSS. Put the exact
missing supplier in `chain_watch`. A *one-away* card has one named independent
capability missing from an otherwise plausible chain; it is a priority judgment,
not a new field, finding status, or claim of likely impact. Record tested
supplier candidates and negative evidence with a next discriminator or concrete
fixture/scope blocker so later agents can resume rather than redo the hunt.

For a residual, add:

```text
- residual_class: reachability|format|enforcement-point|trust-anchor|oracle|capability
- disclosed_by: <defended control and what it enforced>
- composes_with: <known residual/gadget, or "none known">
```

Residuals are material observed facts surfaced by a rejection, not findings.
They must name the control that disclosed them. Keep their status `defended`
when the associated control behaved correctly; they remain visible to normal
queries and composition checkpoints.

The short `crosses` value should be stable enough for cheap filtering. Put
messy target-specific details in `crosses_detail` instead of inventing many
near-duplicate boundary labels.

Use `chain_status` and `chain_watch` to keep old gadgets findable without
dumping every historical primitive into every synthesis context. A gadget can
be `deferred` after one synthesis pass and still become high-priority when a new
matching primitive appears.

Suggested values:

- `ready`: include in normal synthesis passes.
- `deferred`: already reviewed against current known gadgets; wake when
  `chain_watch` conditions appear.
- `watch`: especially relevant if the named future primitive appears.

### Needs and gives

Every gadget carries `needs` (what must already be true) and `gives` (what it
hands over), set with `write --needs/--gives` or corrected in place with
`chain`. They index the prose in `grants` and `requires`; they do not replace
it. Words (`agents/gadget_chain.py` owns the list):

- Capabilities, in needs or gives: `xss` (attacker script runs in an origin),
  `html-injection` (markup renders, no script yet), `csp-bypass` (injected script
  would not be stopped by CSP: missing, report-only or bypassable), `redirect`, `csrf`,
  `victim-session` (act inside the victim's logged-in session), `token-theft`
  (session token, bearer, OAuth code or reset link), `ato`, `2fa-control`,
  `cross-account-read`, `cross-account-write`, `privilege`, `ssrf`,
  `internal-read`, `rce`, `file-read`, `file-write`, `oracle` (infer hidden data
  or existence), `data-leak`, `paywall`, `cache-poison`, `known-id` (a target
  identifier the attacker must know, or that a leak hands over), `cookie-write`
  (cookie tossing), `bot-bypass` (CAPTCHA, rate limit or bot check), `payment`
  (move, divert or create money, credits or orders), `host-control` (attacker
  content on a host under the target's domain), `prototype-pollution`, `other`
  (explain in the Capability block).
- Preconditions, needs only and never with a host: `anonymous`, `own-account`,
  `role`, `one-click`, `victim-action` (more than one click), `device`.

`gives` joins terms with `+`. `needs` lists alternatives with `|`, each a group
of terms joined with `+` that are all needed. Add `@host` where the host decides
whether a chain is real: the origin script runs in, the session or cookie scope,
where an oracle or fetch lives. `*.example.com` covers the domain and its
subdomains. Script on a sandbox or user-content host is `xss@<that host>`, not
XSS on the app. Keep `gives` to the demonstrated effect and put the supplier the
gadget waits for in `needs`:

```text
recovery email rebinds without OTP   needs xss@www.example.com | victim-session@www.example.com   gives ato
upload hosts our JS on a CDN the     needs html-injection@web.example.com                          gives xss@web.example.com
  app's CSP trusts
search accepts raw query syntax      needs anonymous                                               gives oracle@www.example.com
```

`query --gives xss` finds what gets us XSS. `query --needs xss` finds what XSS
unlocks, including gadgets that need what XSS provides on its host (a victim
session, a forged request); a stolen token or ATO provides a session the same
way, and `host-control` provides script and cookie writes for the host it covers. These are candidate matches: compare `grants` with `requires` before
calling it a chain. A `--headline` on `chain` gives an old, unclear title a
plain name for the board (at most 70 characters); a new gadget just takes a
clear title.

### Unlocked chains and the default supplier query

A waiting gadget is **unlocked** when every capability in one of its `needs`
groups comes from something we really have:

- a live gadget (`active`, `candidate`, `needs_recheck`) that stands alone: one
  `needs` group holds only preconditions;
- a finding (`finding:<FID>`): ledger status active or confirmed, a class that
  names the capability (XSS, SSRF, CSRF, RCE, LFI, open redirect) and a known
  host. Other classes don't say what they hand over, so log a gadget for those.
  `unlocked` names live findings it can't count because the ledger has no host;
- a bypassed control (`control:<id>`) whose reach is proven to its payoff with no
  next hop left;
- a gadget any of those already feeds, so chains run several hops deep.

A converter nothing feeds supplies nothing, and two gadgets that only feed each
other unlock nothing. A chain that only gives back what it started with isn't
shown. `xss | device` stands alone the hard way and still shows as a door when
something gives the XSS. `xss | anonymous` contradicts itself (who needs an XSS if
an anonymous request is enough?) and nearly always meant `+`, so it counts only
once fed; `write` warns about it and `unlocked` names the cards to correct. Preconditions are assumed true and listed apart; `other` never triggers an
unlock. Word implications and host rules are the same as `query`:
`xss@pras.example.com` supplies `xss@*.example.com`; a missing host on either
side, anywhere in the chain, makes it **possible**, not **host-confirmed**. The
bypass board's sink rows also count an open control's `gives`.

**Which class sees a chain.** A chain touches every class of its supplier and
waiter — surface, class tags (`dom-xss` resolves to `xss`), and class-named
capability words such as `xss`, `csrf`, `ssrf`, `rce`, `ato`, or `payment`. The
class filter (`--class`, goal plan, board) keeps a chain when the hunted class is
one of them. So an XSS gadget unlocking a `needs xss@… gives ato` gadget appears
under both `xss` and `ato` (the escalation is shown), while XSS paired with LFI
has no edge and an unrelated LFI-to-LFI unlock stays out of an XSS view. If an
LFI gadget does supply a `needs file-read` XSS waiter, the waiter touches XSS and
the chain is shown.

**When it appears.** Every gadget `write` or `chain` update prints a summary to
stderr (stdout keeps the saved path): every door the gadget opens, straight or
through others, best payoff first, with `NEW` on the ones nothing else opened;
partial advances; and this gadget's needs with their suppliers, or the next
`--gives` query. When nothing feeds the gadget itself yet, it says so and lists
what it would open. The last line sums it up (doors, NEW, best one, saved path), so
it survives `2>&1 | tail -1`. `map_store.py unlocked --program <program> --class <class>
[--host <host>] [--json]` lists chains still to prove: host-confirmed first, then
best payoff, shortest chain, newest supplier. One line each comes first
(`at_a_glance` in the JSON), then the details. Three or more guesses that
share one missing host are folded into one entry (`folded` in the JSON): settle
that host instead of working them one by one. The same list opens the goal plan and
Bunny hunter packets, and is an **Unlocked chain** row on the bypass board.

**How a chain ended.** `chain-result --supplier <path> --waiter <path> --result
proven|dead|open --reason ... [--wake ...]` appends a verdict to
`recon/maps/chain_results.jsonl`; the newest one wins. `dead` needs `--wake`;
`open` takes a verdict back. The needs and gives that were tested are stored with
it and follow a card through a re-write, so the pair returns only when one of them
changes, with the old reason beside it. `--supplier any` closes a gadget against
everything we have today; anything we come to have later opens it again. A chain
with two suppliers is proven once each of them is recorded as proven.
`chain-results` lists what's closed and what reopens each: read it when an app
change might be one of those conditions, since nothing checks the wake text for
you.

**Default query when something is missing.** Before searching the surface or
reporting a blocker for a missing capability, run:

```bash
bbh agents/map_store.py query --program <program> --family web_bounty --lane web \
  --gives <capability> --class <class> --intent gadget --json
```

`--gives` and `--needs` accept `capability@host` and enforce host compatibility;
`--class` filters by the same class-touch rule. Chain-term queries return live
gadget statuses (`active`, `candidate`, `needs_recheck`) by default; pass
`--status` to widen (for example `--status failed`). A `--gives` answer carries
`supply`: `have` is what we have now, findings and bypassed controls included,
and `converters` are gadgets that would give it once fed. It answers for the term
alone, so `--class` doesn't narrow it, and it's left out when you pass `--status`.
Write the handoff line
from `have` (`suppliers: <titles/paths>` or `suppliers: none`). One on the right
host that completes a waiter's needs group means the chain is already unlocked —
work it. A supplier
for only one term of a multi-term group or on the wrong host is a lead, not an
unlock; only no live supplier calls for a bounded subagent to find the gadget.

### Composition and cross-run handoff

The gadget query returns pointers, not a semantic chain matcher; `--needs` and
`--gives` narrow it to candidates, and `unlocked` adds the capability graph and
host check but still not semantic proof. A bounded
`--limit` query reports `has_more: true` in JSON and warns in text when matches
remain; narrow by current location/surface/tags or raise the limit before
concluding no supplier exists. Open candidate cards and compare proven `grants`
with exact `requires` and `chain_watch` in the actor, origin, request type,
consumer, and timing that matter. Matching words alone do not establish a usable
supplier: a header writer for XHR does not satisfy one needed on a victim's
document navigation. Keep negative candidates, evidence pointers, the next
discriminator or concrete blocker, and a wake condition in the gadget card.
Recording the gadget is not completion while a safe distinct supplier question
remains.

For a confirmed gadget leaving one bounded unresolved security question,
create/update a sanitized `/leads` projection linked to the MapStore card. Put
the exact missing capability in the Lead's public unknown, not speculative
impact. `/leads <program> --push` can surface agent-resolvable one-away work;
when an owned fixture cannot be obtained through normal setup, mark it blocked
and use `--needs-you` only if the operator must act. MapStore owns the factual
component, Leads the public pressure card, and the private Hypothesis Ledger
the unfinished branches. When the complete unauthorized effect is independently
verified, ingest through `/ledger` and link back to the component gadgets;
retain the components for future chains. A separately proven standalone
vulnerability goes to Findings immediately despite an unproven stronger chain.

### Impact Waiver Convention

Use an impact waiver for in-scope behavior that future agents should not keep
retesting as a vulnerability because the reportable impact is absent.

Examples are illustrative. Extract the reasoning pattern; do not anchor future
target selection to the specific bug class, host type, or feature named in an
example.

Waivers should use this general shape:

```text
Impact Waiver:
- intended_behavior: <what the feature/domain/input path is meant to do>
- attacker_capability: <what control or access was proven>
- impact_blocker: <missing account/data/action/trust-boundary/program impact>
- program_fit: <program rule, provider guidance, VRT/CVSS reasoning, or note>
- status: hold_for_chain
- wake_when: <specific boundary or impact path that should reopen this trail>
```

Prefer these statuses:

- `archived` for a clear dead end that should stay out of default lead queries.
- `needs_recheck` for a low-impact surface with unresolved account, role,
  environment, or program-policy dependency.
- `candidate` only when there is positive evidence that the surface can cross a
  meaningful boundary.

## Storage Layout

```text
recon/maps/
├── map.jsonl
├── _app/index.md
├── {surface}/
│   ├── _surface/index.md
│   └── {url_dirname}/index.md
└── _crossref/{url_dirname}/index.md
```

Agents query `map.jsonl`; do not parse the directory tree directly.

Query confirmed gadgets across every surface:

```bash
bbh agents/map_store.py query \
  --program canva \
  --family web_bounty \
  --lane web \
  --tags gadget,confirmed
```

List complete gadget chains for a class before opening a fresh surface:

```bash
bbh agents/map_store.py unlocked --program canva --family web_bounty --lane web --class xss
```

Default queries hide `archived` entries. Use `--status active,candidate` for
active gadget synthesis and `--include-archived` when intentionally reviewing
old material.

## Family/Lane

- Web: `--family web_bounty --lane web`
- API: `--family web_bounty --lane api`
- Binary/source: `--family binaries --lane exe|apk|mac`

## Cross-Family Pointer

```bash
bbh agents/map_store.py write \
  --program canva --family binaries --lane exe \
  --surface electron --scope app \
  --body-file /tmp/mapstore-body.md \
  --crossfamily "web_bounty/canva/web"
```
