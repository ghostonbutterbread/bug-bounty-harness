---
name: bug-goals
description: "Use when an explicit /goal sets a bug bounty objective: picks hunt mode, cadence, and skills."
---

# Bug Goals

**A goal to find a vulnerability means a new one, even when it doesn't say so.** A bug we already had when the goal started doesn't count, and neither does re-proving it or writing it up again; use it to reach something new. The exception is a goal about an old bug, like "escalate D20" or a retest.

## Trigger and boundary

Use this skill **only** when the user explicitly starts a bug-bounty goal with
`/goal` or an equivalent explicit goal-run invocation. Do not load it for normal
chat, ordinary security questions, one-off investigation, or background work.

This is a Bug Bounty Harness skill. Keep its canonical source under
`skills/bug-goals/`; do not place goal-routing,
research-escalation, or hunt orchestration in the AI Policies repository. AI
Policies may define safety boundaries and the meanings of knowledge sources, but
must not own bug-bounty goal workflow.

This skill is a goal router. It does not replace `general-security-testing-policy`,
`live-testing-policy`, `hunter-loop`, `map-store`, or specialist skills. Loading
`bug-goals` or reading its generated plan does not load or apply the skills the
route names. Load each applicable routed skill before acting on the part of the
goal it governs; load conditional specialist skills when their trigger applies
rather than preloading every possible class. Use the BBH helper named
`scripts/goal_router.py`, not `goal.py`, to avoid ambiguity with Hermes, Codex,
and Claude standing-goal commands.

Use the BBH helper to produce an auditable plan before the first target action:

```bash
bbh scripts/goal_router.py plan --program <program> --objective "<goal>" \
  [--url "<url>"] [--class <vulnerability-class>]
```

The plan carries `leads_backlog`: the program's ranked public leads, filtered to
`--class` when given and, for a focused `--url` goal, to leads on that host —
`active` before `candidate` before `needs_recheck` (operator-blocked, listed
last), then the `impact-<level>` tag high, medium, untagged, low, ten at most
(`bbh agents/leads.py search --program <program> --rank` prints the full list).
The run works them first, each by being re-observed on the live app and having
its recorded next discriminator sent (or the reason it was not sent recorded),
then takes the `live-map` handoff for each worked lead's class, then maps fresh
surface. A lead is worked, never only read; each one taken from the backlog gets
a `/leads` disposition before the run ends.

Ahead of the leads the plan carries `unlocked_gadgets` and `close_gadgets`; it
opens with `work_first`, one line for each. `unlocked_gadgets` lists complete
stored chains for the goal class and host: a waiting gadget and the thing we
already have that feeds it (a gadget, a `finding:<FID>`, or a bypassed
`control:<id>`), host-confirmed first, then best payoff, ten at most. A chain is
shown in both classes it touches (XSS that unlocks an ATO gadget, in an XSS or ATO
hunt); an unrelated LFI chain stays out. Work these first: re-observe each step,
confirm its `grants`/`requires` and the real actor, origin, and consumer, and
prove the joined chain end to end; a word match is a candidate, not proof. Record how it ended with `map_store.py chain-result`.

`close_gadgets` lists gadgets tagged
`close-to-bug` (one testable link from a finding), oldest tag first, filtered by
class and host like the leads. Re-observe each, run its remaining link, and close
it out before the run ends as its `how_to_work` says. `not_gadget` lists entries
carrying the tag without `gadget`; rewrite them as gadgets or remove the tag.
`promoted` lists entries whose tag outlived the finding they became: remove the
tag instead of reworking submitted work. Neither bucket is work for the run.

Once you have a page and a class, run `bbh scripts/legwork.py run --program <program> --class <class> --url <page>` in the background: it runs every script that fits and prints their leads, each with an id. End the ones you try with `legwork.py verdict <id> worked|failed|blocked|dropped --why "..."`; `legwork.py leads --program <program>` lists what's still open, so a later run starts there. On a Bunny team, Bunny runs the scripts.

Use `init` only after choosing the approved run-artifact directory. It writes
routing state only; durable target truth belongs in MapStore.
For a coordinated run, resolve the worker storage first and bind the goal run
with `bbh scripts/goal_router.py init --program <program> --objective '<goal>'
--run-dir <absolute-run-dir> --family web_bounty --lane <web|api>`: storage coordinates, never a
class (add `--class` for a focused class). The checkpoint refuses another family/lane. Old unbound run
artifacts remain readable but should not be used for new worker dispatch.
`init` will not replace an existing run; resume it instead of erasing its
checkpoint history or rebinding its lane.

## Depth loop

A goal run is won by depth: understand the app, then try every trick that fits.
Run this loop on each surface while any step names another test. When to stay,
leave or come back: `general-security-testing-policy` (*Hunt deep, leave on purpose*).

1. **Know the stack.** Name each observed component and version (framework,
   sanitizer, router, template engine, CDN/WAF, auth provider). Load
   `technology-research`, and `vulnerability-patch-research` for a versioned
   open-source component: known CVEs, common misuse, its sinks and gadgets.
2. **Trace what feeds what.** Follow each input to every consumer: render,
   template, URL fetch, query, file, message, export, another user's view.
3. **Work the blocker.** When any control stops you (sanitizer, parser, CSP,
   WAF, URL allowlist, access check, workflow or state rule, rate limit), name
   what it enforces, then try each route:
   - mutate the request until it satisfies the check. For injection that is
     the payload (encoding, context, parser differentials:
     `injection-testing-policy`, `waf`). For access, logic, and race it is
     the request around it (object IDs, method, path or API version,
     headers, role or tenant, step order, timing): `idor-live-policy`,
     `access-control`, `business-logic`, `race-live-policy`;
   - supply the missing piece from another gadget: MapStore `gadget` query;
   - research the defense: list what it allows, every known bypass for that
     configuration, and ones you derive. Examples: for a CSP, does an allowed
     host or wildcard subdomain let you host a script, JSONP, an upload, or a
     redirect (`csp-bypass`)? For an SSRF allowlist, does an allowed host
     redirect or resolve somewhere internal (`ssrf`)? For an access check,
     does an older API version, export, or batch endpoint skip it?
4. **Record and repeat.** Record the turn's attempts before it ends, keep facts
   and gadgets in MapStore, then go back to step 1 or 3 with what you learned.

## Stop rule

A run can pause for budget, rotation or a context limit that hands off the
queued tests, but it may stop only when every residual on its list is one of:

- (a) tested live with a context-fit executable payload, naming the control that
  held and what it read;
- (b) parked on a named operator item (account, login, CAPTCHA, plan, device,
  approval), with the queued tests;
- (c) out of scope.

Anything else on the list is the next task. A held canary or an inert render is
evidence about one renderer, not a surface. For an operator item, send
`agent-outreach` (`--kind handoff`) while the run is live, park only that lane,
and keep productive offline harnesses, subagents or sibling lanes moving if any
are useful; don't force busywork while waiting. Never route around a policy gate
to satisfy the goal.

## Goal-only Coverage checkpoint

The **goal parent** owns a continuation decision after mapping a current path,
at a meaningful pivot or worker handoff, and before a negative stop. This is
not a per-payload ritual or a condition on normal interactive work. In a solo
goal the same agent is the parent; with Hunter Loop/Bunny workers, the parent
reconciles their scoped results. In collaborative Bunny, the worker writes and
reads back its own evidenced Attempts, MapStore observations and scoped Coverage
assessment; the parent reads the IDs and reconciles open siblings rather than
transcribing a second copy. Load `/coverage` before using its statuses.

Read the current class/lane Coverage `brief` (page when needed), then inspect
source-attributed inventory relevant to the decision: scoped services/hosts,
routes and named inputs, runtime/UI and authorized proxy maps, JS/API paths, or
native entry points as applicable. Use Recon Bus or the owning mapper for a
named corpus; no file such as `params.txt` or `urls.txt` is mandatory. An empty
or thin Coverage ledger means mapping may be missing, not that the class is
clean. Register only relevant observed questions with `/coverage` `discover`;
do not bulk-promote URLs into class assessments or copy probes into Coverage.

Choose **deepen** the current chain, **explore** a different observed path,
**map** another feature/service, **unblock** a concrete prerequisite, or a
**bounded-stop** with residual unknowns and a wake condition. A blocked
consumer, stale review, or unassessed sibling remains open until evidence
resolves it. Specialist skills decide the next discriminator, including defense
or multi-step research; Coverage does not prescribe a payload or stop quota.
Preserve strong warm/hot work rather than interrupting it to satisfy breadth.
When pausing, hand off the IDs of material open leads and their remaining
questions, next discriminators or prerequisites, and wake conditions. A packet
budget, rotation, or time limit explains the pause, not a negative verdict; keep
evidence in its owning store and do not imply all consumer paths were reviewed.
Before the pause, the open leads' permitted discriminators are sent before any
new mapping starts; the handoff carries only what the pause or a named
prerequisite left untried.

Record the parent decision in the explicit run artifact, after `init`:

```bash
bbh scripts/goal_router.py checkpoint --run-dir <approved-run-dir> \
  --family <family> --lane <lane> \
  --decision <deepen|explore|map|unblock|bounded-stop> \
  --reason '<evidence-grounded short reason>' --next-step '<next action or wake condition>' \
  [--class <class-for-broad-goal-continuation>] \
  [--inventory-ref <sanitized-source-ref>] [--remaining '<specific unknown>']
```

It reads up to ten mapped questions with counts and `next_offset`, atomically
records a run-local receipt in `goal-state.json`'s checkpoint history and last
decision, and never assesses Coverage or contacts the target. `missing` means
no ledger; `empty` means no registered class questions; `no_matching_questions`
means the ledger has other questions but none for this class/host filter.
Negative `bounded-stop` cannot filter away another host, or a class in a broad
goal; omit `--class` for a broad-goal bounded stop. Follow `next_offset` with
Coverage `brief` before claiming the mapped frontier was reconciled. A mapped surface with no class
question is still open: `brief --unclassified` lists them, and a bounded stop says in `--remaining` why they
stay. Name the source inventory checked; a source pointer is not proof that every row was reviewed. `bounded-stop` is a **paused, evidence-bounded run**, never success
for a “find vulnerability” objective. Only independently verified fulfillment of
the stated objective merits goal completion. This BBH helper does not intercept
the external goal runner; for goal wording that admits a bounded stop, and for
runner re-fires, see `references/goal-runner-stops.md`.

## Found a bug? Check whether it ends the goal

This goes for every bug type. Once a find is real, ask two things:

- **Is it likely a duplicate?** You judge it: how fast it turned up, what you had
  to get past or work out, how crowded this class is here (the program's
  `duplicate-intelligence.md`), and whether one fix would close it and something
  already known. `impact-fit-policy` (*Duplicates set the depth*) has the details.
- **Could a real attacker use it?** Ask what has to be true before it works, and
  whether that's realistic. It depends on the class:
  - XSS, CSRF: how much the victim has to do, and the state they have to be in.
  - IDOR, access control: whether the attacker can get the ID, what access they
    need to start with, and whether what they get matters. Often no victim step.
  - SSRF, SQLi, RCE: whether they can reach the input, and whether they get anything
    useful back or change anything.
  - Race: whether it lands often enough to rely on, and what a failed try costs.

  For any other class, ask the same thing: what does the attacker need first?
  Access anyone can sign up or pay for is realistic. Hard for you to find or build
  is fine; that's often what makes it new. If one more test could turn an
  impractical bug into a practical one, run it before you decide.

**If it's likely a duplicate or impractical, log it, write the report quickly, and
get back to hunting for something more novel.** It goes in the ledger like any
verified bug. Write the normal report in one pass from the evidence you already
have. Skip the impact escalation, even where another skill says to load it, unless
this bug is the missing piece of a chain. If you have a reporter, hand it over so
the hunt doesn't wait. Tell Ryushe in a line and keep working: the goal is still
open. Go past the spot you just found instead of collecting more of the same, and
keep an impractical one as a gadget with what would make it practical.

**If it's new to us, practical and not a likely duplicate, it meets the goal,** and the run can
finish once it's escalated and reported. The *Stop rule* above and the gate below
are for stopping without one. No duplicate data means unknown, not likely, so it
still counts; say it's unknown. If the goal says what counts, such as a severity or
"duplicates are fine", go by that. Just naming a bug type, like "find XSS", doesn't
say so.

## Before calling a hunt goal done

This is the closure gate for a vulnerability-hunt `/goal`. One finished path isn't the end: ask whether other surface would still serve the goal.

Read pressure state before closing: warm or hot means continue the chain and skip this gate; cold or exhausted makes this gate required.

- **`warm` or `hot`** — continue the chain. A breadth check never preempts an
  active signal, so this gate does not run and there is nothing to abandon.
- **`cold` or `exhausted`** — the gate is required. It must return either one
  named direction now under test, or a specific reason each direction below is
  unavailable on this program. "No further surface was found" is not such a
  reason. A packet budget, rotation, or time limit explains a pause, so record a
  bounded stop with its residual and wake condition instead of a closure.

At `cold` or `exhausted`, load the owning skill rather than running a new sweep:

- Another consumer, API operation, parameter, or JavaScript corpus might still
  serve the goal → `surface-expansion`.
- The runtime map is thin or an owned flow was never exercised → `live-map`.
- An observed component could change the next decision → `technology-research`.
- A filter, parser, or access control is why the current path stopped → load
  the skill that owns that control (`waf` for a payload filter). That is the
  creative question: a distinct mechanism, not a second idea list.
- An auth or role state the goal could depend on is untested → `access-control`.
  A client or UI claim whose server enforcement is unproven → `assumption-testing`.

Only independently verified fulfillment of the stated objective closes the goal.
Everything else is a bounded stop carrying its residual and wake condition. Do
not reopen a locally exhausted lane without a new wake condition.

The goal router's completion contract carries this question for broad, focused,
and continuation hunts. Technology-review and revalidation goals do not get it: a technology question
stays on the observed component, and a retest stays on the prior issue. A goal that asks for a vulnerability
is still a hunt when it names a library or says to skip old work, so it keeps the gate and the backlog.

## Goal modes

### Broad program

Trigger: generic objectives such as “find a vulnerability.”

Load Hunter Loop as the parent cadence and `hunt-orchestration-policy` to
consider whether a bounded mapper, knowledge, or verifier sidecar offers a
concrete coordination advantage. It is optional and never requires delegation.
Begin with scope, the plan's `unlocked_gadgets`, its `close_gadgets`, then the
plan's ranked lead backlog: re-observe each unlocked chain's supplier and waiter
and prove the joined link, re-observe each close-to-bug gadget and run its
remaining link, then re-observe each lead's surface on the live app and send its
recorded next discriminator, take the `live-map` handoff for each worked lead's
class, and only then do fresh mapping for current surfaces and a chosen surface
plus lens. Those unlocked chains, gadgets, and the ranked backlog are the only
historical input that may open the run, and only by being tested; beyond them, do
not start from broad historical lead retrieval or assume a vulnerability class
before current evidence justifies one. MapStore is available for a later
targeted overlay, but do not query it until a concrete current surface and
decision question exist.

Mapping is orientation, not a prerequisite for exhaustive coverage. A strong
current signal may be pursued immediately and as deeply as justified; incomplete
mapping is not a reason to interrupt a warm/hot chain. Use the coordination
overlay only when it provides a concrete advantage; it never requires children.

Before a broad negative or exhaustion conclusion, ask: **“Is there more to
map?”** Reconcile unvisited or unexercised normal UI/browser behavior, relevant
client/JS capabilities, authorized task-MITM feature traffic, available
role/auth states, and material consumer families. Record unavailable UI, missing
access, failed auth recovery, or absent authorized MITM traffic as coverage gaps,
not evidence of exhaustion. This reconciliation does not reopen a locally
exhausted lane without a new wake condition. When an unvisited family might
still move the goal, choose the owning skill in **Before calling a hunt goal
done** rather than treating the family as exhaustion.

### Focused surface

Trigger: a named URL, feature, workflow, or vulnerability class.

Map the normal workflow and exact input → transformation → consumer path. Work
the plan's `unlocked_gadgets`, `close_gadgets` and ranked leads on that host, in
that order: prove each supplied chain, then test each close-to-bug gadget's
remaining link, then send each lead's next discriminator; one on another class
or host waits for a broad run. Use targeted MapStore facts only after a concrete
current surface/question exists, then load a relevant specialist skill. Do not
launch broad recon or a multi-surface campaign unless the evidence requires it.

### Error Mapping

Trigger: the user explicitly asks to hunt for errors, map error behavior, or farm signal from error responses on a target.

Load `error-mapper` for the bounded comparison probe set and default character families. Load `request-exploration` for systematic parameter, type, header, and body mutation beyond the default set. Load `error-intelligence` for signal triage, tagging, and Error Store routing.

Goal: trigger class-appropriate errors across the application — parameter mutations, type mismatches, malformed values, missing fields, parser boundaries, path characters, encoding edge cases — and capture meaningful differentials. Each error response teaches something: framework names, internal paths, stack traces, validation order, parser boundaries, upstream consumers.

Triage errors by signal and class in your analysis; these are not Error Store fields or query filters. Record supported layer/channel and route high-signal errors (stack traces, SQL/database errors, internal path leaks, debug disclosures) to the relevant specialist skill or Finding Capture. Map differentials through `error-intelligence`. Preserve untested continuations in the Hypothesis Ledger; push reusable facts to MapStore.

### Technology review

Trigger: understanding an implementation, library, framework, parser, sanitizer,
render path, or source/runtime boundary.

Identify the exact version/configuration/call sites and compare source/runtime
behavior with the relevant consumer. Official documentation and source analysis
may occur immediately when technology understanding is the missing prerequisite.

### Continuation

Trigger: a warm/hot lead, a roadblock, or an explicit resume request.

Read Hunter Memory/attempt context; restate the active mechanism and missing chain
edge. Preserve continuity and choose a meaningfully distinct next discriminator.
Once that chain closes or pauses, work the plan's ranked lead backlog (re-observe,
send the recorded next discriminator) before fresh mapping.

### Revalidation

Trigger: retest or repass of a **specific** prior issue, or fix verification —
one known thing with a reason to believe its status changed.

Historical target material is primary input, but establish a fresh baseline and
record current behavior separately from prior observations.

Mining a cohort of closures is **not** this mode and is not a normal opening
move: a closure records the tuple already tested, not a safety verdict, and the
unassessed surface is usually larger. When a capability change justifies that
exceptional pass, route it to Focused surface and rank with
`retest-candidate-selection`; each closure supplies where to stand and which
control lives there, never the verdict. Keep the completion gate on.

## Surface Synthesis

After enough current target evidence exists to reason, create internal hypotheses
before broad external retrieval. This is not a mandatory delay when an unfamiliar
technology requires basic comprehension.

Use these lenses:

- **Implementation:** source, transformation, parser, sanitizer, serializer,
  validator, runtime, and downstream consumer.
- **Trust boundary:** attacker/victim, role, tenant, client/server, content/browser,
  model/tool/data, or identity/action boundary.
- **Lifecycle:** ordering, replay, timing, state transition, storage, delivery,
  export, cache, worker, and delayed consumer behavior.
- **Business model:** ownership, price, entitlement, approval, privacy,
  inventory, payment, moderation, collaboration, or other product invariant.

Preserve all plausible, evidence-grounded hypotheses; prioritize live actions by
information gain, impact fit, ownership/scope safety, freshness, and overlap.

## Contextual research router

Retrieval is not a fixed staircase. Choose the source that answers the current
question; when selecting external research sources, load
`research-knowledge-management` and its on-demand source map. Preserve the
applicable research and conclusion gates in the governing policy:

- **MapStore:** concrete target facts, tested state, dedupe, coverage, defenses,
  and target-specific gadget context. Query with an explicit intent after a
  surface/route/technology/role question is known.
- **Source or JS analysis:** exact implementation, library configuration, call
  sites, and source-to-consumer path.
- **ResearchMap:** portable cited mechanisms, code signals, and test directions
  matching observed technology or behavior.
- **Preview MCP / independent web research:** external write-ups, emerging
  technology knowledge, upstream documentation, advisories, and analogous
  mechanisms when local knowledge is thin or a current question remains open.
- **Specialist skill:** a confirmed or likely class/component boundary with a
  concrete target hypothesis.

External material is hypothesis input, never proof of target behavior. Preserve
each materially distinct, grounded hypothesis; prioritize a scoped,
safety-compliant discriminator while retaining other plausible branches.

Before declaring a line exhausted, apply the **Stop rule**,
including research when there was no next grounded test.

## Run state and promotion

Maintain: current surface, selected lens, fresh observations, active/deferred
hypotheses, pressure (`cold`/`warm`/`hot`), current retrieval decision/reason, and
next discriminator.

- Write durable target facts, coverage, and useful negative results to MapStore.
- Keep hunt chronology, decisions, and handoffs in bounty notes/Hunter Memory.
- Keep portable cited mechanisms in ResearchMap.
- Keep exact attempts/evidence in the appropriate program artifact lane.
- Give each lead taken from the plan's backlog a `/leads` disposition before the run ends.

Do not create a competing permanent knowledge store from the goal state.

## Related skills

- If a hunt goal is about to be called done and another consumer, API, parameter,
  or JavaScript corpus might still serve it, load `surface-expansion`.
- If the runtime map is thin, load `live-map`.
- If an observed component could change the next decision, load `technology-research`.
- If a payload filter or WAF is the obstacle, load `waf`.
- If an auth or role state is untested, load `access-control`. If a client claim's
  server enforcement is unproven, load `assumption-testing`.
- If a CSP stops an otherwise working payload, load `csp-bypass`; if a sanitizer
  or parser does, load `injection-testing-policy`.
- If a versioned open-source component is in the path, load
  `vulnerability-patch-research`.
- If a primitive is demonstrated, load `impact-escalation` before parking it.
