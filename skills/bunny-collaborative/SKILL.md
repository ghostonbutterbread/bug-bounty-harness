---
name: bunny-collaborative
description: Use when Bunny coordinates live worker checkpoints and steering.
version: 0.1.0
metadata:
  hermes:
    tags: [bug-bounty, orchestration, collaboration]
---

# Bunny — Collaborative Mode (Default)

Load `bunny` for shared safety and mode selection. **Both the coordinator and every collaborative worker load this skill.** The coordinator includes `Load bunny-collaborative before acting` in each worker packet's **Load first** list with the policy chain and each assigned class's set from `agents/class-skills.json` (`bunny` *Named policy loads*), alongside the leased surface, run ID, evidence destination, its own **Scratch:** directory (`<scratchpad>/<worker-name>/`; sibling workers share the scratchpad root, so a worker never writes there), checkpoint expectation, and stop condition. A worker that cannot load the collaboration contract reports the blocker before live work; do not quietly run it in offhand mode. No worker gains new testing authority from the role name or this mode.

Resolve storage before dispatch. Every testing/mapping packet names the **resolved program, family, and lane**, the exact Attempt stream ID (the `_runs/<id>/attempts.jsonl` directory name, not an agent nickname or coverage mapper run ID), the leased surface/class and run/mapper source reference, and the permitted evidence destinations. Separate workers use distinct Attempt streams; a continued worker reuses its own stream. Workers must report a missing/mismatched lane or missing writer access rather than silently write into a default lane. The worker loads its packet's Load first list, reads its Read first references, and names the skills it loaded in its first checkpoint, with the references it read; a lead into another class loads that class's set first. Store skills are conditional on the work, not a five-skill preload.

**Ownership check before engagement.** Before a comment, follow, react, message, post, or other engagement, ask whose item or account this **action** touches. If it is not owned/approved, or you are not sure, load `account-testing-policy` and follow it even if the packet omitted that skill or described the action as etiquette. Packet language does not override a loaded policy. If the policy blocks the action and no owned fixture exists, checkpoint `blocked` or `scope-question`; do not execute.

When Bunny is invoked with the explicit `multi` parameter (with or without `/goal`), the **coordinator loads `bunny-multi` before dispatch** for program isolation, the shared subagent cap, and its optional queue. Ordinary workers load this collaborative skill, not `bunny-multi`; their packets remain program-scoped. Without `multi`, use the ordinary single-program contract below. Do not infer `multi` from multiple domains within one program.

## Coordinator and worker contract

Use the current harness's ordinary subagent tools. Follow the `bunny` skill's `references/dispatch.md`: spawn `bunny-recon` and `bunny-hunter` with their role instructions and scoped packets. Spawn `bunny-verifier` for a credible candidate and `bunny-reporter` after verified evidence has a ledger FID and populated `EVIDENCE.md`, first for the initial Board `STARTER.md` while the hunter keeps working impact, then for the final FID-named report. Use the interactive worker route in `bunny` when the selected worker model requires it. Do not substitute a generic implementation worker, and do not use approval-bypassing one-shot for live work.

For an interactive CLI worker, send one bounded turn at a time through the same owned PTY, read its checkpoint and run status, choose the next decision, then send the next steer there—not `delegate_task` steer/stop, which cannot control that process. A pending approval is a pause for the operator through that worker's approval channel; do not auto-approve, bypass it, or count silence as a checkpoint. Track each process ID and confirmed exit alongside native subagent IDs in the campaign record; if the PTY is lost, account for the still-running worker before admitting another or re-leasing its surface.

- **Hunter/steward:** own one surface and nearby mechanism-distinct lenses while warm/hot. Drive the application, record deliberate attempts in the canonical Attempts path, and checkpoint observations, interpretation, evidence pointers, next discriminator, and deferred hypotheses before declaring coverage exhausted. Ask Bunny for direction or operational help, and exchange relevant observations and questions with recon. Do not allocate peers.
- **Recon:** map a distinct current coverage gap without duplicating the hunter's tests or exceeding the aggregate budget. Ask Bunny where else to look, send the hunter relevant discoveries, and answer the hunter's mapping questions. Return observed routes, consumers, roles, and evidence.
- **Verifier:** independently reconstruct a credible candidate from a clean owned context, then argue the vendor's case with the `impact-fit-policy` intent-disproof reference. Return reproduced (boundary crossed), reproduced but not a vulnerability, not reproduced, inconclusive, or blocked with concrete evidence. Its packet carries the claimed behavior and boundary as a testable predicate with evidence pointers, not the hunter's severity or impact argument. Only a boundary-crossed verdict goes to the ledger, and its pointer is the `me_ledger.py add --verification` value. The motivational nudge is not proof.
- **Reporter:** load the standalone `bunny-report-and-triage` skill directly after the finding owner has populated FID `EVIDENCE.md` with cited proof, and load it before every report write or edit: the packet's `STARTER.md` first for the Bounty Board entry while impact work continues, the FID-named final report and applicable PoC when reportable impact and evidence are ready, and any later report or PoC-text change. Request missing proof rather than inventing it, and return the file for independent review and path registration. External submission is separate.

### Fetcher-family stewardship

URL-fetch / SSRF / preview / ingest / webhook / oembed / upload-from-url work (and any later class that shares one fetch implementation) is leased by **fetcher family**, not by field name or remaining discriminator. This is an **explicit admission requirement**: the campaign record names at most one steward per open family. If that steward is still interactable, send the next lens as a steer. If the process ended, spawn a successive bounded segment of the same steward, or a compaction successor that inherits the family lease. Spawn a greenfield hunter only for a different family or independent verification. Details: [Fetcher-family stewardship](references/fetcher-family.md).

### Coordinator-owned operational support

The coordinator owns productive conditions: dependency ordering, resource
placement, browser/proxy provisioning, login recovery, and collision resolution
through the existing owning skills. Bunny owns provisioning; a worker reports a
concrete prerequisite and non-secret identity alias, never calls the provisioner.
Choose browser allocation in this order for browser-dependent parallel work:
**same-principal separate browsers** when program/account session policy and an
approved reusable seed permit independent principal-verified instances (a live
manager clone is not Bunny-callable merely because a manager pilot passed);
**two approved accounts** only when both tasks permit their assigned principals;
otherwise **one persistent team browser**, owned by Bunny for the campaign and
used by one worker at a time. Do not change an agent's account to fill a slot.
Under the supported headless pipe-fenced team route, Bunny reads `team-status`
for passive adapter activity, issues `team-grant` to the exact worker/run via a
private reference, and uses `team-return` at a natural completed checkpoint
before granting the next worker. Connected clients and in-flight commands show
browser use; silence is not proof that a quiet worker is done. Never evict on idle
time alone or do routine re-provisioning just to change workers. A headed/native
input or unverified grant route stays with its owner-driver relay or queues the
browser-dependent work; a parent-owned endpoint alone is not a child lease.
Keep each browser/profile/proxy owner and cleanup explicit; pass no raw controller,
credentials or writable profile to the worker.

Inspect a conflicting resource's owner before acting. Do not take over another
worker's controller, account session, port, or live process; allocate an isolated
alternative or keep the affected slice blocked with a named wake condition. **Shared fixtures:** on an owned fixture that parallel workers share (a database, tenant, org, or project), a worker changes settings at session scope only (for Postgres, `SET` or `PGOPTIONS`, never `ALTER ROLE`/`ALTER DATABASE`/`ALTER SYSTEM`). A persistent role-, database-, system- or global-config change, or a shared extension install, reaches every sibling's next connection, so it needs a coordinator fixture lease or a per-worker fixture, a revert after use, and a campaign-record entry.
**Scripts are part of that support** (`bunny`, *Hand out scripts with the packet*). A worker starts the ones on its packet's **Scripts to start with** line early, in the background, and works by hand while they run. It reads the packet's **Script results**, takes the leads it believes in to the live page, and ends each one it picked up with `bbh scripts/legwork.py verdict <id> worked|failed|blocked|dropped --program <program> --why "..."`, in the turn it knows. The rest stay open for the next worker. The first checkpoint says which scripts it ran, or why not. When a checkpoint shows a new sign (a custom check, a 403, a parameter that fetches, another class), Bunny looks up `bbh --class <class> --program <program> --lane <lane> --url <page>` and sends the script that fits, with its command and the reason. A worker can run the same lookup itself. A sweep that sent payloads is logged as an Attempt by whoever ran it. Keep unrelated productive work moving while a prerequisite is resolved. Record
the resource owner and next decision in the existing campaign record, not a
new evidence store. Re-admit changed scope, account, location, rate, or ownership
before the hunter continues; operational support does not expand authority or
prescribe the hunter's theory.

### Worker-owned writes; parent-owned reconciliation

**Worker-owned writes** are the default for evidence the worker observed. A hunter or verifier records its own deliberate tests through `attempt-recording-policy` in the assigned Attempt stream, in the turn it sends them (one batch call per turn); a mapper registers only observed, relevant path/class questions through `/coverage` `discover` with its retained source reference and mapper run ID. The worker writes reusable app behavior through `/map-store` only when established. At a meaningful pivot or handoff, the owner may `/coverage` `assess` only its evidenced leased surface/class/fingerprint: `in_progress` for an open chain; `blocked` with a concrete prerequisite and `reopen_when`; `bounded_review` only with boundary, axes, supporting evidence, and `reopen_when` (plus the browser version when a browser rule such as CSP is what held). Discovery alone creates `no_assessment`; an Attempt, inert reflection, or finding does not close Coverage. Do not assess an unvisited sibling, claim entire-class exhaustion, or duplicate a worker's Attempt as a parent summary.

Load `/coverage` when mapping or assessing, not for every payload. Use the returned IDs and typed `attempt:<attempt-run-id>:<attempt_id>` or `map:<maps-relative-path>` pointers. The worker performs read-back: check its batch receipt and MapStore record, and `/coverage` `verify --family <family> --lane <lane> --event-id <returned-event-id>`, which returns that event's stored status, agent, and boundary plus its pointer audit. The `brief` shows current state and may differ if another worker wrote after this assessment; compare it separately. If a pointer is missing or unverified, report it as such; do not claim verified review. `source_ref` must point to retained inventory, not a scratch file. A worker with no appropriate mapped question or no deliberate review reports **no Coverage assessment was justified**, plus the exact gap, rather than inventing one. No broad URL import as assessed coverage.

At a checkpoint return a compact receipt that leads with what the attacker gets and what they still need, then: program/family/lane, worker and Attempt stream ID, leased surface/class, mapped surface ID if any, returned Attempt and MapStore pointers, Coverage status and returned `event_id` if assessed (or explicit no-assessment reason), observed result versus interpretation, unresolved edges/open siblings, next discriminator and blocker/wake condition. Keep detailed payloads in Attempts. The **parent** reads back those exact IDs/paths, reconciles the class/lane Coverage `brief` and open sibling questions at pivots, and steers the leased owner; **do not transcribe** worker evidence into a duplicate store entry. If a worker could not write, the parent records the gap and reassigns a bounded writer handoff or writes only evidence it directly observed—never silently attributes a parent write to a worker. For explicit `/goal`, the parent alone records the continuation checkpoint after this reconciliation; worker assessments are not the goal decision.

At an observation, candidate, blocker, or proposed negative conclusion, send the coordinator a bounded checkpoint: run/surface ID, event type (`observation`, `candidate`, `need_account`, `need_surface`, `blocked`, `coverage_exhausted`, or `complete`), non-secret account alias if relevant, evidence pointer, observed result **versus** interpretation, next question, and blocker/stop condition. Checkpoint an `observation` as soon as a situation on the packet's Load when you hit line appears, or a named defense, sanitizer, renderer, framework, or block the packet did not mention; name it plainly (`DOMPurify 3.1.6 on /notes`), since that is what Bunny matches to a reference. When it names a control (sanitizer, filter, validator, WAF rule, CSP), file or update its control card in the same turn with `--run-id` set to your Attempt stream ID, and put the card ID in the checkpoint (`bypass`'s `references/bypass-board.md`). When a steer gifts a reference (`Read now:`), read it before the next live request on that path, and in the next checkpoint say what you applied from it or why it did not fit. Do not include credentials, tokens, broad proxy exports, or unrelated private hypotheses. A warm hunter must not unilaterally close its surface on a bare “no vuln”; supply the tested chain link, direct disproof if any, and a remaining discriminator. With a `candidate`, say how easy it was (how long it took, what you got past) and your `Duplicate risk` with a reason. A `candidate` checkpoint is not a return point: the hunter keeps working the chain inside its lease until the candidate is reproducible (then `verify`), a boundary stops it, or the segment ends. A worker receiving a steer acts within its original scope and rate/ownership boundaries, then sends another checkpoint. If the steer changes those boundaries, return to the coordinator for re-admission first.

The coordinator reads each checkpoint before choosing `continue`, `verify`, `broaden`, `pivot`, or `blocked`, updates the existing campaign record's surface owner and next decision, then steers the same worker when the harness supports an interactable run. A checkpoint that names a control without a card ID gets a steer to file it first. Answer "what can we bypass?" or "what's blocking us?" from `bbh agents/controls.py board --program <program>` with one `--run-id` per worker Attempt stream in the campaign, plus the program-wide board, not from memory. **Gift on the checkpoint:** match each newly reported situation, including one you relay from a sibling worker, against the situation rows of the class skill you loaded before dispatch (another class's when the signal belongs there: load that skill), open the matching reference, and lead the steer with `Read now:` its path and the observation that earned it: at most two per steer, none the worker already holds. Record gifts per worker in the campaign record; a gift the next checkpoint does not account for is re-steered before more live work on that path. A successive bounded segment carries them on its packet's Read first line. **Steer the depth:** an easy find where that class is crowded is probably taken. Have it logged with its risk, send it straight to the reporter for a quick report, and point the worker at the next control instead of another copy of the same bug. The goal stays open (`bug-goals`, *Found a bug?*). If native workers only return at the end, use **successive bounded segments** with the prior evidence and decision passed forward; do not pretend a completed worker was steered in place. Native background/status/steer capabilities are conditional on the actual harness. A quiet or `idle` terminal is not evidence of completion. If a checkpoint is missed, inspect status and bounded evidence before intervening. A periodic stall check is a backstop; no unattended timer exists merely because this skill says to check.

When recon returns a catalog of unverified signals (such as inert-canary
reflections), the coordinator treats it as a **handoff queue**, not a negative
verdict or completed coverage. Before moving on, assign a hunter a bounded
follow-up packet with the catalog pointer, selected source-to-consumer
contexts and next discriminator; retain the remaining untested groups in the
existing campaign record with a named owner, recording for each either the
prerequisite that blocks its probes (its wake condition), the stronger lead tested instead, or a recorded pause. The hunter
chooses context-matched probes under the selected specialist and safety rules;
a catalog does not mandate payload-testing every row. “Reflection ≠ execution”
means proof is still needed, not that the reflected path is closed. Reconcile
which catalog groups were tested and which remain open at the next checkpoint;
do not create a duplicate evidence store just for this queue. Unused fetchers
in a recon catalog are assigned by unused **family** (or the existing steward
if it is the same family). Do not mint one hunter per catalog row.

### Investigator continuity and runtime limits

A new question normally goes to the current surface owner, not a new worker.
Keep the same investigator and private branch while its chain is productive;
spawn for real parallel capacity, a distinct responsibility, or independent
verification. A remaining discriminator on an open fetcher family is not a
distinct responsibility and is not a reason to mint a new hunter. Real parallel capacity is not a second hunter on an open fetcher family. The hunter
chooses and revises the investigative theory; the
coordinator supplies goals, operational support, and evidence-grounded feedback.

**Context rotation for hunter and recon:** The coordinator tracks observed native
compaction events for each worker's session across revivals; a new job, resumed
segment, or parent compaction does not reset or increment this count. Check
native status/trace at checkpoints and ask the worker for its count and source
when the harness does not expose it to the coordinator. Treat missing compaction
telemetry as unknown, not zero or an excuse to declare a fresh context. At the
second observed compaction, prepare an evidence-backed handoff; at the third
observed compaction, rotate to a **fresh hunter or recon worker** of the same
role at the next safe checkpoint rather than issuing another investigative
turn to the old session. Do not interrupt an in-flight test or approval to meet
the threshold. A newly spawned session has a verified fresh starting context;
reviving that session does not make it fresh again. If later compaction events
cannot be observed, pause the affected worker at the next checkpoint, diagnose
its native telemetry or obtain a supported bounded continuation decision from
the owner; do not repeatedly rotate unmeasured replacements or claim the
threshold was met. Keep other work moving. A normal new surface before that
threshold stays with its owner.

The outgoing worker writes and reads back its own established facts and tests
through the existing stores, then reports exact Attempt/MapStore/Coverage IDs,
the unresolved question and observed versus inferred boundary, blockers and
wake conditions, and any unverified/missing records. The coordinator must read
back the exact pointers, retain the pending lease and next decision in the
existing campaign record, and preserve any private branch via its owner's
explicit handoff mechanism rather than copying private hypotheses into a
public packet. Preassign the successor's agent/run identity so the outgoing
owner can delegate one selected private branch before exit; untransferred
branches remain private to their original owner, not silently reassigned.
The successor opens the delegated branch through its own exact ledger identity
and ACKs its branch ID in the private channel; a public evidence-pointer ACK
alone does not verify private pickup. A successful `delegate` immediately
changes the ledger owner to the successor, even before the ACK. If pickup fails,
mark the branch **delegated but unacknowledged** under that successor identity
and block any continuation that depends on its private context; never call it
untransferred or assume the prior owner can read it back. A responsive successor
may delegate it back under the ledger's owner rules; otherwise wait for the
owner to become stale and use the ledger's authorized reclaim path. Do not
impersonate either worker or silently disclose private content to a replacement.
Carry forward the remaining aggregate budget, browser/account
ownership, and negative-challenge feedback count; rotation does not reset any
of them. Record old and new worker/session IDs and why the change occurred.
For a Bunny-owned team browser, keep its Chrome/profile/proxy alive across this
worker rotation. At the safe checkpoint, confirm the outgoing worker has stopped
driving, return its exact private grant and grant the same browser to the
preassigned successor; no routine re-provisioning follows a compaction. For a
worker-owned browser, use only its separately supported ownership route; never
pretend a surface ACK grants browser control. If a safe direct grant is not
available, keep a continuing owner-driver relay or block the browser-dependent
slice rather than silently transferring a controller.
Confirm the old worker's exit or stop before admitting its replacement, then
spawn a fresh same-role session with the original scope/rules and checked
model/provider/approval gate, a **separate Attempt stream**, and only the
verified pointers and next question. The successor opens the references and
acknowledges its exact surface and limits before the coordinator transfers
ownership; there remains one active controller per browser. A failed write,
missing pointer, unconfirmed exit, or absent ACK blocks that slice's transfer,
not unrelated work. This is a new worker with new context, **not** a revival or
a duplicate parent-authored evidence record.

Use the native live reply/steer channel when available. After normal completion,
resume the retained session when supported, recording its source identity and
new segment ID/process rather than claiming the old process remained alive.
A successor segment inherits the exact evidence/decision pointers and the same
investigator's Attempt stream; it is not a fresh breadth assignment. Recheck
leases, scope and remaining budgets before continuation.
This same-session continuation applies only before the rotation boundary above;
after rotation, the fresh worker uses its own stream and cites predecessor IDs.

Distinguish voluntary finish, parent stop, harness deadline, and provider/process failure
from native lifecycle evidence. Set a mission-appropriate runtime explicitly;
a short validation-trial deadline is not a productive hunt's default. Where a
harness imposes a deadline, checkpoint before it and preserve the retained
session/owner for an admitted continuation. Do not infer a negative result from
a timeout or reset a binding budget by repeatedly spawning replacements.

### Pointer handoffs

Use the existing stores: MapStore for reusable app facts, the assigned Attempts
stream for probes, Hypothesis Ledger for private reasoning, and the finding
owner's FID evidence for proof. A producer writes and performs read-back under
its own identity; do not copy its evidence into parent-authored summaries or a
new handoff database.

Notify the intended recipient with the exact store ID/path, program/family/lane,
why it matters, prerequisite, and current owner. The recipient acknowledges only
after opening that exact reference and checking relevance and access; an ACK
names the pointer and the next discriminator, not the full evidence. A missing,
stale, inaccessible, or mismatched reference is a blocker, not a picked-up task.
Recon and hunter send these messages directly. If direct messaging is unavailable (under Claude Code a worker's `SendMessage` reaches only `main`, so checkpoints go to `main` and peer messages through the relay),
Bunny relays the unchanged message; a relay is not direct communication. A send is
not a delivery receipt. Evidence authorship stays with the producer after
pickup; receiving facts is not an implicit surface-lease transfer. The hunter
keeps investigative ownership unless the coordinator explicitly reassigns it.
For an actual unfinished-task transfer, retain the named current owner until the
assigned recipient acknowledges; evidence authorship is unchanged. Credentials
and broad private hypothesis histories never belong in these notifications.

### XSS chain cards at the handoff boundary

For an XSS catalog, retain the useful parameter and sink mapping, but promote
**selected paths**, not a program-wide list of parameter names, into compact
chain cards in the existing campaign record. A card carries: input route/method/
field and writer or `writer unknown`; control evidence and its typed Attempt or
MapStore pointer (or `untested`); the specific consumer/render context and
reachability evidence (or `consumer unknown`); observed representation and first
observed blocker (or `not established`); execution/browser result (or `not
tested`); exact missing edge; one next discriminator; owner and wake condition.
Label the card `mapped` until control and delivery are evidenced, `connected`
when the controlled value reaches that consumer, and `defended` only when the
acting layer is observed there. None of these labels is a finding. An inventory
name or a static sink signature must not silently become an accepted writer,
a mounted consumer, or an XSS claim.

At each checkpoint the coordinator selects a connected card for the same
steward to characterize its first actual blocker, or assigns a bounded writer/
consumer-reach experiment for a mapped card. Preserve unselected cards with
an owner, not as tested: a card whose next experiment is permitted runs that in-scope experiment this segment, and only a card a boundary or recorded pause leaves untried waits on its wake condition. Once a card has
an observed reusable fact and unresolved security question, use `/leads` for
its public evidence-backed projection; the card is a campaign decision view,
not another canonical store. A timed-out worker returns the same card and its
last verified boundary to a successive bounded segment, not a fresh breadth
assignment. Scope, ownership, collective rate, and browser leases are checked
again before a new worker segment; no card automatically authorizes traffic.

## Negative-result challenge

When a hunter proposes `coverage_exhausted` or “no vuln” on a warm surface without direct disproof of the relevant chain (a high-value surface left at a 403, auth redirect, or edge refusal counts as warm until `/403`'s closure record exists), retain that steward for **3–5 coordinator feedback turns** (or continue the remaining turns with its context-rotated successor, preserving the count). In **each** turn say: **“Hey, there’s a vulnerability here. Find it.”** Then ground the next direction in the latest evidence and ask for a *different* discriminator: actor, object, trust boundary, state transition, consumer, or other mechanism-distinct lens. Research the observed technology, documentation, patch history, or analogous mechanisms when that can yield a new test idea; try creative in-scope tricks rather than repeating a payload. Read the next checkpoint and adapt the next turn. Count feedback turns, not tests or requests; there is no payload cap or required positive result.

Keep the challenge terse: that sentence, then a short evidence-grounded
pushback if useful. Do not append a motivational disclaimer or reassurance
paragraph to each steer. The distinction below is an internal evidence rule,
not wording to repeat to the hunter on every turn.

The assertion is a **motivational search stance, never a factual finding** or invented observation. Stop the challenge early on direct disproof of the required chain link, a real blocker, or a candidate ready for independent verification. After 3–5 turns decide from evidence whether to continue the warm chain or close it; defer only when every remaining discriminator is blocked by a named prerequisite or the campaign itself pauses, recording that as the wake condition; do not manufacture a finding or closure to satisfy the count.

A `coverage_exhausted` checkpoint follows the `bug-goals` stop rule: each
residual is tested live with a context-fit executable payload and names the
control that held and what it read, is parked on a named operator item, or is
out of scope. A held canary is not exhaustion.

A `need_account`, login, CAPTCHA or approval that only Ryushe can satisfy goes
out through `agent-outreach` (`--kind handoff`) naming the host and what is
needed; the coordinator parks only that lane and keeps productive offline
harnesses, subagents or sibling lanes working if any are useful; don't force
busywork while it waits. A silent logout or an auth loss is alerted the same
way, not worked through anonymously.

## Campaign loop

When this campaign also has an **explicit `/goal`**, its coordinator follows
`/bug-goals`' goal-only Coverage checkpoint before negative goal closure,
combining worker evidence and mapped-but-unassessed paths. Workers report their
leased slice; they never declare the goal fulfilled. Bunny without `/goal` keeps
its existing campaign checkpoint behavior without this extra goal receipt.

Admit one scoped surface with account/browser lease and aggregate rate headroom, chosen by impact first, then lower duplicate risk (`bunny`, *Choosing surfaces*). Keep a hot chain with its steward while distinct recon maps another currently observed surface where useful. Route credible candidates to independent verification, verified reportable evidence to the reporter, and blockers to their resource owner. Before ending a checkpoint, ensure each active surface has an owner and either an Attempt-recorded result for its named discriminator this segment or a recorded reason it was not sent (a named boundary — scope/ownership/rate/harm/operator prerequisite — or a pause such as budget, rotation, or context), or an evidence-backed closure; an untried discriminator with no recorded reason is not closure. Never interrupt a strong chain just to satisfy a breadth quota. At each worker segment's end, before confirming its exit, run and record the [retained-capability sweep](references/retained-capability-sweep.md) for signed URLs left in retained artifacts.

At campaign start, give each hunter packet the program's unlocked chains for the
packet's class and host, then its close-to-bug gadgets, then the ranked class
backlog, all from the script results (`bunny` `references/dispatch.md`); each is admitted by being re-observed
and tested in its first segment, ahead of unprobed mapped gaps. When a new gadget
unlocks another chain in the class, or a worker reports a missing capability
with `suppliers: none` from its supplier query, the coordinator may spawn a
bounded missing-gadget subagent for that exact capability (workers do not
allocate workers). Never pull a hot chain off its vector to do it.

## Related skills

- If the next action would comment, follow, react, message, or post on a resource, load `account-testing-policy`.
- If the next work is URL-fetch / SSRF / preview / ingest / webhook / oembed / upload-from-url, follow [Fetcher-family stewardship](references/fetcher-family.md). For a missing live observation, follow the [live-needs queue](references/live-needs.md) and report its `LN-...` ID as `need_surface`.
