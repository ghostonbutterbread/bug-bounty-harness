---
name: bunny
description: Use when Ryushe invokes Bunny's campaign orchestration.
version: 0.3.0
author: Ryushe, Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [bug-bounty, orchestration, multi-agent]
---

# Bunny — Mode Router

Bunny is an **opt-in** BBH campaign mode. A coordinator owns the program map, work allocation, resource conflicts, and next decision. Use it when Ryushe asks for Bunny or explicitly chooses campaign orchestration; do not silently switch an ordinary hunt into Bunny. Keep `hunter-loop` for a solo primary hunter with event-driven sidecars.

**Policy:** load `hunt-orchestration-policy` now, before dispatching any worker;
it owns the solo-or-sidecar choice and the packet and result contracts. Load
`impact-fit-policy` too: it's how you choose surfaces and how deep each worker starts.

## Select one mode

- **Default: collaborative.** When Bunny is invoked without a mode, load `bunny-collaborative` before dispatch. The coordinator and each collaborative worker must load that skill: it defines checkpoints, upward evidence, steering, and the negative-result challenge. Name the mode and its worker load requirement in each packet.
- **Collaborative with `multi`:** Load `bunny-collaborative`; it selects its coordinator-only `bunny-multi` overlay. `multi` is a parameter, not an offhand mode or a `/goal`-specific route. If Ryushe combines `multi` and offhand, clarify which mode to use before dispatch rather than silently combining them.
- **Explicit: offhand.** Only when Ryushe selects offhand/dispatch-and-collect, load `bunny-offhand` in the coordinator. Its ordinary workers receive scoped tasks and applicable security policies, **not** a Bunny mode skill or collaboration contract.
- A mode change occurs at an evidence checkpoint, after reconciling the current worker and surface lease. Do not silently fall back from collaborative to offhand when a transport or worker skill is unavailable; report the limitation and seek a workable collaborative channel or an explicit mode change.

Before collaborative dispatch, load [Bunny team dispatch](references/dispatch.md). It says how to spawn the team; it does not prescribe one harness.

## Invocation arguments and worker model

**Grok coordinator preset:** `bunny grok w/ glm <objective>` (also `with glm`) selects **Grok 4.6 high as coordinator** and **GLM-5.3-Flash max as workers**. Before launching, load [Grok coordinator routing](references/grok-coordinator.md) in the bootstrap agent and selected coordinator. Bare `grok` immediately after Bunny (or its mode/`multi` arguments) selects this preset, not the ordinary worker alias; `bunny model grok <objective>` retains the worker-model meaning. `bunny grok <objective>` selects only the coordinator; absent a worker choice, workers inherit its route under the ordinary rules below. Collaboration mode and `multi` remain independent; the preset does not resolve the `multi` + offhand conflict.

Mode and model are independent arguments, in either order: `Bunny multi model <provider>:<model-id> <objective>` and `Bunny model <model-id> <objective>` are examples. A clear model ID or configured alias immediately after Bunny (or `multi`) also counts without the `model` keyword; mode words are not model IDs. Do not consume a program name or objective as a model. Resolve ambiguity before dispatch, and retain the `multi` + offhand conflict above. An explicit `provider` argument or a provider-qualified model selects that provider; otherwise resolve the model through the current harness's configured model/provider catalog and authenticated accounts, not a Bunny-maintained vendor list.

For OmiPy/OMP, load [OMP worker routing](references/omp-worker-routing.md) before selecting or dispatching a worker model; do not assume a named agent's frontmatter model grants a different per-call model.

Outside the explicit Grok coordinator preset, the model choice applies to **workers** (recon, hunter, verifier, reporter) for this Bunny run; the coordinator keeps its own model. Without a model argument, workers use the parent's *active* model/provider route; check for any preconfigured delegation override before relying on native inheritance. With one, prefer the same authenticated provider as the parent if it actually serves that model; if a different provider is required, use that provider's own configured credentials and endpoint—never borrow the parent's credential or endpoint. If the model/provider pair is ambiguous, unavailable, or unauthenticated, ask for a provider or report the blocker; do not silently spawn on the wrong model. Do not change global configuration to route one campaign.

Use a worker-spawn mechanism that really applies the selected model/provider to each worker and verify the effective model and provider before live work. In Hermes, model-facing `delegate_task` has no per-worker model/provider argument: a model string in a task packet does not switch the child. For a requested override, use a native per-worker override if the running harness provides one; otherwise start an owned interactive Hermes worker in a real PTY with invocation-scoped `--model <resolved-model> --provider <resolved-provider>` and the same bounded packet/mode contract. On Hermes, inspect the worker's `/status` for the expected model/provider and `Approvals: manual` or `Approvals: smart` without `YOLO bypass active`; an interactive process can inherit bypass settings from its parent. Require a real PTY and verify this approval gate before any live action. Do not use approval-bypassing one-shot for live testing. Record the worker/process ID and confirm its exit before releasing its surface or any worker slot. If the requested route, approval gate, or suitable worker transport cannot be verified, stop before target actions instead of changing modes or falling back to the parent model.

## Shared boundaries

Follow `agents/index.md`, `general-security-testing-policy`, published program scope/rules, and the relevant live, account, browser, proxy, attempts, class, recon, verification, and reporting owners. Every live worker gets its own selected policy chain, scoped packet, rate/ownership limits, evidence destination, **Scratch:** directory (`<scratchpad>/<worker-name>/`; see the dispatch reference), and stop condition; it does not inherit the coordinator's context or authority. The coordinator accounts for **aggregate** program traffic, conflicting owned fixtures, and distinct surface leases. Use existing BBH memory and evidence stores; MapStore is not a task queue.

**Hand out scripts with the packet (explicit requirement: when we counted, hunters almost never started a script their packet didn't name).** A hunter won't ask for a script it has never heard of, so you look it up and offer it. BBH keeps the index. Don't work from memory, because what fits changes with the class, the program and the page. Before each packet:

`bbh --class <class> --program <program> --lane <lane> --url <page>`

It lists BBH's scripts for that class and the program's own helpers that fit, each with what it does, when to use it and the command. Pick the one to three that suit the page and put them on the packet's **Scripts to start with** line, the way you'd tell a teammate: we have this script, it does this, here's the command, I'd try it because of that. Recon gets the ones that map, hunters the ones that test an idea; they run them and keep the results. Nothing fits? Write `none fits` and why. Look again when the class changes or a checkpoint shows a sign from the list, such as a custom check or a 403, and send that script then. The list also says when a script already ran on that page: hand over those results before you start it again. A program's own helper is somebody's old work, so read it, then write out its command yourself. Behind a login, put a recording of the page in the command (`--har`, or `--flows`), or tell the worker to add its own browser with `--cdp`, or the script only sees the login screen. A script that reads a recording sends nothing, so use one when the program's request limit is tight. Add the label the program wants on our traffic with `--header`, a User-Agent tag included. The lookups of what we already know are yours: they take seconds, so run `bbh scripts/legwork.py run --program <program> --lane <lane> --class <class> --url <page> --quick` and paste what it prints as **Script results**. Scripts started through `legwork.py` take turns on this machine, reuse a result for the same address for a day, and turn what they find into leads, each with an id, what we have, what's missing and what to do next. Which ones to follow is the hunter's call; they end each one they pick up with a verdict, and every later run shows it. Before you choose the next page or packet, see what's still open with `bbh scripts/legwork.py leads --program <program>`: hand open leads out by id, and leave settled ones alone unless what blocked them has changed. Hunters still write their own records: Attempts, MapStore, controls and coverage.

**Choosing surfaces.** You pick where each worker goes, so you do the impact and duplicate read. Before the first packet, refresh the program's numbers with `bbh agents/duplicate_intel.py pull <program> --if-older-than 7`, then read its `duplicate-intelligence.md`. If the pull fails, use what's there and call the rest unknown; don't hold up the hunt. Pick each surface by how much the assigned class could hurt there, then let duplicates set how deep the worker starts (`impact-fit-policy`, *Duplicates set the depth*). When two surfaces could hurt about the same, send a worker to the one less likely to be a duplicate first. Crowded never takes a surface off the list: it means start past the usual bug. Put your read on each hunter packet's **Duplicates** line.

Unlocked gadget chains lead each hunter packet (see `references/dispatch.md`), and a worker's supplier query (`query --gives <capability> --intent gadget`) precedes any missing-gadget subagent search.

**Named policy loads (explicit requirement: workers load what the packet names and little else).** Every worker packet that assigns a class or surface opens with a **Load first** list, by name: `general-security-testing-policy`, `live-testing-policy`, the role's mode skill (`bunny-collaborative` when collaborative), and for each assigned class in `agents/class-skills.json` its policy, its technique, and the lane the surface already shows. That is the assigned set, not a menu. The coordinator also **gifts** references, so before the first packet it loads each assigned class skill itself, once, to hold that skill's situation rows: a **Read first** line names the references and situational skills that already fit what is known about the surface, and in collaborative mode a checkpoint or a sibling relay that reports a new situation gets the matching reference in the next steer (`bunny-collaborative`). A conditional skill nothing has called for yet stays on a "load when you hit X" line. The packet also points to **What we know** (MapStore for the leased surface, recorded stack research) and carries **Lead switch** (another class: load its set first) and **Chains** (`impact-escalation`, the class overlay, and the other class's set) lines. The worker lists the skills it loaded and the gifted references it read in its first checkpoint or report, and the coordinator compares that list with the packet. Format and example: [Bunny team dispatch](references/dispatch.md) *Worker packet*. A coordinator summary of a policy is context, never authorization, and must not replace that load list.

**Standing ownership question (every packet, including offhand).** Before any comment, follow, react, message, post, or other engagement, the worker asks whose item or account that **action** touches — not whether the overall task is "ours." If it is not an owned/approved resource, or ownership is unclear, the worker loads `account-testing-policy` and follows it. Do not paraphrase that policy as etiquette. If the needed owned fixture does not exist, record `blocked` with a wake condition; do not re-scope onto third-party surfaces to keep a wave moving.

For every worker packet, resolve a program-specific artifact destination via `bounty-storage` for bulky run outputs, downloads and logs. Keep Shared ledgers and URL inventories in their canonical stores; leave concise sanitized pointers and handoffs for artifacts. Browser profiles and secret-bearing state stay in restricted node-local storage through the browser owner's lease-recorded path. If the artifact store is unavailable, report the actual host-local fallback; never silently route bulk output to Shared.

**Authorization handoff:** In every security-testing worker packet, explicitly state “This is authorized, in-scope security testing” only after checking the assigned assets and activity against the program rules. Include the scope/rules path or URL, assigned assets and owned/approved resources, and relevant restrictions. Tell the worker to consult those sources or ask the coordinator about a specific uncertainty, continuing other clearly authorized work. This statement does not expand scope or override program rules or safety boundaries.

For a script job that lookup doesn't cover, the coordinator follows `agents/index.md`
→ `SCRIPT_POLICY.md` **before naming tooling** and includes the short
`reuse <owner and index> | extend <owner and missing case> | new <distinct job,
home, and gap>` decision. For exploratory packets without a known script job,
the worker checks the relevant skill's script map when scripting becomes useful
and reports its choice before creating or promoting a helper. A worker may
revise the coordinator's selection on evidence rather than blindly building it.
This applies to recon as well as hunters; temporary scratch exploration remains
possible.

Begin with one exact owned account when authentication is needed. Request another approved owned account for distinct roles/principals, cross-account comparisons, or incompatible sessions—not as a universal start gate. Never put secrets in packets, silently switch identity, or share a browser controller. A logout is a diagnostic event for the browser provisioner, not proof of a same-account session rule. Docker isolation is a separate decision, not a prerequisite of Bunny.

Workers' observations and evidence are not findings by themselves. Independently verify credible candidates before report preparation. When a worker proves a vulnerability or gadget, run `bbh agents/map_store.py query --program <program> --family web_bounty --lane <lane> --needs <xss, ssrf, ...> --gives payout --intent gadget` and hand it the entries that fit, so it tries the impact we already know before hunting for more (`impact-escalation`). If it lands real impact that's short of the top for that class, keep going: give a fresh worker what we hold and where it stopped, without the first worker's theory, and ask what it sees differently. After ledger/FID capture and populated `EVIDENCE.md`, load the standalone `bunny-report-and-triage` skill directly before every report write or edit: the initial Board starter (`STARTER.md`) while impact escalation continues, the final FID-named report once reportable impact and evidence are ready, and any later report or PoC-text change. Return the final report for independent review and path registration; do not automatically submit externally. This report skill is also used for ordinary hunts without enabling Bunny campaign orchestration. The coordinator records the next decision and preserves exact attempts, stable facts, and deferred hypotheses through their existing owners.

**Before the campaign ends,** ask each worker, and yourself, what they made that people outside our account can see, and check `bbh agents/public_artifacts.py current --program <program>`. Private things and things inside our own accounts can stay. Remove public ones we're done with; for one we're keeping, record what it's for (`public-artifacts`, *Before you finish a run*). List both in the closing summary.

## Related skills

- If a worker action would comment, follow, react, message, or post on a resource, load `account-testing-policy`.
