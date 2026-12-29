# Bunny team dispatch

Spawn the subagents needed for the campaign and let them work. Use the current harness's ordinary subagent tools; do not build or require a harness-specific adapter. Give each worker its role, scoped task, applicable skills, and evidence destination. Packets include the named load list and standing ownership question from `bunny` shared boundaries, in the *Worker packet* format below. Have each worker read the canonical role file and applicable skills before acting. Role files are in the selected BBH checkout at `agents/bunny-<role>.md`; a role name alone is not the instructions. Do not substitute a generic implementation worker.

**Fetcher-family spawn gate.** Before spawning `bunny-hunter` onto a URL-fetch / SSRF / preview / ingest / webhook / oembed / upload-from-url surface, read the campaign record's family→steward map. An **open** family stays on that map until it is evidence-closed; an ended process does not clear it. If the packet matches an open family and that steward is still interactable, **do not spawn**; steer it or wait for its checkpoint. Compaction rotation does not spawn while the steward is live. If the packet matches an open family and the prior process has confirmed exit or otherwise ended, spawn either a **successive bounded segment** of that steward (same role, same family, predecessor stream cited, packet “continue this family at discriminator D”) or a **compaction successor** that inherits the family lease (packet must name compaction successor). Neither is a greenfield hunter. A steward that is not interactable and has no confirmed exit is not process-ended; inspect status and steer. Spawn a **greenfield** hunter only when the packet says why this is a new family or independent verification. Family identity is owned by `bunny-collaborative` fetcher-family stewardship.

## Worker packet

Audits show workers load the skills their packet names and little else, and
load a short list fully but a long menu only partly. So every packet that
assigns a class or surface carries these lines; an offhand packet uses the same
lines without a mode skill.

- **Load first:** `general-security-testing-policy`, `live-testing-policy`, the
  role's mode skill (`bunny-collaborative` when collaborative), then for each
  assigned class its set from `agents/class-skills.json` in the selected
  checkout (`bbh --root`): the `policy` entries, the `technique`, and the
  `lanes` entry whose signal the surface already shows (XSS on a client-side
  sink: `injection-testing-policy`, `xss`, `dom-xss`). Name each skill in
  backticks so an audit can compare. A class's `situational` skills and
  conditional policies such as `captcha-policy` go on a **Load when you hit**
  line, never in Load first.
- **Read first:** the references, technique packs, or situational skills that
  already fit what you know about this surface (from What we know, a recon
  catalog, or a prior checkpoint), two to four, each with the signal that
  earned it. Pick them from the situation rows of the assigned class skill,
  which the coordinator loads itself before the first packet: its lane or technique-pack list, or its next-question table, where an observed
  signal points at a `references/` file or a skill. A signal from another class
  uses that class's skill. Write each in backticks as
  `<skill>/references/<file>.md`, which the worker opens in that skill's own
  directory (where it loads the skill from, BBH or AI Policies alike), or as a
  skill name; or write `none yet`. Workers read what their packet names (a reference named in the
  verifier's role was read in 21 of 21 runs) but act on a "read X when Y" line
  in a skill they loaded about 3% of the time (transcript audit, 2026-12-10),
  so a reference that fits is handed over, not left for the worker to recall.
  A situational skill whose obstacle the surface already shows moves here from
  Load when you hit.
- **Scripts to start with:** the one to three scripts that suit this page, from
  `bbh --class <class> --program <program> --lane <lane> --url <page>` (`bunny`, *Hand out
  scripts with the packet*). For each, say what it does, why you'd try it here and
  the whole command, ready to run. For one of the program's own helpers, read it
  first and write its command out, because the lookup only knows where it is. Name
  the script: "ask me for more" doesn't
  work, because a worker can't ask for what it hasn't heard of. Of 29 hunters who
  could have used one script, the 27 whose packet didn't name it never ran it
  (transcript count, 2026-12-26). End the line with the lookup itself, so the
  worker can find another.
- **Script results:** what we already know, pasted from
  `bbh scripts/legwork.py run ... --quick`. Keep the lead ids and the line on how
  to give a verdict. Leads are places to start, not a list to work through, so
  say so if you point at one.
- **Unlocked:** at the top of the work order, the program's complete gadget
  chains for the packet's class and host, from `unlocked-chains` in the script
  results (by hand: `bbh agents/map_store.py unlocked
  --program <program> --family <family> --lane <lane> --class <class> [--host
  <host>]`), one line per chain first. Each names the waiting gadget and what we have that feeds it
  (a gadget, finding or bypassed control). The hunter works these before
  close-to-bug gadgets and leads: re-observe each step, confirm
  `grants`/`requires` in the real actor, origin, and consumer, prove the joined
  chain, and record how it ended with `map_store.py chain-result` (`proven`, or
  `dead` with what would reopen it); a word match is a candidate, not proof. A
  `folded` entry is several guesses that share one missing host: settle that host,
  don't work them one by one. Put the list (or `none`) first in the packet.
- **Missing gadget:** before reporting a missing capability or parking, run
  `bbh agents/map_store.py query --program <program> --family <family> --lane
  <lane> --gives <capability> --class <class> --intent gadget --json` (host-aware
  with `@host`; chain queries default to live gadget statuses, `--status`
  widens; `--needs <capability>` finds waiters it would unlock) and report its
  `supply.have` as `suppliers: ...` or `suppliers: none` with the missing link;
  `supply.converters` only give it once something feeds them. A supplier we have
  on the right host that completes a waiter's needs group means the chain is
  already unlocked; a supplier on the wrong host or for one term of a
  multi-term group is only a lead. Only no live supplier calls for a bounded
  subagent search for the gadget.
- **What we know:** the MapStore query for the leased surface (target-specific
  behaviors and prior negatives; gadgets come from the unlocked and close-to-bug
  queries below) and any technology research already recorded for the stack (a
  program `/docs` entry or ResearchMap card), or "none recorded". Skills carry
  general method; MapStore and research carry target-specific tricks.
- **Duplicates:** how deep to start here, from your `impact-fit-policy` read
  (*Duplicates set the depth*). Keep it to three short parts: how crowded this
  class is on this surface, with the numbers and the date they were taken (not
  the day we pulled them); what's probably taken, marked as a guess unless a
  disclosed report or our own duplicate shows it; and the control or setup to
  start at. Count the bugs, not the reports: sixty reports of one XSS is one
  taken spot, and the rest is still open. A program total tells you how busy the
  program is, not this class, so the class is still unknown. So is a feature
  newer than the counts. Unknown means go wide first, then deep. None of a class
  on a heavily hunted program usually means hard, not open. The line only sets
  the depth. The worker can still try the easy spot, and an easy find still gets
  logged, with `Duplicate risk` and a reason in the finding note, next to how it
  reaches the victim and what the attacker ends up with (`manual-hunter`, *Say how
  it's used*).
- **Lead switch:** a lead that takes the worker into another class: look that
  class up in `agents/class-skills.json` and load its set before testing it.
  Off-goal discoveries still route to MapStore, the Hypothesis Ledger, Leads, or
  Findings as before.
- **Chains:** when a primitive (for example self-XSS) needs another class to
  land (IDOR, CSRF, cache), load `impact-escalation` with the class overlay
  (the table's `escalation`) and the other class's set. Chaining across classes
  is expected, not off-scope.
- **Controls:** every hunter packet carries the Controls line below, word for word. Workers whose packet
  named control cards filed one 14 of 14 times; with a silent packet, 19 of 54 (transcript audit,
  2026-12-15).
- **Helper commands:** write every BBH helper as `bbh <repo-relative-path> ...`,
  copied verbatim from its owning skill or doc: `bbh scripts/goal_router.py`, not
  `agents/goal_router.py`, and never a bare python3 run of the script path, which
  cannot import the pinned `bounty_core`.
- **Skills loaded:** the worker lists the skills it actually loaded and the
  Read first references it read in its first checkpoint (offhand: its report).
  The coordinator compares that list with Load first and Read first; in collaborative mode it steers a missing load before more
  live work, in offhand it records the gap with the result. `agent-audit`'s
  `run_timeline.py` shows the same comparison per subagent.
- **Scratch:** the worker's own directory, `<scratchpad>/<worker-name>/`, with
  a worker name unique in the campaign. Subagents of one session share the
  coordinator's scratchpad, so siblings writing `cdp.py` or `att.py` at its root
  overwrite each other mid-run and one lane's helper silently drives another
  lane's browser. The worker writes helpers and temp files only under its
  Scratch directory, never at the scratchpad root. It does not run a scratch
  file it did not write this run, and it records Attempts with
  `bbh scripts/append_attempt.py --json ...` rather than a shared recorder
  script. A helper that finds its input missing or changed fails loudly; it
  does not no-op.
  Raw header dumps (`curl -D`, `-i` or `-v`) stay in Scratch too. A header
  dump saved to a shared evidence directory goes through
  `bbh skills/proxy-curl/scripts/mask_headers.py` first. It masks cookie and
  authorization values, URL query and fragment values, and secret-named
  headers, including on curl `-v` `* ` lines; it does not scan bodies or
  unrecognized header names, so anything else stays in Scratch.

```text
Role: bunny-hunter · Mode: collaborative · Class: xss
Surface: https://app.example/search?q= (the router writes q into innerHTML)
Unlocked: "OneConnect token theft to ATO" (needs xss@*.acme.test + one-click, gives ato) supplied by
  "PRAS widget XSS" (gives xss@pras.acme.test, host-confirmed) — prove this chain first; or none
Load first: `general-security-testing-policy`, `live-testing-policy`, `bunny-collaborative`,
  `injection-testing-policy`, `xss`, `dom-xss`
Load when you hit: a CSP → `csp-bypass`; a Cloudflare block → `cloudflare-xss`; a CAPTCHA → `captcha-policy`
Read first: `xss/references/technique-packs/sanitizer-library.md` (recon: DOMPurify 3.1.6 in the search bundle)
Scripts to start with: run these in the background and work by hand meanwhile. They're a head start, not a checklist.
  niche-xss: attacks an offline copy of the page from the odd sources (pollution, clobbering, messages, API fields). The
  results are drawn by script here, so I'd start with it:
  bbh scripts/legwork.py run --program acme --class xss --url "https://app.example/search" --job niche-xss --har <file>
  custom-check: once you've pulled a sanitizer out of the code, it says what gets through:
  bbh scripts/legwork.py run --program acme --class xss --job custom-check --with code=<file> --with call='clean(input)'
  Want another? bbh --class xss --program acme --lane web --url "https://app.example/search"
Script results: (pasted from bbh scripts/legwork.py run --program acme --class xss --url "https://app.example/search" --quick)
  After you try a lead: bbh scripts/legwork.py verdict ID worked|failed|blocked|dropped --program acme --lane web --why '...'
  close-to-bug: 2 open, 1 settled. [4d32339f] Cached CSP nonce is shared across users. NEED html-injection@app.example
  ranked-leads: 1 open. [7b9cd43e] Import name in the admin list; weak-points: the sanitizer is soft
What we know: bbh agents/map_store.py query --program acme --family web_bounty --lane web \
  --url "https://app.example/search" --surface xss --intent dedupe; research: none recorded
Duplicates: crowded, 3 known XSS / 60 duplicates on app.example (2026-12-03). Probably taken (guess): plain
  reflected XSS in URL params. Start at: the DOMPurify config, then the CSP. Depth only: an easy find still
  gets logged, with its Duplicate risk and why, the attacker path, and what the attacker ends up holding.
Lead switch: another class → look it up in agents/class-skills.json and load its set before testing it.
Chains: a primitive that needs another class → `impact-escalation`, `xss-escalation`, and that class's set.
Controls: a control that stops a test gets logged on the Attempt, whatever the class: "control", "verdict",
  "bypass" (immediate|chain|unknown), "next" for a chain hop, "unsure": true if you can't tell; the Attempt's
  vuln_class tags it (general-security-testing-policy, *Control capture*). A CAPTCHA, challenge page or 429
  is a blocker, not a control.
Scratch: <scratchpad>/hunter-xss-search/ (yours alone; never write at the scratchpad root)
First checkpoint: list the skills you loaded, the Read first references you read, and the scripts you ran (or why not).
```

## Before dispatch: check the packet's premises

A worker treats its packet as true, so a stale or unopened premise costs a whole
segment. Before sending a live packet (collaborative or offhand), the
coordinator checks:

- **Known blockers.** Run `bbh agents/blockers.py --family <family> --lane <lane>
  check --program <program> --subject "<exact operation>" --test-scope
  "<class>:<surface>"` (family and lane go before the subcommand) and put the
  result in the packet (`Known blockers: none`, or the matching record and its
  unblock condition). Clear a matching open blocker through normal remediation,
  or freshly re-verify it, before dispatching onto it; a brief that says "fixed"
  is not re-verification. Mid-run checks stay optional for workers (`blockers`).
- **Request shape with the endpoint.** A packet that cites an endpoint also
  points at a captured request (a
  `skills/chromium-test/scripts/proxy_store.py query` record or a MapStore
  entry) or lists its method, content type and field names. Rate-capped auth
  endpoints matter most: some answer a wrong field name with 200 and a generic
  failure flag, which looks exactly like a failed sign-in.
- **Readable mailbox for mail-dependent tests.** Before assigning reset, OTP,
  magic-link or invite tests, confirm from the account record that the
  account's mailbox is agent-readable under `email-access-policy` and not leased
  to a sibling lane. Otherwise mark those tests operator-relayed in the packet,
  or move them to an account whose inbox the worker can read.
- **Every pointer opened.** Open each script, campaign-note section, MapStore
  entry, Attempt stream, Coverage row and Read first reference the packet cites; one that does not
  resolve, or resolves to something else, is fixed or dropped, never sent. Name
  reused scripts on a **Reuse:** line as a repository- or lane-relative path plus
  a one-line purpose (`Reuse: skills/xss/scripts/<name>.py — <what it does>`),
  never a bare filename that can collide.
- **Mapper handoffs read back.** Before reassigning a mapper's card, confirm its
  stream holds attempts (`test -s <lane>/attempts/_runs/<stream-id>/attempts.jsonl`)
  and that `bbh agents/coverage.py brief --program <program> --family <family>
  --lane <lane> --class-name <class> --host <host>` lists an item whose `run_id`,
  or one of whose `sources[].run_id` values, is the mapper run (a later
  re-mapping overwrites `run_id`, so an earlier mapper shows only in
  `sources`). If either is missing, the handoff is unackable as written:
  send it back to the mapper to write, or record the gap and have the next
  worker re-derive the mapping, rather than citing records that do not exist.
- **Artifact route named.** A mobile or APK packet says how the worker gets the
  APK (owned emulator Play install plus `adb pull`, or a leased browser) and the
  coordinator confirms that route exists on the worker's host first
  (`android-adb` `references/apk-acquisition.md`); with neither, the slice is
  blocked, not a mirror-scraping run. The packet also gives the app version and
  the day it was checked against the store (`apk-testing`), or why the
  hunt is staying on an older build.
- **Finding state quoted, not paraphrased.** A packet that asserts a finding's
  state (unsubmitted, duplicate, triaged) quotes the `status` and `submission`
  fields verbatim from `bbh agents/me_ledger.py get --program <program>
  --family <family> --lane <lane> --fid <FID>`, and the worker re-reads that
  record before acting on it.

## Team communication

- Bunny talks with recon.
- Bunny talks with the hunter.
- Recon and the hunter talk with each other.
- Either worker can ask Bunny for direction, another place to investigate, or
  operational help without waiting for the other worker.
- Recon and the hunter exchange relevant discoveries and follow-up questions.
  Put the details in the existing evidence stores and pass a concise reference.
- If the harness cannot deliver a direct worker-to-worker message, Bunny relays
  that same message. When a worker asks for a handoff, relay the actual message
  promptly and verify the exact evidence pointer; report a missing pointer rather than
  substituting a different observation. Say that it was relayed; do not call the
  relay direct. The recipient chooses its own investigation.
- **Under Claude Code, address `main`.** A subagent's `SendMessage` resolves
  only `main` (the coordinator's conversation); the coordinator's role name or
  a sibling worker's name returns "no agent reachable", and subagents have no
  `ListAgents`. So in a Claude Code campaign the packet says
  `Checkpoints: SendMessage to "main"; peer messages go through the coordinator
  relay` instead of granting direct peer messaging by name, and the coordinator
  relays recon-hunter messages as above. A worker whose send fails retries it to
  `main`; it never treats a failed checkpoint send as done or skipped.
- Workers do not allocate other workers or transfer scope, ownership, or
  authority by talking to each other.
- In explicit offhand mode, use ordinary scoped workers under `bunny-offhand`.
  Do not launch these collaborative role files or require a collaboration
  protocol.

For browser-dependent assignments, Bunny selects the policy-permitted browser
tier before dispatch. For a supported Bunny-owned team browser on the same
trusted browser node as the worker, Bunny issues `team-grant` only at a safe
checkpoint and sends its **private reference** to the exact worker/run through
the trusted worker packet. The worker does not call the provisioner; its
Chromium Test wrapper uses `team_browser(reference, worker, run)` to attach and
disconnect; the packet contains no raw CDP URL. A worker on another host or
without that wrapper does not have this direct-control route.
Bunny reads `team-status` for the granted worker and adapter activity without
asking the worker whether it is done. A quiet adapter is not release: after the
worker's natural completion or a verified handoff checkpoint, Bunny calls
`team-return` on its exact reference before granting another worker. If the
route cannot grant or return safely, retain the owner-driver relay or queue the
browser-dependent slice; do not release and re-provision merely to take turns.

A worker's displayed name is not proof that it loaded its role and skills.
Give it the canonical role and the selected checkout's `bunny-collaborative`
paths, and have it read both before any target action. Verify the effective
model/provider and applicable approval gate before live work. If those gates
cannot be verified, use a suitable worker route or stop before target actions.
Check the actual reads.
When the worker can pause and continue, have it
report readiness and wait for Bunny's go-ahead. For a completion-only worker,
inspect its returned transcript and report any unverified read; do not
claim Bunny confirmed it before the action. If it cannot be resumed, continue in
a bounded follow-up with its evidence rather than pretending it was steered.

For collaborative hunter/recon packets, name the current session's compaction
count and source (or `unknown`), and request a checkpoint when it changes.
After the second compaction, prepare the pointer-based handoff; by the third,
use `bunny-collaborative`'s fresh-worker rotation and confirmed-exit/ACK gate.
A replacement packet carries the outgoing worker's verified references and
remaining limits, not its entire conversation. This does not apply to offhand
workers or require a harness-specific monitoring adapter.

Every hunter packet first names the program's unlocked chains for the packet's
class and host (`bbh agents/map_store.py unlocked --program <program> --family
<family> --lane <lane> --class <class> [--host <host>]`); the hunter
works those first, proving each supplied chain before anything else in the
packet. Next the packet names the program's `close-to-bug` gadgets (`bbh
agents/map_store.py query --program <program> --family <family> --lane <lane>
--tags gadget,close-to-bug --intent gadget`); the hunter works those on its
class or surface before its leads, running each one's remaining link and
clearing or keeping the tag as `map-store` says. Then it names the ranked leads
for the packet's class (`bbh agents/leads.py search --program <program> --rank
--class <class>`), best first; the hunter works those that touch its surface
before fresh mapping there, and leaves a backlog lead on another class or
surface for a broad run.

When a worker's gadget write reports a newly unlocked chain, or a worker
reports a missing capability with no live supplier (`suppliers: none` from a
host-aware query), the coordinator may spawn
one bounded `bunny-hunter` (for the supplied chain) or `bunny-recon`/`bunny-hunter`
(for the missing gadget) with that exact capability, class, host/scope, observed
candidates, stop condition, and the MapStore `write --needs/--gives` return
contract, or steer an existing worker when it already owns the surface. Put any
newly unlocked chain at the top of the next packet. Workers do not allocate
other workers.

A census or fingerprint stop rule (for example "edge 403 = unreachable, no
retry") governs that census traffic only. A hunter packet that covers such a
host carries the gate as a lead for `/403` with its census classification,
never as closure, and names high-value gates (admin, internal, staging, hook,
gateway) ahead of open low-value surfaces.
