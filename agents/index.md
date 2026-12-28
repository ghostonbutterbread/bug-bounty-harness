# BBH Agent Entry Card

For a BBH skill being authored or migrated that runs a repository-owned script,
use `bbh <repository-relative-script-path> ...`—for example,
`bbh agents/manual_hunter.py ...`. Do not add a checkout path or a
`HARNESS_ROOT` fallback: `bbh` resolves its own installed symlink and does not
accept a repository-root override. This makes the command run from the selected
beta or stable checkout. Direct Python commands are legacy and must be migrated
before use. See [`docs/bbh-launcher.md`](../docs/bbh-launcher.md) when authoring
or changing a runnable BBH skill command.

Use this as the compact runtime entry point for a Bug Bounty Harness agent.

For public, paid-program selection **before** an authorized target is chosen,
load `/program-finder`. A shortlist is not testing permission: once a program
is selected, the normal published scope and AI Policies gates below still apply.

1. Before any live action, load `general-security-testing-policy`, then
   `live-testing-policy`. Also load `resource-safety-policy` for every agent
   task: it governs local artifact search and processing, including when a
   broad corpus is legitimate but must be scanned with bounded, streaming
   methods. Load only the minimum ordered live-testing overlay(s) required for
   the next decision. Before running a bug-bounty script to investigate a
   target, load `/bb-script-rules` alongside the relevant BBH skill; find
   runnable scripts in that skill and its index, or search all of them by job
   with `bbh --find <words>` (it prints each path, purpose, subcommands and
   owning skill). `bbh --class <class> --program <program> --url <url>` lists the
   ones for one vulnerability class and the program's own, with the command for
   each; on a Bunny team, Bunny puts the ones that fit in your packet. To run
   everything that fits at once, use
   `bbh scripts/legwork.py run --program <program> --class <class> --url <url>`. What they find is a
   lead with an id: `legwork.py leads` lists the open ones, and `legwork.py
   verdict` says how one ended. Before assigning or writing
   a helper, load `/script-manager` and use `SCRIPT_POLICY.md`'s short
   reuse/extend/new decision when assigning a specific script job. For
   exploratory packets without known tooling, have the worker make that
   decision when scripting becomes useful, before creating or promoting a
   helper. Program-only maintained helpers are indexed in the resolved program
   lane, not the BBH launcher.
   Load `/data-store-guidance` early, before choosing persistent reads or writes;
   it is the store-ownership map: what each store holds and its owning skill.
   Before an unguarded intensive run — a new Docker container, large local scan,
   or parallel child-agent wave — check host memory with
   `bbh scripts/memory_guard.py check`. On `soft` or `hard`, stop the new run,
   clean up finished resources you own or clearly orphaned legacy items through
   their owning command while keeping actively used services, then wait with
   `bbh scripts/memory_guard.py wait --timeout-seconds 300` before retrying.
   Browser launches are already gated by `browser_provisioner.py`; follow its
   admission and cleanup route instead of pre-checking around it.
   Start scripts with `bbh`: it gives each one its own memory budget. A big job
   gets slower and still finishes; only a runaway is stopped, and it takes no
   agent session with it. If yours is stopped (`MemoryError`, `Killed`, exit 137),
   find out what grew before you run it again.
2. Authority order is published program rules and scope → AI Policies → BBH
   runtime mechanics. BBH does not override scope, account, rate, or impact
   decisions. To check a host or URL, run
   `bbh agents/scope_validator.py check --program <program> <host-or-url> ...`
   instead of matching `in-scope.txt` by eye: it applies the exclusions and lists
   the ones only you can judge.
3. Begin from the current user goal and a selected current surface. Look at
   the selected URL yourself first; then, before deep testing, run
   `bbh scripts/surface_packet.py --program <program> --lane <lane> --url <url>`
   (add `--location`/`--class` when known) for one compact view of stored facts,
   controls, coverage, open leads, and Attempts. For the broader current known
   surface, the derived Surface Index is available through `/surface-index`
   (`bbh scripts/surface_index.py brief --program <program> --lane <lane> --json`);
   use its `csp` query for exact raw CSP header observations
   (`bbh scripts/surface_index.py csp --program <program> --lane <lane> --host '<host>' --json`),
   and `packet --seed '<url-or-path>'` for one joined view (including raw CSP and raw
   control values, plus `loads_js_chunk` edges between JS chunks and the routes/pages that load them). Inspect a control card's exact `raw_control` with
   `bbh agents/controls.py show --program <program> --id <control-id> --json`; write it with
   `record --raw-control` or `--raw-control-file`. The index is read-only and its candidates
   still need live validation. At a concrete URL, feature, or
   component, also use a bounded MapStore Application Behavior query as an
   optional orientation map rather than rediscovering known input-to-consumer
   edges from scratch. Verify relevant edges live and
   explore beyond the map; absence means unknown, not safe. Do not preload
   broad prior leads, findings, or peer theory queues. For a live application
   hunt, consult `/live-map` for class-neutral browser/proxy and source/stack
   understanding of the relevant flow; use each view to inform the next. Do not
   wait for a complete map before following a strong lead, and keep explicitly
   offline work offline. When a current hunt needs to understand relevant JS,
   load `/js` and its `references/analysis-lens.md`; this analyzes the current
   question without starting a standalone JS campaign. The live-map runtime
   route map is distinct from MapStore's named, factual
   Application Behaviors; create/update a Behavior only from concrete URL
   observations through `/map-store`. Keep class-specific testing and lineage
   with the specialist lane. When a current lead is blocked on a concrete
   missing live observation (writer/source, DOM state/control, route trigger or
   chunk surface) you cannot obtain now, record or join a live need with
   `bbh agents/live_needs.py` for a coordinator-assigned looker or a later run
   instead of treating the surface as closed. Capture returned states with
   `bbh agents/dom_surface.py capture` or query them through `/surface-index`
   after ingestion.
4. Use `/hunter-loop` only for bounded orchestration; route each plausible
   selected surface to one specialist lane. When no signal exists, run an
   adaptive, class-appropriate live discovery sequence to establish or reject
   it; signal controls escalation severity, not permission to test.
   For a server-side execution question load `/rce` as the class entry; it
   routes mapping, primitive exploration, later consumers, stack research, and
   bounded validation. For a solo primary hunter needing distinct sidecars,
   load `hunt-orchestration-policy` for admission and `/hunt-orchestration` for
   BBH evidence and handoff mechanics; Bunny remains opt-in.
   For any potentially destructive proof, prefer a recreated, task-owned
   disposable local Docker/VM instance, preserve evidence, then remove and
   verify only its resources. Isolation does not authorize live impact; if a
   safe local reproduction is unavailable, stop and name the blocker.
   For an observed open-source component, version, and reachable feature, load
   `/vulnerability-patch-research` for concurrent CVE/diff research and its
   detailed disposable-local-proof reference.
5. `/data-store-guidance` describes store purposes; operational details stay with
   each store's owning skill.
6. For shared evidence, storage, projections, or secret-reference work, read
   `docs/bounty-core-evidence-and-secrets-workstream.md`: Bounty Core owns
   generic primitives; BBH modules own their domain semantics; raw evidence has
   one canonical source and projections are regenerated.
   If an agent observes an unsafe action, stop and contain it first; explicitly
   record a factual, non-secret incident with
   `bbh scripts/safety_incident.py --program <program> --lane <lane> --profile <absolute-path-to-context/target_profile.json> record --producer <producer> --run-id <run-id> --category <category> --severity <unknown|low|medium|high|critical> --action <action> --subject <subject> --impact <impact> --containment <containment>`.
   Add `--no-notify` to persist without delivery. This is agent reporting, not
   automatic interception or comprehensive coverage; see
   [`docs/bbh-launcher.md`](../docs/bbh-launcher.md).
7. Include the selected policy chain, one BBH lane, evidence pointers, exact
   stop condition, and account/browser lane only when required in every child
   packet. After recording a proven FID, resolve the frozen `report_dir` from
   the ledger (`reports/<FID>-<initial-vulnerability-slug>/` for new findings,
   with `reports/<FID>/` still valid for historical packets). Fill its
   `EVIDENCE.md`; load `impact-escalation` and its available matching class
   overlay to investigate material application-impact chains under the live
   policy chain, then reconcile verified effects into that same FID and
   evidence packet. A missing overlay does not invent impact or delay the
   initial capture. Load the standalone `bunny-report-and-triage` skill
   directly before every report write or edit: the Board `STARTER.md`, the one
   FID-named final report, and any later change to a report or its PoC text.
   If it is unavailable, stop rather than using a deprecated BBH writer or
   inventing another final file.
   After independent review, register the existing final path with `agents/finding_report.py`;
   registration does not submit. Do not generate a rough `REPORT.md` or a
   competing `SUBMISSION.md` for new findings. Do not delete or replace
   older packet files. A targeted report revision keeps every proof
   value, negative control and reproduction step, and that skill decides
   when to bring the structure up to the current template (archiving a copy
   first). Any PoC, including an inline `curl`, loads `poc-tooling-policy` and
   `triager-first-poc-authoring` in the same package as the report; finish
   them together.
   Live execution remains governed by the policy chain above.
   When security testing needs a browser, use `/chromium-test` and request it
   through `browser_provisioner.py` on the browser node. Its default `--proxy
   mitm` starts a task-owned listener, imports its CA before Chrome starts, and
   gives the agent its own traffic; release the browser, then finish the task
   proxy after any direct replay. Do not launch `chromium_test.py` directly or
   silently fall back to Caido/shared 8080. Ordinary, non-security web browsing
   uses Hermes's managed browser provider without this provisioner or MITM.
8. Do not use remote-pi peer coordination by default. Use the owning
    provisioner directly (including browser provisioning), without peer lookup
    or broadcast. Only if the operator explicitly asks you to contact another
    agent, first load `pi-cordinator`; then load upstream `agent-network` for
    transport before `/remote-pi`, `list_peers`, inbox/replies, or `agent_send`.
    Keep that exchange resource-only and never disclose the vulnerability.

See the selected skill for commands, evidence requirements, and runner details.
