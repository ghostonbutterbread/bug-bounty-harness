# BBH Repository-Local Script Policy

Status: active
Owner: BBH maintainers

This is the repository-local script policy discovered through the shared
`script-manager` skill when creating or maintaining scripts. It owns BBH script
placement, indexing, and maintenance conventions. Shared safety, authorization, scope, and lane rules still apply. Repeated actions or
generic behaviors should become a script or extend an existing one; a single
one-off step that will not recur can be done directly. Generic when-to-script
judgment belongs to `script-manager`; this file owns BBH placement, indexing,
and maintenance.

## Discover Before Creating

Before a coordinator assigns tooling or a worker creates it, load `script-manager`
and name the job's input, output, program boundary, and whether it is a command
or a component of an existing runner. Search every BBH script by job first:
`bbh --find <words>` (for example `bbh --find diff json snapshots`) prints the
path, what it does, its subcommands and the skill that owns it; `bbh --list`
prints them all. It is generated from the checkout, so it includes the
`agents/` command-line tools that have no index of their own. Then read the
owner's record in [`scripts/README.md`](scripts/README.md) or
inspect the nearest skill-owned `scripts/README.md`, established `agents/`
modules, and the resolved program lane's `scripts/README.md` when present.
Select an existing owner before proposing a new path. If an indexed script does
the job, run it with program-specific inputs; do not copy it into the program.
If its responsibility matches but a case fails, extend or repair that owner
with the triggering fixture and false-positive checks. A new module of an
existing runner is often better than a competing command. Do not create a
scratch replacement for maintained behavior.

When a coordinator assigns a **specific script job**, record one short packet
decision: `reuse <owner and index>`, `extend <owner and missing case>`, or
`new <distinct responsibility, home, and gap in existing owners>`. If the job
is exploratory and its inputs or tooling are not known yet, ask the worker to
check the relevant indexes **when scripting becomes useful**, then report its
choice before creating or promoting a helper. The worker may revise a packet
choice on evidence; this is not a ban on exploratory scratch code or a
substitute for runtime judgment. A run-local experiment stays scratch until
promotion is reviewed. Repeated program-only utility belongs in that program's
indexed script home; a generally useful pattern belongs in a BBH owner, not
copied into several programs. When a run finds a reusable mechanism discovered
on one program (for example XSS sink patterns or a parser behavior), extend the
owning class/skill script so later programs inherit it; keep only genuinely
program-specific inputs or adapters in the program lane.

For **new program-lane Python scratch scripts**, use the indexed
`bbh scripts/scratch_scripts.py` helper (`create`, `describe`, `list`, `run`,
`promote`; see `scripts/README.md`). It keeps a short candidate index at the
resolved lane's `scripts/SCRATCH.md` and a per-run README under the existing
Shared `working/_runs/<run-id>/_scratch/scripts/` path. Supply a description
at creation and update it with `describe` when the purpose changes. Discover
and inspect indexed candidates before reuse; indexing does not review their
code. The `run` command records one invocation event and exit status, so its
displayed count excludes direct launches. `promote --to bbh` is a proposal for
the normal feature/review/integration lifecycle; a reviewed program-only script
may be copied into the program's maintained `scripts/` home with its review and
verification receipt. Do not silently promote a scratch script over a mature
BBH owner.

Multiple cohesive scripts are encouraged when they perform different jobs, have
different interfaces, or need independent tests and lifecycles. Do not force
unrelated behavior into one giant script merely to reuse a filename.

## Placement by Owner

- **BBH infrastructure or cross-skill harness helper:** `scripts/`.
- **Vulnerability-class helper:** `skills/<skill>/scripts/`, such as
  `skills/xss/scripts/`. An existing capability owner such as Recon also keeps
  its focused helper in that skill's `scripts/` directory.
- **Per-program, per-control offline harness bundle (for example
  `<lane-root>/xss/harnesses/<control-id>/`, where `<lane-root>` is the
  resolved lane root from `bounty-storage`): evidence/fixture, not a BBH
  script.** It is indexed by the owning lane's `harnesses/README.md` and
  control card, not `scripts/README.md`; promote generalized runner logic
  through this policy, and discard stale one-off bundles.
- **Program-specific helper whose program has a BBH skill and whose behavior is
  owned by that skill:** `skills/<program-skill>/scripts/`. A local utility that
  is not part of that skill's interface follows the program-only route below.
- **Recurring program-only helper not owned by a BBH program skill:** the resolved
  program family/lane's `scripts/` directory in Shared, with a local
  `scripts/README.md`. Resolve the lane through `bounty-storage`/the storage
  resolver; do not guess a `web` path or use cwd. Keep only small, reviewed,
  non-secret code and index entries there; large dependencies, raw inputs,
  outputs, and credentials belong in their separately governed stores. Run
  these by their resolved path, not through `bbh` (which dispatches only
  repository-owned scripts). Preserve the tested revision/hash and review
  evidence in the index before treating one as maintained. When it becomes
  cross-program, move its implementation to the appropriate BBH owner and
  update/remove the program entry instead of copying divergent versions.

  The selected lane's `context/target_profile.json` contains `canonical_root`
  (the resolved lane root), `program`, `family`, and `lane`; use the already
  selected profile, not a path guessed from cwd. For example, with `PROFILE`
  set to that profile's path, this read-only lookup finds the index:

  ```bash
  script_index="$(python3 -c 'import json,sys; from pathlib import Path; p=json.load(open(sys.argv[1])); print(Path(p["canonical_root"])/"scripts"/"README.md")' "$PROFILE")"
  # Read the selected entry before running its documented command.
  ```

  A documented Python helper in that directory can be invoked as
  `python3 "$(dirname "$script_index")/helper.py" --help` after checking the
  index and the tested revision; do not use the `bbh` repository dispatcher.
- **Abstract reusable bug bounty tool with no existing class, capability, or
  program owner:** `skills/bounty-tools/scripts/<category>/`. Reuse an existing
  responsibility category; if none fits, create one narrow lowercase kebab-case
  category and index rather than using `misc`, `general`, `other`, or the
  top-level Bounty Tools script directory. Executables live directly in the
  category directory, not in nested subdirectories.
- **Importable harness runtime implementation:** the responsibility-owned
  package under `agents/`. New argv-oriented standalone helpers use one of the
  script homes above. Legacy entrypoints and existing cross-skill imports from a
  skill script directory are not moved automatically and must not be copied as
  the pattern for new shared modules.

New scripts must follow the selected repository lane and use repository-relative
paths. Do not hardcode a developer checkout, host, username, transient run, or
provider-specific runtime path.

## Index Contract

Every directory that owns executable scripts has a `README.md` containing the
script names, purpose, invocation or inputs, mutation boundary, verification,
owner/scope, last verification date, and coverage limits when heuristic. The
root [`scripts/README.md`](scripts/README.md) indexes BBH-wide helpers and links
every skill-owned script index. A program-lane index is local to that program,
not a link in the BBH-wide index. For a maintained Shared program script, also
record a non-secret revision/hash and review pointer so later agents can tell
which code was checked. An unreviewed scratch file is not an indexed tool.

`skills/bounty-tools/scripts/README.md` owns the category catalog for abstract
bug bounty tools. Category directories contain the actual scripts and their
complete local records; executable files do not live directly in the Bounty
Tools script root. Each populated category has exactly one canonical catalog
entry: `- [Category name](category-name/README.md)`. The catalog contains no
alternate, stale, titled, angle-bracket, or non-index category links. When no
categories exist, its Categories section contains exactly
`No categories are currently registered.`

The Bounty Tools catalog is fixed discovery metadata: it contains only its
title, plain-code policy pointer, one `## Categories` section, and either the
empty sentinel or canonical category entries. Extra prose, headings, and links
are prohibited from that file. This intentionally keeps validation independent
of general Markdown parsing.

When adding, renaming, moving, or removing a script, update the nearest index in
the same change, and `agents/legwork.json` with it. That table says who runs each
script in a hunt. If yours can look at a page, a capture or a folder and come back
with leads, add a job, and `bbh --class` offers it for every class it fits; otherwise put it
in the group that fits, with a row in `by_hand` if someone starts it to test an idea. A program's
own helper needs neither: `bbh --class <class> --program <program>` reads the lane's `scripts/` folder,
so give it a first line that says what it does and for which class. Say under the job's `leads` how to pick its leads out: a JSON
report with a list of findings needs only that, and each one then gets an id, what's
missing, what to do next and a verdict. `tests/test_legwork.py` and
`tests/test_script_leads.py` fail until you do. An index is discovery metadata, not proof that the script is
exhaustive or correct.

## Coverage-Preserving Resource Safety

For BBH inventory, crawl, extraction, and analysis scripts, follow the shared
`script-manager` coverage contract: define a scoped input snapshot or discovery
stop condition, preserve discovered and pending work, and report partial runs
honestly. An open-ended crawl must not expand beyond authorized scope or claim
completion merely because a depth, page, or JS-count budget stopped discovery.
Heuristic static seeds remain non-exhaustive even after every discovered item
is processed.

Apply `resource-safety-policy` to memory, CPU, output-filesystem free space,
and finite per-attempt network calls. Preserve BBH's applicable scope, rate,
cleanup, and evidence rules. A resource pause or failed request must leave a
retryable checkpoint; no batch limit or whole-run speed deadline should silently
remove a scoped item from the run.

### Every item, but never all of it in memory

This is an explicit behavioral requirement: one script that kept growing has
taken down every agent session on the machine at once.

- Read and write in pieces. Go through a file line by line, page through a
  database query, and write results as you go. Memory should stay about the same
  whether the input has a thousand rows or ten million.
- Don't use `read_text()`, `.read()`, `json.load()` or `fetchall()` on something
  whose size you don't control, and don't collect a whole corpus in a list.
- Check that an input is a regular file before you read it. A device, or a huge
  file without line breaks, never gives a line reader its first line.
- Treat memory like a rate limit: how much a script holds at once is limited,
  how much work it does isn't. `bbh` gives each script a RAM budget. Past it the
  extra goes to disk, so a big job gets slower and still finishes. A script that
  fills that too is stopped alone, and that run is incomplete.
- All scripts share one pool (`bbh scripts/memory_limit.py show`). When it's
  nearly full, a new script waits up to a minute for room.
- `memory: X held 1800 MB at its peak` means X probably loads its whole input.
  Make it read in pieces; `bbh scripts/memory_limit.py report` lists the worst.

### Pace bounds volume; item counts do not

This is an explicit behavioral requirement because it is mechanically checkable
and because the loss it prevents is invisible at runtime: a run that scanned 15
of 300 JS files reports success in the same words as one that scanned all 300.

- A BBH script must not ship a built-in cap on how many items it discovers,
  requests, tests, reports, or ingests. That includes a `[:N]` slice of a
  discovered list, a default `--limit`/`--max-*` that drops work, a payload or
  wordlist truncated to its first few entries, and an API page size left below
  what the API will return. Page through the whole result set instead.
- A count budget is allowed only as an opt-in flag that defaults to off (`0` or
  `None`). When a budget stops a run, the script records the unprocessed items
  in a retryable artifact and reports the counts and stop reason, so "nothing
  left" is distinguishable from "never looked".
- Bound request volume with pace. Any high-volume request loop must be paced
  through `agents/rate_limiter.py`, not a bare `sleep`, so the loop carries
  429/`Retry-After` backoff and a per-host bucket. `DEFAULT_TARGET_RPS` (15)
  carries the `bounty-tools` ceiling for a program that publishes no limit, per
  host or app area -- per host means per host: a limiter's per-host bucket
  carries the whole configured rate, and its global bucket bounds the total
  across hosts. `DEFAULT_PAYLOAD_RPS` is also 15: a stable payload loop may use
  the ceiling, signed in or not. State-changing and fragile flows pass a lower
  rate, starting at 1-3 rps, and can raise it from there as they see fit. A
  published program limit always wins over both. Pacing a loop is not optional
  once its cap is removed. The program's own limit is kept for every script by
  `scripts/pace_requests.py`, in the queue all agents share, so a script never has
  to look it up; the limiter is for backoff and lower rates. A third-party API is paced by its own published
  quota (`create_api_limiter`), not by the target pace.
- These are not item caps and remain correct: a byte or character cap on one
  response body or stored field, a concurrency cap, a timeout, a loud refusal
  for an input too large to process, and a documented crawl stop condition for
  generated or infinite paths. A prompt or display sample is also fine when the
  full set stays in the artifact and the text says `showing N of M`.
- A query or paging default must expose the total, an offset, or a next-page
  cursor, so a caller can reach every row.

## Manager and Other-Agent Maintenance Boundary

Hermes is the repository manager and may edit code, skills, and policies within
the authorized task. Existing scope, protected-file approval, review, and
lifecycle requirements still apply; the scripts-only boundary below limits other
agents' maintenance authority, not Hermes's manager role.

Other agents may implement scoped scripts under an explicitly authorized
script-maintenance task. They may change:

- canonical scripts in the homes above;
- directly associated tests and fixtures;
- associated script map/index entries, freely maintained within the existing
  repository `docs/`, `references/`, or skill-local README layout, including
  every required ancestor inventory entry, such as the Bounty Tools category catalog
  and root `scripts/README.md` link;
- add a pointer to the script map at the bottom of the owning skill's main
  `SKILL.md` only; no unrelated body edits are allowed;
- the branch-local integration dossier.

Creating a script MUST update its map in the same change.

Except for that pointer addition, other scripts-only maintenance agents must not edit
`SKILL.md`. They must not edit `SCRIPT_POLICY.md`, `AGENTS.md`, prompts, other
policy documents, stable/main branches, repository settings, or unrelated code.
Route broader code changes as proposals and broader skill or policy changes as
skill seeds to Hermes. Map/index authority covers associated entries, not
unrelated normative prose. Normal branch, test, independent review, and release
guidance still applies.
