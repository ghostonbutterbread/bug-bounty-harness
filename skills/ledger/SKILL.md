---
name: ledger
description: Coordinate BBH findings, prior-proof checks, and report handoff.
---

# BBH Ledger

Use this skill for the Bug Bounty Harness ledger and its adjacent durable hunt
records. It owns finding deduplication, not mapped-versus-reviewed coverage, and the
canonical artifact locations. It isn't for session briefings (use `atme` for a
concise “what are we working on?” summary) or non-BBH project status.

## When to Use

- A manual hunt needs its program/lane storage context.
- Before recording a candidate finding; use `/coverage` to mark an explicitly reviewed surface.
- When importing a real finding into BBH's report pipeline.
- When writing target-specific handoff, hypothesis, or timeline context.

**Could an attacker use the bug for something else? Save it as a gadget too**
(`map-store`, *Gadget Entries*), even with no FID yet. That's how the next hunter
finds it, and the write says what it opens. Recording a finding says so too, but
a handoff note, or a class like IDOR or access control, can't feed a chain alone.

## Resolve Context First

1. Start a hunt with the lane explicit:

   ```bash
   bbh agents/manual_hunter.py {program} --hunt --lane <web|api|apk|exe|mac>
   ```

   Completion: the command prints the resolved target context and writes the
   current lane's `context/` files.

2. Treat `context/target_profile.json` as the source of truth for the selected
   family, lane, and canonical roots. Read `context/me_context.md` for the
   human-oriented handoff.

3. Before taking a surface or class, inspect only the relevant coverage, shared
   brain, active claim, and run-control state. Do not select work merely because
   prior findings exist. If a finding list is needed for work selection, use the
   filtered query below rather than reading the raw ledger or report directory.

## Finding visibility

Default work selection sees only open findings:

```bash
bbh agents/me_ledger.py list --program {program} \
  --family <web_bounty|binaries> --lane <web|api|apk|exe|mac>
```

After choosing a current surface and vulnerability class, ask whether that
**exact file/class pair** already has confirmed or submitted work, without
loading its report:

```bash
bbh agents/me_ledger.py prior-work --program {program} \
  --family <web_bounty|binaries> --lane <web|api|apk|exe|mac> \
  --file <exact-ledger-file-or-URL> --class-name <vuln-class>
```

The reply is a yes/no for recorded prior work plus confirmed/submitted/duplicate
flags—no FID, report, proof, or vulnerability narrative. In an ordinary new-
finding hunt, a positive answer closes **that exact issue**: do not re-report
it, re-prove it, or submit a restatement of it.

It does not close the surface. A materially distinct issue on the same file or
class — a different consumer, parameter, role, transform, or mechanism — is new
work, tested on its own current evidence. State what makes it distinct before
continuing. Route a chain whose impact depends on the known issue through
`impact-escalation` rather than reopening the prior report. A positive answer
also does not establish that unrelated vulnerability classes or independently
observed surfaces are closed. A miss means only that this exact file/class
pair has no recorded prior proof, not that the idea is globally novel. Review a full FID
only for an explicitly requested retest, extension, status, or report task.

The default `list` response excludes confirmed, submitted, and dropped findings
(including platform duplicates). Do not preload raw `ledger.json`, historical
reports, or an all-findings view into an agent's next-work context. For an
explicit exact-FID request, use `bbh agents/me_ledger.py get --program {program}
--family <web_bounty|binaries> --lane <web|api|apk|exe|mac> --fid <FID>`;
`check` below is instead a targeted file/class dedupe lookup. For an explicit
status, retest, portfolio, or past-report request, add `--include-closed` to the
list command. Submission status is operator-reported via
`manual_hunter.py --set-submission`; do not infer it from a draft or a confirmed
finding.

## Canonical Locations

```text
~/Shared/{family}/{program}/{lane}/
├── ledgers/ledger.json          # canonical v2 dedupe ledger
├── ledgers/findings.jsonl       # append-only finding stream, when present
├── ledgers/coverage.json        # legacy static source-file/class snapshot review (see /coverage)
├── ledgers/shared_brain/        # indexed target context
├── context/                     # target profile and handoff
├── notes/                       # timeline, hypotheses, handoffs, FAQ
└── reports/                     # raw inputs and generated canonical reports
```

Use the resolved root rather than constructing a legacy path. Web/API lanes use
`family=web_bounty` with `--lane web` or `--lane api`; binary lanes use
`family=binaries` with `--lane apk|exe|mac`.

## Record Findings and Coverage

**Verify before recording** (explicit requirement: the hunter is the worst
judge of its own find). Record an agent-found candidate only after a fresh
verifier returns *reproduced, boundary crossed* under the `impact-fit-policy`
intent-disproof reference. `me_ledger.py add` refuses without `--verification
<verdict pointer>`; `manual_hunter.py --from-file` imports need the same verdict.
*Reproduced, not a vulnerability* goes to MapStore as an intended-behavior
trail. Ryushe's own manual findings are exempt.

Score before recording: load the `program-severity-scoring` skill when a
finding is confirmed and before writing its severity. Derive the rating from
the target program's controlling authority (brief, VRT/rubric overrides, or
CVSS when the program requires it), score the demonstrated consequence rather
than the bug label, and note any program cap. Carry the scoring fields into
the finding note or command:

- `Scoring Authority`: program rule, platform rubric, or CVSS
- `Severity Rationale`: one evidence-based line naming the demonstrated impact
- `Program Constraint`: only when a scope rule or cap changed the rating
- If a higher consequence is plausible but unproven, keep the rating supported
  by current evidence and record the missing proof in the rationale.

**Say how likely it is to be a duplicate** (`impact-fit-policy`, *Write the risk
down*). Bounty Board shows it beside the severity, and that's how Ryushe picks what
to spend time on. Put `Duplicate risk: LOW - <why>` in the finding note (LOW,
MEDIUM, HIGH, or UNKNOWN for no data), or use the flags below. The note also says how the
bug reaches the victim and what the attacker ends up with (`manual-hunter`, *Say how it's
used*). If the risk changes later, or you logged the finding without one:

```bash
bbh agents/manual_hunter.py {program} --lane <web|api|apk|exe|mac> \
  --set-duplicate-risk <FID> <LOW|MEDIUM|HIGH|UNKNOWN> "<why, in one line>"
```

Severity is normalized at write time: pass the platform's own label (`P0`,
`P1`, `P2`, `critical`, `high`, ...) and it is stored as the canonical
`EXCEPTIONAL`/`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO` value (`P0` is the
exceptional top tier, above CRITICAL); unrecognized input becomes
`UNKNOWN`. Do not pre-convert platform ratings by hand.

Use the report pipeline for a real finding:

```bash
bbh agents/manual_hunter.py {program} --lane <web|api|apk|exe|mac> \
  --from-file /path/to/finding.md
```

For bounded coordination before a full report, use the ledger CLI:

```bash
bbh agents/me_ledger.py check \
  --program {program} --family <web_bounty|binaries> \
  --lane <web|api|apk|exe|mac> --file <relative/path> \
  --class-name <vuln-class>

bbh agents/me_ledger.py add \
  --program {program} --family <web_bounty|binaries> \
  --lane <web|api|apk|exe|mac> --file <relative/path> \
  --class-name <vuln-class> --type "<type>" --severity <SEVERITY> \
  --verification "<verifier verdict pointer>" \
  --scoring-authority "<authority>" --severity-rationale "<demonstrated impact>" \
  --duplicate-risk <LOW|MEDIUM|HIGH|UNKNOWN> --duplicate-risk-reason "<why>" \
  [--program-constraint "<cap or rule>"]

bbh agents/me_ledger.py cover \
  --program {program} --family <web_bounty|binaries> \
  --lane <web|api|apk|exe|mac> --file <relative/path> \
  --class-name <vuln-class> --agent <agent>
```

Adding a finding that's already there only records that you saw it too; use `--edit-finding` to change it.
Never edit `ledger.json`, `coverage.json`, or generated indexes by hand.

**Board starter before the final report.** After a finding has a ledger FID and
the finding owner populates its `EVIDENCE.md` with the verified claim and exact
pointer, create the early Bounty Board entry soon rather than waiting for the
final report. The reporter (or a bounded reporter subagent when one is
available) writes `<packet>/STARTER.md` using `bunny-report-and-triage` starter
mode while the hunter continues impact escalation. The starter is the packet's
visible report in Bounty Board's Reports list until the final FID-named report
exists; it is never registered as `report_path` or treated as submission-ready.

## Durable Hunt Notes

Keep reusable target knowledge in the resolved source/version root:

```text
<source-root>/.ghost/
├── INDEX.md
├── notes/{faq,timeline,hypotheses,handoffs}/
└── agents/<model>/<run-id>/
```

- Timeline: current-run checks and outcomes.
- Hypotheses: chain, status, evidence, and one next validation step.
- Handoffs: takeover-ready scope, lane, evidence, and blocker.
- FAQ: solved target-specific workflow facts, never secrets.

Load `/coverage` and use the legacy `me_ledger.py cover` only after explicit
static source-file/class review; live assessments use `agents/coverage.py`.
Leave a handoff even when no finding was produced.

## Safety and Verification

- Always pass `--family` and `--lane` (`me_ledger.py` refuses without both); do not guess between web, API, and binary lanes.
- Prefer non-disruptive validation and ask before state-changing vendor actions.
- Keep credentials, cookies, tokens, and raw request/response dumps out of
  notes and reports.
- Before declaring completion, verify the lane-resolved command output and that
  the updated note/report is in the canonical root.
