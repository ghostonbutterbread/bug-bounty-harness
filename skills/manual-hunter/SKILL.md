---
name: manual-hunter
description: "Use to add manual findings to the Ghost pipeline, import them from files, or run /manual_hunter."
---
# manual-hunter skill

Add your own manual security findings to the Ghost pipeline.

## Evidence gate before ingest

Ingest only an exploit, not a prerequisite. A CONFIRMED note must carry three
fields, and ingest refuses it without them:

- `Attacker gets:` the protected resource or capability obtained.
- `Attacker needs:` what they must already have or make the victim do.
- `Proof:` the observation that shows they got it.

If the attacker cannot reach that outcome on their own yet (a needed secret,
ID, or victim action is not obtainable), it is a primitive. Load
`impact-escalation` and its class overlay now and work the missing links. If
one lands, ingest the finding; otherwise write a `/map-store` gadget with its
Capability block and promotion record (`tried`/`untried`/`blocked`). The
ledger holds only submittable findings, so manual ingest refuses dormant tiers.
A status code or error string alone is a signal, not a finding. For ambiguous
logic, compare the observed behavior with the normal flow and a plausible
benign explanation before asserting the claimed boundary. When the finding
passes, apply `impact-fit-policy` to state the demonstrated capability, get a fresh verifier's *reproduced, boundary crossed* verdict (`ledger`, Verify before recording), and ingest it promptly. Then load `impact-escalation` and its available matching class overlay for material application-specific chains; this follow-up does not delay capture. Reconcile independently verified impact with the same FID and populate its create-only `EVIDENCE.md` scaffold with actual proof and references.

When that evidence is populated, load `bunny-report-and-triage` directly before writing the packet's `STARTER.md` or the one FID-named report; load it again before any later report or PoC-text edit. It is the submission writer and produces the one FID-named report. Any PoC, including an inline `curl`, also loads `triager-first-poc-authoring` and `poc-tooling-policy` in the same package; finish the report and PoC together, and keep inline proof in the report. A scaffold alone is not proof. If only the ledger entry can be produced now, note `evidence: pending` and reconcile the evidence before calling a report ready. Do not substitute `REPORT.md` or `SUBMISSION.md`; do not delete or replace those files in older packets. Register the reviewed Bunny report path through `agents/finding_report.py` only after the final file exists; registration never marks it submitted.

**Board starter before the final report.** Once the FID's `EVIDENCE.md` is
populated and the ledger entry exists, write `<packet>/STARTER.md` (delegate to
a bounded reporter subagent when one is available) so Bounty Board shows the
packet now; keep impact escalation moving in parallel. The starter is not
submission-ready and is never registered as the final report.

`Attacker gets` and `Proof` also feed the `Severity Rationale`; a rationale
without a demonstrated capability behind it does not pass the gate.

If the item fails the gate, it does not go in the ledger. Before routing an
untested continuation, send its next in-scope discriminator in this run.
Route it to its proper store instead: gadgets, reusable
app/endpoint/auth/defense facts and vulnerability leads to `/map-store`; untested continuations and private
hypotheses to `/hypothesis-ledger`; a reusable fact plus one bounded
unresolved question to `/leads`, each with that Attempt pointer or the named
prerequisite that blocked the attempt. Nothing fails silently — say which store
it went to and why.

## Required destination lane

Every invocation must declare the **canonical destination lane**. The tool will refuse to write without `--lane`; it never derives a lane from note contents or the report path.

```bash
/manual_hunter <program> --lane web --interactive
/manual_hunter <program> --lane web --add "finding text..."
/manual_hunter <program> --lane web --from-file path.md
/manual_hunter <program> --lane web --watch
```

Use `--lane api` for an API surface, or `--lane apk|exe|mac` for binary work. `--family` is optional when the lane implies it; `--hunt-type` is legacy metadata only and cannot override `--lane`.

## `--from-file` note format

Write a markdown/text note with an explicit `File:`, `Description:`, and the three gate fields. `File:` identifies the affected file or route; `Description:` states the observed behavior. Replace this **synthetic example** with verified, sanitized evidence from an authorized test before ingesting:

```text
File: src/example.py
Description: An owned test fixture returned a private marker from another owned record.
Attacker gets: DATA - another account's private records, read only.
IDs: the public search lists them.
End goal: data leak, proven on two owned accounts; no account takeover.
Attacker needs: one free account; no victim action.
Attacker path: DIRECT REQUEST
Controls bypassed: the owner check, through a field the app never shows.
Difficulty: MEDIUM - usual spot, but the field only shows up in the app's code.
Proof: account A's session read account B's private marker.
Duplicate risk: LOW - the direct swap is refused; this needs a hidden field.
```

**Say how it's used, not just what it is.** Ryushe asks this about every finding, and
`bunny-report-and-triage` puts these lines at the top of its triage table. Use the ones
that fit, one short line each, and add one if the bug needs it:

- Under `Attacker gets:`, start with the kind of thing they're holding: `SCRIPT IN THEIR
  TAB` (gone when it closes, not a session), `SESSION`, `TOKEN`, `OWN ACCOUNT` (a new login
  that's theirs), `DATA`, `SERVER`, or your own words. Then `IDs:` (where they get them),
  `Next step:` (how that gets to the end goal), `Blocked by:` (a captcha, password or 2FA,
  and the way round it) and `End goal:` (what's proven and what isn't).
- Under `Attacker needs:`, add `Attacker path:` (`LINK`, `DM`, `STORED` or `DIRECT REQUEST`,
  then the clicks, where opening the link is click 1), `Victim:` (whose account and what role; skip it
  when there isn't one), `Controls bypassed:` (in order, or `none`; a missing check isn't a
  bypass) and `Difficulty:` (`EASY`, `MEDIUM` or `HARD`, and why: the spot, the trick, what
  you had to know first).

Keep them directly under those two fields, above `Proof:`, with no blank line between. They're saved with
the field above them, so there's nothing else to set.

`Duplicate risk:` is one of LOW, MEDIUM, HIGH or UNKNOWN (no data), then why. Bounty Board shows it beside the severity. Leave it out and ingest still saves the finding, then prints the `--set-duplicate-risk` command that adds it. A bad value is not saved, and it says so.

`Class:` is optional but recommended when the vulnerability class is known. For example, add `Class: idor` as a separate line. Without it, a short `Vulnerability:` or `Vuln class:` value (for example `Reflected XSS`) is used as the class; a sentence there is refused, and `N/A`/`TBD`/`Unknown` count as absent. With neither, web/api notes store `unknown` and binary lanes infer a class from keywords (possibly wrong); both print a warning. Bold (`**Severity:** High`, `**Severity**: High`) and `- ` list-prefixed labels are accepted. Severity uses the leading level, so `High (CVSS 3.1: 7.1)` is `HIGH`; a value naming two levels stays `UNKNOWN`. On web/api lanes the identity comes from `URL:`, `Endpoint:`, or `File:`. An `Asset:` URL with a path is used only when none of those is present. A hostname or site origin (`Asset: example.com`, `Asset: https://example.com`) is never a route, so add `URL:` or `File:`. The parser can sometimes infer an unlabelled file or use narrative text as the description, but do not rely on those fallbacks. Do not put credentials, tokens, or unrelated private data in notes. This format only establishes parser acceptance; the evidence gate above still determines whether to ingest. `Attacker gets`/`Attacker needs`/`Proof` are stored as `Impact`/`Exploitability`/`PoC`, so those labels also work; giving both keeps both. Put the fields that describe the finding above `Proof:`: a `URL:`, `Type:` or `Status: 200` line directly under it is kept as proof text, with a warning.

## Report handoff meaning

When Ryushe says a finding is **confirmed**, it means the evidence has met the
report threshold: write or finalize the canonical report for that FID. It does
**not** mean the report was sent.

Only record `submission.state=submitted` after Ryushe explicitly says it was
submitted. Record `submission.result` only after Ryushe relays the platform
outcome. Agents must not infer either from a confirmed finding or
from a report draft.

## Submission updates (one sentence)

When an operator says a finding was submitted or closed, update it immediately instead of opening a separate workflow:

```bash
bbh agents/manual_hunter.py <program> --lane <lane> \
  --set-submission D02 --submission-state submitted --submission-report "HackerOne #123"
# later, record the platform outcome (and the payout when it paid):
bbh agents/manual_hunter.py <program> --lane <lane> \
  --set-submission D02 --submission-result valid --submission-bounty "750 USD"
# or: --submission-result duplicate|informative|not_applicable|out_of_scope
# if the report was abandoned instead:
bbh agents/manual_hunter.py <program> --lane <lane> \
  --set-submission D02 --submission-state dropped
```

The compact `submission` record is only `state` (`submitted` or `dropped`),
optional `report`, optional `result` (`valid`, `duplicate`, `informative`,
`not_applicable`, `out_of_scope`), and optional `bounty`. A confirmed,
submitted, or dropped finding is closed to the
default next-work queue; it remains available for dedupe, exact-FID lookup, an
explicit `--include-closed`/retest request, or an explicit request to use past
reports as inspiration.

## Input drop folder

`~/Shared/{family}/{program}/{lane}/working/manual_drop/`

Notes dropped here are ingested only while `--watch` is running for that program and lane.

## How it works

1. Parses the finding from your input.
2. Deduplicates against the ledger.
3. If new: adds the finding under its FID and seeds `EVIDENCE.md`; the Bunny report follows populated evidence. Ingesting a finding does **not** mark static or live Coverage. Record an indexed source-file/class review or a mapped live surface assessment separately through `/coverage` after actually reviewing it; a finding FID is not a coverage receipt.
4. If duplicate: shows the overlapping finding; with `--link-duplicate-comment`, appends the note to that finding's comment ledger.

## Add evidence to an existing finding

Agents may attach a **new, relevant observation** to an existing finding. Before ingest, compare the note's file, line, class, and type/title with the intended finding in the selected program and lane: the active ledger dedupes on those normalized fields, not an explicitly selected FID. A matching sink alone does not establish the identity. If the match could be ambiguous, do not use the flag; resolve the finding identity first. Class derivation for report-style notes changed (Vulnerability labels and web `unknown`). When linking evidence to a finding ingested earlier, state that finding's existing class with `Class:` so the note matches it. The comment ledger stores the raw note, so omit credentials, tokens, and unrelated sensitive data.

```bash
bbh agents/manual_hunter.py <program> --lane <lane> \
  --from-file <new-evidence-note.md> --link-duplicate-comment
```

Verify the output names the intended FID and says `Linked duplicate note to <FID>`. A successfully linked duplicate still exits with status 1; do not retry on exit status alone. The flag cannot force a note onto an FID, and a non-duplicate may create a new finding. If the output names the wrong FID or a new finding, reconcile that result instead of claiming an update.

This attaches evidence; it does **not** rewrite canonical finding fields or the report. To correct false ledger facts or add verified information, use `--edit-finding` below instead. Do not confuse finding dedupe with the platform's `submission.result=duplicate`, which only Ryushe can relay.

## Correct an existing finding

Agents may edit an existing finding's **content** when evidence establishes a correction or adds a verified fact. Use the exact FID, program, and lane; make a JSON object containing only the fields to replace (for example `title`, `description`, `impact`, `poc`, `severity`, `file`, `line`, `class_name`, or `type`). An empty string clears a false text field; omitted fields stay unchanged. `line` is a non-negative integer. The command rejects missing FIDs and protected identity, observation, and submission metadata rather than creating another finding.

Editable fields are `title`, `type`, `file`, `line`, `class_name`, `category`,
`severity`, `description`, `impact`, `poc`, `remediation`, `source`, `sink`,
`trust_boundary`, `flow_path`, `exploitability`, `blocked_reason`,
`chain_requirements`, `review_notes`, `review_reason`, `scoring_authority`,
`severity_rationale`, `program_constraint`, `context`, `url`, `endpoint`,
`asset`, `duplicate_risk`, `duplicate_risk_reason`, `review_tier`, and `status` (an unknown tier or status is refused with the valid ones). `severity_label` is derived from
`severity`, not editable; remove it from a correction patch rather than
retrying a rejected multi-field update unchanged.

```bash
bbh agents/manual_hunter.py <program> --lane <lane> \
  --edit-finding D01 --patch-file correction.json
# correction.json: {"description":"Corrected observed behavior","impact":"Verified owned-resource impact"}
```

The canonical ledger is patched by FID and navigation refreshes without rewriting the Bunny report or create-only Evidence Report. Reconcile the corrected claim in `EVIDENCE.md` and the existing final report separately; do not silently regenerate it. Do not hand-edit `ledger.json`, invent facts, or use this command to set platform submission outcomes (`--set-submission` owns those).

## Delete an archived finding

Archive (`--edit-finding FID`, `{"status":"archive"}`) is the recoverable state; change the status back to recover. Only on operator request, `bbh agents/manual_hunter.py <program> --lane <lane> --delete-finding FID [--actor <label>]` deletes it permanently. It refuses unarchived/unknown FIDs, a malformed ledger, and a prefix's highest FID; deletes only unedited generated files, lists kept files, and leaves a minimal tombstone that blocks re-import. Contract: `docs/integrations/ledger-delete-finding.md`. Legacy relative packet pointers (`report_dir: reports/<FID>`) are normalized automatically on refreshing writes when they resolve safely. To audit a lane, run `bbh agents/manual_hunter.py <program> --lane <lane> --repair-report-dirs` (dry run, exit 2 while issues remain). Add `--apply` only when the operator asks: it rewrites the safely resolvable ones to canonical absolute paths under the ledger lock and leaves the rest for manual review. Contract: `docs/integrations/ledger-write-hot-path.md`.
