# Control records

A control card is the one home for a defense that stopped a test: an edge or WAF
rule, a validator or allowlist, a sanitizer or encoder, a length cap, a CSP, a
browser or framework rule, a model guard, or a third-party endpoint's escaper.
It is a MapStore Application Behavior of kind `control`, so `behavior query
--kind control` and `behavior show` see it too. The [MapStore owner](../SKILL.md)
holds the record requirement; this file holds the method. The cards together
are the bypass board (`controls.py board`), whose fields, gem gate and ranking
`bypass`'s `references/bypass-board.md` owns.

## Log it in one call

What to log, and what is a blocker instead, is in `general-security-testing-policy` (*Control capture*);
the Attempt fields are in `attempt-recording-policy`. This is what the tools do with them:

- An Attempt that carries `"control": "<short name>"` makes `append_attempt.py` find the control's card or
  file one. It also carries `"verdict"` (`encoded`, `stripped`, `rejected`, `raw`, `truncated` or
  `transformed`) and `"bypass"`: `immediate` when getting past it is the bug, `chain` when it's one hop of a
  longer chain (with `"next": "<what the next hop needs>"`), `unknown` when you can't tell yet. `"unsure":
  true` keeps the card off the ranked board until someone confirms it. The Attempt's `vuln_class` tags the
  card.
- Without an Attempt: `bbh agents/controls.py add --program <program> --url <url> --stops "<what it
  blocked>" --class <vuln class> --bypass chain --next "<next hop>" --run-id <run>`.
- Link hops that both have cards with `controls.py record --name "<this hop>" --next-control <next card id>`.

`add` and the Attempt's `control` field join the card with the same name (a card ID works as the name)
and file a stub only when there is none. The stub's evidencing MapStore observation is written for you,
and layer, consumer and payoff stay `unknown` until `record` fills them. Joining adds an observation too,
once per run and URL, so the card shows up under the new host and run; it fills only empty or `unknown`
fields and reports any value it left alone. Shared words never join cards on their own: a new
card lists same-host cards that may be the same control, so you can log on that one next time and retire
the duplicate.

## When a control stops you: triage, match, record

One card per control, not one per input. In the same turn:

1. **Triage (about 30 seconds).** Send one benign canary through the blocked
   input: a unique marker plus the characters in question. Read what comes back
   and name the verdict: `encoded`, `stripped`, `rejected`, `raw`,
   `truncated` or `transformed`. The canary is an ordinary Attempt under the
   live-testing chain.
2. **Match before filing.** Look for the card this control already has:
   `controls.py match` with what you know (`--url` or `--host`, `--layer`,
   `--anchor`, `--text` from what it stops, `--library`). A match on host and
   behavior is the same control; a closed match comes back to life as an update
   to its card, not a new one.
3. **Record the sighting.** Put the card's ID in each canary's Attempt as
   `control_id`, with its `verdict`; a sighting always carries both.
   `append_attempt.py` refuses a `control_id` without a verdict from that list
   and one that names no card in the lane.
   The card counts every sighting (how many, at how many input locations, the
   verdict mix), so many canaries against one control roll up onto one card.
4. **File the card only when nothing matched.** The Attempt's `control` field files or joins the card and
   records the sighting in one call; `add` files or joins it (by name or card ID, so run `match` first when
   the card may exist under another name) and you put its ID on the Attempts. `record` (below) fills in
   the classification afterwards.

Fill the shape axes as evidence arrives; `unknown` is fine until then.

## Classify it when it first stops you

`record` the control with the observation that showed it. A new card needs a
layer, a consumer and a payoff; `unknown` is a valid consumer or payoff.

- **layer** — the part that acted, using the attribution in `bypass`'s
  `references/enforcer-index.md`: `edge-waf`, `route-matcher`, `authorization`,
  `input-validator`, `sanitizer`, `output-encoder`, `csp`, `browser`,
  `framework`, `model`, `third-party`, or `unknown`. An `authorization` card
  needs owned accounts and objects on both sides (`idor-live-policy`): each row
  is an owned-pair comparison, and its families are the enforcer index's
  reference-divergence and resource-identity families.
- **existing behavior** — if the name matches an existing Application Behavior,
  `record` refuses; pass `--adopt` to turn it into this card. Its
  evidence and anchors carry over and its old body is kept under *Background*.
- **mechanism** — `allowlist`, `blocklist`, `strip`, `encode`, `canonicalize`,
  `truncate`, `length-cap`, `reject`, `rewrite`, `exact-match` (a whole-value
  comparison), or `challenge` for a CAPTCHA or bot challenge, which is never a
  board target (repeat for several).
- **origin and visibility** — `custom`, `library` or `vendor` (name it with
  `--library`), and whether the code is in hand (`code` plus `--code-ref`) or
  only observable (`black-box`).
- **consumer and payoff** — what sits behind the control and, in prose, what
  getting past it would buy.
- **board fields** — `--class`, `--description` (what the control actually
  is), `--stops`, `--gives` (the payoff in chain words, or `none` with
  `--gives-reason`, or `unknown`), `--severity` with `--victim-action`, and
  `--difficulty` with `--approach` and `--difficulty-note` when overriding
  the rubric. Fill what you know when you file the card; empty ones show as
  `unclassified`. Pass `--run-id` on every write so the run's board finds the
  card. How to fill each: `bypass`'s `references/bypass-board.md`.
- **shape axes** — `--decides-by` (it adds the mechanisms decides-by is read
  from), `--behind`, `--reach` with `--reach-evidence` (the Attempt ID or
  MapStore path that proves it) or `--sink <gadget path>`, `--delivery`,
  `--feedback` and `--gate`. They drive the computed gem gate; their values and
  the gate's rules are in `bypass-board.md`, *Shape and the gem gate*.
- **raw observed value** — `--raw-control "<exact value>"` or
  `--raw-control-file <path>` stores the exact observed control value (for
  example the raw CSP header) as `raw_control` in `control.json`. It is kept
  verbatim (case, quotes, semicolons, nonces, whitespace, newlines) and
   rendered in a fenced code block on the card; changing it needs `--reason`
   and the old/new values stay in `control_rows.jsonl`. `add` accepts the same
   flags and fills `raw_control` only when the card has none.
  `controls.py show --json` returns the exact `raw_control`; Surface Index
  packets expose it as `behaviors.raw_control`. For a CSP header control, also
  append the exact header value to `recon/headers/header_observations.jsonl` so
  Surface Index `csp` can query host/route observations.
- **older cards** — a card with the old `impact` field reads it as
  `severity` and stores it that way on its next write; `--impact` still
  works as an alias for `--severity`. A card written before the shape axes
  reads each as `unknown`. An exact-match check recorded only as a difficulty
  override reads decides-by `unknown`: add `--mechanism exact-match` (or
  `--decides-by exact-match`).

## Add to it; do not rewrite it

A sighting (an Attempt with `control_id` and `verdict`) says the control acted
again. An `observe` row says what a classified input teaches the matrix: the
input or input class, the outcome (`accepted`, `rejected`, `stripped`,
`encoded`, `truncated`, `transformed`, `error`), what came back, the position,
and the Attempt ID. Each bypass family is a `family` row: `open` with the test
that would check it, or `walked-negative`/`walked-positive` with the result,
which also names any residual question the family left. When the family is a
parser mismatch between the control and its consumer, name both parsers with
`--mismatch`; the gem gate counts it. Rows append, so several agents build on
the same card; the latest row for a family is its current state.

Correct a wrong row with `observe --supersedes <row-id>`; the old row stays in
history and drops off the card. Change a classification with `record --reason`;
the old value is kept as a revision on the card. Do not append a retraction to a
note instead.

## Status

- `open` (default): in the queue.
- `not-bypassed`: every logged family came back negative and nobody has a new
  one. It stays in the queue, after the open controls. Logging a new open family
  sets it back to `open` (with a revision row), so no new card is needed.
- `bypassed`: a family worked. Record the finding through its owner and link it
  from a walked-positive family row; the card leaves the queue.
- `retired`: the control was removed or changed beyond this card; give the
  reason with `--reason`. It leaves the queue.

## Open families are public; reasoning stays private

An open family is the public "untested boundary" MapStore already allows for a
tested direction: the family's name and the check that would test it, nothing
more. The exploit reasoning behind it and who owns the branch stay in Hypothesis
Ledger. When a family is worth a goal run, create a Lead with `--control`; the
lead's next discriminator names the family instead of restating it.

## One home per fact

- Exact payloads and requests: Attempts. Rows carry only the Attempt ID; a
  sighting carries the card's ID.
- The surface fact (this route answered this way): its MapStore observation,
  linked to the card with `write --behavior <control-id>` or
  `controls.py record --observation <path>`.
- A bypass question worth a goal run: a Lead, `leads.py create --control
  <control-id>`. It appears on the card; do not copy the matrix into it.
- Private reasoning and branches: Hypothesis Ledger.
- Portable bypass knowledge for a library or vendor control: a ResearchMap
  card, linked with `--research-card`. Walked families across programs already
  feed the board's prior; use the same family names so they add up.
- Notes, handoffs and memory: cite the control ID.

## Campaigns on one control

`board` answers "what can we bypass?" across the program or one run
(`--run-id`); `weak-points` shows where the app is soft and where it holds.
`queue` lists open controls with each one's next family check,
ranked by estimated severity, then whether the code is in hand, then how custom
the control is (hand-rolled before library before vendor), then the number of
open families. A campaign on one control starts from `show`, which adds the
computed gate with each gate's reason, the sightings and the prior from similar
controls. When the code is in hand, check `<lane-root>/xss/harnesses/README.md`
and the card for an existing harness, then lift it or iterate it and test
candidates against it offline before sending them live; only survivors need
target traffic. Keep that harness (code, fixture, results, README) under
`<lane-root>/xss/harnesses/<control-id>/`, update the lane index when it
changes, and link it on the card so the next run finds it. When it is a black box, build the matrix one property at a time
(character class, encoding depth, decode order, position) under the live and
WAF policies' rate rules. Go as deep as the evidence supports.

When a hop falls mid-chain, split it: mark the fallen hop `--status bypassed
--bypass chain --next "<what remains>"`, file the remaining gate as its own card
with `add`, and link it with `record --next-control <its id>` so the board counts
the remaining edges. Run `bbh agents/controls.py reconcile --program <program>
--run-id <run>` before yielding every turn and at campaign close to check
status, shape axes and next-hop links against the recorded families and
Attempts. `family --state walked-positive` prints the card-update,
split-chain, and reconcile hint immediately; `board` prints a **Reconcile
before answering** header and carries the same result under JSON `reconcile`
when its selected cards have open lines.

```bash
bbh agents/controls.py match --program <program> --host <host> --layer sanitizer --text "<words from what it stops>"
bbh scripts/append_attempt.py --program <program> --lane web --run-id <run> --timestamp-now <<'JSON'
{"tool": "canary", "target": "<url>", "input_location": "<where>", "outcome": "blocked", "stop_reason": "<what came back>", "control_id": "<control-id>", "verdict": "stripped"}
JSON
bbh agents/controls.py record --program <program> --name "<stable control name>" --observation <mapstore-path> --layer sanitizer --mechanism strip --origin custom --visibility code --code-ref "<file and function>" --consumer "<what sits behind it>" --payoff "<what getting past it buys>" --anchor <param> --run-id <run>
bbh agents/controls.py record --program <program> --name "<stable control name>" --class stored-xss --description "<what it actually is, and where>" --stops "<what it stops>" --gives "xss@<host>" --severity high --victim-action "visits a page" --run-id <run>
bbh agents/controls.py record --program <program> --name "<stable control name>" --decides-by strip --behind raw --reach reach-proven --reach-evidence <attempt-id> --delivery cross-user-stored --feedback instant --gate none --reason "<evidence>" --run-id <run>
bbh agents/controls.py record --program <program> --name "<stable control name>" --raw-control-file <path-to-exact-header> --observation <mapstore-path> --layer csp --consumer "<what it guards>" --payoff "<payoff>" --run-id <run>
bbh agents/controls.py observe --program <program> --id <control-id> --input "<input class>" --outcome stripped --output "<what came back>" --attempt <attempt-id> --run-id <run>
bbh agents/controls.py family --program <program> --id <control-id> --name "<family>" --state open --next "<test to send>" [--mismatch "<parser A>; <parser B>"] --run-id <run>
bbh agents/controls.py show --program <program> --id <control-id> --json
bbh agents/controls.py queue --program <program>
bbh agents/controls.py board --program <program> [--run-id <run> ...] [--class <class>] [--host <host>]
bbh agents/controls.py weak-points --program <program>
bbh agents/controls.py reconcile --program <program> [--run-id <run> ...] [--id <control-id>] [--json]
```
