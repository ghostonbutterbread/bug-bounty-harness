# Control records

A control card is the one home for a defense that stopped a test: an edge or WAF
rule, a validator or allowlist, a sanitizer or encoder, a length cap, a CSP, a
browser or framework rule, a model guard, or a third-party endpoint's escaper.
It is a MapStore Application Behavior of kind `control`, so `behavior query
--kind control` and `behavior show` see it too. The [MapStore owner](../SKILL.md)
holds the record requirement; this file holds the method. The cards together
are the bypass board (`controls.py board`), whose fields and ranking `bypass`'s
`references/bypass-board.md` owns.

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
  `record` refuses; pass `--adopt` to turn that behavior into this card. Its
  evidence and anchors carry over and its old body is kept under *Background*.
- **mechanism** — `allowlist`, `blocklist`, `strip`, `encode`, `canonicalize`,
  `truncate`, `length-cap`, `reject`, `rewrite`, or `challenge` for a CAPTCHA
  or bot challenge, which is never a board target (repeat for several).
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
- **older cards** — a card with the old `impact` field reads it as
  `severity` and stores it that way on its next write; `--impact` still
  works as an alias for `--severity`.

## Add to it; do not rewrite it

Each classified input is one `observe` row: the input or input class, the
outcome (`accepted`, `rejected`, `stripped`, `encoded`, `truncated`,
`transformed`, `error`), what came back, the position, and the Attempt ID. Each
bypass family is a `family` row: `open` with the test that would check it, or
`walked-negative`/`walked-positive` with the result, which also names any
residual question the family left. Rows append, so several
agents build on the same card; the latest row for a family is its current state.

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

- Exact payloads and requests: Attempts. Rows carry only the Attempt ID.
- The surface fact (this route answered this way): its MapStore observation,
  linked to the card with `write --behavior <control-id>` or
  `controls.py record --observation <path>`.
- A bypass question worth a goal run: a Lead, `leads.py create --control
  <control-id>`. It appears on the card; do not copy the matrix into it.
- Private reasoning and branches: Hypothesis Ledger.
- Portable bypass knowledge for a library or vendor control: a ResearchMap
  card, linked with `--research-card`.
- Notes, handoffs and memory: cite the control ID.

## Campaigns on one control

`board` answers "what can we bypass?" across the program or one run
(`--run-id`). `queue` lists open controls with each one's next family check,
ranked by estimated severity, then whether the code is in hand, then how custom
the control is (hand-rolled before library before vendor), then the number of
open families. A campaign on one control starts from `show`. When
the code is in hand, lift it into a local harness and test candidates against
it offline before sending them live; only survivors need target traffic. When
it is a black box, build the matrix one property at a time (character class,
encoding depth, decode order, position) under the live and WAF policies' rate
rules.

```bash
bbh agents/controls.py record --program <program> --name "<stable control name>" --observation <mapstore-path> --layer sanitizer --mechanism strip --origin custom --visibility code --code-ref "<file and function>" --consumer "<what sits behind it>" --payoff "<what getting past it buys>" --anchor <param> --run-id <run>
bbh agents/controls.py record --program <program> --name "<stable control name>" --class stored-xss --description "<what it actually is, and where>" --stops "<what it stops>" --gives "xss@<host>" --severity high --victim-action "visits a page" --run-id <run>
bbh agents/controls.py observe --program <program> --id <control-id> --input "<input class>" --outcome stripped --output "<what came back>" --attempt <attempt-id> --run-id <run>
bbh agents/controls.py family --program <program> --id <control-id> --name "<family>" --state open --next "<test to send>" --run-id <run>
bbh agents/controls.py show --program <program> --id <control-id>
bbh agents/controls.py queue --program <program>
bbh agents/controls.py board --program <program> [--run-id <run> ...] [--class <class>] [--host <host>]
```
