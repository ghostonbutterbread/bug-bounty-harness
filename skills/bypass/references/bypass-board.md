# Bypass board

The one answer to "what can we bypass?", "what are our bypasses?", "what's
blocking us?" and "what controls do we have?": every open control card on the
program, plus every proven sink row — gadget-unlocked chains and unfed sinks —
ranked so unlocked chains and gems come first. Each row answers three questions:
what getting past it **gets**, **how hard** it looks, and what it still
**needs**. Build it from the cards; do not write the table by hand.

```bash
bbh agents/controls.py board --program <program> [--run-id <run> ...] [--class <class>] [--host <host>] [--include-closed] [--json]
bbh agents/controls.py weak-points --program <program> [--json]
bbh agents/controls.py reconcile --program <program> [--run-id <run> ...] [--id <control-id>] [--json]
```

Plain `board` is the theoretical view: every open control and every proven sink
row (an unlocked chain or an unfed sink) on the program. `--run-id` is the
campaign view: the controls that run filed,
updated, logged rows or sightings on, wrote evidence for, or linked a lead or
observation to, and the sinks it wrote; repeat it to cover several runs, such
as every worker in a campaign. `--class xss` takes every XSS alias;
`--class stored-xss` takes only that one. `--host` matches evidence URLs and
accepts `*.example.com`. `--include-closed` adds bypassed and retired cards,
never as the suggested pick. Each row is a control card (`map-store`'s
`references/control-records.md` owns how to record one); this file owns what
the fields mean, the gem gate, the ranking and how to read the result.

**Boundary.** The board ranks work; it authorizes nothing. Each test still
goes through the live-testing chain. An authorization-layer control is compared
between owned accounts only (`idor-live-policy`). CAPTCHAs, bot challenges and
rate limits that slow our own testing are not bypass targets; `captcha-policy`
and `live-testing-policy` decide how to handle them. File such a challenge with
`--mechanism challenge`: its row reads "Not a target (captcha-policy)", sits at
the bottom, and is left out of `queue` and the suggested pick. A card whose
description names one (CAPTCHA, Turnstile, managed challenge) is treated the
same, and `record` prints a note asking for the flag; reword a description that
only mentions one in passing. A WAF rule whose block action is a challenge is
still a WAF rule: say so in `--stops`, not as the flag. A CAPTCHA that is
itself the in-scope security question is `captcha-policy`'s to route, not a
board row.

## Columns

| Column | What it shows | Fields behind it (`controls.py record`) |
|---|---|---|
| Gets | The payout in plain words (`ATO`, `XSS on app.example.com, no ATO`, `Nothing`), the estimated severity, the proof state (`proven`, `sink proven, path not`, `hypothetical`, `reach unknown`), the victim action, then at most one chain | `--gives`, `--severity`, `--reach`, `--victim-action` (or `--delivery`) |
| State | The gem gate's answer: Gem, Candidate with its unknown axes, Knowledge with the gate that failed, "Sink, missing input", or "Unlocked chain (input supplied)" | the shape axes below |
| How hard | First-glance difficulty and approach, the shape (`decides by …, behind …`), measured evidence (sightings with their verdict mix, matrix rows, families walked and open), and the prior from similar controls | rubric, `--difficulty-note`, Attempts with `control_id`, `observe`, `family` |
| Needs | The work a failed gate leaves, a link the best chain still lacks, cost gates and slow feedback, the next test, then the chain gadget's own `- untried:` link | the gate, the chain, `--gate`, `--feedback`, open families, open leads, the gadget |
| Control | Class, what the control actually is, its id, what it stops | `--class`, `--description`, `--stops` |

An empty field shows as `unclassified` or `unknown`. Fill it when you know it;
you need not fill everything before filing the card. A card logged with
`--bypass immediate` (getting past it is the bug) leads its Gets cell with
"Immediate:"; a `chain` card adds "chain: then …" to Needs, naming the next
hop's card or what the next hop needs. The board cuts a
difficulty note to twelve words and the next test to twenty; `show` keeps both
whole and adds each gate's reason.

## Tiers, chains and unsure cards

Before the full table the board prints two derived tier lists. They are
computed from the cards, linked chains, and proven sink rows; there is no
separate tier card or store. A tier counts **remaining edges**, not total hops:
a chain whose CSP hop is already bypassed and whose one remaining control is
open is single-tier.

- **Single-tier (one edge missing).** Linked chains with exactly one remaining
  edge (including a chain whose last linked hop is closed but still names an
  unfiled `--next` hop or a dangling `--next-control`), standalone open
  controls (or a bypassed control with an unfiled next hop), unlocked chain
  rows (one supplied edge to prove), and unfed proven sinks whose shortest
  missing-input group has one term. Slots are hidden when a chain covers them:
  each chain is one entry, not one entry per hop.
- **Multi-tier (multiple edges missing).** Linked chains with two or more
  remaining edges, standalone controls with an open control plus a declared
  unfiled next hop, and unfed sinks whose shortest missing-input group has
  multiple terms. All entries remain listed; the tier never drops a lead.
- **What an entry shows.** Each entry carries `kind` (`chain`, `control` or
  `sink`), `id`, `row_id`, `remaining_edges`, `total_hops`, `past`,
  `closed_hops`, `hops` (ordered `id`/`name`/`status`/`bypass`), `open_end`,
  `missing` (the concrete remaining edge(s)), `next`, and rank fields. In JSON:
  `board["tiers"]["single"]` and `board["tiers"]["multi"]`. Passed hops stay in
  a chain entry as context (`bypassed` and `retired` are closed), and closed or
  buys-nothing cards stay out of the tiers while remaining in the full table
  under the existing rules. A card that buys nothing alone still counts as a hop
  when `--next-control` links it to one that pays. When a chain card is set to `bypassed`, `record`
  prints the next hop to work.
- **Unsure.** Cards logged `--unsure` (not yet sure they are security
  controls) are listed apart and never ranked or suggested, so they keep the
  table clean without being lost. Confirm one with
  `record --sure --reason "<why it is a control>"`, or retire it.

## Shape and the gem gate

Five axes describe a control's shape. Each is optional and reads as `unknown`
until set, so older cards need no migration.

| Axis | Values | Set with |
|---|---|---|
| decides-by | `blocklist`, `strip`, `reject-on-match`, `canonicalize`, `allowlist`, `exact-match`, `encoder`, `library-sanitizer` | read from mechanism, origin and layer (below); `--decides-by` sets them |
| behind | `raw`, `encoded`, `sanitized`, `transformed-after` (a later markdown, templating, re-decode or normalization step) | `--behind` |
| reach | `hypothetical` < `sink-proven` < `reach-proven` (a benign canary through this input lands in the sink) | `--reach` with `--reach-evidence` (an Attempt ID or MapStore path), or `--sink <gadget path>` |
| delivery | `cross-user-stored`, `link`, `self-only` | `--delivery` |
| cost | feedback `instant` (or a preview), `slow`, `human-queue`; gates `paid-plan`, `captcha`, `human-action`, `approval`, `other`, or `none` | `--feedback`, `--gate` (repeat) |

**decides-by is never stored**, so it cannot disagree with the mechanism list.
The first rule that matches wins: `encode` or `--layer output-encoder` →
`encoder`, except a custom encoder beside `blocklist`, `strip` or `canonicalize`,
which the list decides (the rubric does not trust it either); `exact-match` →
`exact-match`; `allowlist` → `allowlist` (`library-sanitizer` on `--origin
library --layer sanitizer`); `blocklist` with `reject` → `reject-on-match`,
with `strip` → `strip`, alone → `blocklist`; `--origin library --layer
sanitizer` → `library-sanitizer`; `strip` → `strip`; `canonicalize` →
`canonicalize`; otherwise `unknown`. `record --decides-by <value>` adds the
mechanisms it is read from (or sets origin and layer for `library-sanitizer`)
and refuses when another mechanism on the card decides first.

**The gem gate** is computed, never tagged by hand:

- **gives:** what a bypass gives is known (not `none`).
- **reach:** `reach-proven`. An active `--sink` gadget proves the sink; when the
  control's `--gives` completes a host-matched chain into that same gadget, it
  also proves the path, because the gadget already works through the input the
  control guards. `sink-proven` alone leaves the path unproven: the next test
  is a benign canary through the control to the sink.
- **behind:** `raw` or `transformed-after`.
- **decides-by:** list-shaped (`blocklist`, `strip`, `reject-on-match`,
  `canonicalize`), or a parser-mismatch family on the card that is open or
  walked-positive (`family --mismatch "<parser A>; <parser B>"`).
- **delivery:** `cross-user-stored` or `link`. A payload the attacker sends
  (no client-side chain word in `--gives`, or a server-side class) passes
  without one.

A **gem** passes every gate. A **candidate** failed none but has an axis still
unknown. A **knowledge** row failed one; `show` and the State column say which
and why: `behind encoded` (a bypass buys nothing unless something re-decodes),
`behind sanitized`, `self-only` (no victim unless something else delivers it),
`reach hypothetical` (the sink is not proven), `decides by allowlist` (nothing
list-shaped to grind and no parser mismatch recorded), `gives none`. Knowledge
is not a dead end: it records why the obvious bypass does not pay, so the next
agent starts from it.

## Name the control, not its kind

`--description` says what the control actually is and where: "DOMPurify 3.x
on comment bodies", "hand-written sanitizer for the embed widget title",
"Cloudflare custom WAF rule on /api/*", "the app's own string check on the
redirect parameter". A kind alone ("allowlist", "URL filter", "custom
sanitizer", "XSS filter") or a placeholder ("tbd") is refused. Say what you know: the library and version, the vendor
and rule, or where the hand-written code lives. A custom control shows in bold:
those are the high-signal rows.

## What getting past it gives

`--gives` uses the gadget chain words (`agents/gadget_chain.py`): what crossing
the control hands over directly, on its host, e.g. `xss@app.example.com` or
`internal-read`. The board then looks one step ahead: live stored gadgets
(not failed, defended or stale) that need it and give a payout word (`ato`,
`cross-account-read`, `cross-account-write`, `rce`, `internal-read`, ...).

- **Confirmed:** your `--gives` and the gadget's need name the same host, so
  the row leads with the payout: "ATO (High, est.; proven): clicks a link. Via:
  2FA off without re-auth".
- **Maybe:** either side has no host, so the gadget may act on another origin:
  "XSS on widgets.example.net, maybe ATO … Host not recorded: …". Add the host to
  your `--gives` or to the gadget's needs (`map_store.py chain --needs`) to
  confirm or rule it out.
- **None:** "XSS on app.example.com, no ATO" means no single stored gadget
  takes it to a payout. Check for a longer chain with `map_store.py query
  --needs <word>`, write the gadget that carries it (`map-store`, *Gadget
  Entries*), or lower the estimate.

A chain proves what the gadget does, not that your input reaches it: the proof
state beside the payout says how far the input itself is proven. Each row shows
one chain, the best: complete before partial, then confirmed before maybe, then
the highest payout. It prints the gadget's headline (set it with
`map_store.py chain --headline`, 70 characters at most), or the first eight
words of its title, then "+N more". `--json` keeps every chain in chain
words.

- `--gives none --gives-reason "<evidence>"` only when evidence you already
  have says it buys nothing (`waf-live-policy`, *Does this bypass matter?*);
  never because you cannot see past the control. The row drops to the bottom.
- `--gives unknown` when you cannot tell yet; the bypass is how you find out.

`--payoff` stays the prose; `--gives` indexes it, as needs/gives index a
gadget's Capability block.

## Severity is an estimate

`--severity` (critical, high, medium, low) estimates what the chain would be
worth, to rank work. When the program publishes a severity table, read it the
way `program-severity-scoring` does and place the payout on it. Otherwise use
this coarse default:

- zero-click ATO or RCE: critical;
- ATO that needs one victim action: high;
- XSS without a sensitive action: medium.

A row with no estimate of its own takes one from its best confirmed payout,
shown as "est. from payout": RCE critical; ATO, token theft, 2FA control,
cross-account write and privilege high; any other payout medium.

`--victim-action` says that action briefly: zero-click, clicks a link, visits a
page, clicks Allow, anyone who views the page. For XSS, `xss`'s
`references/xss-value.md` tiers say what script on that host is worth. The
board labels every severity "est." and it never goes to the ledger or a report:
a confirmed finding is rated by `program-severity-scoring`. The older
`--impact` field is read as `--severity`.

## First-glance difficulty

The rubric sets the default from the card's mechanism, origin and layer; `show`
prints which rule applied. The first row that matches wins, in this order:

| Kind of control | Default | Approach |
|---|---|---|
| 1. Correct encoder: context-correct escaping, parameterized query (`--mechanism encode` or `--layer output-encoder`, origin not custom) | not-by-payload | `go-around`: a later re-decode, a context mismatch, another reader or writer |
| 2. Exact match: an exact origin, a fixed host list compared whole (`--mechanism exact-match`) | not-by-payload | `go-around` |
| 3. Vendor edge rule (`--layer edge-waf` or `--origin vendor`) | easy-medium | `grind-payloads`, but first check whether the origin also defends; if it does, getting past the edge buys nothing |
| 4. Maintained library on a current version (`--origin library`): DOMPurify, bleach, URL parsers | very-hard by payload | `seams`: an old version, a loose config, output the app changes after it runs, allowed input another part turns dangerous (for XSS, `xss`'s `references/technique-packs/sanitizer-library.md`) |
| 5. Blocklist: stripper, string check, keyword filter (`--mechanism blocklist` or `strip`) | easy-medium | `grind-payloads`: it lists what is bad, so a payload campaign finds what it forgot |
| 6. Custom allowlist or validator (any other `--origin custom`) | medium | `parser-differential`: the hole is a parser differential or the order of normalization steps. With the code in hand, test thousands of candidates offline (`xss`'s `references/technique-packs/custom-enforcer.md`); without it, build the input -> outcome matrix one property at a time |

Override the default with evidence: `--difficulty`/`--approach` plus
`--difficulty-note` ("DOMPurify 2.0.8, public mutation-XSS bypasses"). What
was already thrown at a control raises its difficulty: put it in the note
("about 2,000 candidates offline, 0 fired"), and keep each family on the card.
A card marked `not-bypassed` with no difficulty of its own shows one step
harder than the rubric. A value equal to the rubric is not stored, so the card
follows the rubric if its kind changes. An override is refused without a note,
and a note answers only the rubric rule it was written against: when the kind
changes, give a new note or follow the rubric.

Live grinding follows `waf-live-policy` and the program's rate rules. Offline
grinding against code in hand has no such limit.

## Technique memory: the prior

How hard a control is also depends on how similar controls fared. The board
reads every control card in every program of the same storage family (the root
the program's MapStore resolves; `--root` when given), read-only. Similar means
the same **kind key**: layer, decides-by, origin, and the vendor or library name
(its first word, lowercased, without a version: `DOMPurify 3.1.6` →
`dompurify`). When no walked card shares the named key, it falls back to the
key without the name, labelled "any name", so another vendor's edge rule of the
same shape still counts. The key is coarse on purpose: specific enough that a
blocklist edge rule is not compared with a library sanitizer, broad enough to
collect evidence across programs.

For each kind it counts the similar cards that were walked (a walked family or
status `bypassed`), how many fell (a walked-positive family or `bypassed`), and
per family name how many times it worked out of how many walks. The card itself
is never its own prior. The board shows "2/3 similar fell (…; 2 programs);
best: dot segments 2/3"; `show` lists every family, including those that failed
everywhere. Use the same family name across programs (the enforcer index's
family names work well) so the counts accumulate.

## Proven sinks, unlocked chains, and missing inputs

An active gadget (or one marked `needs_recheck`, a tier lower) that gives a
payout and has `needs` is a row in one of two states:

- **Unlocked chain (input supplied):** something we really have (a gadget that
  stands alone or is itself fed, a live finding, a control bypassed through to
  its payoff) supplies every capability term in one needs group (host-aware; a
  hostless side is possible, not confirmed). The row names its supplier(s) and matched terms, ranks ahead
  of missing-input sinks, and is eligible for the suggested pick. Its next step
  is to re-observe each step, confirm `grants`/`requires`, prove the supplied
  chain, and record how it ended with `map_store.py chain-result`; word and host
  matching is a candidate, not proof. A proven chain has no row.
- **Sink, missing input:** nothing we have supplies a complete needs group and
  open controls' `--gives` do not finish it. A gadget that would give the input
  but isn't fed itself doesn't count. Suppliers still include open controls whose bypass pays as recorded; a control that buys
  nothing does not feed it. Once a control's `--gives` feeds it, the sink row
  goes and the control row carries the chain. Otherwise Gets shows its payout
  with "sink proven, input missing"; Needs names the missing input and the
  gadget's `- untried:` line as the next test.

Preconditions such as `one-click` never count as missing, and a `candidate`
gadget is not a proven sink. An unfed sink entry's remaining-edge count is the
size of its shortest missing-input group (one term is single-tier, two or more
is multi-tier); alternative missing-input groups stay attached to the entry and
are never silently discarded. An unlocked chain entry always has one remaining
proof edge.

## Order and the suggested pick

Tier membership is fixed first: single-tier entries come before multi-tier
entries. Within either tier, payoff ranks first: an ATO or critical entry
outranks an easier one with a lower payoff. In order:

1. Rows that buy nothing as recorded (`gives none`, `behind encoded` or
   `sanitized`, `self-only`) go after every other row, and challenges after
   them; they stay listed, so a new consumer or re-decode can bring them back.
2. Payoff tier: the severity estimate (critical, high, medium, unestimated,
   low). Only a proven sink earns its full tier: a row whose reach is
   `hypothetical` or not recorded ranks one tier lower, so an unproven critical
   sits with proven highs.
3. Within a tier: unlocked chain, then gem, then candidate, then an unfed sink,
   then knowledge. A knowledge row whose only failed gate is `reach
   hypothetical` sorts with the candidates of its (already lower) tier, so
   leaving reach blank only ties with recording it honestly, never outranks it
   on state. For a chain entry, use its first remaining hop for this state,
   difficulty, and chance, never a bypassed head or a later hop.
4. Only in the multi-tier: fewer remaining edges first.
5. Then chance of a bypass: the rubric difficulty counts as two trials
   (easy 0.8, easy-medium 0.65, medium 0.5, hard 0.3, very hard 0.15, not by
   payload 0.05, unclassified 0.4), plus each similar control walked (fell or
   not), plus each family that came back negative on this card. It orders
   rows; it is not a probability to quote.
6. Then cost: fewer cost gates, then faster feedback.
7. Then custom before library before vendor, code in hand before black box,
   open before not-bypassed, most open families.

The suggested pick skips closed cards, challenges, missing-input sinks, and
entries that buy nothing; an unlocked chain row (supplied by live gadgets) is
eligible. It prefers single-tier entries and always works the first remaining
hop (never a bypassed hop or a later chain hop). Within that group, payoff
first: in the best payoff tier that has such a row, it takes the first gem,
else the first candidate (or row failing only on hypothetical reach) with a
known `--gives` a payload can attack. Failing both, across tiers in board
order: the first row with a known `--gives`, rated medium or above and medium
or easier to bypass; then the first with a known `--gives` a payload can
attack; then the first left. It is a suggestion: choose another with a reason.

### Control-depth campaigns

The board is still the card source, but a control-depth campaign uses two
tracks: work immediate-payoff gems as quick wins, and separately group open
cards by host/feature control stack. Rank stacks by what crossing buys
(`gives`/payoff), remaining edges, custom/cross-layer controls and duplicate
read - not by the easiest single gem. Do not drop a gem because it is easy, and
do not treat the suggested single-control pick as the campaign queue. The stack
worksheet and stop rules are in `references/control-stack-campaign.md`.

## Weak points

`weak-points` groups the cards by layer, host and stack (origin plus vendor or
library name) and counts gem, candidate, knowledge, bypassed and retired cards
in each group, plus how many were walked out (families tried and none worked,
or marked `not-bypassed`; open cards only). Its read says where the app is soft (a gem,
a bypassed control or a family that worked), open (candidates left to settle),
untested (only knowledge rows, nothing walked) or hardened (nothing soft or
open, and an open card was walked out). It also counts the proven sinks with no control in front. Use it before
picking a surface; use the board to pick the control.

## Reconcile after the campaign

`reconcile` checks that bypass evidence already recorded in families and
Attempts is reflected in the card: a walked-positive family on a card not yet
`bypassed`, a `bypassed` card missing `--bypass`, `--gives`, `--behind`,
`--reach`/`--reach-evidence` or `--delivery`, a `not-bypassed` card with no
families logged or with an open family, a dangling `--next-control`, and
a `--bypass chain` card whose remaining hop is only prose in `--next`. It skips
retired, challenge and unflagged unsure cards; an unsure card with a
walked-positive family or `bypassed` status is flagged to confirm with `--sure
--reason`. `--run-id` selects the cards the board's run filter sees, and `--id`
narrows to one or more card IDs.

`board` runs the same check for the cards its filters select (including closed
cards hidden from the rows unless `--include-closed` is passed): when any need
updating, the text output starts with a **Reconcile before answering** header
naming the cards and issue codes, and the JSON board carries the result under
`reconcile`. Logging `family --state walked-positive` prints the immediate
`record --status bypassed ...`, split-chain, and `reconcile --run-id` hint on
stdout.

Fixing a line means updating the card's status, shape axes and next hop with
`record --reason "<why>"` (the old values stay as revisions), and logging the
winning family with `--attempt <attempt id>` so it links the Attempt.
**Split a fallen hop:** when a bypass only clears the first gate, mark that hop
`--status bypassed --bypass chain --next "<what remains>"`, file the remaining
gate as its own card with `controls.py add`, and link it with `record
--next-control <card id>`. The split lets the board count the remaining edges
and rank and pick the still-open gate instead of treating the fallen hop as the
whole win.

## For this run

1. Read the board, pick a control, and say why.
2. Make it the run's target: `bbh agents/leads.py create ... --control
   <control-id> --run-id <run>` (`leads`). The lead appears on the card and the
   control on `board --run-id <run>`.
3. Work it from `controls.py show --id <control-id>`, logging each family on
   the card (`control-records.md`, *Campaigns on one control*). Go as deep as
   the evidence supports; the board keeps ranking gems first for follow-up.
4. At each checkpoint, and after the campaign, answer "what can we bypass?"
   with `board --run-id <run>` (one `--run-id` per worker run) and the program
   board. Pass `--run-id <run>` on every `controls.py` write so the run's
   board finds the card.
5. After a family works, and at campaign close, run `controls.py reconcile
   --run-id <run>` and fix every flagged line before answering `board --run-id
   <run>`.

## When a card gets filed

- A control stops a test: the agent logs it on the Attempt (`"control"`,
  `"verdict"`, `"bypass"`) or with `controls.py add`, which matches the
  existing card or files a stub in the same call; `blocker-first-analysis`
  then triages it.
- JS review finds a hand-written check: the `js` analysis lens files it when
  seen, before it blocks anything.
- A Bunny worker names a new control in a checkpoint: that worker files it
  (`bunny-collaborative`).
