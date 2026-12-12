# Bypass board

The one answer to "what can we bypass?", "what's blocking us?" and "what
controls do we have?": a table of every open control card on the program,
ranked so the controls worth a campaign come first. Build it from the cards;
do not write the table by hand.

```bash
bbh agents/controls.py board --program <program> [--run-id <run> ...] [--class <class>] [--host <host>] [--include-closed] [--json]
```

`--run-id` keeps the controls that run filed, updated, logged rows on, wrote
evidence for, or linked a lead or observation to; repeat it to cover several
runs, such as every worker in a campaign. `--class xss` takes every XSS alias;
`--class stored-xss` takes only that one. `--host` matches the card's evidence
URLs and accepts `*.example.com`. `--include-closed` adds bypassed and retired
cards, never as the suggested pick. Each row is a control card (`map-store`'s
`references/control-records.md` owns how to record one); this file owns what
goes in the board's fields and how to read the result.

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

## Columns and the fields behind them

| Column | Field (`controls.py record`) | What goes in it |
|---|---|---|
| Class | `--class` | The class of what it guards, from `agents/class-skills.json`, e.g. `stored-xss`, `ssrf`; not `waf`. When none fits (an open redirect, CORS), leave it unset and say it in the description |
| You get | `--gives`, `--severity`, `--victim-action` | The payout in plain words (`ATO`, `XSS on app.example.com, no ATO`, `Nothing`), the estimated severity, the victim action, then at most one chain |
| Bypass | `--difficulty`, `--approach`, `--difficulty-note` | First-glance difficulty and how to attack it; defaults from the rubric below |
| Control | `--description` | What the control actually is, in plain words |
| What it stops | `--stops` | What it refuses, strips or rewrites, e.g. "`"` rejected, value cut at `<`" |

An empty field shows as `unclassified`. Fill it when you know it; you need not
fill everything before filing the card.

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
  the row leads with the payout: "ATO (High, est.): clicks a link. Via: 2FA off
  without re-auth".
- **Maybe:** either side has no host, so the gadget may act on another origin:
  "XSS on widgets.example.net, maybe ATO … Host not recorded: …". Add the host to
  your `--gives` or to the gadget's needs (`map_store.py chain --needs`) to
  confirm or rule it out.
- **None:** "XSS on app.example.com, no ATO" means no single stored gadget
  takes it to a payout. Check for a longer chain with `map_store.py query
  --needs <word>`, write the gadget that carries it (`map-store`, *Gadget
  Entries*), or lower the estimate.

Each row shows one chain, the best: complete before partial, then confirmed
before maybe, then the highest payout. It prints the gadget's headline (set it with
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
| 2. Vendor edge rule (`--layer edge-waf` or `--origin vendor`) | easy-medium | `grind-payloads`, but first check whether the origin also defends; if it does, getting past the edge buys nothing |
| 3. Maintained library on a current version (`--origin library`): DOMPurify, bleach, URL parsers | very-hard by payload | `seams`: an old version, a loose config, output the app changes after it runs, allowed input another part turns dangerous (for XSS, `xss`'s `references/technique-packs/sanitizer-library.md`) |
| 4. Blocklist: stripper, string check, keyword filter (`--mechanism blocklist` or `strip`) | easy-medium | `grind-payloads`: it lists what is bad, so a payload campaign finds what it forgot |
| 5. Custom allowlist or validator (any other `--origin custom`) | medium | `parser-differential`: the hole is a parser differential or the order of normalization steps. With the code in hand, test thousands of candidates offline (`xss`'s `references/technique-packs/custom-enforcer.md`); without it, build the input -> outcome matrix one property at a time |

Override the default with evidence: `--difficulty`/`--approach` plus
`--difficulty-note` ("DOMPurify 2.0.8, public mutation-XSS bypasses"). No
mechanism marks an exact-match check (an exact origin match, a fixed host
list compared whole), so set it yourself: `--difficulty not-by-payload
--approach go-around --difficulty-note "exact-match origin check"`. What was
already thrown at a control raises its difficulty: put it in the note ("about
2,000 candidates offline, 0 fired"), and keep each family on the card. A card
marked `not-bypassed` with no difficulty of its own shows one step harder than
the rubric. A value equal to the rubric is not stored, so the card follows the
rubric if its kind changes. An override is refused without a note, and a note
answers only the rubric rule it was written against: when the kind changes,
give a new note or follow the rubric. The board cuts a note to twelve words;
`show` keeps it whole.

Live grinding follows `waf-live-policy` and the program's rate rules. Offline
grinding against code in hand has no such limit.

## Order and the suggested pick

Rows sort by estimated severity, then easiest bypass, then custom before
library before vendor, code in hand before black box. Rows that buy nothing go
last; they stay listed, so a new consumer can bring them back. The suggested
pick skips closed cards and challenges, and takes, in board order, the first row whose
`--gives` is known, rated medium or above, and medium or easier to bypass;
failing that, the first with a known `--gives` a payload can attack; failing
that, the first row that does not buy nothing. It is a suggestion: choose
another with a reason.

## For this run

1. Read the board, pick a control, and say why.
2. Make it the run's target: `bbh agents/leads.py create ... --control
   <control-id> --run-id <run>` (`leads`). The lead appears on the card and the
   control on `board --run-id <run>`.
3. Work it from `controls.py show --id <control-id>`, logging each family on
   the card (`control-records.md`, *Campaigns on one control*).
4. At each checkpoint, answer "what can we bypass?" with
   `board --run-id <run>` (one `--run-id` per worker run) and the program
   board. Pass `--run-id <run>` on every `controls.py` write so the run's
   board finds the card.

## When a card gets filed

- A control stops a test: `blocker-first-analysis` files or updates it in the
  same turn.
- JS review finds a hand-written check: the `js` analysis lens files it when
  seen, before it blocks anything.
- A Bunny worker names a new control in a checkpoint: that worker files it
  (`bunny-collaborative`).
