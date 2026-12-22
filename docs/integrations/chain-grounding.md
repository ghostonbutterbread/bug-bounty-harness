# Chain grounding: gadget chains start from something we have

- **Branch / worktree:** `feat/chain-grounding`, `~/worktrees/bbh-chain-grounding`
- **Base / target:** `origin/beta` `7611b847` -> `beta`
- **Intent:** Ryushe asked for the gadget chain system to be checked and built out: an agent that logs a
  gadget should see which doors it opens, and an agent that needs one should see what we have.

## Contract

1. A supplier counts only when it stands alone or something that does feeds it; the output shows the path.
2. A gadget write lists every door it opens, best payoff first, with the new ones marked.
3. Live findings (class names the capability, host known) and controls bypassed through to their payoff supply
   chains as read-only `finding:<FID>` and `control:<id>` entries. Nothing is written to the ledger or cards.
4. `chain-result` records a pair as proven, dead (with what reopens it) or open again, in
   `recon/maps/chain_results.jsonl`. A verdict stops applying when either card's needs or gives change.

Changed on purpose: a chain whose only source is an open control is no longer "unlocked"; its control row
carries it. Order is host-confirmed, payoff, chain length, newest supplier (was newest supplier).

## Evidence (read-only, same data, 2026-12-22)

| | beta | branch |
|---|---|---|
| all lanes | 264 (160 host-confirmed) | 201 (102) |
| Vimeo | 45 (35) | 40 (3), 29 of them behind one hostless card |
| Canva | 41 (14) | 32 (10) |

A simulated one-click XSS on the main host lists 9 doors on Vimeo, 7 on Canva, 13 on Pinterest and 6 on
Playtika; beta printed "Unlocked: 0" for each.

## Open

- Not in this branch: a `cspt` chain word, tag vs attribute HTML injection, next-door hints from other programs.
- Merge waits for Ryushe to see the Vimeo and Canva before/after lists. This file goes at merge.
