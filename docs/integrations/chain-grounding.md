# Chain grounding: gadget chains start from something we have

- **Branch / worktree:** `feat/chain-grounding`, `~/worktrees/bbh-chain-grounding`
- **Base / target:** `origin/beta` `7611b847` -> `beta`
- **Intent:** Ryushe asked for the gadget chain system to be checked and built out: an agent that logs a
  gadget should see which doors it opens, and an agent that needs one should see what we have.

## Contract

1. A supplier counts only when it stands alone or something that does feeds it; the output shows the path.
   `xss | anonymous` contradicts itself and counts only once fed; `xss | device` stands alone the hard way and
   is still a door for an XSS.
2. A gadget write lists every door it opens, best payoff first, with the new ones marked. A summary that fails
   is a warning; the saved write still exits 0.
3. Live findings (class names the capability, host known) and controls bypassed through to their payoff supply
   chains as read-only `finding:<FID>` and `control:<id>` entries. Nothing is written to the ledger or cards.
4. `chain-result` records a pair as proven, dead (with what reopens it) or open again, in
   `recon/maps/chain_results.jsonl`. The newest verdict wins, follows a card through a re-write, and stops
   applying when either card's needs or gives change. `any` closes exactly the suppliers we had then.

Changed on purpose: a chain whose only source is an open control is no longer "unlocked"; its control row
carries it. Order is host-confirmed, payoff, chain length, newest supplier (was newest supplier).

## Evidence (read-only, same data, 2026-12-22)

| | beta | branch |
|---|---|---|
| all lanes | 264 (160 host-confirmed) | 220 (116) |
| Vimeo | 45 (35) | 38 (7), 22 of the guesses behind one hostless card |
| Canva | 41 (14) | 41 (13) |

On beta most host-confirmed rows rested on a gadget nothing fed (Vimeo L7, Canva's batch chunk loader). On the
branch they start from D06 on Vimeo and D28 on Canva. A simulated one-click XSS on the main host lists 13 doors on
Vimeo, 17 on Canva, 13 on Pinterest and 9 on Playtika; beta printed "Unlocked: 0" for each.

Independent review of `f0347e5e` proved ten defects (hidden doors, verdicts too sticky or lost on a re-write, a
failed summary failing the write). A re-check of the fixes at `dcbea6a1` found no blockers and eight small leftovers.
All eighteen are fixed with regression tests in `tests/test_chain_grounding.py`.
The seven failures in the related suites also fail on a clean export of the base.

## Open

- Not in this branch: a `cspt` chain word, tag vs attribute HTML injection, next-door hints from other programs.
- Merge waits for Ryushe to see the Vimeo and Canva before/after lists. This file goes at merge.
