# Gadget needs and gives

- Branch: `feat/gadget-chain`, base `origin/beta` at `bbc16543`, target `beta`.
- Intent: Ryushe wants to skim gadgets and search by chain direction: "get xss" (what gets us
  XSS), "xss can" (what XSS unlocks), and a per-program chain map. Free-text `grants`/`requires`
  cannot answer that, so each gadget gets structured `needs` and `gives` terms.

## Contract

- `agents/gadget_chain.py` owns the word list (capabilities; needs-only preconditions), the
  grammar (`gives = a + b`, `needs = a + b | c`, `word@host`), host matching (`*.d` covers d and
  subdomains) and `IMPLIES` (xss gives victim-session, csrf, html-injection on its host; a session,
  stolen token or ATO gives csrf/victim-session; host-control gives xss and cookie-write).
- MapStore stores `needs` (list of alternatives) and `gives` (list) on the index entry, mirrored
  as `Needs:` / `Gives:` (and `Headline:`) body header lines.
  - `write --needs --gives`: the CLI refuses a `gadget` write without both; the API validates when
    given and refuses them on a non-gadget.
  - `chain --path --needs --gives --headline --reason`: in place; path, timestamp and marker tags
    stay; `chain_history` records changes; an empty headline clears it.
  - `query --needs <word>` (includes what the word implies) and `--gives <word>`; gadget pointer
    lines print `needs X -> gives Y`; intent summaries carry needs/gives/headline.
- Goal-plan `close_gadgets` rows carry needs/gives when set.
- map-store skill: write with needs/gives, title convention (plain words, at most 70 chars, no
  FID prefix or path), `chain` command; reference lists the words, hosts and matching.

## Evidence

- `agents/test_gadget_chain.py`, new map-store tests (`test_chain_is_set_in_place...`,
  `test_chain_refuses...`, `test_cli_gadget_write_requires_chain...`), close-gadget plan test.
- 33 affected test files: 381 passed, 1 failed (`test_manual_places_to_hunt_skill`, pre-existing on
  beta, logged in BUGFIXES.md).

## Activation

- Merge to beta; the `bbh` launcher then runs it. Backfill of the 619 live gadgets (offline agent
  labels, checked by the same parser) is applied with `chain` after merge.
- Board side: bounty-board `feat/gadget-chain-cards` reads the index fields.
