---
name: js
description: Use when collecting or hunting JavaScript for application behavior and security leads.
---

# JavaScript Router

Use `/js` to choose between acquiring JavaScript evidence and interpreting it. An unqualified request such as "hunt the JavaScript" or "dig into the JS" means **run `/js-hunt`**; the operator need not name a class.
**A program's JavaScript is all in one folder**, its library's `downloads/`, which every pull and `find` print. Search there. Scripts you save in Shared get stored there on their own, so don't move them or look them up one by one. Only have a name, address, old path or hash? `bbh agents/js_analyzer.py find <program> '<text>'` sends nothing.
Trace a strong lead or local artifact immediately; a missing inventory is not a gate.
Use `/js-pull` for broader collection when permitted. `/js-hunt` defaults to online: review workers stay offline,
then live-validate selected leads under the normal policy chain. Offline/static
requests use available artifacts with no target traffic and report missing material as a gap.
Collection-only requests stop after a usable corpus exists.

## Profiles, diff and evidence

Every `js_analyzer.py inventory` pull emits `manifest.json` `js_profile`, `diff`
and `evidence_ledger` sections plus `<run-root>/diff.jsonl`,
`<run-root>/evidence_ledger.jsonl`, and persisted `<library-root>/profile.json`.
Read `js_profile` and `diff` before review: changed/new script, inline and
source-map hashes are unobserved and high-signal; unchanged hashes keep their
`js_observations` depth. The ledger emits source/sink rows keyed by build
`sha256` and character `offset`/`line`/`column`; cite those instead of stale
offsets across a rebuild.

Profiles describe build shape, not the program: `chunked` or `standard`. Inventory auto-detects
chunked runtime/manifest evidence and persists it; keep `chunked` when a pull sees no new evidence,
and override with `--js-profile` only when observed evidence differs. For `chunked` (or an observed
chunk runtime), read [`references/chunked-profile.md`](references/chunked-profile.md): live-drive
normal routes/flows with the task browser/proxy to collect initial, lazy/route chunks, pass observed
URLs with `--input` and `--provenance-input`, and close route → chunk → module → consumer. `--page`
sees only initial scripts and preloads; treat chunks as a build graph, not standalone files.

## Intent Routes

- **Pull/inventory** -> `/js-pull`: `bbh agents/js_analyzer.py inventory` handles
  acquisition, hashing, source maps, chunks, provenance, diff, ledger and packets.
  Collection is not review.
- **Standalone hunt** -> `/js-hunt`: adaptive behavior map, deep trace, acquisition
  and synthesis produce leads and specialist handoffs, not strings.
- **Existing investigation** -> read [`references/analysis-lens.md`](references/analysis-lens.md);
  do not start a broad campaign merely because JS is relevant. Acquire missing
  code via `/js-pull` when needed and permitted.
- **Focused hunt** -> `/js-hunt --focus endpoints|params|secrets|application-logic|dataflows`
  (or the equivalent request). Focus biases review, not scope or proof.
- **Wordlists** -> review JS-derived routes/fields through `/js-hunt`, then load
  `/create-wordlists`; execution stays with `/use-wordlists` or `/fuzz`.

Legacy `analyze` maps to hunt; `deep` and `offline-fanout` are effort/execution choices within hunt;
`generate` maps to the reviewed candidate handoff. `prompts/js-playbook.md` (`bbh --print-command`) and
`skills/js/references/offline-fanout.md` are relative to the BBH repository root. Do not invoke legacy
`bbh agents/js_offline_campaign.py` unless asked.

## Tool Map

- **Its XSS source/sink census is not a surface map.** Run
  `skills/xss/references/deterministic-surface-pass.md` alongside it; its
  definition-of-done gates any zero.
- **BBH JS inventory** (`bbh agents/js_analyzer.py inventory`): acquire, hash,
  deduplicate, extract signals, emit diff/offset ledger/profile, and create
  bounded review packets; owned by `/js-pull`.
- **JSLuice**: AST-derived URL/request-shape or secret leads from selected local
  artifacts; Load `/jsluice`. Parser matches do not prove endpoints or vulns.
- **Native subagents**: optional bounded packet reviews under `/js-hunt`; the
  parent verifies evidence and synthesizes. No fixed team runner.

## Shared Boundaries

Apply program rules and `general-security-testing-policy` / `live-testing-policy`
before any fetch or browser interaction; load `resource-safety-policy` for local
processing and `artifact-decomposition-preflight` before first search of a
corpus. For script-run coverage judgment, load `/bb-script-rules`. Offline
review never authorizes a live probe; in `/js-hunt`'s default mode live
validation is a separate stage. Vendor hosts are never targets, but vendor JS an
in-scope page runs is in-scope behavior, tested via that page.

Keep `page/flow -> JS URL -> sha256 -> packet/module -> behavior -> related
request -> next discriminator`. A regex/AST hit, source-map name, hidden
feature, client permission check, or public-looking key is a lead, not proof of
reachability, server enforcement, or impact. Missing signals never establish
absence: a zero names the control that fired in the same command, or it is *not
yet measured*. Keep raw bundles on disk; pass bounded packets to agents.
Preserve provenance and coverage distinctions between inventory, deep review,
and separately validated live behavior.

Class skills own validation after a concrete handoff: route a concrete workflow lead to `/business-logic`;
send observed requests to `/analyze-endpoint` before `/idor`, `/access-control`, `/xss`, or other
specialist testing. Route complete exposed username/password pairs with in-scope provenance to
`/credential-exposure-validation`; do not turn them into wordlist candidates.
