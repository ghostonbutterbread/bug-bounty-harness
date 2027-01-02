---
name: pullscope
description: Use when pulling scope or recording target duplicate risk.
---
# Pullscope — Fetch Bug Bounty Scope

Fetches and parses scope from HackerOne, Bugcrowd and Intigriti.

**Policy:** load `program-testing-policy` now, before testing the program; it
owns scope freshness and program rules.

**Agent rule:** before starting work on a program, run `bbh agents/scope_puller.py <program> --if-older-than 7`. It
pulls only when the saved scope is 7+ days old; a failed refresh keeps the saved scope, warns and exits 0 (no retry for
24 h). Exit 3 means the scope was saved but the checker can't enforce every exclusion. It prints those by name: stay off
them by hand, or settle each one in `scope-review.json` (`references/platform-notes.md`) and pull again. An existing
scope dir is always refreshed from the platform and source URL it records, into the same dir; omit `--platform`. A
different `--platform` refuses unless `--force-platform` (it would replace the program's scope). A recorded platform the
puller cannot pull (e.g. `yeswehack`) is not pulled: the reason is recorded and the saved scope stays as it is. A saved
dir with no recorded source URL is not pulled either (the dir name may not be the platform handle): `--platform P
--force-platform` pulls it by name, or pass the program page URL (that writes the dir named by its handle).

```
/pullscope superdrug --platform hackerone      # also: h1/superdrug, canva --platform bugcrowd
bbh agents/scope_puller.py <program> [--platform P] [--if-older-than DAYS] [--no-release-check]
bbh agents/scope_puller.py <program-url> --html-file <rendered.html>   # client-side asset lists
bbh agents/scope_puller.py --rebuild-inventory <program>|--all   # offline, inventory files only
```

## Output
```
~/Shared/scopes/{program}/
├── in-scope.txt                 # All in-scope domains/URLs
├── out-of-scope.txt             # Exclusions the checker enforces: hosts, globs, CIDRs, URL paths
├── out-of-scope.json            # Complete platform exclusion records, including prose
├── assets.json                  # Normalized target groups/assets
├── rules-of-engagement.json     # Platform, source URL, rules text, machine tags
├── program-policy.md            # Human-readable policy summary
├── scope-items.json             # Typed inventory: apps, exes, source, hosts; enforced flag, release signal
├── scope-history.jsonl          # Append-only: added/removed/changed items, release_changed
├── scope-pull.json              # Last pull: pulled_at, last_attempt_status, last_error
├── asset-descriptions.md        # What each asset is for, when the platform says; reference only
├── duplicate-intelligence.md    # Who beat us, how crowded it is (+ .json of the pulled facts)
└── raw/                         # Raw platform response snapshots
```

**In scope?** `bbh agents/scope_validator.py check --program <program> <host-or-url> ...` answers IN or OUT with the
deciding rule, exclusions first, and lists what it can't decide: inventory `enforced: false` items (apps, exes, prose).
Scope readers prefer `~/Shared/scopes/{program}/` and fall back to legacy `~/Shared/bounty_recon/{program}/scope/`.
**Rate limit:** a pull saves the rate or daily cap the policy page states, and all we send follows it. If it missed one, set it:
`bbh skills/chromium-test/scripts/request_queue.py limit --program P --rps N` (or `--day N`).
A pull also makes one public release request per in-scope app/exe (iTunes lookup, Play page,
download HEAD); `--no-release-check` skips them. Contract and kinds: `references/scope-inventory.md`.

Bugcrowd/Intigriti specifics, and pulls failing on a rendering or asset-shape
requirement: `references/platform-notes.md` (category cards need `--html-file`).

## Duplicate intelligence

Read `duplicate-intelligence.md` before you pick a target; check whether the root cause or fix is taken, not just the title.
Every scope refresh fills its *Platform pull* block; `bbh agents/duplicate_intel.py pull <program>` refreshes it alone.
If a token fails, tell Ryushe which file it names; never ask for one in chat, print it, or open that file. Record facts the
operator supplies outside that block, per `references/duplicate-intelligence.md`. None of it is scope authorization.
