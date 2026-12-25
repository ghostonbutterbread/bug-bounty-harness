# niche_xss: record a page once, attack an offline copy

**Status:** in review on `feat/niche-xss-signals`. Remove this file when it merges.
**Base / target:** `beta` at `02724253` / `beta`.

## Why

Ryushe wants agents to be guided to niche XSS by signals from a script, so they don't have to remember it, and
wants the scripts to be the best niche XSS finder there is: agents get new ideas from it, learn from it and have
places to begin. Before this, 95 of 34,610 XSS-class attempts were tagged prototype pollution.

## What it does

- `skills/xss/scripts/niche_xss.py` is the command. The code is in `agents/niche_xss/`.
- It records one page load, or reads a HAR or mitmproxy file, then replays it in Chromium with the network off.
- It learns what the page asks for, marks each of those places, and follows the marks to a sink.
- It says what it has, what's missing and what to try. `verdict` feeds the answer into the next run.

## Ideas taken from other tools (no code copied)

DOM Invader, pphack, PPScan, ppfuzz, page-fetch, dalfox, postMessage-tracker, posta, jsluice, CSPTBurpExtension,
untrusted-types, domloggerpp, eval_villain, domdig, ppmap, Foxhound, JAW and TheThing.

## Checks

- `tests/test_niche_xss.py` (35 tests); `niche_xss.py selftest` (61 lab pages, 10 of them safe look-alikes).
- An independent review of checkpoint `d34b9581` found 24 defects, each with a script that showed it: the tag leaking
  through redirects, a skipped CORS check, account data in shared reports, and pages replayed wrongly. All are fixed,
  its scripts were rerun on the fixed code, and each has a lab page or a test now.
- An agent given only the skill found the tool and used it in its first steps; what confused it is fixed.
- Google Firing Range, 99 DOM pages we didn't write. The numbers are in `skills/xss/scripts/README.md`.
- One real recording (Bingo Blitz), replayed offline: it found the pollution bug we already knew about.

## Not done

- Binary WebSocket messages aren't read. A value that the page hashes or rebuilds is lost.
- When a program wants a tag, popups, service workers and shared workers are left out of the recording, because not all
  they send can carry it. A worker's own WebSocket is taken away for the same reason. In an attached browser a worker
  can be quicker than that; the report then says a socket went out without the tag.
- Nothing it found on a real site has been confirmed live yet.

## Turning it on

Merging to `beta` is enough: skills are read from the runtime checkout. Nothing runs by itself.
