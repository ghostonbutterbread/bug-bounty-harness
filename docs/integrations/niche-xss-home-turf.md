# niche_xss: measured against DOM Invader's own test pages

- **Why:** Ryushe's goal is the best niche XSS finder there is. The first version was never compared with the market
  leader (PortSwigger's DOM Invader v3, 11 Dec 2026), so this branch measures it on that tool's public test pages and fixes what it missed.
- **Branch / base / target:** `feat/niche-xss-home-turf`, from `origin/beta` d3fcf4e0, into `beta`.
- **What changes:** `agents/niche_xss/` (recorder, replay, hunt, report, cards, private, lab), `skills/xss/scripts/niche_xss.py`,
  `tests/test_niche_xss.py`, and the script's docs.
  - values the server prints into the page (marked as a guess), XML answers, options inside options, two options only the browser reads
  - messages: fixed starts and ends, base64, query strings, JSON inside JSON, lists that slip past `includes("<")`, late and
    every-Nth handlers, real messages as examples, senders that are a frame of the page or a sandboxed copy
  - frames' own handlers are hunted too, and private data told to any window is reported
  - clobbering with a web address, one element holding every attribute, Enter in text boxes
  - our recorder stopping inside a frame is a failed replay now (it used to be silent in sandboxed frames)
- **Baseline (beta):** 123 pages, 115 finished: 35 ran script, 15 reached a sink, 65 nothing.
- **Now:** see the numbers in `skills/xss/scripts/README.md`.
- **Tests:** `selftest` (89 lab pages) and `tests/test_niche_xss.py`.
- **Not done:** DOM Invader itself was not run next to it: it needs Burp, whose licence only Ryushe can accept.
- **Remove this file at merge.**
