# niche_xss: ports, workers, real clicks, links that pick the server

- **Branch:** `feat/niche-xss-ports` (worktree `~/worktrees/bbh-niche-xss-4`), base `origin/beta` `5e796e88`, target `beta`.
- **Why:** checking the feature list PortSwigger published for DOM Invader v3 against ours showed these four gaps.
- **What went in:** `recorder.js` `handedOut`/`eventFor` (ports), `asks` (which server a request goes to), `trusted`;
  `replay.py` `IN_WORKER`; `hunt.py` `messages(handlers)` for ports a page gives away. 21 new lab pages.
- **Evidence:** lab `selftest`, `tests/test_niche_xss.py`, both benchmarks rerun. The two port attacks and the port
  leak also worked from a second site in a plain Chromium, and the safe page stayed quiet.
- **Blockers:** none for the merge. The DOM Invader run waits for Ryushe to accept Burp's licence.
- **Activation:** merging to beta and fast-forwarding the runtime checkout. **Next:** full suite, merge, delete this file.
