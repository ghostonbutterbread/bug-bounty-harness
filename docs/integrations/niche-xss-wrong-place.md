# niche_xss: values escaped for the wrong place, app bridges, named sinks

- **Branch:** `feat/niche-xss-named-sinks` (worktree `~/worktrees/bbh-niche-xss-3`), base `origin/beta` `2d8377a6`, target `beta`.
- **Why:** a run of OWASP ZAP 2.17.1 next to ours on the same 222 offline pages found one page we called escaped
  (`/address/location.hash/inlineevent`). The cause was general: we stopped as soon as `<` arrived escaped.
- **What went in:**
  - `recorder.js` `placeOf`/`spotOf`: where in the HTML a value lands (address, handler, srcdoc, script, attribute).
    `hunt.py` `closable`/`payloads("attr")`: payloads for that place. New card `wrong-escape`.
  - `in_app`: plays the app around a web view (`app-bridge`), and treats `myapp://` links as a hand-over to an app.
  - `hunt --sink <function>`, `hunt --no-csp`, and a warning when a page's own CSP stops the page's own code.
  - A second spelling of `javascript:`, for checks that only know the plain one.
  - `__nxskip`: once the page is quiet, skip the wait on timers up to four seconds.
  - Second looks in other company, for values (`once_more`) and for the names the page reads (`learn`). On the Bingo
    recording the options found went from 279-322, different every run, to 337 in 4 runs out of 4.
  - `WHEN` says whether script runs by itself or after which click.
- **Evidence:** lab `selftest` and `tests/test_niche_xss.py`; the ZAP comparison in `skills/xss/scripts/README.md`.
- **Blockers:** none. **Activation:** merging to beta and fast-forwarding the runtime checkout.
- **Next:** full lab, real-app recording, both benchmarks and the full suite on the merged tree; then delete this file.
