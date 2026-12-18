# Custom Enforcer

Read this when custom code with readable source blocks a path: a home-grown sanitizer, escaper, URL validator, or postMessage origin check.

**Policy:** `injection-testing-policy` owns sanitizer, filter, and parser-split
testing; load it before the first deliberate live probe. The selected XSS lane
still owns proof.

For a named library such as DOMPurify, start with
`references/technique-packs/sanitizer-library.md` instead. Fuzzing the code
offline means no WAF, no rate limit, no edge challenge, and thousands of inputs
a minute; reading it tells you where to aim: what the check looks at, what it
never mentions, and whether it runs before or after decoding.

## Running extracted target code: the approved runner

**This is a designated boundary.** Running JavaScript extracted from an
in-scope target's own bundle is approved in `scripts/enforcer_harness.py`. That
harness copies the code into an empty temporary directory, runs it in a fresh
headless Chromium context with networking off (every request is blocked and
recorded), and never evaluates it in Python or from your working tree. Read the
extract before running it: it should be the application's own check, not
something you haven't looked at. Chromium's own sandbox stays on. If launch
fails with "Chromium sandboxing failed", the host's AppArmor profile doesn't
cover Playwright's headless-shell binary (`scripts/README.md` names the path);
ask Ryushe to update the profile. Use `--no-sandbox` only while that waits: it
keeps networking off and records the sandbox state in the summary. Don't run
target code any other way (Node, a Python eval, your own browser profile).

**Optional harness for a concrete offline question.** A harness is a bounded
offline check of extracted code, not a required step, a coverage claim, or a
substitute for mapping the surface or one live confirmation. Use one only when
a named sanitizer, validator, origin check or framework path with shipped code
blocks the path, or live testing cannot separate code from sink behavior. Don't
build one for a black box you can't extract, or when a direct live test answers
the question faster. `<lane-root>` is the resolved program/lane storage root
(`bounty-storage`; `--lane` is the platform lane like `web`, not the class).

**Find before building.** Check `<lane-root>/xss/harnesses/README.md` (the
per-program bundle index), the control card and MapStore for an existing
harness. Reuse or extend it only if its README's shipped version, source and
sink context still match; otherwise update it or skip it. A harness bundle is
run evidence/fixture, not a BBH script: `skills/xss/scripts/enforcer_harness.py`
is the maintained runner; promote only generalized runner logic through
`script-manager` + `SCRIPT_POLICY.md`.

**Keep only what is worth keeping.** When you build one, write the extracted
check, candidate file, fixture, and a `README.md` (control id, source/version,
what it runs, run command, inputs, last verified date, what fired, when to
reuse it) under `<lane-root>/xss/harnesses/<control-id>/`, with each run's
outputs under `runs/<run-id>/` there. Add or update that bundle's row in the
lane index whenever it is created, the shipped control changes, or a run
changes its conclusion; link it on the control card. A scratch-only one-off
that won't be maintained can stay in run scratch and be discarded instead of
being promoted to the index. The temp copy this runner makes is execution
isolation, not storage.

## Steps

1. **Extract** the check and what it calls (helpers, regex constants) from the
   deobfuscated bundle (`scripts/README.md` lists the bundle tools). Include
   everything between the input and the sink: renderer → sanitizer →
   post-processing such as mention, emoji, or link rewriting. Edits made after
   sanitizing are where many of these bugs live. Expose it as a global, for
   example `window.enforce = function (input) { … }`.
2. **Read.** `hints` prints the regex literals plus the event handlers, tags,
   and URL schemes the code never mentions; candidates using those go first.
3. **Run** through the sink the app actually uses:

   ```bash
   bbh skills/xss/scripts/enforcer_harness.py hints --code enforcer.js
   bbh skills/xss/scripts/enforcer_harness.py run --code enforcer.js \
     --call 'enforce(input)' --sink innerHTML --out <lane-root>/xss/harnesses/<control-id>/runs/<run-id>/
   ```

   Sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
   `srcdoc`, `href`, or `none` (inspect the return value). Add your own
   candidates with `--candidates <file>`, using `__HX__` as the execution marker.
4. **Read results** in this order: `fired` (executed), `structural` (an
   executable node left in the live DOM), then `css`. For each, compare the
   output snippet with the input: what did the check change, and what did the
   browser's parser do afterwards?
5. **Aim at the code's own logic.** Write candidates for each branch and regex
   edge. Common failures in custom checks: a single-pass replace; an event
   blocklist missing names; `/` as an attribute separator; checking before
   decoding; `startsWith('http')`-style URL checks against schemes padded with
   tabs, newlines, or entities; origin checks with unanchored regex,
   unescaped dots, or `endsWith` without a leading dot.
6. **Confirm once, live,** through the app's real input and sink, in the task
   browser as an owned account, to the selected lane's proof standard. A
   candidate that fires offline but not live means the live path differs
   (another sanitizer on the server, a different sink, CSP); trace that
   difference with the defense-chain steps (`references/defense-chain.md`).

## Limits

- The harness tests the client copy only. The server or another view may
  sanitize differently, so the same value can still land somewhere this check
  never runs.
- Events that need user interaction are reported structurally, never as fired;
  what fires can vary by browser version, so confirm live.
- The extract must run on its own: include any helpers or globals it uses.
- There's no per-call timeout; an extract that loops forever on some input
  hangs the run.
- For an origin check, use `--sink none` with candidates aimed at the target's
  host (for example `https://target.example.evil.test`); the generator doesn't
  make those.
- It uses a string and DOM oracle: a miss is not proof of safety.

## Proof

Controlled input reaches a live executable node or navigable `javascript:` URL
through the application's own sink, reproduced in a named browser and version.
Name the link that failed: the check's logic, its configuration, the sink it
feeds, or an edit made after it ran.
