# Grind a domain

Read this when a tier-A or tier-B domain or path looks worth deeper work
(`references/xss-value.md`).

Grinding is a mode, not a technique list: the unit of work becomes **the whole
domain**, and the depth skills you already have run on every path you can find
there. The methods live with the owners below. Their idea lists aren't
ceilings, so keep inventing mechanisms that fit what this app does.

## A. Find every path on this domain

| Need | Owner |
| --- | --- |
| Writers that feed a field, and other write paths to it | `references/source-acquisition.md` (writer inventory) |
| Routes, forms, parameters, and flags as the app really uses them | `live-map` in the task browser; `parameter-mining` |
| JavaScript this domain's pages load (not the whole corpus) | `js` → `js-pull` inventory, filtered by loading page |
| Client-side flows from hash, query, storage, `window.name`, postMessage | `scripts/domtaint.py`, `scripts/xss_canary_mapper.py`, `scripts/msglisteners.js` |
| Later views of the same value (export, email, feed, admin, notification) | `references/lifecycle.md` |
| Hidden or flagged features and unmounted consumers | `references/consumer-reach.md` |
| New surface on this domain | `surface-expansion` |

Register each path in `/coverage`. A path list is a queue, not coverage.

## B. Work each path to a result

A single field can still be self-only; check delivery and impact before spending
heavily. Then work it:

- **Method:** `hypothesis-live-testing` (change one thing, compare, keep going
  while the response teaches you something; a refusal tells you what the
  control reads).
- **First test, then theory:** send a context-fit proof payload early; after a
  non-fire, state a defense thesis and class thesis for each next family
  (`injection-testing-policy`).
- **Ideas:** the idea tree (`references/payload-engineering/idea-tree.md`) and
  its leaves.
- **Which layer blocked:** `references/defense-chain.md`; WAF questions go to
  `waf-live-policy`, CSP to `csp-bypass`.
- **What else to vary:** the eight axes in
  `references/continuation-dimensions.md` (input location, request shape,
  encoding, auth state, consumer, producer, delivery context, defense layer).
  When a control holds, start with the axes it doesn't read.

## C. Look for what the developers didn't think of

For each feature on the domain, write down what it assumes and test that
assumption on the server: `assumption-testing` for client-side rules,
`business-logic-modeling` for role and workflow expectations, and
`hypothesis-expansion-policy` for anything that fits no category.

## D. Pull out checks you can read

When a check with readable source blocks a path (sanitizer, URL validator,
origin check, escaper), test the code itself instead of guessing at the live
site:

- named library: `references/technique-packs/sanitizer-library.md`
- custom code: `references/technique-packs/custom-enforcer.md` (offline harness)

Offline results are candidates. Confirm each one once, live, through the app's
real sink.

## E. Done

The domain is done when every registered path has a finding, or an exhaustion
claim in the `continuation-dimensions.md` format: the axes varied, the layer
that held, and the axes left untried and why. A missing owned account or
fixture is a blocker, not exhaustion. Then go back to the ranking for the next
target.
