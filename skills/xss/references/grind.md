# Grind a domain

Load from `xss` after a tier-A or tier-B domain passes its dry run
(`references/xss-value.md`). Grinding is a mode, not a technique list: the unit
of work becomes **the whole domain**, and the depth skills you already have run
on every path you can find there. The methods live with their owners below.
Their idea lists are not ceilings, so keep inventing mechanisms that fit what
this application does.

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

Run the path's own dry run first: the domain passed, but a single field can
still be self-only. Then work it:

- **Method:** `hypothesis-live-testing` (change one thing, compare, continue
  while the response teaches; a refusal tells you what the control reads).
- **Each payload family:** state a defense thesis and a class thesis
  (`injection-testing-policy`).
- **Ideas:** the idea tree in `references/payload-engineering/idea-tree.md` and
  its leaves.
- **Which layer blocked:** `references/defense-chain.md`; WAF questions go to
  `waf-live-policy`, CSP to `csp-bypass`.
- **What else to vary:** the eight axes in `references/continuation-dimensions.md`
  (input location, request shape, encoding, auth state, consumer, producer,
  delivery context, defense layer).

## C. Look for what the developers did not think of

For each feature on the domain, write down what it assumes and test the
assumption on the server: `assumption-testing` for client-side rules,
`business-logic-modeling` for role and workflow expectations, and
`hypothesis-expansion-policy` for anything that fits no category.

## D. Pull out checks you can read

When a check with readable source blocks a path (sanitizer, URL validator,
origin check, escaper), test the code itself rather than guessing at the live
site:

- named library: `references/technique-packs/sanitizer-library.md`
- custom code: `references/technique-packs/custom-enforcer.md` (offline harness)

Offline results are candidates. Confirm each one once, live, through the app's
real sink.

## E. Done

The domain is done when every registered path has a finding, or an exhaustion
claim in the `continuation-dimensions.md` format: the axes varied, the layer
that held, and the axes left untried and why. A missing owned account or
fixture is a blocker, not exhaustion. Then return to the ranking for the next
target.
