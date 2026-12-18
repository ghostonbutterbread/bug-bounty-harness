# XSS value: tiers, ranking, and chain checks

Read this to size depth for a domain or path before putting bypass, takeover, or reliability work into it.

`impact-fit-policy` owns how effort gets allocated; this file gives it the
XSS-specific answer. Value sizes depth. It never closes a path or blocks a discriminating probe.

## Ask the inverse question first

For each domain: **if attacker script ran here, what's the best outcome?**
Answer it from the `trust-map` gadgets. `map_store.py query --needs xss` lists
what script unlocks; `--gives xss` lists what gets you script.

| Tier | Script on this domain can… |
| --- | --- |
| **A** | take over an account or mint lasting access, directly or through a trust edge |
| **B** | act as the victim or read their protected data |
| **C** | nothing directly, but something trusts this domain (CORS, postMessage, OAuth redirect, cookie scope, another domain's CSP); confirm the edge and it moves up |
| **D** | nothing found: sandboxed user content, or a static site with no trust edge |

Rate execution difficulty separately: **none** (no enforced CSP, report-only,
or effective `unsafe-inline`), **bypassable** (an enforced CSP that allows a
gadget such as your own GTM container, a host where anyone can publish, JSONP,
or a gadget library; see `csp-bypass`), or **strict** (nonce or hash with
`strict-dynamic` and no known gadget).

Program rules apply here too: payout floor, excluded classes such as self-XSS,
and scope. A chain that can't clear the floor stays a gadget.

## Rank

Order by tier, then execution difficulty, then whether the chain clears the
program's bar. **A weak CSP never ranks a domain by itself.** A weak CSP on a
tier-D domain is a breadth target; a strict CSP on a tier-A domain still earns
depth through gadgets and the custom-enforcer harness. Among equals, warm leads
and `close-to-bug` gadgets go first.

The tier sits next to the router's pressure state:

| Tier + pressure | Next |
| --- | --- |
| A or B, warm or hot | chain checks, then depth (`references/grind.md`) |
| A or B, cold | grind's discovery step: the tier pays for finding paths |
| C | confirm the trust edge first (cheap), then treat as A or B |
| D, hot | prove execution and log the gadget; research passes, the harness, and takeover work wait for a chain |
| D, warm or cold | characterize the boundary with the normal families, log `html-injection@<host>` gadgets, no extended campaign |

Tiers size effort; they do not override the router's rule to keep pressure on a
warm vector until its boundary is understood.

## Chain checks before depth

These checks take minutes and save hours of takeover work on paths that turn
out to be self-only. They size depth; they do not gate a permitted probe.

**a. Delivery: can someone other than the attacker reach this content?**

- **Now:** view it as a second owned account, logged out, and from another role
  or tenant. Content you send to someone can render differently on their side,
  so look at it as the recipient.
- **Widen:** can you change who sees it? Try each way to widen reach with owned
  accounts: a visibility toggle, publishing, or a search listing; a share link,
  an invite, or an ownership transfer; team, org, workspace, or business-account
  membership; a comment, mention, DM, or chat share on someone else's object;
  duplicating, templating, exporting, or emailing it; a "report this" flow into
  a staff view (under `blind-xss` rules); link previews, embeds, and
  notification text. The full list is in the "Widen reach (delivery)" section
  of `xss-escalation`'s `references/idea-catalog.md`.
- **Reflected or DOM:** is it a link or page a victim reaches without the
  attacker's own state (cookie, storage, header)?
- Still self-only after every lever: not a full takeover grind, but don't close
  an untested execution path—send a context-fit proof payload if the consumer is
  plausible, then write the gadget (`needs <carrier>`, such as `csrf@<host>` for
  a login CSRF; `gives xss@<host>`) with its live-tested limit.

**b. Impact: would script here reach the payoff?**

In the task browser, on the same domain, as an owned account, run the body of
the would-be payload in DevTools: the request it would send, the token it would
read. Does it reach the payoff gadget (email change, key creation, the
cross-origin read)? If not, which link breaks: a re-auth prompt, `HttpOnly`, a
CSRF token, CORS, or the wrong origin? A UI prompt is a claim about enforcement,
so take it to `assumption-testing`. Draw ideas from the catalog, not only the
obvious action. Owned accounts only, send nothing outside, and clean up.

**c. Known blockers:** look up this path's recorded blockers in memory,
MapStore, and Attempts (a writer returning 403, a provisioning gate, an escaped
context) and re-test them live first. A recorded blocker is a hypothesis, not a closure.

**Outcomes**

- **Holds** delivery and impact → `references/grind.md` covers domain-wide
  depth.
- **Breaks at link L** → hunt L if your own access can reach it. Otherwise
  record the gadget with its tried, untried, and blocked links (the
  `impact-escalation` handoff) and move to the next ranked target. This is a
  blocked or lower-ranked chain, not a negative XSS result; keep untested
  discriminators open. A bypass on a broken chain is a gadget, not a campaign.
- Re-run the checks when the trust map changes.

These checks prove the chain from the execution context, not the XSS itself.
Execution proof stays with the selected lane.
