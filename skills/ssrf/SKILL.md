---
name: ssrf
description: "Use when testing SSRF: URL fetchers, webhooks, importers, metadata, internal reach, redirect bypass."
---

# SSRF Testing

Use for Server-Side Request Forgery: server-side features that fetch, render,
import, preview, proxy, convert, or validate attacker-controlled URLs or network
resources.

**Pair:** load `injection-testing-policy` now, before the first payload; it
owns the mutation method and when a vector counts as closed.

This is a RAG-style skill. Load a small "where to look" reference first, then a
small "what to try" reference once a fetch surface exists. Treat references as
idea seeds, not checklists or ceilings.

Do not treat a blocked URL as a dead lane when fetch behavior exists. A public
callback hit, DNS lookup, parser error, redirect difference, private-IP block,
scheme-specific error, async queue behavior, or status delta is signal. Signal
means classify the fetch/filter boundary and enter pressure mode.

An attributed server-origin HTTP callback proves fetching, not internal reachability
or impact; DNS alone proves only resolution. Follow confirmed fetching into
plausible internal services, pages, APIs, and metadata paths. Determine what
the fetcher can access, return, or do, including whether credentials or other
sensitive data are exposed. Sensitivity and the absence of an owned fixture are
not reasons to avoid testing; program scope and concrete harm govern the next
action.

## Load Order

Read `general-security-testing-policy` first and follow its Cold-Start guidance (mirrored in `agents/index.md`):

1. **Scope Gate** — Read program scope, owned-account context, and
   live-testing policy. Check `~/Shared/scopes/{program}/` first, then
   `~/Shared/bounty_recon/{program}/scope/`. If no scope exists, try
   `/pullscope`. If the program has no published scope, write `no scope` stub.
2. **Cold Surface Pass** — Look at the target for
   fetch/URL-handling surfaces directly. Observe what the app does with URLs.
   Avoid broad prior-state reads until the agent has current observations.
3. **Fresh Observations** — Aim to identify 3-5 fetch surfaces, URL parameters, webhook
   endpoints, or import flows from direct observation. A narrow or
   already-warm surface need not meet a count; it is orientation, not a quota.
4. **Memory Overlay** — Now read `injection-testing-policy` once a URL/fetch
   sink exists or is strongly suspected. Query prior MapStore/hunt entries for
   the concrete URL, parameter, fetch surface, or parser boundary the agent
   found. Use prior results to rebound from known boundaries and avoid
   duplicates, not to choose the first target.

**Depth.** Once any probe produces signal on an owned surface, load
`hypothesis-live-testing` and stay in its mutate-compare-continue loop while
responses still teach. Build each family from a defense thesis and a class
thesis (`injection-testing-policy`). The surface is gated once, not per
payload; do not leave a warm vector to record a blocker.
5. Read `references/common-locations.md` to decide where to hunt.
6. After finding a fetch surface, read `references/idea-seeds.md` for bypass,
   parser, metadata, header, WAF, and segmentation ideas.
7. Optional deeper packs:
   - direct outbound fetch -> `references/technique-packs/baseline-fetch.md`
   - allowlist, hostname, IP, redirect, or URL parser filtering -> `references/technique-packs/parser-redirect.md`
   - cloud metadata or internal protocol reachability -> `references/technique-packs/metadata-scheme.md`
   - approved DNS rebinding or validation/connection resolution differential -> `references/technique-packs/dns-rebinding.md`
   - confirmed GET-only fetch when downstream POST or action is the question -> `references/technique-packs/get-to-post.md`
8. The baseline, parser, metadata, and DNS packs cover blind/async fetchers,
   parser, address, DNS, redirect, scheme, cloud/container, request-shape, and
   protocol-boundary families; the GET-to-POST pack narrows the method boundary.
   Load the pack that matches observed behavior;
   do not repeat the short idea seeds as a ceiling.
9. Read `prompts/ssrf-playbook.md` only for deep review, stuck — resolve with `bbh --print-command`
   analysis, or report writing.
10. Route instead of duplicating:
   - URL/parser/filter bypasses -> `/bypass`
   - URL fetcher may build a shell command with the supplied URL -> `/rce`
     and `rce-exploration`'s `references/url-fetch-shell-substitution.md`;
     a fetch or callback alone is not evidence of command execution
   - header-required metadata or proxy trust behavior -> `/headers`
   - WAF/rate-limit blocks -> `/waf`
   - profile image or upload fetchers -> `/pfp`

## Workflow

1. Mine the current application map, UI/API flows, and JavaScript for URL-handling
   candidates, then identify the server-side fetch sink and parameter.
2. Form a first-pass hypothesis about how the app handles that URL/fetch
   surface from direct behavior.
3. Query MapStore and prior attempts for this URL/fetch surface to avoid
   duplicate work and reuse known parser/filter boundaries.
4. Confirm server-side fetching with a controlled callback when possible.
   Distinguish DNS resolution from HTTP and server requests from client-side
   navigation. Otherwise compare attributable response/status, timing, job
   state, or other server behavior and state the evidence limits.
5. If no callback, reflection, status change, or visible delta appears, classify
   likely controls anyway: allowlist, private-IP block, redirect handling, DNS
   timing, scheme block, URL parser split, sanitizer, WAF, or async fetch.
6. Use idea seeds that fit the observed filtering/routing behavior. Cover
   mechanism-distinct variants at the permitted rate; expand a family when it
   behaves differently and stop repeating equivalent normalized variants.
7. Map plausible internal destinations from the app and observations. Test
   whether internal content, authenticated service behavior, sensitive data,
   credentials, or an action is accessible. For blind fetches, look for response
   sinks or attributable indirect effects; do not infer a response from a hit.
8. Stop when impact is proved, a concrete scope/harm gate blocks the next test,
   or distinct variants explain the remaining control. Record the missing link
   rather than calling the class closed.

## A control stopped you

<!-- control-log:start -->
**A control stopped you? Log it.** If a filter, sanitizer, encoder, validator, allowlist, CSP, WAF rule
or owned-pair authorization check stopped your test, and getting past it could lead to a bug or start a
chain toward one, write it down now. Not sure? Write it down and mark it unsure. Add these to the Attempt
you're recording, and `append_attempt.py` finds the control's card or files one:

- `"control": "<short name>"` and its `"verdict"`: `encoded`, `stripped`, `rejected`, `raw`, `truncated`
  or `transformed`.
- `"bypass"`: `immediate` when getting past it is the bug; `chain` when it's one hop of a longer chain,
  with `"next": "<what the next hop needs>"`; `unknown` when you can't tell yet.
- `"unsure": true` when you're not sure it's a security control.

Without an Attempt, run `bbh agents/controls.py add --program <program> --url <url> --stops "<what it
blocked>" --bypass chain --next "<next hop>" --run-id <run>`. Link hops that both have cards with
`controls.py record --name "<this hop>" --next-control <next card id>`. A CAPTCHA, challenge page, 429 or expired session
that only stops you working is a blocker, not a control: no card.
<!-- control-log:end -->

## Pressure Mode

Resolve the canonical lane stream with `resolve_attempts_path(...)` and write
every deliberate SSRF probe through `append_attempt(...)` to
`<lane>/attempts/_runs/<run-id>/attempts.jsonl`. Record the exact URL payload,
payload family, placement, expected fetch behavior, callback or response
evidence, observed filter, block reason, and next mutation. Class, payload
family, target, parameter, and input location are redacted event metadata. Use
`read_attempt_bucket(program, where=..., limit=...)` for bounded cross-run
discovery and `read_attempts(exact_path, ...)` for exact-run forensic review.

Use this state model:

- `cold`: no fetch, DNS, parser, timing, status, or callback signal yet.
- `warm`: some fetch/filter behavior appears, but reachability is unproven.
- `hot`: controlled callback, redirect behavior, parser split, or partial
  internal-routing clue exists.
- `exhausted`: representative families failed and the fetch/filter boundary is
  understood.

Only pivot automatically from `cold` or `exhausted`. If the lane is `warm` or
`hot`, keep pressure on the same fetch vector with matching mutation families
unless policy, ownership, rate, or safety gates stop the next probe.

Typical SSRF pressure ladder:

1. identify fetch sink and trigger timing
2. public callback proof
3. request-shape capture: method, headers, user agent, redirect behavior, DNS
   timing, body/content-type, and auth context when visible
4. block classification: scheme, hostname allowlist, private IP, redirect,
   parser split, content-type, async queue, WAF, or header requirement
5. family queue, chosen from the block classified at step 4 rather than rotated
   (see the table below)
6. internal-surface discovery at a low rate: architecture-led destinations,
   IP/root checks, internal pages/APIs, service identity, metadata, and
   observable responses or effects, including sensitive exposure when reached
7. impact proof, residual next probe, or exact kill reason

Every family at step 5 bets on the same shape: **the validator parses the URL
one way and the fetcher connects another way.** Pick from the block you actually
classified; a rotated list teaches nothing.

| Family | The disagreement it bets on | Shape |
|---|---|---|
| alternate IP encodings | validator string-matches a decimal dotted quad; the resolver accepts other radixes | `http://127.1/`, `http://2130706433/`, `http://0x7f000001/`, `http://017700000001/` |
| userinfo confusion | validator reads the host as everything after `//`; the fetcher reads it after `@` | `http://allowed.example@127.0.0.1/` |
| IPv6 forms | validator has no IPv6 branch at all | `http://[::1]/`, `http://[::ffff:127.0.0.1]/` |
| redirect following | validator checks the first URL; the fetcher follows a 30x to a second one | owned host returning `302` to an internal target (none is provisioned and ngrok-style tunnels are denied: `parser-redirect.md`) |
| DNS rebinding / TOCTOU | validation and fetch resolve independently | controlled name with a short TTL, or A/AAAA split |
| suffix or prefix allowlist | validator uses `startswith`/`endswith` instead of parsing | `http://allowed.example.attacker.test/`, `http://attacker.test/allowed.example` |
| scheme handling | the sink is a general URL opener, not an HTTP client | `file://`, `gopher://`, `dict://` where the stack supports them |
| parser split | validator and fetcher disagree on fragments, backslashes, or whitespace | `http://allowed.example#@127.0.0.1/`, `http://allowed.example\\@127.0.0.1/` |
| Host/header trust | routing happens downstream on a header the validator ignores | preserved `Host` or forwarding headers on an allowed destination |

Acceptance is not a bypass and a callback is not internal reach: confirm which
destination was actually connected to before escalating to step 6.

## Primary Harness

```bash
bbh agents/bypass_harness.py --target https://target.example/fetch?url=x \
  --type ssrf --param url --program target --concurrency 5 --rps 2
```

Lower concurrency and RPS when rules are unclear or the fetcher fans out server-side.

## Proof Standard

Record each claim separately: server-side HTTP fetch, internal reachability,
response visibility, privileged access, and concrete impact. Promote a finding
only for a demonstrated security boundary or consequence, not for a public
callback alone. Blindness concerns response visibility, not whether an internal
destination was reached. Do not promote client-side navigation, DNS-only lookup
as an HTTP request, generic errors, or unsupported timing speculation.

Once a demonstrated security boundary or consequence is captured in the findings ledger with an FID, load `impact-escalation` and its registered `ssrf-impact-escalation` overlay for app- and stack-specific consequences before final reporting. Do not delay initial capture for a hoped-for metadata, file-read, or internal-action chain. A public callback alone remains a fetch signal under this skill, not a finding to inflate.

## Escalation And Stop Conditions

After proving a server-side fetch, pursue internal reachability and impact
under program rules at a rate that fits the fetcher's cost. Sensitive content
is a valid proof target; retain only the evidence needed to demonstrate exposure
in restricted storage, without publishing raw secrets or third-party data.
Disclosure proof does not authorize credential use. Follow
`information-disclosure-policy` for any permitted minimal validity check;
beyond that, ask first under `live-testing-policy`. Do not infer authority to
mutate internal state: classify the next request's effect before acting.
Stop on instability, out-of-scope effects, or uncontrolled scans. DNS rebinding
still requires explicit approval. Do not impose an arbitrary payload-count cap;
expand distinct variants that discriminate a live boundary.

## Evidence

Write findings to `$HARNESS_SHARED_BASE/{program}/agent_shared/findings/ssrf/findings.md` and bypass artifacts to `$HARNESS_SHARED_BASE/{program}/agent_shared/findings/bypass/`.

Record full URL, sink/parameter, loaded reference pack, destination class,
exact URL payloads or canaries tried, payload family, callback or response
evidence, observed filter/block reason, required bypass/header, attempts
artifact path, MapStore pointer, pressure state, confirmation status, and
impact boundary reached.
