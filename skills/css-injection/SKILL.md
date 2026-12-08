---
name: css-injection
description: "Use when injected CSS renders but script is blocked: exfiltration, sanitizer bypass, impact."
---

# CSS Injection

Use this when attacker-controlled bytes reach a `<style>` element, a `style`
attribute, or a stylesheet that a browser applies, and script execution is not
available — a CSP without `script-src 'unsafe-inline'`, a sanitizer that strips
JS but keeps `style` (DOMPurify's default `ALLOWED_TAGS` and `ALLOWED_ATTR`
both include it), a template that interpolates a colour into a `<style>` block,
or a webmail/richtext pipeline that "allow lists" CSS.

CSS injection is its own vulnerability class, not a consolation prize for a
failed XSS. With styles alone you can read attribute values out of a page you
cannot see, initiate attacker-chosen requests, redress the UI, hijack clicks,
and — with a select element — log keystrokes. The question this skill answers is
**which mechanism fits the observed injection context**, and **what that
mechanism can actually prove** on this target.

**Policy:** read `injection-testing-policy` before the first payload; it owns
payload mutation and when a vector counts as closed. Live action inherits
`general-security-testing-policy` → `live-testing-policy`. The XSS lane
(`xss` and its stored/blind/DOM children) still owns a parallel script
hypothesis; a CSS-only result does not close it.

## When to use

- A sanitizer or CSP demonstrably blocks script but a `<style>` element, an
  `@import`, or a `style` attribute survives into the rendered DOM.
- A server-side template interpolates stored input into a `<style>` block
  (theme colours, CSS variables, branding fields).
- The render consumer belongs to another user or a staff reviewer, so the page
  content is unknown to you — the blind case these techniques were built for.
- You have arbitrary CSS already and need to convert "restyle the page" into a
  reportable consequence.

Do not claim exfiltration from a mechanism you only reasoned about. Every
technique below is confirmable: either a request arrives at an owned collector
carrying the right value, or it does not.

## Confirm the injection before choosing a technique

1. **Prove the CSS applies, not merely that it is present.** A sanitizer may
   keep `<style>` in the returned string while the parser discards it. Use an
   observable property change (`getComputedStyle`), not markup inspection.
   A leading `<style>` is a known trap: the HTML parser's before-head insertion
   mode hoists it into `<head>`, so a sanitizer returning `body.innerHTML`
   drops it. Precede it with any body node and it survives.
2. **Prove an external request leaves the browser.** `<style>@import
   url(//COLLECTOR/probe)</style>` is the cheapest confirmation, and it tells
   you `style-src`/`default-src` are not blocking you. Check the collector for
   `Sec-Fetch-Dest: style`.
3. **Record the effective policy for the document that renders the CSS**, not a
   redirect or error response. `style-src` absent with no `default-src` means
   unconstrained; `img-src` governs `url()` image loads and decides whether a
   beacon needs an allowlisted echo host.
4. **Measure your byte budget.** A length cap changes everything: an `@import`
   buys unlimited CSS, a 16-character rule buys a restyle and nothing more.
   `@import` is only honoured at the top of a stylesheet, so a breakout *into
   the middle* of an existing `<style>` block cannot use it.

## Choose the mechanism by context

| Observed context | Mechanism | Reference |
| --- | --- | --- |
| Full `<style>` element, page structure unknown | Blind exfiltration: `:has()` + attribute selectors on `html`, `:not()` to cycle elements, `@import` chaining, multiple backgrounds | `references/exfiltration-techniques.md` |
| Full `<style>`, a specific known attribute holds a token | Nested attribute selectors (`&[attr*=…]`) to brute-force start/end, then solve the middle server-side | `references/exfiltration-techniques.md` |
| Only a `style` attribute (no `<style>`, no import) | `attr()` + `if()` + `image-set()` chained conditionals; Chromium only | `references/inline-style-exfiltration.md` |
| CSP blocks every external resource | Font-height oracle + `@font-face descent-override` + animations + `inset` link overlay; exfiltrates on one victim click | `references/exfiltration-techniques.md` |
| Your CSS is filtered, rewritten, prefixed, or proxied | External-request vector list, syntax and comment quirks, escapes between slashes, CSSOM mutation, image-proxy bypass | `references/sanitizer-bypass.md` |
| CSS applies but there is no attribute worth reading | Click hijack (`:before` + `position:fixed`), CSS gadgets, select-based keylogger, AI-reader/victim view disparity | `references/non-exfil-exploitation.md` |

## Impact, stated honestly

Rank the outcome by what the request proves, and let
`impact-fit-policy` / `impact-escalation` decide whether to push further:

- **Restyle / hide content only** — content-spoofing adjacent, and excluded
  outright by many briefs. Often the ceiling when a length cap blocks `url()`.
- **Attacker-chosen outbound request from the victim's browser** — tracking
  channel; on its own usually low.
- **A value the attacker did not previously know, delivered to the collector**
  — this is the step that moves the class from spoofing to data disclosure.
  Name the value and who owns it.
- **A credential, session token, or login link** read out of a victim or staff
  page — the technique's real target. A 12-character hex token is reachable;
  longer opaque secrets generally are not.
- **Keystrokes** from a spoofed login form, where a gadget lets you escape the
  message window.

Two limits worth knowing before you promise impact. CSS cannot read
`location.hash`, script text, bootstrap JSON, cookies, or a textarea's current
`.value` — only attribute values present in the DOM, and text-node content
through a size oracle. And the classic "CSS keylogger" using `input[value$=…]`
is a myth on plain HTML: the `value` attribute does not track typing unless a
framework writes it back. Verify that binding before building on it.

## Cleanup and care

Stored CSS reaches real users. On a shared or multi-tenant surface, prefer an
owned object, keep the window short, and restore baseline afterwards —
`account-testing-policy` owns the other-user boundary. A full-viewport overlay
or a `html{opacity:0}` rule on a live page is a visible effect on real traffic,
not just a canary; treat it as a mutation that needs an owned fixture.

## Related skills

- If a CSP is what blocks the parallel script path, load `csp-bypass`.
- If the sanitizer is a named library, load the XSS lane's
  `references/technique-packs/sanitizer-library.md` for version and config checks.
- If a confirmed gadget needs a chain to become a finding, load
  `impact-escalation`.
- Record a demonstrated-but-not-submittable capability as a `gadget` in
  `map-store`, with `--needs` and `--gives`.

## Sources

Gareth Heyes, PortSwigger Research: *Blind CSS Exfiltration* (2023-12-05),
*Inline Style Exfiltration* (2025-08-26), *CSS: the bomb inside your inbox*
(2026-08-06, updated 2026-12-04). Building on d0nut and Pepe Vila on `@import`
chaining, Slonser on `attr()`/`image-set()`, Paul Gerste on font exfiltration,
Temani Afif on CSS height calculation. Tooling:
`github.com/portswigger/blind-css-exfiltration`,
`github.com/portswigger/css-the-bomb-inside-your-inbox`.
