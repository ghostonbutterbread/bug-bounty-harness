# Bot signals the provisioned browser itself carries

Before blaming a target's bot defense, a payload or the request shape, separate
the signals our own environment adds. Change one variable per browser
generation, keep the same egress, and record which signal moved the outcome.
In stock Chromium, expose what the machine really has rather than patching
single signals. When those signals are the block, move to the CloakBrowser
engine (`SKILL.md`, *CloakBrowser engine*).

## `navigator.webdriver`

A provisioned Chromium driven over CDP can report `navigator.webdriver === true`
even when no client is attached. This was observed on a headed KasmVNC Chromium
148 behind the pipe adapter, with real WebGL. Cloudflare Turnstile and Akamai
Bot Manager key on it: Turnstile retry-loops (the URL gains `__cf_chl_rt_tk`),
and Akamai's `_abck` flips within about 10 s while identity routes stay 403.

- Read it in the same in-page check as WebGL:
  ```js
  ({webdriver: navigator.webdriver, webgl: !!document.createElement('canvas').getContext('webgl')})
  ```
- `webdriver: true` with real WebGL means more GPU/WebGL work will not help.
  For a CAPTCHA or challenge, follow `captcha-policy`. For a scoped flow it
  blocks, request a `--browser-engine cloak` browser, whose binary reports
  `webdriver: false`. For an interactive flow, the eligible KasmVNC operator
  handoff (`SKILL.md`, KasmVNC manual-display handoff) remains available.
- Do not mask it in stock Chromium. Stealth plugins, init scripts that redefine
  the property and ad-hoc launch flags fix one property and leave others
  contradicting it, which scores worse than the honest value.

## The task MITM's own TLS fingerprint

With the default `--proxy mitm`, the task MITM re-terminates TLS. The target
sees mitmproxy's TLS client fingerprint (JA3/JA4-style) and HTTP/2 settings,
not Chromium's, and fingerprinting edges can score that. The egress IP and ASN
are a separate signal and are often the real cause. In one observed case, a
datacenter ASN caused an API-gateway refusal that first looked like a proxy
block.

On a fingerprinting edge, compare two fresh-profile generations with the same
egress before blaming the target: one `--proxy mitm` and one `--proxy none`.
Record which signal changed the outcome: proxy TLS, egress ASN, WebGL,
webdriver or engine (stock vs `cloak`). `--proxy none` loses the task capture, so observe that generation
through CDP `Network` events. Keep both within program rules and rate limits.
