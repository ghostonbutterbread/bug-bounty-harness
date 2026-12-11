# Bot signals the provisioned browser itself carries

Before blaming a target's bot defense, a payload or the request shape, separate
the signals our own environment adds. Change one variable per browser
generation, keep the same egress, and record which signal moved the outcome.
In stock Chromium, expose what the machine really has rather than patching
single signals. When those signals are the block, move to the CloakBrowser
engine (`SKILL.md`, *CloakBrowser engine*).

## `navigator.webdriver`

Cause, measured 2026-12-11: the provisioner's `--remote-debugging-pipe`
control channel turns on Blink's AutomationControlled feature, so a headed
browser reports `navigator.webdriver === true` (headless always does).
Cloudflare Turnstile and Akamai Bot Manager key on it: Turnstile retry-loops
(the URL gains `__cf_chl_rt_tk`), and Akamai's `_abck` flips within about 10 s
while identity routes stay 403.

The launcher now passes `--disable-blink-features=AutomationControlled` to
stock Chromium, which disables the feature at its source: the property reads
`false` as in a person's Chrome, in workers and iframes too. That is not the
same as JS masking. Still check it in-page:

```js
({webdriver: navigator.webdriver, webgl: !!document.createElement('canvas').getContext('webgl')})
```

If it still reads `true`, the browser was not launched by the current
launcher (or is headless); re-provision rather than patch it.

## How the client attaches

Stock Playwright enables the CDP Runtime domain on every page and runs
`evaluate` through a `UtilityScript` frame that page code can see in stack
traces. Detectors catch both: bot-detector.rebrowser.net (`runtimeEnableLeak`,
`sourceUrlLeak`) and deviceandbrowserinfo.com (`isAutomatedWithCDP`) flagged
every stock-Playwright run, headed or not. The old Error-`stack`-getter check
stopped working in May 2025, so a negative result from it proves nothing.
Patchright attached to the same browser cleared both detectors, and BrowserScan
rated it Normal. Attach with Patchright; it keeps Playwright's API:

```python
from patchright.sync_api import sync_playwright   # not playwright.sync_api
with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(cdp_url)
    page = browser.contexts[0].pages[0]
    page.evaluate("document.title")                          # isolated world
    page.evaluate("window.appState", isolated_context=False) # page globals
```

Under Patchright, `page.on("console")` and `pageerror` do not fire. For a proof
that needs console output (some XSS markers), request a separate browser and
attach that one with stock Playwright. Do not add init scripts,
`expose_function`, or JS property overrides to hide signals: each is itself
detectable.

## Timezone against the exit IP

Fingerprinting vendors compare the browser's timezone with the zone their
geo-IP data gives the address (Fingerprint's `timezone_mismatch`); a Houston
exit with a Los Angeles clock is that mismatch. The launcher sets `TZ` from
the live egress at each launch (`egress_timezone.py`). A browser that was
already running when the exit rotated keeps its old zone: start a new one for
target work on the new exit, which a rotation needs anyway, because clearance
cookies are tied to the session that earned them.

## What the browser cannot fix

On a Mullvad exit, a Cloudflare interactive challenge appeared for every
browser tested, including a real Chrome on a laptop. Past a clean browser, the
IP decides; that is a human-handoff or egress decision, not more browser work.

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
