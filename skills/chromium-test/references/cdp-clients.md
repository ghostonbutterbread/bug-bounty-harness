# Driving a provisioned browser over CDP

Patterns for an agent's own CDP or Playwright client attached to a
provisioner browser. Lifecycle, admission and leases stay in `SKILL.md`.

## Attach with Patchright (default)

Stock Playwright's attachment is visible to the page (Runtime domain,
`UtilityScript` stack frames); detectors flag it. Patchright has the same API
without those leaks. The helper works from the system `python3` or the BBH venv:

```python
import subprocess, sys
sys.path.insert(0, subprocess.check_output(["bbh", "--root"], text=True).strip()
                + "/skills/chromium-test/scripts")
from browser_provisioner import attach
with attach(cdp_url) as browser:   # control-url secret, or Nebula's http://127.0.0.1:9333
    page = browser.contexts[0].pages[0]
    page.goto("https://app.example.test/")
    page.evaluate("window.appState")                 # page JS globals, as in Playwright
```

- `attach()` keeps Playwright's semantics: `evaluate` runs in the page's own
  world, so page globals and JS-global markers read normally. Patchright alone
  defaults to an isolated world, where they read `undefined`; attach directly
  only through `attach()`. Pass `isolated_context=True` to hide one call from a
  page that hooks its own functions.
- Dialog events, routing and screenshots work. Page `console` and `pageerror`
  events do not fire. A proof that needs them gets its own browser, attached
  with `attach(cdp_url, driver="playwright")`.
- Do not add init scripts, `expose_function` or JS property overrides to hide
  signals: each is itself detectable.

## Scope extra headers to in-scope origins

`Network.setExtraHTTPHeaders` and Playwright `set_extra_http_headers` are
page-wide. They add the header to every request the page makes: third-party
APIs, CDNs, analytics and cross-origin redirects. That sends account or
research header values off scope. It also turns simple cross-origin requests
into CORS preflights that third-party APIs reject, so a feature breaks silently
and reads as a false negative.

Bind the header to exact in-scope origins with Fetch interception instead. The
launcher applies auth-seed headers this way, to the seed's own origins (its
`origin`, `source_host` and cookie URLs), else to the target URL's origin:

```python
# One CDP page session; interception lasts only while this session is attached.
send("Fetch.enable", {"patterns": [
    {"urlPattern": "https://app.example.test/*", "requestStage": "Request"}]})
# For every Fetch.requestPaused event:
if origin_of(request["url"]) in IN_SCOPE_ORIGINS:   # re-check; never trust the pattern alone
    merged = {k: v for k, v in request["headers"].items() if k.lower() not in extra_lower}
    merged.update(extra)
    send("Fetch.continueRequest", {"requestId": rid,
         "headers": [{"name": k, "value": v} for k, v in merged.items()]})
else:
    send("Fetch.continueRequest", {"requestId": rid})
```

- Use one pattern per exact origin (scheme, host and port) ending in `/*`, so
  a look-alike host such as `app.example.test.evil.test` does not match.
- Continue every paused request, or the page stalls.
- Fetch does not intercept WebSocket handshakes, and the override ends when the
  session detaches. A header that every request must carry needs one
  continuous controller for the whole browser session.
- A browser left running between scripts keeps generating traffic (timers,
  polling, prefetch, WebSockets) with no controller attached, so it carries no
  required header and no pacing. The task MITM adds neither. When a program
  requires a header or a request rate, keep one controller attached for the
  whole session, or release the browser between scripts instead of leaving it
  idle.
- In Playwright, use `context.route("https://app.example.test/**", handler)`
  with `route.continue_(headers={**route.request.headers, **extra})`, not
  `set_extra_http_headers`.

## Finding your CDP endpoint

`request`, `status` and `resume` output leaves out the CDP URL on purpose. The
owner reads `cdp_url` from the private, owner-only launch record named by the
returned `browser_id`:

```python
import json, os, pathlib
state = pathlib.Path(os.environ.get(
    "BROWSER_PROVISIONER_STATE",
    "~/.local/state/ghost/browser-profile-leases/browser_provisioner.sqlite")).expanduser().parent
cdp_url = json.loads((state / f"{browser_id}.launch.json").read_text())["cdp_url"]
```

Run it on the browser node, as the owning agent. Keep the URL out of chat,
notes and shared logs. Its generation path changes when control is rotated (for
example on `resume`), so read it again after any rotation rather than caching it.

## Reconnecting across script invocations (Playwright)

- Reuse `browser.contexts[0]`, the profile's default context, and its pages.
  Never call `browser.new_context()` on a leased browser: Playwright creates it
  with `disposeOnDetach`, so Chrome deletes that context and every tab in it
  when the script disconnects, and the next run finds no tabs.
- Keep one anchor page (for example `about:blank`) open in `contexts[0]`, so the
  browser never holds zero targets between runs.
- Detach by ending the script or calling `playwright.stop()`. On a
  `connect_over_cdp` handle, Playwright's `browser.close()` only disconnects.
  Raw CDP `Browser.close` / `Browser.crash` (and Puppeteer's `browser.close()`)
  would end the leased browser, so the pipe adapter refuses them. The
  provisioner `release` ends a browser.
- The adapter gives each CDP command a 60 s reply deadline. A longer wait, such
  as `wait_for_function(timeout=0)` or an `evaluate` awaiting a slow promise,
  fails alone with `CDP reply deadline exceeded in browser adapter`, and the
  connection stays up. Poll in shorter steps.
- A window opened with `window.open('javascript:...')` (or another empty-URL
  popup) has no Playwright `Page`, because `page.on("popup")` does not fire.
  Reading it through an attached handle can hang, and leftover targets of this
  kind can make the next `connect_over_cdp` time out. Before reconnecting, list
  targets with raw CDP `Target.getTargets` on the browser websocket. Close with
  `Target.closeTarget` only the stray popups your run opened, and keep the
  anchor page.

## Change one cookie, not the whole jar

Calling `context.clear_cookies()` and then `add_cookies()` does not round-trip
every attribute (httpOnly, secure, partitioned and similar). It has destroyed
an authenticated test session. Remove a single cookie with
`context.clear_cookies(name=..., domain=...)` or CDP
`Network.deleteCookies {name, domain, path}`. To reset state, re-navigate or
re-seed from the account's auth seed. Never clear and rebuild the jar of an
authenticated profile.

## Error output can carry URLs

Playwright `TimeoutError` and navigation errors include a call log containing
the full navigated URL, query string included. If a URL can carry sign-in
material (magic links, session-bootstrap routes, OAuth codes), catch the error
and print only the exception type and the origin, never `str(e)` or the
traceback:

```python
try:
    page.goto(url)
except Exception as e:  # playwright.sync_api.Error and TimeoutError
    parts = urlsplit(url)
    print(f"navigation failed: {type(e).__name__} {parts.scheme}://{parts.hostname}")
```

## Measuring cookies as evidence

- Playwright `request.headers` omits `Cookie` and other security-related
  headers. Use `request.all_headers()`.
- In mitmproxy, HTTP/2 sends cookies as several `cookie` fields.
  `flow.request.headers.get("cookie")` folds them with `, `, which is the wrong
  separator for cookies. Use `headers.get_all("cookie")` or
  `flow.request.cookies`.
- Before a CSRF or cookie-attachment verdict, cross-check two methods: the
  browser-side `all_headers()` and the task MITM capture.
- To find an error or a value in captured traffic, use
  `scripts/raw_history_search.py`, which reports metadata and byte offsets
  (`--capture <flow file>` for a task capture that is not indexed yet). Do not
  grep or `strings` a `flows.mitm` file: that prints cookies, tokens and bodies
  into the transcript. Raw bytes appear only with `--show-raw`.
