# Driving a provisioned browser over CDP

Patterns for an agent's own CDP or Playwright client attached to a
provisioner browser. Lifecycle, admission and leases stay in `SKILL.md`.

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
- In Playwright, use `context.route("https://app.example.test/**", handler)`
  with `route.continue_(headers={**route.request.headers, **extra})`, not
  `set_extra_http_headers`.
