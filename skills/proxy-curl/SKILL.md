---
name: proxy-curl
description: "Use to turn a saved raw proxy request into an auth-preserving curl replay with its exact shape."
---

# Proxy Curl

Use when Ryushe gives an agent a saved proxy request, Caido/Burp raw request, or request text and expects a working `curl` replay instead of a guessed request.

This skill is a request-shape preservation skill. It does not decide whether a test is safe; load the owning testing skill and live-testing policy first when the replay will touch a live target.

## Load Order

1. Read scope, owned-account context, live-testing policy, and the owning skill for the security question.
2. If dispatcher diagnosis is needed, run `bbh --root`; do not select a checkout manually.
3. Read `prompts/proxy-curl-playbook.md` — resolve with `bbh --print-command`.
4. If a raw request is available as a file or pasted block, use:
   ```bash
   bbh skills/proxy-curl/scripts/raw_to_curl.py request.raw
   ```
5. Route results back to the owning skill:
   - one live request capture or mutation -> `/single-request-grabber`
   - header trust or parser behavior -> `/headers`
   - CSRF -> `/csrf`
   - IDOR or authorization boundary -> `/access-control` or `/idor`
   - WAF/client fingerprint issue -> `/waf` or proxy/browser fallback

## Workflow

1. Treat the saved request as the source of truth for method, path, host, cookies, X-* headers, content type, and body.
2. Build the full URL from `Host`, request target, and scheme. Use `https://` by default unless the capture proves plain HTTP.
3. Preserve header order from the raw request. Do not alphabetize headers.
4. Keep auth/session/context headers together exactly as captured, including `Cookie`, `Authorization`, CSRF headers, and product-specific X-* headers.
5. Keep all captured headers by default, including `Content-Length`, `Connection`, browser fetch metadata, `Priority`, and duplicate headers. Only drop framing headers with an explicit reason.
6. Send the exact body bytes/string with `--data-binary @file` for JSON, multipart, GraphQL, form, or opaque bodies.
7. For live security replay, route `curl` through the **same task-owned MITM**
   listener returned by the browser provisioner (or the separately leased task
   listener for a no-browser run). Execute on its node with `-x
   <task_proxy.proxy_server>` and, for HTTPS origins, `--cacert
   <task_proxy.ca_cert>`. Do not use shared `hoster:8080` or Caido as a fallback.
8. Do not paste raw cookies, tokens, or generated auth-bearing curl commands into notes, reports, or chat. To keep auth material off the command line, pass it with `curl -K` from stdin or a private non-synced directory, never a file under `~/Shared`; quoting and cleanup are in `references/secret-curl-config.md`.

## Stop Conditions

Stop if the request would perform a destructive action, touch non-owned data, use unclear account/resource ownership, replay stale one-time tokens repeatedly, or require bypassing bot/WAF controls beyond the approved test.

## Evidence

Record only sanitized shape: method, full URL, non-secret header names in original order, body field names, mutation, result, and artifact path. Do not store raw cookies, bearer tokens, CSRF tokens, or product session headers. Save response headers only through `bbh skills/proxy-curl/scripts/mask_headers.py` (see `scripts/README.md`); a raw `curl -D` dump stays in node-local scratch, never a Shared run directory.
