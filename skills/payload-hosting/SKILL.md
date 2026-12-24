---
name: payload-hosting
description: "Use when a PoC needs a payload on a public https URL (not localhost): host it on GitHub Pages."
---

# Payload Hosting

Use when a finding's proof-of-concept must load a file (typically a small
JavaScript proof) from a public `https` origin and a local server will not do,
so a reviewer can reproduce it by opening one link with nothing to set up.

Triggers: "host the payload", "host the PoC script", "where do we host this", or
a PoC that references an external script URL.

**Pair:** load `poc-tooling-policy` now, before hosting anything; it owns the
boundaries for scoped PoC tooling.

This skill is hosting logic only. Board statuses, finding lifecycle, and report
content belong to their own skills, not here.

## Why a local server cannot host the payload

A page on a public `https` origin cannot load a script from `127.0.0.1`:

- an `http://127.0.0.1` subresource is blocked as active mixed content in every
  modern browser, and
- in Chromium a public origin's request into the loopback address space is
  refused by the local/private-network-access rule (`Permission was denied for
  this request to access the 'loopback' address space`), so the request is never
  even made.

Many targets' `script-src` also permits a bare `https:` and no `http:`. So a PoC
payload must sit on a public `https` host with a browser-trusted certificate.
GitHub Pages serves user files with a correct script content-type
(`application/javascript; charset=utf-8`) and no `X-Content-Type-Options:
nosniff`, which is what a `<script>` load needs. A raw `raw.githubusercontent.com`
or raw gist URL does not (it arrives `text/plain` with `nosniff`, so the browser
refuses to execute it as script).

## The host

A single public repo, `poc-host`, under the researcher's GitHub account, Pages
enabled on `main`/root, serving at `https://<account>.github.io/poc-host/`.
Treat the account and repo name as configuration, not as content. Both are
overridable (`--owner`, `--repo`); the account defaults to `gh api user`.

## Naming convention

One directory per finding:

    poc-host/<FID>-<fl>/<file>

- `<FID>` is the finding/report id and is what makes the path unique, so it must
  be a **globally unique id** (a platform-wide report id, not a per-program
  counter). Collision-safety rests on `<FID>`.
- `<fl>` is the first and last letter of the normalized program name (lowercase,
  non-alphanumeric stripped; `acme` -> `ae`). It is a human-readable hint only,
  **not** a disambiguator: many programs share the same first+last letter
  (`acme`, `apple`, `adobe` all give `ae`). A 1-character normalized name is
  doubled (`x` -> `xx`); a name that normalizes to empty is an error.
- `<file>` is the payload name. Every path segment is validated against
  `^[A-Za-z0-9._-]+$` and `.`/`..` is rejected, so an id with a slash, space, or
  traversal cannot break or escape the path.

Example: finding `F07` on a program named `acme` ->
`https://<account>.github.io/poc-host/F07-ae/m.js`.

## Helper

Three modes (publish is the default; `--remove` and `--list` are separate):

```bash
# publish:
bbh skills/payload-hosting/scripts/host_payload.py \
    --program <program> --fid <FID> --file <local path> [--as <name>]

# remove:
bbh skills/payload-hosting/scripts/host_payload.py \
    --program <program> --fid <FID> --as <name> --remove

# list:
bbh skills/payload-hosting/scripts/host_payload.py \
    --program <program> --fid <FID> --list
```

Publish resolves `<FID>-<fl>/<name>`, PUTs the file to the `poc-host` repo over
the authenticated `gh` API (no git clone; on update it supplies the existing
blob sha), polls the public Pages URL until it serves the exact bytes with a
script content-type, and prints only the verified URL on stdout (progress and
errors go to stderr, so the URL is safe to capture). It refuses by default to
publish a file that trips a secret heuristic (override `--allow-flagged` only
after a human review). `--remove` deletes a hosted file; because Git has no
empty directories, deleting the last file removes the finding directory
automatically. `--list` prints a finding's hosted URLs.

Requires an authenticated `gh` CLI (`gh auth login`). Standard library only.

## Safety rules (hard boundaries)

- Never host a secret, credential, cookie, token, real victim data, or anything
  identifying the researcher or the account under test. A payload takes per-run
  values (addresses, webhooks, codes) from its delivery link at runtime, never
  baked into the hosted file.
- For an unfixed finding, prefer hosting an inert proof payload (for example
  `alert(document.domain)`) publicly, and keep any fully weaponized chain
  (state-changing requests) as a report attachment the reviewer hosts
  themselves. Hosting a turnkey weaponized chain at a public URL for an unfixed
  bug is a deliberate operator decision, not a default.
- A payload is inert without its private delivery link (which stays in the
  private report), but treat a public URL as discoverable: the host repo is
  PUBLIC and indexed by GitHub code search and web crawlers, so "discoverable"
  means actively searchable, not merely guessable.
- The host repo must contain ONLY PoC payload files — no unrelated or private
  files — because the whole repo is world-readable.
- The helper's secret scan is a backstop, not a substitute for not putting
  secrets in a payload.

## Cleanup lifecycle

Hosted payloads are long-lived but not permanent. Remove a finding's payload
with `--remove` when its report is closed or the issue is fixed, so no live
proof outlives the finding. A board/ledger "fixed" or "closed" transition should
be able to invoke `--remove` for the finding; the board side of that is a
separate concern, but the takedown itself is this skill's `--remove`.

## JavaScript Lens

JavaScript analysis does not route into this skill: it hosts a PoC file and does
not read, map, or derive leads from application JavaScript. JS source/sink and
endpoint work belongs to `/js`; the payload's own exploit logic belongs to the
finding's XSS/escalation skills, not here.

## Stop Conditions

- `gh` is not installed or not authenticated.
- The file to host trips the secret scan and has not had a human review.
- The payload would carry a secret, credential, token, or PII (fix the payload;
  do not override the scan to ship it).
- GitHub Pages never serves the new bytes within the poll window (build not
  enabled, or still building) — the helper exits non-zero rather than print an
  unverified URL. Resolve Pages setup before retrying.
