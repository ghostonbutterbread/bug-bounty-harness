---
name: payload-hosting
description: "Use when a PoC needs a file on a public https URL (not localhost): host it on GitHub Pages."
---

# Payload Hosting

Use when a PoC must load a file from a public `https` URL and a local server will
not do, so a reviewer reproduces it by opening one link with nothing to set up.
The file can be any type - a script, an HTML page, an SVG, a JSON blob - not just
JavaScript.

Triggers: "host the payload", "host the PoC", "where do we host this", or a PoC
that references an external file URL.

**Pair:** load `poc-tooling-policy` first; it owns scoped-PoC-tooling boundaries.

## Can we just use localhost? No.

A page on a public `https` origin cannot load a subresource from `127.0.0.1`:

- `http://127.0.0.1` is blocked as active mixed content in every modern browser,
  and
- Chromium refuses a public origin's request into the loopback address space
  (local/private-network-access: `Permission was denied for this request to
  access the 'loopback' address space`), so the request never leaves the browser.

The file must therefore sit on a public `https` host with a browser-trusted
certificate. GitHub Pages is that host. It serves files with correct
content-types and no `X-Content-Type-Options: nosniff`, which matters when the
file must run as script: a `.js` on Pages arrives as
`application/javascript; charset=utf-8` and executes, whereas
`raw.githubusercontent.com` / raw gists serve `text/plain` with `nosniff` and the
browser refuses to run them. (Many targets' `script-src` also allow a bare
`https:` and no `http:`, which a local server can never satisfy.)

## The host

One public repo, `poc-host`, under the researcher's GitHub account, with Pages
enabled on `main`/root, serving at `https://<account>.github.io/poc-host/`. It
hosts any file type. Account and repo are config, not content (override with
`--owner` / `--repo`; account defaults to `gh api user`).

## Naming convention

One directory per finding, with short, basic file names:

    poc-host/<FID>-<fl>/<file>

- `<FID>` - the finding / report id. It is what makes the path unique, so it must
  be a **globally unique id** (a platform-wide report id, not a per-program
  counter).
- `<fl>` - first + last letter of the normalized program name (lowercased,
  non-alphanumeric stripped; `acme` -> `ae`). A human-readable hint only, **not**
  a disambiguator: many programs share one (`acme`, `apple`, `adobe` all -> `ae`).
  A 1-character normalized name is doubled (`x` -> `xx`); empty is an error.
- `<file>` - a short, basic name: `m.js` for the main script, `i.html` for a page,
  and so on. Keep it minimal.

Every path segment is validated against `^[A-Za-z0-9._-]+$` with `.`/`..`
rejected, so a stray slash, space, or traversal cannot escape the path.

Example: finding `F07` on program `acme` ->
`https://<account>.github.io/poc-host/F07-ae/m.js`.

## Helper

Three modes (publish is the default; `--remove` and `--list` are separate):

```bash
# publish (any file type):
bbh skills/payload-hosting/scripts/host_payload.py \
    --program <program> --fid <FID> --file ./m.js

# remove:
bbh skills/payload-hosting/scripts/host_payload.py \
    --program <program> --fid <FID> --as m.js --remove

# list:
bbh skills/payload-hosting/scripts/host_payload.py \
    --program <program> --fid <FID> --list
```

Publish resolves `<FID>-<fl>/<name>`, PUTs the file to the `poc-host` repo over
the authenticated `gh` API (no git clone; it supplies the existing blob sha on an
update), polls the public Pages URL until it serves the exact bytes, and prints
only the verified URL on stdout (progress and errors go to stderr). For a `.js`
it also confirms the bytes are served as executable script; any other type is
proven by the bytes alone. By default it refuses to publish a file that trips a
secret heuristic (`--allow-flagged` only after a human review). `--remove` deletes
a hosted file (deleting the last file drops the finding directory, since Git has
no empty directories). `--list` prints a finding's hosted URLs. Requires an
authenticated `gh` CLI; standard library only.

## Safety (hard boundaries)

- Never host a secret, credential, cookie, token, real victim data, or anything
  identifying the researcher or the account under test. A payload takes per-run
  values (addresses, webhooks, codes) from its delivery link at runtime; they are
  never baked into the hosted file. The secret scan is a backstop, not a license.
- The repo is PUBLIC and indexed (GitHub code search, crawlers), so a hosted URL
  is actively discoverable, not merely guessable. Host payload files only - no
  unrelated or private files.
- For an unfixed bug, prefer an inert public proof (for example
  `alert(document.domain)`) and keep a fully weaponized chain as a reviewer-hosted
  report attachment. Hosting a turnkey weaponized chain publicly is a deliberate
  operator decision, not a default.

## Cleanup

Hosted files are long-lived but not permanent. `--remove` a finding's file once
its report is closed or the issue is fixed, so no live proof outlives the finding.
A board/ledger "fixed" transition can call `--remove`; that board wiring is a
separate concern.

## Stop conditions

- `gh` is not installed or not authenticated.
- A file trips the secret scan and has not had a human review.
- GitHub Pages never serves the new bytes within the poll window (build not
  enabled, or still building) - the helper exits non-zero rather than print an
  unverified URL.
