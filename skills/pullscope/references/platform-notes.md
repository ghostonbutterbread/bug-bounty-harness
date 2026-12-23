# Platform-specific pull behaviour

Load when a pull targets Bugcrowd or Intigriti, or when a pull fails naming a
rendering or asset-shape requirement, or exits 3. Everyday pulls do not need this file.

## Exclusions the pull can't read

Programs also exclude things in prose ("Recent Acquisitions"). HackerOne and
Intigriti pulls save the rest, print those by name and exit 3; a Bugcrowd pull
names the first one and saves nothing. Settle each in
`~/Shared/scopes/<program>/scope-review.json`, using the name exactly as printed:

```json
{"exclusions": [
  {"platform_name": "Recent Acquisitions", "entry": "*.acquired.example", "reason": "why"},
  {"platform_name": "Office buildings", "skip": true, "reason": "not a host"}
]}
```

`skip` means nothing enforces it, so use it only when no host is meant. The same
file can hold `grants`; one stops applying when the program stops listing its
`platform_name`.

## Bugcrowd

Public `/engagements/<program>` scraping is the default.

## Intigriti

Intigriti uses public rendered program pages (normally `owner/program` or a full
program URL), not an authenticated API. Use `--api` only when an authenticated
API path is intentionally implemented and configured.

### Category cards

An Intigriti program may group its assets into **category cards** whose name is
a product label ("Elvenar", "Backend/Non-Game") and whose hosts live in the card
description, one bullet per host. Those descriptions are rendered client-side,
so a plain fetch of such a program sees the labels and no hosts, and the pull
fails naming this requirement.

Render the program page in the task browser, expand the assets, save the DOM,
then pull with the program URL:

```bash
bbh agents/scope_puller.py <program-url> --html-file <rendered.html>
```

How the bullets are read:

- The "what it does" text is written to `asset-descriptions.md`; `in-scope.txt`
  stays hosts-only.
- A `host-a / host-b` bullet records both hosts.
- An `xs(1-3).example.com` bullet expands to the hosts it names.
- Anything that does not resolve to a host goes to the pull's `needs_review`
  for manual reading instead of into scope.
