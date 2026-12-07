# Platform-specific pull behaviour

Load when a pull targets Bugcrowd or Intigriti, or when a pull fails naming a
rendering or asset-shape requirement. Everyday pulls do not need this file.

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
