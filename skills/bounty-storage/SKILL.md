---
name: bounty-storage
description: "Route bug bounty files between cloud-backed Shared, mounted bounty artifacts, and local scratch."
---

# Bounty Storage

Use before writing bug bounty artifacts, run outputs, downloaded corpora, large
recon datasets, screenshots, proxy data, browser profiles, or durable findings
state.

For which store holds a record, load
`/data-store-guidance`. This skill owns Shared vs mounted-artifact vs
restricted-local vs scratch placement, not the store-ownership map.

Canonical policy:

`policies/bug-bounty/bounty-storage.md` in the AI Policies repository. For a
concrete lane root on this host, run `bbh agents/storage_resolver.py <program>
--lane <lane>`; `--key canonical_root` prints just the lane path.

## Hot Rules

Resolve the active program family/lane first, then choose storage:

1. Canonical truth and small indexes/manifests -> resolved `~/Shared` lane.
2. Large persistent non-secret artifacts -> `/mnt/bounty`.
3. Disposable active work -> local scratch on the machine doing the work.
4. Always leave a small Shared manifest or artifact-map pointer for large data.

Never put raw cookies, bearer tokens, auth headers, CSRF tokens, reset links,
passwords, API keys, private request bodies, private headers, or raw sensitive
files in `~/Shared`. Keep them in restricted owner-only local storage, not
`/mnt/bounty`, unless Ryushe explicitly approves the exact location and retention reason.
Store only sanitized manifests, indexes, hashes, field names, counts, and replay
templates in Shared or the ordinary artifact tier.

Do not hard-code legacy roots when a resolver exists. Prefer
`agents/storage_resolver.py`, `bounty_core.storage`, `context/target_profile.json`,
or the Shared `bounty_path_resolve.py` helper.

## First Move

If scripts are relevant, check existing helper indexes before writing a new one:

```text
~/Shared/bounty_recon/_shared/script-index.md
~/Shared/bounty_recon/_shared/scripts/README.md
SCRIPT_INDEX.md
```

Small reusable wrappers and records can live in Shared. Heavy inputs, raw
outputs, dependencies, virtualenvs, fixtures, and generated corpora should not.

## Storage Decision

- Shared: scope, rules, sanitized credentials references, findings, proof
  packets, reports, ledgers, compact summaries, manifests, artifact maps,
  curated aggregate lists, sanitized request contracts, small reusable scripts.
- `/mnt/bounty`: raw JS/source bundles (JavaScript saved in Shared gets moved there by the JS scripts),
  scraped pages, screenshots/videos, proxy flows/HARs, CDP traces, parser intermediates, long fuzz/recon runs,
  redownloadable corpora with manifests, desktop-app installers or unpacked binary bundles after checking for embedded secrets,
  and Docker: images, containers, volumes, and a lab's clone, build folder and mounted data.
- Active browser profiles: restricted node-local storage on the browser host,
  using the owner's lease-recorded path; never Shared or an SMB-mounted live profile.
  Apply the canonical secret-bearing artifact rule, including exact-location
  and retention approval before using `/mnt/bounty` for sensitive profile state.
- Scratch: active downloads, parser temp files, partial output, retry state, tool
  logs, throwaway experiments.
- Restricted local evidence only: raw secret-bearing captures or exact sensitive
  proof when approved and protected with owner-only permissions.

Open `references/storage-layout.md` for canonical layouts, binary artifacts,
and safe handling of existing bulk-artifact symlinks.
Open `references/run-manifests.md` for large-run manifests, artifact maps,
archive pointers, and handoff requirements.

## What moves by itself

`bbh scripts/storage_tidy.py move --apply` runs daily. Old paths become links and still open:

- **Browser captures** untouched for 3 days go to `/mnt/bounty/<program>/web/proxy/flows/<lane>/`, owner-only
  (location approved by Ryushe, 2026-12-30). Don't move one by hand: the proxy database would lose it.
- **Run folders** untouched for 7 days: parts over 1 MB go to the same path under `/mnt/bounty/<program>/`.
  Notes, small files, saved scripts and proof stay. A recursive search skips links, so search the linked folder itself.
- **Nothing is deleted by itself.** When Ryushe asks for a cleanup, `old-captures --check` shows which captures over 30
  days old can go, and `old-captures --delete` deletes them. To keep a capture, name its lane in a note or report.
- **Links are checked daily.** If you rename a folder on `/mnt/bounty`, run `bbh scripts/storage_tidy.py links --repair`
  so its links work right away. A link it can't repair is left alone, and Ryushe gets an alert.

## Fallback Order

For large artifacts:

1. `/mnt/bounty` if the mount is actually present and writable.
2. An explicitly selected current-host artifact directory.
3. An explicitly selected `~/workdir/<program>/<run_id>/`.
4. Write a compact Shared manifest with actual host, path and regeneration command.

Initializer and JS analyzer use `BOUNTY_ARTIFACT_ROOT` for an explicitly
configured bulk root; export the same value for later processes. Their default
`/mnt/bounty` is checked for an actual mount before writes. Other tools may
need explicit paths; verify their fallback behavior instead of assuming it.
Never silently switch roots mid-run or fall back canonical Shared ledgers.

Do not silently dump large data into `~/Shared` because `/mnt/bounty` is absent.

## Exit Checklist

- Heavy data is outside Shared unless explicitly cloud-backed.
- Shared has a manifest, artifact map, or curated aggregate pointer.
- Raw secrets are absent from Shared, prompts, commits, and chat, and from
  `/mnt/bounty` unless the exact location and retention reason were approved.
- Missing/stale/moved artifact pointers are marked instead of silently trusted.
- Handoffs include manifest path, artifact pointer, hash/chunk/range, compact
  evidence excerpt, allowed scope, and stop condition.
