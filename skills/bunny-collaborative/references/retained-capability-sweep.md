# Retained-capability sweep at segment end

Each worker is told to shred the signed URLs it handled, but nothing checks that
it did. Expiring signed media and capability URLs (presigned object links, signed
CDN paths, SAS tokens) therefore pile up in a lane's retained `working/` and
`attempts/` trees inside the replicated Shared tree, and a sync peer can deliver
back a copy of a file a segment already removed. One lane audit matched about
150 such files across many earlier segments.

## When and who

The coordinator runs this at the end of each worker segment, before it confirms
the worker's exit or rotation, and once more at campaign close. A solo run does
the same at its own segment end.

## List matching files, never their values

```bash
lane_root="$(bbh agents/storage_resolver.py <program> --lane <lane> --key canonical_root)"
rg -l --hidden --binary -i \
  -e 'X-Amz-Signature=' -e 'X-Amz-Credential=' -e 'X-Goog-Signature=' \
  -e 'Key-Pair-Id=' -e '[?&]sig=[^&[:space:]]+' -e '[?&]se=[0-9]{4}-' \
  "$lane_root/working/_runs/<run-id>" "$lane_root/attempts/_runs/<stream-id>"
```

`rg -l` prints paths only, so no capability value reaches the transcript or a
log. `--binary` keeps SQLite stores and other binary files in the search; without
it rg skips them silently. Add any program-specific signed-media parameter the segment saw. Count a
`*.sync-conflict-*` copy as a match like its original.

## Act on the matches

- **Files this segment wrote:** replace each capability value with `REDACTED`,
  or remove a scratch file that is not evidence.
- **Deliberate proof under `proofs/`:** leave it in place and note in the
  campaign record that it holds a capability until that capability expires.
- **Files from earlier segments or other workers:** do not edit or delete them in
  bulk. Record the directory and the count in the campaign record for Ryushe.
  Cleaning up accumulated residue is his decision.

## Record the sweep

In the existing campaign record, note the date, the directories swept, the
pattern set, and four counts: matched, redacted, kept as proof, and left for the
operator. Never record a value. An unrecorded sweep counts as not run.
