# Payload Hosting Scripts

## `host_payload.py`

- **Purpose:** Put a proof-of-concept file at a stable public https address on GitHub Pages, so a reviewer can open
  it with nothing to set up. It also lists and removes what is hosted for a finding.
- **Inputs:** `--program` and `--fid` for the address, then `--file <path>` (and `--as <name>`) to publish,
  `--list`, or `--remove --as <name>`. `--owner` and `--repo` default to the logged-in `gh` account and `poc-host`.
- **Outputs:** The public address on stdout, only after it has served the same bytes; progress and errors on stderr.
  Exits 1 when it could not confirm that within two minutes.
- **Mutates:** Creates, updates or deletes one file in that public repository. Everything published is public. It
  refuses a file that looks like it holds a secret, unless a person has checked it and you pass `--allow-flagged`.
- **Network:** GitHub through the `gh` command, and the published address. Nothing goes to a target.
- **Coverage:** `--list` also prints "no hosted files" when `gh` itself failed, so check `gh auth status` before
  you trust an empty list.
- **Example:** `bbh skills/payload-hosting/scripts/host_payload.py --program acme --fid F07 --file ./m.js`
- **Verification:** run `skills/payload-hosting/scripts/host_payload.py` with `--help`. There is no automated
  test yet; `--list` is the read-only way to check the login.
- **Owner/scope:** Payload Hosting skill.
- **Last verified:** 2026-12-24 (`--help` and reading the code; nothing was published).
