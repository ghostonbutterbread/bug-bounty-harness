# Profile storage and the filesystem preflight

Detail behind the profile filesystem preflight in `SKILL.md` (*Profile
filesystem preflight on the browser node*). The snippet and the stop rules stay
there; this file explains the edge cases and the relocation options.

## What the snippet checks

Run it on the **browser node** (Hoster for a Hoster browser, not the Hermes
control node). Paths lexically under or resolving into `$HOME/Shared` or the
configured `HARNESS_SHARED_BASE` are refused even on a local filesystem. A
nonzero exit, including CIFS/SMB, unknown filesystem, failed resolution, or
failed mount lookup, is a stop: do not use that profile for target traffic. The
allowlist is deliberately conservative; inspect an unrecognized local
filesystem before adding support rather than treating it as local.

## Exact path, provisional PASS and the post-creation check

For an existing named profile, inspect its exact leased profile directory with
`CHROMIUM_PROFILE_PROBE="$profile_dir"` before the request if its recorded path
is known; a root PASS cannot override an exact-path FAIL. Do not infer the
profile path from a color alone: use the provisioner/lease's recorded path.

The initial check uses the nearest existing ancestor when a new profile root
does not exist yet; a PASS there is provisional, not proof that a deeper path
has no symlink or separate mount. After the provisioner creates a profile,
rerun the entire snippet with `CHROMIUM_PROFILE_PROBE="$profile_dir"` (the
actual profile path from its private owner record) on the browser node before
target traffic, and require a PASS on that actual path.

The provisioner opens `--url` during startup, before its owner record can be
inspected. When the final profile path needs this post-creation check, request
`--url about:blank` (including for a named profile), complete the filesystem
and normal MITM/CA readiness checks, and only then use the owner-recorded
control path before navigating to any target URL. Do not put a target URL in
the initial request and call a later filesystem check a preflight. On a
final-path FAIL, release the exact browser without target navigation, finish
its task proxy through the normal lifecycle, and choose the local-profile host
instead. Do not delete a named profile or bypass its lease.

## Why a network mount fails, and where to go instead

On the Hermes control machine, `/mnt/bounty` can be a CIFS/SMB mount of
Hoster's storage even though the same path is local ext4 on Hoster. A Chrome
profile is hot database/cache/lock state, not a large evidence artifact. A
provisioner request with its profile on that network mount can fail before CDP
readiness; do not diagnose this as a GPU problem just because Hoster has a
discrete GPU. The headed `auto` graphics path already probes for NVK and falls
back to ANGLE/GL when absent. A headless launch does not use those headed
flags. Keep reports and captured evidence on the configured bounty artifact
store.

If this node's resolved live-profile location is CIFS/SMB or another network
filesystem, prefer a browser node where that path is host-local.

### Fresh task-owned disposable browser: per-request override

For a **fresh task-owned disposable** browser on this node, the existing
artifact-root resolver can be overridden for the single provisioner request,
for example:

```bash
HARNESS_BOUNTY_ARTIFACT_ROOT="$HOME/.local/bounty/browser-runtime" \
  bbh skills/chromium-test/scripts/browser_provisioner.py request \
  --task-owned --agent-id <agent-id> --run-id <run-id> \
  --purpose '<task>' --url about:blank
```

First verify that the override resolves to a local filesystem. Pass it
**per-request**, not as a global shell or user-manager setting: it changes the
harness artifact root for that process, not only Chrome's profile. Require the
usual provisioner lease, task MITM/CA receipt for security testing, live CDP
readiness, and exact-owner release; remove only that stopped disposable profile.
Do not use this example's `about:blank` as proof of target authentication.

### Named persistent profile

For a **named persistent** account/profile, inspect its current physical path
and lease history before changing locations. Do not copy or relabel an active
profile, bypass an existing lease, or silently create a second same-account
session under a new root. Prefer the exact named account on Hoster when its
profile is local there; use the normal `hoster-ssh` provisioner path and verify
browser-native authentication. A stopped-profile migration needs a separately
verified no-restart fence and identity/CA checks; a per-request override is not
a migration.

How the lease helper picks a new profile root (`/mnt/bounty` vs the private
local fallback) is in the
[`browser_profile_lease.py` record](../scripts/README.md#browser_profile_leasepy).
