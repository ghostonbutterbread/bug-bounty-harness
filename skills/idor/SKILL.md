---
name: idor
description: "Use when testing IDOR/BOLA: object IDs, cross-account or tenant access, resource ownership checks."
---
# IDOR Testing

Test for Insecure Direct Object Reference vulnerabilities.

**Pair:** load `idor-live-policy` now, before the first cross-account request;
it owns ownership and impact boundaries and ID-enumeration rules.

For broader broken access control work, start with `/access-control`. Use `/idor` when the observed surface is specifically object-level authorization, BOLA, cross-account object access, tenant/object ID swapping, or hidden object handles.

## Required Preflight

Read `general-security-testing-policy` first and follow its Cold-Start guidance (mirrored in `agents/index.md`):

**Mechanism.** A request carries an object reference; the server authorizes one
reference and loads another. A bug exists when those two diverge. Name where
this endpoint authorizes and where it loads before choosing a mutation, and
confirm the effect on the authoritative resource rather than on the status line.
For stateful comparisons, capture authoritative state for both owned contexts
before and after and diff it with `bbh scripts/state_diff.py`.
`skills/access-control/references/mutations/idor.md` indexes the mutation groups
by which divergence each one bets on.

**Depth.** Once any probe produces signal on an owned surface, load
`hypothesis-live-testing` and stay in its mutate-compare-continue loop while
responses still teach. State why each variation should behave differently
before sending it (`idor-live-policy`). The surface is gated once, not per
reference; do not leave a warm vector to record a blocker.

**When the plain ID swap is taken or refused.** Try the swap first: it's cheap and
it may still be open. But everyone tries it, so where IDOR is crowded, or the swap
is refused, spend your time where the check and the load come apart
(`impact-fit-policy`, *Duplicates set the depth*). Pick whichever fits what you've
seen; this isn't an order, and "someone else's" means your second account's:

- **Another way to the same object.** The main page checks. Does the export, bulk
  action, download, search, older API version, mobile API or GraphQL one?
- **Parent checked, child trusted.** Send your own team, project or order ID with
  someone else's file or item ID.
- **A field the app never shows you.** Owner, source or import fields the server
  still accepts on create, update or share. Compare what responses, JS and docs
  name with what the app sends.
- **Two steps.** Point your own record at someone else's object, then use a feature
  that reads, copies, exports or downloads it for you.
- **A check that went stale.** Remove access, move the file, revoke the invite or
  drop the role, then try the old link, job or session.
- **The record is guarded, the file isn't.** The API refuses, but the CDN,
  thumbnail, preview or signed link still serves it.

Then ask how an attacker gets the ID. If it can't be guessed and nothing leaks it,
keep the bug as a gadget: anything that leaks the ID makes it work.

1. **Scope Gate** — Check `~/Shared/scopes/{program}/` first, then
   `~/Shared/bounty_recon/{program}/scope/`. If no scope exists, try
   `/pullscope`. If the program has no published scope, write `no scope` stub.
2. **Cold Surface Pass** — Look at the target object/endpoint with fresh eyes.
   Observe object IDs, auth boundaries, and response patterns directly.
   Avoid querying MapStore or prior attempts until this concrete location/context exists.
3. **Fresh Observations** — Aim to identify 3-5 fresh object references, ID patterns, role
   differences, or auth boundaries from direct observation before pulling
   prior state. A narrow or
   already-warm surface need not meet a count; it is orientation, not a quota.
4. **Memory Overlay** — Now read shared state in this order:
   - `/account-management` registry at
     `$HARNESS_SHARED_BASE/{normalized-program}/credentials/account_inventory.json`
     where `normalized-program` lowercases the selected program and converts
     separators to `-`; it is never a generic inventory key.
   - `notes/summary.md`
   - `notes/observations.md`
   - `checklist.md` (IDOR items only)
   - `todo.md` (IDOR items only)

Use the registry to identify owned account aliases, user IDs, PwnFox colors,
resource IDs, owner relationships, and destructible/cleanup status before
swapping any object identifier.

For replay-first IDOR work, establish or refresh the selected owned account's
live session through the engagement browser path when necessary: query the
program's primary IDOR accounts first on the profile host with
`browser_profile_lease.py status {program} --idor`, select an explicitly
available alias, and request that named profile through the provisioner. It
reports their current locked/unlocked state and color availability, followed by
eligible ordinary-account fallbacks if the primary accounts are busy; never
assume availability, auto-substitute, or synthesize an alias such as `green2`.

After the browser has captured a usable live session/request, stop and release
that exact browser/profile lease promptly, then build bounded direct replays
through the task MITM lane. Do not keep a browser running solely for replay.
Escalate back to the provisioned named browser only when the flow is genuinely
browser-bound. If login requires human input, retain that exact browser lease as
`awaiting-input` and provide Ryushe the private Tailnet/Tailscale Serve route
and scoped SSH-loopback fallback; release it immediately after the session is
established or the work becomes terminal.

## Primary Harness

Use `agents/bypass_harness.py` in `--type idor` mode for first-pass ID swapping and header-trick coverage. For blocked/inconclusive swaps, observed actor hints, deferred consumers, indirect object fields, or sibling representations, load `skills/access-control/references/technique-packs/desync-secondorder-surface.md`. Expand manually for multi-step workflows, write actions, and role-bound objects once you identify a promising reference.

```bash
bbh agents/bypass_harness.py --target https://target.com/api/v1/orders/123 \
  --type idor --program target --concurrency 5 --rps 2
```

## Mode Matrix

| Mode | Use When | What It Tests |
|------|----------|---------------|
| `horizontal-read` | One user can see another user's object | Read access control on object fetches |
| `horizontal-write` | Mutable resources exist | Update or delete authorization on peer objects |
| `vertical` | Admin or privileged resources are exposed via IDs | Role boundary enforcement |
| `workflow` | IDs appear across multi-step flows | Ownership checks at each transition |

## Primary Commands

```bash
# Path-based ID swapping
bbh agents/bypass_harness.py --target https://target.com/api/v1/orders/123 \
  --type idor --program target --concurrency 5 --rps 2

# Query-parameter ID swapping
bbh agents/bypass_harness.py --target https://target.com/api/v1/order?id=123 \
  --type idor --program target --concurrency 5 --rps 2
```

## CLI Notes

### `agents/bypass_harness.py`

| Option | Description |
|--------|-------------|
| `--target`, `-t` | Target URL (required) |
| `--type`, `-T` | Use `idor` |
| `--program` | Program name for shared storage |
| `--output-dir`, `-o` | Override raw artifact directory |
| `--timeout` | Request timeout in seconds |
| `--concurrency`, `-c` | Max parallel requests |
| `--rps` | Requests per second |
| `--verbose`, `-v` | Verbose debug output |
| `--quiet`, `-q` | Show hits only |

## Files

- **Playbook:** `prompts/idor-playbook.md` — resolve with `bbh --print-command`
- **Shared Root:** `$HARNESS_SHARED_BASE/{program}/agent_shared/`
- **IDOR Findings:** `$HARNESS_SHARED_BASE/{program}/agent_shared/findings/idor/findings.md`
- **Bypass Artifacts:** `$HARNESS_SHARED_BASE/{program}/agent_shared/findings/bypass/`

## Workflow

1. Complete the required preflight reads in shared state order.
2. Read `prompts/access-control-context-pack.md` if the request is broader than direct object references.
3. Read `prompts/idor-playbook.md`.
4. Run `agents/bypass_harness.py` in `--type idor` mode for first-pass coverage.
5. Confirm promising cases manually with baseline captures and multi-account comparison from `/account-management` owned records. For any state-changing owned request, load `skills/access-control/references/idor-postconditions.md` and verify the resulting state; a response code alone is inconclusive.
   Every harness-positive is confirmed by that owned multi-account comparison or recorded `inconclusive` with the exact comparison owed before any finding is written.
6. Write findings to `agent_shared/findings/idor/findings.md`.
7. Record newly observed owned IDs/resources in `/account-management`.
8. Update IDOR entries in `checklist.md`, `todo.md`, and relevant notes.
