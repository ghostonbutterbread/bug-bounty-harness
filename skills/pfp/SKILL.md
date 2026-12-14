---
name: pfp
description: "Use for avatar and profile-image flows: upload, URL import, render; SSRF, XSS, IDOR and race lanes."
---

# Profile Picture Testing

Use for owned profile-picture, avatar, banner, bio, username, profile-image, account-photo and image-URL-import workflows. It's the avatar lane of upload testing, run as a coordinator: map the profile-picture flow, queue focused child lanes from what you observed, and run them one at a time through a shared browser/live-testing slot. Child lanes test bounded mutation families and return evidence; the parent scout doesn't get to decide a branch is impossible.

**Shared core:** `upload-surface` owns the file lifecycle, the control questions and the specialist routing for the file itself. Load it as soon as the flow takes a local file (any bytes, filename, metadata, processor, storage or retrieval question). `pfp` stays the avatar coordinator; it isn't a prerequisite for other uploads.

## Owned profile edits are allowed
Agents may freely edit **our own validated account's** username, display name,
bio, banner, avatar/profile picture, and other profile fields for scoped
testing, including context-matched XSS payloads. A profile being public-facing
does **not** by itself make these edits
prominent public-form submissions: no `public-forums` artifact lease or
form-spam restriction is required for ordinary owned profile edits. Repeated
owned-profile updates and upload/replace/delete tests are allowed when useful;
do not stop merely because another person could view the profile.

This permission does not extend to another user's profile, impersonation,
engagement with other users, public posts/comments, reports or help/community
forms, or actions that notify other users or enter human review. Those workflows
retain their respective scope, ownership, rate, viewer-safety, and public-form
boundaries. Ordinary profile visibility and image/CDN propagation do not revoke
the permission. If a profile change also publishes a separate owned social post,
route that post through `public-artifacts` for reuse and cleanup; a report,
support/community form, or directly broadcast submission routes to
`public-forums`. Verify payload effects with owned viewers where possible, avoid
collecting non-owned visitors' data or causing disruptive viewer effects, and
restore the owned test payload when the hypothesis is finished.

## Invocation
```text
/pfp <program> [goal/context]
/pfp <program> --no-ledger [goal/context]
/pfp canva profile-picture
/pfp superdrug avatar-upload
```

## Required Preflight
1. Read program scope, owned-account context, and the active live-testing policy.
2. Read `references/coordinator.md` and `references/child-lanes.md` before the scout: scout list, which lanes are supported, child budgets, each lane's limits, lane states, kill switch and the cards.
3. Default to ledger mode for prior context and durable findings. If the user says `--no-ledger`, don't read prior findings or write durable ledger/coverage state.
4. Use a scheduler gate for live/browser work: only one child lane may own Chrome/CDP/session state at a time unless Ryushe explicitly approves parallel browser instances.
5. Keep tests tied to owned accounts and owned profile/image resources; ordinary
   owned profile edits follow the permission above, not public-form leasing.

## The bug here: controls on the avatar's path
An avatar passes several controls: client crop/resize, the upload endpoint's type, size and dimension checks, a worker that may re-encode it into sized variants, the URL-import fetcher's allowlist, and the CDN or storage host's serving rules; bio, username and display name go through whatever sanitizer or encoder the profile uses. For each one, ask what it reads and where it runs (client JS, edge, upload endpoint, image worker, CDN). A check on the upload often isn't repeated on the variant the CDN serves or on the URL-import path. `upload-surface` has the full control questions for the file.
- **Look from every side.** The avatar is what other people see. Check it as a second owned account in an owned/private workspace (profile card, team/member list, comment or post preview, notification); it can be a different variant, or render in a different context, there.
- **What does each control prevent?** If it vanished, what would you get: script on a page, a server-side fetch, another account's object? If nothing, note it and move on.
- **What's been assumed, by the developers and by us?** That every avatar goes through the crop UI, that the importer only ever fetches images, that the served variant is the re-encoded one?
- **Where else does it get in, and where else does it go?** Local upload, URL import, provider/avatar sync, API versus UI, replace versus first upload; then every render location, the storage/CDN object and delete/update behavior.
- **Next test:** something the control doesn't read, or a path where it doesn't run. Known techniques are the floor; when none fit, try something new and record what worked.

## You see → read
| You see | Read or load |
|---|---|
| Starting the scout, building the queue, or writing a handoff/result card | `references/coordinator.md` |
| A queued lane needs its minimum scout, mutation families or limits | `references/child-lanes.md` |
| A branch shows behavior that needs search terms to expand | `references/research-terms.md` |
| Local bytes, filename, metadata, re-encoded variants, storage or retrieval | load `upload-surface` |

## Workflow
1. Map the profile-picture flow: local upload, remote URL import, crop/resize, profile render locations, storage/CDN object, and update/delete behavior. Run one safe baseline action on an owned resource.
2. Build a sequential child-agent queue from observed capabilities:
   - local upload, transformed bytes, filename/metadata, storage, or retrieval question -> `upload-surface` to trace the file lifecycle and select the concrete specialist; keep `/pfp` as the avatar coordinator, not a prerequisite for other uploads
   - URL fetch/import -> `/ssrf`
   - filename, metadata, URL, error, or render surface -> `/xss`
   - object ownership, profile image IDs, storage keys, or update/delete endpoints -> `/idor`
   - a leaked path or storage key a separate read/include parameter can reach, or server-file markers in crop/import/update -> `upload-surface`, then `/lfi`
   - blocking/filtering/CDN behavior -> `/waf`
   - replace/delete/crop timing -> `/race`
3. Give each queued child lane a bounded test budget and the shared browser slot when it needs it. The child runs concrete variants/mutations, records where data reflects or changes, and hands control back.
4. Don't force a lane with no reachable precondition, but don't reject one from parent intuition alone either; a rejection needs a short observed reason.
5. Save a handoff card before each child lane runs and a result card after it returns. Promote to a durable ledger finding only once child-lane evidence supports a structured issue.

## Evidence
Record deliberate tests in the lane's Attempts stream (`attempt-recording-policy`), reusable behavior in `/map-store`, the handoff in `/bounty-notes`, and findings through `/ledger`. The cards carry the rest: owned account/resource used, upload/import endpoint and full URLs, scout payload family (not raw secret values), observed behavior, child lane chosen, child queue order and lane status, mutation/test families attempted, ledger mode and ledger action, policy boundary and next safe test.
