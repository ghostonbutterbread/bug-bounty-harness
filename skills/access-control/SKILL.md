---
name: access-control
description: "Use for broken access control: IDOR/BOLA, roles, tenants, workflow, method, or auth-state checks."
---

# Access Control

Use for broken access control, IDOR/BOLA, role confusion, tenant isolation, workflow authorization, unauthenticated access to authenticated-only resources, and object/function-level authorization bugs.

**Pair:** load `idor-live-policy` now, before the first cross-account request;
it owns object-authorization boundaries and ID-enumeration rules.

This is a router skill. Classify the boundary, load every reference pack that fits the observed behavior, then spawn or hand off when the category changes.

## Load Order

Read `general-security-testing-policy` first and follow its Cold-Start guidance (mirrored in `agents/index.md`):

1. **Scope Gate** — Read scope, owned-account context, and live-testing
   policy. Check `~/Shared/scopes/{program}/` first, then
   `~/Shared/bounty_recon/{program}/scope/`. If no scope exists, try
   `/pullscope`. If the program has no published scope, write `no scope` stub.
2. **Cold Surface Pass** — Look at the target
   endpoint/object with fresh eyes. Observe auth boundaries and response
   patterns directly. Avoid broad prior-map or MapStore reads until the agent has current observations.
3. **Fresh Observations** — Aim to identify 3-5 fresh object references, role differences,
   auth boundaries, or access patterns from direct observation. A narrow or
   already-warm surface need not meet a count; it is orientation, not a quota.
4. **Memory Overlay** — Now load prior state:
   - Load `/account-management` and check
     `$HARNESS_SHARED_BASE/{normalized-program}/credentials/account_inventory.json` for
     owned accounts, user IDs, PwnFox lanes, object IDs, and any account-level
     destructive restrictions. `normalized-program` lowercases the selected
     program and converts separators to `-`; it is never a generic inventory key.
   - Read `skills/access-control/references/account-setup.md`.
   - Confirm the needed owned accounts/resources and the feature-specific
     capability/fixture when access-control testing requires them. Do ordinary
     owned setup first, including permitted signup/free-trial enrollment, owned
     fixture/resource creation, normal feature setup, and bounded login/session
     recovery. A known blocker never permits an agent to stop before attempting
     a remedy it can perform. **Only after feasible remediation is exhausted and
     the agent cannot perform the remaining setup** (for example human-only
     verification, unavailable owned role, or explicit policy decision), it may
     check for a known external blocker and reuse its unblock condition rather
     than repeating the specific proven dead end:
     ```bash
     bbh agents/blockers.py check --program {program} \
       --subject "<exact operation/route>" --test-scope "<class>:<surface>"
     ```
     If no known blocker matches and the condition remains outside the agent's
     authority, record it with the current run ID. At run completion, a blocker
     brief reports only the blockers that run left open; it is a handoff aid,
     not a mandatory test gate.
   - If not, ask for the
     account path, or use `/temporary-email` when a separate test account is
     needed for account-level destructive flows.
   - Check the program's `/live-map` runtime map (`bbh agents/live_map.py init
     <program>` prints its root) for existing routes, objects, hypotheses, and
     handoff packets. Use map entries as exploration leads, not proof.
5. Read `skills/access-control/references/related-terms.md` for
   search vocabulary and route/parameter keywords.
6. Classify the lane:
   - peer object/resource access -> `skills/access-control/references/technique-packs/horizontal.md`
   - admin/support/owner/moderator/paid functionality -> `skills/access-control/references/technique-packs/vertical.md`
   - org/workspace/team/project/store isolation -> `skills/access-control/references/technique-packs/tenant.md`
   - wrong order, stale state, replay, skipped step -> `skills/access-control/references/technique-packs/workflow.md`
   - anonymous, logged-out, expired, or stale session -> `skills/access-control/references/technique-packs/auth-state.md`
   - GraphQL arguments or global IDs -> `skills/access-control/references/technique-packs/graphql-bola.md`
   - signed URLs, CDN objects, exports, attachments, media -> `skills/access-control/references/technique-packs/storage-links.md`
   - blocked/inconclusive direct swap; observed actor hint; deferred consumer; indirect object field; or sibling representation -> `skills/access-control/references/technique-packs/desync-secondorder-surface.md`
   - JWT/Bearer/cookie claims influence role, tenant, object, issuer, audience, or token lifecycle -> load `/jwt-auth`
   - method/header/path/parser discrepancy -> load `/headers` for header mechanisms or `/bypass` with type `403`/`idor`
   - one live browser/proxy request must be captured and safely modified -> `/single-request-grabber`
9. For IDOR/BOLA object mutations, load `skills/access-control/references/mutations/idor.md`. If the plain ID swap is refused or likely taken, `/idor` lists where the check and the load usually come apart.
10. For header mechanisms, load `/headers`; for encoding, parser, path, WAF, or filter mutations, load `/bypass` instead of duplicating bypass content here.
11. Load `prompts/access-control-playbook.md` only for deep review, stuck analysis, or report writing — resolve with `bbh --print-command`.

## Cross-account control harness

When an action appears to bypass a permission boundary for one owned account,
test the same action with other relevant owned permission tiers on comparable
owned resources. Record which tiers succeed or fail rather than assuming the
first account's result applies to everyone.

For two-identity authorization comparisons, load and follow `idor-live-policy`.
For stateful comparisons, capture authoritative state for both owned contexts
before and after and diff it with `bbh scripts/state_diff.py`; a changed
response or status is not proof.
For API mining, GraphQL, batch REST, or direct replay, load the control-harness
section of `prompts/access-control-playbook.md`. For a one-shot,
signed, nonce-bound, or stateful action, use `/single-request-grabber` to
capture and mutate one fresh owned live request.

## Sub-Agent Rule

The parent agent scouts and classifies. Spawn a focused child when:
- more than one lane is plausible
- the lane needs different accounts/roles/tenants
- mutation work moves into `/bypass`
- one live request must be captured or intercepted through `/single-request-grabber`
- the finding needs separate verification from the scout

Give the child only:
- flow summary and full URL(s)
- account/resource boundary
- owned account aliases, user/resource IDs, PwnFox colors, role/tenant relationship, and any account-level destructive restrictions from `/account-management`
- one technique pack
- mutation pack path, if needed
- token claim/header summary with secrets redacted, if JWT-driven
- relevant request/response shape
- evidence path
- stop condition

## Proof Standard

Promote only if the evidence shows unauthorized read, list, export, write, delete, workflow transition, privileged action, or cross-tenant access.

Do not promote public data, response-size differences, soft redirects, generic errors, UI-only hiding, or caller-owned data.

Stop on non-owned private data after minimum proof. Normal create/update/delete
actions on owned objects are allowed when they are ordinary application behavior
for that object, such as deleting an owned note to test whether arbitrary note
deletion is possible. Stop and ask before account deletion, permanent important
data loss, real money, a real support/sales lead, or unclear ownership.
