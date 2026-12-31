# Access-Control Replay

Use when a live request must be replayed or modified across approved accounts, roles, tenants, workspaces, or owned resources.

This pack is for authorization comparison, not broad exploitation. The source request may come from one owned account while the mutation targets another approved owned account/resource.

## Checks

- Confirm both source and target accounts/resources are approved and record aliases.
- Record role, tenant, workspace and ownership.
- Modify only the identifier, workspace, tenant, role, or resource field under test.
- Compare expected denial/allow behavior against actual behavior.
- If the action is dangerous, use a throwaway resource on an account that can be burned (`account-testing-policy`).
- If the request appears inside a multi-request flow, forward setup requests and mutate only the target action request.

## Allowed Modifications

- source owned resource ID -> target approved owned resource ID
- account A session -> account B approved comparison session
- workspace/team/project ID within approved test set
- source-account fresh request -> approved target account/resource identifier
- approved target cookie/session context when the explicit question is session-context enforcement
- role/tenant header only if `/headers` owns the mechanism

## Evidence Required

- Account/resource aliases, not secrets.
- Authorization expectation.
- Baseline request and modified request summary.
- Response delta and before/after state when safe.

## Stop

Stop immediately if a real user/org resource appears, if ownership is uncertain, or if a destructive action would hit an account we keep (`account-testing-policy`).
