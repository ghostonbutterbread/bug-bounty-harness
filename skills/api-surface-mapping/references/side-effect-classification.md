# Operation Side-Effect Classification

Load when an operation's effect class must be decided before exercising it, or
when a shape is available and the question is what the operation will actually
do. The effect classes and the asymmetry rule live in `SKILL.md`; this reference
holds the sources and the tells.

## Shape sources, cheapest first

1. **Declared contract.** OpenAPI/Swagger, GraphQL introspection, JSON-RPC
   service descriptor, published API docs. Near-complete and free. GraphQL is
   the strongest case: the schema separates `Query` from `Mutation` outright,
   and introspection returns complete input types with `!` marking required.
2. **Client request builders.** JavaScript bundles and source maps, mobile
   clients, serializers, validators, route constants. Often more current than
   the published spec. Route through `js`.
3. **Runtime observation.** A normal owned-account action captured through the
   task-scoped agent MITM. The strongest source, because it yields the shape and
   the observed effect together.
4. **Error-driven discovery.** A deliberately incomplete or type-invalid body,
   read for the field names, enums, and validation rules the server echoes back.
   This is the rung for an undocumented endpoint with no other shape — and
   undocumented endpoints are frequently the interesting ones. A `422` that
   commits nothing is the goal, not a failure.

A declared source is candidate evidence. Keep the provenance discipline in
`SKILL.md`: do not record a spec- or client-derived field as an observed server
fact, and expect drift — undocumented required fields, accepted fields the spec
omits, and operations that do more than their name admits.

## The input shape classifies better than the route name

A required field is the more reliable tell. A `POST` whose body requires
`recipient_email` sends mail whatever the route is called.

- **Outbound or real-world effect:** `recipient`, `to`, `cc`, `email`, `phone`,
  `audience`, `subscribers`, `webhook_url`, `callback_url`, `visibility: public`,
  `publish_at`, `notify`.
- **Money:** `amount`, `currency`, `price`, `quantity`, `payment_method`,
  `card`, `invoice`, `coupon`, `credit`, `refund`.
- **Container scope:** an `org_id`, `tenant_id`, `workspace_id`, or `account_id`
  as the *subject* of a delete rather than a filter.

Route and operation tokens that read as gated: `cancel`, `refund`, `charge`,
`payout`, `finalize`, `publish`, `send`, `notify`, `invite`, `share`,
`transfer`, `fulfill`, `ship`, `purge`, `rotate`, `revoke`, and `DELETE` on a
container noun (`org`, `account`, `workspace`, `tenant`, `team`).

Tokens that read as ordinary reversible owned work: `draft`, `preview`,
`validate`, `settings`, `preferences`, `tag`, `label`, `comment`, `note`,
`favorite`, `search`, `filter`.

## Contract-variation dimensions

Once an operation is classified and a fresh flow-valid baseline exists, these
are the dimensions worth varying to learn what the server accepts, requires,
ignores, derives, or trusts:

- omission versus null, empty, false, zero, empty collection, or type-valid form;
- extra/nested properties, duplicate keys, and query/body precedence;
- enums, state values, feature flags, serializer-only properties, GraphQL
  variables, and hidden client state;
- informational versus routing/version/client-marker/idempotency/anti-forgery/
  authorization-context headers; and
- whether identity, role, tenant, object, price, locale, platform, or workflow
  values are client supplied or server derived.

## Free rungs the contract may already give you

Check for these before constructing a probe; several APIs ship one and it
settles the question at no cost:

- a `dry_run`, `validate`, `preview`, `simulate`, or `test` parameter or mode
- an idempotency key, which tells you a retry is safe
- `Prefer: respond-async`, or a declared job/task response that defers the
  commit to a later confirm step
- a declared `409`/`422` precondition that fails before any effect lands

## Per-operation evidence prompts

For concrete operations, consider API host/gateway, version/region/client
version, content negotiation/serialization, pagination/cursors/filtering/
sorting, bulk or partial updates, cache/ETag behavior, idempotency/retry
semantics, correlation or task IDs, eventual consistency, and out-of-band
completion paths. These are prompts for what to record, not a requirement to
exercise every feature.

## What a shape cannot tell you

The residual risk, and the reason the asymmetry rule exists:

- whether a `DELETE` is soft or hard, and whether anything cascades
- whether an innocuous-looking `PATCH` fires webhooks, notifies collaborators,
  or triggers billing proration
- whether the `{id}` you are about to send belongs to you
- anything about an endpoint the spec never documented

When one of these is the open question and the answer matters, a single call in
a disposable fixture answers it more cheaply than further reading.
