---
name: payment-testing
description: "Use for checkout, billing, subscriptions, coupons, credits, refunds, or paid-entitlement testing."
---

# Payment Testing

Use for checkout, billing, subscriptions, invoices, coupons, gift cards, credits, refunds, payment authorization, payment processor boundaries, and paid entitlement workflows.

This is a payment workflow router. Most tests should stop before a real purchase: map the flow, reach the processor boundary when needed, and verify what the backend trusts after decline, zero-dollar checkout, or owned-account state changes.

## Load Order

Read `general-security-testing-policy` first and follow its Cold-Start guidance (mirrored in `agents/index.md`):

1. **Scope Gate** — Read scope, owned-account context, and active
   live-testing policy. Check `~/Shared/scopes/{program}/` first, then
   `~/Shared/bounty_recon/{program}/scope/`. If no scope exists, try
   `/pullscope`. If the program has no published scope, write `no scope` stub.
   Read `/payment-testing-policy` before touching payment forms, payment
   methods, purchases, subscriptions, refunds, credits, gift cards, invoices,
   or entitlements.
2. **Cold Surface Pass** — Look at the payment flow
   directly. Browse checkout, observe what the backend trusts. Avoid broad
   prior-state reads until the agent has current observations.
3. **Fresh Observations** — Aim to identify 3-5 fresh price fields, coupon flows,
   entitlement boundaries, or processor behaviors from direct observation. A narrow or
   already-warm surface need not meet a count; it is orientation, not a quota.
4. **Memory Overlay** — Now read
   `prompts/payment-testing-context-pack.md` and prior state.
5. Read only the focused technique pack matching observed behavior:
   - cart total can reach `$0` -> `zero-dollar.md`
   - request has `paid`, `success`, `status`, `price`, `currency`, `amount`, `quantity`, `plan`, `seats`, or entitlement fields -> `client-trust.md`
   - coupon, credit, promo, gift card, wallet, points, or store balance -> `coupons-credits-gift-cards.md`
   - plan, trial, subscription, renewal, seat, feature flag, or paid workspace entitlement -> `subscription-entitlements.md`
   - card form, setup intent, payment intent, hosted checkout, webhook-like callback, or decline path -> `processor-boundary.md`
   - refund, cancellation, invoice, receipt, tax, shipping, or fulfillment state -> `refunds-invoices.md`
   - duplicate submit, concurrent redeem, finalize, or state transition -> `race-state.md`
6. Load `prompts/payment-testing-playbook.md` for full workflow mapping, stuck analysis, or report writing — resolve with `bbh --print-command`.
7. Route cross-skill work instead of duplicating it:
   - one live request capture or intercept -> `/single-request-grabber`
   - access control, customer/invoice/subscription object ownership -> `/access-control` or `/idor`
   - concurrency -> `/race`
   - header/method/path tricks -> `/headers` or `/bypass`

## Workflow

1. Identify the cheapest non-charging path that answers the hypothesis.
2. Capture the full flow with owned accounts/resources: cart, quote, checkout session, payment boundary, confirmation, entitlement, invoice, and cleanup.
3. Classify one lane from the context pack and load one technique pack.
4. Test backend validation by modifying owned-account requests, never by forcing real fraud or card testing.
5. Stop at the first proof or stop condition, then write a handoff/result card.

## Proof Standard

Promote only when evidence shows a real backend trust failure: unpaid or underpaid entitlement, total manipulation accepted server-side, coupon/credit/gift-card balance abuse, cross-account billing object access, duplicate redemption, refund/credit abuse, or order/subscription state advanced without valid authorization.

Do not promote UI-only price changes, localStorage-only state, processor-hosted declines without app impact, public invoices, owned-account-only expected access, or speculation from response wording.

## Stop Conditions

Stop and ask Ryushe if the next step would spend money, authorize more than policy allows, trigger fulfillment, modify a non-disposable subscription, contact support/vendor review, touch non-owned billing data, repeat failed card attempts, test fraud/risk controls, or require raw card/token material in prompts or logs.

Stop immediately if paid entitlement appears without confirmed payment authorization, a non-owned payment object appears, or `temp card $0` unexpectedly succeeds.

## Evidence

Record deliberate tests in the lane's Attempts stream (`attempt-recording-policy`), reusable behavior in `/map-store`, the handoff in `/bounty-notes`, and findings through `/ledger`.

Record:
- owned account/resource aliases and destructible status
- full URL, method, auth state, and timestamp
- item, plan, quantity, currency, price, coupon, credit, gift-card, or subscription fields tested
- loaded technique pack
- original request shape and non-secret modified fields
- processor boundary reached and decline/authorization/zero-dollar result
- entitlement, invoice, order, fulfillment, or cleanup state
- stop condition and next safe test

Never record raw card numbers, CVV, expiry, billing address, payment tokens, processor secrets, cookies, auth headers, or screenshots containing payment details.
