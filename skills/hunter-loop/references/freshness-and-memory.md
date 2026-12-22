# Freshness and historical memory in a new-finding hunt

**Owner:** Hunter Loop. Load only when historical leads are starting to select
new targets in place of current-app observation. Cold-start scope and live-action
boundaries remain with `general-security-testing-policy`; this reference does
not grant testing authority.

Before choosing another new-finding target, pause historical target selection
and look at the current app/session again. Observe a route, consumer, response
difference, role or object boundary, parser/render behavior, or another behavior that
could change the next decision. State what that evidence changes, then choose
an in-scope action or follow-up. One decisive observation can suffice; neither
elapsed time nor a fixed count establishes freshness on its own.

Historical notes remain useful for a **targeted** `app-facts`, `dedupe`, or
`coverage` question about the selected surface. Do not block those queries or
force an unrelated surface change. Avoid `old-leads`, past findings, and broad
MapStore reads as a new-finding target generator; explicit retest, repass,
cleanup, duplicate triage, evidence capture, and status review follow their
own task goals. When a fresh observation yields a specialist card or a
meaningful lead, attach it to the handoff rather than substituting an old
finding for current evidence.

Goal and campaign starts are the one exception. The plan's ranked public lead
backlog (`/leads`, `active` before `candidate` before `needs_recheck`, impact
tag high, medium, untagged, low) may open the run, and each lead earns its place
by being tested: re-observe its surface on the live app, send its recorded next
discriminator or record why it was not sent, disposition it. Reading leads
instead of observing or testing is the drift this reference exists to stop; a
tested lead is the opposite of that drift. The plan's `unlocked_gadgets` come
first: re-observe supplier and waiter, prove the supplied chain. Then the
`close_gadgets`: re-observe the gadget and run its remaining link. Both earn
their place the same way.
