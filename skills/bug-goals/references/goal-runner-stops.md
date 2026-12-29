# The external goal runner and bounded stops

The `/goal` loop belongs to the agent runtime, not to BBH. Its Stop hook judges
the literal goal text, and `goal_router.py` cannot intercept it. A
vulnerability hunt has two honest endings, a verified finding or an
evidence-bounded stop, but a goal worded only as success ("get XSS on X") gives
the hook nothing to accept except the finding. On a defended target or an
operator-gated stop it then re-fires again and again, restating the agent's own
negative as failure and pushing it to retest closed ground.

## Word the goal with both endings

When composing or proposing the `/goal` text, name both terminal states:

> Find and independently verify a new, practical XSS on `<target>` that isn't a likely
> duplicate, **or** reach a bug-goals
> bounded stop with every lane's residual and wake condition recorded through
> `goal_router.py checkpoint`.

The hook reads the literal text, so without "new", "practical" and "isn't a
likely duplicate" it can end the run on an old finding or the first easy one. If you log one of those and
keep going, say the goal is still open and why.

The bounded-stop half still means a paused run, not success; it only gives the
hook an honest state it can accept.

## A bounded stop under a success-only goal

When the evidence supports a bounded stop but the goal text admits only
success:

1. Record the `bounded-stop` checkpoint with its residuals and wake condition.
2. Say once, plainly, that the objective is evidenced as not achievable now,
   and name what would reopen it.
3. Ask Ryushe to clear or reword the goal.

Do not re-loop. A re-fire with no new evidence, prerequisite or wake condition
does not justify retesting closed lanes, and it never turns the negative into a
claimed finding.

## An operator-gated stop

When every remaining action needs the operator (an egress refresh, a callback
environment variable, an emulator tunnel, a policy hold):

1. Record the checkpoint with `--decision bounded-stop` and a `--next-step` that
   names the operator action.
2. End the turn with one handoff line asking the operator to perform that action,
   or to clear or pause the goal.
3. On each further re-fire, reply with a single line,
   `still operator-gated: <checkpoint time or receipt>`, and nothing else, unless
   the operator's action or new evidence has arrived. Then resume from the
   recorded checkpoint.
