# XSS impact-first integration dossier

- **Status:** merged into `beta` (approved by Ryushe 2026-12-10)
- **Owner:** Claude Code session for Ryushe (explicit request: "build the xss")
- **Branch:** `feat/xss-impact-first`
- **Base commit:** `1cc505cd` (origin/beta)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `feat/xss-impact-first`
- **Latest immutable recovery checkpoint:** `57d1c1a4`
- **Feature implementation commit(s):** `57d1c1a4`
- **Inspiration / canonical references:** review of the 2026-12-09/10 XSS runs on
  four programs (Pinterest, Canva, Sumsub, Lululemon): every run picked targets by
  weak CSP or sink shape, mapped impact only after the user asked, and spent hours
  on self-only or out-of-scope paths before checking delivery.

## Intent

Make XSS hunts start from what script would be worth on each domain, and spend
depth only where delivery and payoff already work. Unchanged: tiers size effort
and never gate a discriminating probe (`impact-fit-policy` Job A); warm vectors
keep pressure until their boundary is understood; selected lanes own proof.

## Implemented contract

- New skill `trust-map` + `scripts/trust_map.py` (`measure` scope-checked live,
  `from-har` offline, `selftest`): per-domain CSP, cookie scope, framing, CORS;
  gadget proposals only. Scope list decides scope; operator recorded for impact.
- `xss/references/xss-value.md`: tiers A-D, ranking (weak CSP never ranks a
  domain alone), the dry run (delivery with ways to widen reach, then impact in
  DevTools, then re-checking recorded blockers).
- `xss/references/grind.md`: domain-level depth mapped to existing owners, with a
  falsifiable exit.
- `xss/references/technique-packs/custom-enforcer.md` + `scripts/enforcer_harness.py`:
  offline fuzzing of extracted custom checks in network-off Chromium; designated
  approved runner for target JS.
- `xss-escalation/references/idea-catalog.md`: impact catalog with MapStore
  `gives` words; used by the dry run and after confirmation.
- Router, `defense-chain.md`, `csp-bypass`, `xss-escalation`, class table,
  registry, and script indexes route to the above. Router line count unchanged (337).
- Non-claims: no MapStore writes by scripts; offline hits are candidates; the
  harness tests client copies only.

## Evidence and review

- Tests and commands: `tests/test_trust_map.py` (25), `tests/test_enforcer_harness.py` (8),
  `tests/test_xss_impact_first_routes.py` (8); hygiene, script-policy, XSS route and
  defense tests pass except the pre-existing size ratchet (7 skills over budget on base).
  Full suite: 124 failures on the branch; every failing file re-run on clean base
  `1cc505cd` fails the same tests except `agents/test_scope_inventory.py`, which
  passes 48/48 when run alone on the branch (noise from the long run). No new failures.
- Independent review: not yet.
- Replay/cohort/fixture evidence: local fixtures only; no target traffic.
- Merge/ancestry evidence: pending.

## Blockers and deferred work

- **Missing test or evidence:** a first live `trust_map.py measure` on a real
  program, and a first harness run on a real extracted check.
- **Command / fixture / environment needed:** a program with saved scope and an
  owned session cookie file; an extracted enforcer from a target bundle.
- **Trigger to run it:** the next program-level XSS hunt after merge.
- **Why it blocks:** does not block integration; it is activation evidence.
- **Next completion step:** merge to beta after Ryushe approves.

## Interruption / resume handoff

- **Owning feature branch/ref:** `feat/xss-impact-first`
- **Latest immutable recovery checkpoint:** `57d1c1a4`
- **Exact resume point:** ask Ryushe before merging into beta
- **Working-tree state at handoff:** clean

## Decision gates

- **Integration gate:** Ryushe approves merging into `beta` (beta skills are live
  symlinks, so a merge activates for every agent immediately).
- **Activation / cohort gate:** first real XSS hunt uses trust map and dry run.
- **Promotion gate:** normal beta → main review.

## Decision record

- 2026-12-10 — created; implementation committed at `57d1c1a4`; tests verified against base.
- 2026-12-10 — sandbox guidance updated (`4a6cae3e`) after the AppArmor headless-shell profile fix.
- 2026-12-10 — Ryushe approved merge into `beta`; no outstanding deferred test beyond the first live trust-map and harness runs (activation evidence).
