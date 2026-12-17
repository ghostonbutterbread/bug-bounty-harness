# CSP chain visibility integration dossier

- **Status:** review-ready
- **Owner:** Ryushe / Hermes
- **Branch:** `fix/csp-chain-visibility`
- **Base commit:** `b32b6915539f03863bc9d81b7b4948589f323c42`
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-16
- **Owning feature branch/ref:** `fix/csp-chain-visibility`
- **Latest immutable recovery checkpoint:** `a6e6f0355db173fa35a5b7fd30dffd83afb0fbd2`
- **Feature implementation commit(s):** `896942519b52a2341d70d51b024854368e1396ff`, `a6e6f0355db173fa35a5b7fd30dffd83afb0fbd2`
- **Inspiration / canonical references:** HackerOne report 4266784 chain analysis; `skills/csp-bypass/SKILL.md`; `skills/trust-map/SKILL.md`; `agents/xss_source_sites.py`

## Intent

Close the repeatable gaps found while walking HackerOne report 4266784's stored XSS chain
(input filter -> SVG sanitizer -> trusted DOM script loader -> wildcard CSP host -> JSONP):

1. Make `trust_map.py` surface wildcard host-sources and unclassified allowed script hosts as
   review items instead of hiding them behind a `host-allowlist` verdict or markdown omission.
2. Trigger `csp-bypass` from surviving controlled markup under an enforced policy, not only
   after a script payload has already been blocked.
3. Add generic receiver `.data()` / `.attr("data-...")` DOM-source seeds so trusted
   attribute-driven loaders are visible to the per-artifact source/sink join.
4. Remove the unwired legacy `agents/xss_bypasses/csp_bypass.py` scanner, which probes the
   target's own base URL with alert payloads and does not follow the current methodology.

No named-vendor or named-framework detection lists are added; the changes affect generic
mechanical visibility, generic triggering, and dead-code cleanup.

## Implemented contract

- `trust_map.py` still emits the existing verdict vocabulary and gadget candidates. It now:
  - marks each script host with `wildcard`, `needs_review`, and `review_reasons` in JSON;
  - exposes `summary.script_hosts_needing_review` with multi-page allowance aggregation that
    is order-independent;
  - includes all allowed script hosts in `trust_map.md` (wildcard/unclassified labelled) and
    adds a `Script hosts needing review` section with the next investigation reason;
  - treats scoped hosts with no known seed class as unclassified too.
  - It still does not enumerate subdomains or probe endpoints; that remains `csp-bypass` work.
- `csp-bypass` loads for surviving controlled markup under an enforced policy (description +
  When to use), and its trace step says to inspect loaded trusted code for DOM-to-capability
  edges before calling surviving markup inert. XSS routing and trust-map related-skills
  wording point at the same trigger.
- `agents/xss_source_sites.py` adds receiver-agnostic `.data(NAME)` / `.attr("data-...")` DOM
  source seeds (read forms only, whitespace-tolerant; setters are not matched).
- `agents/xss_bypasses/csp_bypass.py` is deleted and removed from package exports.
- `csp-bypass` description is 97 characters; all touched skill line counts stay at budget.

Non-claims: the changes do not prove any target is exploitable, do not enumerate third-party
subdomains, and do not alter the per-artifact co-occurrence scope of
`xss_source_sink_join.py`.

## Evidence and review

- Tests and commands:
  - `.venv/bin/python skills/trust-map/scripts/trust_map.py selftest` -> 13/13 passed.
  - `.venv/bin/python -m pytest -q tests/test_trust_map.py tests/test_csp_bypass_skill.py agents/test_xss_source_sites.py agents/test_xss_defense_chain_policy.py tests/test_xss_impact_first_routes.py tests/test_skill_hygiene.py -k 'not test_skill_size_does_not_regress'` -> 130 passed, 1 deselected.
  - `.venv/bin/python -m pytest -q agents/test_xss_source_integration.py agents/test_xss_source_sink_join.py` -> 18 passed.
  - `python -c 'import agents.xss_bypasses'` -> import ok (14 exports).
- Independent review: `CspChainReview` found 6 issues; fixes committed in `a6e6f0355d`; re-check confirmed no remaining code/test blockers.
- Replay/cohort/fixture evidence: local parser tests and local-server `trust_map.py` tests only.
- Merge/ancestry evidence: pending.

## Blockers and deferred work

- **Missing test or evidence:** none for integration; merge into `beta` is the next step.
- **Command / fixture / environment needed:** not applicable.
- **Trigger to run it:** not applicable.
- **Why it blocks integration, activation, or promotion:** does not block; review is clean and focused tests are green.
- **Next completion step / successor reference:** merge into `beta`, remove this dossier in the integration cleanup, retire branch/worktree.

Pre-existing unrelated failure noted in `tests/test_skill_hygiene.py`:
`test_skill_size_does_not_regress` reports four untouched skills over their recorded budgets
(`artifact-decomposition-preflight` 214/194, `bug-goals` 364/362, `js-hunt` 222/200,
`js-pull` 207/195). Not modified by this branch; the four touched skill files remain at
their existing line counts.

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/csp-chain-visibility` in `/home/ryushe/worktrees/bbh-csp-chain-visibility`
- **Latest immutable recovery checkpoint:** `a6e6f0355db173fa35a5b7fd30dffd83afb0fbd2`
- **Feature implementation commit(s):** `896942519b52a2341d70d51b024854368e1396ff`, `a6e6f0355db173fa35a5b7fd30dffd83afb0fbd2`
- **Exact resume point:** merge into `beta`; remove this dossier from `beta` in the integration cleanup; retire branch/worktree.
- **Working-tree state at handoff:** clean after the final dossier commit.

## Decision gates

- **Integration gate:** focused tests green; independent review clean.
- **Activation / cohort gate:** not applicable; repository skill/script change takes effect from selected beta checkout after merge (verify links if needed).
- **Promotion gate:** not part of this change.

## Decision record

- 2026-12-16 — created; implementation and focused tests complete; initial review findings fixed in `a6e6f0355d`.
- 2026-12-16 — reviewer re-check clean; no remaining blockers; accepted for merge into `beta`.
