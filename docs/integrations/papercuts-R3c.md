# Papercuts R3c integration dossier

- **Status:** review-ready
- **Owner:** repair agent R3c (papercut maintenance pass)
- **Branch:** `fix/papercuts-R3c`
- **Worktree:** `~/worktrees/bbh-papercuts-R3c`
- **Base commit:** `1cc505cd802eb1115b34b61ee620c6f7c6e48934` (`origin/beta` when the branch was cut)
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-10
- **Owning feature branch/ref:** `fix/papercuts-R3c`
- **Latest immutable recovery checkpoint:** branch tip (`git log 1cc505cd..fix/papercuts-R3c`)
- **Feature implementation commit(s):** listed per cause below
- **Inspiration / canonical references:** `~/Shared/PAPERCUTS.md` (read-only here),
  `papercuts/references/repair.md`, triage packages `R3c.jsonl` and `R3c-s8.jsonl`

## Intent

Close the present Bunny orchestration and doc-only BBH skill papercuts assigned
to package R3c, at their owning surfaces, without raising any skill size budget.
These boundaries stay unchanged: no live-target traffic, no edits to existing
data under `~/Shared`, no host configuration, and no budget increases. Every
edit to a SKILL.md at or over budget is line-neutral.

## Implemented contract

The table gives each cause's papercut IDs. Duplicates close with their
canonical.

| Commit | Area | Papercut IDs | Change |
| --- | --- | --- | --- |
| 44e8d9a6 | repo | PC-20261119-181253-33361366 | Untrack 8 generated `.pyc` under ignored `__pycache__/` |
| 84c3459f | bunny | PC-20261002-201415-b9647d7e, PC-20261002-223910-46a966e8, PC-20260925-175022-6be4edc8, PC-20260925-172252-35f5e54b, PC-20261002-201615-b818e57e (+10 dups) | Per-worker `Scratch:` directory in packets and every `agents/bunny-*.md` |
| 6561db3b | bunny | PC-20261123-232042-b41b788f (+2 dups) | Under Claude Code, checkpoints go to `main`, and peer messages go through the coordinator relay |
| d6b2f414 | bunny | PC-20260927-193419-85127a2a, PC-20260928-190851-57a45a19, PC-20261002-181217-a2a49614, PC-20261126-050724-f44b72a8 (+1 dup), PC-20261124-203034-e0eead4e, PC-20261126-213705-75a1afe0 | `dispatch.md` "Before dispatch" premise checks: blockers, request shape, readable mailbox, opened pointers and a Reuse line, mapper read-back, quoted finding state |
| 53adfa6f | bunny-collaborative | PC-20261002-201707-637390e6, PC-20261002-201930-9f3e351f | Shared-fixture settings stay session-scoped; a persistent change needs a lease or a per-worker fixture |
| 20d75561 | bunny-collaborative | PC-20261125-095436-e7545ca1 | Names-only retained-capability sweep at segment end. A rule only; no Shared data touched |
| 514c25d4 | proxy-curl | PC-20261124-064529-d8c4adca | New `mask_headers.py`. The playbook, the skill and the Bunny Scratch rule route header dumps through it (writer side only) |
| bc720bf2 | proxy-curl | PC-20261125-071921-b3589bb1 (+1 dup) | `references/secret-curl-config.md`: `-K -`, a private non-synced dir, escaping |
| 45da99f5 | hypothesis-ledger | PC-20261125-184757-bf88f0a8, PC-20261125-034223-1284a51d, PC-20260915-224459-8682178c | JSON refusals with a remedy (exit 3 or 1). Store options are accepted after the subcommand |
| e9a01ed6 | program-docs | PC-20261125-215404-e939d9b2, PC-20261126-021552-e5f4f649 | `--tags` alias. The docs skill documents the extension path |
| 2735f393 | ssti | PC-20260911-172700-7fb00790 | High-entropy probe (1337*7331) in the detector and docs, plus a baseline-absence rule |
| c6ff1f22 | skills | PC-20261119-182304-1758beb9 | Ten skills route evidence to owning stores. New hygiene test rejects `/ghost/` |
| 64e934ea | csp-bypass | PC-20261124-012147-d4960d09 | A host census follows redirects to the final 200 |
| 4e829688 | artifact-preflight | PC-20260927-213014-2b78bad0 | Line-vs-occurrence counts, `rg -L`, aliased `Function` |
| 28b08a8f | error-intelligence | PC-20261005-232244-a0420e4c | gRPC-web status comes from the trailer frame |
| f19bfc8e | vulnerability-patch-research | PC-20261003-012642-3ac32a85, PC-20261125-014035-eee7815b | Advisory fallbacks; history search on partial clones |
| 35f2379d | bug-goals | PC-20261124-023109-6708f034, PC-20261202-042609-f6e56792 | Goal wording that admits a bounded stop; brief replies to operator-gated re-fires |
| 26b58ff7 | hunt | PC-20260911-025549-0ee324b7 | Coverage `in_progress` lane claim: check before live work, record after the first deliberate test |
| 7d305ef5 | ssrf | PC-20260925-071058-9e70c074 (blocked) | Doc slice: no owned redirector exists, ngrok is denied, record the blocker |
| f54258d1 | android-adb | PC-20260908-203600-b5f2c138 | Known Trap: ADB authentication lockout |
| 31e502b5 | android-adb | PC-20260824-211007 | New `ui_dump_sanitized.py`, a fixed value-free schema |
| 87865f44 | android-adb | PC-20261126-073147-cecce169 | `references/apk-acquisition.md` and a signer check; mobile packets name their APK route |

Non-claims:

- The scratchpad sharing and SendMessage addressing are Claude Code runtime behavior and are unchanged.
- The `/goal` Stop hook is unchanged.
- `agents/retard_collaboration.py` still writes to `ghost/collaboration` (allowlisted in the hygiene test).
- `map_store.py` was not changed.
- No owned SSRF redirector was provisioned.
- No existing `*.hdr`, signed-URL residue or curl config under `~/Shared` was touched.

## Review follow-up

The independent review returned "merge after fixes". Each fix is a new
commit; nothing was amended or rebased.

| Commit | Review item | Change |
| --- | --- | --- |
| ecd0582a, c950c1ed | 1 (blocking) | SSTI probe accepts locale-grouped products (`9,801,547`, `9.801.547`, NBSP, apostrophe); grouped form in `basic.md`; `prompts/ssti-playbook.md` no longer recommends `7*7`. ecd0582a alone fails one new playbook assertion; c950c1ed fixes it |
| d2552658 | 2, 3, 4 | `mask_headers.py` masks `> ` request lines and headers, curl's `* [HTTP/2] [n] [...]` lines, `:path` and request-line query values, folded continuations, and comma-joined Set-Cookie; `[ \t]*:[ \t]*` separator; supported inputs documented; the dispatch claim corrected; real `curl -v` output checked |
| 95746fa1 | 5, 10 | `--labels` limited to classes ending in Button or containing MenuItem; android-adb traps moved to `references/known-traps.md` with normal wrapping |
| 02b894ac | 6, 7 | `blockers.py --family --lane check`; mapper read-back accepts `sources[].run_id`; full proxy_store path; Scratch in the offhand and router packet lists |
| 71a10895 | 8 | Extend recipe moved to `docs/references/extending-a-topic.md` with every field |
| b7307341 | 9 | Sweep uses `rg --binary` (checked on a SQLite-shaped fixture) |
| 475d66e0, 735a4010 | 10 | artifact-preflight and hunt rewrapped normally; depth moved to references (hunt now 28 lines) |
| 9667390b, b7827350 | 10 (same pattern) | patch-research, bug-goals and hypothesis-ledger appended long lines rewrapped |

Full rerun after the follow-ups (`tests/` plus `agents/test_hypothesis_ledger.py`):
2486 passed, 30 failed, 1 skipped. Nineteen failing IDs are the same ones that
fail at base. The twentieth, `tests/test_nebula_browser_isolation.py::test_expired_generation_cleanup_never_stops_successor`,
passed in the first full run and passed twice when rerun alone (20/20 each time).
No follow-up commit touches its code, so it is a timing flake.

Re-check follow-up (one blocking issue plus four nits):

| Commit | Item | Change |
| --- | --- | --- |
| 8bb10827 | blocking | `mask_headers.py` masks curl `-v` `* ` lines: bracketed pairs (`[HTTP/2] [n] [...]` and `h2h3 [...]`), cookie-engine notes (including curl's quoted value up to "for domain"), and URL values, with a fail-closed mask for an unclassified query. The reviewer's lines are in the fixture, and a real `curl -v -L -c` capture masks to zero secrets. The docstring says indented lines are masked only after a sensitive header (nit 4) |
| 37df0a70 | nits 1-3 | U+2019 separator; `--labels` excludes RadioButton, ToggleButton, CompoundButton, CheckBox and Switch; the `run_id` note is corrected (a later re-mapping overwrites it) |

Full run after the re-check: 2488 passed, 30 failed, 1 skipped. Nineteen
failing IDs match base. The twentieth is a different
`tests/test_nebula_browser_isolation.py` test each run
(`test_interrupted_control_returns_failure` this time), and that file passes
20/20 when rerun alone, so it is a timing flake unrelated to this branch.

Not changed: bunny-collaborative and error-intelligence still carry appended
sentences on long lines. Both files already use one-line paragraphs or bullets
in those places at base.

## Evidence and review

- **Tests and commands:** the focused tests named in each commit body. Each new
  regression test was checked to fail against the pre-fix file and pass after.
  - `ui_dump_sanitized.py` is tested device-free, with faked adb.
  - The curl `-K` escaping was checked against a local echo server.
  - The rg symlink and count behavior was checked on a local fixture.
  - The hunt lane claim was exercised end to end (discover, append_attempt,
    assess, brief) on a temp root.
- **Full run:** `tests/` plus `agents/test_hypothesis_ledger.py`: 2483 passed,
  29 failed (19 test IDs), 1 skipped. Each of the 19 failing IDs fails the same
  way when rerun in a detached worktree of base `1cc505cd`, so none is a
  regression from this branch. They include the size ratchet, `fuzz_runner`
  scope-import (owned by R2b), research-source routes, lead-closure, safety-incident
  CLI, skill-triage routes, methodology promotion, run-timeline and task-proxy capture.
- **Known red at base** (not ours, and not made worse):
  - `tests/test_skill_hygiene.py::test_skill_size_does_not_regress` fails for
    artifact-decomposition-preflight (214/194), bug-goals (364/362),
    chromium-test (827/823), js-hunt, js-pull, map-store and xss. Edits to the
    three over-budget skills here are line-neutral.
  - Four tests in `tests/test_research_source_routes.py` and
    `tests/test_lead_closure_guidance.py::test_closure_owner_route_and_negative_cases[coverage]`
    fail at base, confirmed in a detached worktree of `1cc505cd`.
- **Merge check:** `origin/beta` moved to `8747e39b` (xss-impact-first) while
  this branch was in progress. `git merge-tree` against it is clean, and every
  touched skill stays within its merged-tree budget.
- **Independent review:** none.

## Blockers and deferred work

- **PC-20260925-071058-9e70c074 (SSRF owned redirector):**
  - Missing: an approved owned public endpoint that serves a chosen 302.
  - Trigger: Ryushe provisions or approves one.
  - Next step: name it in `skills/ssrf/references/technique-packs/parser-redirect.md`.

## Interruption / resume handoff

- **Owning feature branch/ref:** `fix/papercuts-R3c`
- **Exact resume point:** none; every package ID has an outcome in the R3c output JSONL.
- **Working-tree state at handoff:** clean.

## Decision gates

- **Integration gate:** coordinator review and merge into `beta`.
- **Activation / cohort gate:**
  - BBH skills and `agents/bunny-*.md` go live through the runtime-beta symlink once merged.
  - The `~/.claude/agents` projection of the bunny role files refreshes on the normal skill sync.
  - No dependency or host change is needed.
- **Promotion gate:** normal BBH promotion.

## Decision record

- 2026-12-10 — created; all 51 package IDs handled (50 fixed, 1 blocked).
- 2026-12-10 — review follow-up commits ecd0582a..b7827350 (merge after fixes).
- 2026-12-10 — re-check follow-up commits 8bb10827, 37df0a70.
