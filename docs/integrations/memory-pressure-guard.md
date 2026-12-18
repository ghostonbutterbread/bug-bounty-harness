# Host memory pressure guard integration dossier

- **Status:** feature
- **Owner:** BBH maintainers
- **Branch:** `feat/memory-pressure-guard`
- **Base commit:** `0d9e2f456d910daf282f6e977054c04d52d8e9ee`
- **Intended integration target:** `beta`
- **Last updated:** 2026-12-17
- **Inspiration / canonical references:** 2026-12-17 host swap-thrash crash (20 restored `omp` sessions plus browsers exhausted RAM/swap); `browser_provisioner.py` node admission thresholds (`2048 MiB` available RAM, `512 MiB` free swap, healthy PSI bounds `some avg10 <= 10`, `full avg10 <= 1`).

## Intent

Give BBH agents a read-only host headroom signal and bounded backoff primitive
for browser launches, child agents, and heavy local work. Agents must be able to
notice memory pressure before launching more work, release or reap owned
resources using existing owners, and wait for recovery instead of pushing the
node into thrash.

## Implemented contract

- `scripts/memory_guard.py check` reads `/proc/meminfo` (`MemAvailable`,
  `SwapFree`, `SwapTotal`) and `/proc/pressure/memory` (`some`/`full` avg10) and
  emits one deterministic JSON object.
- `status` is `hard` below 2048 MiB available RAM or at PSI `some > 50` /
  `full > 10`; `soft` below 4096 MiB, at PSI `some > 10` / `full > 1`, or when
  meaningful total swap has less than 512 MiB free and RAM/healthy PSI cannot
  cover the shortfall; otherwise `ok`. Hosts with negligible/zero total swap
  skip the swap gate. Unreadable memory info fails closed as `hard`.
- `wait` polls until `ok` or timeout with the status retry delay (30 s soft,
  60 s hard) bounded by the remaining timeout.
- The guard is read-only and sleeps only. Browser admission remains owned by
  `browser_provisioner.py`; cleanup remains owned by its `reap-idle` /
  `cleanup --apply` paths.
- `agents/index.md` tells agents to run `check` before launching browsers,
  parallel child agents, or other heavy local jobs; on pressure, stop starting
  new parallel work, finish/release owned resources, run `reap-idle` when stale
  browser resources exist, and `wait` before retrying. It never authorizes
  relaxing browser admission.
- `scripts/README.md` indexes the new helper.

## Evidence and review

- Focused tests: `.venv/bin/python -m pytest tests/test_memory_guard.py tests/test_script_policy.py -q`
- Independent review (`MemoryGuardReview`): found P2 false `soft` from depleted/no
  swap despite ample RAM and P3 PSI equality boundary mismatch. Fixed with a
  SwapTotal-aware gate, provisioner-style covered-by-RAM/healthy-PSI handling,
  strict `>` PSI thresholds, and boundary/no-swap/cold-swap tests; re-check
  approved integration to beta with no remaining correctness, safety,
  index-contract, or test-coverage blocker. Final decision: integrate into
  `beta`.
- No target traffic; tests use pure input fixtures, an injected clock, and
  read-only local CLI calls (`check`, `wait --timeout-seconds 0`, invalid-option
  exit checks).

## Blockers and deferred work

- Browser admission remains in `browser_provisioner.py`; no shared threshold
  refactor was made to avoid changing proven admission semantics.
- AI Policies `resource-safety-policy` is not edited here; this change is scoped
  to the BBH entry card and helper.
- Live multi-agent throttling depends on agents consulting the helper; there is
  no daemon enforcement in this change.

## Interruption / resume handoff

- **Exact resume point:** finish focused tests and review, then merge into a
  clean local `beta` worktree, rerun focused checks, delete this dossier in an
  immediate cleanup commit on beta, and push `origin beta`.
