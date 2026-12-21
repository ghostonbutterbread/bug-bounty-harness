# Integration dossier: feat/runtime-repair-and-chunks

- Status: implementation complete; focused checks green; ready to merge into beta
- Base: 72796629ca7362ae6e37a510ad8852f7793792b8 (beta)
- Target: beta
- Intent: make bbh self-heal missing/broken virtual environments, document exact raw-control capture, and ingest JS chunk -> route/page mappings into Surface Index.
- Implemented contract:
  - `scripts/bbh.py` auto-runs `setup.sh --install-python-deps` when the checkout interpreter is missing or dependencies drift (local non-linked venv), probes core runtime modules and `tree_sitter`/`tree_sitter_javascript` for `agents/js_analyzer.py`, preserves stdout, and honors `BBH_AUTO_REPAIR=0` / `BBH_SKIP_DEP_CHECK=1`.
  - `agents/js_chunk_locations.py` + `scripts/js_chunk_locations.py` normalize route-chunk/chunk-origin TSVs and JS provenance SQLite into `<lane>/recon/js/chunk_locations.jsonl`.
  - Surface Index schema `surface_index/3` ingests `js.chunk_locations` as `js_chunk` locations with `route --loads_js_chunk--> js_chunk` edges; `packet --seed` resolves chunk URLs to routes and back.
  - `surface-index`, `map-store`, `csp-bypass`, `trust-map` skills document `raw_control` capture and `header_observations.jsonl`.
- Verification: `tests/test_bbh_launcher.py` 31 passed; `tests/test_js_chunk_locations.py tests/test_surface_index.py tests/test_bbh_launcher.py` 70 passed; related suite 160 passed / 11 subtests; `py_compile` and `git diff --check` clean. Skill size ratchet has only pre-existing failures on `artifact-decomposition-preflight`, `js-hunt`, `js-pull`.
- Activation boundary: merge into beta, rebuild Canva Surface Index snapshot, run `aiskillsync sync` and read back remote.
- Next/successor: remove this dossier on merge; no deferred tests.
