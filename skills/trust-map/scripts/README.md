# Trust Map Scripts

| script | the question it answers | live traffic |
|---|---|---|
| `trust_map.py measure` | per domain and route: enforced CSP and its effective script sources, classified allowlisted hosts, cookie scope and flags, framing, CORS answers to sibling, unrelated, and `null` origins | yes: scope-checked GETs, per-host rate limit, no automatic redirects |
| `trust_map.py from-har` | the same, from an owned browser capture | no |
| `trust_map.py selftest` | does the classifier still give the expected verdicts | no |

```bash
bbh skills/trust-map/scripts/trust_map.py selftest
bbh skills/trust-map/scripts/trust_map.py measure --program <program> \
  --origin https://app.example.com --cors-target https://api.example.com/<authenticated-GET> \
  --cookie-file <owned-cookie-file> --cookie-scope '*.example.com' --out <dir>
bbh skills/trust-map/scripts/trust_map.py from-har --program <program> --har <capture.har> --out <dir>
```

**Outputs:** `trust_map.json` (rows carry `measured_at` and `source`; `coverage.exhaustive`
is always `false`), `trust_map.md` (one table row per origin, a "Script hosts needing
review" section for wildcard/unclassified hosts, a CORS table, and a "not measured"
list), and `gadget_candidates.jsonl` (MapStore proposals with a ready
`map_store.py write` command; the script never writes MapStore).

**CSP verdicts, weakest first:** `none`, `report-only`, `weak: inline allowed`,
`weak: attacker-hostable host allowed`, `weak: scheme or wildcard allowed`,
`host-allowlist`, `nonce/hash`, `strict`. Several enforced policies combine as
browsers do: a source must pass every one. `'strict-dynamic'` disables host
allowlist entries. A meta CSP counts for script rules but not for framing.

**Limits:**
- Host classes (attacker-hostable, GTM, JSONP candidate, gadget-library CDN) are seed lists.
- Wildcard host-sources and unclassified ("other") script hosts are flagged for
  subdomain/endpoint review; the script does not enumerate subdomains or probe endpoints.
- The sibling origin for CORS uses a base-domain guess with no public-suffix list;
  override it with `--sibling-origin`.
- Sensitive actions, postMessage listeners, OAuth `redirect_uri` patterns, other
  domains' CSPs that allowlist a host, and token storage are mapped by hand
  (see `../SKILL.md`).

## `trust_map.py`

- **Purpose:** Measure, per domain and route, what stands between an injection and
  execution and what script there could reach: enforced CSP and its effective script
  sources, classified allowlisted hosts, cookie scope and flags, framing, and CORS
  answers to sibling, unrelated, and `null` origins.
- **Inputs:** `--program`; `--origin` URLs or `--origins-file`; optional `--cors-target`,
  `--cors-self`, `--sibling-origin`, `--cookie-file` with `--cookie-scope`, `--header`,
  `--proxy`, `--ca-bundle`, `--max-pages-per-origin`; or `from-har --har <file>`, where
  `--page URL` keeps one page and exits 1 with the pages it does have when the recording lacks it.
- **Outputs:** `trust_map.json`, `trust_map.md`, `gadget_candidates.jsonl` in `--out`
  (refuses a non-empty directory unless `--force`).
- **Mutates:** Local output directory only. `measure` sends scope-checked GETs through the
  program's rate limiter; it never writes MapStore and never stores response bodies,
  cookie-file contents, or `Set-Cookie` values.
- **Verification:** `selftest` (13 classifier checks) and `tests/test_trust_map.py`
  (29 tests: parsing, HAR import, a local-server `measure` run, out-of-scope origins
  never requested, secrets never written).
- **Owner/scope:** `trust-map` skill. Requires a saved program scope for `measure`;
  host classes and the sibling-origin guess are heuristics to verify.
- **Last verified:** 2026-12-16 (selftest 13/13; 29 tests pass; local fixtures only).
