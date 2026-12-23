# Analyze Endpoint Scripts

## `analyze_endpoint.py`

- **Purpose:** Parse a raw HTTP request into a sanitized, provenance-preserving
  endpoint-analysis artifact directory.
- **Inputs:** Program slug, raw request file, and optional source-lane metadata.
- **Outputs:** Sanitized endpoint records, request-shape evidence, and review
  artifacts under the selected output root.
- **Mutates:** Files only in the declared artifact location; it sends no target
  traffic. A second run on the same endpoint merges; it never rewrites `notes.md`,
  `replay.md` or values an analyst filled in.
- **Values:** Written as length and hash. Only true/false, numbers up to three
  digits and short lowercase words stay readable. A body it cannot parse is named
  on stderr and left out.
- **Example:** `bbh skills/analyze-endpoint/scripts/analyze_endpoint.py <program> request.raw`
- **Verification:** `scripts/bbh skills/analyze-endpoint/scripts/analyze_endpoint.py --help`
- **Owner/scope:** Analyze Endpoint skill.
- **Last verified:** 2026-12-22 (`tests/test_analyze_endpoint.py`).
- **Coverage:** Request parsing is deterministic; inferred route shapes are
  non-exhaustive seeds for agent review.
