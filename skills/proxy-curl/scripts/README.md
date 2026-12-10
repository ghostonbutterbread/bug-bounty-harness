# Proxy Curl Scripts

## `raw_to_curl.py`

- **Purpose:** Convert one raw HTTP proxy request into an ordered, shell-quoted
  curl command while preserving request shape.
- **Inputs:** Raw request file or stdin plus transport and body-file options.
- **Outputs:** A curl command on stdout and, only when requested, a body file.
- **Mutates:** No external system; `--body-file` writes the declared local file.
  The generated command is not executed automatically.
- **Example:** `bbh skills/proxy-curl/scripts/raw_to_curl.py request.raw`
- **Verification:** `scripts/bbh skills/proxy-curl/scripts/raw_to_curl.py --help`
- **Owner/scope:** Proxy Curl skill.
- **Last verified:** 2026-09-10.
- **Coverage:** Conversion covers the parsed request shape; it does not prove
  replay safety, authentication portability, or endpoint behavior.

## `mask_headers.py`

- **Purpose:** Mask secret values in a curl `-D`/`-i` header dump or `-v`
  output before it is saved as evidence: Set-Cookie (comma-joined split) and
  Cookie values, Authorization credentials, query and fragment values in
  request lines, `:path`, Location and Refresh, secret-named headers, and folded
  continuations of those become `REDACTED`. On curl `-v` `* ` lines it also masks
  bracketed header pairs (`[HTTP/2] [n] [...]`, `h2h3 [...]`), cookie-engine
  notes and URL values, and masks a whole query it cannot classify. Names,
  cookie attributes and status lines stay.
- **Inputs:** A header dump file, or stdin when omitted or `-`.
- **Outputs:** The masked dump on stdout, or the file named by `-o`.
- **Mutates:** No external system; `-o` writes the declared local file.
- **Example:** `curl -sS -D - -o "$SCRATCH/body" ... | bbh skills/proxy-curl/scripts/mask_headers.py > "$EVIDENCE/tag.hdr"`
- **Verification:** `scripts/bbh skills/proxy-curl/scripts/mask_headers.py --help`;
  `uv run --python .venv/bin/python --with pytest python -m pytest tests/test_proxy_curl_mask_headers.py -q`
- **Owner/scope:** Proxy Curl skill.
- **Last verified:** 2026-12-10.
- **Coverage:** Masks the families listed above in curl `-D`, `-i` and `-v`
  output only; `--trace-ascii`, HAR and proxy exports are not parsed. A secret
  in an unrecognized header name or in a response body is not detected.
