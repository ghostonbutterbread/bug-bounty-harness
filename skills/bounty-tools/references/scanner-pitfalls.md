# Scanner pitfalls: silent empties, hangs, and DNS under VPN

Owner: `/bounty-tools`. Read this before a sweep with `httpx`, `subfinder`,
`dnsx`, `ffuf`, or `wpscan`, and whenever a run exits 0 with nothing in it.

An empty result is a claim that needs a control. Resolver refusals, provider
errors, bad filter flags, and missing API tokens all exit 0 with no rows, which
reads exactly like "nothing is there".

## tool-run guards

- **Suspect-empty.** An exit-0 run with a blank stdout and no non-empty
  generated file (an ffuf JSON whose `results` list is empty counts as empty)
  gets `output_check.verdict = "suspect-empty"` in `manifest.json` and a
  `tool-run: ... suspect-empty` line on stderr. Do not record a negative from
  it. Rerun with a known-live control (a host or path you have already seen
  answer) and keep the negative only if the control comes back.
- **First-output watchdog.** `tool-run <program> --first-output-timeout 120 --
  <command>` stops the whole process group when no stdout row or non-empty
  output file appears within 120 s. The manifest gets
  `status = "stalled-no-output"` plus a `watchdog` block, and the wrapper exits
  124. Banners and progress on stderr do not count as output. Use it for
  streaming tools (`httpx`, `subfinder`, `dnsx`, `nuclei`). Skip it, or pick a
  long timeout, for tools that write results only at exit (for example
  `ffuf -o` with few matches).

- **Interrupts.** tool-run always starts the scanner in its own session.
  Interrupting tool-run (Ctrl-C, SIGTERM, SIGHUP), with or without the watchdog,
  stops that whole session before tool-run exits. That includes a scanner a
  wrapper such as `sh -c` started.

## httpx

- Concurrency is `-t` / `-threads`. `-c` is not its concurrency flag.
- Always set `-timeout` (seconds) and `-retries`. Under VPN or exit egress,
  pass the system resolver with `-r 127.0.0.53` (see DNS below). A run that
  cannot resolve can sit silent instead of erroring.
- `-tls-grab` can stall a sweep. Run TLS grabbing as a separate, small,
  watchdog-bounded pass.
- Add `-stats` to see progress on stderr, and run under
  `--first-output-timeout`.

## subfinder

- Zero lines from `subfinder -all` on a populated apex is suspect, not a
  result. Rerun with `-v` and keep the provider errors (stderr is captured in
  the run directory). Cross-check with a certificate-transparency source
  (crt.sh, certspotter) before you conclude the apex has no subdomains.
- Provider keys live in `~/.config/subfinder/provider-config.yaml`. A missing
  or expired key fails quietly per source.

## ffuf

- Put one known-200 control word in every wordlist run (a path you have seen
  answer). A result set that is empty, or that lacks the control, means a
  broken run, not dead hosts.
- Never pass `-fc 000` or `-fc 0`. Filter only on real status codes, sizes, or
  words.

## wpscan

- Without an API token (`--api-token`, or `api_token` in
  `~/.wpscan/scan.yml`), wpscan only detects the version, plugins, and themes.
  It reports **no** vulnerability data, so a clean report is not "not
  vulnerable". Without a token, enumerate `readme.html`, `/feed/`, and the
  `generator` meta tag by hand and check versions against the advisories. Token
  provisioning is an operator step: record a blocker rather than guessing.

## DNS under VPN (Mullvad)

- With Mullvad connected, direct port-53 queries to public or authoritative
  servers (`dig @1.1.1.1`, default resolver lists in `dnsx`, `massdns`,
  `puredns`) are refused or dropped. Only the local stub (`127.0.0.53`) and
  the VPN gateway resolver answer.
- Point resolvers at the stub: `dnsx -r 127.0.0.53`, `httpx -r 127.0.0.53`,
  and a one-line resolvers file containing `127.0.0.53` for
  `massdns`/`puredns -r`.
- For authoritative-style lookups under VPN, use DNS-over-HTTPS (for example
  `curl -s -H 'accept: application/dns-json'
  'https://cloudflare-dns.com/dns-query?name=<host>&type=A'`).
- Attempt a zone transfer only off-VPN, and only where program scope allows
  that traffic to the target's nameservers.
- Check the egress state first with `/mullvad`.

## Host pre-resolution before a sweep

- Cap concurrency against the local stub at about 30 (`dnsx -t 30
  -retry 3 -r 127.0.0.53`). A 120-way burst saturates the stub and turns live
  hosts into timeouts and SERVFAILs.
- Treat only NXDOMAIN as "does not resolve". Record a timeout or SERVFAIL as
  `unresolved-unknown`, and re-resolve those slowly (single queries such as
  `dig @127.0.0.53 <host> A +time=5 +tries=2`) before you exclude any host.
- Never drop a host that already loaded in a browser or appears in proxy
  history because pre-resolution missed it.

## Recon-Ry and path-scoped exclusions

- `/pullscope` keeps a path-scoped exclusion as a URL rule (for example
  `http://www.magisto.com/blog`), so ScopeValidator denies only that path.
  Recon-Ry's host filters cannot enforce a path, so `agents/recon_ry.py`
  refuses the **whole** run for any program whose saved scope has one. On
  2026-12-10 that is vimeo, epicgames and zooplus once their scope is re-pulled.
  A host glob such as `*dev*.krisp.ai` (early_warning, krisp) does the same.
  The refusal is intended, fail-closed behavior. Cover those programs with
  request-contained tools (`tool-run` with per-request scope checks, the
  browser lane) instead of forcing Recon-Ry.
