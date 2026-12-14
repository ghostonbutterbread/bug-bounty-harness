# Content-Type Coercion

Read this when controlled bytes reach a consumer but arrive as a type that doesn't execute: a JSON API response, a stored upload served as `image/png` or `text/plain`, a download instead of a document.

**Contents:**
- Read this before testing a URL-suffix trick
- Lane A — Response-type coercion on an existing endpoint; Lane B — Stored object type coercion
- Lane C — When the browser actually sniffs; Lane D — Polyglots: validator vs. eventual parser
- Lane E — Request-side type confusion
- Proof boundary
- Sources

The question isn't "what payload", it's **which component decides the type,
and can that component be made to decide differently**.

Every technique here has one shape: **two components disagree about what the
bytes are.** Name the component you're trying to move before you pick a trick,
because a trick that moves one moves none of the others:

| Decider | What it reads | Lane |
| --- | --- | --- |
| Route matcher / content negotiator | the URL path, an extension, a param, `Accept` | A |
| Storage metadata and serving layer | the type recorded at upload time, the object key | B |
| Browser MIME sniffer | the supplied `Content-Type`, then bytes | C |
| Upload validator vs. the eventual parser | magic bytes, extension, declared type | D |
| Server-side body parser | the request `Content-Type` | E |

`upload-surface` owns the upload lifecycle, storage, and consumer mapping;
`dom-xss`/`stored-xss` own the source-to-sink trace and browser proof. This file
covers only the type-decision question, then hands back.

## Read this before testing a URL-suffix trick

A widely shared tip says: found XSS on a JSON endpoint? Append `;.html` and open
it in Firefox to make the browser serve it as HTML. **The server half is real
and worth testing. The browser half isn't true, and the Firefox detail is
misattributed.**

The MIME Sniffing standard is explicit: "File extensions are not used to
determine the supplied MIME type of a resource retrieved via HTTP because they
are unreliable and easily spoofed."[1] A URL ending in `.html` changes nothing
in any current browser. What can change is the **server's** response
`Content-Type`, through extension-driven content negotiation (Lane A). When the
trick works, it works on Chrome too.

The Firefox link comes from Reflected File Download, a different attack. There,
the `;` matters because servers that support path parameters ignore the `;`
segment while the browser takes the *download filename* from it. In Hafif's
original tests Firefox and IE used the text after `;` as the filename while
Chrome and Opera ignored it.[2][3] That's filename behavior, not rendering
behavior; don't carry it over.

**In practice:** the signal for Lane A is the response `Content-Type` header,
read in the proxy. Don't judge the probe by whether a browser popped an alert,
and don't record "Firefox-only" unless you have a byte-level reason.

## Lane A — Response-type coercion on an existing endpoint

No upload needed. You're trying to reach a different *view* or
*representation* of the same route, one that serializes your reflected value
into HTML.

### Mechanisms with confirmed implementations

| Mechanism | Shape | Where it is documented |
| --- | --- | --- |
| Matrix / path parameters | `/api/users;x=1` → path `/api/users`. Java frameworks including Spring strip `;`-segments before route matching, so an appended `;.html` can survive into a negotiation or cache layer while the route still resolves. | [4] |
| Path-extension negotiation (Rails) | `.` acts as a format delimiter. `/MyAccount.html` → `/MyAccount` HTML view; an **unrecognized** extension also falls back to the default HTML view. | [4] |
| Path-extension negotiation (Spring) | `favorPathExtension` / suffix pattern matching. Deprecated in 5.2.4 and off by default from 5.3, but the default has been reported as still effectively on in some 5.3 code paths, so check the version in front of you instead of assuming. | [5][6] |
| Truncating delimiters | `%00` in OpenLiteSpeed; `%0a` in Nginx when a rewrite maps a prefix rather than the whole path. | [4] |
| Parameter negotiation | `?format=`, `?_format=`, `?output=`, `?alt=`, `?type=`, `?view=`. Framework-specific; discover it, don't guess it. | — |
| Header negotiation | `Accept: text/html` on an endpoint that honours `Accept`. | — |
| Error/exception views | A thrown error may render an HTML template that reflects the input even when the success path is strict JSON. | — |

`?callback=` (JSONP) is a *different* class: it produces JavaScript, not a
document. It needs a victim page that loads it as a script, or a separate reason
the response gets navigated to. Keep it out of this lane.

### Probe ladder

The first two steps are controls. Skipping them is how a prefix-matching route
gets mistaken for a delimiter.[4]

1. **Baseline.** Request the endpoint normally. Record status, body, and exact
   `Content-Type`. Prefer a non-cacheable response (`POST`, or
   `Cache-Control: no-store`/`private`) so a cache doesn't answer for you.
2. **Random-suffix control.** Request `/api/usersZZZZ`. It must differ from the
   baseline. If it's identical, the route matches a prefix and every later
   result is meaningless; pick another endpoint.
3. **Delimiter probe.** Try `/api/users;ZZZZ`, `/api/users%00ZZZZ`,
   `/api/users%0aZZZZ`, `/api/users.ZZZZ`. A response identical to the baseline
   means that character is a delimiter at the origin. Test encoded and unencoded
   forms; proxies and origins decode inconsistently.[4]
4. **Type probe.** With a confirmed delimiter, ask for a representation:
   `;.html`, `.html`, `;/x.html`, plus the parameter and `Accept` variants.
   **Signal: the response `Content-Type` changed to an HTML or XML type.**
5. **Re-check the escaping.** This is the step most often skipped, and where
   most of these die. A framework that switches to an HTML view usually switches
   to an HTML-escaping template at the same time. Your value being unescaped in
   the JSON representation says nothing about the HTML one. Re-observe the
   reflected bytes in the new representation before claiming anything.
6. **Then** go back to the selected XSS lane for browser proof in the claimed
   consumer and a victim-reachable delivery path.

If the type flip works on a *cacheable* response, you may also have a web cache
deception question; the same delimiter/extension primitive drives both.[4]
That's a separate finding with a separate owner. Note it instead of folding it
into the XSS claim.

## Lane B — Stored object type coercion

`upload-surface` owns the lifecycle. These are the type-decision edges worth
probing once you have an owned upload:

- **Declared part type vs. validator.** The multipart part's `Content-Type` is
  client input. Check whether it's validated, whether it's what gets stored, and
  whether validation and storage read the same field.
- **Presigned `PUT` that doesn't bind `Content-Type`.** If the signature
  doesn't cover the content type, the uploader picks it. Typebot's
  CVE-2026-48768 is exactly this: presigned PUT URLs that "do not bind
  Content-Type", letting an anonymous visitor upload HTML/SVG/JS and host it on
  the storage origin.[7]
- **Stored metadata beats the extension.** Parse Server's CVE-2026-35200 passed
  a user-supplied `Content-Type` straight to the storage adapter, so a file with
  a `.txt` extension came back from S3/GCS as `text/html`.[8] A harmless
  extension isn't evidence the served type is harmless; read the response
  headers on the retrieval URL.
- **Substring/prefix/suffix policy checks.** POST-policy and allowlist checks
  that match loosely can be satisfied and subverted at once, e.g.
  `image/jpegz;text/html` or `image/png,text/html`; Detectify reported browsers
  resolving the latter to `text/html`.[9] Verify the browser behavior you claim.
- **Retrieval-time overrides.** `response-content-type` and
  `response-content-disposition` change the served type, but they're part of the
  signed query string, so they're only attacker-reachable when the backend signs
  them from user input or the bucket is readable without a signature.[10] Work
  out which of those is true before calling it a finding.
- **Where it lands.** A separate sandbox origin, or
  `Content-Disposition: attachment`, can leave the type flip real and the impact
  near zero. Resolve the exact final origin against the application origin
  before scoring it.

## Lane C — When the browser actually sniffs

Sniffing is narrow, and knowing the boundary saves a lot of wasted probing.
From the MIME sniffing algorithm, in order:[1]

- Supplied type is an **HTML or XML** MIME type → used as-is.
- Supplied type is **undefined**, or its essence is `unknown/unknown`,
  `application/unknown`, or `*/*` → the unknown-type rules run, and
  **scriptable sniffing is allowed only when `nosniff` is unset**. This is the
  one path that reaches `text/html`.
- **`nosniff` set** → supplied type used as-is, full stop.
- Supplied type is exactly `text/plain` (or with `charset=ISO-8859-1`/
  `iso-8859-1`/`UTF-8`) → the "Apache bug" text-or-binary rules run, which
  can't yield `text/html`.
- Otherwise image/audio/video/font pattern matching, then the supplied type.

So **a missing `Content-Type` header is the interesting case.** `text/plain`,
`application/json`, and `application/octet-stream` don't sniff to HTML on their
own. Firefox has diverged here before (a Mozilla bug reports it sniffing a
typeless response as HTML even with `nosniff` set[11]), so if you claim a
browser-specific result, pin the browser and version and show it.

## Lane D — Polyglots: validator vs. eventual parser

The file passes the check and still reaches a parser that reads it differently:
magic-byte prefixes with a payload appended (`GIF89a` and friends), payloads in
PNG `tEXt` or JPEG comment segments, ZIP-container formats
(`.docx`/`.xlsx`/`.odt`) whose inner XML reaches an entity-capable parser.

The lasting question isn't the polyglot, it's **which component picks the
handler**: does the converter choose from the validated bytes, the client
filename, or a temporary-file suffix? A disagreement there is the bug; the
polyglot is just how you show it.

One correctness note behind a lot of false positives: **SVG script runs when
the file is navigated to directly or embedded as a document (`<iframe>`,
`<object>`, `<embed>`), not when it's rendered through `<img>`.** An accepted
SVG and a thumbnail on a page are not execution. OWASP's WSTG has a pending
change making exactly this prerequisite explicit.[12]

Route parser and conversion consequences (XXE, SSRF, file read, RCE) through
`upload-surface`; they aren't XSS even when the same file carries both.

## Lane E — Request-side type confusion

The mirror image: make the **server** parse your body as a type it didn't
expect. Sending `application/xml` to an endpoint that normally takes JSON can
reach an entity-capable parser; sending `text/plain` or `multipart/form-data`
to a JSON endpoint can dodge a preflight and make a state-changing request
forgeable. These aren't XSS: route them to the owning skills and keep them out
of the XSS claim.

## Proof boundary

A changed `Content-Type` is a step, not a finding. Before recording one, have:
the exact request that produced the flip; the response headers showing the new
type; the reflected bytes **in the new representation**, unescaped; the final
origin and how it relates to the application origin; a path by which a victim
reaches that URL; and browser execution in the claimed consumer. Without the
last two it's a lead with a named missing link, not a confirmed XSS.

A negative here closes the representation you tested, not the endpoint. Record
which delimiters, extensions, parameters, and headers you tried, so the next
run extends the list instead of repeating it.

## Sources

[1] https://mimesniff.spec.whatwg.org/ — supplied-type detection (file
extensions are not used over HTTP) and the MIME type sniffing algorithm.
[2] https://hacktricks.wiki/en/pentesting-web/reflected-file-download.html —
RFD, and Hafif's per-browser `;` filename behavior.
[3] https://spring.io/security/cve-2015-5211/ — RFD in Spring via path
extension; the fix checks the extension and adds `Content-Disposition`.
[4] https://portswigger.net/research/gotta-cache-em-all — Martin Doyhenard's
origin/cache delimiter table (Spring `;`, Rails `.`, OpenLiteSpeed `%00`, Nginx
`%0a`), the delimiter-detection method, and encoding inconsistencies.
[5] https://github.com/spring-projects/spring-framework/issues/24642 —
deprecation of `favorPathExtension` and path-extension negotiation.
[6] https://github.com/spring-projects/spring-framework/issues/26119 — report
that the documented 5.3 default and the code disagreed.
[7] https://www.tenable.com/cve/CVE-2026-48768 — Typebot presigned PUT URLs that
do not bind `Content-Type`.
[8] https://www.wiz.io/vulnerability-database/cve/cve-2026-35200 — Parse Server
passing user `Content-Type` to the storage adapter; `.txt` served as `text/html`.
[9] https://labs.detectify.com/2018/08/02/bypassing-exploiting-bucket-upload-policies-signed-urls/
— bucket upload policy condition bypasses via crafted `Content-Type` values.
[10] https://www.redteam-pentesting.de/advisories/rt-sa-2023-004 — Pydio Cells;
`response-content-type` override, reachable because the backend signed it.
[11] https://bugzilla.mozilla.org/show_bug.cgi?id=808593 — Firefox sniffing a
typeless response as HTML with `nosniff` set.
[12] https://github.com/OWASP/wstg/pull/1597 — pending WSTG change making SVG
and GIF execution-context prerequisites explicit.
[13] `x.com/Zerodaylabowner/status/2129902696836595783` (2026-12-07) — the
public post that framed `;.html` as Firefox rendering behavior; the server half
is kept above, the browser half corrected against [1] and [2].
