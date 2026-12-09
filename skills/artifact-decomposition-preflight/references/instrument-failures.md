# Observed Instrument Failures

Load this when a preflight question needs its detail, when a zero has to be
explained, or when building a needle list. Every entry below produced a
confident zero on a live engagement that read exactly like a clean negative.
The measurements are kept as evidence that the failure is real and cheap to
reproduce; they are not facts about any current target.

One engagement hit this class at least ten times with ten different causes —
gzip, then brotli, then `.mjs`, then dex without `-a`, then symlinks without
`-L`, then backticks, then `new Function`, then an ASCII-ratio test, then a
third-party scanner's extension filter. Several were caught only by accident,
months later. One of them — a single missing needle spelling — was hiding a
dynamic code-compilation sink in a surface four prior records had marked closed.

## Compression

| Failure | Detail |
| --- | --- |
| Header ignored at the edge | A CDN served `content-encoding: br` on 1187/1187 responses while ignoring `accept-encoding: identity`. You cannot opt out of decompressing. |
| Header lies | Decompress by declared encoding **and** by magic-byte sniff; a wrong or missing header has been observed. |
| Brotli has no magic bytes | With no header, a sniffing decoder reports "plain" and returns compressed bytes. Treat unrecognizable text as possibly-br and try the decoder. |
| Compressed at rest | 111 files sat compressed on disk across 11 run directories and answered 0 for every needle, control included. Re-check artifacts a previous run saved. |
| Decoder availability | Cover gzip, zlib-deflate, raw-deflate, br, zstd, xz. Confirm the decoder actually imports on this host before concluding a body is plain; `brotli` and `zstandard` are commonly present while `brotlicffi` is not. |

Refuse to return opaque bytes from a fetch or read helper. A body that is not
recognizable text is an unresolved decode, not an input to a search.

## Extension and tool assumptions

- `.mjs` chunks defeat a `*.js` glob or a `\.js$` filter. So do `.cjs` and
  extensionless URLs.
- Next.js `[param]` route paths need `%5B`/`%5D` when fetched, or the request
  404s and the file silently never enters the corpus.
- `grep` on dex or any binary needs `-a`, or matches are suppressed with no
  warning. Count what the command printed, not what you expected it to print.
- `find` across a symlinked view needs `-L`. A glob that does not recurse
  measures one directory level.
- Third-party tools carry the same filter and will not tell you: retire.js
  6.1.2 reports the identical jQuery 1.6.1 body with 7 vulnerabilities as `.js`
  and zero as `.mjs`. Build a `.js` view with symlinks and plant a control;
  `scanner-controls.md` owns that procedure.

## Minification hides writers, not sinks

Measured on the same 1187 chunks, before and after unminifying:

| Needle | Minified | Unminified |
| --- | --- | --- |
| `.src =` | 0 | 366 |
| `.href =` | 0 | 312 |
| `location =` | 0 | 48 |
| `.innerHTML =` | 0 | 24 |
| `.srcdoc =` | 0 | 6 |
| `= Function(` | 0 | 6 |

Seven needles were unminified-only and none minified-only, while 40 of 46
shared needles matched identically. The pattern is not noise: minifiers rewrite
assignment and member-expression forms, so a minified corpus answers questions
about **sinks** and stays silent about **writers**. Bare `innerHTML` matches a
read, a prop name, or an allowlist entry; `.innerHTML =` matches a write. When
the open question is who writes to a known sink, an unminified corpus is the
instrument — a zero from the minified one measures the minifier.

Minified text also defeats AST tooling, makes line numbers meaningless as
evidence, and hides control flow, so reading it raw yields low-confidence
conclusions at high token cost. `scanner-controls.md` covers the tools, their
costs, and their provenance checks.

## Denominator and enumeration union

For a bundled SPA, at least three sources are disjoint:

| Source | What it holds | Measured on one build |
| --- | --- | --- |
| Module-loader manifest | Lazy/dynamic chunks only | 800 |
| HTML `<script>` / `<link>` | Entry chunks, which never appear in the loader map | 471 |
| Embedded route-to-dependency map | Route-scoped dependency lists | — |
| Overlap of the first two | | only 84 |
| **Union** | | **1187** |

Two further gaps: assets referenced by hardcoded URL literal — `new Worker(`,
`workerSrc`, `importScripts`, plain path strings — appear in no manifest, so a
manifest-bounded census is silently main-thread-only; and one product may ship
several independent builds whose manifests are not subsets of one another.

Enumerate from every source, union them, and state the union with the result. A
census bounded by one source bounds every conclusion drawn from it afterwards.

## Encoding mistaken for binary

Searchability is UTF-8 validity, not ASCII printability. An ASCII-ratio
heuristic rejected 14 real i18n locale bundles (Bulgarian, Telugu, Korean,
Bengali; ratio 0.48–0.81) as "not text" — exactly the files where a *translated*
string reaching a sink would live. Decode as UTF-8 and search the text; reserve
a binary path for bodies that genuinely fail to decode.

## Needle spelling

A needle list is an instrument. Diff it against an independent grep for the
whole behavior family, not only the spellings you thought of first.

| Trap | Measured | What to do |
| --- | --- | --- |
| `new X` versus `X(` | `new Function` 0 hits; `Function(` 103 hits across 41 files, same corpus | Search the call form as well as the construction form. Minifiers drop `new`. |
| Quote style | `querySelector(` with a backtick in 158 files; with a double quote in 92 | Backticks are the majority form in esbuild/Vite output. Search all three quote styles, or match the paren only. |
| Substring, too broad | bare `eval` 602 hits; `eval(` 2 hits | Anchor on the call, or classify the preceding token. |
| Substring, false positive | `wasm-unsafe-eval` contains `unsafe-eval`; `toSVG` matched `toSVGPath` and `toSVGProperties` in an unrelated library | A match is a candidate until the surrounding token is read. That `toSVG` hit produced a fabricated caller. |
| Decoy by name | A component name appeared as a CSS class three times before its real definition | Resolve by context, not by string match. |

## Ranking

Hit count is anti-correlated with exploitability. A frequency ranking put
library internals — prop allowlists, hydration comparators — at the top of a
sink census while the one real sink sat fifth with 2 hits. Rank candidates by
who can write to the input and by what consumer renders it.
