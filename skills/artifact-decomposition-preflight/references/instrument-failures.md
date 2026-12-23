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

## Wrapper families

Peel until the bytes are the thing you meant to search. Each family below has
answered 0 for every needle, control included, and more than one layer is
normal — a `.apk` holds a deflated `classes.dex`; a source map holds
base64-encoded original sources; a PDF holds Flate-compressed object streams.

| Family | What it looks like | What to run |
| --- | --- | --- |
| Compression | gzip, zlib-deflate, raw-deflate, br, zstd, xz; at rest or in transit | Decompress by declared encoding **and** by magic-byte sniff; see the table below |
| Transport encoding | base64, base64url, line-wrapped base64, hex, percent-encoding, quoted-printable, JSON string escapes, data URLs | Decode before searching; a base64 body matches no needle and no control |
| Container nesting | apk → dex → smali, jar/war/aar, Electron `asar`, zip in zip, firmware → squashfs/ubifs/cramfs, PDF object streams, `.pyc`/pickle, wasm → wat, source map → original modules, SQLite pages/WAL/freelist, tar of tars, JS in code fences inside `.md` review packets | Extract into its own empty directory, then re-ask every question of the extracted tree |
| Encryption or password | encrypted zip/7z, JWE, an opaque blob with high entropy and no structure | **No key means *not yet measured*, never clean.** Name the missing key as the blocker and the wake condition |
| Encoding width | UTF-16LE strings in Windows/.NET binaries, UTF-16 exports, embedded wide resources | `strings -el` (and `-eb`), or decode to UTF-8 first; a byte-wise grep over UTF-16 reads zero silently |

Two habits cover the whole set: refuse to return opaque bytes from a fetch or
read helper, and plant the control **inside** the wrapper so the peel itself is
under test. A plaintext control beside a wrapped corpus proves only that you
can read plaintext.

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
- The `.md` packets `/js-pull` writes hold JS bodies in ```` ```javascript ````
  fences, so no `--ext .js` census reads them. 22 of 40 local programs had JS
  hidden this way, one of them all of it; on one estate 81,650 bodies were
  `.js`, 18,230 were in packets, and only 1 was in both. Run
  `~/Shared/tools/unify_corpus.py` and point the census at the unified bodies.
- Next.js `[param]` route paths need `%5B`/`%5D` when fetched, or the request
  404s and the file silently never enters the corpus.
- `grep` on dex or any binary needs `-a`, or matches are suppressed with no
  warning. Count what the command printed, not what you expected it to print.
- `find` across a symlinked view needs `-L`. A glob that does not recurse
  measures one directory level.
- `rg` skips symlinked files and directories unless given `-L` (`--follow`), so
  a symlinked corpus silently reads zero. Plant the control inside the
  symlinked tree to see it.
- `rg -c` and `grep -c` count matching **lines**, not occurrences. A minified
  bundle is one line, so every file reads 1 however many hits it holds, and a
  census of counts flattens to a list of files. Count occurrences with
  `rg -o PATTERN | wc -l`, or `rg --count-matches`.
- Third-party tools carry the same filter and will not tell you: retire.js
  6.1.2 reports the identical jQuery 1.6.1 body with 7 vulnerabilities as `.js`
  and zero as `.mjs`. Build a `.js` view with symlinks and plant a control;
  `scanner-controls.md` owns that procedure.

## Minification and obfuscation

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

**Obfuscation is not minification and unminifying does not undo it.** A string
array with hex or unicode escapes — `_0x3a2b[14]`,
`"\x69\x6e\x6e\x65\x72\x48\x54\x4d\x4c"` — plus control-flow
flattening and property access by computed index leaves no literal for any
needle to match, while the behavior runs unchanged. Symptoms worth checking
before believing a zero: one huge array of short strings near the top of the
file, an index-shuffling function called once, member access written as
`a[b[0x1f]]`, and no recognizable API names at all in a file that plainly does
something. Resolve the string table (webcrack and wakaru both do some of this)
or evaluate it in a sandbox, then search the result. Until then the zero is
unmeasured, not negative.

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
| Aliased constructor | lodash `template` compiled through `Be(...)` where `Be=ht.Function`; invisible to both `new Function(` and `Function(` | For an evaluator census also search `.Function` property reads (`[.\]]Function\b` not followed by `(`) and constructor chains (`.constructor(`, `constructor.constructor`), or use AST tooling that resolves the alias. |
| Quote style | `querySelector(` with a backtick in 158 files; with a double quote in 92 | Backticks are the majority form in esbuild/Vite output. Search all three quote styles, or match the paren only. |
| Substring, too broad | bare `eval` 602 hits; `eval(` 2 hits | Anchor on the call, or classify the preceding token. |
| Substring, false positive | `wasm-unsafe-eval` contains `unsafe-eval`; `toSVG` matched `toSVGPath` and `toSVGProperties` in an unrelated library | A match is a candidate until the surrounding token is read. That `toSVG` hit produced a fabricated caller. |
| Family named for a pattern it misses | A `script_revival` family of six rules gave 47,413 sites and matched none of the one real revival, found by hand (`appendChild(`, `cloneNode(`, `MutationObserver` and `.nonce` all 0 in that body) | The hits weren't the pattern, and a zero wouldn't have been a negative. Run the family on a known example; `sink_targets.py shape` reports `rules_that_never_fired`. |
| Decoy by name | A component name appeared as a CSS class three times before its real definition | Resolve by context, not by string match. |

## Ranking

Hit count is anti-correlated with exploitability. A frequency ranking put
library internals — prop allowlists, hydration comparators — at the top of a
sink census while the one real sink sat fifth with 2 hits. Rank candidates by
who can write to the input and by what consumer renders it.
