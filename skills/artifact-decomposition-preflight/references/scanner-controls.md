# Controls, Scanner Validation, and Unminifying

Load this before trusting a tool you did not write, before recording its zero,
or before unminifying anything.

## Build the control first

A control is a known positive placed where the real corpus lives, so that one
run proves the tool read the corpus at all.

1. Construct a known positive the tool must flag — a vulnerable library body, a
   planted sink call, a fake secret in the tool's own format.
2. Put it in the same directory as the corpus, with the same naming convention
   and extension. The extension is usually the thing under test.
3. Run the tool once over corpus plus control together, in the same command.
4. Read the output for the control, not only for findings.

## Reading the result

- **Control absent:** the tool did not read the corpus. Its zero is void. Fix
  the input shape — extension, recursion, encoding, decompression, a symlinked
  view — and rerun. Do not record anything about the target yet.
- **Control fired, corpus still zero:** now ask whether the tool can detect this
  class at all. A zero from a tool whose detection method cannot see the shipped
  shape is a statement about the tool.
- **Either way:** the recorded negative names the control that fired and the
  command that fired it.

### Worked example: retire.js on bundled chunks

Its database is roughly 80 libraries, and its static detection keys on filename
regexes and banner comments — both destroyed by bundling. On hash-named webpack
chunks it is near-useless even after the `.mjs` extension problem is fixed. Its
real niche is named vendor files and the browser extension, where runtime `func`
extractors evaluate against live globals. Fixing the extension makes the run
*valid*; it does not make the tool *capable*. Treat an SCA zero over bundled
chunks as unmeasured unless a planted vulnerable body in the same naming
convention fired.

## Unminifying

Unminify in Tier 2 only, on files a cheap literal scan already named.

| Tool | Notes |
| --- | --- |
| `webcrack` | Upstream `j4k0xb/webcrack`. Turned 422 lines into 15,935 readable ones at about 1.7x size on one bundle. |
| `wakaru` | Also unpacks esbuild, Bun, and Browserify output. |

Cost is superlinear in file size: 73 KB took about 1.2 s, 1.15 MB about 18.7 s.
Unminifying a whole corpus by default wastes the budget that reading the
narrowed set needs; for a large batch, load `resource-safety-policy` first.

**Provenance check.** These run over untrusted downloaded code. `webcrack` has
several npm name-squats — `@bratel/webcrack`, `@sleeyax/webcrack`,
`webcrack-extensions` among them. Verify `npm view <pkg> repository.url`
resolves to the real upstream before installing. Keep downloaded artifacts in
their own directory, pass paths as arguments, and do not run an interpreter or
build tool from inside an extracted tree.

## Deliberately not recommended

Dedicated "DOM XSS static analysis" scripts that flag source and sink
*co-occurrence* in a file. They do not trace flow, so they are weaker than a
controlled literal scan plus reading the narrowed set, and their output invites
a count that means nothing. For real taint analysis use CodeQL, which needs
source — point it at the program's in-scope open-source repositories, not at
shipped bundles.
