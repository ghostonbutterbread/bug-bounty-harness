# Deterministic surface pass — run this alongside the census, not instead of it

Read this when a JS corpus is your XSS discovery lens and you're about to run, or just ran, `agents/xss_sink_sites.py` / `agents/xss_source_sites.py` through `bbh agents/js_analyzer.py inventory`.

**Contents:**
- Why the census alone is not the surface
- The pass (ten steps)
- Definition of done

The census tells you *which call sites exist*. It doesn't map the surface, and
running it harder never will. Every step below is deterministic and repeatable:
the script makes recall of known patterns consistent, and this pass makes the
rest consistent too. The leads these steps produce are the ones the census
can't reach.

Numbers below come from one measured run (a retail web program, 1,621 unique JS
bodies) and are there to show a step pays off. Keep target-specific evidence in
the program's own lane and MapStore, never in this repository.

## Why the census alone is not the surface

Three failure shapes, all silent:

1. **Vocabulary.** Most sink rules are plain DOM and jQuery. Angular's compiled
   `[innerHTML]` binding has a rule since 2026-12-23 (it showed 309 sites in 500
   bundles of one storefront that had read as nothing). Still unseen: Svelte 5's
   `$.html()` once minified, and a write through a computed name (`e[key] = x`).
2. **Most server data has no source rule.** Only jQuery response callbacks do.
   A sink fed by `fetch().json()`, axios, Angular HttpClient, a store or
   hydration JSON reports `source_sites: 0` and gets no rank. The manifest lists
   those files under `sinks_without_named_input`. The two files holding the best
   chain in that corpus were **5 sinks / 0 sources** and **2 sinks / 0 sources**.
3. **Offsets are not code.** A site record is `{signature, family, tier, start,
   end}`. It can't tell `.innerHTML = "<b>ok</b>"` from `.innerHTML = untrusted`
   (**125 literal vs 176 variable** in that corpus), and it can't show an extra
   argument. In `$.parseHTML(x, document, !0)` the third argument is
   `keepScripts`, which makes jQuery execute embedded `<script>` on insert. It's
   invisible in the record and was the best lead in the corpus.

## The pass

**1. Preflight the corpus before believing any count.** Load
`artifact-decomposition-preflight`, then run `~/Shared/tools/jsbundle.py scan
<dir>`. Record `files_searchable`, `files_unsearchable`, `bytes_searchable`. It
catches what a naive read misses: one Akamai bot-sensor body was valid UTF-8
with no NUL bytes, looked fine, and answered **0 for every needle**; jsbundle
rejected it on a 2.48% control-character ratio. A hand-rolled scan with
`errors='replace'` returned that zero silently.

**2. State the denominator with the census.** Compare the bodies you searched
with the in-scope JS URLs recon already knows. That run: **1,621 bodies from
2,032 URLs, against 10,585 known in-scope JS URLs, so 19%.** The next agent
reads a census with no stated bound as exhaustive. Write the fraction down.

**3. Plant a control that survives the same peel.** One known-positive literal
per needle spelling, wrapped the way the corpus is wrapped. Four spellings read
blind on first run: a gap in the *control*, not the corpus. Without the control
that looks exactly like a clean zero. No control, no negative.

**4. Read a code window at every offset you plan to act on.** This is the step
that produces leads. Use `sed` or Python to pull a few hundred characters around
each `start` in the ranked set and classify it: is the argument a literal or a
variable; are there extra arguments; what's the receiver; is it a write or a
read (`.html()` with no argument is a read)? Spend this on the top-ranked
artifacts, not the whole corpus.

**5. Read every sink-bearing artifact that reports zero sources.** That's
failure shape 2. Find what fills the sink from the response, store, selector,
hydration blob, or template parameter, and trace it back to the request. The
manifest lists them (`sinks_without_named_input`) and the review packet flags
them as `UNMEASURED, NOT CLEAN`.

**6. Diff the rule vocabulary against the observed stack.** Fingerprint the
framework first, then ask how many rules target it. On Angular, Vue, or Svelte
the vocabulary barely covers you, so read framework-specific raw-HTML patterns
by hand: a `| safe`-style sanitizer-bypass pipe, `[innerHTML]` bindings,
`v-html`, `@html`, trust-bypass helpers, and i18n/template *parameters*
interpolated into markup. Search a named bypass helper's **consumers**, not only
its definition: one `bypassSecurityTrustHtml` pipe was called from **9 other
chunks**, and the scanner named one.

**7. Inventory the defences and their versions.** They decide exploitability,
and no sink rule reports them: sanitizer library and version (DOMPurify
3.2.6–3.4.17 across 16 bundles there), jQuery version (3.7.1 rules out
CVE-2020-11022/11023), Trusted Types (`createPolicy` in 34 files), and CSP. A
sink behind a current sanitizer and an enforced policy is a different lead from
a bare one; that posture sizes the lead and never closes it without a live consumer result.

**8. Carry provenance into every row.** Join `sha256 -> URL` from the library
ledger so each finding names a host. It also shows shared bodies: several of
those files were byte-identical across **~15 international storefronts**, so one
bug was one finding on fifteen hosts.

**9. Rank by who can write the input, never by hit count.** The analyzer emits
this (`source_sink_join`, and `top_source_sink_artifacts` in the manifest). Hit
count runs against exploitability: a frequency ranking put a Next.js head
helper, a Preact `__html` path, and a DOM-API *monitoring* library (whose code
just lists `innerHTML outerHTML insertAdjacentHTML` as strings) above the
artifact that mattered. Read the ranking, then sanity-check its top entry by
hand; co-occurrence is not a flow.

**10. Prove the selected paths at runtime.** `skills/xss/scripts/domtaint.py`,
`selftest` first. Static evidence isn't coverage, and this is the only
instrument here that sees an actual source-to-sink edge. It needs `python3`
**with** user site-packages; `python3 -I` drops `playwright` and it dies in
selftest.

## Definition of done

Don't call a JS-lens XSS pass complete, or record any zero, without:

- [ ] searchable/total files and bytes, from `jsbundle.py scan`
- [ ] bodies searched vs in-scope JS URLs known — the fraction, stated
- [ ] the control that fired, named, in the same command as the census
- [ ] code windows read for the ranked set, with literal-vs-variable called
- [ ] every zero-source sink-bearing artifact read by hand, or listed as unread
- [ ] framework fingerprint and how many rules cover it
- [ ] sanitizer, jQuery, Trusted Types and CSP posture
- [ ] `sha256 -> URL` provenance on each row, and shared bodies noted
- [ ] runtime disposition per selected lead, or the blocker that stopped it
- [ ] the families and artifacts **not** covered, listed

Anything missing is `not yet measured`, not clean. Route the record the way
`artifact-decomposition-preflight` says: reusable app facts to `/map-store`,
scoped review to `/coverage`, narrative to `/bounty-notes`.
