# Sanitizer technique pack and its route

**Branch:** `feat/sanitizer-technique-pack` · **Base:** beta `413e2135` · **Target:** `beta`

## Intent

A lab control run (`dompurify-lab`, 103 tool calls, scored against a rubric
written before the run) saw a sanitizer library at call **2** and read **none**
of the 7 sanitizer/mechanism references in the corpus, ever. It still found the
bug by reading source. The cost was not a miss but wasted run: 62 payloads
against a defended preview plus 12 chasing 3.1.6 CVE differentials, work this
pack's first step rules out.

The route was not missing. `xss`'s overlay table already had "Observed renderer,
parser, sanitizer, framework, or defense may change the next hypothesis ->
references/technology-research.md". Two defects in its shape:

- it fires on a judgment the agent must already have made, unlike the rows that
  work ("Cloudflare **is observed**");
- it lands on a research-process file, with the sanitizer specifics two hops on.

## Contract

`skills/xss/references/technique-packs/sanitizer-library.md` is one hop from
every entry point, and carries the specifics: detection keywords, version-pin
first, read the options object, follow the return value to its sink, check
post-sanitize modification, test the live DOM. It names
`injection-testing-policy` so a reader entering at the pack still gets the rules.

Entry points, each on a concrete observation rather than a judgment:

- `xss` overlay row: a library **is named** in JS, a bundle, a manifest, or a response.
- `xss` sanitizer-behavior bullet: appended, routing the named-library case first.
- The 3 existing DOMPurify sighting points (`payload-selection.md`,
  `mechanism-ideation.md`, `defense-edges.md`), which is where agents actually
  first meet the name.
- All four lane skills (`dom-xss`, `reflected-xss`, `stored-xss`, `blind-xss`),
  because the control run loaded `dom-xss` through the Skill tool and **never
  loaded the `xss` router at all**, so a router-only row would have changed
  nothing.

## Evidence

- Full suite from the worktree: 2,415 passed. 15 failures are
  `test_safety_incident` reporting "BBH virtual environment is missing" (a
  worktree has no `.venv`); the 16th is the pre-existing `pullscope` ratchet.
- Two real failures were found and fixed before this state:
  `test_gate_route_negative_controls` pins the sanitizer-behavior sentence
  verbatim, so the clause is appended rather than rewritten; and a 49-reference
  same-skill path rewrite was reverted because
  `test_js_hunt_skill::test_js_router_references_resolve_from_bbh_root`
  documents the repo-root form as deliberate for `js`. Deferred in `BUGFIXES.md`.
- 5 size budgets re-ratcheted deliberately for the added route lines.

## Known risk

The lane routes are bullets in each lane's "Load First" list -- the same list
where `` `xss` `` sits as the first item and was **not** loaded in the control
run. The new entries carry a concrete trigger, which is the difference being
bet on. If the treatment arm shows the list form still does not produce a load,
the next move is the Skill-tool description surface agents actually selected
from, not another reference link.

## Next

Re-run the lab arm against the same brief, rubric, and scorer; report the
at-need delta against the 3/6 control.
