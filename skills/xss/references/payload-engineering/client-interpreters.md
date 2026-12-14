# Client Interpreters and Unusual XSS Consumers

Read this when a client template compiler, custom element, SVG/XML, CSS-to-script, import map, worker, WASM, MIME-sniffed document, or developer-only view handles a mapped input or plausible sink, or another unexpected consumer does.

`dom-xss` owns the source-to-sink trace and browser proof;
`references/lifecycle.md` owns later consumers. Use the rows as idea lenses; a
new interpreter doesn't have to be listed here to count. When you test a
claimed path, watch the caller, and use an inert marker or a contrasting
observation if that helps pin down the missing edge. A technology label alone
is not a proven vector.

| Trigger and question | What can distinguish a claimed path |
| --- | --- |
| **Client-side templates:** does the app compile attacker-controlled text as a template, or just interpolate it as data? Map the compiler call, framework/version, trust helper, and eventual DOM insertion. | Compare an inert template-expression marker in the actual compile path with ordinary escaped interpolation. No attacker-controlled string entering a compiler → no client-template injection. JSX source snippets in an upstream write-up aren't evidence that production React compiles JSX from data. |
| **Web Components / shadow DOM:** does a reachable custom-element lifecycle callback parse a controlled attribute/slot/message as HTML, script, URL, or template? Does the component clone content or cross a shadow boundary? | Trace `attributeChangedCallback`, `connectedCallback`, slot/clone and sink with a marker or source trace. A developer-defined custom element containing `eval` doesn't prove an attacker can define it; if the tested attribute never reaches that callback, retire that edge but keep other slots, messages, and consumers. Shadow DOM is neither an XSS defense nor proof by itself. |
| **SVG, MathML and XML:** is the value parsed in the relevant namespace, inline in an HTML page, in an image context, or in a separate document? Will a downstream client reserialize/reparse it? | Compare the exact response/render mode and resulting DOM, plus a text-only or image-context control. A string starting with `<svg` or an uploaded image URL doesn't prove script execution; tell apart inline markup, `<img>` rendering, and navigated documents under delivered CSP. Use `mechanism-ideation.md` to investigate a suspected reparse; claim mXSS only after the same sanitized markup changes structure across an observed parser transition. |
| **CSS-to-script / stylesheet-controlled config:** is an attacker-controlled CSS value later read by JavaScript and used in an HTML, URL, template, or script sink? Is a style tag itself permitted and rendered? | Inspect the style consumer and its later JS call. A CSS `url(javascript:...)` example alone isn't a modern browser execution path; if CSS stays styling only or its value enters `textContent`, classify it separately as CSS influence or inert XSS. Don't equate CSS exfiltration with XSS. |
| **Import maps and module resolution:** can the attacker influence an import map *before* a reachable module specifier resolves, or pick a module URL through an observed config writer? Which CSP/module fetch checks apply? | Compare the resolved module specifier and request with a fixed-map control. A user-supplied JSON blob that's never installed as an import map can't redirect execution. A later map can't change an **already resolved** specifier, though it may affect eligible imports not yet resolved; check the actual order instead of declaring all late maps inert. The upstream's `data:` module example depends on configuration; it isn't a generic CSP bypass. |
| **WebAssembly:** does a reachable JS caller accept controlled module bytes, imports, exported data, or a return value that it inserts into an executable DOM/JS sink? | Trace the JS glue, module source, and returned value. WASM doesn't get browser DOM authority on its own; no controlled JS import/caller-to-sink edge → not an initial XSS primitive. If attacker JS already runs, keep post-XSS impact separate from the entry point. |
| **Service Workers:** can an authorized page register an attacker-controlled, browser-acceptable same-origin worker script, or send controlled messages to an existing worker that produces a later unsafe document? | Verify the actual worker registration or message handler, scope, response, and browser render. A proposed `data:` registration is not a valid shortcut; without a controllable script resource or a handler-to-page sink, don't claim a worker XSS route. Don't register persistent workers on a shared or third-party origin just to test an idea; isolate and clean up an owned fixture. |
| **Content-type/charset interpretation:** does a user-controlled response actually navigate/render as HTML or XML because of its delivered MIME, charset, `nosniff` posture, and browser behavior? | Capture exact headers, response bytes, and victim navigation in the claimed browser; compare explicit safe-MIME and `nosniff` controls. An inert download, JSON API response, or image-context render isn't browser document XSS. Legacy sniffing anecdotes depend on browser and version. This row checks a delivered type; when the question is how to *change* it, or when sniffing can reach `text/html` at all, see `references/content-type-coercion.md`. |
| **Console/DevTools:** is a developer-only log just displaying hostile text, or does an app-owned console/dashboard turn it into an executable DOM? | Trace an observed renderer and a plausible approved victim path. An instruction to paste code is social-engineered self-XSS, not a cross-user XSS finding; don't talk staff into performing an action to complete a test. |

**Related owners:** `dom-xss` for browser sources/sinks;
`references/content-type-coercion.md` for making a consumer read bytes as
another type; `upload-surface` for uploaded content and response headers;
`references/lifecycle.md` for later views; `references/technology-research.md`
for a concrete framework/browser fingerprint. Browser execution in the claimed
consumer (not a static token, log line, or request) is the XSS proof boundary.
When delivered CSP or Trusted Types is the first acting control, see
`references/payload-engineering/defense-edges.md`.

**Sources:** idea families from the pinned Advanced-XSS README commit
`7d529fe86fe8bdef73b393db9274e427cf637182`; this file repairs or conditions its
examples instead of importing them. Primary constraints: WHATWG import-map
processing (https://html.spec.whatwg.org/multipage/webappapis.html#import-maps),
Service Worker registration
(https://w3c.github.io/ServiceWorker/#navigator-service-worker-register),
WebAssembly JS interface (https://webassembly.github.io/spec/js-api/), and HTML
MIME handling (https://html.spec.whatwg.org/multipage/urls-and-fetching.html).
