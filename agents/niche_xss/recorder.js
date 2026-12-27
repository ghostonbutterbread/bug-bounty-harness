// In-page half of niche_xss. Runs before page scripts, only inside the offline replay:
// nothing here is ever injected into a page that talks to the target.
//
// It does three jobs, driven by the config object C:
//   1. watch  - report every sink call that carries one of our marks (zq<letter><number>x)
//   2. learn  - report what the page *asks for*: missing options, globals, params, storage
//               keys, selectors, attributes, message shapes
//   3. plant  - put marks where an attacker could: prototype, storage, name, messages,
//               clipboard, file names
((C) => {
  const RAW = window.__nx;
  if (typeof RAW !== "function" || window.__nxOn) return;
  Object.defineProperty(window, "__nxOn", { value: true });
  const MARK = /zq[a-z]\d+x/g;
  const stringify = JSON.stringify, parse = JSON.parse, S = String;
  const rawDefine = Object.defineProperty, getDesc = Object.getOwnPropertyDescriptor;
  const keysOf = Object.keys, apply = Reflect.apply, construct = Reflect.construct;
  const later = window.setTimeout.bind(window), canGrow = Object.isExtensible;
  const attrGet = Element.prototype.getAttribute, attrSet = Element.prototype.setAttribute;
  const qsa = Document.prototype.querySelectorAll;
  // A record with no prototype, so planted Object.prototype values never leak into it.
  const rec = (o) => { const r = { __proto__: null }; for (const k of keysOf(o)) r[k] = o[k]; return r; };
  const defProp = (o, k, d) => rawDefine(o, k, rec(d));      // so a polluted "value" or "get" can't break our own work
  const seen = new Set();
  let quiet = 0;                    // >0 while our own code touches the page
  function emit(key, o) {
    if (key) { if (seen.has(key)) return; seen.add(key); }
    quiet++;
    try { RAW(stringify(rec(o))); } catch (e) {} finally { quiet--; }
  }
  function stack() {
    let s = "";
    try { s = S(new Error().stack || ""); } catch (e) {}
    // Our own frames come from the injected script, which has no URL of its own.
    return s.split("\n").slice(1).filter((l) => /https?:|file:/.test(l)).slice(0, 5)
      .map((l) => l.trim().replace(/^at /, "").slice(0, 200)).join("\n");
  }
  const isCode = (v) => /^javascript:/i.test(text(v).replace(/^[\x00-\x20]+|[\t\n\r]/g, ""));     // read it the way a browser does
  const text = (v) => { try { return typeof v === "string" ? v : S(v); } catch (e) { return ""; } };

  // ---------------------------------------------------------------- 1. sinks
  let stage = "load", press = "";   // press: the last thing we clicked
  let lastRead = null;              // the planted option the page read last, so an error can name its cause
  let probing = null;               // the message being sent, while we look for one that pollutes
  const cleaned = [];               // sanitizer outputs that carried a mark
  const out = new Set();            // marks that reached any sink
  // How our <zqi> tag arrived, for this mark only: another field in the same write may be treated differently.
  const OURS = /(<|&(?:lt|#60|#x3c);|%3c)zqi([^<>]{0,60})/gi;
  function arrived(v, m) {
    let best = "stripped";
    for (const f of v.matchAll(OURS)) {
      if (!f[2].includes(m) && !v.slice(Math.max(0, f.index - 14), f.index).includes(m)) continue;
      if (f[1] === "<") return "raw";
      if (best !== "escaped") best = f[1][0] === "&" ? "escaped" : "encoded";
    }
    return best;
  }
  // Where in this HTML does character i stand? Escaping is right or wrong for a place: &#39; is harmless in text, and
  // is a real quote again by the time an onclick runs. This walks the text the way a browser would. Ask for
  // later and later places with the same ``walk`` and it goes on from the last tag, so a big page is read once.
  const walkOf = (v) => ({ at: 0, raw: "", low: v.toLowerCase() });
  function placeOf(v, i, walk) {
    const low = walk.low;
    for (;;) {
      if (walk.raw) { const end = low.indexOf("</" + walk.raw, walk.at); if (end < 0 || end >= i) return { in: walk.raw }; walk.at = end; walk.raw = ""; }
      const lt = v.indexOf("<", walk.at);
      if (lt < 0 || lt >= i) return { in: "" };
      if (v.startsWith("<!--", lt)) { const end = v.indexOf("-->", lt + 4); if (end < 0 || end >= i) return { in: "comment" }; walk.at = end + 3; continue; }
      const open = /^<(\/?)([a-z][^\s\/>]{0,60})/i.exec(v.slice(lt, lt + 64));
      if (!open) { walk.at = lt + 1; continue; }
      const tag = open[2].toLowerCase();
      let p = lt + open[0].length;
      for (;;) {
        while (p < v.length && /[\s\/]/.test(v[p])) p++;
        if (p >= i) return { in: "tag", tag, quote: " " };
        if (v[p] === ">") { p++; break; }
        const from = p++;
        while (p < v.length && !/[\s\/>=]/.test(v[p])) p++;
        if (p > i) return { in: "tag", tag, quote: " " };
        const name = low.slice(from, p);
        while (p < v.length && /\s/.test(v[p])) p++;
        if (v[p] !== "=") continue;
        p++;
        while (p < v.length && /\s/.test(v[p])) p++;
        const quote = v[p] === '"' || v[p] === "'" ? v[p] : "", start = p + quote.length;
        let end = start;
        if (quote) end = v.indexOf(quote, start); else while (end < v.length && !/[\s>]/.test(v[end])) end++;
        if (end < 0 || i < end || start >= v.length) return { in: name, tag, quote, first: /^\s*(javascript:)?\s*$/i.test(v.slice(start, i)) };
        p = end + quote.length;
      }
      if (!open[1] && /^(script|style|textarea|title|xmp|iframe|noembed|noframes|noscript)$/.test(tag)) walk.raw = tag;
      walk.at = p;
    }
  }
  // What a value is, given that place: code, an address, HTML once more, or text in an attribute that a quote would end.
  function spotOf(p, html, written) {
    const label = p.in === "tag" ? "a <" + p.tag + "> tag" : p.tag ? p.in + "=" + (p.quote || "") + "..." + (p.quote || "") + " of <" + p.tag + ">" : "<" + p.in + ">";
    if (p.in === "script" && !p.tag) return written ? { kind: "js", label } : null;       // innerHTML never runs a script
    if (!p.tag) return null;
    if (/^on./.test(p.in)) return { kind: "js", label };
    if (p.in === "srcdoc") return { kind: "html", label, html: html === "encoded" ? html : "raw" };       // reading the attribute undoes the escaping
    const picture = p.in === "src" ? /^(img|source|video|audio|track|input)$/ : /^(image|use|link)$/;
    if (URLISH.test(p.in) && !picture.test(p.tag))
      return p.tag === "script" ? written && p.first ? { kind: "script-url", label } : null : { kind: "url", label, first: p.first };
    return html === "raw" ? null : { kind: "attr", label, quote: p.quote };
  }
  // document.write may hand over one tag in pieces, so remember a tag that is still open.
  let unfinished = "";
  const written = (v) => { const all = unfinished + v; unfinished = all.length < 1e5 && placeOf(all, all.length, walkOf(all)).in ? all : ""; };
  // myapp://open?u=... goes to an app on the phone or desktop, not to a page.
  const APP_LINK = /^\s*(?!(?:https?|javascript|data|blob|mailto|tel|sms|about|file|wss?|ftp|view-source|chrome):)([a-z][a-z\d+.-]*):\S/i;
  function sink(kind, name, value, extra) {
    if (quiet) return;
    const v = text(value);
    const app = kind === "url" && APP_LINK.exec(v);
    if (app && !/^zq/i.test(app[1])) { kind = "bridge"; name = "a " + app[1].toLowerCase() + ": link"; }
    const marks = v.match(MARK) || (C.watch && v.includes(C.watch) ? [C.watch] : null);
    if (!marks) return;
    const all = new Set(marks);
    // Guessed parameter names: a sink holding many of them only copied the whole address.
    if (all.size > 3 && marks[0].startsWith("zqu")) return;
    const at = stack(), spots = new Map();
    if (kind === "html") {
      const lead = name.startsWith("document.") ? unfinished : "", full = lead + v, walk = walkOf(full);
      for (const f of v.matchAll(marks[0] === C.watch ? new RegExp(C.watch.replace(/[^\w]/g, "\\$&"), "g") : MARK)) {
        if (/zqi\s+id=$/.test(v.slice(Math.max(0, f.index - 12), f.index))) continue;       // the end of our own tag, cut open by a missing quote
        const place = placeOf(full, lead.length + f.index, walk), mine = spots.get(f[0]) || [];
        if (place.in && mine.length < 20) { mine.push([f.index, place]); spots.set(f[0], mine); }
      }
    }
    for (const m of all) {
      out.add(m);
      const i = v.indexOf(m);
      const html = arrived(v, m);
      let edited = null;
      for (const c of cleaned) {
        if (c.marks.includes(m) && v !== c.out) {
          const j = v.indexOf(c.out);
          edited = j < 0 ? "changed after cleaning"
            : /<(textarea|title|style|script|xmp|iframe|noembed|noframes|noscript|svg|math|template)\b[^<]*$/i.test(v.slice(0, j))
              ? "cleaned HTML put inside another parsing context" : null;
        }
      }
      // Written in one piece with someone else's text, which can close a tag ours sits in, or leave one open.
      const among = all.size > 1 || name.startsWith("document.") || undefined;
      const say = (kind, name, html, i, more) => emit([kind, name, m, html, among, at.split("\n")[0]].join("|"), {
        t: "sink", kind, name, mark: m, html, among, stage, press: press || undefined, edited,
        start: v.trimStart().startsWith(m) || /^\s*(?:https?:)?\/\/zq-attacker\.invalid\//.test(v), template: v.includes(m + "1337") || undefined,
        near: v.slice(Math.max(0, i - 70), i + 110), stack: at, ...(extra || {}), ...(more || {}) });
      say(kind, name, html, i);
      const listed = new Set();
      for (const [j, place] of spots.get(m) || []) {
        const spot = spotOf(place, html, name.startsWith("document."));
        if (!spot || listed.has(spot.label)) continue;
        listed.add(spot.label);
        say(spot.kind, name + ", in " + spot.label, spot.html || html, j, { spot: spot.label, via: name, quote: spot.quote, start: spot.first !== false });
      }
    }
  }
  function wrapSetter(obj, prop, kindOf, name) {
    const d = obj && getDesc(obj, prop);
    if (!d || !d.set || !d.configurable) return;
    defProp(obj, prop, { configurable: true, enumerable: d.enumerable, get: d.get,
      set: function (v) {
        const k = typeof kindOf === "function" ? kindOf(this, v) : kindOf;
        if (k) sink(k, name || obj.constructor.name + "." + prop, v);
        return apply(d.set, this, [v]);
      } });
  }
  function wrapFn(obj, prop, before, after) {
    const f = obj && obj[prop];
    if (typeof f !== "function") return;
    const w = { [prop](...a) { try { before.call(this, a); } catch (e) {} const r = apply(f, this, a); if (after) after(r); return r; } }[prop];
    try { defProp(w, "toString", { value: () => f.toString(), enumerable: false }); } catch (e) {}
    const d = getDesc(obj, prop);
    // A page's own "function f(){}" can't be redefined, only replaced.
    try { if (d && !d.configurable) obj[prop] = w; else defProp(obj, prop, { configurable: true, writable: true, enumerable: d ? d.enumerable : false, value: w }); } catch (e) {}
    return obj[prop] === w;
  }
  // The object an app puts into its web view, so the page can call native code. It isn't in a normal browser, so code
  // that uses it never runs there. Ours takes any call and only notes what it was given.
  const said = (v) => { quiet++; try { return typeof v === "string" ? v : stringify(v) || S(v); } catch (e) { return text(v); } finally { quiet--; } };
  function bridge(path) {
    return new Proxy(function () {}, {
      get: (t, k) => typeof k === "symbol" || /^(then|toJSON|prototype|constructor|valueOf)$/.test(k) ? undefined : k === "toString" ? () => path : bridge(path + "." + k),
      has: () => true, set: () => true,
      apply(t, self, a) { for (const v of a) sink("bridge", path + "()", said(v)); return /(callHandler|invoke|exec|request)$/i.test(path) ? Promise.resolve(null) : undefined; } });
  }
  for (const path of C.bridge || []) {
    const [first, ...rest] = path.split(".");
    try {
      if (!rest.length) { if (window[first] === undefined) defProp(window, first, { value: bridge(first), writable: true, enumerable: true, configurable: true }); continue; }
      if (window[first] === undefined) window[first] = {};
      if (window[first][rest[0]] === undefined) defProp(window[first], rest[0], { value: bridge(first + "." + rest[0]), writable: true, enumerable: true, configurable: true });
    } catch (e) {}
  }
  // A function the tester named. It may be defined late, so look for it whenever new code could have run.
  if ((C.named || []).length) {
    const left = new Set(C.named), realEval = window.eval;
    const look = () => {
      for (const path of left) {
        const parts = path.replace(/^window\./, "").split("."), last = parts.pop();
        let o = window;
        quiet++;
        try {
          if (parts.length) { const head = parts.shift(); o = window[head]; if (o === undefined) o = realEval("typeof " + head + "=='undefined'?undefined:" + head); }
          for (const p of parts) o = o && o[p];
          if (!o || typeof o[last] !== "function") continue;
          const hooked = wrapFn(o, last, (a) => a.forEach((v, i) => sink("named", path + "() argument " + (i + 1), said(v))));
          left.delete(path);
          if (!hooked) continue;        // reported as never seen, which is what it was to us
        } catch (e) { continue; } finally { quiet--; }
        emit("named|" + path, { t: "named", name: path });
      }
      if (!left.size) clearInterval(every);
    };
    const every = window.setInterval(look, 20);
    for (const e of ["readystatechange", "DOMContentLoaded", "load"]) document.addEventListener(e, look, true);
    window.addEventListener("load", look, true);
    new MutationObserver(look).observe(document, { childList: true, subtree: true });
  }
  const inScript = (n) => n && n.nodeName === "SCRIPT" ? "js" : n && n.nodeName === "STYLE" ? "css" : null;
  for (const [o, p] of [[Element.prototype, "innerHTML"], [Element.prototype, "outerHTML"],
    [window.ShadowRoot && ShadowRoot.prototype, "innerHTML"]])
    wrapSetter(o, p, (n) => inScript(n) || "html");
  wrapSetter(HTMLIFrameElement.prototype, "srcdoc", "html");
  wrapSetter(HTMLScriptElement.prototype, "text", "js");
  wrapSetter(HTMLScriptElement.prototype, "src", "script-url");
  // A script's own text can be set as a whole, node by node, or by changing a node already in it.
  // An attribute can be set through its own node too.
  const viaNode = (n, v) => { if (n instanceof Attr) { if (n.ownerElement) onAttr(n.ownerElement, n.name, v); return null; } return inScript(n) || n.nodeType === 3 && inScript(n.parentNode); };
  for (const p of ["textContent", "nodeValue"]) wrapSetter(Node.prototype, p, viaNode, "script text");
  wrapSetter(CharacterData.prototype, "data", viaNode, "script text");
  wrapSetter(Attr.prototype, "value", viaNode);
  for (const o of [HTMLElement, HTMLScriptElement]) wrapSetter(o.prototype, "innerText", inScript, "script text");
  wrapSetter(HTMLScriptElement.prototype, "textContent", inScript, "script text");
  const words = getDesc(Node.prototype, "textContent").get;
  for (const [o, ps] of [[Node.prototype, ["appendChild", "insertBefore", "replaceChild"]], [Element.prototype, ["append", "prepend", "replaceChildren"]]])
    for (const p of ps) wrapFn(o, p, function (a) {
      const k = inScript(this);
      if (k) for (const n of a) if (typeof n === "string" || n && (n.nodeType === 3 || n.nodeType === 11)) sink(k, "script text", typeof n === "string" ? n : apply(words, n, []));
    });
  for (const [o, p] of [[HTMLAnchorElement, "href"], [HTMLAreaElement, "href"], [HTMLFormElement, "action"],
    [HTMLButtonElement, "formAction"], [HTMLInputElement, "formAction"], [HTMLIFrameElement, "src"], [window.HTMLFrameElement || HTMLIFrameElement, "src"],
    [HTMLEmbedElement, "src"], [HTMLObjectElement, "data"], [HTMLBaseElement, "href"]])
    wrapSetter(o.prototype, p, "url");
  wrapSetter(HTMLLinkElement.prototype, "href", (n) => /stylesheet|preload|import/i.test(n.rel) ? "css-url" : null);
  wrapFn(Element.prototype, "insertAdjacentHTML", (a) => sink("html", "insertAdjacentHTML", a[1]));
  for (const p of ["setHTMLUnsafe"]) wrapFn(Element.prototype, p, (a) => sink("html", p, a[0]));
  wrapFn(Range.prototype, "createContextualFragment", (a) => sink("html", "createContextualFragment", a[0]));
  for (const p of ["write", "writeln"]) wrapFn(Document.prototype, p, (a) => { const v = a.join(""); sink("html", "document." + p, v); written(v); });
  // Wrapped, eval() can't see the caller's own variables any more, and code that uses them breaks. Pages that
  // call it directly keep the real one, and the debugger reports what it is given.
  if (!C.realEval) wrapFn(window, "eval", (a) => sink("js", "eval", a[0]));
  wrapFn(window, "open", (a) => {
    sink("url", "window.open", a[0]);
    if (isCode(a[0])) a[1] = "_self";    // run it here, where we can see it and CSP still applies
  });
  // Code that starts a second or three after load (tag managers, delayed popups) would never run before we move on.
  // So once the page has settled we skip the wait and run what is due next. Not sooner: "not loaded yet? show an
  // error" must still find a loaded page. Each line of code gets this once, so polling doesn't speed up.
  const waiting = new Map(), skipped = new Set();
  let timer = null;
  wrapFn(window, "setTimeout", (a) => {
    const due = Number(a[1]) || 0, run = a[0];
    timer = null;
    if (typeof run === "string") sink("js", "setTimeout(string)", run, { due });     // it runs later: the replay has to stay for that
    else if (typeof run === "function" && due > 400 && due <= 4000 && waiting.size < 200) {
      const at = stack().split("\n")[0], mine = { due, at };
      if (!at || skipped.has(at)) return;
      mine.run = () => { if (!waiting.delete(mine.id)) return; apply(run, window, a.slice(2)); };
      a[0] = mine.run;
      timer = mine;
    }
  }, (id) => { if (timer) { timer.id = id; waiting.set(id, timer); timer = null; } });
  for (const p of ["clearTimeout", "clearInterval"]) wrapFn(window, p, (a) => { waiting.delete(Number(a[0])); });
  defProp(window, "__nxskip", { value: () => {
    const now = [...waiting.values()].sort((x, y) => x.due - y.due);
    for (const t of now) { skipped.add(t.at); later(t.run, 0); }
    let n = now.length;
    for (let i = 0; i < window.length; i++) try { n += window[i].__nxskip(); } catch (e) {}      // another site's frame
    return n; } });
  wrapFn(window, "setInterval", (a) => { if (typeof a[0] === "string") sink("js", "setInterval(string)", a[0], { due: Number(a[1]) || 0 }); });
  try {
    const F = window.Function;
    window.Function = new Proxy(F, {
      apply(t, self, a) { sink("js", "Function()", a.join(",")); return apply(t, self, a); },
      construct(t, a, n) { sink("js", "new Function()", a.join(",")); return construct(t, a, n); } });
    defProp(F.prototype, "constructor", { value: window.Function, configurable: true, writable: true });
  } catch (e) {}
  // A worker is a page without a document. C.inWorker goes in front of its code and tells us what reaches a sink in there.
  for (const c of ["Worker", "SharedWorker"]) if (window[c])
    window[c] = new Proxy(window[c], { construct(t, a, n) {
      sink("script-url", "new " + c, a[0]);
      quiet++;
      try {
        const url = new URL(text(a[0]), document.baseURI).href;
        if (url.startsWith("blob:")) {
          const ask = new XMLHttpRequest(); ask.open("GET", url, false); ask.send();
          a = [URL.createObjectURL(new Blob([C.inWorker + ask.responseText], rec({ type: "text/javascript" }))), ...a.slice(1)];
        } else emit("worker|" + url, { t: "worker-script", url });
      } catch (e) {} finally { quiet--; }
      return construct(t, a, n); } });
  if (window === window.top && window.BroadcastChannel) try {
    const line = new BroadcastChannel("zq-worker");
    line.onmessage = ({ data: d }) => {
      if (d.exec) return window.__nxexec(d.exec, "worker");
      const at = S(d.stack).split("\n").filter((l) => /https?:/.test(l)).slice(0, 5).map((l) => l.trim().replace(/^at /, "").replace(/:1:(\d+)(?=\)?$)/, (_m, col) => ":1:" + Math.max(1, col - C.inWorker.length))).join("\n");
      sink(d.kind, d.name, d.value, { worker: true, stack: at });
    };
  } catch (e) {}
  if (window.ServiceWorkerContainer) wrapFn(ServiceWorkerContainer.prototype, "register", (a) => {
    sink("script-url", "serviceWorker.register", a[0]);
    emit("sw|" + text(a[0]), { t: "worker", url: text(a[0]) }); });
  wrapFn(CSSStyleSheet.prototype, "insertRule", (a) => sink("css", "insertRule", a[0]));
  wrapFn(CSSStyleSheet.prototype, "replaceSync", (a) => sink("css", "replaceSync", a[0]));
  // Who a request goes to. Our mark makes most host names impossible, so such a request never leaves: note it when it is asked for.
  function asks(how, url) {
    if (quiet) return;
    const v = text(url), host = /^\s*(?:[a-z]+:)?\/\/[^\/?#]*/i.exec(v);
    for (const m of host ? new Set(host[0].match(MARK) || []) : []) emit("ask|" + how + m, { t: "ask", mark: m, how, url: v.slice(0, 300), stack: stack() });
  }
  wrapFn(window, "fetch", (a) => asks("fetch", a[0] && a[0].url || a[0]));
  wrapFn(XMLHttpRequest.prototype, "open", (a) => asks("XMLHttpRequest", a[1]));
  if (navigator.sendBeacon) wrapFn(Navigator.prototype, "sendBeacon", (a) => asks("sendBeacon", a[0]));
  window.Request = new Proxy(window.Request, { construct(t, a, n) { asks("fetch", a[0] && a[0].url || a[0]); return construct(t, a, n); } });
  // What this page tells other windows. "*" means whoever is there gets it.
  function told(to, data, target, from, asker) {
    const t = target && typeof target === "object" ? target.targetOrigin : target;
    sink("msg-target", "postMessage target", t);
    let d = ""; try { d = typeof data === "string" ? data : stringify(data); } catch (e) {}
    if (d) emit("told|" + to + d.replace(/\d+/g, "N").slice(0, 200), { t: "told", to, data: d.slice(0, 3000), target: text(t), from: from || S(location.href).slice(0, 300), asker, stage, stack: stack() });
  }
  const URLISH = /^(href|xlink:href|src|action|formaction|data|codebase)$/i;
  function onAttr(node, name, value) {
    const n = text(name).toLowerCase();
    if (/^on/.test(n)) sink("js", "setAttribute(" + n + ")", value);
    else if (n === "srcdoc") sink("html", "setAttribute(srcdoc)", value);
    else if (n === "style") sink("css", "setAttribute(style)", value);
    else if (URLISH.test(n) && node.nodeName === "SCRIPT") sink("script-url", "setAttribute(script src)", value);
    else if (URLISH.test(n) && !/^(IMG|SOURCE|VIDEO|AUDIO|LINK|IMAGE|USE)$/i.test(node.nodeName)) sink("url", "setAttribute(" + n + ")", value);
  }
  wrapFn(Element.prototype, "setAttribute", function (a) { onAttr(this, a[0], a[1]); });
  wrapFn(Element.prototype, "setAttributeNS", function (a) { onAttr(this, a[1], a[2]); });
  for (const p of ["setAttributeNode", "setAttributeNodeNS"]) wrapFn(Element.prototype, p, function (a) { onAttr(this, a[0].name, a[0].value); });
  // The location object can't be patched. Watch where it is sent, and stay on the page.
  // A frame may go where it likes: that is how srcdoc and frames that add a parameter to themselves work.
  const hold = C.hold && window === window.top;
  if (window.navigation) navigation.addEventListener("navigate", (e) => {
    if (e.navigationType === "traverse") return;
    if (e.navigationType === "reload") { if (hold && e.cancelable) e.preventDefault(); return; }    // some pages reload forever
    const to = e.destination.url;
    if (e.hashChange) return;
    const again = to.split(/[?#]/)[0] === location.href.split(/[?#]/)[0];     // a reload or a form sent to itself, not somewhere we chose
    if (!e.destination.sameDocument) {
      const path = to.replace(/^[a-z]+:\/\/[^/]*/i, "");
      const lead = /^\/(?:[^?#]*\/)?(zq[a-z]\d+x)/.exec(path);
      if (!again) sink("url", "navigation", to, { start: !!lead && !path.slice(0, lead.index + lead[0].length).includes("?") });
      if (hold && e.cancelable) e.preventDefault();
    }
  });
  document.addEventListener("securitypolicyviolation", (e) => {
    if (e.disposition === "enforce")
      emit("csp|" + e.effectiveDirective + "|" + e.blockedURI, { t: "csp", directive: e.effectiveDirective, blocked: S(e.blockedURI).slice(0, 120) });
  }, true);
  const thrownAt = (x) => { try { return S(x && x.stack || "").split("\n").filter((l) => /https?:/.test(l)).slice(0, 3).map((l) => l.trim().replace(/^at /, "").slice(0, 200)).join("\n"); } catch (e) { return ""; } };
  window.addEventListener("error", (e) => {
    if (e.message) emit("err|" + e.message + "|" + lastRead, { t: "error", message: S(e.message).slice(0, 200), after: lastRead, stack: thrownAt(e.error) || S(e.filename) + ":" + e.lineno + ":" + e.colno });
  }, true);
  window.addEventListener("unhandledrejection", (e) => {
    const m = S(e.reason && e.reason.message || e.reason); emit("rej|" + m, { t: "error", message: m.slice(0, 200), after: lastRead, stack: thrownAt(e.reason) });
  }, true);
  defProp(window, "__nxexec", { value: (m, where) => { const k = (S(m).match(MARK) || [S(m)])[0]; emit("exec|" + k, { t: "exec", mark: k, stage, press: press || undefined, worker: where === "worker" || undefined }); } });

  // ---------------------------------------------------------------- 2. learn
  const learn = (what, name, more) => {
    if (quiet) return;
    const n = text(name);
    if (n && n.length <= 120) emit("learn|" + what + "|" + n, { t: "learn", what, name: n, ...(more || {}) });
  };
  for (const p of ["get", "getAll", "has"]) wrapFn(URLSearchParams.prototype, p, (a) => learn("param", a[0]));
  wrapFn(Storage.prototype, "getItem", function (a) { learn(this === window.sessionStorage ? "session" : "local", a[0]); });
  wrapFn(Storage.prototype, "setItem", function (a) {
    sink("store", (this === window.sessionStorage ? "sessionStorage." : "localStorage.") + text(a[0]), a[1]); });
  const ck = getDesc(Document.prototype, "cookie");
  if (ck) defProp(Document.prototype, "cookie", { configurable: true, enumerable: true,
    get() { learn("cookie", "document.cookie"); return apply(ck.get, this, []); },
    set(v) { sink("store", "cookie", v); learn("cookie-name", text(v).split("=")[0].trim()); return apply(ck.set, this, [v]); } });
  const readAttr = (el, n) => { learn("attr", n, { stack: stack() }); learn("tag", el.nodeName.toLowerCase() + " " + n); };
  for (const p of ["getAttribute", "hasAttribute"]) wrapFn(Element.prototype, p, function (a) {
    const n = text(a[0]); if (/^(data-|aria-|x-|ng-|v-|hx-)/i.test(n)) readAttr(this, n.toLowerCase()); });
  const ds = getDesc(HTMLElement.prototype, "dataset");
  if (ds) defProp(HTMLElement.prototype, "dataset", { configurable: true, enumerable: true, get() {
    const real = apply(ds.get, this, []), el = this;
    if (quiet) return real;
    return new Proxy(real, {
      get(t, k) { if (typeof k === "string") readAttr(el, "data-" + k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())); return t[k]; },
      set(t, k, v) { t[k] = v; return true; } });
  } });
  for (const [o, ps] of [[Document.prototype, ["querySelector", "querySelectorAll"]], [Element.prototype, ["querySelector", "querySelectorAll", "matches", "closest"]]])
    for (const p of ps) wrapFn(o, p, (a) => learn("selector", a[0]));
  wrapFn(Document.prototype, "getElementById", (a) => learn("selector", "#" + a[0]));
  wrapFn(Document.prototype, "getElementsByClassName", (a) => learn("selector", "." + text(a[0]).trim().replace(/\s+/g, ".")));

  // A missing property looks itself up on Object.prototype. A getter there sees every such
  // read: on window it is a clobberable global, on a plain object it is an unset option.
  const planted = (n) => { quiet++; try { return n instanceof Element && /^zqplant/.test(n.className || "") ? n.id || apply(attrGet, n, ["name"]) : null; } catch (e) { return null; } finally { quiet--; } };
  for (const name of C.traps || []) {
    if (name in Object.prototype) continue;
    defProp(Object.prototype, name, { configurable: true, enumerable: false,
      get() {
        if (quiet) return undefined;
        let what = "option", more = {};
        if (this === window) what = "global";
        else if (this === document) what = "document";
        else if (this === undefined || this === null || typeof this !== "object" && typeof this !== "function") return undefined;
        else if (this instanceof Node || typeof HTMLCollection !== "undefined" && this instanceof HTMLCollection) {
          const id = planted(this instanceof HTMLCollection ? this[0] : this);
          if (id) { what = "nested"; more = { of: id }; } else what = "element";
        } else {
          let own = [];
          try { own = keysOf(this).slice(0, 12); } catch (e) {}
          if (own.includes("zqseed")) what = "param";
          more = { own };
          // An answer we made up: every field the code asks it for tells us the real one's shape.
          if (own[0] === "zqblank") {
            const full = this.zqblank + name;
            emit("learn|answer|" + full, { t: "learn", what: "answer", name: full, stack: stack() });
            more = { own: [], invented: S(this.zqblank).split("|")[0] };
          }
        }
        const at = stack();
        if (!at && (what === "option" || what === "element")) return undefined;      // the browser read it from a call of ours
        learn(what, more.of ? more.of + "." + name : name, { ...more, stack: at });
        return undefined;
      },
      set(v) { defProp(this, name, { value: v, writable: true, enumerable: true, configurable: true }); } });
  }
  for (const p of ["seal", "freeze", "preventExtensions"]) wrapFn(Object, p, (a) => {
    if (a[0] === Object.prototype) emit("lock", { t: "lock", how: p, stage, stack: stack() }); });
  // The writer half: anything that sets this name on the prototype itself is pollution.
  for (const name of ["zqpolluted", "7331"]) defProp(Object.prototype, name, { configurable: true, enumerable: false, get() { return undefined; },
    set(v) {
      // Our name was here before the page could lock its prototypes, so ask whether a new one could still get in.
      const on = this === Object.prototype ? "Object" : this === Array.prototype ? "Array" : "";
      if (on) emit("pollute|" + on + name + text(v), { t: !canGrow(this) ? "locked" : on === "Array" ? "polluted-list" : "polluted", name, value: text(v).slice(0, 200), stage, stack: stack(), ...(probing || {}) });
      else defProp(this, name, { value: v, writable: true, enumerable: true, configurable: true });
    } });

  // Sanitizers: what they were told to allow, and what happens to their output afterwards.
  function hookPurify(P) {
    if (!P || typeof P.sanitize !== "function" || P.__nx) return;
    const f = P.sanitize;
    try { defProp(P, "__nx", { value: true }); } catch (e) { return; }
    P.sanitize = function (dirty, cfg) {
      const out = apply(f, this, arguments);
      quiet++;
      try {
        let c = ""; try { c = stringify(cfg || {}, (k, v) => typeof v === "function" ? "fn" : v); } catch (e) {}
        const o = text(out), marks = o.match(MARK);
        if (marks) cleaned.push({ marks, out: o });
        quiet--; emit("purify|" + c, { t: "sanitizer", version: S(P.version || "?"), config: c.slice(0, 400), stack: stack() }); quiet++;
      } finally { quiet--; }
      return out;
    };
  }
  let purify;
  try { defProp(window, "DOMPurify", { configurable: true, enumerable: true, get: () => purify, set(v) { purify = v; hookPurify(v); } }); } catch (e) {}
  if (window.trustedTypes) wrapFn(TrustedTypePolicyFactory.prototype, "createPolicy", (a) => {
    const rules = a[1] || {}, open = [];
    for (const k of ["createHTML", "createScript", "createScriptURL"]) {
      const probe = k === "createScriptURL" ? "https://zq-attacker.invalid/a.js" : k === "createHTML" ? "<img src=x onerror=zq()>" : "zq()";
      try { if (typeof rules[k] === "function" && text(rules[k](probe, k, k)) === probe) open.push(k); } catch (e) {}
    }
    emit("tt|" + a[0], { t: "tt", name: S(a[0]), open, stack: stack() });
  });

  // Sockets and event streams can't reach a server from here. Stand in for them and say again
  // what the real ones said while the page was recorded.
  const pushedTo = (kind, url) => {
    let u; try { u = new URL(url, location.href); } catch (e) { return null; }
    if (kind === "WS") u.protocol = u.protocol.replace(/^http/, "ws");
    const bare = (x) => S(x).split("?")[0].replace(/\/$/, ""), all = (C.pushed || []).filter((p) => p[0] === kind);
    return all.find((p) => p[1] === u.href) || all.find((p) => bare(p[1]) === bare(u.href)) || null;
  };
  class Line extends EventTarget {
    constructor(kind, url) {
      super();
      asks(kind === "WS" ? "WebSocket" : "EventSource", url);
      const says = pushedTo(kind, url);
      this.url = S(new URL(url, location.href)); this.readyState = 0;
      emit("line|" + kind + url, { t: "line", kind, url: this.url.slice(0, 200), known: !!says });
      later(() => {
        if (this.readyState) return;
        if (!says) { this.readyState = kind === "WS" ? 3 : 2; this.fire(new Event("error")); if (kind === "WS") this.fire(new CloseEvent("close", rec({ code: 1006 }))); return; }
        this.readyState = 1; this.fire(new Event("open"));
        later(() => emit(null, { t: "said" }), 5 * says[2].length + 25);
        says[2].forEach(([event, data], i) => later(() => { if (this.readyState === 1) this.fire(new MessageEvent(event, rec({ data, origin: new URL(this.url).origin }))); }, 5 * i + 20));
      }, 10);
    }
    fire(e) { const f = this["on" + e.type]; if (typeof f === "function") try { f.call(this, e); } catch (x) { later(() => { throw x; }); } this.dispatchEvent(e); }
    close() { if (this.readyState < 2) { this.readyState = this.CLOSED; if (this.CLOSED === 3) later(() => this.fire(new CloseEvent("close", rec({ code: 1000, wasClean: true })))); } }
  }
  class FakeSocket extends Line {
    constructor(url, protocols) { super("WS", url); this.protocol = S([].concat(protocols || "")[0] || ""); this.extensions = ""; this.bufferedAmount = 0; this.binaryType = "blob"; }
    send() { if (this.readyState === 0) throw new DOMException("Still in CONNECTING state.", "InvalidStateError"); }
  }
  class FakeStream extends Line { constructor(url, o) { super("SSE", url); this.withCredentials = !!(o && o.withCredentials); } }
  for (const [name, F, states] of [["WebSocket", FakeSocket, ["CONNECTING", "OPEN", "CLOSING", "CLOSED"]], ["EventSource", FakeStream, ["CONNECTING", "OPEN", "CLOSED"]]]) {
    states.forEach((s, i) => { for (const o of [F, F.prototype]) defProp(o, s, { value: i, enumerable: true }); });
    try { defProp(F, "name", { value: name }); defProp(window, name, { configurable: true, writable: true, enumerable: false, value: F }); } catch (e) {}
  }

  // WebRTC sends packets to addresses the network lock doesn't cover. This one never connects.
  class FakePeer extends EventTarget {
    constructor() { super(); this.signalingState = "stable"; this.connectionState = this.iceConnectionState = this.iceGatheringState = "new"; this.localDescription = this.remoteDescription = null; }
    close() { this.signalingState = this.connectionState = "closed"; }
    createDataChannel(label) { const c = new EventTarget(); c.label = S(label); c.readyState = "connecting"; c.send = c.close = () => {}; return c; }
    addTrack() { return {}; } addTransceiver() { return {}; } removeTrack() {} getSenders() { return []; } getReceivers() { return []; } getTransceivers() { return []; }
  }
  for (const p of ["createOffer", "createAnswer", "setLocalDescription", "setRemoteDescription", "addIceCandidate", "getStats"]) FakePeer.prototype[p] = () => new Promise(() => {});
  for (const n of ["RTCPeerConnection", "webkitRTCPeerConnection"]) if (window[n]) try { defProp(window, n, { configurable: true, writable: true, enumerable: false, value: FakePeer }); } catch (e) {}
  try { delete window.WebTransport; } catch (e) {}

  // An option can hold more options. Give the page an empty object for these and hear what it looks for inside.
  for (const name of C.deep || []) try {
    defProp(Object.prototype, name, { configurable: true, enumerable: false,
      get() { if (quiet || !stack()) return undefined;
        return new Proxy({}, { get(t, k) { if (typeof k !== "string" || k in t || k in String.prototype || k in Array.prototype || /^(then|toJSON|nodeType|\d+)$/.test(k)) return t[k]; learn("deep", name + "." + k, { stack: stack() }); return undefined; } }); },
      set(v) { defProp(this, name, { value: v, writable: true, enumerable: true, configurable: true }); } });
  } catch (e) {}
  if (window !== window.top) emit("in|" + location.href, { t: "frame", url: S(location.href).slice(0, 2000), sandboxed: window.origin === "null" });
  // This window is the attacker's page with the real one in a frame. The browser itself decides what gets here.
  if (C.framer && window === window.top) { window.addEventListener("message", (e) => told("a page that frames it", e.data, "*", e.origin)); defProp(window, "__nxend", { value: () => "{}" }); return; }

  // ---------------------------------------------------------------- 3. plant
  const many = (C.pollute || []).length > 1;
  for (const [name, value] of C.pollute || []) {
    // Alone, plant it exactly as real pollution would. In a group, also note who read it.
    if (many) {
      try { defProp(Object.prototype, name, { configurable: true, enumerable: !C.unseen, get() { if (!quiet) lastRead = name; return value; },
        set(v) { if (this !== Object.prototype) defProp(this, name, { value: v, writable: true, enumerable: true, configurable: true }); } }); } catch (e) {}
      continue;
    }
    if (!C.unseen) try { Object.prototype[name] = value; } catch (e) {}
    if (!Object.hasOwn(Object.prototype, name) || getDesc(Object.prototype, name).value !== value)
      try { defProp(Object.prototype, name, { value, writable: true, enumerable: !C.unseen, configurable: true }); } catch (e) {}
  }
  if (C.windowName && window === window.top) window.name = C.windowName;
  quiet++;
  for (const [area, items] of [["localStorage", C.local], ["sessionStorage", C.session]])
    for (const [k, v] of items || []) try { window[area].setItem(k, v); } catch (e) {}
  for (const c of C.cookies || []) try { apply(ck.set, document, [c + "; path=/" + (c.startsWith("__") ? "; secure" : "")]); } catch (e) {}
  quiet--;

  // Message handlers: keep each one so it can be called directly with a shape we control.
  const handlers = [];
  const addL = EventTarget.prototype.addEventListener;
  const delL = EventTarget.prototype.removeEventListener;
  EventTarget.prototype.removeEventListener = function (type, fn, opt) {
    const self = this || window;
    if (!quiet && type === "message" && (self === window || onLine(self))) for (const h of handlers) if (h.given === fn) { h.gone = true; emit("gone|" + h.src.slice(0, 300), { t: "handler-gone", index: handlers.indexOf(h) }); }
    return apply(delL, self, [type, checked.get(fn) || fn, opt]);
  };
  EventTarget.prototype.addEventListener = function (type, fn, opt) {
    try {
      if (!quiet && fn) {
        const T = S(type), self = this || window;
        if (T === "message" && self === window) noteHandler(fn, "addEventListener");
        else if (T === "message" && onLine(self)) noteHandler(fn, "addEventListener", self);
        // Our presses aren't a person's, and some code asks. Theirs would be, so say yes.
        if (/^(click|dblclick|mouse|pointer|touch|key|input|change|submit|focus)/.test(T) && typeof fn === "function" && /\bisTrusted\b/.test(fn.toString())) {
          const theirs = fn;
          if (!checked.has(fn)) checked.set(fn, function (e) { return apply(theirs, this, [trusted(e)]); });
          fn = checked.get(fn);
        }
        if (/^(click|mousedown|mouseup|pointerdown|touchstart)$/.test(T) && self instanceof Element && self !== document.body && self !== document.documentElement) clickers.add(self);
        if (/^(paste|drop|beforeinput)$/.test(T)) { learn("event", T); drops.push([T, self]); }
      }
    } catch (e) {}
    return apply(addL, this || window, [type, fn, opt]);
  };
  const drops = [], clickers = new Set(), checked = new WeakMap();
  const trusted = (e) => new Proxy(e, {
    get(t, k) { if (k === "isTrusted") return true; const v = t[k]; return typeof v === "function" ? v.bind(t) : v; },
    set(t, k, v) { t[k] = v; return true; } });
  // Private lines. Whoever holds one end of a port can talk to the other end without any of the checks the page makes
  // on ordinary messages. A page gives an end away with "*", or takes one a stranger sent along (e.ports[0]).
  // A BroadcastChannel is only heard on its own origin.
  const twin = new WeakMap(), reach = new WeakMap(), early = new WeakMap();
  const onLine = (x) => window.MessagePort && x instanceof MessagePort || window.BroadcastChannel && x instanceof BroadcastChannel;
  const Channel = window.MessageChannel;
  if (Channel) window.MessageChannel = new Proxy(Channel, { construct(t, a, n) { const c = construct(t, a, n); twin.set(c.port1, c.port2); twin.set(c.port2, c.port1); return c; } });
  if (window.MessagePort) wrapFn(MessagePort.prototype, "postMessage", function (a) {
    if (quiet) return;
    const how = reach.get(this);
    if (how && how.ignore) return;
    if (how) told(how.first ? "whoever sent it " + how.first.shape + " and a port" : how.seat, a[0], "*", null, how.first && how.first.origin);
    else early.set(this, [...(early.get(this) || []), a[0]].slice(-20));       // said before the other end was given away: still read by whoever gets it
  });
  function handedOut(to, t, transfer) {
    const opts = t && typeof t === "object" ? t : null, target = opts ? opts.targetOrigin : t;
    if (text(target) !== "*") return;
    for (const p of (opts ? opts.transfer : transfer) || []) {
      const mine = twin.get(p);
      if (!mine || reach.has(mine)) continue;
      reach.set(mine, { seat: to });
      emit("port|" + to, { t: "port-given", to, stack: stack() });
      for (const d of early.get(mine) || []) told(to, d, "*");
    }
  }
  for (const c of [window.MessagePort, window.BroadcastChannel]) {
    const d = c && getDesc(c.prototype, "onmessage");
    if (d && d.set) defProp(c.prototype, "onmessage", { configurable: true, enumerable: true, get: d.get,
      set(v) { if (!quiet && typeof v === "function") noteHandler(v, "onmessage", this); return apply(d.set, this, [v]); } });
  }
  const om = getDesc(window, "onmessage");
  if (om && om.set) defProp(window, "onmessage", { configurable: true, enumerable: true, get: om.get,
    set(v) { if (typeof v === "function") noteHandler(v, "onmessage"); return apply(om.set, window, [v]); } });
  function noteHandler(fn, how, port) {
    const f = typeof fn === "function" ? fn : fn && typeof fn.handleEvent === "function" ? fn.handleEvent.bind(fn) : null;
    const src = f ? (typeof fn === "function" ? fn : fn.handleEvent).toString() : "", given = port && reach.get(port);
    const known = handlers.find((h) => h.given === fn && (!port || h.port === port) || given && given.first && h.port && h.src === src);      // it takes a new port from every message we send
    if (known) known.gone = false;
    if (!f || known || given && given.ignore) return;
    // Messages are tested in the main page only. A frame's own handler is a page to hunt by itself.
    if (window !== window.top) { emit("frame|" + location.href + src.slice(0, 300), { t: "frame-handler", url: S(location.href).slice(0, 2000), sandboxed: window.origin === "null" }); return; }
    handlers.push({ fn: f, src, given: fn, port });
    emit("handler|" + !!port + src.slice(0, 300), { t: "handler", index: handlers.length - 1, how, src: src.slice(0, 6000), stack: stack(), port: port ? port instanceof MessagePort ? "port" : "channel " + port.name : undefined });
  }

  // Real messages are the best examples of what a handler accepts.
  const heard = new Map();
  if (window === window.top) { quiet++; addL.call(window, "message", (e) => {
    let d = ""; try { d = typeof e.data === "string" ? e.data : stringify(e.data); } catch (x) {}
    const like = typeof e.data + d.replace(/\d+/g, "N").slice(0, 400);
    if (d && d.length < 20000 && !/zq[a-z]\d+x/.test(d) && !heard.has(like) && heard.size < 60) heard.set(like, rec({ data: e.data, origin: e.origin }));
  }, true); quiet--; }
  // Pretend a stranger framed or opened this page, and keep what the page tells them.
  if (C.watched && window === window.top) for (const to of ["parent", "opener"]) try {
    const w = rec({ closed: false, length: 0, focus() {}, close() {}, postMessage(d, t, given) { told(to, d, t); handedOut(to, t, given); } });
    defProp(window, to, { configurable: true, enumerable: true, writable: true, value: w });
  } catch (e) {}

  // Grow a message: call the handler, see which keys it reads, give it those keys, repeat.
  //
  // A message is described by a spec: leaf {path: value}, node {paths that are objects}, list {paths that are arrays},
  // text {paths whose object travels as JSON text}, coded {paths whose value travels as base64}, raw (the whole text).
  // mode says how it travels: object, json, query or raw, with "+base64" when the whole text is encoded.
  const wires = new Map();                  // text we sent -> [run, path], so code that parses it later is still recognised
  const markOf = new Map();                 // mark -> [run, path]
  const parsed = new WeakMap();             // a URLSearchParams built from our message -> run
  const realParse = JSON.parse, un64 = window.atob, to64 = (v) => window.btoa(unescape(encodeURIComponent(v)));
  const start = () => ({ leaf: { __proto__: null }, node: new Set(), list: new Set(), text: new Set(), coded: new Set(), raw: "", real: false });
  const copy = (a) => ({ leaf: { __proto__: null, ...a.leaf }, node: new Set(a.node), list: new Set(a.list), text: new Set(a.text), coded: new Set(a.coded), raw: a.raw, real: a.real });
  const pack = (a) => ({ leaf: rec(a.leaf), node: [...a.node], list: [...a.list], text: [...a.text], coded: [...a.coded], raw: a.raw, real: a.real });
  const unpack = (a) => ({ leaf: { __proto__: null, ...a.leaf }, node: new Set(a.node), list: new Set(a.list), text: new Set(a.text), coded: new Set(a.coded), raw: a.raw, real: a.real });
  JSON.parse = function (s, r) {
    if (typeof s === "string" && !quiet) {
      const at = wires.get(s);
      if (at && (at[1] || at[0].mode.startsWith("json"))) { at[0].json = true; return at[0].spec.real ? apply(realParse, this, arguments) : build(at[0].spec, at[1], at[0]); }
      want(s, "json");
    }
    return apply(realParse, this, arguments);
  };
  // Comparisons say what a value must look like. Hear them while messages are being tried.
  let listening = false, last = null;       // last: the run being handled now
  function want(value, how, arg) {
    if (!listening || quiet || typeof value !== "string" || value.length > 50000) return;
    const m = value.match(MARK);
    if (!m) {
      if (typeof arg === "string" && arg.length > 2 && value.length > 3 && last && (value === last.from || last.from.endsWith("//" + value))) last.origins.push([how, arg, value !== last.from]);
      return;
    }
    if (typeof arg === "string" && (!arg || arg.length > 200 || /zq[a-z]\d+x/.test(arg))) return;
    const at = markOf.get(m[0]);
    if (at) at[0].wants.set(how + "|" + at[1] + "|" + (arg || ""), [at[1], how, arg]);
  }
  function listen() {
    if (listening) return;
    listening = true;
    for (const [p, how] of [["startsWith", "start"], ["endsWith", "end"], ["includes", "in"], ["indexOf", "in"], ["split", "split"]]) {
      const f = String.prototype[p];
      defProp(String.prototype, p, { value: { [p](...a) { if (typeof a[0] === "string") want(typeof this === "string" ? this : S(this), how, a[0]); return apply(f, this, a); } }[p] });
    }
    window.atob = function (v) { want(text(v), "base64"); return apply(un64, window, arguments); };
    const Q = window.URLSearchParams;
    window.URLSearchParams = new Proxy(Q, { construct(t, a, n) {
      const o = construct(t, a, n);
      if (typeof a[0] === "string" && !quiet) { const at = wires.get(a[0]) || wires.get(a[0].replace(/^[?#]/, "")); if (at && at[0].mode.startsWith("query")) parsed.set(o, at[0]); else want(a[0], "query"); }
      return o; } });
    for (const p of ["get", "getAll", "has"]) wrapFn(Q.prototype, p, function (a) { const run = parsed.get(this); if (run && !(a[0] in run.spec.leaf)) run.reads.add(text(a[0])); });
  }
  function build(spec, path, run) {
    const at = (k) => (path ? path + "." : "") + k;
    return new Proxy({}, {
      get(t, k) {
        if (typeof k === "symbol") { if (k === Symbol.toPrimitive) run.asString = true; return undefined; }
        if (k === "toString" || k === "valueOf") { run.asString = true; return () => run.wire; }
        if (k === "toJSON" || k === "then" || k === "constructor" || k === "hasOwnProperty") return Object.prototype[k];
        const p = at(k);
        if (spec.text.has(p)) { const w = stringify(plain(spec, p)); wires.set(w, [run, p]); return w; }
        if (p in spec.leaf) return spec.coded.has(p) ? to64(spec.leaf[p]) : spec.leaf[p];
        if (spec.node.has(p)) return build(spec, p, run);
        run.reads.add(p);
        return undefined;
      },
      has(t, k) { const p = at(S(k)); if (p in spec.leaf || spec.node.has(p)) return true; run.reads.add(p); return false; },
      ownKeys() { const o = new Set(); for (const p of [...keysOf(spec.leaf), ...spec.node]) if (!path || p.startsWith(path + ".")) o.add((path ? p.slice(path.length + 1) : p).split(".")[0]); return [...o]; },
      getOwnPropertyDescriptor(t, k) { const p = at(S(k)); return p in spec.leaf || spec.node.has(p) ? rec({ configurable: true, enumerable: true, value: this.get(t, k) }) : undefined; } });
  }
  // Who sent it. A stranger's window is never this page's own window, and that is what a careful handler checks.
  // "parent": the page that frames this one. "opener": the page that opened it. "top" can't be faked, so it is this window.
  // "frame:N": a frame inside this page, which a site that frames this page can send somewhere else.
  // "sandbox": this page opened from a sandboxed frame, where its own origin is "null" as well.
  const windows = { __proto__: null };
  for (const seat of ["stranger", "parent", "opener"]) windows[seat] = rec({ postMessage(d, t) { told("whoever sent it " + (asked || "a message"), d, t, null, last && last.from); }, closed: false, length: 0 });
  let asked = "";
  windows.top = window;
  const frames = () => { quiet++; try { return [...apply(qsa, document, ["iframe,frame"])]; } finally { quiet--; } };
  function seated(ev, seat, saw) {
    const w = /^frame:/.test(seat) ? (frames()[+seat.slice(6)] || {}).contentWindow : windows[seat];
    defProp(ev, "source", { get: () => { if (saw) saw(); return w || windows.stranger; } });
    return ev;
  }
  function sit(seat) {          // make window.parent or window.opener that same window; returns the way back
    if (seat === "sandbox") { const o = getDesc(window, "origin"); defProp(window, "origin", { configurable: true, enumerable: true, value: "null", writable: true }); return () => { if (o) defProp(window, "origin", o); }; }
    if (seat !== "parent" && seat !== "opener") return () => {};
    const was = getDesc(window, seat);
    try { defProp(window, seat, { configurable: true, enumerable: true, value: windows[seat], writable: true }); } catch (e) {}
    return () => { try { was ? defProp(window, seat, was) : delete window[seat]; } catch (e) {} };
  }
  // The spec as an ordinary value. ``under`` gives only that part of it.
  function plain(spec, under) {
    const o = {};
    const put = (p, v) => { const ks = p.split("."); let c = o; ks.slice(0, -1).forEach((k) => { c = c[k] = typeof c[k] === "object" && c[k] || {}; }); c[ks[ks.length - 1]] = v; };
    for (const p of spec.node) put(p, spec.list.has(p) ? [] : {});
    for (const p of keysOf(spec.leaf)) put(p, spec.coded.has(p) ? to64(spec.leaf[p]) : spec.leaf[p]);
    const get = (p) => p.split(".").reduce((c, k) => c && c[k], o);
    for (const p of [...spec.text].sort((a, b) => b.length - a.length)) if (!under || p !== under && p.startsWith(under + ".")) put(p, stringify(get(p) || {}));
    return under ? get(under) || {} : spec.list.has("") ? keysOf(o).map((k) => o[k]) : o;
  }
  function wireOf(spec, mode) {
    const how = mode.split("+")[0];
    let w = how === "raw" ? spec.raw : how === "query" ? new URLSearchParams(rec(spec.leaf)).toString() : stringify(plain(spec));
    return [w, mode.endsWith("+base64") ? to64(w) : w];
  }
  // A real message taken apart, so one field can change while the rest stays as the handler expects it.
  function takeApart(data) {
    const flat = (v, path, a) => {
      if (v && typeof v === "object") { a.node.add(path); if (Array.isArray(v)) a.list.add(path); for (const k of keysOf(v)) flat(v[k], path ? path + "." + k : k, a); if (!path) a.node.delete(""); return; }
      if (typeof v === "string" && /^\s*[[{]/.test(v)) try { const inner = realParse(v); if (inner && typeof inner === "object") { a.text.add(path); return flat(inner, path, a); } } catch (e) {}
      const clear = typeof v === "string" && decoded(v);
      if (clear) a.coded.add(path);
      a.leaf[path] = clear || v;
    };
    const a = start(); a.real = true;
    if (typeof data !== "string") { flat(data, "", a); return [a, "object"]; }
    for (const [v, tail] of [[data, ""], [decoded(data), "+base64"]]) {
      if (!v) continue;
      try { const o = realParse(v); if (o && typeof o === "object") { flat(o, "", a); return [a, "json" + tail]; } } catch (e) {}
      if (/^[\w.[\]%-]{1,40}=[^=&]*(&[\w.[\]%-]{1,40}=[^=&]*)*$/.test(v)) { for (const [k, x] of new URLSearchParams(v)) a.leaf[k] = x; return [a, "query" + tail]; }
      if (tail) { a.raw = v; return [a, "raw" + tail]; }
    }
    a.raw = data;
    return [a, "raw"];
  }
  function decoded(v) {
    if (v.length < 12 || v.length % 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(v)) return "";
    try { const o = un64.call(window, v); return /^[\x20-\x7e\s]+$/.test(o) ? o : ""; } catch (e) { return ""; }
  }
  // An event as the page would get it. Asked for its ports, it has one, as a stranger's message can.
  function eventFor(h, data, origin, seat, run) {
    const ev = new MessageEvent("message", rec({ data: null }));
    defProp(ev, "data", { get: () => data });
    if (h.port) return /\bisTrusted\b/.test(h.src) ? trusted(ev) : ev;
    defProp(ev, "origin", { get: () => { run.origin = true; return origin; } });
    let ports = null;
    if (Channel) defProp(ev, "ports", { get: () => {
      if (!ports) { const c = new Channel(); reach.set(c.port2, run.first ? { seat, first: run.first } : { ignore: true }); ports = [c.port2]; h.tookPort = true; }
      return ports; } });
    seated(ev, seat, () => { run.source = true; });
    return /\bisTrusted\b/.test(h.src) ? trusted(ev) : ev;
  }
  function fire(h, spec, origin, mode, seat) {
    const [wire, sent] = mode === "object" ? [null, null] : wireOf(spec, mode);
    const run = { reads: new Set(), wants: new Map(), origins: [], spec, mode, wire, from: origin, origin: false, source: false, json: false, asString: false, threw: null };
    if (wire !== null) wires.set(wire, [run, ""]);
    for (const [p, v] of mode.startsWith("raw") ? [["", spec.raw]] : keysOf(spec.leaf).map((p) => [p, spec.leaf[p]])) for (const m of text(v).match(MARK) || []) markOf.set(m, [run, p]);
    const data = mode === "object" ? spec.real ? plain(spec) : build(spec, "", run) : sent;
    run.first = { handler: handlers.indexOf(h), origin, seat, mode, spec: pack(spec), shape: (wire === null ? stringify(plain(spec)) : sent).replace(MARK, "x").slice(0, 300) };
    last = run;
    try { h.fn.call(h.port || window, eventFor(h, data, origin, seat, run)); } catch (e) { run.threw = S(e && e.message).slice(0, 120); }
    return run;
  }
  const AGAIN = 250;
  const soon = (ms) => new Promise((r) => later(r, ms));
  const usual = new Set(Object.getOwnPropertyNames(String.prototype).concat(Object.getOwnPropertyNames(Array.prototype)));
  // C.messages: {literals: {handler index: [...]}, origins: [...], budget}
  defProp(window, "__nxmessages", { value: async (cfg) => {
    let serial = 0;
    const M = parse(cfg);
    listen();
    const examples = [...heard.values()].map((m) => takeApart(m.data));
    for (const [hi, h] of handlers.entries()) {
      if (h.gone) continue;
      // A line nobody outside can speak on is the page talking to itself.
      const way = h.port && (reach.get(h.port) || (h.port instanceof MessagePort ? null : { seat: "stranger", channel: h.port.name }));
      if (h.port && !way) { emit(null, { t: "message-summary", handler: hi, verdicts: [], own: true }); continue; }
      const via = way ? { first: way.first, channel: way.channel, src: h.src.slice(0, 300) } : undefined;
      const lits = M.literals[hi] || way && way.first && M.literals[way.first.handler] || [];
      const all = [];
      const seats = [way ? way.seat : "stranger"];
      const mark = () => "zqm" + (hi * 100000 + ++serial) + "x<zqi>";
      for (const seat of seats) {
      const origins = way ? [way.first ? way.first.origin : way.channel !== undefined ? M.origins[1] : M.origins[0]] : seat === "sandbox" ? ["null"] : [...M.origins, ...(M.lookalikes[hi] || [])];
      const verdicts = [], back = sit(seat);
      for (const origin of origins) {
        // A handler that never looks at the origin, or already lets a stranger in, has no check to fool.
        // One that turns both away may still trust some other host, so it gets the look-alikes.
        const [stranger, own] = verdicts;
        if (stranger && !stranger.sawOrigin) break;
        if (own && stranger.best > 0 && own.best <= stranger.best) break;
        const shapesSeen = [], read = new Set(), wanted = new Set();
        let spent = 0, best = 0, sawOrigin = false, sawSource = false, left = 0;
        const queue = [], slow = [], runs = [];     // shapes that reached new code go first
        const begin = () => { for (const mode of ["object", "json", "raw"]) queue.push([start(), mode]); };
        begin();
        for (const l of lits.slice(0, 15)) { const a = start(); a.raw = l; slow.push([a, "raw"]); }       // "hello" may be the whole message
        let patient = false, waited = 0, counted = false;
        const tried = new Set();
        // Each text in a real message becomes ours, first in its place and then behind what was there.
        for (const [like, mode] of examples) {
          const spots = mode.startsWith("raw") ? [""] : keysOf(like.leaf).filter((p) => typeof like.leaf[p] === "string");
          for (const p of spots) for (const way of ["x", "+x", "x+"]) {
            const a = copy(like), was = p || !mode.startsWith("raw") ? a.leaf[p] : a.raw, v = way === "x" ? "zqm0x<zqi>" : way === "+x" ? was + "zqm0x<zqi>" : "zqm0x<zqi>" + was;
            if (mode.startsWith("raw")) a.raw = v; else a.leaf[p] = v;
            (way === "x+" ? slow : queue).push([a, mode]);
          }
          shapesSeen.push(like);
        }
        // What one run asked for, turned into the next things to send.
        const harvest = (r) => {
          const { run, spec, mode } = r, kind = mode.split("+")[0];
          const depth = keysOf(spec.leaf).length + spec.node.size;
          best = Math.max(best, depth + run.reads.size);
          sawOrigin = sawOrigin || run.origin; sawSource = sawSource || run.source;
          for (const [how, arg, host] of run.origins.splice(0)) {
            const bare = arg.replace(/^https?:\/\//, "").replace(/^\.|\/.*$/g, "");
            for (const o of how === "end" ? ["https://zq" + bare] : how === "start" ? [(host || !/^http/.test(arg) ? "https://" + bare : arg.replace(/\/$/, "")) + ".zq-attacker.invalid"] : how === "in" ? ["https://" + bare + ".zq-attacker.invalid"] : [])
              if (/^https?:\/\/[\w.-]+$/.test(o) && !origins.includes(o)) origins.push(o);
          }
          for (const [key, [path, how, arg]] of run.wants) {
            if (wanted.has(mode + key)) continue;
            wanted.add(mode + key);
            const next = (edit, m) => { const a = copy(spec); if (edit(a) !== false) queue.push([a, m || mode]); };
            if (how === "base64" && !path) { if (!mode.includes("+")) for (const m of ["raw", "json", "query"]) queue.push([start(), m + "+base64"]); }
            else if (how === "query" && !path) queue.push([start(), "query" + mode.slice(kind.length)]);
            else if (how === "json" && !path) { if (kind !== "json") queue.push([start(), "json" + mode.slice(kind.length)]); }
            else if (how === "json") next((a) => { delete a.leaf[path]; a.node.add(path); a.text.add(path); });
            else if (how === "base64") next((a) => { a.coded.add(path); });
            else if (arg) {
              const now = kind === "raw" ? spec.raw : spec.leaf[path];       // keep what an earlier check asked for
              const forms = how === "start" ? [arg + now] : how === "end" ? [now + arg] : how === "in" ? [now + arg, arg + now]
                : arg.length < 6 ? ["zqm0x<zqi>" + arg + "zqm0x<zqi>", ...lits.slice(0, 25).map((l) => l + arg + "zqm0x<zqi>")] : [];
              for (const v of forms) next((a) => { if (kind === "raw") a.raw = v; else a.leaf[path] = v; });
              // "Does it contain <?" asks a list a different question: is one of its items exactly that. Written as HTML it is text again.
              if (how === "in" && kind !== "query" && path && !spec.list.has(path.replace(/\.0$/, ""))) next((a) => { delete a.leaf[path]; a.node.add(path); a.list.add(path); a.leaf[path + ".0"] = "zqm0x<zqi>"; a.real = true; });
              if (how === "in" && /^[<>]$/.test(arg)) next((a) => { if (kind === "raw") a.raw = "zqm0x"; else a.leaf[path] = "zqm0x"; });
            }
          }
          if (spec.real || mode.startsWith("json") && !run.json || depth > 7) return;
          // Everything newly read becomes a mark, a known literal, or a nested object.
          const fresh = [...run.reads].filter((p) => p.split(".").length <= 5 && !(p in spec.leaf) && !spec.node.has(p) && !(p.includes(".") && usual.has(p.split(".").pop())) && !r.done.has(p));
          if (!fresh.length) return;
          fresh.forEach((p) => r.done.add(p));
          const news = fresh.some((p) => !read.has(mode + p));
          fresh.forEach((p) => read.add(mode + p));
          const grow = (edit) => { const a = copy(spec); edit(a); (news ? queue : slow).push([a, mode]); };
          grow((a) => fresh.forEach((p) => { a.leaf[p] = "zqm0x<zqi>"; }));
          for (const p of fresh) {
            if (fresh.length > 1) grow((a) => { a.leaf[p] = "zqm0x<zqi>"; });
            for (const l of lits) grow((a) => { a.leaf[p] = l; });
            if (kind === "query") continue;
            grow((a) => { a.node.add(p); });
            grow((a) => { a.leaf[p] = true; });
          }
        };
        for (;;) {
          if (!queue.length && !slow.length) {     // some handlers do their work a little later; give them that long, once
            const before = runs.reduce((n, r) => n + r.run.reads.size + r.run.wants.size, 0);
            await soon(130);
            if (runs.reduce((n, r) => n + r.run.reads.size + r.run.wants.size, 0) > before) for (const r of runs) harvest(r);
            if (!queue.length && !slow.length && !best && !counted && runs.some((r) => r.run.json)) {      // it may only look at every so many messages
              counted = true;
              for (let i = 0, end = Date.now() + 400; i < AGAIN && Date.now() < end; i++) { const r = { run: fire(h, start(), origin, "json", seat), spec: start(), mode: "json", done: new Set() }; if (r.run.reads.size) { runs.push(r); harvest(r); break; } }
            }
            if (!queue.length && !slow.length && !best && !patient) { patient = true; tried.clear(); begin(); }     // or only at the newest one, a moment later
            if (!queue.length && !slow.length) break;
          }
          if (spent >= M.budget) { left = queue.length + slow.length; break; }
          const [spec, mode] = queue.shift() || slow.shift();
          const sig = mode + (stringify(spec.leaf) + spec.raw).replace(MARK, "*") + [...spec.node] + "|" + [...spec.text] + "|" + [...spec.coded] + spec.real;
          if (tried.has(sig)) continue;
          tried.add(sig);
          if (mode === "object" && !spec.real) shapesSeen.push(spec);
          const fresh = (v) => v.replace(/zqm\d+x(<zqi>)?/g, (_, tag) => tag ? mark() : mark().slice(0, -5));
          if (mode.startsWith("raw")) spec.raw = spec.raw ? fresh(spec.raw) : mark();
          for (const p of keysOf(spec.leaf)) if (typeof spec.leaf[p] === "string") spec.leaf[p] = fresh(spec.leaf[p]);
          spent++;
          const marks = (stringify(spec.leaf) + spec.raw).match(/zqm\d+x/g) || [];
          const shape = mode.startsWith("raw") ? spec.raw : mode === "object" ? stringify(plain(spec)) : wireOf(spec, mode)[0];
          if (marks.length) emit(null, { t: "message", handler: hi, origin, seat, mode, marks, spec: pack(spec), shape: shape.slice(0, 1500), via });
          asked = shape.slice(0, 300);
          const r = { run: fire(h, spec, origin, mode, seat), spec, mode, done: new Set() };
          runs.push(r);
          if (patient && waited++ < 40) await soon(90);
          await null; await null; await null;       // promises the handler left behind run now, while this message is still the latest
          harvest(r);
        }
        // Some handlers only act on every hundredth message. Say the fullest ones again, many times.
        const mine = runs.filter((r) => /zqm\d+x/.test(stringify(r.spec.leaf) + r.spec.raw));
        if (best && !mine.some((r) => (stringify(r.spec.leaf) + r.spec.raw).match(MARK).some((m) => out.has(m)))) for (const mode of ["object", "json", "raw"]) {
          const r = mine.filter((x) => x.mode === mode).sort((x, y) => keysOf(y.spec.leaf).length - keysOf(x.spec.leaf).length)[0];
          const end = Date.now() + 400;
          for (let i = 0; r && i < AGAIN && Date.now() < end; i++) fire(h, r.spec, origin, mode, seat);
          for (const m of r ? (stringify(r.spec.leaf) + r.spec.raw).match(MARK) : []) if (out.has(m)) emit(null, { t: "message-again", mark: m, times: AGAIN });
        }
        // Send every shape again with a __proto__ key at each level: does the handler merge it?
        const poison = (o, v) => { for (const k of keysOf(o)) if (o[k] && typeof o[k] === "object") poison(o[k], v);
          defProp(o, "__proto__", { value: { zqpolluted: v }, enumerable: true, configurable: true, writable: true }); return o; };
        for (const spec of shapesSeen) {
          const value = "zqmsg" + hi + "_" + origins.indexOf(origin), o = poison(plain(spec), value), wire = stringify(o);
          for (const mode of ["object", "json"]) {
            probing = { handler: hi, origin, seat, mode, shape: wire.slice(0, 4000), via };
            try { h.fn.call(h.port || window, eventFor(h, mode === "json" ? wire : o, origin, seat, {})); } catch (e) {}
          }
        }
        probing = null;
        verdicts.push({ origin, seat, spent, best, left, sawOrigin, sawSource });
      }
      back();
      all.push(...verdicts);
      // It looked at who sent the message, so ask again as the windows an attacker can really be.
      if (seat === "stranger" && verdicts.some((v) => v.sawSource)) seats.push("parent", "opener", ...(/\btop\b/.test(h.src) ? ["top"] : []), ...frames().slice(0, 8).map((_f, i) => "frame:" + i));
      if (seat === "stranger" && verdicts.some((v) => v.sawOrigin) && /(?:window|self|globalThis)\s*\.\s*origin|[=!(,]\s*origin\b/.test(h.src + (M.near[hi] || ""))) seats.push("sandbox");
      }
      if (h.tookPort) await soon(60);        // it may start listening on our port a moment later
      emit(null, { t: "message-summary", handler: hi, verdicts: all });
    }
    return handlers.length;
  } });

  // One exact message, the way a real attacker page would send it.
  defProp(window, "__nxsend", { value: async (cfg) => {
    const M = parse(cfg), first = M.via && M.via.first;
    let h = handlers[M.handler];
    stage = "message";
    sit(M.seat);
    if (first) {        // the message that hands over our port, then ours on that port
      const from = handlers[first.handler], before = handlers.length;
      if (!from) return false;
      fire(from, unpack(first.spec), first.origin, first.mode, first.seat);
      for (let i = 0; i < 20 && !(h = handlers.slice(before).find((x) => x.port && x.src.startsWith(M.via.src))); i++) await soon(25);
    }
    if (!h) return false;
    let data = M.data;
    if (M.spec) {
      const spec = unpack(M.spec), put = (v) => typeof v === "string" ? v.replace(/zqm\d+x(?:<zqi>)?/g, (m) => m.replace("<zqi>", "") === M.mark ? M.text : "x") : v;
      spec.raw = put(spec.raw);
      for (const p of keysOf(spec.leaf)) spec.leaf[p] = put(spec.leaf[p]);
      data = M.mode === "object" ? plain(spec) : wireOf(spec, M.mode)[1];
      emit(null, { t: "sent", data: M.mode === "object" ? stringify(data) : data });
    } else if (M.mode === "object") data = parse(M.data);
    for (let i = 0; i < (M.times || 1); i++) h.fn.call(h.port || window, eventFor(h, data, M.origin, M.seat || "stranger", {}));
    return true;
  } });

  // Paste and drop: rich text copied from an attacker's page is attacker HTML.
  defProp(window, "__nxpaste", { value: (html) => {
    stage = "paste";
    const targets = new Set(drops.map((d) => d[1]).map((t) => t === window ? document : t));
    quiet++; const boxes = apply(qsa, document, ["[contenteditable],textarea,input:not([type=hidden])"]); quiet--;
    for (const b of boxes) targets.add(b);
    let n = 0;
    for (const t of targets) for (const type of ["paste", "drop"]) {
      try {
        const dt = new DataTransfer(); dt.setData("text/html", html); dt.setData("text/plain", html);
        const el = t === document ? document.body : t;
        if (el && el.focus) el.focus();
        el.dispatchEvent(type === "paste" ? new ClipboardEvent("paste", rec({ clipboardData: dt, bubbles: true, cancelable: true }))
          : new DragEvent("drop", rec({ dataTransfer: dt, bubbles: true, cancelable: true })));
        n++;
      } catch (e) {}
    }
    return n;
  } });
  // File names are attacker text whenever the victim opens a file someone sent them.
  defProp(window, "__nxfiles", { value: (name) => {
    stage = "file";
    quiet++; const inputs = apply(qsa, document, ["input[type=file]"]); quiet--;
    for (const i of inputs) try {
      const dt = new DataTransfer(); dt.items.add(new File(["zq"], name, rec({ type: "image/png" })));
      i.files = dt.files;
      for (const e of ["input", "change"]) i.dispatchEvent(new Event(e, rec({ bubbles: true })));
    } catch (e) {}
    return inputs.length;
  } });
  // Nothing here reaches a server, so it is safe to press everything.
  defProp(window, "__nxclick", { value: async (ms) => {
    stage = "click";
    const stop = (e) => { const a = e.target && e.target.closest && e.target.closest("a[href]"); quiet++; const h = a && apply(attrGet, a, ["href"]); quiet--; if (a && !isCode(h) && !text(h).startsWith("#")) e.preventDefault(); };
    quiet++; addL.call(document, "click", stop, true);
    // Attacker markup can add fields to a form, and some code turns field names into object keys.
    for (const form of apply(qsa, document, ["form"])) for (const [name, value] of C.formNames || []) {
      const i = document.createElement("input"); i.type = "hidden"; i.name = name; i.value = value; form.append(i);
    }
    quiet--;
    const done = new Set(), end = Date.now() + ms;
    let pressed = 0, skipped = 0;
    const order = (l) => C.typed ? [...l].sort((x, y) => /^(INPUT|TEXTAREA)$/.test(y.nodeName) - /^(INPUT|TEXTAREA)$/.test(x.nodeName) || (x.type === "submit") - (y.type === "submit")) : l;
    for (let round = 0; round < 3; round++) {
      quiet++; const all = [...apply(qsa, document, ["button,input:not([type=hidden]):not([type=file]),[role=button],[role=tab],[role=menuitem],summary,[onclick],a,area,svg a,select,textarea,[aria-haspopup],[data-toggle],label"])];
      // Plenty of buttons are plain boxes: anything with its own click handler, or that shows a hand cursor.
      const listed = new Set(all);
      for (const el of clickers) if (el.isConnected && !listed.has(el)) { listed.add(el); all.push(el); }
      for (const el of apply(qsa, document, ["div,span,li,td,img,svg,p,section"])) try {
        if (!listed.has(el) && getComputedStyle(el).cursor === "pointer" && getComputedStyle(el.parentElement).cursor !== "pointer") all.push(el);
      } catch (e) {}
      quiet--;
      for (const el of order(all)) {
        quiet++; const live = isCode(apply(attrGet, el, ["href"]) || apply(attrGet, el, ["xlink:href"]) || "");
        const key = [el.nodeName, apply(attrGet, el, ["class"]), el.id, el.type || "", el.name || "", live, (el.textContent || "").trim().slice(0, 30)].join("|"); quiet--;
        if (done.has(key)) continue;
        if (Date.now() > end) { skipped++; continue; }
        done.add(key);
        quiet++; const said = (apply(attrGet, el, ["aria-label"]) || (el.textContent || "").trim().replace(/\s+/g, " ") || apply(attrGet, el, ["placeholder"]) || apply(attrGet, el, ["title"]) || el.id || "").slice(0, 40);
        press = `${el.nodeName.toLowerCase()}${said ? ` "${said}"` : ""}`; quiet--;
        try {
          for (const e of ["mouseover", "mouseenter", "focus"]) el.dispatchEvent(new MouseEvent(e, rec({ bubbles: true })));
          if (el.click) el.click(); else el.dispatchEvent(new MouseEvent("click", rec({ bubbles: true, cancelable: true })));
          pressed++;
          if (/^(INPUT|SELECT|TEXTAREA)$/.test(el.nodeName) && !/^(submit|button|image|reset)$/i.test(el.type || "")) {
            if (C.typed && !/^(checkbox|radio|range|color|date|month|week|time|datetime-local)$/i.test(el.type || "") && el.nodeName !== "SELECT") {
              quiet++; el.value = C.typed; quiet--;
              for (const e of ["keydown", "keypress", "keyup"]) el.dispatchEvent(new KeyboardEvent(e, rec({ bubbles: true, key: "x" })));
            } else if (!el.value && /^(text|search|number|email|url|tel|textarea)$/i.test(el.type || "")) { quiet++; el.value = el.type === "email" ? "zq@zq.invalid" : el.type === "url" ? "https://zq.invalid/" : "1"; quiet--; }
            for (const e of ["input", "change"]) el.dispatchEvent(new Event(e, rec({ bubbles: true })));
            if (!/^(checkbox|radio|range|color|SELECT)$/i.test(el.type || el.nodeName) && el.nodeName !== "SELECT")
              for (const e of ["keydown", "keypress", "keyup"]) el.dispatchEvent(new KeyboardEvent(e, rec({ bubbles: true, cancelable: true, key: "Enter", code: "Enter", keyCode: 13, which: 13 })));
          }
        } catch (e) {}
        await new Promise((r) => later(r, 15));
      }
    }
    // Forms with no button to press.
    quiet++; const forms = [...apply(qsa, document, ["form"])].filter((f) => !f.querySelector("button,[type=submit]")); quiet--;
    for (const f of forms) try { f.requestSubmit(); pressed++; await new Promise((r) => later(r, 15)); } catch (e) {}
    return stringify({ pressed, skipped });
  } });

  // End of run: which marks became real elements, and how alive the page is.
  defProp(window, "__nxend", { value: () => {
    quiet++;
    try {
      const raw = new Set(), shown = new Set(), math = new Set(), kept = {};
      let nodes = 0;
      const walk = (root) => {
        for (const n of root.querySelectorAll("*")) {
          nodes++;
          if (n.nodeName === "ZQI") raw.add(n.id);
          const kid = apply(attrGet, n, ["data-zqkeep"]) || apply(attrGet, n, ["title"]);
          const whose = kid && /^zqk(\d+)$/.exec(kid);
          if (whose) (kept[whose[1]] = kept[whose[1]] || {})[n.nodeName.toLowerCase()] = [...n.attributes].map((a) => a.name);
          if (n.shadowRoot) walk(n.shadowRoot);
        }
      };
      if (document.documentElement) walk(document);
      const t = document.body ? document.body.innerText || "" : "";
      for (const m of t.match(/zq[a-z]\d+x1337/g) || []) math.add(m.slice(0, -4));
      for (const m of t.match(MARK) || []) shown.add(m);
      return stringify({ nodes, raw: [...raw], shown: [...shown], math: [...math], kept, handlers: handlers.length,
        stacks: { angular: !!(window.angular && window.angular.version) && window.angular.version.full, vue: !!window.Vue && (window.Vue.version || true),
          alpine: !!window.Alpine && (window.Alpine.version || true), htmx: !!window.htmx && (window.htmx.version || true), knockout: !!window.ko && (window.ko.version || true),
          jquery: !!(window.jQuery && window.jQuery.fn) && window.jQuery.fn.jquery, dompurify: !!purify && (purify.version || true), stimulus: !!window.Stimulus,
          handlebars: !!window.Handlebars && window.Handlebars.VERSION, lodash: !!(window._ && window._.VERSION) && window._.VERSION, gtm: !!window.google_tag_manager } });
    } finally { quiet--; }
  } });
})(__NX_CONFIG__);
