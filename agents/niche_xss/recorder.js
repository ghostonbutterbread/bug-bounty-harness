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
  const defProp = Object.defineProperty, getDesc = Object.getOwnPropertyDescriptor;
  const keysOf = Object.keys, apply = Reflect.apply, construct = Reflect.construct;
  const later = window.setTimeout.bind(window);
  const attrGet = Element.prototype.getAttribute, attrSet = Element.prototype.setAttribute;
  const qsa = Document.prototype.querySelectorAll;
  // A record with no prototype, so planted Object.prototype values never leak into it.
  const rec = (o) => { const r = { __proto__: null }; for (const k of keysOf(o)) r[k] = o[k]; return r; };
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
  const text = (v) => { try { return typeof v === "string" ? v : S(v); } catch (e) { return ""; } };

  // ---------------------------------------------------------------- 1. sinks
  let stage = "load", press = "";   // press: the last thing we clicked
  let lastRead = null;              // the planted option the page read last, so an error can name its cause
  let probing = null;               // the message being sent, while we look for one that pollutes
  const cleaned = [];               // sanitizer outputs that carried a mark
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
  function sink(kind, name, value, extra) {
    if (quiet) return;
    const v = text(value);
    const marks = v.match(MARK) || (C.watch && v.includes(C.watch) ? [C.watch] : null);
    if (!marks) return;
    const all = new Set(marks);
    // Guessed parameter names: a sink holding many of them only copied the whole address.
    if (all.size > 3 && marks[0].startsWith("zqu")) return;
    const at = stack();
    for (const m of all) {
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
      emit([kind, name, m, html, at.split("\n")[0]].join("|"), {
        t: "sink", kind, name, mark: m, html, stage, press: press || undefined, edited,
        start: v.trimStart().startsWith(m), template: v.includes(m + "1337") || undefined,
        near: v.slice(Math.max(0, i - 70), i + 110), stack: at, ...(extra || {}) });
    }
  }
  function wrapSetter(obj, prop, kindOf, name) {
    const d = obj && getDesc(obj, prop);
    if (!d || !d.set || !d.configurable) return;
    defProp(obj, prop, { configurable: true, enumerable: d.enumerable, get: d.get,
      set: function (v) {
        const k = typeof kindOf === "function" ? kindOf(this) : kindOf;
        if (k) sink(k, name || obj.constructor.name + "." + prop, v);
        return apply(d.set, this, [v]);
      } });
  }
  function wrapFn(obj, prop, before) {
    const f = obj && obj[prop];
    if (typeof f !== "function") return;
    const w = { [prop](...a) { try { before.call(this, a); } catch (e) {} return apply(f, this, a); } }[prop];
    try { defProp(w, "toString", { value: () => f.toString(), enumerable: false }); } catch (e) {}
    const d = getDesc(obj, prop);
    try { defProp(obj, prop, { configurable: true, writable: true, enumerable: d ? d.enumerable : false, value: w }); } catch (e) {}
  }
  const inScript = (n) => n && n.nodeName === "SCRIPT" ? "js" : n && n.nodeName === "STYLE" ? "css" : null;
  for (const [o, p] of [[Element.prototype, "innerHTML"], [Element.prototype, "outerHTML"],
    [window.ShadowRoot && ShadowRoot.prototype, "innerHTML"]])
    wrapSetter(o, p, (n) => inScript(n) || "html");
  wrapSetter(HTMLIFrameElement.prototype, "srcdoc", "html");
  wrapSetter(HTMLScriptElement.prototype, "text", "js");
  wrapSetter(HTMLScriptElement.prototype, "src", "script-url");
  wrapSetter(Node.prototype, "textContent", inScript, "script text");
  wrapSetter(HTMLElement.prototype, "innerText", inScript, "script text");
  for (const [o, p] of [[HTMLAnchorElement, "href"], [HTMLAreaElement, "href"], [HTMLFormElement, "action"],
    [HTMLButtonElement, "formAction"], [HTMLInputElement, "formAction"], [HTMLIFrameElement, "src"], [window.HTMLFrameElement || HTMLIFrameElement, "src"],
    [HTMLEmbedElement, "src"], [HTMLObjectElement, "data"], [HTMLBaseElement, "href"]])
    wrapSetter(o.prototype, p, "url");
  wrapSetter(HTMLLinkElement.prototype, "href", (n) => /stylesheet|preload|import/i.test(n.rel) ? "css-url" : null);
  wrapFn(Element.prototype, "insertAdjacentHTML", (a) => sink("html", "insertAdjacentHTML", a[1]));
  for (const p of ["setHTMLUnsafe"]) wrapFn(Element.prototype, p, (a) => sink("html", p, a[0]));
  wrapFn(Range.prototype, "createContextualFragment", (a) => sink("html", "createContextualFragment", a[0]));
  for (const p of ["write", "writeln"]) wrapFn(Document.prototype, p, (a) => sink("html", "document." + p, a.join("")));
  wrapFn(window, "eval", (a) => sink("js", "eval", a[0]));
  wrapFn(window, "open", (a) => {
    sink("url", "window.open", a[0]);
    if (/^\s*javascript:/i.test(text(a[0]))) a[1] = "_self";    // run it here, where we can see it and CSP still applies
  });
  for (const p of ["setTimeout", "setInterval"])
    wrapFn(window, p, (a) => { if (typeof a[0] === "string") sink("js", p + "(string)", a[0]); });
  try {
    const F = window.Function;
    window.Function = new Proxy(F, {
      apply(t, self, a) { sink("js", "Function()", a.join(",")); return apply(t, self, a); },
      construct(t, a, n) { sink("js", "new Function()", a.join(",")); return construct(t, a, n); } });
    defProp(F.prototype, "constructor", { value: window.Function, configurable: true, writable: true });
  } catch (e) {}
  for (const c of ["Worker", "SharedWorker"]) if (window[c])
    window[c] = new Proxy(window[c], { construct(t, a, n) { sink("script-url", "new " + c, a[0]); return construct(t, a, n); } });
  if (navigator.serviceWorker) wrapFn(ServiceWorkerContainer.prototype, "register", (a) => {
    sink("script-url", "serviceWorker.register", a[0]);
    emit("sw|" + text(a[0]), { t: "worker", url: text(a[0]) }); });
  wrapFn(CSSStyleSheet.prototype, "insertRule", (a) => sink("css", "insertRule", a[0]));
  wrapFn(CSSStyleSheet.prototype, "replaceSync", (a) => sink("css", "replaceSync", a[0]));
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
  // The location object can't be patched. Watch where it is sent, and stay on the page.
  if (window.navigation) navigation.addEventListener("navigate", (e) => {
    if (e.navigationType === "traverse") return;
    if (e.navigationType === "reload") { if (C.hold && e.cancelable) e.preventDefault(); return; }    // some pages reload forever
    const to = e.destination.url;
    if (e.hashChange) return;
    const again = to.split(/[?#]/)[0] === location.href.split(/[?#]/)[0];     // a reload or a form sent to itself, not somewhere we chose
    if (!e.destination.sameDocument) {
      const path = to.replace(/^[a-z]+:\/\/[^/]*/i, "");
      const lead = /^\/(?:[^?#]*\/)?(zq[a-z]\d+x)/.exec(path);
      if (!again) sink("url", "navigation", to, { start: !!lead && !path.slice(0, lead.index + lead[0].length).includes("?") });
      if (C.hold && e.cancelable) e.preventDefault();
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
  defProp(window, "__nxexec", { value: (m) => { const k = (S(m).match(MARK) || [S(m)])[0]; emit("exec|" + k, { t: "exec", mark: k, stage }); } });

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
  for (const p of ["getAttribute", "hasAttribute"]) wrapFn(Element.prototype, p, (a) => {
    const n = text(a[0]); if (/^(data-|aria-|x-|ng-|v-|hx-)/i.test(n)) learn("attr", n.toLowerCase(), { stack: stack() }); });
  const ds = getDesc(HTMLElement.prototype, "dataset");
  if (ds) defProp(HTMLElement.prototype, "dataset", { configurable: true, enumerable: true, get() {
    const real = apply(ds.get, this, []);
    if (quiet) return real;
    return new Proxy(real, {
      get(t, k) { if (typeof k === "string") learn("attr", "data-" + k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase()), { stack: stack() }); return t[k]; },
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
          if (!id) return undefined;
          what = "nested"; more = { of: id };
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
        if (!at && what === "option") return undefined;      // the browser read it from a call of ours
        learn(what, more.of ? more.of + "." + name : name, { ...more, stack: at });
        return undefined;
      },
      set(v) { defProp(this, name, { value: v, writable: true, enumerable: true, configurable: true }); } });
  }
  // The writer half: anything that sets this name on the prototype itself is pollution.
  for (const name of ["zqpolluted", "7331"]) defProp(Object.prototype, name, { configurable: true, enumerable: false, get() { return undefined; },
    set(v) {
      if (this === Object.prototype) emit("pollute|" + name + text(v), { t: "polluted", name, value: text(v).slice(0, 200), stage, stack: stack(), ...(probing || {}) });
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
  EventTarget.prototype.addEventListener = function (type, fn, opt) {
    try {
      if (!quiet && fn) {
        const T = S(type), self = this || window;
        if (T === "message" && self === window) noteHandler(fn, "addEventListener");
        if (/^(click|mousedown|mouseup|pointerdown|touchstart)$/.test(T) && self instanceof Element && self !== document.body && self !== document.documentElement) clickers.add(self);
        if (/^(paste|drop|beforeinput)$/.test(T)) { learn("event", T); drops.push([T, self]); }
      }
    } catch (e) {}
    return apply(addL, this || window, [type, fn, opt]);
  };
  const drops = [], clickers = new Set();
  const om = getDesc(window, "onmessage");
  if (om && om.set) defProp(window, "onmessage", { configurable: true, enumerable: true, get: om.get,
    set(v) { if (typeof v === "function") noteHandler(v, "onmessage"); return apply(om.set, window, [v]); } });
  function noteHandler(fn, how) {
    const f = typeof fn === "function" ? fn : fn && typeof fn.handleEvent === "function" ? fn.handleEvent.bind(fn) : null;
    if (!f || handlers.some((h) => h.fn === f)) return;
    const src = (typeof fn === "function" ? fn : fn.handleEvent).toString();
    // Messages are tested in the main page only. A frame's own handler is a page to hunt by itself.
    if (window !== window.top) { emit("frame|" + src.slice(0, 300), { t: "frame-handler", url: S(location.href).slice(0, 300) }); return; }
    handlers.push({ fn: f, src });
    emit("handler|" + src.slice(0, 300), { t: "handler", index: handlers.length - 1, how, src: src.slice(0, 6000), stack: stack() });
  }

  // Grow a message: call the handler, see which keys it reads, give it those keys, repeat.
  let current = null;                       // the message a handler is reading right now
  const realParse = JSON.parse;
  JSON.parse = function (s, r) {
    if (current && s === current.wire) { current.json = true; return build(current.spec, "", current); }
    return apply(realParse, this, arguments);
  };
  function build(spec, path, run) {
    const at = (k) => (path ? path + "." : "") + k;
    return new Proxy({}, {
      get(t, k) {
        if (typeof k === "symbol") { if (k === Symbol.toPrimitive) run.asString = true; return undefined; }
        if (k === "toString" || k === "valueOf") { run.asString = true; return () => run.wire; }
        if (k === "toJSON" || k === "then" || k === "constructor" || k === "hasOwnProperty") return Object.prototype[k];
        const p = at(k);
        if (p in spec.leaf) return spec.leaf[p];
        if (spec.node.has(p)) return build(spec, p, run);
        run.reads.add(p);
        return undefined;
      },
      has(t, k) { const p = at(S(k)); if (p in spec.leaf || spec.node.has(p)) return true; run.reads.add(p); return false; },
      ownKeys() { const o = new Set(); for (const p of [...keysOf(spec.leaf), ...spec.node]) if (!path || p.startsWith(path + ".")) o.add((path ? p.slice(path.length + 1) : p).split(".")[0]); return [...o]; },
      getOwnPropertyDescriptor(t, k) { const p = at(S(k)); return p in spec.leaf || spec.node.has(p) ? { configurable: true, enumerable: true, value: this.get(t, k) } : undefined; } });
  }
  // Who sent it. A stranger's window is never this page's own window, and that is what a careful handler checks.
  // "parent": the page that frames this one. "opener": the page that opened it. "top" can't be faked, so it is this window.
  const windows = { __proto__: null };
  for (const seat of ["stranger", "parent", "opener"]) windows[seat] = rec({ postMessage() {}, closed: false, length: 0 });
  windows.top = window;
  function seated(ev, seat, saw) {
    defProp(ev, "source", { get: () => { if (saw) saw(); return windows[seat] || windows.stranger; } });
    return ev;
  }
  function sit(seat) {          // make window.parent or window.opener that same window; returns the way back
    if (seat !== "parent" && seat !== "opener") return () => {};
    const was = getDesc(window, seat);
    try { defProp(window, seat, { configurable: true, enumerable: true, value: windows[seat], writable: true }); } catch (e) {}
    return () => { try { was ? defProp(window, seat, was) : delete window[seat]; } catch (e) {} };
  }
  const plain = (spec) => {
    const o = {};
    const put = (p, v) => { const ks = p.split("."); let c = o; ks.slice(0, -1).forEach((k) => { c = c[k] = typeof c[k] === "object" && c[k] || {}; }); c[ks[ks.length - 1]] = v; };
    for (const p of spec.node) put(p, {});
    for (const p of keysOf(spec.leaf)) put(p, spec.leaf[p]);
    return o;
  };
  function fire(h, spec, origin, mode, seat) {
    const run = { reads: new Set(), spec, wire: mode === "json" ? stringify(plain(spec)) : null, origin: false, source: false, json: false, asString: false, threw: null };
    const data = mode === "raw" ? spec.raw : mode === "json" ? run.wire : build(spec, "", run);
    const ev = new MessageEvent("message", rec({ data: null }));
    defProp(ev, "data", { get: () => data });
    defProp(ev, "origin", { get: () => { run.origin = true; return origin; } });
    seated(ev, seat, () => { run.source = true; });
    current = run;
    try { h.fn.call(window, ev); } catch (e) { run.threw = S(e && e.message).slice(0, 120); }
    current = null;
    return run;
  }
  // C.messages: {literals: {handler index: [...]}, origins: [...], budget}
  defProp(window, "__nxmessages", { value: (cfg) => {
    let serial = 0;
    const M = parse(cfg);
    handlers.forEach((h, hi) => {
      const lits = M.literals[hi] || [];
      const all = [];
      const origins = [...M.origins, ...(M.lookalikes[hi] || [])];
      const seats = ["stranger"];
      for (const seat of seats) {
      const verdicts = [], back = sit(seat);
      for (const origin of origins) {
        // A handler that never looks at the origin, or already lets a stranger in, has no check to fool.
        // One that turns both away may still trust some other host, so it gets the look-alikes.
        const [stranger, own] = verdicts;
        if (stranger && !stranger.sawOrigin) break;
        if (own && stranger.best > 0 && own.best <= stranger.best) break;
        const shapesSeen = [], read = new Set();
        let spent = 0, best = 0, sawOrigin = false, sawSource = false, left = 0;
        const queue = [], later = [];     // shapes that reached new code go first
        const start = () => ({ leaf: { __proto__: null }, node: new Set(), raw: "" });
        for (const mode of ["object", "json", "raw"]) queue.push([start(), mode]);
        const tried = new Set();
        const shapes = [];
        while (queue.length || later.length) {
          if (spent >= M.budget) { left = queue.length + later.length; break; }
          const [spec, mode] = queue.shift() || later.shift();
          const sig = mode + stringify(spec.leaf).replace(MARK, "*") + [...spec.node];
          if (tried.has(sig)) continue;
          tried.add(sig);
          if (mode === "object") shapesSeen.push(spec);
          if (mode === "raw") spec.raw = "zqm" + (hi * 100000 + ++serial) + "x<zqi>";
          for (const p of keysOf(spec.leaf)) if (/^zqm\d+x/.test(spec.leaf[p])) spec.leaf[p] = "zqm" + (hi * 100000 + ++serial) + "x<zqi>";
          spent++;
          const marks = [mode === "raw" ? spec.raw : null, ...keysOf(spec.leaf).map((p) => spec.leaf[p])].filter((v) => v && /^zqm/.test(v)).map((v) => v.match(MARK)[0]);
          if (marks.length) emit(null, { t: "message", handler: hi, origin, seat, mode, marks,
            shape: mode === "raw" ? "MARK" : stringify(plain(spec)).slice(0, 600) });
          const run = fire(h, spec, origin, mode, seat);
          sawOrigin = sawOrigin || run.origin; sawSource = sawSource || run.source;
          if (run.reads.size || mode === "raw" && !run.origin) shapes.push(1);
          const depth = keysOf(spec.leaf).length + spec.node.size;
          best = Math.max(best, depth + run.reads.size);
          if (mode === "json" && !run.json || depth > 7) continue;
          // Everything newly read becomes a mark, a known literal, or a nested object.
          const fresh = [...run.reads].filter((p) => p.split(".").length <= 5);
          if (!fresh.length) continue;
          const news = fresh.some((p) => !read.has(mode + p));
          fresh.forEach((p) => read.add(mode + p));
          const grow = (edit) => { const s = { leaf: { __proto__: null, ...spec.leaf }, node: new Set(spec.node), raw: "" }; edit(s); (news ? queue : later).push([s, mode]); };
          grow((s) => fresh.forEach((p) => { s.leaf[p] = "zqm0x"; }));
          for (const p of fresh) {
            if (fresh.length > 1) grow((s) => { s.leaf[p] = "zqm0x"; });
            for (const l of lits) grow((s) => { s.leaf[p] = l; });
            grow((s) => { s.node.add(p); });
            grow((s) => { s.leaf[p] = true; });
          }
        }
        // Send every shape again with a __proto__ key at each level: does the handler merge it?
        const poison = (o, v) => { for (const k of keysOf(o)) if (o[k] && typeof o[k] === "object") poison(o[k], v);
          defProp(o, "__proto__", { value: { zqpolluted: v }, enumerable: true, configurable: true, writable: true }); return o; };
        for (const spec of shapesSeen) {
          const value = "zqmsg" + hi + "_" + origins.indexOf(origin), o = poison(plain(spec), value), wire = stringify(o);
          for (const mode of ["object", "json"]) {
            probing = { handler: hi, origin, seat, mode, shape: wire.slice(0, 600) };
            try { h.fn.call(window, seated(new MessageEvent("message", rec({ data: mode === "json" ? wire : o, origin })), seat)); } catch (e) {}
          }
        }
        probing = null;
        verdicts.push({ origin, seat, spent, best, left, sawOrigin, sawSource });
      }
      back();
      all.push(...verdicts);
      // It looked at who sent the message, so ask again as the windows an attacker can really be.
      if (seat === "stranger" && verdicts.some((v) => v.sawSource)) seats.push("parent", "opener", ...(/\btop\b/.test(h.src) ? ["top"] : []));
      }
      emit(null, { t: "message-summary", handler: hi, verdicts: all });
    });
    return handlers.length;
  } });

  // One exact message, the way a real attacker page would send it.
  defProp(window, "__nxsend", { value: (cfg) => {
    const M = parse(cfg), h = handlers[M.handler];
    if (!h) return false;
    stage = "message";
    sit(M.seat);
    h.fn.call(window, seated(new MessageEvent("message", rec({ data: M.mode === "object" ? parse(M.data) : M.data, origin: M.origin })), M.seat || "stranger"));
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
    const stop = (e) => { const a = e.target && e.target.closest && e.target.closest("a[href]"); quiet++; const h = a && apply(attrGet, a, ["href"]); quiet--; if (a && !/^(#|javascript:)/i.test(h || "")) e.preventDefault(); };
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
        quiet++; const live = /^\s*javascript:/i.test(apply(attrGet, el, ["href"]) || apply(attrGet, el, ["xlink:href"]) || "");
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
          if (kid && /^zqk/.test(kid)) kept[n.nodeName.toLowerCase()] = [...n.attributes].map((a) => a.name);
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
