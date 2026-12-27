"""What each niche is, why people miss it, what to try next and when to let go.

``needs`` and ``gives`` are MapStore chain words (agents/gadget_chain.py), so a signal can be
saved as a gadget and chained with whatever else the program has.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Card:
    name: str
    idea: str
    missed: str
    next: tuple[str, ...]
    dead: str
    needs: str
    gives: str
    learn: tuple[str, ...] = ()


PP = "https://portswigger.net/web-security/prototype-pollution/client-side"
CARDS: dict[str, Card] = {
    "api-field": Card(
        "Server field drawn as HTML",
        "The page takes a string from an API response and writes it with innerHTML or similar. If any user can set that "
        "string, it is stored XSS, and the API being clean JSON hides it from every reflection scanner.",
        "People test the forms they can see. This works backwards: it changes every field in every response and watches "
        "which ones become markup, so you learn which field to go and control.",
        ("Find who can write this field: profile, team, file, tag, invite, import, integration, or an API that skips the UI's checks.",
         "Save a value with <b>zq</b> in it from an owned account and reload the page as a second owned account.",
         "If the server strips it, try the other writers of the same field: mobile API, CSV import, SSO profile sync, webhooks."),
        "Every writer of the field is fixed by the server or staff-only, and you checked the non-UI writers too.",
        "own-account", "xss"),
    "wording": Card(
        "The site's own wording drawn as HTML",
        "Button labels and headings come from a language file, and the page writes them as HTML. Only staff edit that file, so "
        "the text by itself is no bug. It is one when a user's text gets into it: many sentences have a gap for a name or a title.",
        "Hundreds of strings light up at once, so people either report them all or skip them all. The gap in the sentence is the bug.",
        ("Go through the sentences with a gap, such as {{name}} or {count}, and see which gaps hold something a user can set.",
         "Save <b>zq</b> in that value from an owned account and open the page that shows the sentence.",
         "Look for anyone outside the staff who can write wording: a translation portal, a per-customer language file, a parameter that picks the file."),
        "No sentence takes a user's text, and nobody but staff can edit or choose the file.",
        "own-account", "xss"),
    "pushed": Card(
        "Live message drawn as HTML",
        "The server pushes a message over a WebSocket or event stream (chat, presence, notifications, live edits) and the page "
        "writes part of it as HTML. If another user's text travels in that field, their screen runs it with no click.",
        "Nobody sees sockets in a request list, and proxies can't scan them. The live path often draws the same message with "
        "different code than the page load does, so the text can be safe after a refresh and unsafe the moment it arrives.",
        ("Find what makes the server push this message: another user typing, renaming themselves, joining, commenting, uploading.",
         "Do that from a second owned account with <b>zq</b> in the field while the first one has the page open. Don't refresh.",
         "Compare with the message after a refresh. If only the live one is raw, say so: it shows two different renderers."),
        "Only the server itself writes the field, or it is raw only for the person who sent it.",
        "own-account", "xss"),
    "url-value": Card(
        "Link value reaches a sink",
        "Something in the address (a parameter, the hash or a path segment) ends up in HTML, code or a URL.",
        "The parameter names come from watching what the page asks for, including names that appear in no link, form or "
        "wordlist.",
        ("Open the link in the real browser and confirm it runs there too.",
         "If the edge blocks it, move the value to the hash when the page reads both: the hash is never sent."),
        "The live page no longer reads that name, or the value is encoded before the sink on the live build.",
        "one-click", "xss"),
    "proto-writer": Card(
        "Link pollutes Object.prototype",
        "A URL or query parser writes attacker keys onto Object.prototype, so every object on the page inherits them. "
        "On its own it does nothing: it needs a gadget that reads an unset option.",
        "The parser is often a small vendored helper, and many only accept one odd form (numeric keys, #!?, dots).",
        ("Look for an unset option that ends up in HTML, a script address or code. Every one this recording read was already tried.",
         "Nothing fires? Read the console: a polluted name shows up in for...in loops and can crash the page before the sink.",
         "Look at other pages that load the same parser: the gadget only has to exist on one of them."),
        "Every page that loads this parser was checked and none reads a useful unset option.",
        "one-click", "prototype-pollution", (PP,)),
    "proto-gadget": Card(
        "Unset option reaches a sink",
        "Code reads an option nobody set, so it looks it up on Object.prototype. Pollute that name and your value lands in "
        "HTML, a script URL or code.",
        "Lists of known gadgets only cover known libraries. This traps every missing option the page really reads, "
        "including in first-party code.",
        ("Find a writer: a query or hash parser, a deep merge of JSON (saved settings, postMessage, imported config).",
         "Check older pages and other hosts that share this bundle: one of them may have the writer."),
        "No page that loads this code has a writer, and nothing merges attacker JSON.",
        "prototype-pollution", "xss", (PP, "https://github.com/BlackFan/client-side-prototype-pollution")),
    "proto-chain": Card(
        "Complete pollution chain",
        "One link pollutes the prototype and a gadget on the same page turns it into script.",
        "Both halves look harmless when tested alone.",
        ("Open the link live. Then load impact-escalation.",),
        "The live build no longer has one of the halves.", "one-click", "xss", (PP,)),
    "clobber": Card(
        "Missing global can be faked with HTML",
        "The page reads a global (or document property) that doesn't exist. An element with that id or name becomes the "
        "value, so harmless-looking markup controls code.",
        "It needs no script and no event handler, so sanitizers that allow id or name let it through.",
        ("Find somewhere your HTML renders with id or name kept: comments, bios, markdown, rich text, email preview.",
         "Your element must exist before the code reads the global: check the order on the live page."),
        "No HTML injection on the page keeps id or name (DOMPurify's SANITIZE_NAMED_PROPS prefixes them).",
        "html-injection", "xss", ("https://domclob.xyz/",)),
    "markup-gadget": Card(
        "Page turns data attributes into HTML",
        "The page's own code looks for elements by class or data attribute and writes one of their values with a raw HTML "
        "sink. Plant the element and the page does the injection for you, after the sanitizer has finished.",
        "Sanitizers allow class and data-* by default (DOMPurify does), so the payload is clean when it is checked.",
        ("Find a place that renders your HTML and keeps data-* and class.",
         "If the component starts on load only, look for views that re-scan the page after content arrives."),
        "Every HTML injection drops data-* and class.",
        "html-injection", "xss", ("https://github.com/google/security-research-pocs/tree/master/script-gadgets",)),
    "message": Card(
        "Message from another window reaches a sink",
        "A postMessage handler acts on data from a window it didn't verify, or verifies badly.",
        "The handler ignores messages with the wrong shape, so a quick test looks dead. This grows the shape by watching "
        "which keys the handler reads, what it compares them with and how it unpacks them. A frame's own handler gets skipped even more often.",
        ("Host the message from an owned page: open or frame the target, then post the shape shown.",
         "If framing is blocked, use window.open and keep the reference.",
         "It has a PAGE line? That command prints a page to host with the exact message in it. Change the payload with --payload.",
         "Compares e.origin with window.origin or self.origin? Open the page from a sandboxed frame: both are \"null\" there, so the check passes. Script then has no cookies, but it can read the whole signed-in page.",
         "Says OVER a port? Get the port first, the way that line shows, then post the shape on it. Pages check who sends them a message and forget to check who holds the port.",
         "Says it only accepts a frame inside the page? Frame the page, then point that inner frame at your own site: the window stays the same one.",
         "Refuses <? Send a list: [\"<img ...>\"].includes(\"<\") is false, and written as HTML the list is text again. The same goes for indexOf."),
        "The handler checks the origin properly and nothing you control runs on an allowed origin.",
        "one-click", "xss"),
    "message-leak": Card(
        "Page tells private data to any window",
        "The page posts a token, code, address or profile with the target \"*\", or answers whoever asks. Any site that frames or "
        "opens it gets the data. The same data is often the secret another handler asks for before it does something.",
        "People test what a page accepts and forget what it says. The message goes out before anyone sends anything, so "
        "you only see it if you are the parent or the opener.",
        ("From an owned page, frame or open the target, log every message, and check that the data is the victim's own.",
         "See which handler on this site wants that value: a leaked token can unlock a message sink that looked guarded."),
        "The data is public, or it only goes to a fixed origin that no one else can use.",
        "one-click", "other"),
    "cookie-set": Card(
        "Link can set any cookie",
        "The page writes your whole text to document.cookie, so you pick the cookie's name, value, path and domain. On its own that "
        "is no script, but it is the missing half of every bug that needs a cookie planted first.",
        "It looks like harmless bookkeeping, so it is read as 'saves a preference' and dropped.",
        ("Look for a cookie some page draws, trusts or sends to a sink: this hunt's storage signals on any page of the site, then MapStore.",
         "Try a session or CSRF cookie of your own with ; domain=.example.com. Session fixation and CSRF bypass both start here.",
         "A very long or repeated cookie can lock a victim out of the site. Note it, don't do it."),
        "The name is fixed in code, or nothing on the site or its subdomains reads a cookie you could choose.",
        "one-click", "cookie-write"),
    "storage": Card(
        "Stored browser value reaches a sink",
        "The page trusts something in localStorage, sessionStorage or a cookie and writes it into a sink.",
        "It looks like self-XSS until you find the page that writes it from a link, or a sibling host that can set the cookie.",
        ("Find the writer: which page puts a link value, message or API field into this key?",
         "For a cookie, any subdomain you can run script on can set it for the parent domain."),
        "Every writer stores fixed values only.",
        "cookie-write", "xss"),
    "window-name": Card(
        "Window name or referrer reaches a sink",
        "window.name survives navigation from any site, and the referrer is whatever page linked here.",
        "Neither appears in a request, so proxies and server logs never show them.",
        ("Open the page from an owned page that set window.name first. For the referrer, link to it from an owned address that holds the payload.",),
        "The value is compared, never written.", "one-click", "xss"),
    "paste": Card(
        "Pasted or dropped HTML reaches a sink",
        "Copying from an attacker's page puts attacker HTML on the clipboard. An editor that inserts text/html itself skips "
        "the browser's own cleaning.",
        "Scanners never paste. Rich text editors, chat boxes and comment fields all have their own paste code.",
        ("Copy from an owned page that sets text/html in a copy handler, then paste into the field.",
         "Check whether the pasted content is also saved: then it is stored XSS for everyone who views it."),
        "The editor cleans text/html before inserting it, and the saved copy is clean too.",
        "victim-action", "xss"),
    "typed": Card(
        "Typed text reaches a sink",
        "A search box, filter or live preview writes what the user types straight into the page as HTML.",
        "On its own it only hits the person typing, so it gets thrown away. The same code often runs on a value from the link or a saved draft.",
        ("Look for a parameter that fills this box when the page opens: q, search, query, prefill, message.",
         "Check whether the text is saved and shown again: recent searches, drafts, a shared view, an admin log."),
        "Nothing but the keyboard can fill the box, and nobody else ever sees the text.",
        "victim-action", "xss"),
    "filename": Card(
        "File name reaches a sink",
        "The upload preview or error message writes the chosen file's name as HTML.",
        "People test the file's contents and the saved name, not the preview drawn before anything is sent.",
        ("Try the saved name as well: attachments lists, admin review queues and download pages.",),
        "The name is only written as text, in the preview and everywhere the saved file is listed.",
        "victim-action", "xss"),
    "path-traversal": Card(
        "Link value steers an API request",
        "A value from the link is placed in the path of a fetch the page makes with the user's session. With ../ it reaches "
        "a different endpoint, so you choose which response the page trusts.",
        "Nothing reflects, so it looks like a dead parameter. The bug is in where the request goes.",
        ("Find an address on the same site that answers with your text where ANSWER says: uploads, public profiles, a callback= endpoint, or a redirect to a host you control.",
         "If the page renders fields from that response raw, pointing it at your JSON completes the XSS.",
         "If the request is POST, PUT or DELETE, look at it as request forgery."),
        "The value is encoded so ../ and %2f both stay inside one segment.",
        "one-click", "csrf", ("https://blog.doyensec.com/2024/07/02/cspt2csrf.html",)),
    "template": Card(
        "Value is evaluated as a template",
        "A client-side framework compiled text that contains your value, so {{...}} runs.",
        "The page escapes < and > correctly, so XSS tests pass. The braces are the payload.",
        ("Use the expression syntax of the framework and version shown to reach a function call.",),
        "The value is placed after compilation, or inside ng-non-bindable or v-pre.",
        "one-click", "xss"),
    "clean-then-edit": Card(
        "HTML is changed after it was cleaned",
        "The sanitizer runs, then the code edits, wraps or re-parses its output. The result was never checked.",
        "Seeing DOMPurify makes people move on. The version matters less than what happens to its output.",
        ("Read the code between the sanitizer and the sink in the stack shown.",
         "Aim for what the edit creates: a removed token that joins two halves, or a wrapper that changes how the text parses."),
        "The edit only touches parts you can't influence.",
        "own-account", "xss"),
    "wrong-escape": Card(
        "Escaped for HTML, but not for where it lands",
        "Escaping < and quotes makes a value safe as text. In an href the attack is javascript:, which has nothing to escape. "
        "In an onclick the browser turns &#39; back into a quote before the code runs. In a srcdoc the escaped text becomes HTML again. "
        "And a filter that only knows < leaves the quote that ends an attribute.",
        "Everyone checks if <b> survives, sees &lt;b&gt; and moves on. The question is what this one place needs.",
        ("Look for the same helper (escapeHtml, _.escape, t()) in every template: each place that puts it in an address, a handler or a script has the same bug.",
         "If the scheme is checked, try java%09script:, a leading space or control character, and data: in a frame.",
         "For stored values, find the form that saves this field: a link, website or avatar address is the usual one."),
        "The code only lets listed schemes (https:, mailto:) through, or escapes for code before it escapes for HTML.",
        "own-account", "xss"),
    "open-policy": Card(
        "Trusted Types policy lets everything through",
        "The page turned on Trusted Types and then made a policy that returns its input unchanged. Any code that uses the "
        "policy has no protection.",
        "Seeing the header is usually taken to mean DOM XSS is closed.",
        ("Find who calls the policy (stack shown) and what reaches it.",),
        "The policy is only ever given fixed strings.", "html-injection", "csp-bypass"),
    "worker": Card(
        "Worker script takes instructions from its address",
        "A service worker or worker is registered with a query string and reads it to decide what to import.",
        "Worker files are rarely opened, and one bad import controls every page in its scope.",
        ("Read the worker for importScripts or fetch built from location.",
         "Look for any way to register it again with your query."),
        "The worker never reads its own location.", "html-injection", "xss"),
    "json-as-html": Card(
        "API answers JSON as a web page",
        "The response is JSON but its content type is HTML (or missing), so opening the URL directly renders any markup in it.",
        "Inside the app it is parsed as JSON and looks fine. Nobody opens the API URL in a tab.",
        ("Put <b>zq</b> in a field this returns and open the URL directly.",
         "Check it opens with a plain link: no custom header, no POST."),
        "It needs a header a link can't send, or it is always sent as a download.",
        "own-account", "xss"),
    "no-charset": Card(
        "Page doesn't say its character set",
        "With no charset the browser guesses. If you control enough bytes you can make it guess ISO-2022-JP, where an "
        "escape sequence turns a backslash into a yen sign and breaks the page's own quoting.",
        "The output encoding is correct, so the page looks safe in every normal test.",
        ("Find two places your text appears on this page, or one inside a quoted script string.",
         "Put ESC ( J before the character the server escapes with a backslash."),
        "You control no bytes in the page, or a charset arrives with a meta tag or BOM.",
        "one-click", "xss", ("https://www.sonarsource.com/blog/encoding-differentials-why-charset-matters/",)),
    "jsonp": Card(
        "Callback endpoint returns script you name",
        "The response starts with a function name taken from the URL. On a host the CSP trusts, that is a script you control.",
        "It is harmless alone, so it gets skipped. It is the missing piece when CSP blocks an injection.",
        ("Check whether this host is allowed by script-src on the target pages.",
         "See which characters the callback name accepts."),
        "No page's CSP trusts the host, or the name is limited to an existing function.",
        "html-injection", "csp-bypass"),
    "app-bridge": Card(
        "Page hands your value to the app around it",
        "Inside a phone or desktop app, a page can call native code through an object the app puts there "
        "(ReactNativeWebView, webkit.messageHandlers, an Android object, WebView2) or through a myapp:// link.",
        "The object doesn't exist in a normal browser, so that code never runs there and scanners see nothing.",
        ("Find the app that shows this page and read what its side does with the value: open an address, a file, a screen, sign in?",
         "Ask which pages the app lets near the bridge. If any page on the site may call it, one XSS or open redirect there reaches native code.",
         "For a myapp:// link, look up which screens take a web address (the app's manifest lists its links)."),
        "The app only logs the value, or checks it against a fixed list.",
        "one-click", "other"),
    "base-tag": Card(
        "One <base> tag moves the page's scripts",
        "The page loads scripts by relative path and its CSP doesn't limit <base>, so an injected <base href> makes them "
        "load from your host.",
        "It needs no event handler and works even when inline script is blocked, if the scripts carry nonces or the CSP allows your host.",
        ("Your tag must come before the relative script: check where your HTML lands.",),
        "All scripts after your injection point use absolute URLs, or the sanitizer drops <base>.",
        "html-injection", "xss"),
    "cached-nonce": Card(
        "Cached page reuses its CSP nonce",
        "The page came from a shared cache with a nonce in it, so everyone gets the same nonce and you can read it first.",
        "The policy looks perfect. The mistake is in the cache.",
        ("Fetch the page twice from different sessions and compare the nonce.",),
        "The nonce changes on every request.", "html-injection", "csp-bypass"),
    "framework-attrs": Card(
        "Framework runs attributes in injected HTML",
        "The page uses a framework that treats ordinary attributes as code (htmx, Alpine, AngularJS, Vue in-DOM templates).",
        "The sanitizer removes onerror and script, but data-hx-on or ng-* style attributes look harmless to it.",
        ("Try the data- spelling of the framework's attributes: DOMPurify keeps data-* by default.",
         "Check the framework scans content added after load."),
        "Injected HTML loses those attributes, or the framework never processes that part of the page.",
        "html-injection", "xss", ("https://htmx.org/docs/#security",)),
}
