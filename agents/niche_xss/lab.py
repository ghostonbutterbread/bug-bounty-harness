"""Practice site: one page per niche, plus look-alikes that are safe.

``EXPECT`` is the answer key. The selftest, the tests and any side-by-side with another
scanner all use it. It only ever listens on this machine.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import threading
from contextlib import contextmanager
from urllib.parse import parse_qsl, urlsplit

HTML = "text/html; charset=utf-8"
PARSE = """function parse(s){var o={};s.replace(/^[?#!\\/]+/,'').split('&').forEach(function(p){if(!p)return;var i=p.indexOf('='),
 k=decodeURIComponent(p.slice(0,i)),v=decodeURIComponent(p.slice(i+1));o[k]=v});return o}"""
DEEP = """function deep(s){var o={};s.replace(/^[?#!\\/]+/,'').split('&').forEach(function(p){if(!p)return;var i=p.indexOf('='),
 ks=decodeURIComponent(p.slice(0,i)).split(/[\\[\\].]+/).filter(Boolean),v=decodeURIComponent(p.slice(i+1)),c=o;
 GUARD for(var j=0;j<ks.length-1;j++){c=c[ks[j]]=c[ks[j]]||{}} c[ks[ks.length-1]]=v});return o}"""
# A small stand-in for a sanitizer: keeps common tags, id, name, class and data-*; drops the rest.
CLEANER = """window.DOMPurify={version:'3.0.0-lab',sanitize:function(h){var d=new DOMParser().parseFromString(h,'text/html');
 d.body.querySelectorAll('*').forEach(function(e){if(!/^(B|A|I|P|DIV|SPAN|IMG)$/.test(e.nodeName)){e.replaceWith.apply(e,e.childNodes);return}
 [].slice.call(e.attributes).forEach(function(a){if(!/^(id|name|class|title|data-[\\w-]+)$/.test(a.name)&&!(a.name=='href'&&/^https?:/.test(a.value)))e.removeAttribute(a.name)})});
 return d.body.innerHTML}};"""


# The way jQuery's old deparam reads a[]=1 and a[__proto__][x]=1.
LISTS = """function lists(s){var o={};s.replace(/^[?#!\\/]+/,'').split('&').forEach(function(p){var i=p.indexOf('=');if(i<0)return;var v=decodeURIComponent(p.slice(i+1)),
 ks=decodeURIComponent(p.slice(0,i)).replace(/\\]/g,'').split('['),c=o;
 for(var j=0;j<ks.length;j++){var k=ks[j]===''?c.length:ks[j];if(typeof c!='object')break;c=c[k]=j<ks.length-1?c[k]||(ks[j+1]&&isNaN(ks[j+1])?{}:[]):v}});return o}"""
MERGE = """function merge(a,b){for(var k in b){GUARD if(b[k]&&typeof b[k]==='object'){if(!a[k])a[k]={};merge(a[k],b[k])}else a[k]=b[k]}return a}"""

# A language file the way i18next hands it to a Next.js page.
WORDS = "var w=JSON.parse(document.getElementById('__NEXT_DATA__').textContent).props._nextI18Next.initialI18nStore.en.common;"
SENTENCES = "<script id=__NEXT_DATA__ type=application/json>" + json.dumps({"props": {"_nextI18Next": {"initialI18nStore": {"en": {"common": {
    f"line{i:02}": "Hi {{name}}, welcome" if i == 10 else f"Line {i} of the site" for i in range(12)}}}}}}) + "</script>"

def page(script: str, body: str = "<div id=out></div>", head: str = "") -> str:
    filler = "".join(f"<p>line {i}</p>" for i in range(12))
    return f"<!doctype html><html><head><title>lab</title>{head}</head><body>{body}{filler}<script>{script}</script></body></html>"


OUT = "document.getElementById('out')"
ESC = ("var esc=function(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;')};"
       "var q=new URLSearchParams(location.search).get('q')||'';")
PAGES: dict[str, tuple[str, dict]] = {
    "/field": (page(f"fetch('/api/me?t='+Date.now()).then(r=>r.json()).then(d=>{{{OUT}.innerHTML='<h2>'+d.user.displayName+'</h2>';document.getElementById('b').textContent=d.user.bio}})",
                    "<div id=out></div><div id=b></div>"), {}),
    "/field-tab": (page(f"fetch('/api/teams').then(r=>r.json()).then(d=>{{window.T=d}});document.getElementById('t').onclick=function(){{{OUT}.innerHTML=T.items.map(function(x){{return '<li>'+x.teamName}}).join('')}}",
                        "<button id=t>Teams</button><div id=out></div>"), {}),
    "/hidden-param": (page(PARSE + f"var q=parse(location.search);if(q.bannerText){OUT}.innerHTML='<b>'+q.bannerText+'</b>'"), {}),
    "/param-csp": (page(f"var v=new URLSearchParams(location.search).get('note');if(v){OUT}.innerHTML=v").replace("<script>", "<script nonce=abc>"),
                   {"content-security-policy": "script-src 'nonce-abc'; base-uri 'none'"}),
    "/proto-chain": (page(DEEP.replace("GUARD", "") + f"deep(location.hash);var o={{size:1}};if(o.wrapperHtml){OUT}.innerHTML=o.wrapperHtml"), {}),
    "/proto-numeric": (page("function p(s){var o={};s.replace(/^#!\\?/,'').split('&').forEach(function(x){var m=/^(\\w+)\\[(\\d+)\\]=(.*)/.exec(decodeURIComponent(x));if(m){o[m[1]]=o[m[1]]||[];o[m[1]][m[2]]=m[3]}});return o}if(location.hash.indexOf('#!?')==0)p(location.hash)"), {}),
    "/proto-gadget": (page("var conf={retries:3};var s=document.createElement('script');s.src=conf.transportUrl||'/static/ok.js';document.head.append(s)"), {}),
    "/proto-global": (page(DEEP.replace("GUARD", "") + f"deep(location.hash);if(window.promoHtml){OUT}.innerHTML=window.promoHtml"), {}),
    "/proto-document": (page("var from=document.URLUnencoded;if(from)document.write('You came from '+from)"), {}),
    "/proto-element": (page(f"var tip={OUT}.tipHtml;if(tip){OUT}.innerHTML=tip"), {}),
    "/safe-global": (page(f"if(window.promoHtml&&Object.prototype.hasOwnProperty.call(window,'promoHtml')){OUT}.innerHTML='on'"), {}),
    "/clobber": (page("var c=window.appConfig||{};if(c.cdnBase){var s=document.createElement('script');s.src=c.cdnBase;document.head.append(s)}"), {}),
    "/markup": (page(f"document.querySelectorAll('.js-tip').forEach(function(e){{var t=document.createElement('div');t.innerHTML=e.getAttribute('data-tip-html');{OUT}.append(t)}})"), {}),
    "/message": (page(f"addEventListener('message',function(e){{var d=e.data;if(!d||d.type!=='widget:render')return;if(d.payload&&d.payload.markup){OUT}.innerHTML=d.payload.markup}})"), {}),
    "/message-weak": (page(f"addEventListener('message',function(e){{if(e.origin.indexOf('https://partner.example')!==0)return;var d;try{{d=JSON.parse(e.data)}}catch(x){{return}}if(d.action=='show'){OUT}.innerHTML=d.html}})"), {}),
    "/storage": (page(f"var p=JSON.parse(localStorage.getItem('prefs')||'{{\"greeting\":\"hi\",\"n\":1}}');localStorage.setItem('prefs',JSON.stringify(p));{OUT}.innerHTML=p.greeting"), {}),
    "/name": (page(f"if(window.name){OUT}.innerHTML=window.name"), {}),
    "/paste": (page("document.getElementById('ed').addEventListener('paste',function(e){e.preventDefault();this.innerHTML+=e.clipboardData.getData('text/html')})", "<div id=ed contenteditable>type</div>"), {}),
    "/file": (page(f"document.getElementById('f').addEventListener('change',function(){{{OUT}.innerHTML='Selected: '+this.files[0].name}})", "<input type=file id=f><div id=out></div>"), {}),
    "/traversal": (page(f"var id=new URLSearchParams(location.search).get('item')||'7';fetch('/api/items/v1/'+id).then(r=>r.json()).then(d=>{{{OUT}.innerHTML=d.title}})"), {}),
    "/template": (page(f"var v=new URLSearchParams(location.search).get('greet')||'';var el={OUT};el.textContent='Hi '+v;el.innerHTML=el.innerHTML.replace(/\\{{\\{{(.+?)\\}}\\}}/g,function(_,x){{return Function('return '+x.replace(/&quot;/g,'\"'))()}})"), {}),
    # Links are added after cleaning, so a URL inside an allowed attribute breaks out of it.
    "/clean-edit": (page(CLEANER + f"fetch('/api/me').then(r=>r.json()).then(d=>{{{OUT}.innerHTML=DOMPurify.sanitize(d.user.bio).replace(/(https?:\\/\\/[^\\s<\"]+)/g,'<a href=\"$1\">$1</a>')}})"), {}),
    # Wrapped after cleaning. It was exploitable until Chromium began escaping < inside attributes.
    "/clean-wrap": (page(CLEANER + f"fetch('/api/me').then(r=>r.json()).then(d=>{{{OUT}.innerHTML='<textarea>'+DOMPurify.sanitize(d.user.bio)+'</textarea>'}})"), {}),
    "/clean-ok": (page(CLEANER + f"fetch('/api/me').then(r=>r.json()).then(d=>{{{OUT}.innerHTML=DOMPurify.sanitize(d.user.bio)}})"), {}),
    "/policy": (page("if(window.trustedTypes)trustedTypes.createPolicy('app',{createHTML:function(s){return s}})"), {}),
    "/base": (page("", head="<script src=/static/ok.js></script>"), {}),
    "/cached": (page("").replace("<script>", "<script nonce=fixed123>"), {"content-security-policy": "script-src 'nonce-fixed123'; base-uri 'none'", "x-cache": "HIT"}),
    "/jsonp-user": (page("function ready(){}", head="<script src='https://HOST/feed?cb=ready'></script>".replace("https://HOST", "")), {"content-security-policy": "base-uri 'none'"}),
    "/charset": (page(""), {"content-type": "text/html"}),
    # Two gadgets from a real shop: a success answer has no "errors", so the prototype supplies one,
    # and a data-* attribute that isn't there falls through to the prototype too.
    "/cart": (page(f"document.getElementById('add').onclick=function(){{fetch('/api/cart').then(r=>r.json()).then(d=>{{if(d.errors){OUT}.innerHTML=d.errors}})}}",
                   "<button id=add>Add to cart</button><div id=out></div>"), {}),
    "/swatch": (page("document.getElementById('sw').onclick=function(e){document.getElementById('go').setAttribute('href',e.currentTarget.dataset.variantLink||'#x')}",
                     "<button id=sw data-id=3>Blue</button><a id=go href='#p'>Open</a>"), {}),
    # Analytics code that turns form field names into nested objects, next to the same cart gadget.
    "/form-chain": (page(DEEP.replace("GUARD", "") + f"document.getElementById('f').addEventListener('submit',function(e){{e.preventDefault();deep(new URLSearchParams(new FormData(this)).toString());"
                         f"fetch('/api/cart').then(r=>r.json()).then(d=>{{if(d.errors){OUT}.innerHTML=d.errors}})}})", "<form id=f><input name=qty value=1><button>Add</button></form><div id=out></div>"), {}),
    "/message-merge": (page(MERGE.replace("GUARD", "") + f"var o={{theme:{{}}}};addEventListener('message',function(e){{if(e.data&&e.data.kind==='settings')merge(o,e.data.values)}});"
                            f"document.getElementById('b').onclick=function(){{var c={{}};if(c.footerHtml){OUT}.innerHTML=c.footerHtml}}", "<button id=b>Show</button><div id=out></div>"), {}),
    "/json-merge": (page(MERGE.replace("GUARD", "") + "fetch('/api/me').then(r=>r.json()).then(d=>{merge({user:{}},d)})"), {}),
    "/return-click": (page("document.getElementById('b').onclick=function(){location.href=new URLSearchParams(location.search).get('returnUrl')||'#done'}", "<button id=b>Continue</button>"), {}),
    "/param-regex": (page(f"var m=/[?&]promo_text=([^&]*)/.exec(location.search);if(m){OUT}.innerHTML='Deal: '+decodeURIComponent(m[1])"), {}),
    "/param-loop": (page(f"location.hash.slice(1).split('&').forEach(function(p){{p=p.split('=');if(p[0]==='welcomeName'){OUT}.innerHTML='Hi '+decodeURIComponent(p[1])}})"), {}),
    "/proto-crash": (page(DEEP.replace("GUARD", "") + f"var q=deep(location.hash);function el(t,a){{var e=document.createElement(t);for(var k in a||{{}})if(Object.prototype.hasOwnProperty.call(a,k))e.setAttribute(k,a[k]);return e}}document.getElementById('t').onclick=function(){{Promise.resolve().then(function(){{var o={{tone:'a'}},d=el('div',o),b=el('b');b.textContent='Saved';if(o.badge)d.insertAdjacentHTML('afterbegin','<i>'+o.badge+'</i>');d.appendChild(b);{OUT}.appendChild(d)}})}}", "<button id=t>Save</button><div id=out></div>"), {}),
    "/typed": (page(f"document.getElementById('q').addEventListener('keyup',function(){{{OUT}.innerHTML='Results for '+this.value}})", "<input id=q><div id=out></div>"), {}),
    "/fetch-host": (page(f"var u=location.hash.slice(1);if(u)fetch(u).then(r=>r.text()).then(t=>{{{OUT}.innerHTML=t}})"), {}),
    "/search-eval": (page("var s=location.search.slice(1);if(s)setTimeout('x='+s,1)"), {}),
    "/cookie": (page(f"function lookupCookie(n){{var m=document.cookie.split('; ').find(c=>c.startsWith(n+'='));return m?m.slice(n.length+1):''}}{OUT}.innerHTML=lookupCookie('bannerMsg')"), {}),
    "/message-regex": (page(f"addEventListener('message',function(e){{if(!/^https:\\/\\/app.partner.example/.test(e.origin))return;{OUT}.innerHTML=e.data}})"), {}),
    "/live": (page(f"var s=new WebSocket(location.origin.replace('http','ws')+'/ws/room?t='+Date.now());s.onmessage=function(e){{var m=JSON.parse(e.data.slice(2))[1];if(m.kind=='chat'){OUT}.innerHTML+='<p><b>'+m.from.name+'</b></p>'}}"), {}),
    "/live-events": (page(f"new EventSource('/events').addEventListener('note',function(e){{{OUT}.innerHTML=JSON.parse(e.data).text}})"), {}),
    "/safe-live": (page(f"var s=new WebSocket(location.origin.replace('http','ws')+'/ws/room');s.addEventListener('message',function(e){{var m=JSON.parse(e.data.slice(2))[1];{OUT}.textContent=m.from.name}})"), {}),
    # Safe twins: the same code written properly. Nothing here may be reported as working.
    "/safe-field": (page(f"fetch('/api/me').then(r=>r.json()).then(d=>{{{OUT}.textContent=d.user.displayName}})"), {}),
    "/safe-param": (page(f"var v=new URLSearchParams(location.search).get('note')||'';{OUT}.innerHTML='<b>'+v.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/\"/g,'&quot;')+'</b>'"), {}),
    "/safe-proto": (page(DEEP.replace("GUARD", "if(ks.some(function(k){return k=='__proto__'||k=='constructor'||k=='prototype'}))return;") + "deep(location.hash)"), {}),
    "/safe-merge": (page(MERGE.replace("GUARD", "if(k==='__proto__'||k==='constructor')continue;") + "fetch('/api/me').then(r=>r.json()).then(d=>{merge({},d)});addEventListener('message',function(e){merge({},e.data)})"), {}),
    "/safe-message": (page(f"addEventListener('message',function(e){{if(e.origin!=='https://partner.example')return;{OUT}.innerHTML=e.data.html}})"), {}),
    "/safe-traversal": (page(f"var id=new URLSearchParams(location.search).get('item')||'7';fetch('/api/items/v1/'+encodeURIComponent(id)).then(r=>r.json()).then(d=>{{{OUT}.textContent=d.title}})"), {}),
}
# Pages that are easy to replay wrongly. Each one once made a real bug look like a clean result.
GRAPH = """async function q(op){var r=await fetch('/graphql',{method:'POST',body:JSON.stringify({operationName:op,variables:{t:Math.random()}})});return (await r.json()).data}
 (async function(){var a=await q('GetProfile');if(a.profile)OUT.innerHTML='<b>'+a.profile.bio+'</b>';window.F=(await q('GetFlags')).flags})()"""
PAGES |= {
    "/graphql-names": (page(GRAPH.replace("OUT", OUT)), {}),
    "/guarded-json": (page(f"fetch('/api/guarded').then(r=>r.text()).then(function(t){{{OUT}.innerHTML='<b>'+JSON.parse(t.slice(5)).nick+'</b>'}})"), {}),
    "/route": (page(f"""function go(){{var h=location.hash,m=/^#\/item\/([^?]+)/.exec(h);if(h==='#/settings'){{var t=new URLSearchParams(location.search).get('tab');{OUT}.innerHTML='<i>Settings</i> '+(t||'main')}}
     else if(m){OUT}.innerHTML='Item '+decodeURIComponent(m[1]);else {OUT}.textContent='home'}}go()"""), {}),
    "/status-map": (page(f"var C={{active:{{color:'green'}}}};fetch('/api/state').then(r=>r.json()).then(d=>{{var c=C[d.status].color;{OUT}.innerHTML='<b class='+c+'>'+d.nick+'</b>'}})"), {}),
    "/frames": (page(f"setTimeout(function(){{addEventListener('message',function(e){{if(e.data&&e.data.type==='panel:draw'){OUT}.innerHTML=e.data.markup}})}},150)", "<div id=out></div><iframe src=/static/frame></iframe>"), {}),
    "/static/frame": (page("addEventListener('message',function(e){if(e.data==='ping')window.x=1})"), {}),
    "/cookie-gate": (page(f"if(/seen=1/.test(document.cookie))fetch('/api/me').then(r=>r.json()).then(d=>{{{OUT}.innerHTML=d.user.bio}})"), {"set-cookie": "seen=1; path=/cookie-gate"}),
    "/moved-script": (page("1").replace("<script>1</script>", "<script src=/static/moved.js></script>"), {"content-security-policy": "base-uri 'none'"}),
    "/message-parent": (page(f"addEventListener('message',function(e){{if(e.source!==window.parent)return;{OUT}.innerHTML=e.data}})"), {}),
    "/message-noframe": (page(f"addEventListener('message',function(e){{if(e.source!==window.parent)return;{OUT}.innerHTML=e.data}})"), {"x-frame-options": "DENY"}),
    "/safe-message-self": (page(f"addEventListener('message',function(e){{if(e.source!==window)return;{OUT}.innerHTML=e.data}})"), {}),
    "/safe-form": (page("1", "<form><input name=q><button>Search</button></form>"), {}),
}
# Ideas checked against DOM Invader's own test pages, each with the look-alike that must stay quiet.
LISTEN = "addEventListener('message',function(e){BODY})"
SPEAKER = "<iframe src=/static/speaker></iframe>"
PAGES |= {
    "/wording": (page(f"var w=JSON.parse(document.getElementById('__NEXT_DATA__').textContent).props._nextI18Next.initialI18nStore.en.common;Object.keys(w).forEach(function(k){{var li=document.createElement('li');{OUT}.append(li);li.innerHTML=w[k]}})",
        "<div id=out></div><script id=__NEXT_DATA__ type=application/json>" + json.dumps({"props": {"_nextI18Next": {"initialI18nStore": {"en": {"common": {f"line{i:02}": f"Line {i} of the site" for i in range(30)}}}}}}) + "</script>"), {}),
    # The same line of code draws them all: some go through a filter, and here one of them is escaped differently.
    "/wording-mixed": (page(WORDS + f"{OUT}.innerHTML=Object.keys(w).map(function(k){{return '<li>'+(k<'line09'?w[k].replace(/on\\w+=/g,'x='):w[k])}}).join('')", "<div id=out></div>" + SENTENCES), {}),
    "/wording-escaped": (page("var full=function(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/\"/g,'&quot;')},half=function(s){return s.replace(/</g,'&lt;')};"
        + WORDS + f"{OUT}.innerHTML=Object.keys(w).map(function(k){{return '<li title=\"'+(k=='line06'?half:full)(w[k])+'\">x'}}).join('')", "<div id=out></div>" + SENTENCES), {}),
    "/wording-picked": (page(f"var l=new URLSearchParams(location.search).get('lang')||'en';fetch('/locales/'+l+'/common.json').then(r=>r.json()).then(d=>{{{OUT}.innerHTML=d.title}})"), {}),
    # What one string does here depends on its neighbours: the first ends the script, or ends a tag another one sits in.
    "/wording-throws": (page("fetch('/locales/en/shop.json').then(r=>r.json()).then(function(d){localStorage.setItem('words',JSON.stringify(d));var show=function(t){var p=document.createElement('p');"
        + f"{OUT}.append(p);p.innerHTML=t}};var c=d.currency.replace(/<[^>]*>?/g,'');show(c);show(new Intl.NumberFormat('en',{{style:'currency',currency:c.replace(/^zq\\w+$/,'EUR')}}).format(5));show(d.welcome)}})"), {}),
    "/wording-breaks": (page(f"fetch('/locales/en/tips.json').then(r=>r.json()).then(function(d){{{OUT}.innerHTML='<p>'+d.about+'<i title=\\''+d.tip+'\\'></i><i title=\\''+d.greeting.replace(/'/g,'&#39;')+'\\'></i>'}})"), {}),
    "/wording-cleaners": (page("var c=window.appConfig||{};if(c.cdnBase){var s=document.createElement('script');s.src=c.cdnBase;document.head.append(s)}"
        "fetch('/locales/en/legal.json').then(r=>r.json()).then(function(d){Object.keys(d).forEach(function(k){var box=document.createElement('p'),t=new DOMParser().parseFromString(d[k],'text/html');"
        "t.querySelectorAll('*').forEach(function(n){[].slice.call(n.attributes).forEach(function(a){if(k=='strict'||!/^(id|name|class|href)$/.test(a.name)&&!/^(title|data-)/.test(a.name))n.removeAttribute(a.name)});"
        f"if(!/^(HTML|HEAD|BODY|A|B)$/.test(n.nodeName))n.remove()}});{OUT}.append(box);box.innerHTML=t.body.innerHTML}})}})"), {}),
    # Each of these goes wrong when strings are asked together: one page has one focus, and a caught error leaves no trace.
    "/wording-focus": (page(CLEANER + "fetch('/locales/en/tips.json').then(r=>r.json()).then(function(d){Object.keys(d).forEach(function(k){"
        + f"{OUT}.insertAdjacentHTML('beforeend','<li>'+DOMPurify.sanitize(d[k]).replace(/https?:\\/\\/[^\\s\"<]+/g,function(u){{return '<a href=\"'+u+'\">'+u+'</a>'}}))}})}})"), {}),
    "/wording-caught": (page("fetch('/locales/en/shop.json').then(r=>r.json()).then(function(d){localStorage.setItem('words',JSON.stringify(d));"
        + f"try{{document.querySelector('[data-c=\"'+d.currency+'\"]');{OUT}.innerHTML='<li title=\"'+d.welcome.replace(/</g,'&lt;')+'\">x</li>'}}catch(e){{}}}})"), {}),
    "/user-translations": (page(f"fetch('/api/reviews').then(r=>r.json()).then(d=>{{{OUT}.innerHTML=d.translations.map(function(x){{return '<li>'+x.text}}).join('')}})"), {}),
    "/news": (page(f"fetch('/api/news.xml').then(r=>r.text()).then(function(t){{var d=new DOMParser().parseFromString(t,'text/xml');{OUT}.innerHTML=[].map.call(d.querySelectorAll('item'),function(i){{return '<li>'+i.querySelector('title').textContent}}).join('')}})"), {}),
    "/safe-news": (page(f"fetch('/api/news.xml').then(r=>r.text()).then(function(t){{var d=new DOMParser().parseFromString(t,'text/xml');{OUT}.textContent=d.querySelector('title').textContent}})"), {}),
    "/echo": (page(f"var promo=\"ECHO\";{OUT}.innerHTML='Offer: '+promo"), {}),
    "/safe-echo": (page(f"var promo=\"ECHO\";{OUT}.textContent='Offer: '+promo"), {}),
    "/proto-nested": (page(f"var c={{size:2}};if(c.layout&&c.layout.introHtml){OUT}.innerHTML=c.layout.introHtml"), {}),
    "/define": (page(f"window.banner='<b>Hello</b>';Object.defineProperty(window,'banner',{{configurable:false}});{OUT}.innerHTML=window.banner"), {}),
    "/proto-headers": (page(DEEP.replace("GUARD", "") + "deep(location.hash);fetch('/api/me',{cache:'no-store'})"), {}),
    "/clobber-base": (page("var r=window.assetRoot;if(r&&r.href){var s=document.createElement('script');s.src=new URL('chunk.js',r.href);document.head.append(s)}"), {}),
    "/markup-first": (page(f"var w=document.querySelector('div[data-widget]');if(w){{{OUT}.textContent=w.dataset.widget;{OUT}.title=w.getAttribute('data-label');var s=document.createElement('script');s.src=w.dataset.widget;document.head.append(s)}}"), {}),
    "/enter": (page(f"document.getElementById('q').addEventListener('keydown',function(e){{if(e.keyCode===13){OUT}.innerHTML='Results for '+this.value}})", "<input id=q><div id=out></div>"), {}),
    "/message-prefix": (page(LISTEN.replace("BODY", f"if(typeof e.data!=='string'||!e.data.startsWith('draw:')||!e.data.endsWith(':end'))return;{OUT}.innerHTML=e.data.slice(5,-4)")), {}),
    "/message-base64": (page(LISTEN.replace("BODY", f"var d=JSON.parse(atob(e.data));if(d.kind==='note'){OUT}.innerHTML=d.html")), {}),
    "/message-query": (page(LISTEN.replace("BODY", f"var p=new URLSearchParams(e.data);if(p.get('cmd')==='draw'){OUT}.innerHTML=p.get('body')")), {}),
    "/message-packed": (page(LISTEN.replace("BODY", f"var d=JSON.parse(e.data),i=JSON.parse(d.packet);if(i.kind==='note'){OUT}.innerHTML=i.html")), {}),
    "/message-secret": (page(LISTEN.replace("BODY", f"if(e.data&&e.data.pass==='open'+'sesame'){OUT}.innerHTML=e.data.html"), "<div id=out></div>" + SPEAKER), {}),
    "/message-list": (page(LISTEN.replace("BODY", f"var d=JSON.parse(e.data);if(d.html.includes('<'))return;{OUT}.innerHTML=d.html")), {}),
    "/safe-message-list": (page(LISTEN.replace("BODY", f"var d=JSON.parse(e.data);if(typeof d.html!=='string'||d.html.includes('<'))return;{OUT}.innerHTML=d.html")), {}),
    "/message-late": (page(f"var last;addEventListener('message',function(e){{last=e.data;setTimeout(function(){{if(last&&last.kind==='late'){OUT}.innerHTML=last.html}},60)}})"), {}),
    "/message-sampled": (page(f"var n=0;addEventListener('message',function(e){{var d=JSON.parse(e.data);if(++n%90===0){OUT}.innerHTML=d.html}})"), {}),
    "/message-frame": (page(LISTEN.replace("BODY", f"if(e.source!==document.querySelector('iframe').contentWindow)return;{OUT}.innerHTML=e.data"), "<div id=out></div><iframe src=/static/frame></iframe>"), {}),
    "/message-frame-closed": (page(LISTEN.replace("BODY", f"if(e.source!==document.querySelector('iframe').contentWindow)return;{OUT}.innerHTML=e.data"), "<div id=out></div><iframe src=/static/frame></iframe>"), {"content-security-policy": "frame-ancestors 'none'"}),
    "/message-null": (page(LISTEN.replace("BODY", f"if(e.origin!==window.origin)return;{OUT}.innerHTML=e.data")), {}),
    "/message-null-storage": (page("var seen=localStorage.getItem('seen');" + LISTEN.replace("BODY", f"if(e.origin!==window.origin)return;{OUT}.innerHTML=e.data")), {}),
    "/message-null-cut": (page(LISTEN.replace("BODY", f"if(e.origin!==window.origin)return;{OUT}.innerHTML=e.data")), {"cross-origin-opener-policy": "same-origin", "content-security-policy": "frame-ancestors 'self'"}),
    "/message-null-framed": (page(LISTEN.replace("BODY", f"if(e.origin!==window.origin)return;{OUT}.innerHTML=e.data")), {"cross-origin-opener-policy": "same-origin"}),
    "/message-shut": (page(LISTEN.replace("BODY", f"{OUT}.innerHTML=e.data")), {"cross-origin-opener-policy": "same-origin-allow-popups", "x-frame-options": "DENY"}),
    "/message-opened": (page(LISTEN.replace("BODY", f"if(e.source!==window.opener)return;{OUT}.innerHTML=e.data")), {"x-frame-options": "DENY"}),
    "/message-gone": (page(f"function l(e){{{OUT}.innerHTML=e.data}}addEventListener('message',l);removeEventListener('message',l)"), {}),
    "/outer": (page("window.x=1", "<div id=out></div><iframe sandbox='allow-scripts' src=/static/inner></iframe>"), {}),
    "/outer-link": (page("window.x=1", "<iframe src=/static/reader?tab=home></iframe>"), {}),
    "/static/reader": (page(f"var t=new URLSearchParams(location.search).get('tab');{OUT}.innerHTML='Tab '+t"), {}),
    "/static/inner": (page(LISTEN.replace("BODY", f"{OUT}.innerHTML=e.data")), {}),
    "/static/speaker": (page("onload=function(){top.postMessage({pass:'open'+'sesame',html:'<b>hi</b>'},'*')}"), {}),
    "/eval-scope": (page(f"function go(){{var note=new URLSearchParams(location.search).get('note')||'',box={OUT};eval(\"box.innerHTML='<i>'+note\")}}go()"), {}),
    "/timer-text": (page("var n=new URLSearchParams(location.search).get('name');if(n)setTimeout(\"window.hello='\"+n+\"'\",900)"), {}),
    "/eval-direct": (page("var f=new URLSearchParams(location.search).get('calc');if(f){var tax=2;window.r=eval('tax*'+f)}"), {}),
    "/script-text": (page("var c=new URLSearchParams(location.search).get('cfg');if(c){var s=document.createElement('script');s.append(document.createTextNode(c));document.head.append(s)}"), {}),
    "/attr-node": (page("var c=new URLSearchParams(location.search).get('preview');if(c)document.querySelector('iframe').attributes.srcdoc.value=c", "<iframe srcdoc='<p>x</p>'></iframe>"), {}),
    "/cookie-set": (page("var c=new URLSearchParams(location.search).get('remember');if(c)document.cookie=c"), {}),
    "/safe-cookie": (page("var c=new URLSearchParams(location.search).get('remember');if(c)document.cookie='seen='+encodeURIComponent(c)"), {}),
    "/steer": (page(f"function go(){{var p=location.hash.slice(2);if(!p)return;fetch('/en/view/'+p).then(r=>r.json()).then(function(d){{if(d.next){{location=d.next;return}}{OUT}.innerHTML='<h1>'+d.body+'</h1>'}})}}go()"), {}),
    "/eval-referrer": (page("eval(decodeURIComponent(document.referrer))"), {}),
    "/safe-referrer": (page("var a=document.createElement('a');a.href=document.referrer;document.title=a.hostname"), {}),
    "/in-app": (page("var u=new URLSearchParams(location.search).get('next');if(window.ReactNativeWebView&&u)window.ReactNativeWebView.postMessage(JSON.stringify({type:'open',url:u}))"), {}),
    "/in-app-ios": (page("var h=decodeURIComponent(location.hash.slice(1));if(h&&window.webkit&&window.webkit.messageHandlers)window.webkit.messageHandlers.openPage.postMessage({url:h})"), {}),
    "/in-app-android": (page("var h=decodeURIComponent(location.hash.slice(1));if(typeof ShopAndroid!=='undefined'&&h)ShopAndroid.openPage(h,true)"), {}),
    "/in-app-only": (page(f"var h=decodeURIComponent(location.hash.slice(1));if(window.flutter_inappwebview)window.flutter_inappwebview.callHandler('ready').then(function(){{{OUT}.innerHTML=h}})"), {}),
    "/app-link": (page("var u=new URLSearchParams(location.search).get('next');if(u)document.querySelector('#go').href='shopapp://open?url='+encodeURIComponent(u)", body="<a id=go>Open in the app</a>"), {}),
    "/safe-app": (page("var u=new URLSearchParams(location.search).get('next');if(window.ReactNativeWebView)window.ReactNativeWebView.postMessage(JSON.stringify({type:'open',tab:['home','cart'].indexOf(u)}))"), {}),
    # Escaped, and still wrong for the place.
    "/escaped-href": (page(f"{ESC}if(q){OUT}.innerHTML='<a href=\"'+esc(q)+'\">Go</a>'"), {}),
    "/escaped-onclick": (page(f"function pick(){{}}{ESC}if(q){OUT}.innerHTML='<button onclick=\"pick(\\''+esc(q)+'\\')\">Go</button>'"), {}),
    "/escaped-srcdoc": (page(f"{ESC}if(q){OUT}.innerHTML='<iframe srcdoc=\"'+esc(q)+'\"></iframe>'"), {}),
    "/escaped-tags-only": (page(f"{ESC}if(q){OUT}.innerHTML='<b title=\"'+q.replace(/</g,'&lt;')+'\">Go</b>'"), {}),
    "/escaped-hidden": (page(f"{ESC}if(q){OUT}.innerHTML='<input type=hidden name=q value=\"'+q.replace(/</g,'&lt;')+'\">'"), {}),
    "/escaped-bare": (page(f"{ESC}if(q){OUT}.innerHTML='<b title='+esc(q)+'>Go</b>'"), {}),
    "/escaped-script": (page(f"{ESC}if(q)document.write('<script>var n=\"'+q.replace(/</g,'&lt;')+'\"<\\/script>')"), {}),
    "/escaped-pieces": (page(f"{ESC}if(q){{document.write('<a href=\"');document.write(esc(q));document.write('\">Go</a>')}}"), {}),
    "/hash-onclick": (page(f"function go(){{}}var r=location.hash.slice(1);if(r){OUT}.innerHTML='<b onclick=\"go(\\''+r+'\\')\">Go</b>'"), {}),
    "/escaped-stored-link": (page(f"{ESC}fetch('/api/link').then(function(r){{return r.json()}}).then(function(p){{{OUT}.innerHTML='<h2>'+esc(p.name)+'</h2><a href=\"'+esc(p.website)+'\">Website</a>'}})"), {}),
    "/escaped-message": (page(f"{ESC}addEventListener('message',function(e){{if(e.data&&e.data.link){OUT}.innerHTML='<a href=\"'+esc(e.data.link)+'\">Go</a>'}})"), {}),
    "/escaped-gadget": (page(ESC + DEEP.replace("GUARD", "") + f"deep(location.search);var o={{}};{OUT}.innerHTML='<a href=\"'+esc(o.helpUrl||'/help')+'\">Help</a>'"), {}),
    "/href-blocklist": (page(f"{ESC}if(q&&!/^javascript:/i.test(q.trim())){{var a=document.createElement('a');a.textContent='Go';a.href=q;{OUT}.append(a)}}"), {}),
    "/open-blocklist": (page(f"{ESC}if(q&&q.indexOf('javascript:')<0)document.getElementById('b').onclick=function(){{open(q)}}", body="<button id=b>Go</button><div id=out></div>"), {}),
    "/safe-protocol": (page(f"{ESC}if(q){{var u=new URL(q,location.href);if(/^https?:$/.test(u.protocol))document.getElementById('b').onclick=function(){{open(q)}}}}", body="<button id=b>Go</button><div id=out></div>"), {}),
    "/safe-escaped": (page(f"{ESC}if(q){OUT}.innerHTML='<b title=\"'+esc(q)+'\">'+esc(q)+'</b><a href=\"/search?x='+encodeURIComponent(q)+'\">Go</a>'"), {}),
    "/safe-onclick": (page(f"function pick(){{}}{ESC}if(q){OUT}.innerHTML='<button onclick=\"pick('+esc(JSON.stringify(q))+')\">Go</button>'"), {}),
    "/safe-href": (page(f"{ESC}if(/^https?:[/][/]/i.test(q)){OUT}.innerHTML='<a href=\"'+esc(q)+'\">Go</a>'"), {}),
    # One value switches off the code that uses another, so testing them together sees nothing.
    "/masked-param": (page(f"var p=new URLSearchParams(location.search);if(!p.get('embed')&&!p.get('print')){{var t=p.get('title');if(t){OUT}.innerHTML=t}}"), {}),
    "/masked-gadget": (page(DEEP.replace("GUARD", "") + f"deep(location.search);var o={{}};if(!o.disabled&&!o.silent){OUT}.innerHTML=o.banner||'Welcome'"), {}),
    "/in-quiet": (page(DEEP.replace("GUARD", "") + f"deep(location.search);(function(o){{if('legacy' in o)return;{OUT}.innerHTML=o.banner||'Welcome'}})({{}})"), {}),
    "/late-start": (page(f"setTimeout(function(){{var q=new URLSearchParams(location.search).get('promo');setTimeout(function(){{if(q){OUT}.innerHTML=q}},1200)}},2500)"), {}),
    "/in-check": (page(f"function run(o){{if('json' in o){{throw new Error('unexpected json')}}var c={{}};if(c.zqwidgetHtml){{{OUT}.innerHTML=c.zqwidgetHtml}}}}run({{}})"), {}),
    "/sealed": (page(DEEP.replace("GUARD", "") + "deep(location.hash)", head="<script>[Object,Array,String].forEach(function(b){Object.seal(b.prototype)})</script>"), {}),
    "/sealed-list": (page(LISTS + "lists(location.hash)", head="<script>Object.preventExtensions(Object.prototype)</script>"), {}),
    # Private lines: a port skips every check the page makes on ordinary messages once somebody holds it.
    "/port-taken": (page(f"addEventListener('message',function(e){{if(e.data&&e.data.kind==='connect'&&e.ports[0]){{e.ports[0].onmessage=function(m){{if(m.data.op==='draw'){OUT}.innerHTML=m.data.html}}}}}})"), {}),
    "/port-handed": (page(f"var c=new MessageChannel();c.port1.addEventListener('message',function(m){{if(m.data.op==='draw'){OUT}.innerHTML=m.data.html}});c.port1.start();onload=function(){{parent.postMessage('ready','*',[c.port2])}}"), {}),
    "/safe-port-checked": (page(f"addEventListener('message',function(e){{if(e.origin!=='https://partner.example')return;e.ports[0].onmessage=function(m){{{OUT}.innerHTML=m.data}}}})"), {}),
    "/safe-port-self": (page(f"var c=new MessageChannel();c.port1.onmessage=function(m){{{OUT}.innerHTML=m.data}};c.port2.postMessage('<b>tick</b>')"), {}),
    "/safe-port-partner": (page(f"var c=new MessageChannel();c.port1.onmessage=function(m){{{OUT}.innerHTML=m.data}};onload=function(){{parent.postMessage('ready','https://partner.example',[c.port2])}}"), {}),
    "/broadcast": (page(f"new BroadcastChannel('cart').onmessage=function(m){{if(m.data.op==='draw'){OUT}.innerHTML=m.data.html}}"), {}),
    "/worker-echo": (page(f"var w=new Worker('/static/echo.js');w.onmessage=function(m){{{OUT}.innerHTML=m.data.html}};w.postMessage({{q:new URLSearchParams(location.search).get('q')||'tea'}})"), {}),
    "/worker-eval": (page("var w=new Worker('/static/calc.js');w.postMessage({sum:new URLSearchParams(location.search).get('sum')||'1+1'})"), {}),
    "/worker-import": (page("new Worker('/static/lang.js?'+new URLSearchParams({lang:new URLSearchParams(location.search).get('lang')||'en'}))"), {}),
    "/real-click": (page(f"document.getElementById('go').addEventListener('click',function(e){{if(!e.isTrusted)return;{OUT}.innerHTML=new URLSearchParams(location.search).get('q')}})", "<button id=go>Show</button><div id=out></div>"), {}),
    "/real-message": (page(f"addEventListener('message',function(e){{if(!e.isTrusted)return;{OUT}.innerHTML=e.data}})"), {}),
    "/leak-port": (page("addEventListener('message',function(e){if(e.data==='session?'&&e.ports[0])e.ports[0].postMessage({session_token:'a81f0c44d2e94b7fae10c3'})})"), {}),
    "/leak-port-handed": (page("var c=new MessageChannel();c.port1.postMessage({access_token:'a81f0c44d2e94b7fae10c3'});onload=function(){parent.postMessage('ready',{targetOrigin:'*',transfer:[c.port2]})}"), {}),
    "/safe-leak-port": (page("var c=new MessageChannel();c.port2.onmessage=function(){};c.port1.postMessage({access_token:'a81f0c44d2e94b7fae10c3'});onload=function(){parent.postMessage('ready','https://partner.example',[c.port2])}"), {}),
    "/socket-host": (page(f"var h=new URLSearchParams(location.search).get('feed')||location.host+'/ws/room';var s=new WebSocket('ws://'+h);s.onmessage=function(e){{{OUT}.innerHTML=JSON.parse(e.data.slice(2))[1].from.name}}"), {}),
    "/worker-blob": (page("var w=new Worker(URL.createObjectURL(new Blob(['onmessage=function(m){postMessage(eval(m.data))}'])));w.postMessage(new URLSearchParams(location.search).get('sum')||'1+1')"), {}),
    "/safe-worker": (page(f"var w=new Worker('/static/echo.js');w.onmessage=function(m){{{OUT}.textContent=m.data.html}};w.postMessage({{q:new URLSearchParams(location.search).get('q')||'tea'}})"), {}),
    "/fetch-bare-host": (page(f"var r=new URLSearchParams(location.search).get('region')||'eu';fetch('https://'+r+'.api.example.com/banner.json').then(r=>r.json()).then(function(d){{{OUT}.innerHTML=d.html}}).catch(function(){{}})"), {}),
    "/fetch-api-host": (page(f"var h=new URLSearchParams(location.search).get('api')||location.host;var x=new XMLHttpRequest();x.open('GET','//'+h+'/api/me');x.onload=function(){{{OUT}.innerHTML='Hi '+JSON.parse(x.responseText).user.displayName}};x.send()"), {}),
    "/safe-fetch-host": (page(f"var r=new URLSearchParams(location.search).get('region')||'eu';if(!/^[a-z]{{2}}$/.test(r))r='eu';fetch('https://'+r+'.api.example.com/banner.json').then(r=>r.json()).then(function(d){{{OUT}.innerHTML=d.html}}).catch(function(){{}})"), {}),
    "/beacon": (page("onload=function(){navigator.sendBeacon(new URLSearchParams(location.search).get('log')||'/log',JSON.stringify({page:location.pathname}))}"), {}),
    "/leak": (page("onload=function(){parent.postMessage({kind:'ready',access_token:'a81f0c44d2e94b7fae10c3'},'*')}"), {}),
    "/leak-reply": (page(LISTEN.replace("BODY", "if(e.data==='hello')e.source.postMessage({session_token:'a81f0c44d2e94b7fae10c3'},e.origin)")), {}),
    "/safe-leak": (page("onload=function(){parent.postMessage({kind:'ready',access_token:'a81f0c44d2e94b7fae10c3'},'https://partner.example');parent.postMessage({kind:'ready',status_code:'success'},'*')}"), {}),
    "/safe-leak-frame": (page("onload=function(){parent.postMessage({access_token:'a81f0c44d2e94b7fae10c3'},'*')}"), {"x-frame-options": "DENY"}),
}
API = {
    "/static/echo.js": ("onmessage=function(m){postMessage({html:'You searched '+m.data.q})}", "text/javascript"),
    "/static/calc.js": ("onmessage=function(m){postMessage(eval(m.data.sum))}", "text/javascript"),
    "/static/lang.js": ("var l=new URLSearchParams(location.search).get('lang');importScripts(l.indexOf('//')>=0?l:'/static/'+l+'.js')", "text/javascript"),
    "/static/en.js": ("self.words={hi:'Hi'}", "text/javascript"),
    "/api/news.xml": ('<?xml version="1.0"?><rss><channel><item id="7"><title>New lamp in stock</title></item></channel></rss>', "application/xml"),
    "/api/guarded": (")]}'\n" + json.dumps({"nick": "Sam Lee"}), "application/json"),
    "/api/state": (json.dumps({"nick": "Sam Lee", "status": "active"}), "application/json"),
    "/static/moved2.js": (f"fetch('/api/me').then(r=>r.json()).then(d=>{{{OUT}.innerHTML=d.user.bio}})", "text/javascript"),
    "/api/link": (json.dumps({"name": "Sam Lee", "website": "https://sam.example/"}), "application/json"),
    "/api/me": (json.dumps({"user": {"id": 7, "displayName": "Sam Lee", "bio": "likes tea", "role": "member"}}), "application/json"),
    "/api/teams": (json.dumps({"items": [{"teamName": "Red team", "id": "t1"}, {"teamName": "Blue team", "id": "t2"}]}), "application/json"),
    "/api/items/v1/7": (json.dumps({"title": "Lamp", "id": 7}), "application/json"),
    "/locales/en/shop.json": (json.dumps({"currency": "EUR", "welcome": "Welcome to the lamp shop"}), "application/json"),
    "/locales/en/tips.json": (json.dumps({"about": "About our lamps", "tip": "Turn it off first", "greeting": "Hello {{name}}"}), "application/json"),
    "/locales/en/legal.json": (json.dumps({"strict": "All rights reserved", "loose": "Terms apply to you"}), "application/json"),
    "/locales/en/common.json": (json.dumps({"title": "Lamps for every room"}), "application/json"),
    "/api/reviews": (json.dumps({"translations": [{"lang": "en", "text": "Great lamp, thanks Sam"}]}), "application/json"),
    "/api/cart": (json.dumps({"count": 1, "currency": "USD"}), "application/json"),
    "/api/legacy": (json.dumps({"q": "hello"}), "text/html; charset=utf-8"),
    "/static/ok.js": ("window.ok=1;", "text/javascript"),
}
# path -> (query, card, status) that must be reported. None: nothing better than a near miss.
EXPECT: dict[str, tuple[str, str | None, str | None]] = {
    "/field": ("", "api-field", "runs"), "/field-tab": ("", "api-field", "runs"), "/hidden-param": ("", "url-value", "runs"),
    "/param-csp": ("", "url-value", "csp"), "/proto-chain": ("", "proto-chain", "runs"), "/proto-numeric": ("", "proto-writer", "reaches"),
    "/proto-gadget": ("", "proto-gadget", "runs"), "/proto-global": ("", "proto-chain", "runs"), "/proto-document": ("", "proto-gadget", "runs"), "/proto-element": ("", "proto-gadget", "runs"),
    "/safe-global": ("", None, None), "/clobber": ("", "clobber", "runs"), "/markup": ("", "markup-gadget", "runs"),
    "/message": ("", "message", "runs"), "/message-weak": ("", "message", "runs"), "/storage": ("", "storage", "runs"),
    "/name": ("", "window-name", "runs"), "/paste": ("", "paste", "runs"), "/file": ("", "filename", "runs"),
    "/traversal": ("", "path-traversal", "reaches"), "/template": ("", "template", "runs"), "/clean-edit": ("", "clean-then-edit", "runs"), "/clean-wrap": ("", "clean-then-edit", "cleaned"),
    "/cart": ("", "proto-gadget", "runs"), "/swatch": ("", "proto-gadget", "runs"), "/form-chain": ("", "proto-chain", "runs"), "/message-merge": ("", "proto-chain", "runs"),
    "/json-merge": ("", "proto-writer", "reaches"), "/return-click": ("", "url-value", "runs"), "/safe-merge": ("", None, None),
    "/param-regex": ("", "url-value", "runs"), "/param-loop": ("", "url-value", "runs"),
    "/live": ("", "pushed", "runs"), "/live-events": ("", "pushed", "runs"), "/safe-live": ("", None, None),
    "/proto-crash": ("", "proto-gadget", "crash"), "/typed": ("", "typed", "runs"), "/fetch-host": ("", "path-traversal", "runs"), "/search-eval": ("", "url-value", "runs"), "/cookie": ("", "storage", "runs"), "/message-regex": ("", "message", "runs"),
    "/policy": ("", "open-policy", "lead"), "/base": ("", "base-tag", "lead"), "/cached": ("", "cached-nonce", "lead"),
    "/jsonp-user": ("", "jsonp", "lead"), "/charset": ("", "no-charset", "lead"), "/legacy-user": ("", "json-as-html", "lead"),
    "/graphql-names": ("", "api-field", "runs"), "/guarded-json": ("", "api-field", "runs"), "/route#/settings": ("", "url-value", "runs"), "/route#/item/42": ("", "url-value", "runs"),
    "/status-map": ("", "api-field", "runs"), "/frames": ("", "message", "runs"), "/cookie-gate": ("", "api-field", "runs"), "/moved-script": ("", "api-field", "runs"),
    "/message-parent": ("", "message", "runs"), "/message-noframe": ("", "message", "lead"), "/safe-message-self": ("", None, None), "/safe-form": ("", None, None),
    "/clean-ok": ("", None, None), "/safe-field": ("", None, None), "/safe-param": ("", None, None), "/safe-proto": ("", None, None),
    "/safe-message": ("", None, None), "/safe-traversal": ("", None, None),
}
EXPECT |= {
    "/wording-focus": ("", "clean-then-edit", "runs"), "/wording-caught": ("", "wrong-escape", "runs"),
    "/wording-throws": ("", "wording", "runs"), "/wording-breaks": ("", "wording", "runs"), "/wording-cleaners": ("", "clobber", "runs"),
    "/wording": ("", "wording", "runs"), "/wording-mixed": ("", "wording", "runs"), "/wording-escaped": ("", "wrong-escape", "runs"), "/wording-picked": ("", "path-traversal", "reaches"), "/user-translations": ("", "api-field", "runs"),
    "/news": ("", "api-field", "runs"), "/safe-news": ("", None, None), "/echo?promo=summerdeal": ("", "url-value", "runs"), "/safe-echo?promo=summerdeal": ("", None, None),
    "/proto-nested": ("", "proto-gadget", "runs"), "/define": ("", "proto-gadget", "runs"), "/proto-headers": ("", "proto-gadget", "reaches"),
    "/clobber-base": ("", "clobber", "runs"), "/markup-first": ("", "markup-gadget", "runs"), "/enter": ("", "typed", "runs"),
    **{f"/message-{n}": ("", "message", "runs") for n in ("prefix", "base64", "query", "packed", "secret", "list", "late", "sampled", "frame")},
    "/message-frame-closed": ("", "message", "lead"), "/message-null": ("", "message", "runs"), "/message-null-storage": ("", "message", "lead"),
    "/message-null-cut": ("", "message", "lead"), "/message-null-framed": ("", "message", "runs"), "/message-shut": ("", "message", "lead"), "/message-opened": ("", "message", "runs"), "/message-gone": ("", None, None), "/safe-message-list": ("", None, None),
    **{f"/{n}": ("", "url-value", "runs") for n in ("eval-scope", "eval-direct", "timer-text", "script-text", "attr-node")}, "/cookie-set": ("", "cookie-set", "reaches"), "/safe-cookie": ("", None, None),
    "/steer": ("", "path-traversal", "reaches"), "/in-check": ("", "proto-gadget", "runs"), "/safe-referrer": ("", None, None), "/eval-referrer": ("", "window-name", "runs"), "/late-start": ("", "url-value", "runs"),
    "/masked-param": ("", "url-value", "runs"), "/masked-gadget": ("", "proto-chain", "runs"), "/in-quiet": ("", "proto-chain", "runs"),
    **{f"/{n}?q=tea": ("", "wrong-escape", "runs") for n in ("escaped-href", "escaped-onclick", "escaped-srcdoc", "escaped-tags-only", "escaped-hidden", "escaped-bare", "escaped-script", "escaped-pieces")},
    **{f"/{n}": ("", "wrong-escape", "runs") for n in ("hash-onclick", "escaped-stored-link", "escaped-message")}, "/escaped-gadget": ("", "proto-chain", "runs"),
    **{f"/{n}?q=tea": ("", None, None) for n in ("safe-escaped", "safe-onclick", "safe-href")},
    **{f"/{n}?q=tea": ("", "url-value", "runs") for n in ("href-blocklist", "open-blocklist")}, "/safe-protocol?q=tea": ("", "url-value", "reaches"),
    "/in-app": ("", "app-bridge", "reaches"), "/in-app-ios": ("", "app-bridge", "reaches"), "/in-app-android": ("", "app-bridge", "reaches"),
    "/in-app-only": ("", "url-value", "runs"), "/app-link": ("", "app-bridge", "reaches"), "/safe-app": ("", None, None), "/sealed": ("", None, None), "/sealed-list": ("", "proto-writer", "reaches"),
    "/outer": ("", "message", "runs"), "/outer-link": ("", "url-value", "runs"), "/port-taken": ("", "message", "runs"), "/port-handed": ("", "message", "runs"), "/safe-port-checked": ("", None, None), "/safe-port-self": ("", None, None), "/safe-port-partner": ("", None, None),
    "/broadcast": ("", "message", "lead"), "/worker-echo": ("", "url-value", "runs"), "/worker-eval": ("", "url-value", "runs"), "/worker-import": ("", "url-value", "runs"),
    "/real-click": ("", "url-value", "runs"), "/leak-port": ("", "message-leak", "told"), "/leak-port-handed": ("", "message-leak", "told"), "/safe-leak-port": ("", None, None),
    "/socket-host": ("", "path-traversal", "reaches"), "/fetch-bare-host": ("", "path-traversal", "reaches"), "/fetch-api-host": ("", "path-traversal", "runs"), "/safe-fetch-host": ("", None, None), "/worker-blob": ("", "url-value", "runs"), "/safe-worker": ("", None, None), "/real-message": ("", "message", "runs"), "/beacon": ("", "path-traversal", "reaches"),
    "/leak": ("", "message-leak", "told"), "/leak-reply": ("", "message-leak", "told"), "/safe-leak": ("", None, None), "/safe-leak-frame": ("", None, None),
}
PAGES["/legacy-user"] = (page("fetch('/api/legacy').then(r=>r.json()).then(d=>{window.L=d.q})"), {"content-security-policy": "base-uri 'none'"})


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        self.answer = json.dumps({"data": {"profile": {"bio": "likes tea"}} if asked.get("operationName") == "GetProfile" else {"flags": {"dark": "on x"}}})
        self.do_GET()

    answer = "{}"

    def do_GET(self):
        parts = urlsplit(self.path)
        if self.headers.get("User-Agent", "").startswith("Go-http-client/"):    # a watcher on this machine that calls every local port
            return self.send_error(404)
        status, headers = 200, {"content-type": HTML}
        if parts.path == "/ws/room":
            self.server.seen.append(self.path)
            return self.chat()
        if parts.path in PAGES:
            body, extra = PAGES[parts.path]
            if "ECHO" in body:      # a careful server: escaped for the script it stands in
                body = body.replace("ECHO", json.dumps(dict(parse_qsl(parts.query)).get("promo", ""))[1:-1].replace("<", "\\u003c"))
            headers.update(extra)
        elif parts.path in API:
            body, headers["content-type"] = API[parts.path]
        elif parts.path == "/graphql":
            body, headers["content-type"] = self.answer, "application/json"
        elif parts.path == "/static/moved.js":
            status, body, headers["location"] = 302, "", "/static/moved2.js"
        elif parts.path == "/events":
            body, headers["content-type"] = 'event: note\ndata: {"text": "Backup finished"}\n\n', "text/event-stream"
        elif parts.path == "/feed":
            body = dict(parse_qsl(parts.query)).get("cb", "cb") + '({"ok":1})'
            headers["content-type"] = "text/javascript"
        else:
            status, body = 404, "not found"
        data = body.encode()
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        self.server.seen.append(self.path)

    def chat(self):
        """Just enough WebSocket to say one socket.io style message."""
        key = self.headers.get("Sec-WebSocket-Key", "") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        for k, v in (("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())):
            self.send_header(k, v)
        self.end_headers()
        said = b'42["event",{"kind":"chat","from":{"name":"Sam","id":"u7"},"text":"hi"}]'
        self.wfile.write(bytes([0x81, len(said)]) + said)
        self.wfile.flush()
        self.rfile.read(1)      # until the page goes away
        self.close_connection = True

    def log_message(self, *args):
        pass


@contextmanager
def serve():
    """Run the lab on a free local port. ``server.seen`` lists every request it got."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", server
    finally:
        server.shutdown()
