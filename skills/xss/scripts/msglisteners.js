#!/usr/bin/env node
/*
 * msglisteners.js - AST census of message listeners: is each one origin-gated?
 *
 * WHY THIS EXISTS: regex cannot do this job. Binding addEventListener("message", X)
 * to X's real definition needs scope resolution, and in minified bundles X is a single
 * letter (e, t, a) colliding dozens of times per file. A regex pass over one measured
 * build mis-bound handlers to babel helpers and React component constructors
 * and reported "124 un-gated" where the true answer is ZERO. Unminifying first is not a
 * fix either: webcrack managed 115/518 on that corpus (babel stack overflow on the big
 * chunks) and only 17 of the 81 listener-bearing files.
 *
 * It classifies the EVENT TARGET, which is what decides whether a missing origin check
 * is even a bug:
 *   window / iframe.contentWindow -> cross-origin reachable; a missing gate IS the bug
 *   BroadcastChannel / MessagePort / Worker / WebSocket / EventSource
 *                                 -> same-origin by construction; no gate needed
 * On that build, 35 of 37 "un-gated" listeners were BroadcastChannel, and in a second
 * editor corpus every un-gated one was a Worker or React's MessageChannel scheduler.
 * Counting those as
 * findings would have been ~40 false positives.
 *
 * COVERS three registration shapes, with or without the window in front:
 *   X.addEventListener("message", H)  also with `message` in backticks, as Vite and esbuild write it
 *   X.addEventListener(VAR, H)        where VAR resolves to the constant "message"
 *   X.onmessage = H
 *
 * ALSO: files that are CSS batches misnamed .js (they start with
 * `/* __FILE_CONTENT_FOR__:....css`) are reported as notjs_css, NOT as parse failures.
 * 18 such files in one measured corpus looked like an 18-file blind spot and contain no
 * JavaScript at all.
 *
 * KNOWN LIMITS - report these, never fold them into a zero:
 *   - handlers passed as a member expression (this.onMessage) or built by a wrapper
 *     resolve as `unresolved`; resolve those by hand. On that build all 24 such
 *     cases turned out to be source+origin gated.
 *   - a gate can be a HOSTNAME ALLOWLIST (new URL(e).hostname, then
 *     list.some(h => host===h || host.endsWith("."+h))) rather than an .origin compare.
 *     That is a real gate; `hostname` is in the GATE pattern for that reason. Read every
 *     hit before calling it un-gated.
 *   - registration can be DELEGATED: a helper may do the raw
 *     window.addEventListener("message", f) and leave gating to the caller's f. That
 *     reads as gated/ungated depending on f, so trace the caller.
 *
 * Usage: node msglisteners.js <dir-of-js-files>
 * Exit: 0 every file was read, 3 some could not be, 1 none were (so nothing was measured).
 * Requires @babel/parser+traverse+generator: found next to this script, on NODE_PATH, or
 * inside a global `npm install -g webcrack`.
 */

const fs=require('fs'),path=require('path'),crypto=require('crypto');
function babelFolders(){
  let root='';try{root=require('child_process').execFileSync('npm',['root','-g'],{encoding:'utf8',stdio:['ignore','pipe','ignore']}).trim();}catch(e){}
  return root?[path.join(root,'webcrack'),root]:[];}
function babel(name){
  try{return require(name);}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;}
  return require(require.resolve(name,{paths:babel.folders=babel.folders||babelFolders()}));}
let parser,traverse,gen;
try{parser=babel('@babel/parser');traverse=babel('@babel/traverse').default;gen=babel('@babel/generator').default;}
catch(e){console.error('NOT MEASURED: Babel is not installed ('+String(e.message).split('\n')[0]+'). Run: npm install -g webcrack');process.exit(1);}
const root=process.argv[2];
if(!root||!fs.existsSync(root)||!fs.statSync(root).isDirectory()){
  console.error('NOT MEASURED: '+(root?root+' is not a directory':'usage: node msglisteners.js <dir-of-js-files>'));process.exit(1);}
const S={files:0,parse_fail:0,unreadable:0,notjs_css:0,listen_literal:0,listen_var:0,onmessage:0};
const rows=[];
// The text of "x" or `x`, else null.
function text(n){return !n?null:n.type==='StringLiteral'?n.value:n.type==='TemplateLiteral'&&!n.expressions.length?n.quasis[0].value.cooked:null;}
// The property a member expression names, or the name of a global used on its own.
function named(p,n){
  if(n.type==='MemberExpression'||n.type==='OptionalMemberExpression')return n.computed?text(n.property):n.property.name;
  return n.type==='Identifier'&&!p.scope.getBinding(n.name)?n.name:null;}
const GLOBAL={type:'Identifier',name:'window'};
function fnOf(n){return n&&(n.type==='FunctionExpression'||n.type==='ArrowFunctionExpression'||n.type==='FunctionDeclaration'||n.type==='ClassMethod'||n.type==='ObjectMethod')?n:null;}
function resolveFn(p,name){const b=p.scope.getBinding(name);if(!b)return null;const q=b.path;
 if(q.isFunctionDeclaration())return q.node;
 if(q.node&&q.node.init){const f=fnOf(q.node.init);if(f)return f;}
 for(const v of (b.constantViolations||[])){if(v.node&&v.node.right){const f=fnOf(v.node.right);if(f)return f;}}
 return null;}
function tgtClass(p,obj){let c='';try{c=gen(obj).code;}catch(e){}
 if(/^(window|self|globalThis|top|parent)$/.test(c)||/\.contentWindow$/.test(c))return 'window';
 if(obj.type==='Identifier'){const b=p.scope.getBinding(obj.name);
  if(b&&b.path&&b.path.node){let i=b.path.node.init||b.path.node.right;let ic='';try{ic=i?gen(i).code:'';}catch(e){}
   if(/new\s+(window\.)?BroadcastChannel/.test(ic))return 'BroadcastChannel';
   if(/new\s+(window\.)?WebSocket/.test(ic))return 'WebSocket';
   if(/new\s+(window\.)?(Shared)?Worker/.test(ic))return 'Worker';
   if(/new\s+MessageChannel|\.port[12]\b/.test(ic))return 'MessagePort';
   if(/new\s+EventSource/.test(ic))return 'EventSource';
   if(/^window$|^self$|\.contentWindow/.test(ic))return 'window';
   if(ic)return 'other';}}
 if(/BroadcastChannel/.test(c))return 'BroadcastChannel';
 if(/worker/i.test(c))return 'Worker';
 return 'unknown';}
const GATE=/\.origin\s*(===|==|!==|!=)|(===|==|!==|!=)\s*[\w$.]*\.origin|\.(has|includes|indexOf)\([^)]*\.origin|\.source\s*(===|!==|==|!=)|(===|!==)\s*[\w$.]*\.source|hostname/;
// `code` names the whole handler, or what the listener sits in when the handler wasn't found, so two that start alike stay two.
function record(kind,file,tgt,fn,raw,p){
  let code='',whole='';if(fn){try{code=whole=gen(fn).code;}catch(e){}}
  else{const around=p.findParent(function(q){return q.isClass();})||p.getFunctionParent();try{whole=around?gen(around.node).code:'';}catch(e){}}
  const at=p.node.loc?p.node.loc.start.line+':'+p.node.loc.start.column:'?';
  const id=crypto.createHash('sha256').update(whole||raw).digest('hex').slice(0,10);
  const st=!fn?'unresolved':(GATE.test(code)?'gated':'ungated');
  rows.push({kind:kind,file:file,tgt:tgt,st:st,raw:raw,at:at,id:id,code:code.slice(0,240)});}
function* scripts(folder){
  for(const x of fs.readdirSync(path.join(root,folder),{withFileTypes:true})){
    const f=path.join(folder,x.name);
    if(x.isDirectory())yield* scripts(f);
    else if(/\.m?js$/.test(x.name))yield f;}}
for(const f of scripts('')){
  let src;try{src=fs.readFileSync(path.join(root,f),'utf8');}catch(e){S.unreadable++;continue;}
  if(/^\s*\/\*\s*__FILE_CONTENT_FOR__:[^*]*\.css/.test(src)){S.notjs_css++;continue;}
  let ast;try{ast=parser.parse(src,{sourceType:'unambiguous',errorRecovery:true,plugins:['jsx','classProperties']});}catch(e){S.parse_fail++;continue;}
  S.files++;
  traverse(ast,{
    'CallExpression|OptionalCallExpression':function(p){const c=p.node.callee;
      if(named(p,c)!=='addEventListener')return;
      const a=p.node.arguments;if(!a||a.length<2)return;
      const lit=text(a[0]);
      let kind;
      if(lit!==null){ if(lit!=='message')return; kind='addEventListener'; S.listen_literal++; }
      else { let nm=null;
        if(a[0].type==='Identifier'){const b=p.scope.getBinding(a[0].name);
          if(b&&b.path&&b.path.node&&b.path.node.init)nm=text(b.path.node.init);}
        if(nm!=='message')return; kind='addEventListener(VAR)'; S.listen_var++; }
      let fn=fnOf(a[1]);if(!fn&&a[1].type==='Identifier')fn=resolveFn(p,a[1].name);
      let raw='';try{raw=gen(a[1]).code.slice(0,40);}catch(e){}
      record(kind,f,tgtClass(p,c.object||GLOBAL),fn,raw,p);},
    AssignmentExpression:function(p){const l=p.node.left;
      if(named(p,l)!=='onmessage')return;
      S.onmessage++;
      let fn=fnOf(p.node.right);
      if(!fn&&p.node.right.type==='Identifier')fn=resolveFn(p,p.node.right.name);
      let raw='';try{raw=gen(p.node.right).code.slice(0,40);}catch(e){}
      record('onmessage',f,tgtClass(p,l.object||GLOBAL),fn,raw,p);}
  });
}
console.log(JSON.stringify(S));
const missed=S.parse_fail+S.unreadable;
if(!S.files){
  console.log('\nNOT MEASURED: no JavaScript was read in '+root+' ('+missed+' file(s) could not be read or parsed, '+S.notjs_css+' were CSS).');
  process.exit(1);}
if(missed){console.log('\nINCOMPLETE: '+missed+' of '+(S.files+missed)+' files could not be read or parsed; their listeners are not counted below.');process.exitCode=3;}
const m={};rows.forEach(function(r){const k=r.kind+' | '+r.tgt+'/'+r.st;m[k]=(m[k]||0)+1;});
console.log('\n=== kind | target/status ===');
Object.keys(m).sort().forEach(function(k){console.log('  '+k+'  '+m[k]);});
const bad=rows.filter(function(r){return r.st!=='gated'&&(r.tgt==='window'||r.tgt==='unknown');});
console.log('\n=== window/unknown NOT gated ('+bad.length+') ===');
bad.forEach(function(r){console.log('\n--- ['+r.kind+'] '+r.file+' tgt='+r.tgt+' '+r.st+' at='+r.at+' code='+r.id+' expr='+r.raw+'\n'+r.code);});
