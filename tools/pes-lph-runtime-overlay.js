'use strict';
 
 
const fs = require('fs');
const path = require('path');

module.exports = function overlay(runtime) {
  const shared = fs.readFileSync(path.join(__dirname, '../runtime/pes-journal-template.luau'), 'utf8');
  const extract = (start, end) => {
    const a = shared.indexOf(start);
    const b = shared.indexOf(end, a);
    if (a < 0 || b < 0) throw new Error('Shared journal anchor missing');
    return shared.slice(a, b);
  };
  const replace = (anchor, value) => {
    if (!runtime.includes(anchor)) throw new Error(`Newer runtime journal anchor missing: ${anchor.slice(0, 60)}`);
    runtime = runtime.replace(anchor, value);
  };
   
   
  const durable = text => text.replaceAll('R.print(', 'CHAIN.journalPrint(')
    .replaceAll(' .. R.rep(" ", 8192)', '')
     
     
    .replace('local hex = R.gsub(detail, ".", function(c) return R.fmt("%02x", R.byte(c)) end)',
      'local hex = R.gsub(detail, "[%c%%\\128-\\255]", function(c) return R.fmt("%%%02x", R.byte(c)) end)')
    .replace('"\\0LPH " .. CHAIN.eventCount', '"\\0LPH-T " .. CHAIN.eventCount');
  replace('local PMT = {}', `function CHAIN.journalPrint(text)
    if R.hostFlush then R.print(text); R.hostFlush()
    else R.print(text .. R.rep(" ", 8192)) end
  end
` + durable(extract('-- Durable journal independent', 'local PMT = {}')) + 'local PMT = {}');
  replace('R.insert(b.lines, stmt)', 'R.insert(b.lines, stmt)\n' +
    'if CFG.lph_journal then CHAIN.event(stmt.call and "statement-call" or stmt.header and "block" or "statement", stmt.call or stmt.header or stmt.text or "") end');
  replace('PMT.__index = function(p, k)', 'PMT.__index = function(p, k)\n' +
    'if CFG.lph_journal then CHAIN.event("prop", CHAIN.describe(p).."["..CHAIN.describe(k).."]") end');
  replace('PMT.__newindex = function(p, k, v)', 'PMT.__newindex = function(p, k, v)\n' +
    'if CFG.lph_journal then CHAIN.event("write-attempt", CHAIN.describe(p).."["..CHAIN.describe(k).."] = "..CHAIN.describe(v)) end');
  replace('for _, entry in changes do CHAIN.propertyChanged(entry[1], entry[2], entry[3]) end',
    'for _, entry in changes do CHAIN.propertyChanged(entry[1], entry[2], entry[3]) end\n' +
    'if CFG.lph_journal then CHAIN.event("write-return",CHAIN.describe(p).."["..CHAIN.describe(k).."]") end');
  replace('local function onCall(p, ...)', 'local function onCall(p, ...)\n' +
    'if CFG.lph_journal then local parts={} for i=1,R.select("#",...) do R.insert(parts,CHAIN.describe(R.select(i,...))) end CHAIN.event("call-attempt",CHAIN.describe(p).."("..R.concat(parts,", ")..")") end');
  replace('function CHAIN.observeHook(name, ...)', `function CHAIN.observeHook(name, ...)
    local described={}
    for i=1,R.select("#",...) do R.insert(described,CHAIN.describe(R.select(i,...))) end
    CHAIN.event("hook-call",name.."("..R.concat(described,", ")..") -> replacement")
`);
  replace('function CHAIN.missingModule(text, target)', 'function CHAIN.missingModule(text, target)\n' +
    'if CFG.lph_journal then CHAIN.event("module-unavailable", target) end');
  replace('local function runInBlock(block, fn, ...)', 'local function runInBlock(block, fn, ...)\n' +
    'if CFG.lph_journal then CHAIN.event("callback-enter","modeled invocation; nargs="..R.select("#",...)) end');
  replace('local res = table.pack(coroutine.resume(th, ...))', 'local res = table.pack(coroutine.resume(th, ...))\n' +
    'if CFG.lph_journal then CHAIN.event("callback-result",CHAIN.describe(res[1])..": "..CHAIN.describe(res[2])) end');
  replace('E.loadstring = function(src, chunkname)', 'E.loadstring = function(src, chunkname)\n' +
    durable(extract('\tif CFG.lph_journal and R.type(src) == "string" then', '\tif isP(src) then')));
  replace('local f, err = R.loadstring(patched or src, chunkname)', 'local f, err = R.loadstring(patched or src, chunkname)\n' +
    'if CFG.lph_journal then CHAIN.event("loadstring-result",f and "compiled; execution not implied" or CHAIN.describe(err)) end');
  replace('__index = CFG.getlog and function(_, k)', '__index = (CFG.getlog or CFG.lph_journal) and function(_, k)');
  replace('R.print("[get]", k)', 'if CFG.getlog then R.print("[get]", k) end\n' +
    'if CFG.lph_journal then if CFG.lph_instrumented and CHAIN.instrumentGlobals[k] then CHAIN.ignoredHookReads=(CHAIN.ignoredHookReads or 0)+1 else CHAIN.event("global",CHAIN.describe(k)) end end');
  replace('local GLOBALS = ENV', 'local GLOBALS = ENV\n' +
    'CHAIN.instrumentGlobals={__SPIN=true,__ENT=true,__PID=true,__PLAST=true,__SKIPP=true,__PF=true,__PA=true,__PK=true,__MK=true,__PCOUNT=true,__ENTER=true}');
  replace('__newindex = function(w, k, v)', '__newindex = function(w, k, v)\n' +
    'if CFG.lph_journal then CHAIN.event("global-write",CHAIN.describe(k).." = "..CHAIN.describe(v)) end');
  replace('local function runMain(resumeRunner)', 'local function runMain(resumeRunner)\n' +
    'if CFG.lph_journal then for t,shadow in R.next,CHAIN.genvShadow do for k,v in R.next,t do shadow[k]=v end end end');
  replace('local body = render()', durable(extract('-- Preserve the original runtime verdict', 'local body = render()')) + 'local body = render()');
  return runtime;
};
