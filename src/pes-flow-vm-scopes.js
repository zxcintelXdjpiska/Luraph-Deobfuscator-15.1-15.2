'use strict';
const fs = require('node:fs');
const path = require('node:path');
const harness = require('./pes-harness');
const { getPythonExecutable } = require('./pes-pyenv');
const { runBounded, sandboxEnvironment } = require('./support/pes-bounded-process');

function replaceOnce(source, needle, replacement) {
  if (source.split(needle).length !== 2) throw new Error('Flow VM scope runtime marker is not unique: ' + needle);
  return source.replace(needle, () => replacement);
}

async function build(sourcePath, directory, seconds) {
  const sourceFile = path.join(directory, 'pes-scope-source.luau');
  const metadataFile = path.join(directory, 'pes-scopes.json');
  const astFile = path.join(directory, 'pes-source.ast.json');
  const result = await runBounded(getPythonExecutable(), [
    path.join(__dirname, '../tools/pes_flowvm_scopes.py'), sourcePath, sourceFile, metadataFile, astFile,
  ], { timeoutMs: seconds * 1000, maxOutputBytes: 65536,
    memoryMiB: process.platform === 'win32' ? 1024 : undefined,
    env: sandboxEnvironment({ PYTHONDONTWRITEBYTECODE: '1' }) });
  if (result.code !== 0 || result.error || result.timedOut || result.outputLimited) {
    throw new Error('Flow VM scope instrumentation: ' + (result.stderr || result.error || 'process failed'));
  }
  let runtime = fs.readFileSync(path.join(__dirname, '../runtime/pes-flowvm-bootstrap.luau'), 'utf8');
  runtime = replaceOnce(runtime, 'local captured = false', `local builtinNames={}
for name,value in safe do if hostType(value)=="function" then builtinNames[value]=name end end
for name,lib in {math=math,string=string,table=table,bit32=bit32,buffer=buffer,debug=debug,os=os,coroutine=coroutine,utf8=utf8}do for key,value in lib do if hostType(value)=="function"then builtinNames[value]=name.."."..key end end end
safe.__flow_scopes={}
safe.__flow_register=function(label,getter)local key=label.."|"..tostring(#safe.__flow_scopes+1);safe.__flow_scopes[#safe.__flow_scopes+1]={key,getter}end
local captured = false`);
  runtime = replaceOnce(runtime, 'function(proto, state)', `function(proto, state, scopes, upvalues)
    local functionLabels,scopeResults={},{}
    for _,record in scopes do local label,getter=record[1],record[2];local values=getter();scopeResults[label]=values;if values.__function then functionLabels[values.__function]=label end end`);
  runtime = replaceOnce(runtime, '-- Functions/userdata are evidence only; never call them to serialize.',
    `if kind=="function" then local arity,vararg=debug.info(value,"a");return {kind=kind,label=functionLabels[value],builtin=builtinNames[value],line=debug.info(value,"l"),source=debug.info(value,"s"),arity=arity,vararg=vararg}end
        -- Functions are represented by metadata, not evaluated.`);
  runtime = replaceOnce(runtime, 'local roots = {prototype=encode(proto), state=encode(state)}',
    'local roots = {prototype=encode(proto), state=encode(state), scopes=encode(scopeResults), upvalues=encode(upvalues)}');
  runtime = replaceOnce(runtime, 'safe.rawequal, safe.__flow_capture,',
    'safe.rawequal, safe.__flow_capture, safe.__flow_register,');
  for (const [marker, file] of [
    ['__MODEL_SOURCE', path.join(__dirname, '../runtime/pes-datatypes.luau')],
    ['__DATE_SOURCE', path.join(__dirname, '../runtime/pes-datetime.luau')],
    ['__GUEST_SOURCE', sourceFile],
  ]) runtime = replaceOnce(runtime, marker, harness.longString(fs.readFileSync(file, 'latin1')));
  return { content: runtime, sourceFile };
}

module.exports = { build };
