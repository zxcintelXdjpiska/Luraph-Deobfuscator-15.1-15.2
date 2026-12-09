'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const harness = require('./pes-harness');
const { runBounded, sandboxEnvironment } = require('./support/pes-bounded-process');

// Slot numbers and the interception point belong to this verified build.
// Refuse other inputs before evaluating them, including modified lookalikes.
const SAMPLE_SHA256 = 'c4052c4032df79a0671272a4b68e4572474a5a8ed13ef4592987f04ce9548e80';
const PROFILE = 'flowvm-v15-c4052c40';
const HOOK = 'l_0IoI0=IIo1I(o010l,nil,{Ol010O0})';
const STOP = '__FLOWVM_CAPTURE_STOP__';

function sha256(bytes) { return crypto.createHash('sha256').update(bytes).digest('hex'); }

function buildHarness(source) {
  if (sha256(Buffer.from(source, 'latin1')) !== SAMPLE_SHA256) return null;
  if (source.split(HOOK).length !== 2) throw new Error('Flow VM capture hook is not unique');
  const guest = source.replace(HOOK, `__flow_capture(o010l,oIOl);error("${STOP}",0);${HOOK}`);
  const runtime = path.join(__dirname, '..', 'runtime');
  // Callbacks avoid replacement-string interpretation of dollar signs in input.
  return fs.readFileSync(path.join(runtime, 'pes-flowvm-bootstrap.luau'), 'utf8')
    .replace('__MODEL_SOURCE', () => harness.longString(fs.readFileSync(path.join(runtime, 'pes-datatypes.luau'), 'utf8')))
    .replace('__DATE_SOURCE', () => harness.longString(fs.readFileSync(path.join(runtime, 'pes-datetime.luau'), 'utf8')))
    .replace('__GUEST_SOURCE', () => harness.longString(guest));
}

function tableAt(graph, ref) {
  if (!Number.isInteger(ref?.ref) || ref.ref < 1 || ref.ref > graph.nodes.length) {
    throw new Error('invalid Flow VM table reference');
  }
  const node = graph.nodes[ref.ref - 1];
  if (node.id !== ref.ref || !Array.isArray(node.entries)) throw new Error('invalid Flow VM table node');
  return new Map(node.entries.map(entry => [entry.key, entry.value]));
}

function bufferAt(value) {
  if (value?.kind !== 'buffer' || !Number.isInteger(value.bytes) || value.bytes < 0 ||
      value.hex?.length !== value.bytes * 2 || !/^[0-9a-f]*$/.test(value.hex)) {
    throw new Error('invalid Flow VM bytecode buffer');
  }
  return Buffer.from(value.hex, 'hex');
}

function summarize(graph) {
  if (graph.format_version !== 1 || !Array.isArray(graph.nodes) || graph.nodes.length > 4096) {
    throw new Error('invalid Flow VM graph');
  }
  const proto = tableAt(graph, graph.roots.prototype);
  const constants = tableAt(graph, proto.get(11));
  const children = tableAt(graph, proto.get(54));
  const instructions = proto.get(73);
  if (!Number.isInteger(instructions) || instructions <= 0 || instructions > 1000000) {
    throw new Error('invalid Flow VM instruction count');
  }
  const bytecode = bufferAt(proto.get(29));
  if (bytecode.length !== instructions * 12) throw new Error('Flow VM bytecode length/count mismatch');
  const state = tableAt(graph, graph.roots.state);
  const lazyConstants = [...constants.values()].filter(value => value?.ref).length;
  return { bytecode, metadata: {
    profile: PROFILE, status: 'captured', result_kind: 'bootstrap-prototype-dump',
    full_devirtualization: false, payload_entry_executed: false,
    stopped_at: 'before-root-closure', instruction_encoding: 'encrypted-state-dependent',
    root: { id: proto.get(26), interpreter_tag: proto.get(65), instructions,
      bytecode_bytes: bytecode.length, bytecode_sha256: sha256(bytecode),
      constants: constants.size, lazy_constants: lazyConstants, children: children.size,
      child_headers: [...children].map(([index, ref]) => {
        const child = tableAt(graph, ref);
        return { index, id: child.get(26), lazy: child.get(20),
          packed_bytes: child.get(78), seed: child.get(89) };
      }) },
    graph_tables: graph.nodes.length, helper_stream_bytes: tableAt(graph, state.get(119)).size,
    limitations: ['Instruction words remain encrypted and depend on VM control state.',
      'Lazy constants and child bodies have not been decoded.',
      'This profile supports only the exact SHA-256 of the attached sample.'],
  } };
}

async function capture(job, directory, seconds) {
  let content = buildHarness(job.source);
  if (content === null) return { status: 'unsupported input fingerprint', runtime_executed: false,
    supported_sha256: SAMPLE_SHA256, full_devirtualization: false };
  const deadline = Date.now() + seconds * 1000;
  let scopeSource;
  if (job.args.flowScopes) {
    const scoped = await require('./pes-flow-vm-scopes').build(job.sourcePath, directory, seconds);
    content = scoped.content;
    scopeSource = scoped.sourceFile;
  }
  const harnessPath = path.join(directory, 'pes-bootstrap.harness.luau');
  fs.writeFileSync(harnessPath, content, 'latin1');
  try {
    const result = await runBounded(harness.findLuau(), [harnessPath], {
      cwd: directory, timeoutMs: Math.max(1, deadline - Date.now()), maxOutputBytes: 12 * 1024 * 1024,
      memoryMiB: process.platform === 'win32' ? 768 : undefined, env: sandboxEnvironment(),
    });
    fs.writeFileSync(path.join(directory, 'pes-bootstrap.log'), result.stdout + result.stderr, 'utf8');
    const prefix = '__FLOWVM_GRAPH__';
    const lines = result.stdout.replace(/\r\n/g, '\n').split('\n');
    const captures = lines.filter(line => line.startsWith(prefix));
    if (result.code !== 0 || result.error || result.timedOut || result.outputLimited || captures.length !== 1 ||
        !result.stdout.includes('__FLOWVM_STATUS__\tfalse\ttrue\t')) {
      return { status: 'bootstrap capture failed', runtime_executed: true,
        full_devirtualization: false, timed_out: result.timedOut,
        output_limited: result.outputLimited, process_exit_code: result.code, log: 'pes-bootstrap.log' };
    }
    const graph = JSON.parse(captures[0].slice(prefix.length));
    const { bytecode, metadata } = summarize(graph);
    if (job.args.flowScopes) {
      if (!graph.roots.scopes || !graph.roots.upvalues ||
          metadata.root.bytecode_sha256 !== 'ff18288bc303c5c7e2f0bdddf104d1759ff8099072f743dceb5a6090700a900e') {
        throw new Error('Flow VM scope capture changed the pinned root bytecode or omitted its scopes');
      }
      metadata.result_kind = 'bootstrap-closure-state-dump';
      metadata.stopped_at = 'after-root-closure-before-payload';
      metadata.scope_metadata = 'pes-scopes.json';
      metadata.source_ast = 'pes-source.ast.json';
      metadata.limitations.push('Function identity and shared mutable upvalues require reconstruction from scope metadata.');
    }
    fs.writeFileSync(path.join(directory, 'pes-prototype.json'), JSON.stringify(graph, null, 2) + '\n', { flag: 'wx' });
    fs.writeFileSync(path.join(directory, 'pes-bytecode.bin'), bytecode, { flag: 'wx' });
    fs.writeFileSync(path.join(directory, 'pes-bootstrap.json'), JSON.stringify(metadata, null, 2) + '\n', { flag: 'wx' });
    return { ...metadata, runtime_executed: true, graph: 'pes-prototype.json', bytecode: 'pes-bytecode.bin',
      summary: 'pes-bootstrap.json', log: 'pes-bootstrap.log' };
  } finally {
    if (!job.args.keepHarness && fs.existsSync(harnessPath)) fs.unlinkSync(harnessPath);
    if (!job.args.keepHarness && scopeSource && fs.existsSync(scopeSource)) fs.unlinkSync(scopeSource);
  }
}

module.exports = { buildHarness, capture, summarize, SAMPLE_SHA256 };
