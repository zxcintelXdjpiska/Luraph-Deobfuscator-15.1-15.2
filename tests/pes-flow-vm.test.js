'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const detect = require('../src/pes-detect');
const harness = require('../src/pes-harness');
const bootstrap = require('../src/pes-flow-vm-bootstrap');

const root = path.resolve(__dirname, '..');
const fixture = path.join(__dirname, 'fixtures', 'pes-flow-scope.luau');
const temp = fs.mkdtempSync(path.join(process.env.OPENCODE_TMP || path.join(os.tmpdir(), 'opencode'), 'flowvm-test-'));
test.after(() => fs.rmSync(temp, { recursive: true, force: true }));

function cli(args) {
  return spawnSync(process.execPath, [path.join(root, 'pesfuscator.js'), ...args], {
    cwd: temp, encoding: 'utf8', timeout: 30000, windowsHide: true,
  });
}

test('Flow VM detection and explicit aliases remain separate from Luraph', () => {
  assert.equal(detect.detect(fs.readFileSync(fixture, 'latin1')).plugin.name, 'flow_vm');
  for (const alias of ['flow_vm', 'flowvm', 'flow-vm']) assert.equal(detect.byName(alias).name, 'flow_vm');
  assert.equal(detect.detect('-- This file was protected using Luraph Obfuscator v15.2\nreturn 1').plugin.name, 'luraph_v15');
  assert.equal(detect.detect('print("-- FlowVM v15.0")').plugin.name, 'generic');
});

test('static cleanup preserves shadowing, duplicate parameters, closures, bytes and loops', () => {
  const output = path.join(temp, 'scope.luau');
  const result = cli([fixture, '-o', output]);
  assert.equal(result.status, 0, result.stderr);
  const run = file => spawnSync(harness.findLuau(), [file], { encoding: 'utf8', timeout: 5000 });
  const original = run(fixture);
  const cleaned = run(output);
  assert.equal(original.status, 0, original.stderr);
  assert.equal(cleaned.status, 0, cleaned.stderr);
  assert.equal(cleaned.stdout, original.stdout);
  assert.match(cleaned.stdout, /hello\s+21\s+16\s+9\s+6\s+AB\s+9/);
  const source = fs.readFileSync(output, 'utf8');
  assert.doesNotMatch(source, /0x1_0|0b1_001/);
  assert.match(source, /local local_0001 = 7/);
  const report = JSON.parse(fs.readFileSync(output + '.pesflow/pes-report.json', 'utf8'));
  assert.equal(report.full_devirtualization, false);
  assert.equal(report.vm_removed, false);
  assert.equal(report.runtime_executed, false);
  assert.equal(report.source_sha256, crypto.createHash('sha256').update(fs.readFileSync(fixture)).digest('hex'));
  assert.ok(report.transformations.locals_renamed > 5);
  assert.ok(report.inspected_char_strings.some(item => item.value === 'AB'));
});

test('default static frontend never evaluates the input', () => {
  const input = path.join(temp, 'must-not-run.txt');
  fs.writeFileSync(input, '-- FlowVM v15.0\nerror("INPUT EXECUTED")\n');
  const result = cli([input, '-o', path.join(temp, 'not-run.luau')]);
  assert.equal(result.status, 0, result.stderr);
  assert.doesNotMatch(result.stderr, /tracing|script error|INPUT EXECUTED/);
});

test('existing output and original input are protected', () => {
  const output = path.join(temp, 'existing.luau');
  fs.writeFileSync(output, 'user content\n');
  const result = cli([fixture, '-o', output]);
  assert.equal(result.status, 1);
  assert.equal(fs.readFileSync(output, 'utf8'), 'user content\n');
  assert.equal(fs.existsSync(output + '.pesflow'), false);
  const input = path.join(temp, 'original.luau');
  fs.copyFileSync(fixture, input);
  const original = fs.readFileSync(input);
  const same = cli([input, '-o', input]);
  assert.equal(same.status, 1);
  assert.deepEqual(fs.readFileSync(input), original);
});

test('parser failure publishes no result or partial report', () => {
  const input = path.join(temp, 'broken.txt');
  const output = path.join(temp, 'broken-output.luau');
  fs.writeFileSync(input, '-- FlowVM v15.0\nreturn (function(\n');
  const result = cli([input, '-o', output]);
  assert.equal(result.status, 1);
  assert.equal(fs.existsSync(output), false);
  assert.equal(fs.existsSync(output + '.pesflow'), false);
  assert.equal(fs.readdirSync(temp).some(name => name.startsWith('.pesflow-')), false);
});

test('long literal blobs are extracted byte for byte without a decoded claim', () => {
  const input = path.join(temp, 'blob.txt');
  const output = path.join(temp, 'blob.luau');
  const blob = 'ABCD'.repeat(160);
  fs.writeFileSync(input, '-- FlowVM v15.0\nreturn "' + blob + '"\n');
  const result = cli([input, '-o', output]);
  assert.equal(result.status, 0, result.stderr);
  const directory = output + '.pesflow';
  const report = JSON.parse(fs.readFileSync(path.join(directory, 'pes-report.json'), 'utf8'));
  const entry = report.strings.find(item => item.blob);
  assert.equal(entry.decoded, false);
  assert.equal(fs.readFileSync(path.join(directory, entry.blob), 'latin1'), blob);
});

test('literal-function extraction routes through Flow VM rather than the Luraph extractor', () => {
  const output = path.join(temp, 'catalog.luau');
  const result = cli([fixture, '-o', output, '--extract-literals']);
  assert.equal(result.status, 0, result.stderr);
  const catalog = path.join(output + '.pesflow', 'pes-catalog.luau');
  assert.equal(fs.existsSync(catalog), true);
  const report = JSON.parse(fs.readFileSync(output + '.pesflow/pes-report.json', 'utf8'));
  assert.ok(report.assigned_functions.some(item => item.target === 'oOo'));
  const parsed = spawnSync(harness.luauAst(), [catalog], { encoding: 'utf8', timeout: 5000 });
  assert.equal(parsed.status, 0, parsed.stderr);
});

test('optional trace reports runtime failure without replacing static output', () => {
  const input = path.join(temp, 'trace-failure.txt');
  const output = path.join(temp, 'trace-failure.luau');
  fs.writeFileSync(input, '-- FlowVM v15.0\nerror("FLOW_TRACE_TEST")\n');
  const result = cli([input, '-o', output, '--flow-trace', '--budget', '1', '--timeout', '20']);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(fs.readFileSync(output + '.pesflow/pes-report.json', 'utf8'));
  assert.equal(report.runtime_executed, true);
  assert.match(report.trace.status, /FLOW_TRACE_TEST/);
  assert.equal(report.full_devirtualization, false);
  assert.match(fs.readFileSync(output, 'utf8'), /error\("FLOW_TRACE_TEST"\)/);
});

test('bootstrap capture refuses unsupported inputs before execution', () => {
  const input = path.join(temp, 'unsupported-flow.txt');
  const output = path.join(temp, 'unsupported-flow.luau');
  const source = '-- FlowVM v15.0\nerror("MUST_NOT_EXECUTE_FLOW_DUMP")\n';
  assert.equal(bootstrap.buildHarness(source), null);
  fs.writeFileSync(input, source);
  const result = cli([input, '-o', output, '--flow-dump']);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(fs.readFileSync(output + '.pesflow/pes-report.json', 'utf8'));
  assert.equal(report.bootstrap.status, 'unsupported input fingerprint');
  assert.equal(report.runtime_executed, false);
  assert.equal(fs.existsSync(output + '.pesflow/pes-bootstrap.log'), false);
  assert.equal(fs.existsSync(output + '.pesflow/pes-prototype.json'), false);
});

test('recognized bootstrap captures the encrypted root before payload execution', () => {
  const sample = path.join(root, 'samples', 'pes-flow-c4052c40.luau');
  const output = path.join(temp, 'captured.luau');
  assert.equal(crypto.createHash('sha256').update(fs.readFileSync(sample)).digest('hex'), bootstrap.SAMPLE_SHA256);
  const result = cli([sample, '-o', output, '--flow-dump', '--timeout', '25']);
  assert.equal(result.status, 0, result.stderr);
  const directory = output + '.pesflow';
  const report = JSON.parse(fs.readFileSync(path.join(directory, 'pes-report.json'), 'utf8'));
  assert.equal(report.bootstrap.status, 'captured', fs.readFileSync(path.join(directory, 'pes-bootstrap.log'), 'utf8'));
  assert.equal(report.runtime_executed, true);
  assert.equal(report.full_devirtualization, false);
  assert.equal(report.bootstrap.payload_entry_executed, false);
  assert.equal(report.bootstrap.root.instructions, 65);
  assert.equal(report.bootstrap.root.constants, 14);
  assert.equal(report.bootstrap.root.children, 3);
  const bytecode = fs.readFileSync(path.join(directory, 'pes-bytecode.bin'));
  assert.equal(bytecode.length, 65 * 12);
  assert.equal(crypto.createHash('sha256').update(bytecode).digest('hex'), report.bootstrap.root.bytecode_sha256);
  const graph = JSON.parse(fs.readFileSync(path.join(directory, 'pes-prototype.json'), 'utf8'));
  assert.equal(bootstrap.summarize(graph).metadata.root.instructions, 65);
  // A valid process exit must not conceal truncated or inconsistent captures.
  const damaged = structuredClone(graph);
  const rootNode = damaged.nodes[damaged.roots.prototype.ref - 1];
  rootNode.entries.find(entry => entry.key === 73).value++;
  assert.throws(() => bootstrap.summarize(damaged), /length\/count mismatch/);
  assert.equal(fs.existsSync(path.join(directory, 'pes-bootstrap.harness.luau')), false);
  const modified = fs.readFileSync(sample, 'latin1') + '\nerror("modified sample")\n';
  assert.equal(bootstrap.buildHarness(modified), null);
});

test('scope capture retains closure bindings without changing the pinned bytecode', () => {
  const sample = path.join(root, 'samples', 'pes-flow-c4052c40.luau');
  const output = path.join(temp, 'scoped.luau');
  const result = cli([sample, '-o', output, '--flow-scopes', '--timeout', '45']);
  assert.equal(result.status, 0, result.stderr);
  const directory = output + '.pesflow';
  const report = JSON.parse(fs.readFileSync(path.join(directory, 'pes-report.json'), 'utf8'));
  assert.equal(report.bootstrap.status, 'captured', fs.readFileSync(path.join(directory, 'pes-bootstrap.log'), 'utf8'));
  assert.equal(report.bootstrap.payload_entry_executed, false);
  assert.equal(report.bootstrap.stopped_at, 'after-root-closure-before-payload');
  assert.equal(report.full_devirtualization, false);
  assert.equal(report.bootstrap.root.bytecode_sha256, 'ff18288bc303c5c7e2f0bdddf104d1759ff8099072f743dceb5a6090700a900e');
  const graph = JSON.parse(fs.readFileSync(path.join(directory, 'pes-prototype.json'), 'utf8'));
  assert.ok(graph.nodes.length > 64);
  assert.ok(graph.roots.scopes.ref && graph.roots.upvalues.ref);
  const functions = graph.nodes.flatMap(node => node.entries.map(entry => entry.value))
    .filter(value => value?.kind === 'function');
  assert.ok(functions.some(fn => fn.builtin === 'bit32.bxor'));
  assert.ok(functions.some(fn => fn.label && fn.line === 645));
  const metadata = JSON.parse(fs.readFileSync(path.join(directory, 'pes-scopes.json'), 'utf8'));
  assert.ok(Object.values(metadata).some(fn => fn.label === 'IIo1I'));
  assert.equal(fs.existsSync(path.join(directory, 'pes-bootstrap.harness.luau')), false);
  assert.equal(fs.existsSync(path.join(directory, 'pes-scope-source.luau')), false);
});
