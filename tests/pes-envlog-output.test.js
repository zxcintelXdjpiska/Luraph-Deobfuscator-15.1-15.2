'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const harness = require('../src/pes-harness');
const detect = require('../src/pes-detect');
const { limitTraceLocals } = require('../src/output/pes-envlog-locals');
const { renderLog } = require('../src/output/pes-envlog-render');

const root = path.resolve(__dirname, '..');
const temp = fs.mkdtempSync(path.join(process.env.OPENCODE_TMP || path.join(os.tmpdir(), 'opencode'), 'envlog-test-'));
test.after(() => fs.rmSync(temp, { recursive: true, force: true }));
let sequence = 0;

function run(source, compileOnly = false) {
  const file = path.join(temp, `check-${++sequence}.luau`);
  const script = compileOnly
    ? `local chunk, reason = loadstring(${harness.longString(source)})\nif not chunk then error(reason, 0) end\nprint("COMPILED")\n`
    : source;
  fs.writeFileSync(file, script, 'utf8');
  return spawnSync(harness.findLuau(), [file], { encoding: 'utf8', timeout: 10000 });
}

function cli(args) {
  return spawnSync(process.execPath, [path.join(root, 'pesfuscator.js'), ...args], {
    cwd: temp, encoding: 'utf8', timeout: 15000, windowsHide: true,
  });
}

test('large flattened traces compile without exceeding Luau local registers', () => {
  // Keep every binding live and avoid constant folding, which can eliminate
  // hundreds of literal locals before the register allocator sees them.
  const source = 'local function identity(value) return value end\n' +
    Array.from({ length: 900 }, (_, index) => `local value${index} = identity(${index})`).join('\n') +
    '\nlocal values = {' + Array.from({ length: 900 }, (_, index) => `value${index}`).join(', ') +
    '}\nprint(values[1], values[451], values[900])\n';
  const original = run(source, true);
  assert.notEqual(original.status, 0);
  assert.match(original.stderr, /Out of local registers/);
  const cleaned = run(limitTraceLocals(source));
  assert.equal(cleaned.status, 0, cleaned.stderr);
  assert.match(cleaned.stdout, /0\s+450\s+899/);
});

test('local storage preserves captures, shadowing, globals, table keys and multiple returns', () => {
  const padding = Array.from({ length: 165 }, (_, index) => `local padding${index} = ${index}`).join('\n');
  const source = `alpha = 99
print(alpha)
local alpha = 3
local __trace_locals = "keep"
local empty, spare
local function pair() return 7, 8 end
local first, second = pair()
local captured = function() return alpha end
alpha = alpha + first
local shadow = 5
do local shadow = 42; print(shadow) end
local identity = function(alpha) return alpha end
local field = { first = first, alpha = alpha }
${padding}
print(captured(), identity(4), shadow, field.first, field.alpha, second, empty, spare, __trace_locals)
`;
  const expected = run(source);
  assert.equal(expected.status, 0, expected.stderr);
  const rewritten = limitTraceLocals(source);
  assert.notEqual(rewritten, source);
  const actual = run(rewritten);
  assert.equal(actual.status, 0, actual.stderr);
  assert.equal(actual.stdout, expected.stdout);
});

test('small chunks and unsupported syntax remain unchanged', () => {
  for (const source of ['local x = 1\nprint(x)\n', 'local x: number = 1\nx += 1\n']) {
    assert.equal(limitTraceLocals(source), source);
  }
});

test('legacy trace input is cleaned without executing its statements and keeps its status', () => {
  const input = path.join(temp, 'trace.lua');
  const output = path.join(temp, 'cleaned.luau');
  fs.writeFileSync(input, '-- run status: aborted: wait limit reached (50 waits in one block)\nerror("MUST_NOT_EXECUTE")\nprint("Привет 🌙")\n');
  assert.equal(detect.detect(fs.readFileSync(input, 'utf8')).plugin.name, 'environment_trace');
  const result = cli([input, '-o', output]);
  assert.equal(result.status, 0, result.stderr);
  assert.doesNotMatch(result.stderr, /tracing |script error:/);
  assert.match(fs.readFileSync(output, 'utf8'), /-- run status: aborted: wait limit reached/);
  assert.match(fs.readFileSync(output, 'utf8'), /error\("MUST_NOT_EXECUTE"\)/);
  assert.match(fs.readFileSync(output, 'utf8'), /Привет 🌙/);
  assert.match(fs.readFileSync(output + '.raw.luau', 'utf8'), /MUST_NOT_EXECUTE/);
  const protectedInput = cli([input, '-o', input]);
  assert.equal(protectedInput.status, 1);
  assert.match(fs.readFileSync(input, 'utf8'), /MUST_NOT_EXECUTE/);
  const protectedOutput = cli([input, '-o', output]);
  assert.equal(protectedOutput.status, 1);
  assert.match(protectedOutput.stderr, /output already exists/);
});

test('generic traces use the renderer and retain diagnostic metadata', () => {
  const input = path.join(temp, 'generic.lua');
  const output = path.join(temp, 'generic.luau');
  fs.writeFileSync(input, 'game:GetService("Players")\n');
  const result = cli([input, '-o', output]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(fs.readFileSync(output, 'utf8'), /^-- ENVLOG TRACE:/m);
  assert.match(fs.readFileSync(output, 'utf8'), /-- run status: finished/);
  assert.equal(fs.existsSync(output + '.raw.luau'), true);
});

test('attached 4414 trace compiles after the delivery renderer', { skip: !fs.existsSync(path.join(root, '4414.lua')) }, () => {
  const source = fs.readFileSync(path.join(root, '4414.lua'), 'utf8');
  const original = run(source, true);
  assert.notEqual(original.status, 0);
  assert.match(original.stderr, /Out of local registers/);
  const cleaned = renderLog({ kind: 'environment-trace', dump: source });
  const actual = run(cleaned, true);
  assert.equal(actual.status, 0, actual.stderr);
  assert.match(actual.stdout, /COMPILED/);
});
