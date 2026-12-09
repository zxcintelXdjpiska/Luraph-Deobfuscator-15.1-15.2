'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const style = require('../src/pes-style');
const harness = require('../src/pes-harness');
const root = path.resolve(__dirname, '..');
const temp = fs.mkdtempSync(path.join(process.env.OPENCODE_TMP || path.join(os.tmpdir(), 'opencode'), 'pes-brand-'));
test.after(() => fs.rmSync(temp, { recursive: true, force: true }));

function cli(args) {
  return spawnSync(process.execPath, [path.join(root, 'pesfuscator.js'), ...args], {
    cwd: temp, encoding: 'utf8', windowsHide: true, timeout: 15000,
  });
}
function verifyConsole(result) {
  const lines = (result.stdout + result.stderr).split(/\r?\n/).filter(line => line.trim());
  assert.ok(lines.length);
  for (const line of lines) assert.ok(line.startsWith(style.COMMUNITY + ' | PESFUSCATOR r3e | '), line);
}

test('delivery branding preserves returns, Unicode, directives, and binary source bytes', () => {
  const source = '--!strict\nlocal function pair(...) return ... end\nreturn pair("Привет", nil, 7)\n';
  const script = `local original=assert(loadstring(${harness.longString(source)}))
local branded=assert(loadstring(${harness.longString(style.decorateLua(source))}))
local a,b=table.pack(original()),table.pack(branded())
assert(a.n==b.n and a.n==3)
for i=1,a.n do assert(a[i]==b[i]) end
print("BRANDING_BEHAVIOR_OK")
`;
  const check = path.join(temp, 'semantics.luau');
  fs.writeFileSync(check, script, 'utf8');
  const result = spawnSync(harness.findLuau(), [check], { encoding: 'utf8', timeout: 5000 });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /BRANDING_BEHAVIOR_OK/);
  assert.equal(style.decorateLua(style.decorateLua(source)), style.decorateLua(source));
  const bytes = Buffer.from([0xef, 0xbb, 0xbf, 0x2d, 0x2d, 0x20, 0xff, 0x0a]);
  const file = path.join(temp, 'byte-source.lua');
  fs.writeFileSync(file, bytes);
  style.decorateFile(file);
  const once = fs.readFileSync(file);
  style.decorateFile(file);
  assert.deepEqual(fs.readFileSync(file), once);
  assert.deepEqual(once.subarray(3 + Buffer.byteLength(style.HEADER)), bytes.subarray(3));
});

test('CLI trace and raw delivery receive one banner while protocol parsing and input remain intact', () => {
  const input = path.join(temp, 'trace-input.lua');
  const source = 'print("PES_TRACE_OK")\ngame:GetService("Players")\n';
  fs.writeFileSync(input, source);
  const result = cli([input]);
  assert.equal(result.status, 0, result.stderr);
  verifyConsole(result);
  const output = style.defaultOutput(input);
  for (const target of [output, output + '.raw.luau']) {
    const text = fs.readFileSync(target, 'utf8');
    assert.ok(text.startsWith(style.HEADER));
    assert.equal(text.split(style.CREDIT).length, 2);
    assert.match(text, /-- run status: finished/);
    assert.match(text, /PES_TRACE_OK/);
    assert.doesNotMatch(text, /\x00[0-9a-f]+ENVLOG/);
  }
  assert.equal(fs.readFileSync(input, 'utf8'), source);
});

test('static Flow delivery and its catalog are branded while metadata and blob bytes remain usable', () => {
  const input = path.join(root, 'tests/fixtures/pes-flow-scope.luau');
  const output = path.join(temp, 'flow-brand.luau');
  const result = cli([input, '-o', output, '--extract-literals']);
  assert.equal(result.status, 0, result.stderr);
  verifyConsole(result);
  for (const file of [output, output + '.pesflow/pes-catalog.luau']) {
    assert.ok(fs.readFileSync(file, 'utf8').startsWith(style.HEADER));
  }
  const report = JSON.parse(fs.readFileSync(output + '.pesflow/pes-report.json', 'utf8'));
  assert.equal(report.runtime_executed, false);
});

test('plain delivery does not execute input and the donation URL is excluded from HTTP discovery', () => {
  const input = path.join(temp, 'plain.lua');
  const output = path.join(temp, 'plain.pes.luau');
  const source = 'error("MUST_NOT_RUN")\nreturn "http://localhost:12345/payload.lua"\n';
  fs.writeFileSync(input, source);
  const result = cli([input, '-o', output, '--preserve-plain']);
  assert.equal(result.status, 0, result.stderr);
  verifyConsole(result);
  assert.equal(style.stripDecoration(fs.readFileSync(output, 'utf8')), source);
  const http = require('../src/pes-http-payload');
  assert.deepEqual(http.urlsIn(style.stripDecoration(style.decorateLua(source))), ['http://localhost:12345/payload.lua']);
});

test('console prefixes handle split UTF-8 chunks, lines and preserve write callbacks', () => {
  let collected = '';
  let callbacks = 0;
  const write = style.consoleWriter((chunk, encoding, callback) => {
    collected += chunk;
    if (callback) callback();
    return true;
  });
  const bytes = Buffer.from('[*] Привет\n[+] done\n', 'utf8');
  write(bytes.subarray(0, 6));
  write(bytes.subarray(6), () => callbacks++);
  assert.equal(callbacks, 1);
  const lines = collected.trim().split('\n');
  assert.equal(lines.length, 2);
  assert.match(lines[0], /INFO \| Привет$/);
  assert.match(lines[1], /OK \| done$/);
  for (const line of lines) assert.ok(line.startsWith(style.COMMUNITY));
});
