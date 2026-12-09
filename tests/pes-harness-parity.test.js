'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const harness = require('../src/pes-harness');
const vmmap = require('../src/pes-vmmap');
const { getPythonExecutable } = require('../src/pes-pyenv');

const root = path.resolve(__dirname, '..');
const temp = fs.mkdtempSync(path.join(process.env.OPENCODE_TMP || path.join(os.tmpdir(), 'opencode'), 'harness-parity-'));
test.after(() => fs.rmSync(temp, { recursive: true, force: true }));

function pythonHarness(source, config, name) {
  const input = path.join(temp, name + '.source.luau');
  const output = path.join(temp, name + '.harness.luau');
  const cfg = path.join(temp, name + '.json');
  fs.writeFileSync(input, source, 'latin1');
  fs.writeFileSync(cfg, JSON.stringify(config), 'utf8');
  const script = 'import sys,json,pes_harness as harness\n' +
    'source=open(sys.argv[1],encoding="latin-1").read()\n' +
    'cfg=json.load(open(sys.argv[2],encoding="utf-8"))\n' +
    'open(sys.argv[3],"w",encoding="latin-1",newline="").write(harness.build_harness(source,cfg))\n';
  const built = spawnSync(getPythonExecutable(), ['-c', script, input, cfg, output], {
    cwd: root, encoding: 'utf8', timeout: 10000,
    env: { ...process.env, PYTHONPATH: path.join(root, 'core'), PYTHONDONTWRITEBYTECODE: '1' },
  });
  assert.equal(built.status, 0, built.stderr);
  const run = spawnSync(harness.findLuau(), [output], { encoding: 'utf8', timeout: 20000, maxBuffer: 12 * 1024 * 1024 });
  assert.equal(run.status, 0, run.stderr);
  return run.stdout;
}

test('Python constant runs expose native function metadata and Unicode grapheme boundaries', async () => {
  const source = `
assert(debug.info(math.abs, "s") == "[C]", "native function metadata changed")
local count = 0
for first, last in utf8.graphemes("a\\204\\129b") do
 count += 1
 if count == 1 then assert(first == 1 and last == 3, "combining mark split") end
 if count == 2 then assert(first == 4 and last == 4, "last grapheme boundary") end
end
assert(count == 2, "wrong grapheme count")
print("HARNESS_PARITY_OK")
`;
  const cfg = { time_budget: 2 };
  const node = await harness.runOnce(harness.findLuau(), source, cfg, path.join(temp, 'node.harness.luau'), 10, false);
  assert.match(node.body || '', /-- run status: finished/);
  assert.match(node.body, /HARNESS_PARITY_OK/);
  const python = pythonHarness(source, cfg, 'unicode');
  assert.match(python, /-- run status: finished/);
  assert.match(python, /HARNESS_PARITY_OK/);
});

test('Python reruns retain the 1134 returned-function prototype captured by Node', {
  skip: !fs.existsSync(path.join(root, '1134.txt')),
}, context => {
  const sample = path.join(root, '1134.txt');
  const source = fs.readFileSync(sample, 'latin1');
  // Bind this regression to the investigated fixture; another user file may
  // legitimately have a different set of VM captures.
  const digest = crypto.createHash('sha256').update(Buffer.from(source, 'latin1')).digest('hex');
  if (digest !== '598c29d328edb9c3f9986ef3ce7851105d96c762f3b865e48ba144946fec1e91') {
    context.skip('1134.txt contains a different sample');
    return;
  }
  const patched = vmmap.patchSpin(vmmap.patchEntries(source, sample, harness.chunkKey(source)));
  const output = pythonHarness(patched, { devirt: true, spin: 24, time_budget: 8, unknown_nil: true, tamper_ignore: true }, '1134');
  const line = output.split(/\r?\n/).find(value => /^\0[0-9a-f]+PROTOS /.test(value));
  assert.ok(line, 'missing prototype capture');
  const capture = JSON.parse(line.slice(line.indexOf('PROTOS ') + 7));
  const returned = Object.values(capture.protos).filter(proto => proto.__seq === 35);
  assert.equal(returned.length, 1, 'Python diverged during bootstrap and lost the returned closure');
  assert.equal(returned[0].A, 28);
  assert.equal(returned[0].C, 9);
  assert.equal(returned[0].T, 1970297652);
});
