'use strict';

const fs = require('fs');
const path = require('path');
const { getPythonExecutable } = require('./pes-pyenv');
const { runBounded, sandboxEnvironment } = require('./support/pes-bounded-process');
const style = require('./pes-style');

const HEADER = /^\s*--[ \t]*Flow[ \t]*VM[ \t]+v?\d+(?:\.\d+)*/im;

function detect(source) {
  return HEADER.test(source.slice(0, 1024)) ? 1 : 0;
}

function failure(result) {
  if (result.timedOut) return 'time limit exceeded';
  if (result.outputLimited) return 'output limit exceeded';
  return result.stderr.trim() || result.error || `process exited with code ${result.code}`;
}

async function trace(job, directory, seconds) {
  const harness = require('./pes-harness');
  const harnessPath = path.join(directory, 'pes-trace.harness.luau');
  const cfg = { time_budget: Math.min(Number(job.args.budget) || 30, seconds),
    native_host: false, unknown_nil: true, executor: job.args.executor };
  const content = harness.buildHarness(job.source, cfg);
  const begin = harness.mark('ENVLOG-BEGIN') + '\n';
  const end = harness.mark('ENVLOG-END');
  fs.writeFileSync(harnessPath, content, 'latin1');
  try {
    const result = await runBounded(harness.findLuau(), [harnessPath], {
      cwd: directory, timeoutMs: seconds * 1000, maxOutputBytes: 4 * 1024 * 1024,
      memoryMiB: process.platform === 'win32' ? 512 : undefined,
      env: sandboxEnvironment(),
    });
    const output = result.stdout.replace(/\r\n/g, '\n');
    const start = output.indexOf(begin);
    const finish = start < 0 ? -1 : output.indexOf(end, start + begin.length);
    const body = start >= 0 && finish >= 0 ? output.slice(start + begin.length, finish) : '';
    fs.writeFileSync(path.join(directory, 'pes-trace.log'), output + result.stderr, 'utf8');
    if (body) style.writeLua(path.join(directory, 'pes-trace.raw.luau'), body);
    const status = /^-- run status:\s*([^\r\n]*)/m.exec(body)?.[1];
    return { result_kind: 'observed-behavior-trace', full_devirtualization: false,
      status: status || failure(result), process_exit_code: result.code,
      timed_out: result.timedOut, output_limited: result.outputLimited,
      recorded_statements: Number(/-- (\d+) statements recorded/.exec(body)?.[1] || 0),
      log: 'pes-trace.log', ...(body ? { raw_trace: 'pes-trace.raw.luau' } : {}) };
  } finally {
    if (!job.args.keepHarness && fs.existsSync(harnessPath)) fs.unlinkSync(harnessPath);
  }
}

async function run(job) {
  const final = path.resolve(job.finalPath);
  const artifacts = final + '.pesflow';
  if (path.resolve(job.input).toLowerCase() === final.toLowerCase()) {
    throw new Error('Flow VM output must differ from the input file');
  }
  if (fs.existsSync(final) || fs.existsSync(artifacts)) {
    throw new Error(`Flow VM output already exists; choose a new -o path: ${final}`);
  }
  const seconds = Math.max(1, Number(job.args.timeout) || 90);
  const deadline = Date.now() + seconds * 1000;
  // Stage all artifacts beside the result, then publish them after validation.
  const staging = fs.mkdtempSync(path.join(path.dirname(final), '.pesflow-'));
  const stagedOutput = path.join(staging, 'cleaned.luau');
  const stagedArtifacts = path.join(staging, 'artifacts');
  try {
    const pythonArgs = [path.join(__dirname, '..', 'tools', 'pes_flowvm_static.py'),
      job.sourcePath, stagedOutput, stagedArtifacts];
    if (job.args.extractLiterals) pythonArgs.push('--extract-literals');
    const result = await runBounded(getPythonExecutable(), pythonArgs, {
      cwd: path.join(__dirname, '..'), timeoutMs: seconds * 1000,
      maxOutputBytes: 65536, memoryMiB: process.platform === 'win32' ? 1024 : undefined,
      env: sandboxEnvironment({ PYTHONDONTWRITEBYTECODE: '1' }),
    });
    if (result.code !== 0 || result.error || result.timedOut || result.outputLimited) {
      throw new Error('Flow VM analysis: ' + failure(result));
    }
    const reportPath = path.join(stagedArtifacts, 'pes-report.json');
    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    if (job.args.flowDump) {
      const remaining = Math.floor((deadline - Date.now()) / 1000);
      report.bootstrap = { status: 'not started: total time budget exhausted', runtime_executed: false };
      if (remaining >= 1) {
        process.stderr.write('[*] Flow VM: bounded bootstrap/prototype capture...\n');
        try {
          report.bootstrap = await require('./pes-flow-vm-bootstrap').capture(job, stagedArtifacts, remaining);
        } catch (error) {
          report.bootstrap = { status: 'capture failed: ' + error.message, runtime_executed: true };
        }
        if (report.bootstrap.runtime_executed) report.runtime_executed = true;
      }
    }
    if (job.args.flowTrace) {
      const remaining = Math.floor((deadline - Date.now()) / 1000);
      if (remaining < 1) {
        report.trace = { status: 'not started: total time budget exhausted' };
      } else {
        process.stderr.write('[*] Flow VM: bounded offline trace...\n');
        try {
          report.trace = await trace(job, stagedArtifacts, remaining);
          report.runtime_executed = true;
        } catch (error) {
          report.trace = { status: 'trace failed: ' + error.message };
        }
      }
    }
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
    // COPYFILE_EXCL protects an existing result, including a racing writer.
    style.decorateFile(stagedOutput);
    const catalog = path.join(stagedArtifacts, 'pes-catalog.luau');
    if (fs.existsSync(catalog)) style.decorateFile(catalog);
    style.decorateTextFile(path.join(stagedArtifacts, 'pes-strings.txt'));
    fs.copyFileSync(stagedOutput, final, fs.constants.COPYFILE_EXCL);
    try { fs.renameSync(stagedArtifacts, artifacts); }
    catch (error) { fs.unlinkSync(final); throw error; }
    process.stderr.write(`[+] Flow VM: ${report.transformations.locals_renamed} locals renamed, ` +
      `${report.interpreters.length} interpreter candidates, ` +
      `${report.strings.filter(item => item.blob).length} encrypted blobs extracted\n`);
    process.stderr.write('[!] Flow VM: static cleanup only; VM and encrypted payload remain\n');
    process.stderr.write(`[+] Flow VM report: ${path.join(artifacts, 'pes-report.json')}\n`);
    if (report.trace) process.stderr.write(`[!] Flow VM trace: ${report.trace.status}\n`);
    if (report.bootstrap) process.stderr.write(`[!] Flow VM bootstrap: ${report.bootstrap.status}\n`);
    return final;
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}

module.exports = { detect, run };
