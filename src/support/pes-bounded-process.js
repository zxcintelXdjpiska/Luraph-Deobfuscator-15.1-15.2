'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { terminateProcessTree } = require('./pes-process-tree');

let launcherPromise;
async function windowsLauncher() {
  if (!launcherPromise) launcherPromise = (async () => {
    const source = path.resolve(__dirname, '../../tools/pes-analysis-job.cs');
    const hash = crypto.createHash('sha256').update(fs.readFileSync(source)).digest('hex').slice(0, 20);
    const directory = path.join(process.env.OPENCODE_TMP || path.join(os.tmpdir(), 'opencode'), 'analysis-guard');
    fs.mkdirSync(directory, { recursive: true });
    const target = path.join(directory, `job-${hash}.exe`);
    if (fs.existsSync(target)) return target;
    const compiler = path.join(process.env.SystemRoot || 'C:\\Windows', 'Microsoft.NET/Framework64/v4.0.30319/csc.exe');
    const built = await runBounded(compiler, ['/nologo', '/optimize+', '/target:exe', `/out:${target}`, source], {
      timeoutMs: 20000, maxOutputBytes: 65536,
    });
    if (built.code !== 0 || !fs.existsSync(target)) throw new Error(`Analysis resource guard unavailable: ${built.stderr || built.stdout}`);
    return target;
  })().catch(error => { launcherPromise = null; throw error; });
  return launcherPromise;
}

function sandboxEnvironment(extra = {}) {
  const env = {};
  for (const key of ['SystemRoot', 'WINDIR', 'PATH', 'Path', 'TEMP', 'TMP', 'OPENCODE_TMP',
    'LUAU_BIN', 'LUAU_AST_BIN', 'PYTHON_BIN']) if (process.env[key] != null) env[key] = process.env[key];
  return { ...env, ...extra };
}

async function runBounded(command, args = [], options = {}) {
  options.signal?.throwIfAborted();
  const timeoutMs = options.timeoutMs || 20000;
  if (options.memoryMiB) {
    if (process.platform === 'win32') {
      const launcher = await windowsLauncher();
      args = [String(options.memoryMiB), String(timeoutMs), command, ...args];
      command = launcher;
    } else {
      throw new Error('A hard process-tree memory guard is unavailable on this platform; analysis was not started.');
    }
  }
  options.signal?.throwIfAborted();
  return new Promise(resolve => {
    const proc = spawn(command, args, { cwd: options.cwd, env: options.env,
      windowsHide: true, detached: process.platform !== 'win32', stdio: ['pipe', 'pipe', 'pipe'] });
    let timedOut = false, outputLimited = false, aborted = false, bytes = 0, settled = false, stopping = false;
    const output = [], errors = [];
    const maxBytes = options.maxOutputBytes || 8 * 1048576;
    const stop = () => {
      if (stopping) return;
      stopping = true;
      if (process.platform === 'win32' && options.memoryMiB) { try { proc.kill(); } catch {} }
      else terminateProcessTree(proc).catch(() => { try { proc.kill('SIGKILL'); } catch {} });
    };
    const collect = (chunk, stderr) => {
      if (stopping) return;
      if (!stderr && options.discardStdout) return;
      const keep = chunk.subarray(0, Math.max(0, maxBytes - bytes));
      bytes += keep.length;
      if (stderr || !options.onStdout) (stderr ? errors : output).push(keep);
      if (!stderr && options.onStdout && keep.length) {
        try { options.onStdout(keep, proc); } catch { outputLimited = true; stop(); }
      }
      if (keep.length < chunk.length) { outputLimited = true; stop(); }
    };
    proc.stdout.on('data', chunk => collect(chunk, false));
    proc.stderr.on('data', chunk => collect(chunk, true));
    proc.stdin.on('error', () => {});
    const onAbort = () => { aborted = true; stop(); };
    options.signal?.addEventListener('abort', onAbort, { once: true });
    if (options.signal?.aborted) onAbort();
    const timer = setTimeout(() => { timedOut = true; stop(); }, timeoutMs + (options.memoryMiB ? 1000 : 0));
    const finish = (code, error) => {
      if (settled) return;
      settled = true; clearTimeout(timer);
      options.signal?.removeEventListener('abort', onAbort);
      resolve({ code, error, aborted, timedOut: timedOut || code === 124, outputLimited, outputBytes: bytes,
        stdout: Buffer.concat(output).toString('utf8'), stderr: Buffer.concat(errors).toString('utf8') });
    };
    proc.on('error', error => finish(null, error.message));
    proc.on('close', code => finish(code));
    if (options.onSpawn) options.onSpawn(proc);
    else proc.stdin.end();
  });
}

module.exports = { runBounded, sandboxEnvironment, windowsLauncher };
