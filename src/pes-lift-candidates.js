'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { runBounded } = require('./support/pes-bounded-process');
const { getPythonExecutable } = require('./pes-pyenv');

const MAX_BYTES = 16 * 1024 * 1024;
const MEMORY_MIB = 768;
const PRIMARY_MEMORY_MIB = 1024;
const MAX_WORKERS = 2;
const bridge = path.join(__dirname, 'pes_devirt_bridge.py');
const digest = data => crypto.createHash('sha256').update(data).digest('hex');

function offlineEnvironment(environment) {
  const env = {};
  for (const [key, value] of Object.entries(environment)) {
    if (/^(?:SystemRoot|WINDIR|PATH|TEMP|TMP|OPENCODE_TMP|LUAU_BIN|LUAU_AST_BIN|PYTHON_BIN|PYTHONIOENCODING)$/i.test(key) ||
        key.startsWith('DEVIRT_')) env[key] = value;
  }
  return env;
}

function seeds(env = process.env) {
  if (env.DEOB_FAST === '1') return [];
  const entries = (env.DEOB_PY_CANDIDATES || 'python:1,python:2').split(',');
  const result = [];
  for (const entry of entries) {
    const match = /^python(?::(\d{1,10}))?$/.exec(entry.trim());
    if (!match) continue;
    const seed = String(Number(match[1] || 0));
    if (Number(seed) <= 0xffffffff && !result.includes(seed)) result.push(seed);
    if (result.length === 3) break;
  }
  return result;
}

function readEvidence(output, metricsPath, captureHash) {
  try {
    const size = fs.statSync(output).size;
    if (!size || size > MAX_BYTES || fs.statSync(metricsPath).size > 1024 * 1024) return null;
    const metrics = JSON.parse(fs.readFileSync(metricsPath, 'utf8'));
    if (metrics.version !== 1 || metrics.syntax_valid !== true || metrics.capture_sha256 !== captureHash ||
        metrics.output_bytes !== size || metrics.output_sha256 !== digest(fs.readFileSync(output))) return null;
    for (const key of ['functions', 'errors', 'fallbacks', 'missing_constants', 'diagnostics']) {
      if (!Number.isSafeInteger(metrics[key]) || metrics[key] < 0) return null;
    }
    if (metrics.functions < 1 || !Array.isArray(metrics.coverage) || !metrics.coverage.length ||
        !Array.isArray(metrics.roots) || !metrics.roots.length ||
        !metrics.coverage.every(x => typeof x === 'string' && x.length) ||
        !metrics.roots.every(x => typeof x === 'string' && x.length) ||
        new Set(metrics.coverage).size !== metrics.coverage.length || metrics.coverage.length > metrics.functions) return null;
    return { output, metrics };
  } catch { return null; }
}

function better(candidate, current) {
  if (!current) return true;
  const a = candidate.metrics, b = current.metrics;
  if (JSON.stringify(a.roots) !== JSON.stringify(b.roots) || a.functions < b.functions) return false;
  const coverage = new Set(a.coverage);
  if (!b.coverage.every(tid => coverage.has(tid))) return false;
  const keys = ['diagnostics', 'errors', 'missing_constants', 'fallbacks'];
  if (keys.some(key => a[key] > b[key])) return false;
  return keys.some(key => a[key] < b[key]) || a.coverage.length > b.coverage.length;
}

async function run(job, config, deadline, options = {}) {
  const runProcess = options.runProcess || runBounded;
  const environment = options.env || process.env;
  const python = options.python || getPythonExecutable();
  const directory = fs.mkdtempSync(job.path('.lifting-'));
  const report = { version: 1, offline_candidates: true, memory_mib_per_candidate: MEMORY_MIB,
    memory_mib_primary: job.httpSessionStarted ? MEMORY_MIB : PRIMARY_MEMORY_MIB,
    primary_mode: job.httpSessionStarted ? 'offline' : 'constant-acquisition',
    max_workers: MAX_WORKERS, selected: null, candidates: [] };
  const captureSnapshot = path.join(directory, 'capture.json');
  const primaryInput = job.httpSessionStarted ? { source_path: config.source_path, chunk_paths: config.chunk_paths } : config;
  const baseline = { ...primaryInput, ppath: path.join(directory, 'primary-capture.json'),
    dpath: path.join(directory, 'primary.luau'),
    metrics_path: path.join(directory, 'primary.metrics.json') };
  fs.writeFileSync(baseline.ppath, fs.readFileSync(config.ppath), { flag: 'wx' });
  const cfgPath = path.join(directory, 'primary.cfg.json');
  fs.writeFileSync(cfgPath, JSON.stringify(baseline), { flag: 'wx' });

  async function launch(mode, cfg, name, seed) {
    const timeoutMs = Math.floor(deadline - Date.now());
    if (timeoutMs < 250) return { name, status: 'deadline' };
    const env = { ...(mode === 'candidate' ? offlineEnvironment(environment) : environment),
      PYTHONPATH: path.join(__dirname, '..', 'core'), PYTHONDONTWRITEBYTECODE: '1' };
    const memoryMiB = mode === 'pipeline' ? PRIMARY_MEMORY_MIB : MEMORY_MIB;
    env.DEOB_MEMORY_MIB = String(memoryMiB);
    if (seed != null) env.PYTHONHASHSEED = seed;
    if (mode === 'candidate') {
      env.DEOB_NO_SERVE = '1';
      env.DEOB_NO_FETCH = '1';
      delete env.DEOB_PROFILE;
    }
    try {
      const result = await runProcess(python, [bridge, mode, cfg], {
        cwd: path.join(__dirname, '..'), env, timeoutMs, maxOutputBytes: 2 * 1024 * 1024,
        memoryMiB: process.platform === 'win32' ? memoryMiB : undefined,
      });
      fs.writeFileSync(path.join(directory, name + '.stderr.log'), result.stderr || '', { flag: 'wx' });
      if (mode === 'pipeline') {
        if (result.stdout) process.stdout.write(result.stdout);
        if (result.stderr) process.stderr.write(result.stderr);
      }
      return { name, seed, status: result.code === 0 && !result.error && !result.timedOut && !result.aborted && !result.outputLimited
        ? 'finished' : result.timedOut ? 'timeout' : 'failed', exit_code: result.code ?? null };
    } catch {
      return { name, seed, status: 'failed', exit_code: null };
    }
  }

  const primary = await launch(job.httpSessionStarted ? 'candidate' : 'pipeline', cfgPath,
    'primary', job.httpSessionStarted ? '0' : undefined);
  report.candidates.push(primary);
  // Constant acquisition happens once. Every alternative gets this exact dump.
  const captured = fs.readFileSync(baseline.ppath);
  const captureHash = digest(captured);
  fs.writeFileSync(captureSnapshot, captured, { flag: 'wx' });
  let selected = primary.status === 'finished' ? readEvidence(baseline.dpath, baseline.metrics_path, captureHash) : null;
  if (selected) selected.name = 'primary';
  primary.accepted = !!selected;
  const variants = seeds(job.args.fast ? { ...environment, DEOB_FAST: '1' } : environment)
    .map(seed => ({ seed, name: 'python-' + seed }));
  let next = 0;
  const completed = new Array(variants.length);
  async function worker() {
    while (next < variants.length) {
      const index = next++;
      const { seed, name } = variants[index];
      const candidate = { source_path: config.source_path, ppath: captureSnapshot,
        chunk_paths: config.chunk_paths, dpath: path.join(directory, name + '.luau'),
        metrics_path: path.join(directory, name + '.metrics.json') };
      const file = path.join(directory, name + '.cfg.json');
      fs.writeFileSync(file, JSON.stringify(candidate), { flag: 'wx' });
      const record = await launch('candidate', file, name, seed);
      const evidence = record.status === 'finished' ? readEvidence(candidate.dpath, candidate.metrics_path, captureHash) : null;
      record.accepted = !!evidence;
      completed[index] = { record, evidence: evidence && { ...evidence, name } };
    }
  }
  await Promise.all(Array.from({ length: Math.min(MAX_WORKERS, variants.length) }, worker));
  for (const { record, evidence } of completed) {
    report.candidates.push(record);
    if (evidence && better(evidence, selected)) selected = evidence;
  }
  if (selected) {
    fs.copyFileSync(selected.output, config.dpath);
    report.selected = selected.name;
    report.metrics = selected.metrics;
    process.stderr.write(`[*] lift selection: ${selected.name}; ${selected.metrics.errors} unlifted blocks, ${selected.metrics.functions} functions\n`);
  }
  job.write(job.path('.lift-selection.json'), JSON.stringify(report, null, 2) + '\n');
  return selected ? config.dpath : null;
}

module.exports = { run, seeds, readEvidence, better, offlineEnvironment };
