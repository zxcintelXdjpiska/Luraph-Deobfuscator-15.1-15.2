#!/usr/bin/env node
'use strict';

for (const name of ['DEOB_FN_TAGS', 'DEVIRT_USE_FN_TAGS', 'DEOB_CALL_GRAPH', 'DEOB_FORCE_TRAP_SKIP', 'DEOB_UNKNOWN_NIL']) {
  if (process.env[name] === undefined) process.env[name] = '1';
}

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const detectModule = require('./src/pes-detect');
const driver = require('./src/pes-driver');
const harness = require('./src/pes-harness');
const { runBounded } = require('./src/support/pes-bounded-process');
const { getPythonExecutable } = require('./src/pes-pyenv');
const style = require('./src/pes-style');
style.installConsole();

const SUPPORTED_EXTENSIONS = ['.lua', '.luau', '.txt'];

function parseArgs(argv) {
  const args = {
    inputs: [],
    output: null,
    detect: false,
    plugin: null,
    noDevirt: false,
    noStatic: false,
    fast: false,
    noHooks: false,
    noFold: false,
    noTidy: true,
    debug: false,
    strings: false,
    keepHarness: false,
    keepPreamble: false,
    fetchHttp: false,
    preservePlain: false,
    keepPartial: false,
    extractLiterals: false,
    flowTrace: false,
    flowDump: false,
    flowScopes: false,
    timeout: 90,
    budget: 30,
    maxRuns: 12,
    devirtRounds: 200,
    executor: 'Potassium',
    inputText: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--detect') { args.detect = true; }
    else if (a === '--plugin') { args.plugin = argv[++i]; }
    else if (a === '--no-devirt') { args.noDevirt = true; }
    else if (a === '--no-static') { args.noStatic = true; }
    else if (a === '--fast') { args.fast = true; }
    else if (a === '--no-hooks') { args.noHooks = true; }
    else if (a === '--no-fold') { args.noFold = true; }
    else if (a === '--debug') { args.debug = true; }
    else if (a === '--strings') { args.strings = true; }
    else if (a === '--keep-harness') { args.keepHarness = true; }
    else if (a === '--keep-preamble') { args.keepPreamble = true; }
    else if (a === '--fetch-http') { args.fetchHttp = true; }
    else if (a === '--preserve-plain') { args.preservePlain = true; }
    else if (a === '--keep-partial') { args.keepPartial = true; }
    else if (a === '--extract-literals') { args.extractLiterals = true; }
    else if (a === '--flow-trace') { args.flowTrace = true; }
    else if (a === '--flow-dump') { args.flowDump = true; }
    else if (a === '--flow-scopes') { args.flowScopes = true; args.flowDump = true; }
    else if (a === '-o' || a === '--output') { args.output = argv[++i]; }
    else if (a === '--timeout') { args.timeout = parseInt(argv[++i], 10); }
    else if (a === '--prelude-file') { args.preludeFile = argv[++i]; }
    else if (a === '--budget') { args.budget = parseInt(argv[++i], 10); }
    else if (a === '--max-runs') { args.maxRuns = parseInt(argv[++i], 10); }
    else if (a === '--devirt-rounds') { args.devirtRounds = parseInt(argv[++i], 10); }
    else if (a === '--executor') { args.executor = argv[++i]; }
    else if (a === '--input-text') { args.inputText = argv[++i]; }
    else if (a === '--cfg-json') {
      // extra harness CFG as inline JSON or '@file.json' (e.g. readfile_map,
      // http_map, real_json) -- merged into the cfg of every run
      let spec = argv[++i];
      if (spec.startsWith('@')) spec = fs.readFileSync(spec.slice(1), 'utf8');
      args.cfgJson = JSON.parse(spec);
    }
    else if (!a.startsWith('-')) { args.inputs.push(a); }
  }

  return args;
}

async function extractLiteralFunctions(inputPath, requestedOutput) {
  const stem = path.basename(inputPath).replace(/\.[^.]+$/, '');
  const outputPath = path.resolve(requestedOutput || path.join(path.dirname(inputPath), 'pes-results', `${stem}.pes.catalog.luau`));
  const reportPath = `${outputPath}.json`;
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  if (fs.existsSync(outputPath) || fs.existsSync(reportPath)) {
    throw new Error(`literal extraction output already exists: ${outputPath}`);
  }
  const python = getPythonExecutable();
  const result = await runBounded(python, [
    path.join(__dirname, 'tools', 'pes_extract_luraph_literals.py'), inputPath, outputPath, reportPath,
  ], {
    cwd: __dirname,
    timeoutMs: 120000,
    maxOutputBytes: 65536,
    memoryMiB: process.platform === 'win32' ? 768 : undefined,
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1', DEOB_MEMORY_MIB: '768' },
  });
  if (result.code !== 0 || result.error || result.timedOut || result.aborted || result.outputLimited) {
    throw new Error(result.stderr || result.error || (result.timedOut ? 'literal extraction timed out' : 'literal extraction failed'));
  }
  style.decorateFile(outputPath);
  return { outputPath, reportPath, stdout: result.stdout };
}

function validLuauFile(filePath) {
  try {
    execFileSync(harness.luauAst(), [filePath], {
      stdio: 'ignore',
      timeout: 20000,
      windowsHide: true,
    });
    return true;
  } catch {
    return false;
  }
}

async function fetchHttpPayloads(content, outputPath, args) {
  if (!args.fetchHttp) return;
  const httpPayload = require('./src/pes-http-payload');
  const report = await httpPayload.fetchAndSave(content, outputPath);
  for (const item of report.items) {
    if (item.error) {
      process.stderr.write(`[!] HTTP payload ${item.url}: ${item.error}\n`);
      continue;
    }
    process.stderr.write(`[+] HTTP payload saved: ${item.path} (${item.bytes} bytes)\n`);
    // A fetched file is untrusted input.  Only run the parser against it;
    // never execute a network response just because --fetch-http was used.
    if (item.path && validLuauFile(item.path)) {
      item.syntax_valid = true;
      item.plain_path = `${item.path}.pes.luau`;
      fs.copyFileSync(item.path, item.plain_path);
      style.decorateFile(item.plain_path);
      process.stderr.write(`[+] HTTP payload is valid Luau; source copy: ${item.plain_path}\n`);
    }
  }
  fs.writeFileSync(report.manifest, JSON.stringify({ version: 1, evaluated: false,
    parser_only: true, items: report.items }, null, 2) + '\n', 'utf8');
  process.stderr.write(`[+] HTTP payload manifest: ${report.manifest}\n`);
}

class Job {
  constructor(inputPath, source, args, tracePath, debug, obfuscator = '') {
    this.input = inputPath;
    this.source = source;
    this.sourcePath = inputPath;
    this.args = args;
    this.tracePath = tracePath;
    this.debug = debug;
    this.obfuscator = obfuscator;
  }

  creditHeader() {
    return '';
  }

  get base() {
    return this.tracePath.replace(/\.(deobf\.luau|luau)$/, '');
  }

  path(suffix) {
    return this.base + suffix;
  }

  wrote(p) {
    if (this.debug) process.stderr.write(`[+] wrote ${p}\n`);
  }

  write(p, text, encoding = 'utf8') {
    fs.writeFileSync(p, text, { encoding });
    this.wrote(p);
    return p;
  }

  get outdir() {
    return path.dirname(path.resolve(this.tracePath));
  }
}

function collectInputFiles(rawPaths) {
  const files = [];
  const seen = new Set();

  for (const raw of rawPaths) {
    const abs = path.resolve(raw);
    if (!fs.existsSync(abs)) {
      process.stderr.write(`[!] path not found, skipping: ${raw}\n`);
      continue;
    }
    const stat = fs.statSync(abs);
    if (stat.isDirectory()) {
      const entries = fs.readdirSync(abs, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isFile() && SUPPORTED_EXTENSIONS.includes(path.extname(entry.name).toLowerCase())) {
          const filePath = path.join(abs, entry.name);
          if (!seen.has(filePath)) {
            seen.add(filePath);
            files.push(filePath);
          }
        }
      }
    } else if (stat.isFile()) {
      const ext = path.extname(abs).toLowerCase();
      if (!SUPPORTED_EXTENSIONS.includes(ext)) {
        process.stderr.write(`[!] unsupported extension for ${raw} (expected ${SUPPORTED_EXTENSIONS.join(', ')})\n`);
        continue;
      }
      if (!seen.has(abs)) {
        seen.add(abs);
        files.push(abs);
      }
    }
  }

  return files;
}

async function processFile(absInput, args) {
  const source = fs.readFileSync(absInput, 'latin1');
  let plugin, confidence;
  if (args.plugin) {
    plugin = detectModule.byName(args.plugin); // force a plugin (e.g. v14.x headers score 0.3)
    confidence = 1.0;
  } else {
    ({ plugin, confidence } = detectModule.detect(source));
  }

  if (args.detect) {
    console.log(`${path.basename(absInput)}\t${plugin.name}\t${confidence.toFixed(2)}\t${plugin.label}`);
    return;
  }

  if (args.extractLiterals && plugin.name !== 'flow_vm') {
    const result = await extractLiteralFunctions(absInput, args.output);
    if (result.stdout.trim()) process.stderr.write(result.stdout);
    process.stderr.write(`[+] static function catalog: ${result.outputPath}\n`);
    process.stderr.write(`[+] catalog report: ${result.reportPath}\n`);
    return result.outputPath;
  }

  process.stderr.write(`[*] obfuscator: ${plugin.label} (detected, ${confidence.toFixed(2)})\n`);

  const outdir = path.join(path.dirname(absInput), 'pes-results');
  fs.mkdirSync(outdir, { recursive: true });

  const tracename = path.basename(style.defaultOutput(absInput));
  const final = (args.output && args.inputs.length === 1)
    ? args.output
    : style.defaultOutput(absInput);
  for (const target of [final, final + '.raw.luau']) {
    if (fs.existsSync(target)) throw new Error(`output already exists: ${path.resolve(target)}; choose another -o path`);
  }
  const os = require('os');
  const workdir = args.debug ? null : fs.mkdtempSync(path.join(process.env.OPENCODE_TMP || path.join(os.tmpdir(), 'opencode'), 'pes-run-'));

  const tracePath = args.debug
    ? (args.output || path.join(outdir, tracename))
    : path.join(workdir, tracename);
  fs.mkdirSync(path.dirname(path.resolve(final)), { recursive: true });

  try {
    let fixed = detectModule.restoreHeaderNewline(source);
    const stripped = detectModule.stripInjectedScriptKey(fixed);
    fixed = stripped.source;
    let jobSource = source;
    let sourcePath = absInput;

    if (fixed !== source) {
  if (stripped.removed) process.stderr.write('[*] ignored owner-injected getgenv().SCRIPT_KEY before the Luraph payload\n');
      else process.stderr.write('[*] header comment ran into the code: split it\n');
      jobSource = fixed;
      sourcePath = path.join(workdir || outdir, path.basename(absInput) + '.src.lua');
      fs.writeFileSync(sourcePath, fixed, 'latin1');
    }

    const job = new Job(absInput, jobSource, args, tracePath, args.debug, plugin.label);
    job.sourcePath = sourcePath;
    job.finalPath = final;

    // Generic input is often already readable Luau (for example, a payload
    // fetched by an obfuscated loader).  Preserve it when explicitly asked,
    // instead of executing it through the behaviour tracer and losing its
    // callbacks, closures and branches.
    if (plugin.name === 'generic' && args.preservePlain && validLuauFile(absInput)) {
      fs.copyFileSync(absInput, final);
      style.decorateFile(final);
      process.stderr.write(`[+] plain Luau preserved without execution: ${final}\n`);
      const content = fs.readFileSync(final, 'latin1');
      await fetchHttpPayloads(content, final, args);
      return final;
    }

    let result;
    if (plugin.name === 'environment_trace') {
      process.stderr.write('[*] existing trace: cleaning recorded statements without executing them\n');
      const marker = '-- ENVLOG TRACE: behavior only; this is not devirtualized source\n';
      const traceSource = fs.readFileSync(absInput, 'utf8');
      result = job.write(job.tracePath, /^-- ENVLOG TRACE:/m.test(traceSource) ? traceSource : marker + traceSource);
    } else if (plugin.name === 'luarmor_client') {
      // Auth-gated loader: control flow is not virtualized, but tracing deadlocks
      // on wall-clock anti-tamper (docs/LUARMOR_NOTES.md §4, §8). Route instead.
      throw new Error(
        'Luarmor whitelist client detected — devirtualization/tracing not applicable. ' +
        'Use tools/luarmor_probe.py to classify and split loader vs payload.'
      );
    } else if (plugin.name === 'flow_vm') {
      result = await require('./src/pes-flow-vm').run(job);
      process.stderr.write(`[+] result: ${result}\n`);
      return result;
    } else if (plugin.name === 'luraph_v15') {
      result = await driver.run(job);
    } else {
      result = await driver.runGeneric(job);
    }

    if (final && result && fs.existsSync(result)) {
      let content = fs.readFileSync(result, 'utf8');
      content = content.replace(/^(\s*--(?:[ \t]*(?:Deobfuscated by|Detected obfuscation|Local names are inferred|source:|NOTE: reconstructed|during the trace)[^\n]*\n?|\s*\n))+/, '');
      if (/^-- ENVLOG TRACE:/m.test(content)) {
        const raw = final + '.raw.luau';
        style.writeLua(raw, content, {flag: 'wx'});
        process.stderr.write('[!] observed behavior trace only; full source was not recovered\n');
        const status = /^-- run status:\s*([^\r\n]*)/m.exec(content)?.[1];
        if (status) process.stderr.write('[*] original runtime status: ' + status + '\n');
        const warnings = [...new Set(content.split(/\r?\n/).filter(line => /^-- (?:run status:|coverage warning:)/.test(line)))];
        content = '-- ENVLOG TRACE: behavior only; this is not devirtualized source\n' +
          (warnings.length ? warnings.join('\n') + '\n' : '') +
          require('./src/output/pes-envlog-render').renderLog({kind: 'environment-trace', dump: content});
      }
      style.writeLua(final, content);
      const partial = final + '.partial.luau';
      if (fs.existsSync(partial)) style.decorateFile(partial);
      await fetchHttpPayloads(content, final, args);
      process.stderr.write(`[+] result: ${final}\n`);
      return final;
    }
    process.stderr.write(`[!] no result for ${path.basename(absInput)}\n`);
    return null;
  } finally {
    if (workdir && fs.existsSync(workdir)) {
      try { fs.rmSync(workdir, { recursive: true, force: true }); } catch {}
    }
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.inputs.length === 0) {
    console.error('PESFUSCATOR / ENVLOGGER r3e / zxcintel');
    console.error('Usage: node pesfuscator.js <input.lua | folder> [-o <result.luau>] [--plugin <name>] [--flow-trace] [--flow-dump] [--flow-scopes] [--no-devirt] [--preserve-plain] [--extract-literals] [--fetch-http] [--keep-partial] [--debug] [--detect]');
    process.exit(2);
  }

  const files = collectInputFiles(args.inputs);
  if (files.length === 0) {
    console.error('[!] no valid .lua / .luau input files found');
    process.exit(1);
  }

  if (args.detect) {
    for (const file of files) {
      const source = fs.readFileSync(file, 'latin1');
      let plugin, confidence;
      if (args.plugin) { plugin = detectModule.byName(args.plugin); confidence = 1.0; }
      else ({ plugin, confidence } = detectModule.detect(source));
      console.log(`${path.basename(file)}\t${plugin.name}\t${confidence.toFixed(2)}\t${plugin.label}`);
    }
    return;
  }

  if (files.length > 1 && args.output) {
    process.stderr.write('[!] --output is ignored for multiple inputs (each file goes into its own pes-results/ folder)\n');
  }

  let succeeded = 0;
  let failed = 0;
  process.stderr.write('[*] PESFUSCATOR / ENVLOGGER r3e / zxcintel\n');

  for (const file of files) {
    process.stderr.write(`\n[*] processing ${file}\n`);
    try {
      const res = await processFile(file, args);
      if (res) succeeded++;
      else failed++;
    } catch (err) {
      process.stderr.write(`[!] failed on ${path.basename(file)}: ${err.message || err}\n`);
      failed++;
    }
  }

  process.stderr.write(`\n[*] done: ${succeeded} succeeded, ${failed} failed out of ${files.length}\n`);
  if (failed > 0 && succeeded === 0) process.exit(1);
}

main().catch(err => {
  process.stderr.write('[!] Fatal error: ' + (err.message || err) + '\n');
  process.exit(1);
});
