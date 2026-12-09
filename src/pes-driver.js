'use strict';

const fs = require('fs');
const path = require('path');
const vmmap = require('./pes-vmmap');
const harness = require('./pes-harness');
const trace = require('./pes-traceout');
const tidy = require('./pes-tidy');
const { rewriteBitwise, rewriteNumericLiterals } = require('./pes-bitwise');

const SPIN_CHECKS = 24;

// A lift can be syntactically valid while still being only a collection of
// error stubs.  In that case returning it is worse than returning the
// behaviour trace: callers receive a tiny file which looks deobfuscated but
// cannot run.  These markers are emitted by devirt.py for exactly that case.
function incompleteLift(text) {
  return /error\s*\(\s*["']devirt:/i.test(text) ||
    /__DEVIRT_CHILD__\s*\(/.test(text) ||
    /symbolic\s+(?:value|key)\s+store into\s+proto array/i.test(text);
}

function patchChunk(src, tmpdir, chunkTag, traceOnly, entries = true) {
  if (traceOnly) src = rewriteNumericLiterals(src);
  const rewritten = rewriteBitwise(src);
  if (rewritten !== src && !traceOnly) {
    throw new Error('decoded Lua 5.3 bitwise chunk requires a native 64-bit Lua lifting pipeline');
  }
  src = rewritten;
  if (!entries) return src;
  const p = path.join(tmpdir, `_chunk_${harness.chunkKey(src)}.luau`);
  fs.writeFileSync(p, src, 'latin1');
  try {
    return vmmap.patchEntries(src, p, chunkTag);
  } catch (e) {
    process.stderr.write(`[!] could not instrument chunk (${e.message})\n`);
    return src;
  } finally {
    try { fs.unlinkSync(p); } catch {}
  }
}

async function run(job) {
  const { args } = job;
  const deadline = Date.now() + Math.max(1, Number(args.timeout) || 90) * 1000;
  const devirtOn = !args.noDevirt;
  const numericSource = devirtOn ? job.source : rewriteNumericLiterals(job.source);
  let source = rewriteBitwise(numericSource);
  if (devirtOn && source !== job.source) {
    throw new Error('Lua 5.3 bitwise source requires a native 64-bit Lua lifting pipeline; the Luau bit32 adapter is trace-only');
  }

  let patched;
  // Entry instrumentation increases a VM closure's register footprint and can
  // change stack-limit probes even when the entry callback itself is native.
  // Try the native embedding with only the bounded spin watchdog first.
  let nativePass = !!args.nativeTrace && !devirtOn && !args.noHooks;
  let astPath = job.sourcePath;
  if (source !== job.source) {
    astPath = path.join(job.outdir, `_rewritten_${harness.chunkKey(source)}.luau`);
    fs.writeFileSync(astPath, source, 'latin1');
  }
  try {
    patched = args.noHooks || nativePass ? source : vmmap.patchEntries(source, astPath, harness.chunkKey(source));
  } catch (e) {
    process.stderr.write(`[!] AST parse failed: ${e.message}\n`);
    throw e;
  } finally {
    if (astPath !== job.sourcePath) {
      try { fs.unlinkSync(astPath); } catch {}
    }
  }

  let spin = process.env.DEOB_NO_SPIN !== '1';
  if (spin) patched = vmmap.patchSpin(patched);

  const cachePath = harness.loadP2dCache(job.input);
  const runner = new harness.Runner(job);

  const skip = [];
  const skipReturns = {};
  const chunks = {};
  const rawChunks = {};
  let body = null;
  let trapped = null;
  let cfg = null;
  let chunksIncomplete = false;
  let neutralizeUnattributed = false;
  let preferCallerSkip = false;
  let selectedRun = null;
  let rerunFailure = null;
  let nativeCapture = null;
  const spinSkips = new Set();

  for (let attempt = 1; attempt <= args.maxRuns; attempt++) {
    cfg = {
      time_budget: args.budget,
      dump_strings: args.strings,
      executor: args.executor,
      skip_protos: [...skip],
      skip_returns: { ...skipReturns },
      devirt: devirtOn,
      // Most 15.x builds continue after LPH_CRASH has been neutralised.  Some
      // polymorphs deliberately spin in the caller afterwards; diagnostics can
      // ask the existing false-return rerun path to bypass that check.
      tamper_ignore: neutralizeUnattributed || (!preferCallerSkip && process.env.DEOB_FORCE_TRAP_SKIP !== '1'),
      spin_replay: true,
      native_trace_pass: nativePass,
    };
    if (args.inputText) cfg.input_text = args.inputText;
    if (args.preludeFile) cfg.prelude = require('fs').readFileSync(args.preludeFile, 'latin1');
    if (args.noFold) cfg.fold = false;
    if (spin) cfg.spin = SPIN_CHECKS;
    if (process.env.DEOB_PROBE_UNENTERED === '1') cfg.probe_unentered = true;
    if (process.env.DEOB_UNKNOWN_NIL === '1') cfg.unknown_nil = true;
    if (args.cfgJson) Object.assign(cfg, args.cfgJson);

    process.stderr.write(`[*] tracing ${job.input} (run ${attempt})...\n`);
    const res = await runner.run(patched, cfg, chunks);
    body = res.body;
    if (process.env.DEOB_SAVE_RAW === '1') {
      job.write(job.path(`.run${attempt}.raw.log`), harness.getLastRaw(), 'utf8');
    }

    if (!body) {
      if (job.httpSessionStarted) {
        runner.finish();
        throw new Error(res.err || 'Live HTTP trace stopped without output');
      }
      if (trapped || nativeCapture) {
        rerunFailure = res.err || 'Trace failed without output';
        [body, , cfg, selectedRun] = trapped || nativeCapture;
        process.stderr.write('[!] diagnostic replay failed; preserving the preceding capture\n');
        break;
      }
      runner.finish();
      throw new Error(res.err || 'Trace failed without output');
    }
    selectedRun = res.runId ?? attempt;

    body = harness.takeP2d(body);

    const { chunks: found, body: cleanBody } = harness.takeChunks(body);
    body = cleanBody;
    // Server state belongs to this capture, even if an earlier offline run
    // completed or recorded more statements.
    if (job.httpSessionStarted) break;
    if (nativePass) {
      const finished = /-- run status: finished(?:\r?\n|$)/.test(body);
      const priorFinished = nativeCapture && /-- run status: finished(?:\r?\n|$)/.test(nativeCapture[0]);
      if (!nativeCapture || (finished && !priorFinished) ||
          (finished === !!priorFinished && trace.stmtCount(body) >= trace.stmtCount(nativeCapture[0]))) {
        nativeCapture = [body, harness.getLastRaw(), cfg, selectedRun];
      }
      if (!finished && priorFinished) {
        [body, , cfg, selectedRun] = nativeCapture;
        rerunFailure = 'native discovery replay stopped before completion';
        process.stderr.write('[!] discovery replay did not complete; preserving the completed native capture\n');
        break;
      }
    }
    let added = 0;
    for (const [key, src] of found) {
      if (!chunks[key]) {
        rawChunks[key] = src;
        chunks[key] = patchChunk(src, job.outdir, key, !devirtOn, !nativePass && !args.noHooks);
        if (spin) chunks[key] = vmmap.patchSpin(chunks[key]);
        added++;
      }
    }
    if (added > 0) {
      if (attempt === args.maxRuns) {
        chunksIncomplete = true;
        process.stderr.write('[!] newly decoded VM chunks were not executed: --max-runs exhausted\n');
        break;
      }
      process.stderr.write(`[*] script loadstring'd ${added} new VM chunk(s); ${nativePass ? 'applying bounded watchdogs' : 'instrumenting'} and re-running\n`);
      continue;
    }

    if (nativePass && !/-- run status: finished(?:\r?\n|$)/.test(body) &&
        !/^-- coverage warning: required module source is unavailable;/m.test(body) && attempt < args.maxRuns) {
      // Keep the original capture if the diagnostic replay fails to produce a
      // result. A successful native run never needs forced VM return values.
      nativePass = false;
      const originalPath = source === job.source ? job.sourcePath : path.join(job.outdir, '_native_fallback.luau');
      if (originalPath !== job.sourcePath) fs.writeFileSync(originalPath, source, 'latin1');
      try {
        patched = vmmap.patchEntries(source, originalPath, harness.chunkKey(source));
      } finally {
        if (originalPath !== job.sourcePath) fs.unlinkSync(originalPath);
      }
      if (spin) patched = vmmap.patchSpin(patched);
      for (const [key, src] of Object.entries(rawChunks)) {
        chunks[key] = patchChunk(src, job.outdir, key, true);
        if (spin) chunks[key] = vmmap.patchSpin(chunks[key]);
      }
      process.stderr.write('[*] native trace stopped before completion; retrying with diagnostic VM entry hooks\n');
      continue;
    }

    const trig = new RegExp(harness.mark('TRIGGER ') + '(\\d+)(?: +(\\d+))?(?: +(\\d+))?').exec(body);
    const spinTrig = new RegExp(harness.mark('SPINTRIGGER ') + '(\\d+)(?: +(\\d+))?(?: +(\\d+))?').exec(body);
    const activeTrig = trig || spinTrig;
    if (trapped !== null && trace.stmtCount(body) < trace.stmtCount(trapped[0])) {
      process.stderr.write(`[*] disabling function #${skip[skip.length - 1]} made script stop earlier: keeping run ${trapped[3]}\n`);
      body = trapped[0];
      cfg = trapped[2];
      selectedRun = trapped[3];
      const removed = skip.pop();
      delete skipReturns[removed];
      break;
    }
    if (!activeTrig) {
      // Early bootstrap traps can run before a VM closure has an entry ID.
      // There is then no caller that can safely be skipped by number. Retry
      // the existing in-place write suppression instead of abandoning every
      // polymorph that happens to put its checks outside the interpreter.
      if (!cfg.tamper_ignore && attempt < args.maxRuns && /-- run status: Luraph anti-tamper triggered/.test(body)) {
        neutralizeUnattributed = true;
        process.stderr.write('[*] anti-tamper fired before an attributable VM caller; retrying in-place neutralisation\n');
        continue;
      }
      break;
    }

    trapped = [body, harness.getLastRaw(), cfg, selectedRun];
    const trapPid = parseInt(activeTrig[1], 10);
    const routinePid = parseInt(activeTrig[2] || '0', 10);
    const parentPid = parseInt(activeTrig[3] || '0', 10);
    if (cfg.tamper_ignore && trig) {
      if (!/-- run status: (?:aborted:|stopped in an endless loop)/.test(body)) {
        process.stderr.write(`[*] LPH_CRASH routine #${routinePid || '?'} was neutralized in place; keeping the observed path\n`);
        break;
      }
      // In-place neutralisation is not enough when the caller deliberately
      // spins afterwards. Switch strategies only with an actual entry ID.
      neutralizeUnattributed = false;
      preferCallerSkip = true;
    }
    // The last-entered function is the bytecode corruption routine; the
    // previous distinct function is the integrity check that called it. Make
    // the check report "not tampered" rather than returning nil (nil differs
    // from false in the VM's equality branches) or skipping a payload owner.
    const pid = trapPid;
    if (process.env.DEOB_NO_TRAP_SKIP === '1') {
      process.stderr.write(`[*] anti-tamper trigger through function #${trapPid}; keeping the neutralised capture\n`);
      break;
    }
    if (skip.includes(pid)) {
      process.stderr.write(`[!] anti-tamper trigger ${pid} fired again; giving up on reruns\n`);
      break;
    }
    if (attempt === args.maxRuns) {
      process.stderr.write('[!] anti-tamper rerun limit reached; no additional function skip was applied\n');
      break;
    }
    const forcedReturn = process.env.DEOB_TRAP_RETURN === 'true' ? 'true' : 'false';
    process.stderr.write(`[*] anti-tamper check #${trapPid} called corruption routine #${routinePid || '?'}` +
      `${parentPid ? ` (parent #${parentPid})` : ''}; forcing the check to ${forcedReturn} and re-running\n`);
    skip.push(pid);
    skipReturns[pid] = forcedReturn;
    if (!trig && spinTrig) spinSkips.add(pid);
  }

  if (!job.httpSessionStarted && nativeCapture && !cfg.native_trace_pass &&
      (trace.stmtCount(body) < trace.stmtCount(nativeCapture[0]) ||
       (!/-- run status: finished(?:\r?\n|$)/.test(body) &&
        trace.stmtCount(body) === trace.stmtCount(nativeCapture[0])))) {
    [body, , cfg, selectedRun] = nativeCapture;
    process.stderr.write('[*] diagnostic hooks did not extend the trace; preserving the native capture\n');
  }
  const runText = harness.traceText(body);
  body = harness.p2dMiss(body, cachePath);
  body = body.replace(new RegExp(harness.mark('TRIGGER ') + '\\d+(?: +\\d+){0,2}\\n?', 'g'), '');
  body = body.replace(new RegExp(harness.mark('SPINTRIGGER ') + '\\d+(?: +\\d+){0,2}\\n?', 'g'), '');

  const [protosJson, b1] = trace.takeLine(body, 'PROTOS');
  body = b1;
  const [force, b2] = trace.takeLine(body, 'FORCE');
  body = b2;
  if (force && devirtOn) process.stderr.write(`[*] constants decoded on request: ${force}\n`);

  const [unscrambled, b3] = trace.takeLine(body, 'UNSCRAMBLED');
  body = b3;
  if (unscrambled && devirtOn)
    process.stderr.write(`[*] ${unscrambled} function(s) scrambled by LPH_CRASH(): dumped as created\n`);

  const [b4, strings] = trace.takeStrings(body);
  body = b4;

  job.selectedRun = selectedRun;
  const selectedSkips = cfg.skip_protos || [];
  const notes = selectedSkips.length ? [`anti-tamper trap functions disabled: ${selectedSkips.map(p => '#' + p).join(', ')}`] : [];
  if (cfg.tamper_ignore) notes.push('in-place anti-tamper neutralisation enabled; behavior may differ from the unmodified program');
  if (selectedSkips.some(pid => spinSkips.has(pid))) notes.push('coverage warning: spin-based anti-tamper replay is heuristic; skipped checks may change behavior');
  else if (selectedSkips.length) notes.push('coverage warning: anti-tamper replay skipped VM functions; payload coverage is not guaranteed');
  if (rerunFailure) notes.push('coverage warning: diagnostic replay failed; preceding capture retained');
  if (chunksIncomplete) notes.push('coverage warning: newly decoded VM chunks remain uninstrumented (--max-runs exhausted)');
  if (source !== job.source) notes.push('diagnostic bitwise adapter: 32-bit operations only; native Lua 5.3 64-bit semantics are not supported');
  const text = trace.header(job.input, notes) + body;

  function writeTrace() {
    job.write(job.tracePath,
      '-- ENVLOG TRACE: behavior only; this is not devirtualized source\n' +
      (args.noTidy ? text : tidy.tidy(text, { preamble: !args.keepPreamble, keepAnnotations: true })));
  }

  if (!devirtOn) {
    writeTrace();
  }

  if (strings) job.write(job.path('.pes-strings.txt'), strings);

  const dpath = job.path('.devirt.luau');
  const ppath = job.path('.protos.json');
  if (protosJson && !protosJson.startsWith('error:')) job.write(ppath, protosJson);
  let liftProduced = false;
  if (devirtOn && process.env.DEOB_CAPTURE_ONLY !== '1') {
    for (const [key, src] of Object.entries(rawChunks)) {
      job.write(job.path(`.chunk_${key}.luau`), src, 'latin1');
    }
    const extracted = await require('./pes-static-extract').extract(job,
      { source: job.source }, deadline).catch(() => {
      process.stderr.write('[!] static extraction unavailable; retaining the VM pipeline\n');
      return null;
    });
    if (extracted) {
      writeTrace();
      runner.finish();
      return extracted;
    }
  }
  if (protosJson) {
    if (protosJson.startsWith('error:')) {
      process.stderr.write(`[!] proto capture failed: ${protosJson}\n`);
    } else {
      if (process.env.DEOB_CAPTURE_ONLY === '1') {
        for (const [key, src] of Object.entries(rawChunks)) {
          job.write(job.path(`.chunk_${key}.luau`), src, 'latin1');
        }
        process.stderr.write('[*] capture-only: keeping proto dump without lifting\n');
        writeTrace();
        runner.finish();
        return job.tracePath;
      }
      if (devirtOn) {
        const captured = JSON.parse(protosJson);
        if (chunksIncomplete || !captured.protos || Object.keys(captured.protos).length === 0) {
          const reason = chunksIncomplete
            ? 'newly decoded VM chunks remain unexecuted (--max-runs exhausted)'
            : 'no VM prototypes were captured; refusing to lift an empty capture';
          process.stderr.write(`[!] ${reason}\n`);
          writeTrace();
          runner.finish();
          return job.tracePath;
        }
        const chunkPaths = Object.entries(rawChunks).map(([k, src]) =>
          job.write(job.path(`.chunk_${k}.luau`), src, 'latin1')
        );

        const cfgData = {
          input: job.input,
          source: job.source,
          source_path: job.sourcePath,
          trace_path: job.tracePath,
          debug: job.debug,
          obfuscator: job.obfuscator,
          luau_exe: runner.luau,
          patched: patched,
          cfg: cfg,
          chunks: chunks,
          run_text: runText,
          ppath: ppath,
          dpath: dpath,
          chunk_paths: chunkPaths,
          args: {
            budget: args.budget,
            timeout: args.timeout,
            devirt_rounds: args.devirtRounds || 200,
            studio: false,
            no_fold: args.noFold || false,
            strings: args.strings || false,
            executor: args.executor || 'Potassium',
          },
        };
        try {
          liftProduced = !!await require('./pes-lift-candidates').run(job, cfgData, deadline);
        } catch {
          process.stderr.write('[!] bounded lifting failed; preserving the captured trace and dump\n');
        }
      }
    }
  }

  runner.finish();
  trace.statusLine(body);

  if (devirtOn && liftProduced && fs.existsSync(dpath)) {
    const lifted = fs.readFileSync(dpath, 'utf8');
    const nilCalls = (lifted.match(/\(nil\)\(/g) || []).length;
    const lines = lifted.split('\n').length;
    if (!incompleteLift(lifted) && (nilCalls < 50 || nilCalls * 100 < lines)) {
      return dpath;
    }
    if (incompleteLift(lifted)) {
      process.stderr.write('[!] devirtualized output contains incomplete-lift markers; falling back to the behaviour trace\n');
      if (args.keepPartial) {
        const partialPath = `${job.finalPath || job.tracePath}.partial.luau`;
        const reportPath = `${partialPath}.json`;
        const partial = '-- PARTIAL LIFT: incomplete; do not treat as recovered source\n' + lifted;
        fs.writeFileSync(partialPath, partial, 'utf8');
        fs.writeFileSync(reportPath, JSON.stringify({
          version: 1,
          complete: false,
          syntax_valid: true,
          input: job.input,
          partial: partialPath,
          fallback: job.finalPath || job.tracePath,
          note: 'Partial VM reconstruction only. External authorization/payload and unsupported VM paths are not recovered.',
        }, null, 2) + '\n', 'utf8');
        process.stderr.write(`[+] partial lift saved (incomplete): ${partialPath}\n`);
      }
    }
    process.stderr.write(`[!] the devirtualized output is broken (${nilCalls} calls of nil); writing behaviour trace instead\n`);
    if (!job.debug) { try { fs.unlinkSync(dpath); } catch {} }
    writeTrace();
    return job.tracePath;
  }

  if (devirtOn) {
    process.stderr.write('[!] devirtualization produced no output; writing behaviour trace\n');
    if (!fs.existsSync(job.tracePath)) writeTrace();
  }
  return job.tracePath;
}

async function runGeneric(job) {
  const { args } = job;
  const cachePath = harness.loadP2dCache(job.input);
  const runner = new harness.Runner(job);
  const cfg = {
    time_budget: args.budget,
    executor: args.executor,
    dump_strings: args.strings,
  };
  if (args.inputText) cfg.input_text = args.inputText;
  if (args.noFold) cfg.fold = false;
  if (args.cfgJson) Object.assign(cfg, args.cfgJson);

  process.stderr.write(`[*] tracing ${job.input}...\n`);
  const res = await runner.run(job.source, cfg);
  if (!res.body) {
    runner.finish();
    throw new Error(res.err || 'Trace failed without output');
  }
  runner.finish();
  let body = harness.takeP2d(res.body);
  body = harness.p2dMiss(body, cachePath);
  const { body: cleanBody } = harness.takeChunks(body);
  body = cleanBody;
  const [b2, strings] = trace.takeStrings(body);
  body = b2;

  const text = trace.header(job.input) + body;
  job.write(job.tracePath, '-- ENVLOG TRACE: behavior only; this is not devirtualized source\n' +
    tidy.tidy(text, { preamble: false, keepAnnotations: true }));
  if (strings) job.write(job.path('.pes-strings.txt'), strings);
  trace.statusLine(body);
  return job.tracePath;
}

module.exports = { run, runGeneric };
