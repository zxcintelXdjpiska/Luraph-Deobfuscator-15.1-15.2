'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { runBounded } = require('./support/pes-bounded-process');
const { getPythonExecutable } = require('./pes-pyenv');

async function extract(job, chunks, deadline, options = {}) {
  if (job.args.noStatic || process.env.DEOB_NO_STATIC === '1' || job.httpSessionStarted) return null;
  // A decoded module cannot replace the script that loaded it: outer effects
  // and the module's returned values would otherwise be lost.
  const source = chunks.source;
  const candidates = typeof source === 'string' && source.length <= 16 * 1024 * 1024 &&
    /return\s+setmetatable\s*\(/.test(source) ? [source] : [];
  if (!candidates.length) return null;
  const directory = fs.mkdtempSync(job.path('.static-'));
  const stageDeadline = Math.min(deadline, Date.now() + 5000);
  const python = getPythonExecutable();
  for (let i = 0; i < candidates.length; i++) {
    const timeoutMs = Math.floor(stageDeadline - Date.now());
    if (timeoutMs < 250) break;
    const input = path.join(directory, `${i}.input.luau`);
    const output = path.join(directory, `${i}.output.luau`);
    const info = path.join(directory, `${i}.json`);
    fs.writeFileSync(input, candidates[i], { encoding: 'latin1', flag: 'wx' });
    const result = await (options.runProcess || runBounded)(python, [
      path.join(__dirname, '..', 'core', 'pes_static_extract.py'), input, output, info,
    ], { timeoutMs, maxOutputBytes: 65536, memoryMiB: process.platform === 'win32' ? 384 : undefined,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1', DEOB_MEMORY_MIB: '384' } });
    fs.writeFileSync(path.join(directory, `${i}.stderr.log`), result.stderr || '', { flag: 'wx' });
    fs.writeFileSync(path.join(directory, `${i}.status.json`), JSON.stringify({
      exit_code: result.code ?? null, timed_out: !!result.timedOut, error: !!result.error,
    }), { flag: 'wx' });
    if (result.code !== 0 || result.error || result.timedOut || result.aborted || result.outputLimited ||
        !fs.existsSync(output) || !fs.existsSync(info)) continue;
    if (fs.statSync(output).size > 16 * 1024 * 1024 || fs.statSync(info).size > 65536) continue;
    const text = fs.readFileSync(output, 'utf8');
    if (!text.startsWith('-- STATIC EXTRACTION:') || !text.trim() || Buffer.byteLength(text) > 16 * 1024 * 1024) continue;
    const metadata = JSON.parse(fs.readFileSync(info, 'utf8'));
    const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
    job.write(job.path('.static-extraction.json'), JSON.stringify({ ...metadata,
      input_sha256: sha(fs.readFileSync(input)), output_sha256: sha(Buffer.from(text)),
      equivalence_verified: false }, null, 2) + '\n');
    job.write(job.path('.static.luau'), text);
    process.stderr.write('[*] static extraction accepted: entry and helper dependencies retained\n');
    return job.path('.static.luau');
  }
  return null;
}

module.exports = { extract };
