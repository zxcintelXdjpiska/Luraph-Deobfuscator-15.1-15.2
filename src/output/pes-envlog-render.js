'use strict';
const { stripLuaComments } = require('./pes-lua-clean');
const { renderTape } = require('./pes-envlog-tape');
const { compactTrace } = require('./pes-envlog-compact');
const { hideEventWiring } = require('./pes-envlog-events');
const { hideAntiTamperProbes } = require('./pes-envlog-probes');
const { limitTraceLocals } = require('./pes-envlog-locals');

function renderLog(res, { hideEvents = res.kind === 'environment-trace',
  hideAntiTamper = res.kind === 'environment-trace' } = {}) {
  const ordered = res.traceFormat === 'ordered-v1';
  let code = stripLuaComments(res.dump || (ordered ? renderTape(res.records) : ''));
  const emitted = [];
  const present = new Map();
  for (const line of code.split(/\r?\n/)) present.set(line.trim(), (present.get(line.trim()) || 0) + 1);
  const normalizeOutput = (channel, message) => {
    const msg = String(message ?? '');
    const arg = msg.startsWith('"') && msg.endsWith('"') && msg.length >= 2 ? msg : JSON.stringify(msg);
    return `${channel}(${arg})`;
  };
  for (const record of res.records || []) {
    if (ordered || record.kind !== 'output' || (record.reconstructed && res.dump)) continue;
    const channel = /^(?:print|warn|error)$/.test(String(record.channel)) ? record.channel : 'print';
    const line = normalizeOutput(channel, record.message);
    if (present.get(line)) { present.set(line, present.get(line) - 1); continue; }
    emitted.push(line);
  }
  if (emitted.length) code = [code.trim(), ...emitted].filter(Boolean).join('\n');
  if (!code.trim() && Array.isArray(res.journal)) {
    const runs = new Map();
    for (const record of res.journal) {
      if (res.selectedRun != null && Number(record.run) !== res.selectedRun) continue;
      if (!['statement', 'statement-call', 'block'].includes(record.kind)) continue;
      const line = String(record.detail || '').trim();
      if (!line || line.startsWith('--') || /[\0\u2028\u2029]/.test(line)) continue;
      const run = Number(record.run) || 0;
      if (!runs.has(run)) runs.set(run, []);
      runs.get(run).push(line);
    }
    const best = [...runs.values()].sort((a, b) => b.length - a.length)[0] || [];
    code = best.join('\n');
  }
  const visible = stripLuaComments(code);
  const events = hideEvents ? hideEventWiring(visible) : visible;
  const compact = compactTrace(hideAntiTamper ? hideAntiTamperProbes(events) : events);
  const clean = res.kind === 'environment-trace' ? limitTraceLocals(compact) : compact;
  if (!clean) return res.placeMacro ? `${res.placeMacro}\n` : '';
  return `${res.placeMacro ? `${res.placeMacro}\n` : ''}${clean}\n`;
}

function renderDeliveryOutput(res, options) {
  return { output: renderLog(res, options), fallback: false, fileType: 'lua' };
}

module.exports = { renderLog, renderDeliveryOutput };
