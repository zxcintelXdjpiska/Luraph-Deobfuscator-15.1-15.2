'use strict';

const LURAPH_HEADER = /This file was protected using Luraph Obfuscator\s+v?(\d+)(?:\.(\d+))?/;
const LURAPH_VM_SHAPE = /\[\d+\]=(bit32|buffer|string|table|math)\.\w+/;
// v15 chunks primed by loader stubs (Luarmor etc.) start with loader lines
// (script_key/_bsdata0/blob tables); the VM chunk starts later with
// `return setmetatable({` — usually at a line start, sometimes directly
// after the stub's closing long-bracket (`]]]]return setmetatable...`).
// Scan the first 64 KB for that boundary (the VM-shape check below is the
// real validator).
const VM_CHUNK_START = /[\s\]]*return setmetatable\(\{/;

function detectLuraph(source) {
  const head500 = source.slice(0, 500);
  const m = LURAPH_HEADER.exec(head500);
  if (m) {
    return m[1] === '15' ? 1.0 : 0.3;
  }
  const head = source.slice(0, 65536);
  const vm = VM_CHUNK_START.exec(head);
  if (vm) {
    const at = vm.index + vm[0].length - 'return setmetatable({'.length;
    const chunkHead = source.slice(at, at + 200000);
    if (LURAPH_VM_SHAPE.test(chunkHead) || source.slice(at, at + 200000).includes('LPH')) {
      return 0.8;
    }
  }
  return 0.0;
}

const HEADER_LINE_RE = /\s*--[ \t]*This file was protected using Luraph Obfuscator[ \t]+v?[\d.]+[ \t]*\[https?:\/\/lura\.ph\/?\]/;

function restoreHeaderNewline(source) {
  const m = HEADER_LINE_RE.exec(source);
  if (m) {
    const end = m.index + m[0].length;
    const next = source[end];
    if (next !== '' && next !== '\n' && next !== '\r') {
      return source.slice(0, end) + '\n' + source.slice(end).replace(/^[ \t]+/, '');
    }
  }
  return source;
}

const JUNKIE_KEY_LINE = /^[ \t]*getgenv[ \t]*\([ \t]*\)[ \t]*\.[ \t]*SCRIPT_KEY[ \t]*=[ \t]*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_]\w*|[-+]?\d+(?:\.\d+)?|nil|true|false)[ \t]*;?[ \t]*(?:--.*)?$/;

function stripInjectedScriptKey(source) {
  const header = LURAPH_HEADER.exec(source.slice(0, 500));
  if (!header) return { source, removed: false };
  const removeOnlyExecutableKey = (start, end) => {
    let found = null;
    let at = start;
    while (at < end) {
      const nl = source.indexOf('\n', at);
      const lineEnd = nl < 0 || nl > end ? end : nl;
      const line = source.slice(at, lineEnd).replace(/\r$/, '');
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith('--')) {
        if (found || !JUNKIE_KEY_LINE.test(line)) return null;
        found = [at, lineEnd + (nl >= 0 && nl <= end ? 1 : 0)];
      }
      at = lineEnd + (nl >= 0 && nl <= end ? 1 : 0);
    }
    return found;
  };
  const headerEnd = source.indexOf('\n', header.index + header[0].length);
  if (headerEnd < 0) return { source, removed: false };
  const payload = /(^|\n)[ \t]*return[ \t]+setmetatable[ \t]*\(/m.exec(source.slice(headerEnd + 1));
  if (!payload) return { source, removed: false };
  const payloadAt = headerEnd + 1 + payload.index + payload[1].length;
  const after = removeOnlyExecutableKey(headerEnd + 1, payloadAt);
  if (after) return { source: source.slice(0, after[0]) + source.slice(after[1]), removed: true };
  return { source, removed: false };
}

// Luarmor whitelist client (see docs/LUARMOR_NOTES.md §9 for the rationale).
// These files are auth-gated loaders around a Luraph-VM constant layer; they
// are not devirtualizable, so detection exists to classify and route them.
const LUARMOR_SIGS = [
  /luarmor\.net|Luarmor/i,
  /\bluraph_runtime1\s*\(/,
  /GetTutorialState\(\s*"nil\s+nil\s+/,
  /getfenv\(\)\s*\[\s*tbl\w+\s*\]\s*=/,
  /writefile\(\s*"luarmor-error-log\.txt"/,
  /[a-z]{1,3}\d-roblox-auth\.luarmor\.net/,
  /ce_like_loadstring_fn/,
  /Kick\(\s*"\[Luarmor\]/,
];

function detectLuarmor(source) {
  let hits = 0;
  for (const rx of LUARMOR_SIGS) {
    if (rx.test(source)) hits += 1;
  }
  if (hits >= 4) return 1.0;
  if (hits >= 3) return 0.9;
  if (hits >= 2) return 0.7; // single-sig canaries live below the 0.5 gate
  return 0.0;
}

const PLUGINS = [
  {
    name: 'environment_trace',
    label: 'Existing environment trace (observed behavior; source not recovered)',
    detect: source => /^\s*--[ \t]*(?:ENVLOG TRACE:|run status:)/.test(source) ? 1.0 : 0.0,
  },
  {
    name: 'flow_vm',
    aliases: ['flowvm', 'flow-vm'],
    label: 'Flow VM (static cleanup; VM payload remains)',
    detect: require('./pes-flow-vm').detect,
  },
  {
    name: 'luraph_v15',
    label: 'Luraph v15',
    detect: detectLuraph,
  },
  {
    name: 'luarmor_client',
    label: 'Luarmor whitelist client (loader; payload not devirtualizable)',
    detect: detectLuarmor,
  },
];

function detect(source) {
  let best = { plugin: null, confidence: 0 };
  for (const p of PLUGINS) {
    const c = p.detect(source);
    if (c > best.confidence) best = { plugin: p, confidence: c };
  }
  if (best.confidence < 0.5) {
    return { plugin: { name: 'generic', label: 'unknown obfuscator (behaviour trace only)' }, confidence: 0 };
  }
  return { plugin: best.plugin, confidence: best.confidence };
}

function byName(name) {
  const p = PLUGINS.find(x => x.name === name || (x.aliases || []).includes(name));
  if (!p) throw new Error(`Unknown obfuscator '${name}' (known: ${PLUGINS.map(x => x.name).join(', ')})`);
  return p;
}

module.exports = { detect, byName, restoreHeaderNewline, stripInjectedScriptKey, PLUGINS };
