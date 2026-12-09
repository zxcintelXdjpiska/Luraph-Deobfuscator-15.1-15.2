'use strict';

function quoteLua(value) {
  return '"' + String(value ?? '').replace(/[\\"\x00-\x1f\x7f]/g, character => {
    if (character === '"' || character === '\\') return '\\' + character;
    return '\\' + character.charCodeAt(0).toString(10).padStart(3, '0');
  }) + '"';
}

function outputStatement(record) {
  if (typeof record.lua === 'string') return record.lua;
  const channel = /^(?:print|warn|error)$/.test(record.channel) ? record.channel : 'print';
  return `${channel}(${quoteLua(record.message)})`;
}

function renderTape(records) {
  const scopes = new Map();
  const callbacks = new Map();
  const declarations = new Set();
  const identifier = /^[A-Za-z_][A-Za-z0-9_]*$/;
  const callbackName = /^__envlog_callback_[1-9][0-9]*$/;
  let captured = false;
  for (const record of records || []) {
    if (record.kind === 'callback' && callbackName.test(record.name) && !callbacks.has(record.name)) {
      callbacks.set(record.name, []);
    }
    if (record.kind === 'callback-run' && callbackName.test(record.name) && typeof record.capture === 'string') {
      if (!callbacks.has(record.name)) callbacks.set(record.name, []);
      callbacks.get(record.name).push(record);
    }
    if (record.kind !== 'replay' && record.kind !== 'output') continue;
    const line = record.kind === 'output' ? outputStatement(record) : record.line;
    if (typeof line !== 'string') continue;
    const scope = typeof record.scope === 'string' ? record.scope : '';
    if (scope) captured = true;
    if (!scopes.has(scope)) scopes.set(scope, []);
    scopes.get(scope).push({ line, declares: record.declares });
    if (identifier.test(record.declares || '')) declarations.add(record.declares);
  }

  const renderScope = (scope, indent = '') => (scopes.get(scope) || []).map(record => {
    const line = captured && declarations.has(record.declares) && record.line.startsWith(`local ${record.declares} = `)
      ? record.line.slice(6) : record.line;
    return indent + line;
  });
  const lines = [];
  if (captured && declarations.size) lines.push(`local ${[...declarations].join(', ')}`);
  if (callbacks.size) lines.push(`local ${[...callbacks.keys()].join(', ')}`);
  for (const [name, runs] of callbacks) {
    const counter = name.replace('_callback_', '_invocation_');
    if (runs.length) lines.push(`local ${counter} = 0`);
    lines.push(`${name} = function(...)`);
    if (runs.length) {
      lines.push(`  ${counter} = ${counter} + 1`);
      for (let index = 0; index < runs.length; index++) {
        const run = runs[index];
        lines.push(`  ${index ? 'elseif' : 'if'} ${counter} == ${run.invocation} then`);
        lines.push(...renderScope(run.capture, '    '));
      }
      lines.push('  end');
    }
    lines.push('end');
  }
  lines.push(...renderScope(''));
  return lines.join('\n');
}

module.exports = { renderTape, outputStatement, quoteLua };
