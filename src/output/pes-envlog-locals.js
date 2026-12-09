'use strict';

const luaparse = require('luaparse');

// A trace flattens many VM scopes into one chunk. Luau permits only 200 live
// locals, even though its AST parser accepts much larger chunks. Keep uniquely
// named root bindings in a private table; leave shadowed bindings untouched.
function limitTraceLocals(source) {
  const declarations = new Map();
  let root;
  try {
    root = luaparse.parse(source, {
      luaVersion: '5.3', ranges: true, comments: false, scope: true,
      onLocalDeclaration(name) {
        declarations.set(name, (declarations.get(name) || 0) + 1);
      },
    });
  } catch {
    return source;
  }
  const locals = root.body.filter(node => node.type === 'LocalStatement');
  if (locals.reduce((count, node) => count + node.variables.length, 0) < 160) return source;
  const selected = locals.filter(node => node.variables.every(variable => declarations.get(variable.name) === 1));
  if (!selected.length) return source;
  const names = new Set(selected.flatMap(node => node.variables.map(variable => variable.name)));
  let storage = '__trace_locals', suffix = 0;
  while (source.includes(storage)) storage = `__trace_locals_${++suffix}`;
  const edits = [];
  const visit = node => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'Identifier' && node.isLocal && names.has(node.name)) {
      edits.push({ start: node.range[0], end: node.range[1], text: `${storage}.${node.name}` });
    }
    for (const [key, value] of Object.entries(node)) {
      // `globals` contains aliases of nodes already visited through the body.
      if (key === 'globals') continue;
      if (Array.isArray(value)) {
        for (const child of value) if (child?.type) visit(child);
      } else if (value?.type) visit(value);
    }
  };
  visit(root);
  for (const node of selected) {
    const keyword = /^local[ \t]*/.exec(source.slice(node.range[0]))[0];
    edits.push({ start: node.range[0], end: node.range[0] + keyword.length, text: '' });
    if (!node.init.length) {
      edits.push({ start: node.range[1], end: node.range[1], text: ' = nil' });
    }
  }
  for (const edit of edits.sort((a, b) => b.start - a.start)) {
    source = source.slice(0, edit.start) + edit.text + source.slice(edit.end);
  }
  return `local ${storage} = {}\n${source}`;
}

module.exports = { limitTraceLocals };
