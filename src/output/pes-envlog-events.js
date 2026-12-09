'use strict';
const luaparse = require('luaparse');

const EVENT_METHODS = new Set(['Connect', 'connect', 'Once', 'ConnectParallel', 'Disconnect', 'disconnect',
  'Wait', 'wait', 'GetPropertyChangedSignal', 'GetAttributeChangedSignal']);
const MAX_BYTES = 512 * 1024;

function hideEventWiring(source) {
  if (Buffer.byteLength(source, 'utf8') > MAX_BYTES) return source;
  let root;
  try {
    root = luaparse.parse(source, { luaVersion: '5.3', ranges: true, comments: false, scope: false });
  } catch {
    return source;
  }
  const eventCall = node => node?.type === 'CallExpression' && node.base.type === 'MemberExpression'
    && node.base.indexer === ':' && EVENT_METHODS.has(node.base.identifier.name);
  const textOf = node => source.slice(node.range[0], node.range[1]);
  const hidden = [];
  const declarations = [];
  const references = new Set();
  const visit = node => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'CallStatement' && eventCall(node.expression)) {
      hidden.push(node);
      return;
    }
    if (node.type === 'LocalStatement') {
      if (node.init.some(eventCall)) declarations.push(node);
      for (const value of node.init) if (!eventCall(value)) visit(value);
      return;
    }
    if (node.type === 'AssignmentStatement' && node.init.length === 1 && eventCall(node.init[0])) {
      hidden.push(node);
      return;
    }
    if (node.type === 'Identifier') {
      references.add(node.name);
      return;
    }
    if (node.type === 'MemberExpression') { visit(node.base); return; }
    if (node.type === 'TableKeyString') { visit(node.value); return; }
    if (node.type === 'FunctionDeclaration') {
      visit(node.identifier);
      for (const statement of node.body) visit(statement);
      return;
    }
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) {
        for (const child of value) if (child?.type) visit(child);
      } else if (value?.type) visit(value);
    }
  };
  visit(root);
  const edits = hidden.map(node => ({ start: node.range[0], end: node.range[1], text: '' }));
  for (const node of declarations) {
    const variables = [], init = [];
    if (node.variables.length === node.init.length) {
      for (let index = 0; index < node.variables.length; index++) {
        const variable = node.variables[index], value = node.init[index];
        if (eventCall(value) && !references.has(variable.name)) continue;
        variables.push(textOf(variable));
        init.push(eventCall(value) ? 'nil' : textOf(value));
      }
    } else {
      variables.push(...node.variables.map(textOf));
      init.push(...node.init.map(value => eventCall(value) ? 'nil' : textOf(value)));
    }
    const onlyNil = init.every(value => value === 'nil');
    edits.push({ start: node.range[0], end: node.range[1], text: variables.length
      ? `local ${variables.join(', ')}${onlyNil ? '' : ` = ${init.join(', ')}`}` : '' });
  }
  if (!edits.length) return source;
  const outer = [];
  for (const edit of edits.sort((a, b) => a.start - b.start || b.end - a.end)) {
    if (outer.length && edit.start < outer.at(-1).end) continue;
    outer.push(edit);
  }
  for (const edit of outer.reverse()) {
    let { start, end, text } = edit;
    if (!text) {
      const lineStart = source.lastIndexOf('\n', start - 1) + 1;
      const nextLine = source.indexOf('\n', end);
      const lineEnd = nextLine < 0 ? source.length : nextLine;
      if (/^[\t \r]*$/.test(source.slice(lineStart, start)) && /^[\t \r]*$/.test(source.slice(end, lineEnd))) {
        start = lineStart;
        end = nextLine < 0 ? lineEnd : nextLine + 1;
      } else text = ' ';
    }
    source = source.slice(0, start) + text + source.slice(end);
  }
  return source.trim();
}

module.exports = { hideEventWiring };
