'use strict';
const luaparse = require('luaparse');

const MAX_BYTES = 512 * 1024;
const MAX_REPEAT_PERIOD = 8;
const MIN_REPEAT_COUNT = 4;
const MIN_STRING_PREFIX = 128;
const MAX_STRING_LITERALS = 1024;
const MAX_STRING_PREFIXES = 16;

function parse(source) {
  try {
    return luaparse.parse(source, { luaVersion: '5.3', ranges: true, comments: false, scope: false });
  } catch {
    return null;
  }
}

function applyEdits(source, edits) {
  for (const edit of edits.sort((a, b) => b.start - a.start)) {
    source = source.slice(0, edit.start) + edit.text + source.slice(edit.end);
  }
  return source;
}

function compactCalls(source, root) {
  const edits = [];
  let counter = 0;
  const textOf = node => source.slice(node.range[0], node.range[1]);
  const adjacent = (previous, current) => /^\s*$/.test(source.slice(previous.range[1], current.range[0]));
  const repeatedAt = (statements, start) => {
    let best = null;
    const limit = Math.min(MAX_REPEAT_PERIOD, Math.floor((statements.length - start) / MIN_REPEAT_COUNT));
    for (let period = 1; period <= limit; period++) {
      const pattern = statements.slice(start, start + period);
      if (pattern.some((node, index) => node.type !== 'CallStatement'
        || (index && !adjacent(pattern[index - 1], node)))) continue;
      const texts = pattern.map(textOf);
      let matched = period;
      while (start + matched < statements.length) {
        const current = statements[start + matched];
        if (current.type !== 'CallStatement' || !adjacent(statements[start + matched - 1], current)
          || textOf(current) !== texts[matched % period]) break;
        matched++;
      }
      const repeats = Math.floor(matched / period);
      const count = repeats * period;
      if (repeats >= MIN_REPEAT_COUNT && (!best || count > best.count)) best = { count, repeats, texts };
    }
    return best;
  };
  const visit = node => {
    if (!node || typeof node !== 'object') return;
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) {
        if (value.length && value.every(child => child && typeof child.type === 'string'
          && (/Statement$/.test(child.type) || child.type === 'FunctionDeclaration'))) {
          visitStatements(value);
        } else {
          for (const child of value) if (child?.type) visit(child);
        }
      } else if (value?.type) visit(value);
    }
  };
  const visitStatements = statements => {
    for (let index = 0; index < statements.length;) {
      const repeated = repeatedAt(statements, index);
      if (!repeated) { visit(statements[index++]); continue; }
      let variable;
      do { variable = `__lph_repeat_${++counter}`; } while (new RegExp(`\\b${variable}\\b`).test(source));
      const start = statements[index].range[0];
      const lineStart = source.lastIndexOf('\n', start - 1) + 1;
      const prefix = source.slice(lineStart, start);
      const indent = /^\s*$/.test(prefix) ? prefix : '';
      const body = repeated.texts.map(text => indent + '\t' + text).join('\n');
      edits.push({ start, end: statements[index + repeated.count - 1].range[1],
        text: `for ${variable} = 1, ${repeated.repeats} do\n${body}\n${indent}end` });
      index += repeated.count;
    }
  };
  visit(root);
  return applyEdits(source, edits);
}

function compactStrings(source) {
  const root = parse(source);
  if (!root) return source;
  const literals = [];
  const pending = [root];
  while (pending.length) {
    const node = pending.pop();
    if (node.type === 'StringLiteral') {
      const raw = source.slice(node.range[0], node.range[1]);
      if (/^(["'])[A-Za-z0-9+/_=-]+\1$/.test(raw) && raw.length >= MIN_STRING_PREFIX + 2) {
        literals.push({ start: node.range[0], end: node.range[1], value: raw.slice(1, -1), factor: null });
        if (literals.length > MAX_STRING_LITERALS) return source;
      }
    }
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) {
        for (const child of value) if (child?.type) pending.push(child);
      }
      else if (value?.type) pending.push(value);
    }
  }
  if (literals.length < 2) return source;
  literals.sort((a, b) => a.value < b.value ? -1 : a.value > b.value ? 1 : 0);
  const prefixes = new Set(literals.map(literal => literal.value));
  for (let index = 1; index < literals.length; index++) {
    const a = literals[index - 1].value, b = literals[index].value;
    let length = 0;
    while (length < a.length && length < b.length && a[length] === b[length]) length++;
    if (length >= MIN_STRING_PREFIX) prefixes.add(a.slice(0, length));
  }
  const lowerBound = value => {
    let left = 0, right = literals.length;
    while (left < right) {
      const middle = (left + right) >>> 1;
      if (literals[middle].value < value) left = middle + 1;
      else right = middle;
    }
    return left;
  };
  const candidates = [...prefixes].map(value => ({ value, first: lowerBound(value), last: lowerBound(value + '\uffff') }))
    .filter(candidate => candidate.last - candidate.first >= 2);
  let name = '__lph_strings', suffix = 1;
  while (new RegExp(`\\b${name}\\b`).test(source)) name = `__lph_strings_${++suffix}`;
  const factors = [];
  const expression = (value, factor) => !factor ? `"${value}"`
    : value === factor.value ? `(${factor.reference})`
    : `(${factor.reference} .. "${value.slice(factor.value.length)}")`;
  for (let index = 1; index <= MAX_STRING_PREFIXES; index++) {
    let best = null;
    for (const candidate of candidates) {
      let parent = null;
      for (const factor of factors) {
        if (candidate.value.startsWith(factor.value) && (!parent || factor.value.length > parent.value.length)) parent = factor;
      }
      if (parent?.value === candidate.value) continue;
      const factor = { value: candidate.value, reference: `${name}[${index}]` };
      const declaration = `${factor.reference} = ${expression(factor.value, parent)}\n`;
      let gain = -declaration.length - (factors.length ? 0 : `local ${name} = {}\n`.length);
      for (let position = candidate.first; position < candidate.last; position++) {
        const literal = literals[position];
        if (literal.factor && literal.factor.value.length >= factor.value.length) continue;
        gain += expression(literal.value, literal.factor).length - expression(literal.value, factor).length;
      }
      if (gain > 0 && (!best || gain > best.gain)) best = { candidate, factor, gain };
    }
    if (!best) break;
    factors.push(best.factor);
    for (let position = best.candidate.first; position < best.candidate.last; position++) {
      const literal = literals[position];
      if (!literal.factor || literal.factor.value.length < best.factor.value.length) literal.factor = best.factor;
    }
  }
  if (!factors.length) return source;
  factors.sort((a, b) => a.value.length - b.value.length);
  const declarations = factors.map((factor, index) => {
    factor.reference = `${name}[${index + 1}]`;
    let parent = null;
    for (let previous = 0; previous < index; previous++) {
      if (factor.value.startsWith(factors[previous].value)) parent = factors[previous];
    }
    return `${factor.reference} = ${expression(factor.value, parent)}\n`;
  });
  const edits = literals.filter(literal => literal.factor).map(literal => ({ ...literal,
    text: expression(literal.value, literal.factor) }));
  return `local ${name} = {}\n${declarations.join('')}${applyEdits(source, edits)}`;
}

function compactTrace(source) {
  if (Buffer.byteLength(source, 'utf8') > MAX_BYTES) return source;
  const root = parse(source);
  if (!root) return source;
  try {
    return compactStrings(compactCalls(source, root));
  } catch {
    return source;
  }
}

module.exports = { compactTrace };
