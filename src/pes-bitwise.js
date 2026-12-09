'use strict';

// Small diagnostic adapter for 32-bit decoder expressions, not a Lua 5.3
// transpiler. Unsupported expression shapes are left for Luau to diagnose.
// The driver refuses to use this adapter as a native 64-bit source lift.
const BITWISE = new Set(['|', '~', '&', '<<', '>>']);
const OPERATORS = new Set([
  'or', 'and', '<', '>', '<=', '>=', '~=', '==', '|', '~', '&', '<<', '>>',
  '..', '+', '-', '*', '/', '//', '%', '^',
]);
const PRECEDENCE = {
  or: 1,
  and: 2,
  '<': 3, '>': 3, '<=': 3, '>=': 3, '~=': 3, '==': 3,
  '|': 4,
  '~': 5,
  '&': 6,
  '<<': 7, '>>': 7,
  '..': 8,
  '+': 9, '-': 9,
  '*': 10, '/': 10, '//': 10, '%': 10,
  '^': 12,
};
const BITWISE_CALL = {
  '|': 'bor',
  '~': 'bxor',
  '&': 'band',
  '<<': 'lshift',
  '>>': 'rshift',
};
function longStringEnd(source, start) {
  let cursor = start + 1;
  while (source[cursor] === '=') cursor++;
  if (source[cursor] !== '[') return -1;
  const close = ']' + '='.repeat(cursor - start - 1) + ']';
  const end = source.indexOf(close, cursor + 1);
  return end < 0 ? source.length : end + close.length;
}

function lex(source) {
  const tokens = [];
  let i = 0;
  const add = (start, end, value, kind = 'symbol') => tokens.push({ start, end, value, kind });

  while (i < source.length) {
    const c = source[i];
    if (/\s/.test(c)) { i++; continue; }
    if (source.startsWith('--', i)) {
      const longEnd = source[i + 2] === '[' ? longStringEnd(source, i + 2) : -1;
      if (longEnd >= 0) { i = longEnd; continue; }
      const end = source.indexOf('\n', i + 2);
      i = end < 0 ? source.length : end + 1;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      const start = i++;
      while (i < source.length) {
        if (source[i] === '\\') { i += 2; continue; }
        if (source[i++] === c) break;
      }
      add(start, Math.min(i, source.length), source.slice(start, i), 'literal');
      continue;
    }
    if (c === '[') {
      const end = longStringEnd(source, i);
      if (end >= 0) {
        add(i, end, source.slice(i, end), 'literal');
        i = end;
        continue;
      }
    }
    if (/[A-Za-z_]/.test(c)) {
      const start = i++;
      while (i < source.length && /[A-Za-z0-9_]/.test(source[i])) i++;
      add(start, i, source.slice(start, i), 'word');
      continue;
    }
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(source[i + 1] || ''))) {
      const start = i;
      const numeric = /^(?:0[xX][\da-fA-F_]+(?:\.[\da-fA-F_]*)?(?:[pP][+-]?[\d_]+)?|0[bB][01_]+|(?:[\d_]+(?:\.[\d_]*)?|\.[\d_]+)(?:[eE][+-]?[\d_]+)?)/.exec(source.slice(i));
      i += numeric ? numeric[0].length : 1;
      add(start, i, source.slice(start, i), 'number');
      continue;
    }
    const multi = ['...', '<<', '>>', '<=', '>=', '~=', '==', '..', '//', '+=', '-=', '*=', '/=', '%=', '^='];
    const op = multi.find((candidate) => source.startsWith(candidate, i));
    if (op) { add(i, i + op.length, op); i += op.length; continue; }
    add(i, i + 1, c);
    i++;
  }
  return tokens;
}

function parseExpression(tokens) {
  let cursor = 0;

  function peek(value) { return tokens[cursor] && (value == null || tokens[cursor].value === value); }
  function take(value) {
    const token = tokens[cursor];
    if (!token || (value != null && token.value !== value)) throw new Error('unexpected token');
    cursor++;
    return token.value;
  }

  function parseTable() {
    take('{');
    const fields = [];
    while (peek() && !peek('}')) {
      if (peek('[')) {
        take('[');
        const key = parse(1);
        take(']');
        take('=');
        fields.push('[' + key + ']=' + parse(1));
      } else if (tokens[cursor].kind === 'word' && tokens[cursor + 1]?.value === '=') {
        const key = take();
        take('=');
        fields.push(key + '=' + parse(1));
      } else {
        fields.push(parse(1));
      }
      if (peek(',') || peek(';')) take();
      else break;
    }
    take('}');
    return '{' + fields.join(',') + '}';
  }

  function parsePrefix() {
    if (peek('not') || peek('-') || peek('#') || peek('~')) {
      const op = take();
      const value = parse(11);
      return op === '~' ? `bit32.bnot(${value})` : '(' + op + ' ' + value + ')';
    }

    let out;
    if (peek('(')) {
      take('(');
      out = '(' + parse(1) + ')';
      take(')');
    } else if (peek('{')) {
      out = parseTable();
    } else {
      const token = tokens[cursor];
      if (!token || !['word', 'number', 'literal'].includes(token.kind)) throw new Error('expected expression');
      out = take();
    }

    while (peek()) {
      if (peek('.')) {
        take('.');
        out += '.' + take();
      } else if (peek('[')) {
        take('[');
        out += '[' + parse(1) + ']';
        take(']');
      } else if (peek(':')) {
        take(':');
        out += ':' + take();
        if (!peek('(')) throw new Error('unsupported colon expression');
        out += parseArguments();
      } else if (peek('(')) {
        out += parseArguments();
      } else {
        break;
      }
    }
    return out;
  }

  function parseArguments() {
    take('(');
    const args = [];
    if (!peek(')')) {
      do {
        args.push(parse(1));
        if (!peek(',')) break;
        take(',');
      } while (!peek(')'));
    }
    take(')');
    return '(' + args.join(',') + ')';
  }

  function parse(minimum) {
    let left = parsePrefix();
    while (peek()) {
      const op = tokens[cursor].value;
      const precedence = PRECEDENCE[op];
      if (!OPERATORS.has(op) || precedence < minimum) break;
      take();
      const rightAssociative = op === '^' || op === '..';
      const right = parse(precedence + (rightAssociative ? 0 : 1));
      left = BITWISE_CALL[op]
        ? `bit32.${BITWISE_CALL[op]}(${left},${right})`
        : `(${left} ${op} ${right})`;
    }
    return left;
  }

  const result = parse(1);
  if (cursor !== tokens.length) throw new Error('trailing tokens');
  return result;
}

function rewriteNumericLiterals(source) {
  const edits = [];
  for (const token of lex(source)) {
    if (token.kind !== 'number') continue;
    const match = /^0x([\da-f]+)(?:\.([\da-f]*))?(?:p([+-]?\d+))?$/i.exec(token.value);
    if (!match || (match[2] === undefined && match[3] === undefined)) continue;
    const digits = (match[1] + (match[2] || '')).replace(/^0+/, '') || '0';
    // A bounded integer significand converts exactly before binary scaling.
    // Leave larger/overflowing forms to the frontend instead of rounding them twice.
    if (digits.length > 13) continue;
    const scale = Number(match[3] || 0) - 4 * (match[2] || '').length;
    const mantissa = parseInt(digits, 16);
    const value = scale < -1022
      ? (mantissa * 2 ** -1022) * 2 ** (scale + 1022) : mantissa * 2 ** scale;
    if (!Number.isFinite(value) || !Number.isFinite(scale)) continue;
    edits.push({ ...token, replacement: String(value) });
  }
  let output = source;
  for (const edit of edits.reverse()) {
    output = output.slice(0, edit.start) + edit.replacement + output.slice(edit.end);
  }
  return output;
}

function rewriteBitwise(source) {
  const tokens = lex(source);
  const edits = [];
  const separators = new Set([';', '+=', '-=', '*=', '/=', '%=', '^=', 'do', 'else', 'elseif', 'end', 'for', 'function', 'if', 'local', 'repeat', 'return', 'then', 'until', 'while']);
  let start = 0;

  function process(end) {
    const segment = tokens.slice(start, end);
    if (!segment.some((token) => BITWISE.has(token.value))) return;
    if (segment[0]?.value === 'type' || segment[0]?.value === 'export') return;

    let assignment = -1;
    for (let i = 0; i < segment.length; i++) {
      if (segment[i].value === '=') { assignment = i; break; }
    }
    let rhsStart = assignment >= 0 ? assignment + 1 : 0;
    if (assignment < 0 && segment[0].kind === 'word'
      && ['if', 'elseif', 'return', 'until', 'while'].includes(segment[0].value)) rhsStart = 1;

    let expressionStart = rhsStart;
    let nested = 0;
    for (let i = rhsStart; i <= segment.length; i++) {
      const token = segment[i];
      if (i === segment.length || (nested === 0 && token.value === ',')) {
        const expression = segment.slice(expressionStart, i);
        if (expression.some((part) => BITWISE.has(part.value))) {
          try {
            edits.push({
              start: expression[0].start,
              end: expression[expression.length - 1].end,
              replacement: parseExpression(expression),
            });
          } catch {
            // Leave an unsupported shape unchanged so the original parser can
            // report its location instead of partially rewriting the source.
          }
        }
        expressionStart = i + 1;
      }
      if (!token) continue;
      if (token.value === '(' || token.value === '[' || token.value === '{') nested++;
      else if (token.value === ')' || token.value === ']' || token.value === '}') nested = Math.max(0, nested - 1);
    }
  }

  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (separators.has(token.value)
      && (token.value === ';' || token.kind === 'word' || token.value.endsWith('='))) {
      process(i);
      start = i + 1;
      continue;
    }
  }
  process(tokens.length);

  if (!edits.length) return source;
  let output = source;
  for (const edit of edits.reverse()) {
    output = output.slice(0, edit.start) + edit.replacement + output.slice(edit.end);
  }
  return output;
}

module.exports = { rewriteBitwise, rewriteNumericLiterals, lex };
