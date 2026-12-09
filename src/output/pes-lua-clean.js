'use strict';

function longBracketAt(source, index) {
  if (source[index] !== '[') return null;
  let cursor = index + 1;
  while (source[cursor] === '=') cursor += 1;
  if (source[cursor] !== '[') return null;
  const equals = cursor - index - 1;
  return {
    openEnd: cursor + 1,
    close: `]${'='.repeat(equals)}]`,
  };
}

function luaCommentRanges(input) {
  const source = String(input || '');
  const ranges = [];
  const skipLong = (index, bracket) => {
    const closeAt = source.indexOf(bracket.close, bracket.openEnd);
    return closeAt < 0 ? source.length : closeAt + bracket.close.length;
  };
  function scanCode(index, interpolation = false) {
    let braces = 1;
    while (index < source.length) {
      const char = source[index];
      if (char === '"' || char === "'") {
        const quote = char;
        index++;
        while (index < source.length) {
          const next = source[index++];
          if (next === '\\') index++;
          else if (next === quote) break;
        }
        continue;
      }
      if (char === '`') {
        index++;
        while (index < source.length) {
          const next = source[index++];
          if (next === '\\') index++;
          else if (next === '`') break;
          else if (next === '{') index = scanCode(index, true);
        }
        continue;
      }
      const long = longBracketAt(source, index);
      if (long) { index = skipLong(index, long); continue; }
      if (char === '-' && source[index + 1] === '-') {
        const start = index;
        const block = longBracketAt(source, index + 2);
        if (block) index = skipLong(index, block);
        else while (index < source.length && source[index] !== '\n' && source[index] !== '\r') index++;
        ranges.push({ start, end: index, block: !!block });
        continue;
      }
      index++;
      if (interpolation && char === '{') braces++;
      else if (interpolation && char === '}' && --braces === 0) return index;
    }
    return index;
  }
  scanCode(0);
  return ranges;
}

function stripLuaComments(input, { preservePlaceId = false, preserveLayout = false } = {}) {
  const source = String(input || '');
  const parts = [];
  let cursor = 0;
  for (const range of luaCommentRanges(source)) {
    const comment = source.slice(range.start, range.end);
    if (preservePlaceId && /^--!\s*placeid\s*=\s*\d+\s*$/i.test(comment)) continue;
    parts.push(source.slice(cursor, range.start));
    parts.push(comment.replace(/[^\r\n]/g, '') || (range.block ? ' ' : ''));
    cursor = range.end;
  }
  parts.push(source.slice(cursor));
  const output = parts.join('');
  return preserveLayout ? output : output.trim();
}

function executableText(source) {
  return stripLuaComments(source).replace(/\s+/g, '');
}

module.exports = { stripLuaComments, luaCommentRanges, executableText };
