'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { StringDecoder } = require('node:string_decoder');

const NAME = 'PESFUSCATOR';
const VERSION = 'r3e';
const COMMUNITY = 'https://discord.gg/32g4zFQpX';
const CONSOLE_INVITE = COMMUNITY;
const CREDIT = '-- This File Got Nuked by zxcintel( @pespatron0821 discord) best envlogger r3e  and https://discord.gg/32g4zFQpX pesfuscator) if u wanna donate to me see a txt files in main library goodluck';
const HEADER = CREDIT + '\n' +
  '-- ============================================================================\n' +
  '-- PESFUSCATOR / ENVLOGGER r3e / zxcintel\n' +
  '-- ============================================================================\n';

function decorateLua(source) {
  const text = String(source);
  // Keep an optional UTF-8 BOM with the source rather than placing it in code.
  const bom = text.startsWith('\uFEFF') ? '\uFEFF' : '';
  const body = bom ? text.slice(1) : text;
  if (body.startsWith(HEADER)) return text;
  return bom + HEADER + body;
}

function writeLua(file, source, options = {}) {
  fs.writeFileSync(file, decorateLua(source), { encoding: 'utf8', ...options });
}

function decorateFile(file) {
  const bytes = fs.readFileSync(file);
  // Prefix bytes, without transcoding arbitrary Lua string literals.
  const banner = Buffer.from(HEADER, 'utf8');
  if (bytes.subarray(0, banner.length).equals(banner)) return;
  if (bytes.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]))) {
    if (bytes.subarray(3, 3 + banner.length).equals(banner)) return;
    fs.writeFileSync(file, Buffer.concat([bytes.subarray(0, 3), banner, bytes.subarray(3)]));
  } else {
    fs.writeFileSync(file, Buffer.concat([banner, bytes]));
  }
}

function stripDecoration(source) {
  const text = String(source).replace(/^\uFEFF/, '');
  return text.startsWith(HEADER) ? text.slice(HEADER.length) : text;
}

function formatConsoleLine(line) {
  if (!line.trim() || line.startsWith(CONSOLE_INVITE + ' ')) return line;
  const marker = /^(\[\*\]|\[\+\]|\[!\])\s*/.exec(line);
  const level = marker ? { '[*]': 'INFO', '[+]': 'OK', '[!]': 'WARN' }[marker[1]] : 'LOG';
  const body = marker ? line.slice(marker[0].length) : line;
  return `${CONSOLE_INVITE} | ${NAME} ${VERSION} | ${level} | ${body}`;
}

function consoleWriter(write) {
  const decoder = new StringDecoder('utf8');
  let beginning = true;
  return function(chunk, encoding, callback) {
    if (typeof encoding === 'function') { callback = encoding; encoding = undefined; }
    const text = typeof chunk === 'string' ? chunk : decoder.write(Buffer.from(chunk));
    let output = '';
    for (const piece of text.split(/(\n)/)) {
      if (piece === '\n') { output += piece; beginning = true; }
      else if (piece) {
        output += beginning ? formatConsoleLine(piece) : piece;
        beginning = false;
      }
    }
    return write(output, 'utf8', callback);
  };
}

function installConsole() {
  // Only parent CLI display streams change. Child pipes, wire markers and
  // evidence logs are parsed and stored as originally received.
  for (const stream of [process.stdout, process.stderr]) {
    stream.write = consoleWriter(stream.write.bind(stream));
  }
}

function decorateTextFile(file) {
  const source = fs.readFileSync(file, 'utf8');
  if (!source.startsWith(CREDIT + '\n')) fs.writeFileSync(file, CREDIT + '\n' + source, 'utf8');
}

function defaultOutput(input) {
  const stem = path.basename(input).replace(/\.(?:lua|luau|txt)$/i, '');
  return path.join(path.dirname(input), 'pes-results', stem + '.pes.luau');
}

module.exports = { NAME, VERSION, COMMUNITY, CONSOLE_INVITE, CREDIT, HEADER,
  decorateLua, decorateFile, decorateTextFile, stripDecoration, writeLua, formatConsoleLine, consoleWriter, installConsole, defaultOutput };
