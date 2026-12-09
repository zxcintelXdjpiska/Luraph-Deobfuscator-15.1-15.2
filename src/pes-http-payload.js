'use strict';

// Optional, explicitly requested second stage for loaders which fetch their
// real source at runtime.  It only downloads bytes and never evaluates them.
// Keeping this separate from the tracer preserves the normal offline mode.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');

const MAX_BYTES = 16 * 1024 * 1024;
const MAX_URLS = 32;
const TIMEOUT_MS = 20_000;

function urlsIn(text) {
  const found = new Set();
  const re = /\bhttps?:\/\/[^\s"'`<>]+/gi;
  for (const match of String(text || '').matchAll(re)) {
    const value = match[0].replace(/[),.;]+$/g, '');
    try {
      const url = new URL(value);
      if ((url.protocol === 'http:' || url.protocol === 'https:') && !found.has(url.href)) {
        found.add(url.href);
        if (found.size >= MAX_URLS) break;
      }
    } catch {}
  }
  return [...found];
}

function luaString(value) {
  const text = String(value || '').trim();
  if (text.startsWith('"')) {
    try { return JSON.parse(text); } catch {}
  }
  if (text.startsWith("'")) return text.slice(1, text.lastIndexOf("'")).replace(/\\([\\'])/g, '$1');
  return text;
}

function requestsIn(text) {
  const found = [];
  const seen = new Set();
  const blockRe = /\brequest\s*\(\s*\{([\s\S]{0,8192}?)\}\s*\)/gi;
  for (const match of String(text || '').matchAll(blockRe)) {
    const block = match[1];
    const urlMatch = /\bUrl\s*=\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/i.exec(block);
    if (!urlMatch) continue;
    const url = luaString(urlMatch[1]);
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
    } catch { continue; }
    const methodMatch = /\bMethod\s*=\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/i.exec(block);
    const bodyMatch = /\bBody\s*=\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/i.exec(block);
    const contentTypeMatch = /\[?['"]Content-Type['"]\]?\s*=\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/i.exec(block);
    const method = (methodMatch ? luaString(methodMatch[1]) : 'GET').toUpperCase();
    const body = bodyMatch ? luaString(bodyMatch[1]) : '';
    const key = `${method} ${url} ${body}`;
    if (seen.has(key)) continue;
    seen.add(key);
    found.push({ url, method, body,
      headers: contentTypeMatch ? { 'Content-Type': luaString(contentTypeMatch[1]) } : undefined });
    if (found.length >= MAX_URLS) break;
  }
  return found;
}

function download(url, options = {}, redirects = 0) {
  return new Promise((resolve, reject) => {
    let target;
    try { target = new URL(url); } catch { reject(new Error('invalid URL')); return; }
    const transport = target.protocol === 'https:' ? https : http;
    const body = Buffer.from(options.body || '', 'utf8');
    const headers = {
      'User-Agent': 'Pesfuscator-r3e/1.0',
      Accept: 'text/plain,*/*',
      ...(options.headers || {}),
    };
    if (body.length && headers['Content-Length'] == null) headers['Content-Length'] = body.length;
    const request = transport.request(target, {
      method: options.method || 'GET', headers,
    }, response => {
      const status = response.statusCode || 0;
      if (status >= 300 && status < 400 && response.headers.location && redirects < 3) {
        response.resume();
        const next = new URL(response.headers.location, target).href;
        download(next, options, redirects + 1).then(resolve, reject);
        return;
      }
      if (status < 200 || status >= 300) {
        const chunks = [];
        let size = 0;
        response.on('data', chunk => {
          size += chunk.length;
          if (size <= 4096) chunks.push(chunk);
        });
        response.on('end', () => resolve({ bytes: Buffer.concat(chunks), status,
          error: `HTTP ${status}`, finalUrl: target.href }));
        response.on('error', reject);
        return;
      }
      const chunks = [];
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > MAX_BYTES) {
          request.destroy(new Error('response exceeds 16 MiB'));
          return;
        }
        chunks.push(chunk);
      });
      response.on('end', () => resolve({ bytes: Buffer.concat(chunks), status, finalUrl: target.href }));
      response.on('error', reject);
    });
    if (body.length) request.write(body);
    request.end();
    request.setTimeout(TIMEOUT_MS, () => request.destroy(new Error('request timed out')));
    request.on('error', reject);
  });
}

async function fetchAndSave(text, outputPath) {
  text = require('./pes-style').stripDecoration(text);
  const requests = requestsIn(text);
  const sources = requests.length ? requests : urlsIn(text).map(url => ({ url, method: 'GET', body: '' }));
  const items = [];
  for (const request of sources) {
    const item = { url: request.url, method: request.method };
    try {
      const result = await download(request.url, request);
      item.status = result.status;
      item.finalUrl = result.finalUrl;
      if (result.error) {
        item.error = result.error;
        item.response_preview = result.bytes.toString('utf8').slice(0, 4096);
        items.push(item);
        continue;
      }
      const digest = crypto.createHash('sha256').update(result.bytes).digest('hex');
      const base = `${outputPath}.payload-${digest.slice(0, 12)}.luau`;
      fs.writeFileSync(base, result.bytes, { flag: 'w' });
      item.path = path.resolve(base);
      item.bytes = result.bytes.length;
      item.sha256 = digest;
    } catch (error) {
      item.error = error && error.message ? error.message : String(error);
    }
    items.push(item);
  }
  const manifest = `${outputPath}.http.json`;
  fs.writeFileSync(manifest, JSON.stringify({ version: 1, evaluated: false, items }, null, 2) + '\n', 'utf8');
  return { items, manifest: path.resolve(manifest) };
}

module.exports = { urlsIn, requestsIn, fetchAndSave };
