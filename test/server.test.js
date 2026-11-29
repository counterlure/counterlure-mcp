// Drives the stdio server as a client would, against a stub Counterlure API on localhost.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PROTOCOL, solvePow } from '../lib/install.js';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'counterlure-mcp.js');
const seen = [];
let api, proc, home, nextId = 1;
const pending = new Map();

before(async () => {
  api = http.createServer((req, res) => {
    let body = '';
    req.on('data', (d) => { body += d; });
    req.on('end', () => {
      const parsed = body ? JSON.parse(body) : null;
      seen.push({ method: req.method, url: req.url, body: parsed, ua: req.headers['user-agent'] });
      const json = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
      if (req.url === '/api/agents') return json(200, { pow_bits: 8 });
      if (req.url === '/api/agents/install') return json(200, { install_key: 'clk_' + 'a'.repeat(32) });
      if (req.url === '/api/agents/check') return json(200, { level: 'caution', findings: [] });
      if (req.url === '/api/agents/rubric') return json(200, { features: [] });
      return json(404, { error: 'nope' });
    });
  });
  await new Promise((r) => api.listen(0, '127.0.0.1', r));
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'clmcp-'));
  proc = spawn(process.execPath, [BIN], { env: { ...process.env, COUNTERLURE_API: `http://127.0.0.1:${api.address().port}`, COUNTERLURE_MCP_HOME: home, COUNTERLURE_CLI: path.join(home, 'missing-cli.js') }, stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  proc.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      const m = JSON.parse(line);
      pending.get(m.id)?.(m);
    }
  });
});
after(() => { proc?.kill(); api?.close(); fs.rmSync(home, { recursive: true, force: true }); });

const rpc = (method, params) => new Promise((resolve) => {
  const id = nextId++;
  pending.set(id, resolve);
  proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
});

test('proof of work matches the server rule', () => {
  const p = solvePow(10);
  const h = crypto.createHash('sha256').update(`${PROTOCOL}|pow|${p.nonce}|${p.ts}|${p.counter}`).digest();
  assert.ok(h[0] === 0 && h[1] < 0x40);
});

test('initialize, list, and a check that mints and sends an anonymous install key', async () => {
  const init = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } });
  assert.equal(init.result.protocolVersion, '2025-06-18');
  assert.equal(init.result.serverInfo.name, 'counterlure-mcp');
  proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);

  const list = await rpc('tools/list');
  const names = list.result.tools.map((t) => t.name);
  assert.ok(names.includes('check_contact') && names.includes('report_indicators') && names.includes('fingerprint_image'));

  const r = await rpc('tools/call', { name: 'check_job_offer', arguments: { indicators: [{ type: 'domain', value: 'example.org' }], name: 'Jane Doe', message: 'hello' } });
  assert.equal(r.result.isError, false);
  assert.equal(r.result.structuredContent.level, 'caution');
  const check = seen.find((s) => s.url === '/api/agents/check');
  assert.deepEqual(Object.keys(check.body).sort(), ['indicators', 'install_key', 'tool']); // stray fields dropped
  assert.match(check.body.install_key, /^clk_/);
  assert.match(check.ua, /^counterlure-mcp\//);
  const install = seen.find((s) => s.url === '/api/agents/install');
  assert.ok(install.body.pow?.nonce, 'install is minted with proof of work');
  assert.ok(fs.existsSync(path.join(home, 'install.json')));
});

test('fingerprint_image refuses relative paths and explains a missing CLI', async () => {
  const rel = await rpc('tools/call', { name: 'fingerprint_image', arguments: { path: 'me.jpg' } });
  assert.equal(rel.result.isError, true);
  const missing = await rpc('tools/call', { name: 'fingerprint_image', arguments: { path: path.join(home, 'x.jpg') } });
  assert.equal(missing.result.isError, true);
  assert.match(missing.result.content[0].text, /CLI|counterlure|failed/i);
});

test('unknown method and tool give JSON-RPC errors', async () => {
  assert.equal((await rpc('nope/never')).error.code, -32601);
  assert.equal((await rpc('tools/call', { name: 'nope' })).error.code, -32602);
});
