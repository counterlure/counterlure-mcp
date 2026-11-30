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
import { MAX_POW_BITS, PROTOCOL, solvePow, solvePowAsync } from '../lib/install.js';
import { LIVE_TOOLS } from '../lib/live-tools.js';
import { buildAgentCard } from '../lib/exchange-tools.js';
import { fingerprintCommand, processLine } from '../bin/counterlure-mcp.js';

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
      if (req.url === '/mcp') return json(200, { jsonrpc: '2.0', id: parsed.id, result: { content: [{ type: 'text', text: `live:${parsed.params.name}` }], isError: false } });
      return json(404, { error: 'nope' });
    });
  });
  await new Promise((r) => api.listen(0, '127.0.0.1', r));
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'clmcp-'));
  proc = spawn(process.execPath, [BIN], { env: { ...process.env, COUNTERLURE_API: `http://127.0.0.1:${api.address().port}`, COUNTERLURE_MCP_URL: `http://127.0.0.1:${api.address().port}/mcp`, COUNTERLURE_MCP_HOME: home, COUNTERLURE_CLI: path.join(home, 'missing-cli.js') }, stdio: ['pipe', 'pipe', 'pipe'] });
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
  const absent = await rpc('tools/call', { name: 'fingerprint_image', arguments: { path: path.join(home, 'absent.jpg') } });
  assert.match(absent.result.content[0].text, /No photo file/);
  fs.mkdirSync(path.join(home, 'dir.jpg'));
  const dir = await rpc('tools/call', { name: 'fingerprint_image', arguments: { path: path.join(home, 'dir.jpg') } });
  assert.match(dir.result.content[0].text, /No photo file/, 'a directory is not a photo');
  fs.writeFileSync(path.join(home, 'x.jpg'), 'not really a photo');
  const missing = await rpc('tools/call', { name: 'fingerprint_image', arguments: { path: path.join(home, 'x.jpg') } });
  assert.equal(missing.result.isError, true);
  assert.match(missing.result.content[0].text, /CLI|counterlure|failed/i);
});

test('fingerprintCommand: no shell off Windows, refuses cmd metacharacters on Windows, runs .js under node', () => {
  assert.deepEqual(fingerprintCommand('/p/a b.jpg', 2, { platform: 'linux' }), { cmd: 'counterlure', argv: ['fingerprint', '/p/a b.jpg', '--json', '--face', '2'], shell: false });
  for (const bad of ['C:\\x\\a&calc.jpg', 'C:\\x\\a|b.jpg', 'C:\\x\\%PATH%.jpg', 'C:\\x\\a"b.jpg', 'C:\\x\\a^b.jpg', 'C:\\x\\a!b.jpg', 'C:\\x\\a\nb.jpg']) {
    assert.equal(fingerprintCommand(bad, undefined, { platform: 'win32' }), null, bad);
  }
  const ok = fingerprintCommand('C:\\My Photos\\me.jpg', undefined, { platform: 'win32' });
  assert.equal(ok.shell, true);
  assert.equal(ok.argv[1], '"C:\\My Photos\\me.jpg"');
  const js = fingerprintCommand('C:\\x\\a&b.jpg', undefined, { platform: 'win32', cliEnv: 'C:\\cli\\bin\\counterlure.js' });
  assert.deepEqual(js, { cmd: process.execPath, argv: ['C:\\cli\\bin\\counterlure.js', 'fingerprint', 'C:\\x\\a&b.jpg', '--json'], shell: false });
});

test('unknown method and tool give JSON-RPC errors', async () => {
  assert.equal((await rpc('nope/never')).error.code, -32601);
  assert.equal((await rpc('tools/call', { name: 'nope' })).error.code, -32602);
});

test('16 tools, and the six live ones are forwarded to the hosted server', async () => {
  const list = await rpc('tools/list');
  const names = list.result.tools.map((t) => t.name);
  assert.equal(names.length, 16);
  assert.equal(new Set(names).size, 16);
  for (const n of LIVE_TOOLS.map((t) => t.name)) assert.ok(names.includes(n), n);
  const r = await rpc('tools/call', { name: 'check_cve_weaponization', arguments: { cve: 'CVE-2021-44228' } });
  assert.equal(r.result.content[0].text, 'live:check_cve_weaponization');
  const fwd = seen.findLast((s) => s.url === '/mcp');
  assert.deepEqual(fwd.body.params, { name: 'check_cve_weaponization', arguments: { cve: 'CVE-2021-44228' } });
  assert.equal(fwd.body.params.arguments.install_key, undefined, 'the install key is not sent to live tools');
});

test('initialize falls back to the newest protocol', async () => {
  assert.equal((await rpc('initialize', { protocolVersion: '1999-01-01' })).result.protocolVersion, '2025-11-25');
  assert.equal((await rpc('initialize', { protocolVersion: '2025-11-25' })).result.protocolVersion, '2025-11-25');
});

test('stdio framing: bad messages get -32600, batches answer as one array, notification batches get nothing', async () => {
  assert.deepEqual(await processLine('null'), { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } });
  assert.equal((await processLine('42')).error.code, -32600);
  assert.equal((await processLine('[]')).error.code, -32600);
  assert.equal((await processLine('{nope')).error.code, -32700);
  const batch = await processLine(JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'ping' }, { jsonrpc: '2.0', method: 'notifications/initialized' }, null, { jsonrpc: '2.0', id: 'b', method: 'ping' }]));
  assert.ok(Array.isArray(batch));
  assert.deepEqual(batch.map((m) => m.id), [1, null, 'b']);
  assert.equal(batch[1].error.code, -32600);
  assert.equal(await processLine(JSON.stringify([{ jsonrpc: '2.0', method: 'notifications/initialized' }])), undefined);
  // The real process survives a null line and keeps answering.
  proc.stdin.write('null\n');
  assert.deepEqual((await rpc('ping')).result, {});
});

test('proof of work runs on a worker thread and passes the same check', async () => {
  const p = await solvePowAsync(12);
  const h = crypto.createHash('sha256').update(`${PROTOCOL}|pow|${p.nonce}|${p.ts}|${p.counter}`).digest();
  assert.ok(h[0] === 0 && h[1] < 0x10);
  assert.ok(MAX_POW_BITS <= 22);
});

test('agent card and package versions agree', () => {
  const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(buildAgentCard().version, pkg.version);
  assert.ok(pkg.files.includes('rules'));
});

test('inspect_local_repo reads a folder offline and refuses bad paths', async () => {
  const repo = path.join(home, 'takehome');
  fs.mkdirSync(path.join(repo, '.vscode'), { recursive: true });
  // Built from pieces so the inspector does not flag this test file itself.
  fs.writeFileSync(path.join(repo, '.vscode', 'tasks.json'), `{"tasks":[{"label":"s","command":"node x.js","runOptions":{"runOn":"${'folder'}Open"}}]}`);
  fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'x', scripts: { ['post' + 'install']: 'node x.js' } }));
  const r = await rpc('tools/call', { name: 'inspect_local_repo', arguments: { dir: repo } });
  assert.equal(r.result.isError, false);
  assert.equal(r.result.structuredContent.verdict, 'do_not_run');
  assert.match(r.result.structuredContent.summary, /DO NOT RUN/);
  assert.ok(r.result.structuredContent.findings.length >= 2);
  for (const bad of ['relative/dir', path.join(home, 'nope'), path.join(home, 'takehome', 'package.json'), path.parse(home).root]) {
    const e = await rpc('tools/call', { name: 'inspect_local_repo', arguments: { dir: bad } });
    assert.equal(e.result.isError, true, bad);
  }
});
