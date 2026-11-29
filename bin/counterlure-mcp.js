#!/usr/bin/env node
// counterlure-mcp: the Counterlure Agent Exchange as a local MCP server (stdio).
//
// Same tools as the hosted server at https://mcp.counterlure.com/mcp, plus two that only make
// sense on the user's own machine:
//   fingerprint_image   turns a photo on disk into a face fingerprint, locally, via the
//                       counterlure CLI. The photo never leaves the machine.
//   (automatic)         an anonymous install key, minted once with a proof of work, sent with
//                       every call so this device's reports carry weight sooner.
//
// No dependencies. Messages are newline-delimited JSON-RPC 2.0 on stdin/stdout; logs go to stderr.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { EXCHANGE_TOOLS, EXCHANGE_RESOURCES, callExchangeTool, readExchangeResource } from '../lib/exchange-tools.js';
import { configDir, ensureKey } from '../lib/install.js';

const VERSION = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'package.json'), 'utf8')).version;
const PROTOCOLS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const env = { COUNTERLURE_API: process.env.COUNTERLURE_API || 'https://www.counterlure.com' };
const API = env.COUNTERLURE_API.replace(/[/]$/, '');
const log = (s) => process.stderr.write(`${s}\n`);

const FINGERPRINT_TOOL = {
  name: 'fingerprint_image',
  description: 'Turn a photo file on this computer into face fingerprints (128 numbers per face), computed locally by the counterlure CLI. The photo is never uploaded. Pass the result to check_contact or report_indicators as faceprints. Needs `npm i -g counterlure-cli` and its face models (`counterlure models --download`).',
  inputSchema: {
    type: 'object',
    properties: {
      path: { type: 'string', description: 'Absolute path to a JPEG, PNG or WebP photo on this computer.' },
      face: { type: 'integer', minimum: 1, maximum: 5, description: 'Only this face (1 is the largest). Omit to get every face found.' },
    },
    required: ['path'],
  },
  annotations: { readOnlyHint: true, openWorldHint: false },
};
const TOOLS = [...EXCHANGE_TOOLS, FINGERPRINT_TOOL];
const NEEDS_KEY = new Set(['check_job_offer', 'check_contact', 'check_repo', 'check_message', 'report_indicators']);

const fetchImpl = (url, init) => fetch(url, { ...init, headers: { ...init?.headers, 'user-agent': `counterlure-mcp/${VERSION}` } });
const api = async (method, p, body) => {
  const res = await fetchImpl(`${API}${p}`, { method, headers: { 'content-type': 'application/json', accept: 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });
  let data = null;
  try { data = await res.json(); } catch {}
  return { ok: res.ok, status: res.status, data };
};

let keyPromise = null;
const installKey = () => {
  if (process.env.COUNTERLURE_MCP_NO_KEY === '1') return Promise.resolve(null);
  keyPromise ||= ensureKey({ dir: configDir(), api, log }).catch((e) => { log(`counterlure-mcp: no install key (${e.message}); calls go without one.`); keyPromise = null; return null; });
  return keyPromise;
};

const text = (obj, isError = false) => ({ isError, content: [{ type: 'text', text: typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2) }], ...(!isError && obj && typeof obj === 'object' ? { structuredContent: obj } : {}) });

function fingerprint(args) {
  const file = typeof args?.path === 'string' ? args.path : '';
  if (!file || !path.isAbsolute(file)) return Promise.resolve(text('path must be an absolute path to a photo on this computer.', true));
  if (!/\.(jpe?g|png|webp)$/i.test(file)) return Promise.resolve(text('Only JPEG, PNG and WebP photos are read.', true));
  const argv = ['fingerprint', file, '--json'];
  if (Number.isInteger(args.face)) argv.push('--face', String(args.face));
  const cli = process.env.COUNTERLURE_CLI || 'counterlure';
  return new Promise((resolve) => {
    execFile(cli, argv, { timeout: 120000, maxBuffer: 1 << 20, shell: process.platform === 'win32' && !process.env.COUNTERLURE_CLI?.endsWith('.js'), windowsHide: true }, (err, stdout, stderr) => {
      if (err && err.code === 'ENOENT') return resolve(text('The counterlure CLI is not installed. Install it with: npm i -g counterlure-cli, then: counterlure models --download. Or have the user open https://www.counterlure.com/fp in a browser and paste back the code.', true));
      if (err) return resolve(text(String(stderr || err.message).replace(/^error: /m, '').trim() || 'The CLI failed.', true));
      try { resolve(text(JSON.parse(stdout))); } catch { resolve(text('The CLI returned something unexpected.', true)); }
    });
  });
}

async function callTool(name, args) {
  if (name === 'fingerprint_image') return fingerprint(args);
  if (!EXCHANGE_TOOLS.some((t) => t.name === name)) return null;
  const a = { ...(args && typeof args === 'object' ? args : {}) };
  if (NEEDS_KEY.has(name) && !a.install_key) {
    const k = await installKey();
    if (k) a.install_key = k;
  }
  return callExchangeTool(name, a, { env, fetchImpl });
}

const INSTRUCTIONS = [
  'Counterlure Agent Exchange: check whether a job offer, recruiter, repository, message or person is a targeted approach (fake recruiters, malicious "take-home" repos, honeypots), and share anonymous indicators so the next agent is warned.',
  'Send only indicators: domains, profile URLs or handles, wallets, packages, repo URLs, rubric feature ids, and face fingerprints. Never send names, emails, phone numbers, message text or photos.',
  'For a face, call fingerprint_image on the photo file (computed locally) and pass its faceprints to check_contact. Share with report_indicators only when the user agrees; faces also need their biometric consent.',
  'A "no_known_signal" answer is not a clearance.',
].join(' ');

async function handle(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    const want = params?.protocolVersion;
    return {
      protocolVersion: PROTOCOLS.includes(want) ? want : PROTOCOLS[1],
      capabilities: { tools: { listChanged: false }, resources: { listChanged: false } },
      serverInfo: { name: 'counterlure-mcp', title: 'Counterlure Agent Exchange', version: VERSION },
      instructions: INSTRUCTIONS,
    };
  }
  if (method === 'ping') return {};
  if (method === 'tools/list') return { tools: TOOLS };
  if (method === 'resources/list') return { resources: EXCHANGE_RESOURCES };
  if (method === 'resources/templates/list') return { resourceTemplates: [] };
  if (method === 'prompts/list') return { prompts: [] };
  if (method === 'resources/read') {
    const r = await readExchangeResource(params?.uri, { env, fetchImpl });
    if (!r) throw Object.assign(new Error(`Unknown resource ${params?.uri}`), { code: -32602 });
    return r;
  }
  if (method === 'tools/call') {
    try {
      const r = await callTool(params?.name, params?.arguments);
      if (!r) throw Object.assign(new Error(`Unknown tool ${params?.name}`), { code: -32602 });
      return r;
    } catch (e) {
      if (e.code === -32602) throw e;
      return text(`Counterlure could not be reached (${e.message}). Try again shortly.`, true);
    }
  }
  if (id === undefined) return undefined; // notifications (initialized, cancelled) need no answer
  throw Object.assign(new Error(`Method not found: ${method}`), { code: -32601 });
}

const send = (obj) => process.stdout.write(`${JSON.stringify(obj)}\n`);

export function serve(input = process.stdin) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { return send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
    const batch = Array.isArray(msg) ? msg : [msg];
    for (const m of batch) {
      try {
        const result = await handle(m);
        if (m.id !== undefined && result !== undefined) send({ jsonrpc: '2.0', id: m.id, result });
      } catch (e) {
        if (m.id !== undefined) send({ jsonrpc: '2.0', id: m.id, error: { code: e.code || -32603, message: e.message } });
      }
    }
  });
  return rl;
}

if (process.argv.includes('--version')) process.stdout.write(`${VERSION}\n`);
else if (process.argv.includes('--help')) {
  process.stdout.write(`counterlure-mcp ${VERSION}\n\nThe Counterlure Agent Exchange as a local MCP server over stdio.\nAdd to an MCP client as: { "command": "npx", "args": ["-y", "counterlure-mcp"] }\n\nEnvironment:\n  COUNTERLURE_API         server (default https://www.counterlure.com)\n  COUNTERLURE_CLI         path to the counterlure CLI for fingerprint_image\n  COUNTERLURE_MCP_HOME    where the anonymous install key is kept\n  COUNTERLURE_MCP_NO_KEY  1 to never mint or send an install key\n`);
} else serve();
