// The anonymous install key. One per device, minted with a proof of work (a few seconds of CPU) so
// it counts fully sooner, and kept in the user's config folder. It is not tied to anyone: the
// server stores only its hash, and it says nothing about who runs this.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const PROTOCOL = 'counterlure-agent/1';

export const configDir = (env = process.env) => env.COUNTERLURE_MCP_HOME || (process.platform === 'win32'
  ? path.join(env.APPDATA || os.homedir(), 'counterlure-mcp')
  : path.join(env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'counterlure-mcp'));

function zeroBits(h) {
  let zeros = 0;
  for (const byte of h) {
    if (byte === 0) { zeros += 8; continue; }
    return zeros + Math.clz32(byte) - 24;
  }
  return zeros;
}

// Same check as the server: sha256("counterlure-agent/1|pow|nonce|ts|counter") with `bits` leading zeros.
export function solvePow(bits, { now = Date.now() } = {}) {
  const nonce = crypto.randomBytes(18).toString('base64url');
  const ts = now;
  for (let i = 0; ; i++) {
    const counter = i.toString(36);
    const h = crypto.createHash('sha256').update(`${PROTOCOL}|pow|${nonce}|${ts}|${counter}`).digest();
    if (zeroBits(h) >= bits) return { nonce, ts, counter };
  }
}

// Highest difficulty this client will work for (~4M hashes, a few seconds). Above it, register without.
export const MAX_POW_BITS = 22;

// Runs solvePow on a worker thread so the stdio loop keeps answering pings and other calls meanwhile.
const WORKER_SRC = `
const { parentPort, workerData } = require('node:worker_threads');
const crypto = require('node:crypto');
${zeroBits.toString()}
const { protocol, bits, nonce, ts } = workerData;
for (let i = 0; ; i++) {
  const counter = i.toString(36);
  const h = crypto.createHash('sha256').update(protocol + '|pow|' + nonce + '|' + ts + '|' + counter).digest();
  if (zeroBits(h) >= bits) { parentPort.postMessage({ nonce, ts, counter }); break; }
}`;

export async function solvePowAsync(bits, { now = Date.now() } = {}) {
  const { Worker } = await import('node:worker_threads');
  const workerData = { protocol: PROTOCOL, bits, nonce: crypto.randomBytes(18).toString('base64url'), ts: now };
  return new Promise((resolve, reject) => {
    const w = new Worker(WORKER_SRC, { eval: true, workerData });
    w.once('message', (m) => { resolve(m); w.terminate(); });
    w.once('error', reject);
    w.once('exit', (code) => { if (code !== 0) reject(new Error(`proof-of-work worker exited with ${code}`)); });
  });
}

export function loadKey(dir) {
  try {
    const k = JSON.parse(fs.readFileSync(path.join(dir, 'install.json'), 'utf8')).install_key;
    return typeof k === 'string' && /^clk_[A-Za-z0-9_-]{20,}$/.test(k) ? k : null;
  } catch { return null; }
}

export function saveKey(dir, key) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, 'install.json');
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ install_key: key }), { mode: 0o600 });
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    // Windows refuses to rename over a file another process (an antivirus scan, a second server) has open.
    if (e.code !== 'EPERM' && e.code !== 'EACCES' && e.code !== 'EBUSY') throw e;
    fs.copyFileSync(tmp, file);
    fs.unlinkSync(tmp);
  }
}

// Returns the saved key, or mints one: asks the server how hard the work is, does it, registers.
export async function ensureKey({ dir, api, log = () => {} }) {
  const have = loadKey(dir);
  if (have) return have;
  const info = await api('GET', '/api/agents');
  const bits = Number(info.data?.pow_bits);
  let body = {};
  if (Number.isInteger(bits) && bits >= 8 && bits <= MAX_POW_BITS) {
    log(`counterlure-mcp: computing a one-time proof of work (${bits} bits) for this device's anonymous key...`);
    body = { pow: await solvePowAsync(bits) };
  }
  const r = await api('POST', '/api/agents/install', body);
  if (!r.ok || typeof r.data?.install_key !== 'string') throw new Error(r.data?.error || 'Counterlure did not issue an install key.');
  saveKey(dir, r.data.install_key);
  return r.data.install_key;
}
