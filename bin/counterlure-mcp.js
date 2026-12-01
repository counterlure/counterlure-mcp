#!/usr/bin/env node
// counterlure-mcp: the Counterlure Agent Exchange as a local MCP server (stdio).
//
// Same 14 tools as the hosted server at https://mcp.counterlure.com/mcp (the six live tools are
// forwarded to it), plus what only makes sense on the user's own machine:
//   fingerprint_image   turns a photo on disk into a face fingerprint, locally, via the
//                       counterlure CLI. The photo never leaves the machine.
//   inspect_local_repo  reads a repository folder on disk for code that runs on open, install or
//                       build, poisoned agent files and hidden Unicode, offline. Nothing is executed or sent.
//   audit_local_mcp_config  reads this computer's AI-client MCP configs (and a project's) for unpinned,
//                       shell-launched, look-alike or repo-planted servers. Env values are never read.
//   scan_smuggled_pretext   reads a message for invisible text, look-alike domains and rubric signs,
//                       locally, and returns feature ids for check_message.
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
import { LIVE_TOOLS, LIVE_TOOL_NAMES, LIVE_URL, callLiveTool } from '../lib/live-tools.js';
import { configDir, ensureKey } from '../lib/install.js';
import { inspectDir, renderInspect } from '../lib/inspect.js';
import { auditMcpConfig } from '../lib/mcp-audit.js';
import { scanPretext } from '../lib/pretext.js';

const VERSION = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'package.json'), 'utf8')).version;
const PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const env = { COUNTERLURE_API: process.env.COUNTERLURE_API || 'https://www.counterlure.com' };
const API = env.COUNTERLURE_API.replace(/[/]$/, '');
const MCP_URL = process.env.COUNTERLURE_MCP_URL || LIVE_URL;
const TIMEOUT_MS = 15_000;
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
const INSPECT_TOOL = {
  name: 'inspect_local_repo',
  description: 'Use before you open, install, build or run a repository already on this computer: a take-home assignment, a "fix this bug" invite, a cloned interview repo. Reads its files offline (nothing is executed, nothing is sent anywhere, symlinks are not followed) and looks for code that runs on its own: VS Code folder-open tasks, npm install hooks, dev-container commands, Makefile curl-pipe-shell, obfuscated or remote eval, base64-hidden URLs, git hooks, typosquatted or git-sourced dependencies, and instructions to turn off antivirus. It also reads the files that steer you, the agent: CLAUDE.md, AGENTS.md, .cursorrules, .windsurfrules, .mcp.json, .claude/settings.json, .zed/tasks.json, for hidden-step, exec, secret-reading and fetch-more-instructions text, hooks and unpinned or look-alike MCP servers; plus invisible Unicode Tag text, bidi (Trojan Source) characters and case-colliding paths (CVE-2024-32002). Returns a verdict (do_not_run, review_first or no_known_traps) and findings. no_known_traps is not proof it is safe. For a public GitHub repo not yet cloned, use inspect_interview_repo instead.',
  inputSchema: {
    type: 'object',
    properties: {
      dir: { type: 'string', description: 'Absolute path to the repository folder on this computer.' },
    },
    required: ['dir'],
  },
  annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
};
const MCP_AUDIT_TOOL = {
  name: 'audit_local_mcp_config',
  description: 'Use when the user asks whether their AI tools are safe, after adding an MCP server, or before trusting a repository that ships one. Reads the MCP server lists of Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Gemini CLI, Amazon Q and Zed on this computer, plus a project folder\'s .mcp.json, .cursor/mcp.json, .vscode/mcp.json if given. Flags servers launched with npx/uvx/pnpm dlx and no exact version (every start runs whatever was last published), shell or inline-code launches, plaintext remote servers, scopes one letter from @modelcontextprotocol, and servers a repository asks to add. Environment variable and header values are never read, only their names. With check_registry, each npm package name (nothing else) is looked up for a single maintainer, a first publish under 14 days ago, a version from the last 3 days, a missing source repository, or a name nobody has registered.',
  inputSchema: {
    type: 'object',
    properties: {
      project_dir: { type: 'string', description: 'Optional absolute path to a project folder whose own MCP config files should be read too.' },
      check_registry: { type: 'boolean', description: 'Look each npm package name up on registry.npmjs.org. Off by default; sends package names only.' },
    },
  },
  annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
};
const PRETEXT_TOOL = {
  name: 'scan_smuggled_pretext',
  description: 'Use on a recruiter message, job post, profile bio, calendar invite or issue text before you act on it or summarise it. Runs locally; the text is not sent anywhere. Finds what a human cannot see (invisible Unicode Tag characters, decoded; bidirectional controls; zero-width runs; emoji variation-selector payloads), look-alike domains (punycode, mixed Latin and Cyrillic or Greek letters, one letter from LinkedIn, Zoom, Calendly, GitHub and similar), and phrases matching Counterlure warning signs (off-platform moves, run-this-repo tasks, wallet or code requests, secrecy, paid travel, sensitive-work questions, text addressed to an AI). Returns suggested_features: rubric ids to confirm, then pass to check_message instead of the text.',
  inputSchema: {
    type: 'object',
    properties: { text: { type: 'string', description: 'The message, post or profile text, as received (keep invisible characters).' } },
    required: ['text'],
  },
  annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
};
const TOOLS = [...EXCHANGE_TOOLS, ...LIVE_TOOLS, FINGERPRINT_TOOL, INSPECT_TOOL, MCP_AUDIT_TOOL, PRETEXT_TOOL];
const NEEDS_KEY = new Set(['check_job_offer', 'check_contact', 'check_repo', 'check_message', 'report_indicators']);

const fetchImpl = (url, init) => fetch(url, {
  ...init,
  signal: init?.signal ?? AbortSignal.timeout(TIMEOUT_MS),
  headers: { ...init?.headers, 'user-agent': `counterlure-mcp/${VERSION}` },
});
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

// cmd.exe metacharacters. On Windows a global `counterlure` is a .cmd shim, which only runs through a
// shell, so any of these in the path could start a second command. Refuse rather than escape.
const WIN_SHELL_UNSAFE = /[&|<>^%!\r\n"]/;

export function fingerprintCommand(file, face, { platform = process.platform, cliEnv = process.env.COUNTERLURE_CLI } = {}) {
  const argv = ['fingerprint', file, '--json'];
  if (Number.isInteger(face)) argv.push('--face', String(face));
  // A .js entry point runs under this same node, with no shell anywhere.
  if (cliEnv?.endsWith('.js')) return { cmd: process.execPath, argv: [cliEnv, ...argv], shell: false };
  const cmd = cliEnv || 'counterlure';
  if (platform !== 'win32') return { cmd, argv, shell: false };
  if (WIN_SHELL_UNSAFE.test(file) || WIN_SHELL_UNSAFE.test(cmd)) return null;
  // With shell: true, node joins argv with spaces, so quote anything that may hold one.
  return { cmd: `"${cmd}"`, argv: argv.map((a) => (a === file ? `"${a}"` : a)), shell: true };
}

function fingerprint(args) {
  const file = typeof args?.path === 'string' ? args.path : '';
  if (!file || !path.isAbsolute(file)) return Promise.resolve(text('path must be an absolute path to a photo on this computer.', true));
  if (!/\.(jpe?g|png|webp)$/i.test(file)) return Promise.resolve(text('Only JPEG, PNG and WebP photos are read.', true));
  let isFile = false;
  try { isFile = fs.statSync(file).isFile(); } catch {}
  if (!isFile) return Promise.resolve(text('No photo file at that path.', true));
  const run = fingerprintCommand(file, args.face);
  if (!run) return Promise.resolve(text('That path has characters the Windows shell treats as commands (& | < > ^ % ! "). Copy the photo to a plain path, or set COUNTERLURE_CLI to the CLI\'s bin/counterlure.js.', true));
  return new Promise((resolve) => {
    execFile(run.cmd, run.argv, { timeout: 120000, maxBuffer: 1 << 20, shell: run.shell, windowsHide: true }, (err, stdout, stderr) => {
      const missing = err && (err.code === 'ENOENT' || (run.shell && /not recognized|not found/i.test(String(stderr))));
      if (missing) return resolve(text('The counterlure CLI is not installed. Install it with: npm i -g counterlure-cli, then: counterlure models --download. Or have the user open https://www.counterlure.com/fp in a browser and paste back the code.', true));
      if (err) return resolve(text(String(stderr || err.message).replace(/^error: /m, '').trim() || 'The CLI failed.', true));
      try { resolve(text(JSON.parse(stdout))); } catch { resolve(text('The CLI returned something unexpected.', true)); }
    });
  });
}

function inspectLocal(args) {
  const dir = typeof args?.dir === 'string' ? args.dir : '';
  if (!dir || !path.isAbsolute(dir)) return text('dir must be an absolute path to a repository folder on this computer.', true);
  let isDir = false;
  try { isDir = fs.statSync(dir).isDirectory(); } catch {}
  if (!isDir) return text('No folder at that path.', true);
  if (path.dirname(path.resolve(dir)) === path.resolve(dir)) return text('That is the root of a drive. Point dir at the repository folder itself.', true);
  const r = inspectDir(dir);
  return text({ summary: renderInspect(r), ...r });
}

async function callTool(name, args) {
  if (name === 'fingerprint_image') return fingerprint(args);
  if (name === 'inspect_local_repo') return inspectLocal(args);
  if (name === 'audit_local_mcp_config') {
    const dir = typeof args?.project_dir === 'string' && args.project_dir ? args.project_dir : null;
    if (dir && !path.isAbsolute(dir)) return text('project_dir must be an absolute path.', true);
    return text(await auditMcpConfig({ projectDir: dir, checkRegistry: args?.check_registry === true }));
  }
  if (name === 'scan_smuggled_pretext') {
    if (typeof args?.text !== 'string' || !args.text) return text('text is required.', true);
    if (args.text.length > 200000) return text('text is over 200,000 characters; scan it in parts.', true);
    return text(scanPretext(args.text));
  }
  const a = { ...(args && typeof args === 'object' ? args : {}) };
  if (LIVE_TOOL_NAMES.has(name)) return callLiveTool(name, a, { fetchImpl, url: MCP_URL });
  if (!EXCHANGE_TOOLS.some((t) => t.name === name)) return null;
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
  'Before cloning a take-home repo, call inspect_interview_repo; before opening, installing or running one already on disk, inspect_local_repo; for a recruiter domain, inspect_contact_domain.',
  'Before acting on a message, post or invite, call scan_smuggled_pretext on its text and pass the confirmed suggested_features to check_message. To check the MCP servers this computer runs, audit_local_mcp_config.',
  'A "no_known_signal" answer is not a clearance.',
].join(' ');

const rpcError = (code, message) => Object.assign(new Error(message), { code });

export async function handle(msg) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg) || typeof msg.method !== 'string') throw rpcError(-32600, 'Invalid Request');
  const { id, method, params } = msg;
  if (method === 'initialize') {
    const want = params?.protocolVersion;
    return {
      protocolVersion: PROTOCOLS.includes(want) ? want : PROTOCOLS[0],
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
    if (!r) throw rpcError(-32602, `Unknown resource ${params?.uri}`);
    return r;
  }
  if (method === 'tools/call') {
    try {
      const r = await callTool(params?.name, params?.arguments);
      if (!r) throw rpcError(-32602, `Unknown tool ${params?.name}`);
      return r;
    } catch (e) {
      if (e.code === -32602) throw e;
      const why = e.name === 'TimeoutError' ? 'timed out' : e.message;
      return text(`Counterlure could not be reached (${why}). Try again shortly.`, true);
    }
  }
  if (id === undefined) return undefined; // notifications (initialized, cancelled) need no answer
  throw rpcError(-32601, `Method not found: ${method}`);
}

// One message in, one response out (or undefined for a notification).
async function respond(m) {
  const valid = m && typeof m === 'object' && !Array.isArray(m);
  const id = valid && (typeof m.id === 'string' || typeof m.id === 'number') ? m.id : null;
  const isNotification = valid && typeof m.method === 'string' && m.id === undefined;
  try {
    const result = await handle(m);
    return isNotification || result === undefined ? undefined : { jsonrpc: '2.0', id, result };
  } catch (e) {
    return isNotification ? undefined : { jsonrpc: '2.0', id, error: { code: Number.isInteger(e.code) ? e.code : -32603, message: e.message } };
  }
}

// Handles one line; returns what to write back (an object, an array for a batch, or undefined).
export async function processLine(line) {
  if (!line.trim()) return undefined;
  let msg;
  try { msg = JSON.parse(line); } catch { return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }; }
  if (!Array.isArray(msg)) return respond(msg);
  if (!msg.length) return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  const out = (await Promise.all(msg.map(respond))).filter(Boolean);
  return out.length ? out : undefined; // a batch of only notifications gets no reply at all
}

export function serve(input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', (line) => {
    processLine(line)
      .then((reply) => { if (reply !== undefined) output.write(`${JSON.stringify(reply)}\n`); })
      .catch((e) => log(`counterlure-mcp: ${e?.message || e}`));
  });
  return rl;
}

let isMain = false;
try { isMain = fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url); } catch {}
if (isMain) {
  if (process.argv.includes('--version')) process.stdout.write(`${VERSION}\n`);
  else if (process.argv.includes('--help')) {
    process.stdout.write(`counterlure-mcp ${VERSION}\n\nThe Counterlure Agent Exchange as a local MCP server over stdio.\nAdd to an MCP client as: { "command": "npx", "args": ["-y", "counterlure-mcp"] }\n\nEnvironment:\n  COUNTERLURE_API         server (default https://www.counterlure.com)\n  COUNTERLURE_MCP_URL     hosted MCP server the live tools are forwarded to (default ${LIVE_URL})\n  COUNTERLURE_CLI         path to the counterlure CLI for fingerprint_image\n  COUNTERLURE_MCP_HOME    where the anonymous install key is kept\n  COUNTERLURE_MCP_NO_KEY  1 to never mint or send an install key\n`);
  } else serve();
}
