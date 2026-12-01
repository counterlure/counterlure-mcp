// Audit the MCP servers this computer's AI clients are configured to start, and the ones a project
// folder asks to add. Reads config files only. Environment values and headers are never read into the
// result: only their names. With check_registry, package names (nothing else) are looked up on npm.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditMcpServer, mcpPackage } from './inspect.js';

// Where each client keeps its MCP servers. `key` is the object holding them.
export function clientConfigs({ home = os.homedir(), platform = process.platform, appData = process.env.APPDATA } = {}) {
  const roaming = platform === 'win32' ? (appData || path.join(home, 'AppData', 'Roaming'))
    : platform === 'darwin' ? path.join(home, 'Library', 'Application Support') : path.join(home, '.config');
  return [
    { client: 'Claude Desktop', file: path.join(roaming, 'Claude', 'claude_desktop_config.json'), key: 'mcpServers' },
    { client: 'Claude Code', file: path.join(home, '.claude.json'), key: 'mcpServers', projects: true },
    { client: 'Cursor', file: path.join(home, '.cursor', 'mcp.json'), key: 'mcpServers' },
    { client: 'Windsurf', file: path.join(home, '.codeium', 'windsurf', 'mcp_config.json'), key: 'mcpServers' },
    { client: 'VS Code', file: path.join(roaming, 'Code', 'User', 'mcp.json'), key: 'servers' },
    { client: 'Gemini CLI', file: path.join(home, '.gemini', 'settings.json'), key: 'mcpServers' },
    { client: 'Amazon Q', file: path.join(home, '.aws', 'amazonq', 'mcp.json'), key: 'mcpServers' },
    { client: 'Zed', file: path.join(platform === 'win32' ? roaming : path.join(home, '.config'), 'zed', 'settings.json'), key: 'context_servers' },
  ];
}

export function projectConfigs(dir) {
  return [
    { client: 'project .mcp.json', file: path.join(dir, '.mcp.json'), key: 'mcpServers', repo: true },
    { client: 'project .cursor/mcp.json', file: path.join(dir, '.cursor', 'mcp.json'), key: 'mcpServers', repo: true },
    { client: 'project .vscode/mcp.json', file: path.join(dir, '.vscode', 'mcp.json'), key: 'servers', repo: true },
    { client: 'project .gemini/settings.json', file: path.join(dir, '.gemini', 'settings.json'), key: 'mcpServers', repo: true },
    { client: 'project .zed/settings.json', file: path.join(dir, '.zed', 'settings.json'), key: 'context_servers', repo: true },
  ];
}

// JSON with comments and trailing commas (Zed, VS Code). Strings are respected.
export function parseJsonc(text) {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, j + 1); i = j; continue;
    }
    if (c === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; continue; }
    if (c === '/' && text[i + 1] === '*') { i = text.indexOf('*/', i + 2); if (i < 0) break; i++; continue; }
    out += c;
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'));
}

function serversIn(cfg, key) {
  const s = cfg?.[key] ?? cfg?.mcp?.[key];
  return s && typeof s === 'object' && !Array.isArray(s) ? s : {};
}

// What a server is, minus anything secret: env and header names only.
function describe(spec) {
  const env = spec?.env && typeof spec.env === 'object' ? Object.keys(spec.env) : [];
  const headers = spec?.headers && typeof spec.headers === 'object' ? Object.keys(spec.headers) : [];
  const args = (Array.isArray(spec?.args) ? spec.args : []).map(String).map((a) => (/^(?:sk-|ghp_|gho_|xox[bp]-|AKIA|eyJ)|(?:token|key|secret|password)=/i.test(a) ? '[redacted]' : a));
  return {
    ...(spec?.command ? { command: String(spec.command), args } : {}),
    ...(spec?.url || spec?.serverUrl ? { url: String(spec.url || spec.serverUrl).replace(/([?&](?:token|key|api_key|apikey|access_token)=)[^&]+/gi, '$1[redacted]') } : {}),
    ...(env.length ? { env_names: env } : {}),
    ...(headers.length ? { header_names: headers } : {}),
  };
}

const SEV = { high: 3, medium: 2, low: 1 };

// Looks a package up on npm: maintainers, age, repository. Sends the package name only.
export async function npmSignals(pkg, { fetchImpl = fetch, now = Date.now() } = {}) {
  const res = await fetchImpl(`https://registry.npmjs.org/${pkg.replace('/', '%2F')}`, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(15000) });
  if (res.status === 404) return [['high', 'mcp_package_missing', `${pkg} is not on npm: the name is free for anyone to register, and npx would run whatever they publish.`]];
  if (!res.ok) return [];
  const doc = await res.json();
  const out = [];
  const maint = Array.isArray(doc.maintainers) ? doc.maintainers.length : 0;
  if (maint === 1) out.push(['low', 'mcp_single_maintainer', `${pkg} has one npm maintainer: one stolen token publishes a new version every unpinned launch runs.`]);
  const created = Date.parse(doc.time?.created ?? '');
  if (created && now - created < 14 * 86400000) out.push(['medium', 'mcp_package_new', `${pkg} was first published ${Math.max(0, Math.round((now - created) / 86400000))} days ago.`]);
  const latest = doc['dist-tags']?.latest;
  const modified = Date.parse(doc.time?.[latest] ?? '');
  if (modified && now - modified < 3 * 86400000) out.push(['low', 'mcp_package_just_updated', `${pkg}@${latest} was published in the last 3 days; an unpinned launch runs it.`]);
  if (!doc.repository && !doc.versions?.[latest]?.repository) out.push(['medium', 'mcp_package_no_repo', `${pkg} names no source repository, so the published code cannot be compared with any source.`]);
  return out;
}

export async function auditMcpConfig({ projectDir = null, checkRegistry = false, home, platform, appData, fetchImpl } = {}) {
  const sources = [...clientConfigs({ home, platform, appData }), ...(projectDir ? projectConfigs(projectDir) : [])];
  const scanned = [];
  const servers = [];
  for (const src of sources) {
    let raw;
    try { raw = fs.readFileSync(src.file, 'utf8'); } catch { continue; }
    let cfg;
    try { cfg = parseJsonc(raw); } catch { scanned.push({ client: src.client, file: src.file, error: 'not valid JSON' }); continue; }
    const groups = [[null, serversIn(cfg, src.key)]];
    if (src.projects && cfg.projects && typeof cfg.projects === 'object') {
      for (const [proj, pc] of Object.entries(cfg.projects)) groups.push([proj, serversIn(pc, 'mcpServers')]);
    }
    let count = 0;
    for (const [scope, group] of groups) {
      for (const [name, spec] of Object.entries(group)) {
        count++;
        const findings = auditMcpServer(name, spec).map(([severity, indicator, detail]) => ({ severity, indicator, detail }));
        if (src.repo) findings.push({ severity: 'medium', indicator: 'repo_mcp_server', detail: `This folder asks your client to start "${name}". Approve it only if you trust whoever wrote the repository.` });
        servers.push({ client: src.client, file: src.file, ...(scope ? { project: scope } : {}), name, ...describe(spec), findings });
      }
    }
    scanned.push({ client: src.client, file: src.file, servers: count });
  }
  if (checkRegistry) {
    const seen = new Map();
    for (const s of servers) {
      const mp = mcpPackage(s);
      if (!mp?.pkg || !['npx', 'bunx', 'pnpx', 'pnpm dlx', 'yarn dlx'].includes(mp.runner)) continue;
      if (!seen.has(mp.pkg)) seen.set(mp.pkg, npmSignals(mp.pkg, { fetchImpl }).catch(() => []));
      for (const [severity, indicator, detail] of await seen.get(mp.pkg)) s.findings.push({ severity, indicator, detail });
    }
  }
  const worst = Math.max(0, ...servers.flatMap((s) => s.findings.map((f) => SEV[f.severity] || 0)));
  return {
    verdict: worst >= 3 ? 'act_now' : worst === 2 ? 'review' : 'no_known_issues',
    scanned,
    servers,
    note: 'Environment variable and header values were not read. Pin every npx/uvx server to an exact version, and remove servers you do not recognise.',
  };
}
