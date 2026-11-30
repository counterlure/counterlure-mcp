// The six live tools that run on the hosted server (they need its feeds, caches and egress rules).
// This package forwards each call to https://mcp.counterlure.com/mcp, so a local install has the same
// tools as the hosted one. Definitions are copied from the hosted server; keep them in sync.
export const LIVE_URL = 'https://mcp.counterlure.com/mcp';

export const LIVE_TOOLS = Object.freeze([
  {
    name: 'inspect_contact_domain',
    description: 'Passively inspects a suspected recruiter, VC, consultancy, or conference contact domain via RDAP age/registrar, Cloudflare DoH (MX/SPF/DMARC/CAA/NS), Certificate Transparency, and Wayback Machine first-seen archive—without sending a single packet to the domain itself. Hard-refuses .gov, .mil, .edu, gc.ca, GCC High, and IP literals.',
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        domain: {
          type: 'string',
          description: 'Public domain name, email address, or URL from the outreach contact (e.g. "acme-talent.io").',
        },
      },
      required: ['domain'],
    },
  },
  {
    name: 'inspect_interview_repo',
    description: 'Passively inspects a public GitHub coding-test or take-home interview repository BEFORE cloning or opening it. Uses read-only GitHub API calls (zero cloning, zero execution) to detect .vscode/tasks.json folderOpen auto-runs, npm preinstall/postinstall hooks, setup.py exec primitives, custom .npmrc registries, binaries, and young/low-history accounts.',
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        repo: {
          type: 'string',
          description: 'Public GitHub repository in "owner/repo" form or full "https://github.com/owner/repo" URL.',
        },
      },
      required: ['repo'],
    },
  },
  {
    name: 'check_org_exposure',
    description: 'Runs a passive external targeting-surface audit for a corporate domain: 90-day lookalike recruiter/SSO/auth certificates in Certificate Transparency logs, DMARC/SPF/CAA spoofability, HIBP public breach history, and public GitHub org footprint. Hard-refuses .gov, .mil, .edu, gc.ca, GCC High, and IP literals.',
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        domain: {
          type: 'string',
          description: 'Corporate domain name to audit passively (e.g. "acme-ai.com").',
        },
      },
      required: ['domain'],
    },
  },
  {
    name: 'get_live_threat_brief',
    description: 'Returns a verified real-time multi-feed threat briefing combining Counterlure Barometer pressure (hPa & sectors), Counterlure 24h decoy-grid aggregate counts (zero raw IPs), verified SEC EDGAR Form 8-K Item 1.05 cyber incident filings + 14d M&A/layoff counts, CISA KEV additions with 12-week baseline z-score, FIRST EPSS Shadow Exploits (>=70% not in KEV), and HIBP 30d newly indexed breaches. Reports per-feed health honestly.',
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        sector: {
          type: 'string',
          description: 'Optional Barometer sector filter (e.g. "AI_AGENTIC", "FIN_CRYPTO", "CLOUD_SAAS", or slug "ai-and-frontier-labs").',
        },
        include: {
          type: 'string',
          enum: ['all', 'barometer', 'sec', 'kev', 'epss', 'hibp', 'decoy'],
          description: 'Optional feed slice to return (defaults to "all").',
        },
      },
    },
  },
  {
    name: 'check_cve_weaponization',
    description: 'Live triage lookup for any CVE identifier across FIRST.org EPSS (30-day exploitation probability & percentile), the full CISA KEV catalog (with date added and ransomware use), and OSV.dev affected open-source packages.',
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        cve: {
          type: 'string',
          description: 'Canonical CVE identifier (e.g. "CVE-2024-3094").',
        },
      },
      required: ['cve'],
    },
  },
  {
    name: 'compare_defense_coverage',
    description: 'Returns an architectural gap analysis comparing Endpoint EDR/XDR, Corporate Email Gateways, and Counterlure Enterprise Cluster Defense for off-platform staff targeting, including self-serve lifetime seat tiers and privacy guarantees.',
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        headcount: { type: 'number', description: 'Optional approximate R&D, executive, or staff seat count to size the lifetime tier.' },
      },
    },
  },
]);

export const LIVE_TOOL_NAMES = new Set(LIVE_TOOLS.map((t) => t.name));

// One stateless JSON-RPC tools/call to the hosted server. Returns its CallToolResult as-is.
export async function callLiveTool(name, args, { fetchImpl, url = LIVE_URL }) {
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  const raw = await res.text();
  // The server answers with plain JSON; accept a single SSE event too, in case that ever changes.
  const json = (res.headers.get('content-type') || '').includes('text/event-stream')
    ? raw.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).join('')
    : raw;
  let msg;
  try { msg = JSON.parse(json); } catch { throw new Error(`hosted server answered HTTP ${res.status}`); }
  if (msg?.error) return { isError: true, content: [{ type: 'text', text: String(msg.error.message || 'The hosted tool failed.') }] };
  if (!msg?.result || !Array.isArray(msg.result.content)) throw new Error(`hosted server answered HTTP ${res.status}`);
  return msg.result;
}
