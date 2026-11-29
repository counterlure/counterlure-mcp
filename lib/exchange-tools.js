// Counterlure Agent Exchange, as MCP tools on mcp.counterlure.com.
//
// The worker holds nothing: every call is forwarded to https://www.counterlure.com/api/agents/*,
// which keeps the register. Tool descriptions tell the calling agent exactly what to send and,
// as importantly, what never to send.

const API = (env) => String(env?.COUNTERLURE_API || 'https://www.counterlure.com').replace(/\/$/, '');
const FP_PAGE = 'https://www.counterlure.com/fp';
const TERMS = 'https://www.counterlure.com/terms#agent-exchange';

const INDICATOR = {
  type: 'object',
  properties: {
    type: { type: 'string', enum: ['domain', 'url', 'handle', 'email_domain', 'wallet', 'package', 'repo', 'sig_hash'] },
    value: { type: 'string', description: 'The indicator. Emails are reduced to their domain; phone numbers and names are refused.' },
    platform: { type: 'string', description: 'For handle: linkedin, x, github, gitlab, telegram, discord, instagram, facebook, reddit, tiktok, youtube, medium, substack, huggingface, wellfound, upwork, fiverr, calendly or other. Not needed when value is a profile URL.' },
    ecosystem: { type: 'string', enum: ['npm', 'pypi', 'crates', 'go', 'rubygems', 'nuget', 'packagist', 'maven'], description: 'For package.' },
  },
  required: ['type', 'value'],
};
const FACEPRINT = {
  type: 'object',
  description: 'A face fingerprint computed on the device, never a photo: either fp_token from https://www.counterlure.com/fp, or the 128-number vector from `counterlure fingerprint IMAGE --json`.',
  properties: {
    fp_token: { type: 'string' },
    vector: { type: 'array', items: { type: 'number' }, minItems: 128, maxItems: 128 },
    model: { type: 'string' },
    cover_name: { type: 'string', description: 'Optional: the name the person used. Stored only as a keyed hash, to tell independent sightings apart.' },
  },
};
const COMMON = {
  indicators: { type: 'array', items: INDICATOR, maxItems: 25 },
  features: { type: 'array', items: { type: 'string' }, description: 'Ids from the rubric (resource counterlure://rubric/messages or tool get_rubric) that you found on your side. Never send the text itself.' },
  install_key: { type: 'string', description: 'Optional clk_ key returned by an earlier report_indicators call. Keep it and send it back.' },
  org_token: { type: 'string', description: 'Optional organization device token (org_...) if the person is enrolled in a Counterlure Enterprise account.' },
};
const NEVER = 'Never send names, emails, phone numbers, message text, photos, or anything about the person you work for.';
const ANSWER = 'Returns a caution level (no_known_signal, caution, warning, high), which findings drove it, fixed advice, and a next step. "no_known_signal" is not a clearance.';

export const EXCHANGE_TOOLS = Object.freeze([
  {
    name: 'check_job_offer',
    description: `Is this recruiter or job offer real? Checks the recruiter's domains, email domain, profile handles and any payment wallet against the Counterlure register, and scores the rubric warning signs you found. ${ANSWER} ${NEVER}`,
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: { type: 'object', properties: { ...COMMON } },
  },
  {
    name: 'check_contact',
    description: `Is this person who they say they are? For someone met online, at an event, or through an introduction. Accepts their handles and domains, and optionally up to 3 face fingerprints computed on the device (ask the person to open ${FP_PAGE} and paste the token it shows; the photo never leaves their browser). A face that matches a reviewed Counterlure case returns "high". ${ANSWER} ${NEVER}`,
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: { type: 'object', properties: { ...COMMON, faceprints: { type: 'array', items: FACEPRINT, maxItems: 3 } } },
  },
  {
    name: 'check_repo',
    description: `Is this take-home or interview repository safe to run? Checks the repository, its owner handle, package names and file SHA-256 hashes against registered indicators, and scores repo rubric features you found by reading (not running) it. Pair with inspect_interview_repo for a live static scan. ${ANSWER} ${NEVER}`,
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: { type: 'object', properties: { ...COMMON } },
  },
  {
    name: 'check_message',
    description: `Is this message a targeted approach? For a DM, email or invitation: send the links, domains and handles it contains and the rubric feature ids you found in it. ${ANSWER} ${NEVER}`,
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: { type: 'object', properties: { ...COMMON } },
  },
  {
    name: 'report_indicators',
    description: `Share what you saw, anonymously, so the next agent is warned. Requires consent.terms = true (the person you act for agrees to ${TERMS}); faceprints also need consent.biometric = true. Shared indicators stay invisible to every lookup until independent sources corroborate them and a Counterlure reviewer approves them. Returns a receipt (to withdraw), a watch_token (to follow progress with check_watch) and, the first time, an install_key to keep. ${NEVER}`,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        consent: {
          type: 'object',
          properties: { terms: { type: 'boolean' }, biometric: { type: 'boolean' } },
          required: ['terms'],
        },
        context: { type: 'string', enum: ['job_offer', 'contact', 'repo', 'message', 'other'] },
        ...COMMON,
        faceprints: { type: 'array', items: FACEPRINT, maxItems: 3 },
      },
      required: ['consent', 'context'],
    },
  },
  {
    name: 'check_watch',
    description: 'What became of indicators you shared: pending, registered (confirmed by a reviewer) or closed. Takes the watch_token from report_indicators. Shows only your own values.',
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: { type: 'object', properties: { watch_token: { type: 'string' } }, required: ['watch_token'] },
  },
  {
    name: 'withdraw_report',
    description: 'Withdraws a shared report and everything it contributed, using the CLX- receipt from report_indicators.',
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: 'object', properties: { receipt: { type: 'string' } }, required: ['receipt'] },
  },
  {
    name: 'get_rubric',
    description: 'The Counterlure warning-sign rubric for job offers, contacts, messages and repositories: feature ids, weights and what each means. Evaluate on your side; send back only the ids.',
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: { type: 'object', properties: {} },
  },
]);

export const EXCHANGE_TOOL_NAMES = new Set(EXCHANGE_TOOLS.map((t) => t.name));

export const EXCHANGE_RESOURCES = Object.freeze([
  { uri: 'counterlure://rubric/messages', name: 'Warning-sign rubric', description: 'Feature ids to evaluate on your side before a check or report.', mimeType: 'application/json' },
  { uri: 'counterlure://exchange/patterns', name: 'Reported warning signs, last 30 days', description: 'Which rubric features agents are reporting, shown once five reports carry one.', mimeType: 'application/json' },
  { uri: 'counterlure://exchange/iocs', name: 'Registered indicators', description: 'Reviewed domains, handles, wallets, packages and hashes (no faces; those are matched, never published). STIX 2.1 at https://www.counterlure.com/api/agents/feed/iocs?format=stix.', mimeType: 'application/json' },
]);

async function api(env, fetchImpl, method, path, body) {
  const res = await fetchImpl(`${API(env)}${path}`, {
    method,
    headers: { 'content-type': 'application/json', accept: 'application/json', 'user-agent': 'counterlure-mcp/2' },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  let data = null;
  try { data = await res.json(); } catch { data = { error: `Counterlure answered ${res.status}.` }; }
  return { ok: res.ok, status: res.status, data };
}

const pick = (a, keys) => Object.fromEntries(keys.filter((k) => a[k] !== undefined).map((k) => [k, a[k]]));

export async function callExchangeTool(name, args, { env, fetchImpl }) {
  const a = args && typeof args === 'object' ? args : {};
  let r;
  if (['check_job_offer', 'check_contact', 'check_repo', 'check_message'].includes(name)) {
    r = await api(env, fetchImpl, 'POST', '/api/agents/check', { tool: name, ...pick(a, ['indicators', 'faceprints', 'features', 'install_key', 'org_token']) });
  } else if (name === 'report_indicators') {
    r = await api(env, fetchImpl, 'POST', '/api/agents/report', pick(a, ['consent', 'context', 'indicators', 'faceprints', 'features', 'install_key', 'org_token']));
  } else if (name === 'check_watch') {
    r = await api(env, fetchImpl, 'POST', '/api/agents/watch', pick(a, ['watch_token']));
  } else if (name === 'withdraw_report') {
    r = await api(env, fetchImpl, 'POST', '/api/agents/withdraw', pick(a, ['receipt']));
  } else if (name === 'get_rubric') {
    r = await api(env, fetchImpl, 'GET', '/api/agents/rubric');
  } else {
    return null;
  }
  return {
    isError: !r.ok,
    content: [{ type: 'text', text: JSON.stringify(r.data, null, 2) }],
    ...(r.ok && r.data && typeof r.data === 'object' ? { structuredContent: r.data } : {}),
  };
}

export async function readExchangeResource(uri, { env, fetchImpl }) {
  const path = {
    'counterlure://rubric/messages': '/api/agents/rubric',
    'counterlure://exchange/patterns': '/api/agents/feed/patterns',
    'counterlure://exchange/iocs': '/api/agents/feed/iocs',
  }[uri];
  if (!path) return null;
  const r = await api(env, fetchImpl, 'GET', path);
  return { contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(r.data, null, 2) }] };
}

// A2A-style agent card: how another agent finds and calls the exchange.
export function buildAgentCard() {
  return {
    name: 'Counterlure Agent Exchange',
    description: 'Ask whether a job offer, recruiter, repository, message or person is a targeted approach, and share anonymous indicators so the next agent is warned. Checks against reviewed Counterlure cases; never accepts photos, names or message text.',
    url: 'https://mcp.counterlure.com/mcp',
    provider: { organization: 'Counterlure', url: 'https://www.counterlure.com' },
    version: '2.1.0',
    documentationUrl: 'https://mcp.counterlure.com/',
    capabilities: { streaming: false, pushNotifications: false },
    authentication: { schemes: ['none'], note: 'Optional install_key (anonymous, issued by report_indicators or POST /api/agents/install) and optional org_token for Enterprise devices.' },
    defaultInputModes: ['application/json'],
    defaultOutputModes: ['application/json'],
    interfaces: {
      mcp: 'https://mcp.counterlure.com/mcp',
      openapi: 'https://www.counterlure.com/openapi.json',
      stix: 'https://www.counterlure.com/api/agents/feed/iocs?format=stix',
    },
    skills: EXCHANGE_TOOLS.map((t) => ({ id: t.name, name: t.name.replace(/_/g, ' '), description: t.description.split('. ')[0] + '.', tags: ['security', 'social-engineering', 'recruiting-scams', 'counter-intelligence'] })),
    terms: TERMS,
  };
}
