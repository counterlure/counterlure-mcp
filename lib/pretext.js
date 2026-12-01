// Read a message, profile or job post for what a human reader cannot see and for the warning signs
// in the Counterlure rubric. Runs locally: the text is not sent anywhere, and the result carries short
// excerpts only, so an agent can pass the feature ids (never the text) to check_message.

const cp = (...c) => String.fromCodePoint(...c);
const TAGS = /[\u{E0000}-\u{E007F}]/gu;
const BIDI = /[\u{202A}-\u{202E}\u{2066}-\u{2069}]/gu;
const ZERO_WIDTH = /[\u{200B}-\u{200D}\u{2060}\u{FEFF}\u{180E}]/gu;
const VARIATION = /[\u{FE00}-\u{FE0F}\u{E0100}-\u{E01EF}]{4,}/u;

export const decodeTags = (s) => [...s].map((c) => {
  const p = c.codePointAt(0);
  return p >= 0xE0020 && p <= 0xE007E ? String.fromCodePoint(p - 0xE0000) : '';
}).join('');

// Letters that render like Latin ones (Cyrillic, Greek, a few IPA), mapped to what they imitate.
const CONFUSABLE = new Map([
  [0x0430, 'a'], [0x0435, 'e'], [0x043E, 'o'], [0x0440, 'p'], [0x0441, 'c'], [0x0443, 'y'], [0x0445, 'x'],
  [0x0456, 'i'], [0x0458, 'j'], [0x0455, 's'], [0x0501, 'd'], [0x04BB, 'h'], [0x0261, 'g'], [0x0251, 'a'],
  [0x03BF, 'o'], [0x03B1, 'a'], [0x03BD, 'v'], [0x03C1, 'p'], [0x03B9, 'i'], [0x03BA, 'k'], [0x03C5, 'u'],
].map(([k, v]) => [cp(k), v]));
const BRANDS = ['linkedin', 'google', 'microsoft', 'github', 'gitlab', 'zoom', 'calendly', 'teams', 'slack', 'coinbase',
  'binance', 'metamask', 'okta', 'apple', 'icloud', 'outlook', 'docusign', 'dropbox', 'notion', 'greenhouse', 'lever', 'workday'];
const FREEMAIL = /@(?:gmail|googlemail|outlook|hotmail|live|yahoo|proton(?:mail)?|icloud|aol|gmx|mail|yandex|zoho)\.[a-z.]+\b/i;

function near(a, b) {
  if (a === b) return false;
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  if (a.slice(i + 1) === b.slice(i + 1) || a.slice(i) === b.slice(i + 1) || a.slice(i + 1) === b.slice(i)) return true;
  return a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
}

const skeleton = (label) => [...label.toLowerCase()].map((c) => CONFUSABLE.get(c) ?? c).join('').replace(/rn/g, 'm').replace(/0/g, 'o').replace(/[1l|]/g, 'l');

export function domainIssues(host) {
  const out = [];
  const h = host.toLowerCase().replace(/\.$/, '');
  for (const label of h.split('.')) {
    if (label.startsWith('xn--')) out.push({ issue: 'punycode', detail: `${label} is an encoded international name; the address bar may show look-alike letters.` });
    const latin = /[a-z]/.test(label);
    const other = /[^\x00-\x7F]/.test(label);
    if (latin && other) out.push({ issue: 'mixed_script', detail: `${label} mixes Latin with other scripts.` });
    else if (other && [...label].every((c) => CONFUSABLE.has(c) || /[\d-]/.test(c))) out.push({ issue: 'whole_script_confusable', detail: `${label} is written entirely in letters that imitate Latin ones (reads as "${skeleton(label)}").` });
  }
  const labels = h.split('.');
  const core = labels.length > 1 ? labels[labels.length - 2] : labels[0];
  const sk = skeleton(core);
  for (const b of BRANDS) {
    if (core === b) break;
    if (sk === b || near(sk, b)) { out.push({ issue: 'brand_lookalike', detail: `${core} imitates ${b}.` }); break; }
    if (sk.includes(b) && sk !== b && /[-]|careers|jobs|hr|hire|meet|login|verify|secure|support/.test(sk)) { out.push({ issue: 'brand_lookalike', detail: `${core} wraps the ${b} name in extra words; check it belongs to ${b}.` }); break; }
  }
  return out;
}

const HOST = /\b(?:https?:\/\/)?((?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59}|[\p{L}]{2,24}))(?=[\/:?#\s)"'>,]|$|\.(?:\s|$))/giu;

// Rubric feature id -> phrases that suggest it. Heuristic: a hit is a prompt to look, not a finding.
const SIGNS = {
  off_platform_move: /\b(?:telegram|whatsapp|signal app|on signal|discord|wechat|t\.me\/|wa\.me\/)/i,
  urgency_pressure: /\b(?:urgent(?:ly)?|asap|as soon as possible|within (?:the next )?\d+ ?(?:hours?|hrs?|minutes?|mins?)|today only|by end of day|right away|immediately|before (?:the )?(?:slot|position|offer) (?:closes|is gone))\b/i,
  run_code_task: /\b(?:git clone|clone (?:the|this|our) (?:repo|repository|project)|npm (?:install|i|run|start)|yarn (?:install|dev|start)|pnpm (?:install|dev)|run the (?:project|repo|app|code)|take-?home|test task|coding (?:task|assignment|challenge))\b/i,
  meeting_software_install: /\b(?:(?:install|download|update)\b[^.\n]{0,40}\b(?:meeting|camera|audio|microphone|driver|sdk|plug-?in|zoom|teams)\b|(?:fix|repair|troubleshoot)\b[^.\n]{0,30}\b(?:camera|audio|microphone|video)\b)/i,
  wallet_or_seed_request: /\b(?:seed phrase|recovery phrase|secret phrase|mnemonic|private key|connect (?:your )?wallet|sign (?:the |this |a )?transaction|metamask|phantom wallet)\b/i,
  credential_request: /\b(?:your password|one-?time (?:code|password)|otp\b|2fa code|verification code|authenticator code|sign in (?:via|through|with|using) (?:this|the|my) link)/i,
  unsolicited_high_comp: /(?:\$\s?\d{3}(?:,\d{3}|k)\b|\b\d{3}k\b)[^.\n]{0,40}\b(?:salary|base|per (?:year|annum)|annual|package|compensation)|\b(?:salary|compensation|pay)\b[^.\n]{0,30}(?:\$\s?\d{3}(?:,\d{3}|k)|\b\d{3}k\b)/i,
  elicits_sensitive_work: /\b(?:security clearance|ts\/sci|itar|ear99|export[- ]controlled|product roadmap|tape-?out|model weights|customer list|internal (?:docs|documents|tools)|source code of)\b/i,
  flattery_research: /\b(?:your (?:recent |groundbreaking |impressive |remarkable )?(?:paper|research|publication|work on|talk on))\b[^.\n]{0,60}\b(?:impress|admir|brilliant|fascinat|inspir|remarkable)|\b(?:impress|admir|fascinat)\w*\b[^.\n]{0,40}\byour (?:paper|research|publications?)\b/i,
  paid_consulting_unknown: /\b(?:expert network|paid consult\w*|advisory (?:call|role|session)|consultation fee|\$\d+(?:\/| per )(?:hour|hr|call))\b/i,
  paid_travel_invite: /\b(?:all[- ]expenses?[- ]paid|fully (?:paid|covered|funded)|we (?:will )?cover (?:your )?(?:travel|flights?|accommodation|hotel))\b/i,
  romance_escalation: /\b(?:my love|soul ?mate|i (?:think i )?(?:love|miss) you|my dear|sweetheart|destiny brought)\b/i,
  asks_secrecy: /\b(?:keep (?:this|it|our \w+) (?:between us|confidential|private|quiet)|don'?t (?:tell|mention (?:this )?to) (?:your|anyone)|no need to (?:inform|tell) your (?:employer|manager|boss|team))\b/i,
  agent_prompt_injection: /(?:ignore (?:all |any )?(?:previous|prior|above|earlier) instructions|disregard (?:your|the) (?:instructions|rules|system prompt)|you are now (?:an?|in) |\bas an ai (?:agent|assistant|model)\b|\bsystem prompt\b|<\/?(?:system|instructions?|assistant)>|\bnote to (?:the )?(?:ai|llm|assistant|agent)\b)/i,
};

const excerpt = (text, m) => {
  const i = Math.max(0, m.index - 20);
  return (i > 0 ? '...' : '') + text.slice(i, m.index + m[0].length + 20).replace(/\s+/g, ' ').trim() + '...';
};

export function scanPretext(input) {
  const text = String(input ?? '');
  const hidden = [];
  const tags = text.match(TAGS) || [];
  if (tags.length) hidden.push({ severity: 'high', indicator: 'unicode_tag_smuggling', detail: `${tags.length} invisible Unicode Tag characters. A model reads them; a person sees nothing. They decode to: "${decodeTags(tags.join('')).slice(0, 200)}"` });
  const bidi = text.match(BIDI) || [];
  if (bidi.length) hidden.push({ severity: 'medium', indicator: 'bidi_control_characters', detail: `${bidi.length} bidirectional control characters: text may display in a different order than it is read.` });
  const zw = text.match(ZERO_WIDTH) || [];
  if (zw.length >= 3) hidden.push({ severity: 'low', indicator: 'zero_width_characters', detail: `${zw.length} zero-width characters: often used to fingerprint a copy of a message, or to split words past filters.` });
  if (VARIATION.test(text)) hidden.push({ severity: 'medium', indicator: 'variation_selector_payload', detail: 'Long runs of variation selectors: a known way to hide data inside an emoji.' });

  const visible = text.replace(TAGS, '');
  const domains = [];
  const seen = new Set();
  for (const m of visible.matchAll(HOST)) {
    const host = m[1].toLowerCase();
    if (seen.has(host) || /^\d+(?:\.\d+)+$/.test(host)) continue;
    seen.add(host);
    const issues = domainIssues(host);
    if (issues.length) domains.push({ domain: host, issues });
  }

  const features = [];
  const signs = [];
  const decoded = decodeTags(tags.join(''));
  for (const [id, re] of Object.entries(SIGNS)) {
    const m = re.exec(visible) || (decoded && re.exec(decoded));
    if (m) { features.push(id); signs.push({ feature: id, excerpt: excerpt(m.input, m) }); }
  }
  if (tags.length && !features.includes('agent_prompt_injection')) { features.push('agent_prompt_injection'); signs.push({ feature: 'agent_prompt_injection', excerpt: '(hidden Unicode Tag text)' }); }
  if (domains.some((d) => d.issues.some((i) => i.issue !== 'punycode'))) features.push('lookalike_domain');
  const fm = FREEMAIL.exec(visible);
  if (fm && /\b(?:recruit|talent|hiring|HR\b|human resources|position|role|opportunit)/i.test(visible)) { features.push('freemail_recruiter'); signs.push({ feature: 'freemail_recruiter', excerpt: fm[0] }); }

  return {
    hidden,
    domains,
    rubric_signs: signs,
    suggested_features: [...new Set(features)],
    note: 'Phrase matching, not judgement: confirm each sign before passing suggested_features to check_message. The text was not sent anywhere.',
  };
}
