import fs from 'node:fs';
import path from 'node:path';

const APPS_DIR = path.resolve(process.cwd(), 'apps');
const ALLOWED_SCOPES = new Set(['identity', 'vault', 'sign']);
const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/;
const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;

// High-signal phishing / illegal / scam keywords blocked from automated approval
const BLOCKED_TERMS = [
  'phish', 'scam', 'drainer', 'wallet-drain', 'airdrop-claim', 'free-robux',
  'free-nitro', 'crack', 'keygen', 'warez', 'carding', 'cc-shop', 'cvv-shop',
  'darknet', 'malware', 'ransomware', 'stealer', 'keylogger', 'drugs-buy',
  'login-verify-bank', 'paypal-verify', 'google-verify-account'
];

function isValidOrigin(raw) {
  if (typeof raw !== 'string') return { ok: false, reason: 'origin must be a string' };
  let url;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: 'origin is not a valid URL' };
  }
  const isLocal =
    url.protocol === 'http:' &&
    (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
  if (url.protocol !== 'https:' && !isLocal) {
    return { ok: false, reason: 'origin must use https:// (or http://localhost for local dev)' };
  }
  if (url.pathname !== '/' && url.pathname !== '') {
    return { ok: false, reason: 'origin must not include a path (e.g. use https://app.web.app)' };
  }
  if (url.search || url.hash) {
    return { ok: false, reason: 'origin must not include query strings or hash fragments' };
  }
  if (raw.endsWith('/')) {
    return { ok: false, reason: 'origin must not have a trailing slash' };
  }
  return { ok: true, normalized: url.origin.toLowerCase() };
}

function checkBlockedTerms(str) {
  const lower = String(str || '').toLowerCase();
  for (const term of BLOCKED_TERMS) {
    if (lower.includes(term)) return term;
  }
  return null;
}

if (!fs.existsSync(APPS_DIR)) {
  console.error('ERROR: apps/ directory not found.');
  process.exit(1);
}

const files = fs.readdirSync(APPS_DIR).filter((f) => !f.startsWith('.')).sort();
const seenOrigins = new Map();
const errors = [];
const warnings = [];

if (files.length === 0) {
  console.log('Checked 0 app manifest(s). Validation PASSED (no apps registered yet).');
  process.exit(0);
}

for (const file of files) {
  if (!file.endsWith('.json')) {
    errors.push(`${file}: only .json files are allowed inside apps/.`);
    continue;
  }
  const slug = file.slice(0, -5);
  if (!SLUG_RE.test(slug)) {
    errors.push(`${file}: filename slug must be 3-50 chars, lowercase letters, digits, or hyphens.`);
  }

  let data;
  try {
    data = JSON.parse(fs.readFileSync(path.join(APPS_DIR, file), 'utf8'));
  } catch (err) {
    errors.push(`${file}: invalid JSON (${err.message}).`);
    continue;
  }

  if (typeof data !== 'object' || data === null || Array.isArray(data)) {
    errors.push(`${file}: root JSON value must be an object.`);
    continue;
  }

  // Required: name
  if (typeof data.name !== 'string' || data.name.trim().length < 2 || data.name.trim().length > 60) {
    errors.push(`${file}: "name" must be a string between 2 and 60 characters.`);
  }

  // Required: origin
  const origCheck = isValidOrigin(data.origin);
  if (!origCheck.ok) {
    errors.push(`${file}: invalid "origin" — ${origCheck.reason}.`);
  } else {
    if (seenOrigins.has(origCheck.normalized)) {
      errors.push(`${file}: duplicate origin "${origCheck.normalized}" (already registered in ${seenOrigins.get(origCheck.normalized)}).`);
    } else {
      seenOrigins.set(origCheck.normalized, file);
    }
    if (origCheck.normalized.startsWith('http://')) {
      warnings.push(`${file}: uses local http:// origin (${origCheck.normalized}).`);
    }
  }

  // Required: owner
  if (typeof data.owner !== 'string' || !OWNER_RE.test(data.owner)) {
    errors.push(`${file}: "owner" must be a valid GitHub username.`);
  }

  // Optional: description
  if (data.description !== undefined && (typeof data.description !== 'string' || data.description.length > 200)) {
    errors.push(`${file}: "description" must be a string up to 200 characters.`);
  }

  // Required: scopes
  if (!Array.isArray(data.scopes) || data.scopes.length === 0) {
    errors.push(`${file}: "scopes" must be a non-empty array (e.g. ["identity", "vault", "sign"]).`);
  } else {
    for (const sc of data.scopes) {
      if (!ALLOWED_SCOPES.has(sc)) {
        errors.push(`${file}: invalid scope "${sc}". Allowed: identity, vault, sign.`);
      }
    }
  }

  // Phishing / illegal safety screen
  const flagged = checkBlockedTerms(`${slug} ${data.name} ${data.origin} ${data.description || ''}`);
  if (flagged) {
    errors.push(`${file}: blocked by anti-phishing / safety filter (matched "${flagged}").`);
  }
}

console.log(`Checked ${files.length} app manifest(s).`);
if (warnings.length) {
  console.log('Warnings:\n' + warnings.map((w) => `  - ${w}`).join('\n'));
}
if (errors.length) {
  console.error('Validation FAILED:\n' + errors.map((e) => `  - ${e}`).join('\n'));
  process.exit(1);
}
console.log('Validation PASSED: All origins are valid and unique.');
