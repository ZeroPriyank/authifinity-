/**
 * Authifinity — Zero-DB Cryptographic Token & Action Verifier (v2.0)
 * Works in Node.js 18+, Cloudflare Workers, Deno, Bun, Vercel Edge, and modern browsers.
 * Zero external dependencies — pure Web Crypto API (ECDSA P-256 / SHA-256).
 */

async function getSubtle() {
  if (globalThis.crypto && globalThis.crypto.subtle) return globalThis.crypto.subtle;
  const mod = await import('node:crypto');
  return mod.webcrypto.subtle;
}

const DEFAULT_ISSUER = 'https://authifinity.web.app';
const SUB_PATTERN = /^af_[0-9a-f]{16}$/;

/**
 * Optional in-memory replay protection guard for single-instance Node/Edge runtimes.
 * For distributed backends, pass custom `hasSeenJti` / `markSeenJti` hooks backed by Redis/KV/D1.
 */
export class ReplayGuard {
  constructor(maxEntries = 10000) {
    this.seen = new Map();
    this.maxEntries = maxEntries;
  }

  _prune(nowSec) {
    for (const [jti, exp] of this.seen) {
      if (exp <= nowSec) this.seen.delete(jti);
    }
    if (this.seen.size > this.maxEntries) {
      const excess = this.seen.size - this.maxEntries;
      let removed = 0;
      for (const k of this.seen.keys()) {
        this.seen.delete(k);
        if (++removed >= excess) break;
      }
    }
  }

  has(jti, nowSec = Math.floor(Date.now() / 1000)) {
    const exp = this.seen.get(jti);
    if (typeof exp !== 'number') return false;
    if (exp <= nowSec) {
      this.seen.delete(jti);
      return false;
    }
    return true;
  }

  mark(jti, expSec, nowSec = Math.floor(Date.now() / 1000)) {
    this._prune(nowSec);
    this.seen.set(jti, expSec);
  }
}

function base64ToBytes(b64) {
  if (typeof b64 !== 'string' || !b64.length) return null;
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function validatePublicJwk(jwk) {
  if (!jwk || typeof jwk !== 'object') return 'Missing publicJwk';
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') return 'Unsupported key type (expected EC P-256)';
  if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string') return 'Malformed EC public key coordinates';
  if ('d' in jwk) return 'Rejected: private key material ("d") must never be sent to verifier';
  return null;
}

/**
 * Verify an Authifinity signed session token.
 *
 * @param {object} params
 * @param {string} params.payloadJson - Exact JSON string signed by the Hub
 * @param {string} params.signatureB64 - Base64-encoded ECDSA P-256 SHA-256 signature
 * @param {object} params.publicJwk - Public EC P-256 JWK
 * @param {string} [params.expectedAudience] - Exact origin of your app (e.g. "https://myapp.com")
 * @param {string[]|Set<string>} [params.allowedOrigins] - Optional allowlist of accepted audiences
 * @param {string} [params.expectedIssuer] - Defaults to "https://authifinity.web.app"
 * @param {number} [params.clockSkewSec=30] - Allowed clock skew in seconds
 * @param {number} [params.maxTtlSec=3600] - Maximum allowed token lifetime in seconds
 * @param {ReplayGuard} [params.replayGuard] - Optional ReplayGuard instance to block token replay
 * @param {function} [params.hasSeenJti] - Optional async (jti) => boolean replay check
 * @param {function} [params.markSeenJti] - Optional async (jti, exp) => void replay marker
 */
export async function verifyAuthifinityToken({
  payloadJson,
  signatureB64,
  publicJwk,
  expectedAudience,
  allowedOrigins,
  expectedIssuer = DEFAULT_ISSUER,
  clockSkewSec = 30,
  maxTtlSec = 3600,
  replayGuard,
  hasSeenJti,
  markSeenJti
}) {
  if (typeof payloadJson !== 'string' || !payloadJson || !signatureB64 || !publicJwk) {
    return { valid: false, code: 'MISSING_FIELDS', reason: 'Missing token payload, signature, or public key' };
  }

  const jwkErr = validatePublicJwk(publicJwk);
  if (jwkErr) {
    return { valid: false, code: 'INVALID_JWK', reason: jwkErr };
  }

  let payload;
  try {
    payload = JSON.parse(payloadJson);
  } catch {
    return { valid: false, code: 'INVALID_JSON', reason: 'Invalid JSON payload' };
  }

  if (!payload || typeof payload !== 'object') {
    return { valid: false, code: 'INVALID_PAYLOAD', reason: 'Payload must be a JSON object' };
  }

  if (payload.iss !== expectedIssuer) {
    return { valid: false, code: 'INVALID_ISSUER', reason: `Invalid issuer (expected ${expectedIssuer})` };
  }

  if (typeof payload.sub !== 'string' || !SUB_PATTERN.test(payload.sub)) {
    return { valid: false, code: 'INVALID_SUB', reason: 'Malformed Authifinity subject identifier' };
  }

  if (expectedAudience && String(payload.aud || '').toLowerCase() !== expectedAudience.toLowerCase()) {
    return { valid: false, code: 'AUDIENCE_MISMATCH', reason: 'Audience origin mismatch' };
  }

  if (allowedOrigins) {
    const set = allowedOrigins instanceof Set
      ? allowedOrigins
      : new Set(Array.from(allowedOrigins, (o) => String(o).toLowerCase()));
    if (!set.has(String(payload.aud || '').toLowerCase())) {
      return { valid: false, code: 'ORIGIN_NOT_ALLOWED', reason: 'Audience origin is not in allowedOrigins' };
    }
  }

  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.iat !== 'number' || typeof payload.exp !== 'number') {
    return { valid: false, code: 'MISSING_TIMESTAMPS', reason: 'Token must contain numeric iat and exp claims' };
  }
  if (payload.exp < now - clockSkewSec) {
    return { valid: false, code: 'TOKEN_EXPIRED', reason: 'Token has expired' };
  }
  if (payload.iat > now + clockSkewSec) {
    return { valid: false, code: 'TOKEN_NOT_YET_VALID', reason: 'Token issued-at timestamp is in the future' };
  }
  if (payload.exp - payload.iat > maxTtlSec || payload.exp <= payload.iat) {
    return { valid: false, code: 'INVALID_TTL', reason: `Token lifetime exceeds allowed window (${maxTtlSec}s)` };
  }

  if (payload.jti) {
    if (replayGuard && replayGuard.has(payload.jti, now)) {
      return { valid: false, code: 'TOKEN_REPLAYED', reason: 'Token nonce (jti) has already been consumed' };
    }
    if (typeof hasSeenJti === 'function' && (await hasSeenJti(payload.jti))) {
      return { valid: false, code: 'TOKEN_REPLAYED', reason: 'Token nonce (jti) has already been consumed' };
    }
  }

  const sig = base64ToBytes(signatureB64);
  if (!sig) {
    return { valid: false, code: 'INVALID_SIGNATURE_ENCODING', reason: 'Signature is not valid Base64' };
  }

  let key;
  try {
    key = await (await getSubtle()).importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: publicJwk.x, y: publicJwk.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  } catch {
    return { valid: false, code: 'KEY_IMPORT_FAILED', reason: 'Could not import ECDSA P-256 public key' };
  }

  const data = new TextEncoder().encode(payloadJson);
  const valid = await (await getSubtle()).verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    sig,
    data
  );

  if (!valid) {
    return { valid: false, code: 'SIGNATURE_MISMATCH', reason: 'Cryptographic signature verification failed' };
  }

  if (payload.jti) {
    if (replayGuard) replayGuard.mark(payload.jti, payload.exp, now);
    if (typeof markSeenJti === 'function') await markSeenJti(payload.jti, payload.exp);
  }

  return { valid: true, code: 'OK', payload };
}

/**
 * Verify any arbitrary ECDSA P-256 signed action payload (e.g., high-trust user action).
 */
export async function verifySignedAction({ payload, signatureB64, publicJwk }) {
  const jwkErr = validatePublicJwk(publicJwk);
  if (jwkErr) return { valid: false, code: 'INVALID_JWK', reason: jwkErr };

  const sig = base64ToBytes(signatureB64);
  if (!sig) return { valid: false, code: 'INVALID_SIGNATURE_ENCODING', reason: 'Invalid Base64 signature' };

  const str = typeof payload === 'string' ? payload : JSON.stringify(payload);
  try {
    const key = await (await getSubtle()).importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: publicJwk.x, y: publicJwk.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const valid = await (await getSubtle()).verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      sig,
      new TextEncoder().encode(str)
    );
    return valid
      ? { valid: true, code: 'OK', payload: str }
      : { valid: false, code: 'SIGNATURE_MISMATCH', reason: 'Action signature mismatch' };
  } catch {
    return { valid: false, code: 'VERIFY_ERROR', reason: 'Verification error' };
  }
}

/**
 * Drop-in HTTP middleware factory for Express / Fastify / Connect / Edge handlers.
 * Expects JSON body or `X-Authifinity-Proof` Base64-encoded JSON header containing
 * `{ payloadJson, signatureB64, publicJwk }`.
 */
export function createVerifyMiddleware(options = {}) {
  const guard = options.enableReplayGuard === false ? null : new ReplayGuard();
  return async function authifinityMiddleware(req, res, next) {
    try {
      let proof = req.body && req.body.payloadJson ? req.body : null;
      const header = req.headers && (req.headers['x-authifinity-proof'] || req.headers['X-Authifinity-Proof']);
      if (!proof && typeof header === 'string') {
        proof = JSON.parse(new TextDecoder().decode(base64ToBytes(header)));
      }
      const result = await verifyAuthifinityToken({
        ...(proof || {}),
        expectedAudience: options.expectedAudience,
        allowedOrigins: options.allowedOrigins,
        replayGuard: guard
      });
      if (!result.valid) {
        res.statusCode = 401;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: result.reason, code: result.code }));
        return;
      }
      req.authifinity = result.payload;
      next();
    } catch {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid Authifinity proof header', code: 'MALFORMED_PROOF' }));
    }
  };
}
