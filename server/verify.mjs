/**
 * Authifinity — Zero-DB ECDSA P-256 Token & Action Verifier
 * Works in Node.js 18+, Cloudflare Workers, Deno, Bun, and modern browsers.
 */

export async function verifyAuthifinityToken({ payloadJson, signatureB64, publicJwk, expectedAudience }) {
  if (!payloadJson || !signatureB64 || !publicJwk) {
    return { valid: false, reason: 'Missing token, signature, or public key' };
  }

  let payload;
  try {
    payload = JSON.parse(payloadJson);
  } catch {
    return { valid: false, reason: 'Invalid JSON payload' };
  }

  if (payload.iss !== 'https://authifinity.web.app') {
    return { valid: false, reason: 'Invalid issuer' };
  }
  if (expectedAudience && payload.aud !== expectedAudience) {
    return { valid: false, reason: 'Audience origin mismatch' };
  }
  if (typeof payload.exp === 'number' && payload.exp < Math.floor(Date.now() / 1000)) {
    return { valid: false, reason: 'Token expired' };
  }

  const key = await crypto.subtle.importKey(
    'jwk',
    publicJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );

  const bin = atob(signatureB64);
  const sig = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) sig[i] = bin.charCodeAt(i);

  const data = new TextEncoder().encode(payloadJson);
  const valid = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    sig,
    data
  );

  return valid ? { valid: true, payload } : { valid: false, reason: 'Cryptographic signature mismatch' };
}
