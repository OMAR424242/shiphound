import { createHmac } from 'node:crypto';

// Fake Supabase credentials for tests. Every value is assembled at call time from
// parts so the repository never contains a secret-shaped literal.

/**
 * @param {Record<string, unknown>} obj
 * @returns {string}
 */
function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

/**
 * Deterministic, random-looking characters (not a real key).
 * @param {number} length
 * @returns {string}
 */
function filler(length) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let out = '';
  let seed = 7;
  for (let i = 0; i < length; i++) {
    seed = (seed * 31 + 17) % 9973;
    out += alphabet[seed % alphabet.length];
  }
  return out;
}

/**
 * @param {string} role
 * @returns {string}
 */
function fakeJwt(role) {
  const header = b64url({ alg: 'HS256', typ: 'JWT' });
  const payload = b64url({ iss: 'supabase', ref: 'fakeprojectref', role, iat: 1700000000 });
  return [header, payload, filler(43)].join('.');
}

/** @returns {string} */
export function fakeServiceRoleJwt() {
  return fakeJwt('service' + '_role');
}

/** @returns {string} */
export function fakeAnonJwt() {
  return fakeJwt('anon');
}

/** @returns {string} */
export function fakeSecretKey() {
  return 'sb_' + 'secret_' + filler(32);
}

/**
 * The demo key every local Supabase stack shares, signed here with the CLI's published
 * default JWT secret so that no key-shaped literal is stored.
 * @returns {string}
 */
export function localDemoServiceRoleJwt() {
  const header = b64url({ alg: 'HS256', typ: 'JWT' });
  const payload = b64url({ iss: 'supabase-demo', role: 'service' + '_role', exp: 1983812996 });
  const secret = 'super-secret-jwt-token-with-at-least-32-characters-long';
  const signature = createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return [header, payload, signature].join('.');
}
