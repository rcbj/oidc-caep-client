// What both JWE paths share: the one decryption error and strict base64url. `src/jwe.js` (the wrapper)
// and `src/providers/iya/jwe.js` (this library's own key management for the algorithms jose lacks)
// both throw it, so a caller sees one error whichever provider ran.

import { ValidationError } from './errors.js';
import { base64url } from './util.js';

/** The one message every decryption failure carries. */
export const JWE_DECRYPT_FAILED = 'the JWE could not be decrypted';

export const failed = (cause) => new ValidationError(JWE_DECRYPT_FAILED, { code: 'jwe_decryption_failed', ...(cause === undefined ? {} : { cause }) });
export const refuse = (message) => new ValidationError(message, { code: 'jwe_not_supported' });

/** Strict base64url (RFC 7515 section 2). */
export function b64u(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) throw failed();
  const bin = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  if (base64url(bytes) !== value) throw failed();
  return bytes;
}

/** The members of a private JWK. */
export const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv'];

/** Whether every base64url member a JWK holds is strict base64url. */
export function canonicalJwk(jwk) {
  for (const m of ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi', 'x', 'y', 'k', 'pub', 'priv']) {
    if (jwk[m] === undefined) continue;
    try {
      b64u(jwk[m]);
    } catch {
      return false;
    }
  }
  return true;
}
