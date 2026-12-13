// What a provider does, for tests only: encrypts a compact JWE to a public JWK. RSA-OAEP* and ECDH-ES*
// through jose; ML-KEM direct and +KW (draft-ietf-jose-pqc-kem-05 as iya-sts writes it) with
// @noble/post-quantum, @noble/hashes and WebCrypto. The library itself encrypts nothing.
import { CompactEncrypt, importJWK } from 'jose';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const ML = { 'ML-KEM-512': ml_kem512, 'ML-KEM-768': ml_kem768, 'ML-KEM-1024': ml_kem1024 };
const KW = { 'ML-KEM-512+A128KW': ['ML-KEM-512', 16], 'ML-KEM-768+A192KW': ['ML-KEM-768', 24], 'ML-KEM-1024+A256KW': ['ML-KEM-1024', 32] };
const KEY = { A128GCM: 16, A192GCM: 24, A256GCM: 32 };
const b64 = (b) => Buffer.from(b).toString('base64url');
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const kdf = (ss, id, len) => kmac256(ss, Buffer.concat([u32(id.length), Buffer.from(id), u32(len * 8)]), { dkLen: len, personalization: new Uint8Array(0) });

/**
 * @param {string|Uint8Array} plaintext
 * @param {Record<string, any>} jwk the recipient's public JWK
 * @param {string} alg
 * @param {string} [enc]
 * @param {Record<string, any>} [extra] more protected header members
 */
export async function encryptJwe(plaintext, jwk, alg, enc = 'A256GCM', extra = {}) {
  const data = typeof plaintext === 'string' ? new TextEncoder().encode(plaintext) : plaintext;
  if (!alg.startsWith('ML-KEM')) {
    return new CompactEncrypt(data).setProtectedHeader({ alg, enc, ...(jwk.kid ? { kid: jwk.kid } : {}), ...extra }).encrypt(await importJWK(jwk, alg));
  }
  const [base, kw] = KW[alg] ?? [alg, 0];
  const { cipherText, sharedSecret } = ML[base].encapsulate(Buffer.from(jwk.pub, 'base64url'));
  const header = { alg, enc, ek: b64(cipherText), ...(jwk.kid ? { kid: jwk.kid } : {}), ...extra };
  const subtle = globalThis.crypto.subtle;
  let cek;
  let encryptedKey = new Uint8Array(0);
  if (kw) {
    cek = crypto.getRandomValues(new Uint8Array(KEY[enc]));
    const kek = await subtle.importKey('raw', kdf(sharedSecret, alg, kw), 'AES-KW', false, ['wrapKey']);
    const raw = await subtle.importKey('raw', cek, { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']);
    encryptedKey = new Uint8Array(await subtle.wrapKey('raw', raw, kek, 'AES-KW'));
  } else {
    cek = kdf(sharedSecret, enc, KEY[enc]);
  }
  const h = b64(JSON.stringify(header));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const k = await subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const sealed = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: Buffer.from(h), tagLength: 128 }, k, data));
  return [h, b64(encryptedKey), b64(iv), b64(sealed.subarray(0, -16)), b64(sealed.subarray(-16))].join('.');
}
