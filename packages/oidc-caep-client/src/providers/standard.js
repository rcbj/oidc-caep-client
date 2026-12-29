import { compactDecrypt, createLocalJWKSet, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT } from 'jose';

/**
 * The `standard` JOSE provider: jose (^6.3.1) on the runtime's WebCrypto, for every row of
 * `src/algorithm-table.js` whose provider is `standard`. It is the one module that calls jose's
 * cryptographic operations; the wrappers call it, and `src/providers/iya/` is the same interface for the
 * algorithms jose does not do yet.
 *
 * The JOSE provider interface, which both adapters offer for the rows routed to them:
 *
 * - verify: a compact JWS JWT (here, jose's `jwtVerify`, which also checks the claims; the iya adapter
 *   verifies one signature with one key, and the wrapper checks the claims with jose's `UnsecuredJWT`);
 * - decrypt: a compact JWE with one private JWK, the `alg` and `enc` already allowed by the wrapper;
 * - sign: a DPoP proof's JWS;
 * - key import and generation.
 *
 * Nothing here is policy. The wrappers have already refused what the library refuses, chosen the keys and
 * pinned the one `alg` and `enc` jose may accept, so jose's own allow-lists are narrowed to exactly that.
 */

/** @typedef {Record<string, any>} Jwk */

/**
 * Verifies a JWT with jose: header, signature, key selection from the JWK Set, and the claims.
 * @param {string} token
 * @param {any} keySource a jose JWK Set function
 * @param {Record<string, any>} options jose's JWTVerifyOptions
 * @returns {Promise<{ payload: Record<string, any>, protectedHeader: Record<string, any> }>}
 */
export function verifyJwt(token, keySource, options) {
  return jwtVerify(token, keySource, options);
}

/**
 * Decrypts a compact JWE with one private JWK. Any failure is thrown as jose threw it; the wrapper turns
 * every one into its single decryption error.
 * @param {string} token
 * @param {Jwk} jwk the private key (the wrapper has checked it fits `alg`)
 * @param {string} alg
 * @param {string} enc
 * @returns {Promise<Uint8Array>}
 */
export async function decrypt(token, jwk, alg, enc) {
  // The JWK's own alg, use and key_ops are the wrapper's to judge (it already has); WebCrypto would
  // refuse an import whose key_ops do not name the operation jose asks for.
  const { alg: _alg, use: _use, key_ops: _ops, ext: _ext, ...material } = jwk;
  const key = await importJWK(material, alg);
  const { plaintext } = await compactDecrypt(token, key, { keyManagementAlgorithms: [alg], contentEncryptionAlgorithms: [enc] });
  return plaintext;
}

/**
 * Signs a JWT with a WebCrypto private key.
 * @param {Record<string, any>} header the protected header (its `alg` is the key's)
 * @param {Record<string, any>} claims
 * @param {CryptoKey} privateKey
 * @returns {Promise<string>}
 */
export function sign(header, claims, privateKey) {
  return new SignJWT(claims).setProtectedHeader(/** @type {any} */ (header)).setIssuedAt().sign(privateKey);
}

/**
 * A WebCrypto key pair for a JWS algorithm.
 * @param {string} alg
 * @param {{ extractable?: boolean, modulusLength?: number }} [options]
 */
export function generateSigningKey(alg, options) {
  return generateKeyPair(alg, options);
}

/**
 * A JWK as a key for `alg`.
 * @param {Jwk} jwk
 * @param {string} alg
 * @param {{ extractable?: boolean }} [options]
 */
export function importKey(jwk, alg, options) {
  return importJWK(jwk, alg, options);
}

/**
 * A jose JWK Set function over a JWK Set held in memory.
 * @param {{ keys: Jwk[] }} jwks
 */
export function localKeySet(jwks) {
  return createLocalJWKSet(/** @type {any} */ (jwks));
}

/** @param {CryptoKey} key */
export function exportKey(key) {
  return exportJWK(key);
}

/**
 * Whether this runtime's WebCrypto has an algorithm jose does only through it and that not every
 * supported browser offers (ML-DSA, X25519). Asked
 * once per algorithm and remembered for the life of the page: the promise is stored before it settles, so
 * concurrent first calls share one probe. The probe imports a public key (for ML-DSA any octets of the
 * right length are one), which costs no key generation, signature or key agreement.
 * @param {string} alg
 * @returns {Promise<boolean>}
 */
export function webCryptoHas(alg) {
  let known = PROBES.get(alg);
  if (!known) {
    const size = ML_DSA_PUBLIC[alg];
    if (alg === 'X25519') {
      // The X25519 base point (u = 9) as a public key: an import costs no key agreement.
      const u = new Uint8Array(32);
      u[0] = 9;
      known = globalThis.crypto.subtle.importKey('raw', u, { name: 'X25519' }, false, []).then(() => true, () => false);
    } else {
      known = size === undefined
        ? Promise.resolve(false)
        : globalThis.crypto.subtle.importKey('raw-public', new Uint8Array(size), { name: alg }, false, ['verify'])
          .then(() => true, () => false);
    }
    PROBES.set(alg, known);
  }
  return known;
}

/**
 * For tests only, never called by the library: sets what `webCryptoHas(alg)` answers from now on, so a
 * test can take the route a browser without that algorithm takes. `undefined` asks WebCrypto again.
 * @param {string} alg
 * @param {boolean|undefined} answer
 * @internal
 */
export function setWebCryptoAnswerForTests(alg, answer) {
  if (answer === undefined) PROBES.delete(alg);
  else PROBES.set(alg, Promise.resolve(answer));
}

const ML_DSA_PUBLIC = /** @type {Record<string, number>} */ ({ 'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592 });
/** @type {Map<string, Promise<boolean>>} */
const PROBES = new Map();
