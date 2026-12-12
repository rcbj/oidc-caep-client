/**
 * Asymmetric JWS algorithms this library can verify, in browsers and Node.js.
 *
 * jose (WebCrypto) verifies RS*, PS*, ES256/384/512, `Ed25519`, and `EdDSA` with an Ed25519 key. The rest,
 * which browsers' WebCrypto does not offer, are verified by `jws.js` with @noble/curves (ES256K, `EdDSA` with
 * an Ed448 key) and @noble/post-quantum (ML-DSA, SLH-DSA, and the ML-DSA half of the composites), imported
 * only when a token needs them. `EdDSA` covers both curves; the key's `crv` decides.
 */
export const ASYMMETRIC_JWS_ALGS = Object.freeze([
  'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'ES256K', 'EdDSA', 'Ed25519',
  'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s',
  'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384',
  'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448',
]);

/**
 * ID token algorithms this library can verify. A public client has no secret, so HS* (MACed with the
 * client secret) is not among them.
 */
export const SUPPORTED_ID_TOKEN_ALGS = ASYMMETRIC_JWS_ALGS;
