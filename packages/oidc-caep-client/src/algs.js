import { algorithmsFor } from './algorithm-table.js';

/**
 * Asymmetric JWS algorithms this library can verify, in browsers and Node.js: the `jws-verify` rows of
 * `src/algorithm-table.js`, which also says who verifies each one.
 *
 * jose (WebCrypto) verifies RS*, PS*, ES256/384/512, `Ed25519`, `EdDSA` with an Ed25519 key, and ML-DSA
 * where the runtime's WebCrypto has it. The rest, which browsers' WebCrypto does not offer, are verified by
 * this library's own code (`src/providers/iya/jws.js`) with @noble/curves (ES256K, `EdDSA` with an Ed448
 * key) and @noble/post-quantum (ML-DSA elsewhere, SLH-DSA, and the ML-DSA half of the composites), imported
 * only when a token needs them. `EdDSA` covers both curves; the key's `crv` decides.
 */
export const ASYMMETRIC_JWS_ALGS = Object.freeze(algorithmsFor('jws-verify'));

/**
 * ID token algorithms this library can verify. A public client has no secret, so HS* (MACed with the
 * client secret) is not among them.
 */
export const SUPPORTED_ID_TOKEN_ALGS = ASYMMETRIC_JWS_ALGS;
