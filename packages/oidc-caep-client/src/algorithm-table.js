/**
 * THE ALGORITHM TABLE: the one place this library chooses who does the cryptography for a JOSE algorithm.
 *
 * - `standard` is [jose](https://github.com/panva/jose) (^6.3.1) on the runtime's WebCrypto: it parses and
 *   verifies the JWS (`jwtVerify`), decrypts the JWE (`compactDecrypt`), signs the DPoP proof (`SignJWT`)
 *   and imports the keys (`importJWK`). `src/providers/standard.js`.
 * - `iya` is this library's own code, kept for the algorithms jose does not do yet, behind the same
 *   wrapper: `src/providers/iya/`. Each such row says, in `expected`, what has to happen (in jose, in a
 *   specification, in browsers' WebCrypto) before it can move. Moving one is changing its `provider` here,
 *   and `test/algorithm-table.test.js` lists every `iya` row, so that edit is one checklist item.
 *
 * jose has no plugin interface, so the wrappers (`src/jws.js`, `src/jwe.js`, `src/dpop.js`) look the
 * protected header's `alg` (and, where it matters, the key's curve) up here BEFORE calling either provider.
 * Everything that is policy stays in the wrappers, above both providers: the allow-lists, the refusals
 * (`none`, HMAC, `RSA1_5`, `dir`, symmetric key wrap, PBES2, `zip`, `crit`), CBC only with `allowCbcJwe`,
 * RSA keys of 2048 bits or more, key selection, the one uniform JWE error and the `at_hash` table.
 *
 * Columns: `use` (`jws-verify`, `jws-sign` for DPoP proofs, `jwe-alg`, `jwe-enc`), `alg`, `key` (the curve,
 * when the provider depends on it), `provider`, and `otherwise` for ML-DSA verification and X25519 ECDH-ES:
 * the provider used where the runtime's WebCrypto lacks the algorithm (ML-DSA: today most browsers, while
 * Chromium 155 and Node.js 24.7 have it; X25519: browsers before Chromium 133 and the Firefox and Safari
 * releases without it). Each is asked of WebCrypto once per page (`webCryptoHas`).
 */

/** @typedef {'standard'|'iya'} Provider */
/**
 * @typedef {object} AlgorithmRow
 * @property {'jws-verify'|'jws-sign'|'jwe-alg'|'jwe-enc'} use
 * @property {string} alg
 * @property {string} [key] the key's curve, when it decides the provider
 * @property {Provider} provider
 * @property {Provider} [otherwise] where WebCrypto lacks the algorithm (ML-DSA verification, X25519 ECDH-ES)
 * @property {string} [expected] for an `iya` row (or an `otherwise`): what has to ship before it moves
 */

const S = 'standard';
const I = 'iya';

const WAIT = {
  secp256k1: 'none announced: jose 6 does only what WebCrypto offers, and WebCrypto has no secp256k1',
  x25519: 'jose 6.3 already decrypts X25519 ECDH-ES through WebCrypto; this fallback goes when every supported browser has WebCrypto X25519 (Chromium 133+, and the Firefox and Safari releases that have it)',
  ed448: 'none announced: jose 6 dropped Ed448 and X448 because browsers\' WebCrypto lacks them; moves when they ship there',
  mlDsa: 'jose 6.3 already verifies ML-DSA (AKP keys) through WebCrypto; this fallback goes when every supported browser has WebCrypto ML-DSA',
  mlDsaSign: 'jose 6.3 signs ML-DSA with a WebCrypto key; moves when every supported browser has WebCrypto ML-DSA (the DPoP key then becomes non-extractable)',
  slhDsa: 'none announced: needs a JOSE registration for SLH-DSA and WebCrypto SLH-DSA',
  composite: 'none announced: waits for draft-ietf-jose-pq-composite-sigs to become an RFC',
  mlKem: 'none announced: waits for draft-ietf-jose-pqc-kem to become an RFC, and WebCrypto ML-KEM',
  hpke: 'none announced: waits for draft-ietf-jose-hpke-encrypt to become an RFC, and WebCrypto HPKE',
};

const CLASSIC_JWS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'];
const ML_DSA = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
const SLH_DSA = ['SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s'];
const COMPOSITES = ['ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448'];
const ML_KEM = ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024', 'ML-KEM-512+A128KW', 'ML-KEM-768+A192KW', 'ML-KEM-1024+A256KW'];
const HPKE = ['HPKE-0', 'HPKE-1', 'HPKE-2', 'HPKE-3', 'HPKE-5', 'HPKE-7', 'HPKE-8', 'HPKE-10', 'HPKE-12', 'HPKE-14', 'HPKE-15', 'HPKE-16'];
const ECDH = ['ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW'];

/** @type {readonly AlgorithmRow[]} */
export const ALGORITHM_TABLE = Object.freeze(/** @type {AlgorithmRow[]} */ ([
  // JWS verification: ID tokens, signed UserInfo, Security Event Tokens.
  ...CLASSIC_JWS.map((alg) => ({ use: 'jws-verify', alg, provider: S })),
  { use: 'jws-verify', alg: 'ES256K', provider: I, expected: WAIT.secp256k1 },
  { use: 'jws-verify', alg: 'EdDSA', key: 'Ed25519', provider: S },
  { use: 'jws-verify', alg: 'EdDSA', key: 'Ed448', provider: I, expected: WAIT.ed448 },
  { use: 'jws-verify', alg: 'Ed25519', provider: S },
  ...ML_DSA.map((alg) => ({ use: 'jws-verify', alg, provider: S, otherwise: I, expected: WAIT.mlDsa })),
  ...SLH_DSA.map((alg) => ({ use: 'jws-verify', alg, provider: I, expected: WAIT.slhDsa })),
  ...COMPOSITES.map((alg) => ({ use: 'jws-verify', alg, provider: I, expected: WAIT.composite })),

  // JWS signing: DPoP proofs, in DPOP_ALGS's order of preference (the WebCrypto ones first). EdDSA is
  // signed with Ed25519 only: iya-sts refuses Ed448 for DPoP until rcbj/iya-sts#2708.
  ...['ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512', 'RS256', 'RS384', 'RS512', 'EdDSA']
    .map((alg) => ({ use: 'jws-sign', alg, provider: S })),
  { use: 'jws-sign', alg: 'ES256K', provider: I, expected: WAIT.secp256k1 },
  ...ML_DSA.map((alg) => ({ use: 'jws-sign', alg, provider: I, expected: WAIT.mlDsaSign })),
  ...SLH_DSA.map((alg) => ({ use: 'jws-sign', alg, provider: I, expected: WAIT.slhDsa })),
  ...COMPOSITES.map((alg) => ({ use: 'jws-sign', alg, provider: I, expected: WAIT.composite })),

  // JWE key management.
  { use: 'jwe-alg', alg: 'RSA-OAEP', provider: S },
  { use: 'jwe-alg', alg: 'RSA-OAEP-256', provider: S },
  ...ECDH.flatMap((alg) => [
    ...['P-256', 'P-384', 'P-521'].map((key) => ({ use: 'jwe-alg', alg, key, provider: S })),
    { use: 'jwe-alg', alg, key: 'X25519', provider: S, otherwise: I, expected: WAIT.x25519 },
    { use: 'jwe-alg', alg, key: 'X448', provider: I, expected: WAIT.ed448 },
  ]),
  ...ML_KEM.map((alg) => ({ use: 'jwe-alg', alg, provider: I, expected: WAIT.mlKem })),
  ...[...HPKE, ...HPKE.map((alg) => `${alg}-KE`)].map((alg) => ({ use: 'jwe-alg', alg, provider: I, expected: WAIT.hpke })),

  // JWE content encryption. jose opens the content of a JWE whose key management is a `standard` row; an
  // `iya` key management row opens its own content, because jose has no call that opens content under a
  // key it did not derive itself.
  ...['A128GCM', 'A192GCM', 'A256GCM', 'A128CBC-HS256', 'A192CBC-HS384', 'A256CBC-HS512']
    .map((alg) => ({ use: 'jwe-enc', alg, provider: S })),
]));

/** @type {Map<string, AlgorithmRow>} */
const INDEX = new Map(ALGORITHM_TABLE.map((row) => [`${row.use} ${row.alg} ${row.key ?? ''}`, row]));

/**
 * The row for an algorithm, or undefined when the table has none (the algorithm is not supported).
 * @param {AlgorithmRow['use']} use
 * @param {string} alg
 * @param {string} [key] the key's curve, for the rows where it decides
 * @returns {AlgorithmRow|undefined}
 */
export function algorithmRow(use, alg, key) {
  return INDEX.get(`${use} ${alg} ${key ?? ''}`) ?? INDEX.get(`${use} ${alg} `);
}

/**
 * Who does `alg` with a key on `key` (its `crv`, where that decides).
 * @param {AlgorithmRow['use']} use
 * @param {string} alg
 * @param {string} [key]
 * @param {{ webCrypto?: boolean }} [runtime] whether the runtime's WebCrypto has the algorithm (ML-DSA)
 * @returns {Provider|undefined}
 */
export function providerFor(use, alg, key, runtime = {}) {
  const row = algorithmRow(use, alg, key);
  if (!row) return undefined;
  if (row.otherwise && runtime.webCrypto !== true) return row.otherwise;
  return row.provider;
}

/** Every algorithm of one `use`, each once, in the table's order. @param {AlgorithmRow['use']} use */
export function algorithmsFor(use) {
  return [...new Set(ALGORITHM_TABLE.filter((row) => row.use === use).map((row) => row.alg))];
}
