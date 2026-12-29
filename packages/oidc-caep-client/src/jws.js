import { base64url, decodeProtectedHeader, errors, UnsecuredJWT } from 'jose';
import { algorithmRow, providerFor } from './algorithm-table.js';
import * as iya from './providers/iya/jws.js';
import * as standard from './providers/standard.js';

/**
 * JWT verification for every algorithm in `ASYMMETRIC_JWS_ALGS`: the wrapper above the two JOSE providers.
 *
 * The provider of each algorithm is its row in `src/algorithm-table.js`. A `standard` row goes to jose's
 * `jwtVerify` unchanged (RS*, PS*, ES256/384/512, `Ed25519`, `EdDSA` with an Ed25519 key, and ML-DSA where the
 * runtime's WebCrypto has it), so jose parses the header, refuses `crit`, applies the allow-list, chooses the
 * key and checks the claims. jose has no plugin interface, so an `iya` row is dispatched here, on the
 * protected header's `alg`, before jose is called: this module parses and refuses as jose would, chooses the
 * key from the JWK Set, has `src/providers/iya/jws.js` check the signature, and then lets jose check the
 * claims (`UnsecuredJWT.decode` on the verified payload) with the same options. Errors are jose's own classes,
 * so callers map them the same way whichever provider ran.
 */

const NONE_HEADER = base64url.encode(JSON.stringify({ alg: 'none' }));
const utf8 = new TextEncoder();

/**
 * Verifies a compact JWS JWT and its claims: a drop-in for jose's `jwtVerify` with a JWK Set from
 * `createRemoteJWKSet` (or `createLocalJWKSet`), covering every algorithm in `ASYMMETRIC_JWS_ALGS`.
 * @param {string} token
 * @param {any} keySource a jose JWK Set function (it has `jwks()`)
 * @param {Record<string, any> & { algorithms?: string[], typ?: string }} [options] jose's JWTVerifyOptions
 * @returns {Promise<{ payload: Record<string, any>, protectedHeader: Record<string, any> }>}
 */
export async function verifyJwt(token, keySource, options = {}) {
  if (typeof token !== 'string') throw new errors.JWSInvalid('Compact JWS must be a string');
  const parts = token.split('.');
  if (parts.length !== 3) throw new errors.JWSInvalid('Invalid Compact JWS');
  let header;
  try {
    header = decodeProtectedHeader(token);
  } catch (cause) {
    throw new errors.JWSInvalid('JWS Protected Header is invalid', { cause });
  }
  // Every segment is strict base64url (RFC 7515 section 2), whichever provider verifies it.
  decodeSegment(parts[0], 'header');
  decodeSegment(parts[1], 'payload');
  const signature = decodeSegment(parts[2], 'signature');
  const { alg } = header;
  // An alg the table does not have (none, HS*, anything unknown) is jose's to refuse, as it always was.
  if (typeof alg !== 'string') return viaJose(token, keySource, options);
  // ML-DSA's row is jose's where WebCrypto has ML-DSA and iya's where it does not.
  const webCrypto = algorithmRow('jws-verify', alg)?.otherwise ? await standard.webCryptoHas(alg) : false;
  // EdDSA's provider depends on the key's curve; every other alg has one provider.
  if (alg !== 'EdDSA' && providerFor('jws-verify', alg, undefined, { webCrypto }) !== 'iya') {
    return viaJose(token, keySource, options);
  }
  if (options.algorithms && !options.algorithms.includes(alg)) {
    throw new errors.JOSEAlgNotAllowed('"alg" (Algorithm) Header Parameter value not allowed');
  }
  if (header.crit !== undefined) throw new errors.JWSInvalid('Extension Header Parameter "crit" is not supported');
  if (header.b64 !== undefined) throw new errors.JWSInvalid('The "b64" Header Parameter is not supported');

  const keys = await selectKeys(keySource, header);
  const own = keys.filter((k) => providerFor('jws-verify', alg, k.crv) === 'iya');
  // EdDSA with Ed25519 keys only: jose's own path, unchanged.
  if (!own.length) return viaJose(token, keySource, options);

  const input = utf8.encode(`${parts[0]}.${parts[1]}`);
  let verified = false;
  for (const jwk of own) {
    if (await iya.verifySignature(alg, jwk, input, signature)) {
      verified = true;
      break;
    }
  }
  if (!verified) {
    // A JWK Set holding Ed25519 and Ed448 keys for one EdDSA token: the Ed25519 ones are jose's.
    if (own.length < keys.length) return viaJose(token, keySource, options);
    throw new errors.JWSSignatureVerificationFailed();
  }

  const { typ, algorithms, ...claimOptions } = options;
  if (typ !== undefined && (typeof header.typ !== 'string' || normalizeTyp(header.typ) !== normalizeTyp(typ))) {
    throw new errors.JWTClaimValidationFailed('unexpected "typ" JWT header value', {}, 'typ', 'check_failed');
  }
  // The signature is good: jose checks the claims (exp, nbf, iat, iss, aud, required claims…) exactly as
  // jwtVerify would, with the same error classes.
  const { payload } = UnsecuredJWT.decode(`${NONE_HEADER}.${parts[1]}.`, claimOptions);
  return { payload, protectedHeader: header };
}

/**
 * jose's jwtVerify, choosing only among the JWK Set members whose base64url members are strict, as
 * `selectKeys` does for the keys this module uses itself. jose takes no key filter, so it is handed a key
 * function: the caller's set is asked first (so a remote set loads, refreshes and cools down exactly as
 * before, and its own errors stand), and the key is then chosen from a local set of the strict members.
 * A member that is not strict is never used, and does not stop another member from being used.
 * @param {string} token
 * @param {any} keySource
 * @param {Record<string, any>} options
 */
function viaJose(token, keySource, options) {
  if (typeof keySource !== 'function' || typeof keySource.jwks !== 'function') return standard.verifyJwt(token, keySource, options);
  /** @param {any} protectedHeader @param {any} jws */
  const strictKeys = async (protectedHeader, jws) => {
    try {
      await keySource(protectedHeader, jws);
    } catch (err) {
      // Several members fit: the strict set below decides. One strict member is used; several still
      // refuse with this same error, as jose's own sets always have.
      if (!(err instanceof errors.JWKSMultipleMatchingKeys)) throw err;
    }
    return strictSet(keySource)(protectedHeader, jws);
  };
  return standard.verifyJwt(token, strictKeys, options);
}

/**
 * The strict members of a JWK Set, as a jose local set. Remembered per key source and rebuilt only when
 * the set's content changes, so imported keys are reused as jose's own sets reuse them. Safe under
 * concurrent calls: each call reads one snapshot and builds or reuses one immutable set.
 * @param {any} keySource
 */
function strictSet(keySource) {
  const keys = (keySource.jwks()?.keys ?? []).filter((jwk) => jwk && typeof jwk === 'object' && canonicalKeyMembers(jwk));
  const json = JSON.stringify(keys);
  const held = STRICT_SETS.get(keySource);
  if (held?.json === json) return held.set;
  const set = standard.localKeySet({ keys });
  STRICT_SETS.set(keySource, { json, set });
  return set;
}

/** @type {WeakMap<object, { json: string, set: any }>} */
const STRICT_SETS = new WeakMap();

/**
 * Whether every base64url member of a JWK is strict base64url (no padding, nothing outside the alphabet,
 * no unused bits set).
 * @param {Record<string, any>} jwk
 */
function canonicalKeyMembers(jwk) {
  for (const m of KEY_MEMBERS) {
    const v = jwk[m];
    if (v === undefined) continue;
    if (typeof v !== 'string' || !/^[A-Za-z0-9_-]*$/.test(v) || v.length % 4 === 1) return false;
    try {
      if (base64url.encode(base64url.decode(v)) !== v) return false;
    } catch {
      return false;
    }
  }
  return true;
}

const KEY_MEMBERS = ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi', 'x', 'y', 'k', 'pub', 'priv'];

/** @param {string} typ */
function normalizeTyp(typ) {
  return typ.toLowerCase().replace(/^application\//, '');
}

/**
 * Strict base64url (RFC 7515 §2): no padding, nothing outside the alphabet, no unused bits set.
 * @param {string} value
 * @param {string} what
 */
function decodeSegment(value, what) {
  let bytes;
  try {
    if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new Error('not base64url');
    bytes = base64url.decode(value);
  } catch (cause) {
    throw new errors.JWSInvalid(`Failed to base64url decode the ${what}`, { cause });
  }
  if (base64url.encode(bytes) !== value) throw new errors.JWSInvalid(`The ${what} is not canonical base64url`);
  return bytes;
}

/**
 * Whether a JWK may verify `alg` (RFC 8725 §3.1: the key decides, not the token).
 * @param {Record<string, any>} jwk
 * @param {string} alg
 */
function keyFitsAlg(jwk, alg) {
  if (alg === 'ES256K') return jwk.kty === 'EC' && jwk.crv === 'secp256k1' && (jwk.alg === undefined || jwk.alg === alg);
  if (alg === 'EdDSA') return jwk.kty === 'OKP' && (jwk.crv === 'Ed25519' || jwk.crv === 'Ed448') && (jwk.alg === undefined || jwk.alg === alg);
  // An AKP key is bound to one algorithm (RFC 9964 §3): its alg is required and must match.
  return jwk.kty === 'AKP' && jwk.alg === alg && typeof jwk.pub === 'string';
}

/**
 * The JWK Set's keys that can verify this token: by kid when it has one, by key type, curve and alg, and by
 * use / key_ops. Loads the set when it is not loaded or stale, and reloads once on a miss unless jose's
 * cooldown says the set was fetched a moment ago, as jose's own remote set does.
 * @param {any} keySource
 * @param {Record<string, any>} header
 */
async function selectKeys(keySource, header) {
  if (typeof keySource?.jwks !== 'function') throw new TypeError('The key source must be a jose JSON Web Key Set');
  const { alg, kid } = header;
  if (kid !== undefined && typeof kid !== 'string') throw new errors.JWSInvalid('"kid" must be a string');
  const remote = typeof keySource.reload === 'function';
  /** @param {Record<string, any>} jwk */
  const usable = (jwk) => jwk && typeof jwk === 'object'
    && keyFitsAlg(jwk, alg)
    && canonicalKeyMembers(jwk)
    && (kid === undefined || jwk.kid === kid)
    && (jwk.use === undefined || jwk.use === 'sig')
    && (jwk.key_ops === undefined || (Array.isArray(jwk.key_ops) && jwk.key_ops.includes('verify')));
  const find = () => (keySource.jwks()?.keys ?? []).filter(usable);
  if (remote && (!keySource.jwks() || !keySource.fresh)) await keySource.reload();
  let found = find();
  if (!found.length && remote && !keySource.coolingDown) {
    await keySource.reload();
    found = find();
  }
  if (!found.length) throw new errors.JWKSNoMatchingKey();
  return found;
}

