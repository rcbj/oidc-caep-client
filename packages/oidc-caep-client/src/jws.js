import { base64url, decodeProtectedHeader, errors, jwtVerify, UnsecuredJWT } from 'jose';

/**
 * JWT verification for every algorithm in `ASYMMETRIC_JWS_ALGS`.
 *
 * jose verifies what WebCrypto offers in every browser: RS*, PS*, ES256/384/512, `Ed25519` and `EdDSA` with an
 * Ed25519 key. Those tokens go to jose's `jwtVerify` unchanged. The others are verified here:
 *
 * - ES256K (RFC 8812) and `EdDSA` with an Ed448 key (RFC 8037) with @noble/curves;
 * - ML-DSA-44/65/87 (FIPS 204, RFC 9964 AKP keys) and SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s (FIPS 205), pure,
 *   empty context, with @noble/post-quantum;
 * - the composite ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs (-07, and the two -03 kept), whose
 *   ML-DSA half uses @noble/post-quantum and whose ECDSA P-256/P-384 or Ed25519 half uses WebCrypto (Ed448 uses
 *   @noble/curves). Both halves must verify. ECDSA halves are accepted in the -07 form (0x04 point, DER signature)
 *   and the -03 form (x || y, r || s).
 *
 * The noble modules are imported on first use, so a bundler splits them out and a page that only ever sees
 * RS256 never loads them. Errors are jose's own classes, so callers map them the same way whichever path ran.
 * Claims are checked by jose (`UnsecuredJWT.decode` on the verified payload) with the same options.
 */

/** Verified by jose's jwtVerify as they are. `EdDSA` goes there too when the key is Ed25519. */
const JOSE_ALGS = new Set(['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'Ed25519']);

const ML_DSA = {
  'ML-DSA-44': { name: 'ml_dsa44', pub: 1312, sig: 2420 },
  'ML-DSA-65': { name: 'ml_dsa65', pub: 1952, sig: 3309 },
  'ML-DSA-87': { name: 'ml_dsa87', pub: 2592, sig: 4627 },
};
const SLH_DSA = {
  'SLH-DSA-SHA2-128s': 'slh_dsa_sha2_128s',
  'SLH-DSA-SHAKE-128s': 'slh_dsa_shake_128s',
};
const P256 = { kind: 'ecdsa', curve: 'P-256', hash: 'SHA-256', field: 32 };
const P384 = { kind: 'ecdsa', curve: 'P-384', hash: 'SHA-384', field: 48 };
const ED25519 = { kind: 'ed25519', pub: 32, sig: 64 };
const ED448 = { kind: 'ed448', pub: 57, sig: 114 };
const COMPOSITES = {
  'ML-DSA-44-ES256': { ml: 'ML-DSA-44', trad: P256, ph: 'SHA-256', label: 'COMPSIG-MLDSA44-ECDSA-P256-SHA256' },
  'ML-DSA-65-ES256': { ml: 'ML-DSA-65', trad: P256, ph: 'SHA-512', label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512' },
  'ML-DSA-65-ES384': { ml: 'ML-DSA-65', trad: P384, ph: 'SHA-512', label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512' },
  'ML-DSA-87-ES384': { ml: 'ML-DSA-87', trad: P384, ph: 'SHA-512', label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512' },
  'ML-DSA-44-Ed25519': { ml: 'ML-DSA-44', trad: ED25519, ph: 'SHA-512', label: 'COMPSIG-MLDSA44-Ed25519-SHA512' },
  'ML-DSA-65-Ed25519': { ml: 'ML-DSA-65', trad: ED25519, ph: 'SHA-512', label: 'COMPSIG-MLDSA65-Ed25519-SHA512' },
  'ML-DSA-87-Ed448': { ml: 'ML-DSA-87', trad: ED448, ph: 'SHAKE256', label: 'COMPSIG-MLDSA87-Ed448-SHAKE256' },
};
/** "CompositeAlgorithmSignatures2025" (draft-ietf-jose-pq-composite-sigs, RFC 10073). */
const COMPOSITE_PREFIX = 'CompositeAlgorithmSignatures2025';

/** Algorithms verified in this module rather than by jose. */
const OWN_ALGS = new Set(['ES256K', 'EdDSA', ...Object.keys(ML_DSA), ...Object.keys(SLH_DSA), ...Object.keys(COMPOSITES)]);

const NONE_HEADER = base64url.encode(JSON.stringify({ alg: 'none' }));
const utf8 = new TextEncoder();

/**
 * Lazily imported modules. A failed import is not cached, so a later token can try again.
 * @template T
 * @param {() => Promise<T>} load
 * @param {string} pkg
 * @returns {() => Promise<T>}
 */
function lazy(load, pkg) {
  /** @type {Promise<T>|undefined} */
  let pending;
  return () => {
    pending ??= load().catch((cause) => {
      pending = undefined;
      throw new errors.JOSENotSupported(`${pkg} could not be loaded: ${cause?.message ?? cause}`, { cause });
    });
    return pending;
  };
}
const mlDsa = lazy(() => import('@noble/post-quantum/ml-dsa.js'), '@noble/post-quantum');
const slhDsa = lazy(() => import('@noble/post-quantum/slh-dsa.js'), '@noble/post-quantum');
const ed448 = lazy(() => import('@noble/curves/ed448.js'), '@noble/curves');
const secp256k1 = lazy(() => import('@noble/curves/secp256k1.js'), '@noble/curves');
const sha3 = lazy(() => import('@noble/hashes/sha3.js'), '@noble/hashes');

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
  const { alg } = header;
  if (typeof alg !== 'string' || !OWN_ALGS.has(alg)) return jwtVerify(token, keySource, options);
  if (options.algorithms && !options.algorithms.includes(alg)) {
    throw new errors.JOSEAlgNotAllowed('"alg" (Algorithm) Header Parameter value not allowed');
  }
  if (header.crit !== undefined) throw new errors.JWSInvalid('Extension Header Parameter "crit" is not supported');
  if (header.b64 !== undefined) throw new errors.JWSInvalid('The "b64" Header Parameter is not supported');

  const keys = await selectKeys(keySource, header);
  // EdDSA with Ed25519 keys only: jose's own path, unchanged.
  if (alg === 'EdDSA' && keys.every((k) => k.crv === 'Ed25519')) return jwtVerify(token, keySource, options);

  const signature = decodeSegment(parts[2], 'signature');
  const input = utf8.encode(`${parts[0]}.${parts[1]}`);
  let verified = false;
  for (const jwk of keys) {
    if (await verifySignature(alg, jwk, input, signature)) {
      verified = true;
      break;
    }
  }
  if (!verified) throw new errors.JWSSignatureVerificationFailed();

  const { typ, algorithms, ...claimOptions } = options;
  if (typ !== undefined && (typeof header.typ !== 'string' || normalizeTyp(header.typ) !== normalizeTyp(typ))) {
    throw new errors.JWTClaimValidationFailed('unexpected "typ" JWT header value', {}, 'typ', 'check_failed');
  }
  // The signature is good: jose checks the claims (exp, nbf, iat, iss, aud, required claims…) exactly as
  // jwtVerify would, with the same error classes.
  const { payload } = UnsecuredJWT.decode(`${NONE_HEADER}.${parts[1]}.`, claimOptions);
  return { payload, protectedHeader: header };
}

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

/** @param {unknown} value */
function decodeKeyMember(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) return undefined;
  try {
    return base64url.decode(value);
  } catch {
    return undefined;
  }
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

/**
 * @param {string} alg
 * @param {Record<string, any>} jwk
 * @param {Uint8Array} input the JWS signing input
 * @param {Uint8Array} sig
 * @returns {Promise<boolean>}
 */
async function verifySignature(alg, jwk, input, sig) {
  if (alg === 'ES256K') {
    const x = decodeKeyMember(jwk.x);
    const y = decodeKeyMember(jwk.y);
    if (x?.length !== 32 || y?.length !== 32 || sig.length !== 64) return false;
    const { secp256k1: curve } = await secp256k1();
    // RFC 8812 does not require low-S, so a high-S signature is accepted as other JOSE verifiers do.
    return attempt(() => curve.verify(sig, input, concat(Uint8Array.of(4), x, y), { prehash: true, lowS: false, format: 'compact' }));
  }
  if (alg === 'EdDSA') {
    const x = decodeKeyMember(jwk.x);
    const curve = jwk.crv === 'Ed448' ? ED448 : ED25519;
    if (x?.length !== curve.pub) return false;
    return verifyEdDsa(curve, x, sig, input);
  }
  const pub = decodeKeyMember(jwk.pub);
  if (!pub) return false;
  if (ML_DSA[alg]) {
    const p = ML_DSA[alg];
    if (pub.length !== p.pub || sig.length !== p.sig) return false;
    const mod = await mlDsa();
    return attempt(() => mod[p.name].verify(sig, input, pub));
  }
  if (SLH_DSA[alg]) {
    if (pub.length !== 32 || sig.length !== 7856) return false;
    const mod = await slhDsa();
    return attempt(() => mod[SLH_DSA[alg]].verify(sig, input, pub));
  }
  return verifyComposite(COMPOSITES[alg], pub, sig, input);
}

/**
 * @param {typeof COMPOSITES[keyof typeof COMPOSITES]} c
 * @param {Uint8Array} pub
 * @param {Uint8Array} sig
 * @param {Uint8Array} input
 */
async function verifyComposite(c, pub, sig, input) {
  const ml = ML_DSA[c.ml];
  if (pub.length <= ml.pub || sig.length <= ml.sig) return false;
  const tradPub = pub.subarray(ml.pub);
  const tradSig = sig.subarray(ml.sig);
  const t = c.trad;
  if (t.kind === 'ecdsa') {
    const f = t.field;
    const pubOk = tradPub.length === 2 * f || (tradPub.length === 2 * f + 1 && tradPub[0] === 4);
    if (!pubOk || tradSig.length < 8 || tradSig.length > 2 * f + 8) return false;
  } else if (tradPub.length !== t.pub || tradSig.length !== t.sig) {
    return false;
  }

  const label = utf8.encode(c.label);
  const m = concat(utf8.encode(COMPOSITE_PREFIX), label, Uint8Array.of(0), await prehash(c.ph, input));
  const mod = await mlDsa();
  // The ML-DSA half is signed with the Label as its FIPS 204 context string.
  const mlOk = attempt(() => mod[ml.name].verify(sig.subarray(0, ml.sig), m, pub.subarray(0, ml.pub), { context: label }));
  if (!mlOk) return false;
  if (t.kind === 'ecdsa') {
    const point = tradPub.length === 2 * t.field ? concat(Uint8Array.of(4), tradPub) : tradPub;
    const der = derToRaw(tradSig, t.field);
    if (der && (await verifyEcdsa(t, point, der, m))) return true;
    return tradSig.length === 2 * t.field && verifyEcdsa(t, point, tradSig, m);
  }
  return verifyEdDsa(t, tradPub, tradSig, m);
}

/**
 * @param {string} ph
 * @param {Uint8Array} input
 */
async function prehash(ph, input) {
  if (ph === 'SHAKE256') {
    const { shake256 } = await sha3();
    return shake256(input, { dkLen: 64 });
  }
  return new Uint8Array(await crypto.subtle.digest(ph, /** @type {BufferSource} */ (input)));
}

/**
 * ECDSA through WebCrypto: the signature is the raw r || s WebCrypto expects.
 * @param {{ curve: string, hash: string }} t
 * @param {Uint8Array} point 0x04 || x || y
 * @param {Uint8Array} rawSig
 * @param {Uint8Array} data
 */
async function verifyEcdsa(t, point, rawSig, data) {
  try {
    const key = await crypto.subtle.importKey('raw', /** @type {BufferSource} */ (point), { name: 'ECDSA', namedCurve: t.curve }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'ECDSA', hash: t.hash }, key, /** @type {BufferSource} */ (rawSig), /** @type {BufferSource} */ (data));
  } catch {
    return false;
  }
}

/**
 * PureEdDSA (RFC 8032): Ed25519 through WebCrypto, Ed448 (empty context) with @noble/curves.
 * @param {{ kind: string, sig: number }} curve
 * @param {Uint8Array} pub
 * @param {Uint8Array} sig
 * @param {Uint8Array} data
 */
async function verifyEdDsa(curve, pub, sig, data) {
  if (sig.length !== curve.sig) return false;
  if (curve.kind === 'ed448') {
    const { ed448: ed } = await ed448();
    return attempt(() => ed.verify(sig, data, pub));
  }
  try {
    const key = await crypto.subtle.importKey('raw', /** @type {BufferSource} */ (pub), { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, /** @type {BufferSource} */ (sig), /** @type {BufferSource} */ (data));
  } catch {
    return false;
  }
}

/**
 * A DER Ecdsa-Sig-Value (RFC 3279) as fixed-width r || s, or undefined when it is not strict DER.
 * @param {Uint8Array} der
 * @param {number} field
 */
function derToRaw(der, field) {
  let i = 0;
  if (der[i++] !== 0x30) return undefined;
  let len = der[i++];
  if (len === 0x81) {
    len = der[i++];
    if (len === undefined || len < 0x80) return undefined;
  } else if (len === undefined || len >= 0x80) {
    return undefined;
  }
  if (i + len !== der.length) return undefined;
  const out = new Uint8Array(2 * field);
  for (let n = 0; n < 2; n++) {
    if (der[i++] !== 0x02) return undefined;
    const l = der[i++];
    if (l === undefined || l === 0 || l >= 0x80 || i + l > der.length) return undefined;
    let v = der.subarray(i, i + l);
    i += l;
    if (v[0] & 0x80) return undefined; // negative
    if (v.length > 1 && v[0] === 0 && !(v[1] & 0x80)) return undefined; // not minimal
    if (v[0] === 0) v = v.subarray(1);
    if (v.length > field) return undefined;
    out.set(v, n * field + field - v.length);
  }
  return i === der.length ? out : undefined;
}

/** @param {() => boolean} fn */
function attempt(fn) {
  try {
    return fn() === true;
  } catch {
    return false;
  }
}

/** @param {...Uint8Array} arrays */
function concat(...arrays) {
  const out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0));
  let at = 0;
  for (const a of arrays) {
    out.set(a, at);
    at += a.length;
  }
  return out;
}
