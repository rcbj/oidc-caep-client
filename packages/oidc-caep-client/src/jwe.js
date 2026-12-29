// Decrypting a compact JWE (RFC 7516) that the provider encrypted to this client: an ID token, a
// signed UserInfo response. This is the wrapper above the two JOSE providers; who opens each algorithm
// is its row in `src/algorithm-table.js`:
//
//   jose's compactDecrypt (`src/providers/standard.js`, WebCrypto): RSA-OAEP, RSA-OAEP-256 (RFC 7518
//     section 4.3), RSA keys of 2048 bits or more; ECDH-ES, ECDH-ES+A128KW/A192KW/A256KW (RFC 7518
//     section 4.6) with a P-256, P-384, P-521 or X25519 key (X25519 where WebCrypto has it); and their
//     content.
//   this library's own code (`src/providers/iya/jwe.js`), for what jose does not do yet:
//     ECDH-ES* with an X448 key, and with an X25519 key where WebCrypto has no X25519;
//     ML-KEM-512/768/1024 direct and ML-KEM-512+A128KW, -768+A192KW, -1024+A256KW
//       (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: header `ek`, KMAC256 key derivation);
//     HPKE-0, 1, 2, 3, 5, 7, 8, 10, 12, 14, 15, 16 Integrated and their -KE forms
//       (draft-ietf-jose-hpke-encrypt-22, RFC 9180, draft-ietf-hpke-pq; X-Wing, MLKEM768-P256,
//       MLKEM1024-P384 and pure ML-KEM).
//   NOT HPKE-4, HPKE-6, HPKE-9, HPKE-11, HPKE-13 (and -KE): their AEAD is ChaCha20-Poly1305, which
//   WebCrypto lacks; this library takes no ChaCha dependency for them.
// Content: A128GCM, A192GCM, A256GCM; A128CBC-HS256, A192CBC-HS384, A256CBC-HS512 only when the
// caller opts in (`allowCbc`). `RSA1_5`, `dir`, symmetric key wrap, PBES2 and `zip` are refused.
//
// Everything that is policy is here, above both providers, and is the same whichever one runs: the
// header is parsed and refused here (zip, crit, an alg or enc not allowed, CBC without allowCbc),
// every segment is strict base64url, the keys are chosen here (by type, curve, use and kid), RSA keys
// under 2048 bits and an ephemeral key that is not a public key on the recipient's curve are refused
// here, and every failure after the header is parsed (a wrong key, a bad tag, a malformed key or
// ciphertext) is the one error JWE_DECRYPT_FAILED (code `jwe_decryption_failed`), so the answer
// reveals nothing about where, or in which provider, it failed.

import { algorithmRow, algorithmsFor, providerFor } from './algorithm-table.js';
import { ValidationError } from './errors.js';
import { b64u, canonicalJwk, failed, JWE_DECRYPT_FAILED, PRIVATE_MEMBERS, refuse } from './jwe-common.js';
import * as iya from './providers/iya/jwe.js';
import * as standard from './providers/standard.js';
import { base64url } from './util.js';

export { JWE_DECRYPT_FAILED };

const { CURVES, ECDH_KW, HPKE, ML_KEM_ALGS, curve, ecPublicRaw, expandHybrid, hpkeBase, hpkeKey, mlKemKeygen } = iya;

const subtle = () => globalThis.crypto.subtle;
const utf8 = new TextEncoder();
const ascii = (s) => utf8.encode(s);
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

const ENCS = {
  A128GCM: { kind: 'gcm', key: 16 },
  A192GCM: { kind: 'gcm', key: 24 },
  A256GCM: { kind: 'gcm', key: 32 },
  'A128CBC-HS256': { kind: 'cbc', key: 32, hash: 'SHA-256' },
  'A192CBC-HS384': { kind: 'cbc', key: 48, hash: 'SHA-384' },
  'A256CBC-HS512': { kind: 'cbc', key: 64, hash: 'SHA-512' },
};
/** The content encryption algorithms (`enc`) this module opens; the CBC ones only with `allowCbc`. */
export const SUPPORTED_JWE_ENCS = Object.freeze(Object.keys(ENCS));
export const GCM_JWE_ENCS = Object.freeze(['A128GCM', 'A192GCM', 'A256GCM']);

/** The HPKE suites iya-sts has that this library does not open (ChaCha20-Poly1305 AEAD), Integrated and -KE. */
export const UNSUPPORTED_HPKE_ALGS = Object.freeze(['HPKE-4', 'HPKE-6', 'HPKE-9', 'HPKE-9-KE', 'HPKE-11', 'HPKE-11-KE', 'HPKE-13', 'HPKE-13-KE']);

// ---------------------------------------------------------------------------------------------
// The algorithms

const RSA_ALGS = { 'RSA-OAEP': 'SHA-1', 'RSA-OAEP-256': 'SHA-256' };

/** The bit length of an RSA modulus. */
function rsaBits(n) {
  let i = 0;
  while (i < n.length && n[i] === 0) i++;
  return i === n.length ? 0 : (n.length - i) * 8 - (Math.clz32(n[i]) - 24);
}

/** Every key management algorithm (`alg`) this module opens: the table's `jwe-alg` rows. */
export const SUPPORTED_JWE_ALGS = Object.freeze(algorithmsFor('jwe-alg'));

/** The post-quantum ones: offered by iya-sts only with `keys.offerKemEncryption` on. */
export const PQ_JWE_ALGS = Object.freeze(SUPPORTED_JWE_ALGS.filter((a) => a.startsWith('ML-KEM') || /^HPKE-(8|9|1\d)(-KE)?$/.test(a)));

/** Whether a JWK is the key type a JWE alg needs. */
function keyFits(alg, jwk) {
  if (!jwk || typeof jwk !== 'object') return false;
  // Every key member is strict base64url, whichever provider will use the key.
  if (!canonicalJwk(jwk)) return false;
  if (jwk.use !== undefined && jwk.use !== 'enc') return false;
  if (RSA_ALGS[alg]) return jwk.kty === 'RSA' && (jwk.alg === undefined || jwk.alg === alg);
  if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    return ((jwk.kty === 'EC' && !!CURVES[jwk.crv]) || (jwk.kty === 'OKP' && (jwk.crv === 'X25519' || jwk.crv === 'X448')))
      && (jwk.alg === undefined || jwk.alg === alg);
  }
  // An AKP key serves exactly its own alg (an ML-KEM-768 key does not serve ML-KEM-768+A192KW).
  if (ML_KEM_ALGS[alg]) return jwk.kty === 'AKP' && jwk.alg === alg;
  const h = hpkeBase(alg);
  if (h) {
    const kem = HPKE[h.base].kem;
    if (kem.kind === 'dh-ec') return jwk.kty === 'EC' && jwk.crv === kem.crv && (jwk.alg === undefined || jwk.alg === alg);
    if (kem.kind === 'dh-x') return jwk.kty === 'OKP' && jwk.crv === kem.crv && (jwk.alg === undefined || jwk.alg === alg);
    return jwk.kty === 'AKP' && jwk.alg === alg;
  }
  return false;
}

/** Whether a token is a compact JWE (five segments) rather than a JWS. */
export const isCompactJwe = (token) => typeof token === 'string' && token.split('.').length === 5;

/**
 * @typedef {object} JweDecryptOptions
 * @property {readonly string[]} [algorithms] The key management algorithms to accept. Default: all of `SUPPORTED_JWE_ALGS`.
 * @property {readonly string[]} [encryptions] The content encryption algorithms to accept. Default: the GCM ones.
 * @property {boolean} [allowCbc] Accept A128CBC-HS256, A192CBC-HS384 and A256CBC-HS512 (off by default; iya-sts's crypto.allowCbcJwe).
 * @property {string} [what] What is decrypted, for messages: `the ID token`.
 */

/**
 * Decrypts a compact JWE with one of this client's private encryption keys (JWKs with `d` or `priv`).
 * The `kid`, when present and matching, narrows the keys tried; otherwise every key that fits the alg
 * is tried. Unsupported or refused algorithms are named (code `jwe_not_supported`); every other
 * failure is {@link JWE_DECRYPT_FAILED} (code `jwe_decryption_failed`, the reason in `cause` at most).
 * @param {string} token
 * @param {readonly Record<string, any>[]} keys
 * @param {JweDecryptOptions} [options]
 * @returns {Promise<{ header: Record<string, any>, plaintext: Uint8Array, kid?: string }>}
 */
export async function decryptCompactJwe(token, keys, options = {}) {
  const what = options.what ?? 'the token';
  if (typeof token !== 'string') throw refuse(`${what} is not a compact JWE`);
  const parts = token.split('.');
  if (parts.length !== 5) throw refuse(`${what} is not a compact JWE`);
  const [h, ek, ivs, cts, tags] = parts;
  let header;
  try {
    header = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b64u(h)));
  } catch {
    throw refuse(`${what}'s JWE header is not JSON`);
  }
  if (!header || typeof header !== 'object' || Array.isArray(header)) throw refuse(`${what}'s JWE header is not a JSON object`);
  const alg = typeof header.alg === 'string' ? header.alg : '';
  if (header.zip !== undefined) throw refuse(`${what} is compressed (zip), which this client refuses`);
  if (header.crit !== undefined) throw refuse(`${what}'s JWE header has a crit member this client does not understand`);
  const accepted = options.algorithms ?? SUPPORTED_JWE_ALGS;
  if (!SUPPORTED_JWE_ALGS.includes(alg) || !accepted.includes(alg)) {
    throw refuse(`${what} is encrypted with ${alg || '(no alg)'}, which this client does not decrypt`);
  }
  const hp = hpkeBase(alg);
  const integrated = !!hp && !hp.ke;
  let content;
  if (integrated) {
    if (header.enc !== undefined) throw refuse(`${what} uses integrated ${alg}, which has no enc`);
  } else {
    const enc = typeof header.enc === 'string' ? header.enc : '';
    const encs = options.encryptions ?? (options.allowCbc ? SUPPORTED_JWE_ENCS : GCM_JWE_ENCS);
    content = Object.hasOwn(ENCS, enc) ? ENCS[enc] : undefined;
    if (content?.kind === 'cbc' && !options.allowCbc) throw refuse(`${what} uses ${enc}; CBC content encryption is accepted only with allowCbc`);
    if (!content || !encs.includes(enc)) throw refuse(`${what}'s content is encrypted with ${enc || '(no enc)'}, which this client does not decrypt`);
  }
  const fitting = (keys ?? []).filter((k) => keyFits(alg, k));
  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  const byKid = kid ? fitting.filter((k) => k.kid === kid) : [];
  const candidates = byKid.length ? byKid : fitting;
  if (!candidates.length) throw failed();
  const aad = ascii(h);
  const encryptedKey = b64u(ek);
  const iv = b64u(ivs);
  const ciphertext = b64u(cts);
  const tag = b64u(tags);
  let last;
  for (const jwk of candidates) {
    try {
      const plaintext = await openWith(alg, header, jwk, content, encryptedKey, iv, ciphertext, tag, aad, token);
      return { header, plaintext, ...(jwk.kid ? { kid: jwk.kid } : {}) };
    } catch (err) {
      last = err;
    }
  }
  throw failed(last);
}

/**
 * The ephemeral public key of an ECDH-ES JWE: a public key (no private member) of the recipient key's type
 * and curve, of the curve's size. Checked here for both providers, so jose and this library's X448 code
 * see only an epk this client would have accepted before.
 */
function checkEpk(jwk, epk) {
  if (!epk || typeof epk !== 'object' || Array.isArray(epk)) throw failed();
  for (const m of PRIVATE_MEMBERS) if (m in epk) throw failed();
  if (jwk.kty === 'EC') {
    if (epk.kty !== 'EC' || epk.crv !== jwk.crv || !CURVES[jwk.crv]) throw failed();
    const size = CURVES[jwk.crv].size;
    if (b64u(epk.x).length !== size || b64u(epk.y).length !== size) throw failed();
    return;
  }
  if (jwk.kty === 'OKP' && (jwk.crv === 'X25519' || jwk.crv === 'X448')) {
    if (epk.kty !== 'OKP' || epk.crv !== jwk.crv) throw failed();
    b64u(epk.x);
    return;
  }
  throw failed();
}

async function openWith(alg, header, jwk, content, encryptedKey, iv, ciphertext, tag, aad, token) {
  if (RSA_ALGS[alg] && rsaBits(b64u(jwk.n)) < 2048) throw failed();
  if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    checkEpk(jwk, header.epk);
    // PartyUInfo and PartyVInfo are strict base64url too, whichever provider derives the key.
    if (header.apu !== undefined) b64u(header.apu);
    if (header.apv !== undefined) b64u(header.apv);
  }
  // X25519's row is jose's where WebCrypto has X25519 and this library's own where it does not.
  const webCrypto = algorithmRow('jwe-alg', alg, jwk.crv)?.otherwise ? await standard.webCryptoHas(jwk.crv) : false;
  if (providerFor('jwe-alg', alg, jwk.crv, { webCrypto }) === 'standard') {
    // The enc is pinned to the header's, which the wrapper has already allowed.
    return standard.decrypt(token, jwk, alg, String(header.enc));
  }
  return iya.decrypt(alg, header, jwk, content, encryptedKey, iv, ciphertext, tag, aad);
}

// ---------------------------------------------------------------------------------------------
// This client's encryption keys

/**
 * The public half of a private encryption JWK: what goes in the client's registered `jwks`.
 * @param {Record<string, any>} jwk
 * @returns {Record<string, any>}
 */
export function publicEncryptionJwk(jwk) {
  /** @type {Record<string, any>} */
  const out = { kty: jwk.kty };
  for (const [k, v] of Object.entries(jwk)) if (!PRIVATE_MEMBERS.includes(k) && k !== 'ext' && k !== 'key_ops') out[k] = v;
  return out;
}

/**
 * A new private encryption key for one JWE alg, with its public JWK. RSA-OAEP* make RSA-3072;
 * ECDH-ES* P-256; HPKE-0..7 their suite's curve; ML-KEM-* and HPKE-8..16 an AKP key bound to the alg.
 * The private JWK is plain data (EXTRACTABLE): keep it where the page keeps its secrets, or
 * generate it fresh per session.
 * @param {string} alg
 * @param {string} [kid]
 * @returns {Promise<{ privateJwk: Record<string, any>, publicJwk: Record<string, any> }>}
 */
export async function generateEncryptionKey(alg, kid) {
  if (!SUPPORTED_JWE_ALGS.includes(alg)) throw refuse(`${alg} is not a JWE algorithm this client decrypts`);
  /** @type {Record<string, any>} */
  let priv;
  const hp = hpkeBase(alg);
  const ec = async (crv) => {
    const c = await curve(crv);
    const d = c.utils.randomSecretKey();
    const p = c.getPublicKey(d, false);
    const size = CURVES[crv].size;
    return { kty: 'EC', crv, x: base64url(p.subarray(1, 1 + size)), y: base64url(p.subarray(1 + size)), d: base64url(d) };
  };
  const okp = async (crv) => {
    const c = await curve(crv);
    const d = c.utils.randomSecretKey();
    return { kty: 'OKP', crv, x: base64url(c.getPublicKey(d)), d: base64url(d) };
  };
  const mlKem = async (name) => {
    const { seed, publicKey } = await mlKemKeygen(name);
    return { kty: 'AKP', pub: base64url(publicKey), priv: base64url(seed) };
  };
  if (RSA_ALGS[alg]) {
    const pair = await subtle().generateKey({ name: 'RSA-OAEP', modulusLength: 3072, publicExponent: Uint8Array.of(1, 0, 1), hash: RSA_ALGS[alg] }, true, ['decrypt', 'encrypt']);
    priv = /** @type {Record<string, any>} */ (await subtle().exportKey('jwk', /** @type {CryptoKey} */ (pair.privateKey)));
    priv.alg = alg;
  } else if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    priv = await ec('P-256');
  } else if (ML_KEM_ALGS[alg]) {
    priv = { ...(await mlKem(ML_KEM_ALGS[alg].ml)), alg };
  } else {
    const kem = HPKE[hp.base].kem;
    if (kem.kind === 'dh-ec') priv = await ec(kem.crv);
    else if (kem.kind === 'dh-x') priv = await okp(kem.crv);
    else if (kem.kind === 'ml-kem') priv = await mlKem(kem.ml);
    else {
      const seed = crypto.getRandomValues(new Uint8Array(32));
      const { ml, tradPub } = await expandHybrid(kem, seed);
      priv = { kty: 'AKP', pub: base64url(concat(ml.publicKey, tradPub)), priv: base64url(seed) };
    }
    priv.alg = alg;
  }
  delete priv.ext;
  delete priv.key_ops;
  priv.use = 'enc';
  priv.kid = kid ?? `enc-${alg.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${base64url(crypto.getRandomValues(new Uint8Array(6)))}`;
  await checkEncryptionKey(priv);
  return { privateJwk: priv, publicJwk: publicEncryptionJwk(priv) };
}

/**
 * Checks a private encryption JWK before use: it must hold a private key whose public half equals
 * the published one; RSA at least 2048 bits. Throws a ValidationError naming the key; returns the
 * algs it serves.
 * @param {Record<string, any>} jwk
 * @returns {Promise<string[]>}
 */
export async function checkEncryptionKey(jwk) {
  const name = jwk?.kid ? `encryption key ${jwk.kid}` : 'an encryption key';
  const bad = (message) => new ValidationError(message, { code: 'invalid_encryption_key' });
  if (!jwk || typeof jwk !== 'object') throw bad(`${name} is not a JWK`);
  if (jwk.use !== undefined && jwk.use !== 'enc') throw bad(`${name} has use ${String(jwk.use)}, not enc`);
  if (!canonicalJwk(jwk)) throw bad(`${name} has a member that is not strict base64url`);
  try {
    if (jwk.kty === 'RSA') {
      const bits = rsaBits(b64u(jwk.n));
      if (bits < 2048) throw bad(`${name} is RSA-${bits}; at least 2048 bits are required`);
      const { alg: _a, use: _u, key_ops: _k, ext: _e, ...rest } = jwk;
      await subtle().importKey('jwk', { ...rest, alg: 'RSA-OAEP-256', ext: false }, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    } else if (jwk.kty === 'EC' || jwk.kty === 'OKP') {
      if (jwk.kty === 'OKP' && jwk.crv !== 'X25519' && jwk.crv !== 'X448') throw bad(`${name} is an OKP ${String(jwk.crv)} key, not X25519 or X448`);
      if (jwk.kty === 'EC' && !CURVES[jwk.crv]) throw bad(`${name} is on ${String(jwk.crv)}; P-256, P-384 or P-521 is required`);
      const d = b64u(jwk.d);
      if (jwk.kty === 'EC') {
        const p = await ecPublicRaw(jwk.crv, d);
        const size = CURVES[jwk.crv].size;
        if (!equal(p.subarray(1, 1 + size), b64u(jwk.x)) || !equal(p.subarray(1 + size), b64u(jwk.y))) throw bad(`${name}'s public key does not match its private key`);
      } else if (!equal((await curve(jwk.crv)).getPublicKey(d), b64u(jwk.x))) {
        throw bad(`${name}'s public key does not match its private key`);
      }
    } else if (jwk.kty === 'AKP') {
      const alg = String(jwk.alg ?? '');
      if (!keyFits(alg, jwk)) throw bad(`${name} is an AKP key whose alg ${alg || '(none)'} is not a KEM this client decrypts`);
      let pub;
      if (ML_KEM_ALGS[alg]) {
        const seed = b64u(jwk.priv);
        if (seed.length !== 64) throw failed();
        pub = (await mlKemKeygen(ML_KEM_ALGS[alg].ml, seed)).publicKey;
      } else {
        pub = (await hpkeKey(hpkeBase(alg).base, jwk)).pub;
      }
      if (jwk.pub !== undefined && !equal(pub, b64u(jwk.pub))) throw bad(`${name}'s pub does not match its private key`);
    } else {
      throw bad(`${name} has kty ${String(jwk.kty)}`);
    }
  } catch (err) {
    if (err instanceof ValidationError && err.code === 'invalid_encryption_key') throw err;
    throw bad(`${name} could not be read`);
  }
  return SUPPORTED_JWE_ALGS.filter((alg) => keyFits(alg, jwk));
}
