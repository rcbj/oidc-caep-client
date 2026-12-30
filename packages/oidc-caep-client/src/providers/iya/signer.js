// The `iya` JWS signer: signing a DPoP proof with the algorithms of iya-sts's DPoP verifier
// (sig-interop-vectors/OUTBOUND_SPEC.md) whose rows in `src/algorithm-table.js` are `iya`, because
// browsers' WebCrypto has no such algorithm: ES256K (@noble/curves secp256k1), ML-DSA-44/65/87 and
// SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s (@noble/post-quantum; pure, empty context), and the composite
// ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs in their -07 encoding (DER ECDSA half, 0x04
// point). Their keys are held as bytes in this page's memory and are always EXTRACTABLE: script in the
// page can read them. A non-extractable key needs WebCrypto, which is jose's (`src/providers/standard.js`):
// ES256, ES384, ES512, PS256/384/512, RS256/384/512 and EdDSA with Ed25519. This file was `src/signer.js`.
//
// EdDSA with Ed448 is not offered for DPoP: iya-sts refuses it until rcbj/iya-sts#2708.

import { base64url as b64 } from 'jose';
import { base64url } from '../../util.js';

/** Signed by jose through WebCrypto (non-extractable keys possible): the `standard` jws-sign rows. */
export const WEBCRYPTO_ALGS = Object.freeze(['ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512', 'RS256', 'RS384', 'RS512', 'EdDSA']);
const ML_DSA = {
  'ML-DSA-44': { name: 'ml_dsa44', pub: 1312 },
  'ML-DSA-65': { name: 'ml_dsa65', pub: 1952 },
  'ML-DSA-87': { name: 'ml_dsa87', pub: 2592 },
};
const SLH_DSA = { 'SLH-DSA-SHA2-128s': 'slh_dsa_sha2_128s', 'SLH-DSA-SHAKE-128s': 'slh_dsa_shake_128s' };
const P256 = { kind: 'ecdsa', mod: 'nist', name: 'p256', priv: 32, hash: 'SHA-256' };
const P384 = { kind: 'ecdsa', mod: 'nist', name: 'p384', priv: 48, hash: 'SHA-384' };
const ED25519 = { kind: 'eddsa', mod: 'ed25519', name: 'ed25519', priv: 32 };
const ED448 = { kind: 'eddsa', mod: 'ed448', name: 'ed448', priv: 57 };
const COMPOSITES = {
  'ML-DSA-44-ES256': { ml: 'ML-DSA-44', trad: P256, ph: 'SHA-256', label: 'COMPSIG-MLDSA44-ECDSA-P256-SHA256' },
  'ML-DSA-65-ES256': { ml: 'ML-DSA-65', trad: P256, ph: 'SHA-512', label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512' },
  'ML-DSA-65-ES384': { ml: 'ML-DSA-65', trad: P384, ph: 'SHA-512', label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512' },
  'ML-DSA-87-ES384': { ml: 'ML-DSA-87', trad: P384, ph: 'SHA-512', label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512' },
  'ML-DSA-44-Ed25519': { ml: 'ML-DSA-44', trad: ED25519, ph: 'SHA-512', label: 'COMPSIG-MLDSA44-Ed25519-SHA512' },
  'ML-DSA-65-Ed25519': { ml: 'ML-DSA-65', trad: ED25519, ph: 'SHA-512', label: 'COMPSIG-MLDSA65-Ed25519-SHA512' },
  'ML-DSA-87-Ed448': { ml: 'ML-DSA-87', trad: ED448, ph: 'SHAKE256', label: 'COMPSIG-MLDSA87-Ed448-SHAKE256' },
};
const COMPOSITE_PREFIX = 'CompositeAlgorithmSignatures2025';
/** Held as bytes (always extractable). */
export const BYTE_KEY_ALGS = Object.freeze(['ES256K', ...Object.keys(ML_DSA), ...Object.keys(SLH_DSA), ...Object.keys(COMPOSITES)]);
/** The post-quantum ones among them. */
export const PQ_SIGNING_ALGS = Object.freeze(BYTE_KEY_ALGS.filter((a) => a !== 'ES256K'));
/** Every algorithm a DPoP key can sign with. */
export const SIGNING_ALGS = Object.freeze([...WEBCRYPTO_ALGS, ...BYTE_KEY_ALGS]);

const utf8 = new TextEncoder();
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};
const load = {
  mlDsa: () => import('@noble/post-quantum/ml-dsa.js'),
  slhDsa: () => import('@noble/post-quantum/slh-dsa.js'),
  nist: () => import('@noble/curves/nist.js'),
  ed25519: () => import('@noble/curves/ed25519.js'),
  ed448: () => import('@noble/curves/ed448.js'),
  secp256k1: () => import('@noble/curves/secp256k1.js'),
  sha3: () => import('@noble/hashes/sha3.js'),
};

/**
 * The secret bytes and public JWK of a byte-held key, from its secret: ES256K the 32-octet scalar;
 * ML-DSA the 32-octet seed; SLH-DSA the 64-octet secret key (SK.seed || SK.prf || PK.seed || PK.root,
 * as RFC 9964's `priv`); a composite the ML-DSA seed then the traditional private key.
 * @param {string} alg
 * @param {Uint8Array} [secret] generated when absent
 * @returns {Promise<{ secret: Uint8Array, publicJwk: Record<string, string> }>}
 */
export async function byteKey(alg, secret) {
  if (alg === 'ES256K') {
    const { secp256k1 } = await load.secp256k1();
    const sk = secret ?? secp256k1.utils.randomSecretKey();
    const point = secp256k1.getPublicKey(sk, false);
    return { secret: sk, publicJwk: { kty: 'EC', crv: 'secp256k1', x: base64url(point.subarray(1, 33)), y: base64url(point.subarray(33)) } };
  }
  if (ML_DSA[alg]) {
    const mod = await load.mlDsa();
    const seed = secret ?? crypto.getRandomValues(new Uint8Array(32));
    const { publicKey } = mod[ML_DSA[alg].name].keygen(seed);
    return { secret: seed, publicJwk: { kty: 'AKP', alg, pub: base64url(publicKey) } };
  }
  if (SLH_DSA[alg]) {
    const mod = await load.slhDsa();
    const impl = mod[SLH_DSA[alg]];
    if (!secret) {
      const { secretKey } = impl.keygen();
      secret = secretKey;
    }
    if (secret.length !== 64) throw new TypeError(`an ${alg} secret key is 64 octets`);
    return { secret, publicJwk: { kty: 'AKP', alg, pub: base64url(secret.subarray(32)) } };
  }
  const c = COMPOSITES[alg];
  if (!c) throw new TypeError(`${alg} is not an algorithm this library signs with`);
  const mod = await load.mlDsa();
  const t = c.trad;
  const curve = (await load[t.mod]())[t.name];
  const sk = secret ?? concat(crypto.getRandomValues(new Uint8Array(32)), t.kind === 'ecdsa' ? curve.utils.randomSecretKey() : crypto.getRandomValues(new Uint8Array(t.priv)));
  if (sk.length !== 32 + t.priv) throw new TypeError(`an ${alg} secret key is ${32 + t.priv} octets`);
  const { publicKey: mlPub } = mod[ML_DSA[c.ml].name].keygen(sk.subarray(0, 32));
  const tradPub = t.kind === 'ecdsa' ? curve.getPublicKey(sk.subarray(32), false) : curve.getPublicKey(sk.subarray(32));
  return { secret: sk, publicJwk: { kty: 'AKP', alg, pub: base64url(concat(mlPub, tradPub)) } };
}

/**
 * Signs the JWS signing input with a byte-held key.
 * @param {string} alg
 * @param {Uint8Array} secret
 * @param {Uint8Array} input
 * @returns {Promise<Uint8Array>}
 */
export async function signBytes(alg, secret, input) {
  if (alg === 'ES256K') {
    const { secp256k1 } = await load.secp256k1();
    return secp256k1.sign(input, secret, { prehash: true, format: 'compact' });
  }
  if (ML_DSA[alg]) {
    const mod = await load.mlDsa();
    const impl = mod[ML_DSA[alg].name];
    return impl.sign(input, impl.keygen(secret).secretKey);
  }
  if (SLH_DSA[alg]) {
    const mod = await load.slhDsa();
    return mod[SLH_DSA[alg]].sign(input, secret);
  }
  const c = COMPOSITES[alg];
  const label = utf8.encode(c.label);
  let ph;
  if (c.ph === 'SHAKE256') ph = (await load.sha3()).shake256(input, { dkLen: 64 });
  else ph = new Uint8Array(await crypto.subtle.digest(c.ph, input));
  const m = concat(utf8.encode(COMPOSITE_PREFIX), label, Uint8Array.of(0), ph);
  const mod = await load.mlDsa();
  const ml = mod[ML_DSA[c.ml].name];
  // The ML-DSA half is signed with the Label as its FIPS 204 context string.
  const mlSig = ml.sign(m, ml.keygen(secret.subarray(0, 32)).secretKey, { context: label });
  const t = c.trad;
  const curve = (await load[t.mod]())[t.name];
  const tradSig = t.kind === 'ecdsa'
    ? curve.sign(m, secret.subarray(32), { prehash: true, format: 'der' })
    : curve.sign(m, secret.subarray(32));
  return concat(mlSig, tradSig);
}

/**
 * RFC 7638 SHA-256 thumbprint of a public JWK: EC `crv kty x y`, RSA `e kty n`, OKP `crv kty x`,
 * AKP (RFC 9964) `alg kty pub`.
 * @param {Record<string, string>} jwk
 */
export async function jwkThumbprint(jwk) {
  const members = { EC: ['crv', 'kty', 'x', 'y'], RSA: ['e', 'kty', 'n'], OKP: ['crv', 'kty', 'x'], AKP: ['alg', 'kty', 'pub'] }[jwk.kty];
  if (!members) throw new TypeError(`no thumbprint for a ${jwk.kty} key`);
  const json = `{${members.map((m) => `${JSON.stringify(m)}:${JSON.stringify(jwk[m])}`).join(',')}}`;
  return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8.encode(json))));
}

/**
 * A compact JWS over `payload` with a byte-held key.
 * @param {Record<string, unknown>} header
 * @param {Record<string, unknown>} payload
 * @param {string} alg
 * @param {Uint8Array} secret
 */
export async function signCompact(header, payload, alg, secret) {
  const input = `${b64.encode(JSON.stringify(header))}.${b64.encode(JSON.stringify(payload))}`;
  const sig = await signBytes(alg, secret, utf8.encode(input));
  return `${input}.${base64url(sig)}`;
}
