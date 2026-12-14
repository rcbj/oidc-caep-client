// Decrypting a compact JWE (RFC 7516) that the provider encrypted to this client: an ID token, a
// signed UserInfo response. In the browser: WebCrypto for RSA-OAEP and AES (GCM, CBC, key wrap), and
// @noble/curves, @noble/hashes and @noble/post-quantum (already dependencies, imported lazily) for the
// rest.
//
// Key management:
//   RSA-OAEP, RSA-OAEP-256 (RFC 7518 section 4.3), RSA keys of 2048 bits or more;
//   ECDH-ES, ECDH-ES+A128KW/A192KW/A256KW (RFC 7518 section 4.6; P-256/384/521, X25519, X448);
//   ML-KEM-512/768/1024 direct and ML-KEM-512+A128KW, -768+A192KW, -1024+A256KW
//     (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: header `ek`, KMAC256 key derivation);
//   HPKE-0, 1, 2, 3, 5, 7, 8, 10, 12, 14, 15, 16 Integrated and their -KE forms
//     (draft-ietf-jose-hpke-encrypt-22, RFC 9180, draft-ietf-hpke-pq; X-Wing, MLKEM768-P256,
//     MLKEM1024-P384 and pure ML-KEM).
//   NOT HPKE-4, HPKE-6, HPKE-9, HPKE-11, HPKE-13 (and -KE): their AEAD is ChaCha20-Poly1305, which
//   WebCrypto lacks; this library takes no ChaCha dependency for them.
// Content: A128GCM, A192GCM, A256GCM; A128CBC-HS256, A192CBC-HS384, A256CBC-HS512 only when the
// caller opts in (`allowCbc`). `RSA1_5`, `dir`, symmetric key wrap, PBES2 and `zip` are refused.
//
// Every failure after the header is parsed (a wrong key, a bad tag, a malformed key or ciphertext)
// is the one error JWE_DECRYPT_FAILED (code `jwe_decryption_failed`), so the answer reveals nothing
// about where it failed.

import { ValidationError } from './errors.js';
import { base64url } from './util.js';

/** The one message every decryption failure carries. */
export const JWE_DECRYPT_FAILED = 'the JWE could not be decrypted';

const failed = (cause) => new ValidationError(JWE_DECRYPT_FAILED, { code: 'jwe_decryption_failed', ...(cause === undefined ? {} : { cause }) });
const refuse = (message) => new ValidationError(message, { code: 'jwe_not_supported' });

const subtle = () => globalThis.crypto.subtle;
const utf8 = new TextEncoder();
const ascii = (s) => utf8.encode(s);
const empty = new Uint8Array(0);

/** Strict base64url (RFC 7515 section 2). */
function b64u(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) throw failed();
  const bin = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  if (base64url(bytes) !== value) throw failed();
  return bytes;
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}
const u32 = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
const u16 = (n) => Uint8Array.of((n >>> 8) & 0xff, n & 0xff);
const lp32 = (x) => concat(u32(x.length), x);
const lp = (x) => concat(u16(x.length), x);
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

function lazy(load) {
  let pending;
  return () => {
    pending ??= load().catch((cause) => { pending = undefined; throw failed(cause); });
    return pending;
  };
}
const nobleNist = lazy(() => import('@noble/curves/nist.js'));
const nobleEd25519 = lazy(() => import('@noble/curves/ed25519.js'));
const nobleEd448 = lazy(() => import('@noble/curves/ed448.js'));
const nobleSha2 = lazy(() => import('@noble/hashes/sha2.js'));
const nobleSha3 = lazy(() => import('@noble/hashes/sha3.js'));
const nobleHmac = lazy(() => import('@noble/hashes/hmac.js'));
const nobleKmac = lazy(() => import('@noble/hashes/sha3-addons.js'));
const nobleMlKem = lazy(() => import('@noble/post-quantum/ml-kem.js'));

// ---------------------------------------------------------------------------------------------
// Content encryption (WebCrypto)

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

async function gcmOpen(key, iv, aad, sealed) {
  const k = await subtle().importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt']);
  return new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, sealed));
}

async function openContent(enc, cek, iv, ciphertext, tag, aad) {
  if (cek.length !== enc.key) throw failed();
  if (enc.kind === 'gcm') {
    if (iv.length !== 12 || tag.length !== 16) throw failed();
    return gcmOpen(cek, iv, aad, concat(ciphertext, tag));
  }
  // RFC 7518 section 5.2: MAC_KEY is the first half, ENC_KEY the second; the tag is the first half
  // of HMAC(AAD || IV || ciphertext || AL). The MAC is checked (in constant time, by WebCrypto's
  // verify) before anything is decrypted.
  const half = enc.key / 2;
  if (iv.length !== 16 || tag.length !== half) throw failed();
  const al = new Uint8Array(8);
  new DataView(al.buffer).setBigUint64(0, BigInt(aad.length) * 8n);
  const macKey = await subtle().importKey('raw', cek.subarray(0, half), { name: 'HMAC', hash: enc.hash }, false, ['sign']);
  const mac = new Uint8Array(await subtle().sign('HMAC', macKey, concat(aad, iv, ciphertext, al))).subarray(0, half);
  const checkKey = await subtle().importKey('raw', crypto.getRandomValues(new Uint8Array(32)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const [a, b] = await Promise.all([subtle().sign('HMAC', checkKey, mac), subtle().sign('HMAC', checkKey, tag)]);
  if (!equal(new Uint8Array(a), new Uint8Array(b))) throw failed();
  const encKey = await subtle().importKey('raw', cek.subarray(half), { name: 'AES-CBC' }, false, ['decrypt']);
  return new Uint8Array(await subtle().decrypt({ name: 'AES-CBC', iv }, encKey, ciphertext));
}

/** RFC 3394 AES key unwrap with WebCrypto: the unwrapped key comes out as raw bytes through HMAC. */
async function aesKwUnwrap(kek, wrapped) {
  if (wrapped.length < 24 || wrapped.length % 8 !== 0) throw failed();
  const k = await subtle().importKey('raw', kek, { name: 'AES-KW' }, false, ['unwrapKey']);
  const key = await subtle().unwrapKey('raw', wrapped, k, { name: 'AES-KW' }, { name: 'HMAC', hash: 'SHA-256', length: (wrapped.length - 8) * 8 }, true, ['sign']);
  return new Uint8Array(await subtle().exportKey('raw', key));
}

// ---------------------------------------------------------------------------------------------
// Curves (noble)

const CURVES = { 'P-256': { name: 'p256', size: 32 }, 'P-384': { name: 'p384', size: 48 }, 'P-521': { name: 'p521', size: 66 } };

async function curve(crv) {
  if (CURVES[crv]) return (await nobleNist())[CURVES[crv].name];
  if (crv === 'X25519') return (await nobleEd25519()).x25519;
  if (crv === 'X448') return (await nobleEd448()).x448;
  throw failed();
}

/** ECDH on a NIST curve: the shared x coordinate. The peer is an uncompressed point. */
async function ecdhRaw(crv, scalar, peer) {
  const c = CURVES[crv];
  if (!c || peer.length !== 2 * c.size + 1 || peer[0] !== 0x04 || scalar.length !== c.size) throw failed();
  return (await curve(crv)).getSharedSecret(scalar, peer, true).subarray(1);
}
async function ecPublicRaw(crv, scalar) {
  if (scalar.length !== CURVES[crv].size) throw failed();
  return (await curve(crv)).getPublicKey(scalar, false);
}
async function xdh(crv, priv, peer) {
  const z = (await curve(crv)).getSharedSecret(priv, peer);
  if (z.every((b) => b === 0)) throw failed();
  return z;
}

// ---------------------------------------------------------------------------------------------
// HPKE (RFC 9180; one-stage SHAKE256 KDF of draft-ietf-hpke-pq)

const KEMS = {
  P256: { kind: 'dh-ec', id: 0x0010, crv: 'P-256', hash: 'sha256', nsecret: 32 },
  P384: { kind: 'dh-ec', id: 0x0011, crv: 'P-384', hash: 'sha384', nsecret: 48 },
  P521: { kind: 'dh-ec', id: 0x0012, crv: 'P-521', hash: 'sha512', nsecret: 64 },
  X25519: { kind: 'dh-x', id: 0x0020, crv: 'X25519', hash: 'sha256', nsecret: 32, npk: 32 },
  X448: { kind: 'dh-x', id: 0x0021, crv: 'X448', hash: 'sha512', nsecret: 64, npk: 56 },
  MLKEM768P256: { kind: 'hybrid', id: 0x0050, ml: 'ml_kem768', mlCt: 1088, trad: 'P-256', label: ascii('MLKEM768-P256') },
  XWING: { kind: 'hybrid', id: 0x647a, ml: 'ml_kem768', mlCt: 1088, trad: 'X25519', label: Uint8Array.of(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c) },
  MLKEM1024P384: { kind: 'hybrid', id: 0x0051, ml: 'ml_kem1024', mlCt: 1568, trad: 'P-384', label: ascii('MLKEM1024-P384') },
  MLKEM512: { kind: 'ml-kem', id: 0x0040, ml: 'ml_kem512', ct: 768 },
  MLKEM768: { kind: 'ml-kem', id: 0x0041, ml: 'ml_kem768', ct: 1088 },
  MLKEM1024: { kind: 'ml-kem', id: 0x0042, ml: 'ml_kem1024', ct: 1568 },
};
const SHA256 = { id: 0x0001, hash: 'sha256', nh: 32 };
const SHA384 = { id: 0x0002, hash: 'sha384', nh: 48 };
const SHA512 = { id: 0x0003, hash: 'sha512', nh: 64 };
const SHAKE256 = { id: 0x0011, hash: 'shake256', nh: 64 };
const AES128 = { id: 0x0001, nk: 16 };
const AES256 = { id: 0x0002, nk: 32 };

const HPKE = {
  'HPKE-0': { kem: KEMS.P256, kdf: SHA256, aead: AES128 },
  'HPKE-1': { kem: KEMS.P384, kdf: SHA384, aead: AES256 },
  'HPKE-2': { kem: KEMS.P521, kdf: SHA512, aead: AES256 },
  'HPKE-3': { kem: KEMS.X25519, kdf: SHA256, aead: AES128 },
  'HPKE-5': { kem: KEMS.X448, kdf: SHA512, aead: AES256 },
  'HPKE-7': { kem: KEMS.P256, kdf: SHA256, aead: AES256 },
  'HPKE-8': { kem: KEMS.MLKEM768P256, kdf: SHAKE256, aead: AES256 },
  'HPKE-10': { kem: KEMS.XWING, kdf: SHAKE256, aead: AES256 },
  'HPKE-12': { kem: KEMS.MLKEM1024P384, kdf: SHAKE256, aead: AES256 },
  'HPKE-14': { kem: KEMS.MLKEM512, kdf: SHAKE256, aead: AES128 },
  'HPKE-15': { kem: KEMS.MLKEM768, kdf: SHAKE256, aead: AES256 },
  'HPKE-16': { kem: KEMS.MLKEM1024, kdf: SHAKE256, aead: AES256 },
};
/** The HPKE suites iya-sts has that this library does not open (ChaCha20-Poly1305 AEAD), Integrated and -KE. */
export const UNSUPPORTED_HPKE_ALGS = Object.freeze(['HPKE-4', 'HPKE-6', 'HPKE-9', 'HPKE-9-KE', 'HPKE-11', 'HPKE-11-KE', 'HPKE-13', 'HPKE-13-KE']);

const HPKE_V1 = ascii('HPKE-v1');

async function hashes() {
  const [{ sha256, sha384, sha512 }, { hmac }, { shake256, sha3_256 }] = await Promise.all([nobleSha2(), nobleHmac(), nobleSha3()]);
  const h = { sha256, sha384, sha512 };
  const extract = (hash, salt, ikm) => hmac(h[hash], salt.length ? salt : new Uint8Array(h[hash].outputLen), ikm);
  const expand = (hash, prk, info, length) => {
    const out = [];
    let t = empty;
    let have = 0;
    for (let i = 1; have < length; i++) {
      t = hmac(h[hash], prk, concat(t, info, Uint8Array.of(i)));
      out.push(t);
      have += t.length;
    }
    return concat(...out).subarray(0, length);
  };
  return {
    shake256, sha3_256,
    labeledExtract: (hash, suiteId, salt, label, ikm) => extract(hash, salt, concat(HPKE_V1, suiteId, ascii(label), ikm)),
    labeledExpand: (hash, suiteId, prk, label, info, length) => expand(hash, prk, concat(u16(length), HPKE_V1, suiteId, ascii(label), info), length),
    labeledDerive: (suiteId, ikm, label, context, length) => shake256(concat(ikm, HPKE_V1, suiteId, lp(ascii(label)), u16(length), context), { dkLen: length }),
  };
}

/** The hybrid KEM's ML-KEM key and traditional scalar, from the 32-octet private seed. */
async function expandHybrid(kem, seed) {
  if (seed.length !== 32) throw failed();
  const { shake256 } = await nobleSha3();
  const nseed = kem.trad === 'X25519' ? 32 : kem.trad === 'P-256' ? 128 : 48;
  const expanded = shake256(seed, { dkLen: 64 + nseed });
  const ml = (await nobleMlKem())[kem.ml].keygen(expanded.subarray(0, 64));
  const rest = expanded.subarray(64);
  if (kem.trad === 'X25519') return { ml, tradPriv: rest, tradPub: (await curve('X25519')).getPublicKey(rest) };
  // A scalar in [1, n - 1]: P-256 takes the first 32-octet window that is one; P-384 uses its 48 octets.
  const n = kem.trad === 'P-256'
    ? 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
    : 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
  const size = kem.trad === 'P-256' ? 32 : 48;
  for (let off = 0; off + size <= rest.length; off += size) {
    const window = rest.slice(off, off + size);
    const v = BigInt(`0x${hex(window)}`);
    if (v > 0n && v < n) return { ml, tradPriv: window, tradPub: await ecPublicRaw(kem.trad, window) };
  }
  throw failed();
}

/** The HPKE decapsulation key a private JWK holds for a suite: `{ suite, pub, decap(enc) }`. */
async function hpkeKey(base, jwk) {
  const suite = HPKE[base];
  const kem = suite.kem;
  const suiteKem = concat(ascii('KEM'), u16(kem.id));
  const h = await hashes();
  switch (kem.kind) {
    case 'dh-ec': {
      if (jwk.kty !== 'EC' || jwk.crv !== kem.crv) throw failed();
      const d = b64u(jwk.d);
      const pub = await ecPublicRaw(kem.crv, d);
      return {
        suite, pub, decap: async (enc) => {
          const dh = await ecdhRaw(kem.crv, d, enc);
          const prk = h.labeledExtract(kem.hash, suiteKem, empty, 'eae_prk', dh);
          return h.labeledExpand(kem.hash, suiteKem, prk, 'shared_secret', concat(enc, pub), kem.nsecret);
        },
      };
    }
    case 'dh-x': {
      if (jwk.kty !== 'OKP' || jwk.crv !== kem.crv) throw failed();
      const d = b64u(jwk.d);
      if (d.length !== kem.npk) throw failed();
      const pub = (await curve(kem.crv)).getPublicKey(d);
      return {
        suite, pub, decap: async (enc) => {
          if (enc.length !== kem.npk) throw failed();
          const dh = await xdh(kem.crv, d, enc);
          const prk = h.labeledExtract(kem.hash, suiteKem, empty, 'eae_prk', dh);
          return h.labeledExpand(kem.hash, suiteKem, prk, 'shared_secret', concat(enc, pub), kem.nsecret);
        },
      };
    }
    case 'ml-kem': {
      if (jwk.kty !== 'AKP') throw failed();
      const seed = b64u(jwk.priv);
      if (seed.length !== 64) throw failed();
      const impl = (await nobleMlKem())[kem.ml];
      const { publicKey, secretKey } = impl.keygen(seed);
      return { suite, pub: publicKey, decap: async (enc) => { if (enc.length !== kem.ct) throw failed(); return impl.decapsulate(enc, secretKey); } };
    }
    default: {
      if (jwk.kty !== 'AKP') throw failed();
      const { ml, tradPriv, tradPub } = await expandHybrid(kem, b64u(jwk.priv));
      const impl = (await nobleMlKem())[kem.ml];
      return {
        suite, pub: concat(ml.publicKey, tradPub), decap: async (enc) => {
          if (enc.length !== kem.mlCt + tradPub.length) throw failed();
          const ctM = enc.subarray(0, kem.mlCt);
          const ctT = enc.subarray(kem.mlCt);
          const ssM = impl.decapsulate(ctM, ml.secretKey);
          const ssT = kem.trad === 'X25519' ? await xdh('X25519', tradPriv, ctT) : await ecdhRaw(kem.trad, tradPriv, ctT);
          return h.sha3_256(concat(ssM, ssT, ctT, tradPub, kem.label));
        },
      };
    }
  }
}

/** RFC 9180 base-mode key schedule: the AEAD key and nonce for sequence 0. */
async function keySchedule(suite, sharedSecret, info) {
  const h = await hashes();
  const suiteId = concat(ascii('HPKE'), u16(suite.kem.id), u16(suite.kdf.id), u16(suite.aead.id));
  const nk = suite.aead.nk;
  const nn = 12;
  if (suite.kdf.hash === 'shake256') {
    const secrets = concat(lp(empty), lp(sharedSecret));
    const context = concat(Uint8Array.of(0), lp(empty), lp(info));
    const secret = h.labeledDerive(suiteId, secrets, 'secret', context, nk + nn + suite.kdf.nh);
    return { key: secret.slice(0, nk), nonce: secret.slice(nk, nk + nn) };
  }
  const hash = suite.kdf.hash;
  const pskIdHash = h.labeledExtract(hash, suiteId, empty, 'psk_id_hash', empty);
  const infoHash = h.labeledExtract(hash, suiteId, empty, 'info_hash', info);
  const context = concat(Uint8Array.of(0), pskIdHash, infoHash);
  const secret = h.labeledExtract(hash, suiteId, sharedSecret, 'secret', empty);
  return { key: h.labeledExpand(hash, suiteId, secret, 'key', context, nk), nonce: h.labeledExpand(hash, suiteId, secret, 'base_nonce', context, nn) };
}

async function hpkeOpen(key, enc, info, aad, sealed) {
  if (sealed.length < 16) throw failed();
  const { key: k, nonce } = await keySchedule(key.suite, await key.decap(enc), info);
  return gcmOpen(k, nonce, aad, sealed);
}

// ---------------------------------------------------------------------------------------------
// ML-KEM JWE (draft-ietf-jose-pqc-kem-05 as iya-sts reads it)

const ML_KEM_ALGS = {
  'ML-KEM-512': { ml: 'ml_kem512', ct: 768 },
  'ML-KEM-768': { ml: 'ml_kem768', ct: 1088 },
  'ML-KEM-1024': { ml: 'ml_kem1024', ct: 1568 },
  'ML-KEM-512+A128KW': { ml: 'ml_kem512', ct: 768, kw: 16 },
  'ML-KEM-768+A192KW': { ml: 'ml_kem768', ct: 1088, kw: 24 },
  'ML-KEM-1024+A256KW': { ml: 'ml_kem1024', ct: 1568, kw: 32 },
};

/** K = KMAC256(SS, len32(AlgorithmID) || AlgorithmID || u32(L * 8), L, S = ""): PartyU/PartyV absent. */
async function mlKemKdf(sharedSecret, algorithmId, length) {
  const { kmac256 } = await nobleKmac();
  const id = ascii(algorithmId);
  return kmac256(sharedSecret, concat(u32(id.length), id, u32(length * 8)), { dkLen: length, personalization: empty });
}

// ---------------------------------------------------------------------------------------------
// ECDH-ES (RFC 7518 section 4.6)

const ECDH_KW = { 'ECDH-ES+A128KW': 16, 'ECDH-ES+A192KW': 24, 'ECDH-ES+A256KW': 32 };

async function concatKdf(z, algorithmId, apu, apv, length) {
  const { sha256 } = await nobleSha2();
  const other = concat(lp32(ascii(algorithmId)), lp32(apu), lp32(apv), u32(length * 8));
  const out = [];
  for (let i = 1; out.length * 32 < length; i++) out.push(sha256(concat(u32(i), z, other)));
  return concat(...out).subarray(0, length);
}

async function ecdhShared(jwk, epk) {
  if (!epk || typeof epk !== 'object' || Array.isArray(epk)) throw failed();
  for (const m of PRIVATE_MEMBERS) if (m in epk) throw failed();
  if (jwk.kty === 'EC') {
    if (epk.kty !== 'EC' || epk.crv !== jwk.crv || !CURVES[jwk.crv]) throw failed();
    const size = CURVES[jwk.crv].size;
    const x = b64u(epk.x);
    const y = b64u(epk.y);
    if (x.length !== size || y.length !== size) throw failed();
    return ecdhRaw(jwk.crv, b64u(jwk.d), concat(Uint8Array.of(4), x, y));
  }
  if (jwk.kty === 'OKP' && (jwk.crv === 'X25519' || jwk.crv === 'X448')) {
    if (epk.kty !== 'OKP' || epk.crv !== jwk.crv) throw failed();
    return xdh(jwk.crv, b64u(jwk.d), b64u(epk.x));
  }
  throw failed();
}

// ---------------------------------------------------------------------------------------------
// The algorithms

const RSA_ALGS = { 'RSA-OAEP': 'SHA-1', 'RSA-OAEP-256': 'SHA-256' };

/** The bit length of an RSA modulus. */
function rsaBits(n) {
  let i = 0;
  while (i < n.length && n[i] === 0) i++;
  return i === n.length ? 0 : (n.length - i) * 8 - (Math.clz32(n[i]) - 24);
}

/** Every key management algorithm (`alg`) this module opens. */
export const SUPPORTED_JWE_ALGS = Object.freeze([
  ...Object.keys(RSA_ALGS),
  'ECDH-ES', ...Object.keys(ECDH_KW),
  ...Object.keys(ML_KEM_ALGS),
  ...Object.keys(HPKE),
  ...Object.keys(HPKE).map((a) => `${a}-KE`),
]);

/** The post-quantum ones: offered by iya-sts only with `keys.offerKemEncryption` on. */
export const PQ_JWE_ALGS = Object.freeze(SUPPORTED_JWE_ALGS.filter((a) => a.startsWith('ML-KEM') || /^HPKE-(8|9|1\d)(-KE)?$/.test(a)));

function hpkeBase(alg) {
  const m = /^(HPKE-\d+)(-KE)?$/.exec(alg);
  if (!m || !Object.hasOwn(HPKE, m[1])) return undefined;
  return { base: m[1], ke: !!m[2] };
}

/** Whether a JWK is the key type a JWE alg needs. */
function keyFits(alg, jwk) {
  if (!jwk || typeof jwk !== 'object') return false;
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
      const plaintext = await openWith(alg, header, jwk, content, encryptedKey, iv, ciphertext, tag, aad);
      return { header, plaintext, ...(jwk.kid ? { kid: jwk.kid } : {}) };
    } catch (err) {
      last = err;
    }
  }
  throw failed(last);
}

async function openWith(alg, header, jwk, content, encryptedKey, iv, ciphertext, tag, aad) {
  const enc = String(header.enc ?? '');
  const hp = hpkeBase(alg);
  if (hp) {
    const key = await hpkeKey(hp.base, jwk);
    if (!hp.ke) {
      if (iv.length || tag.length) throw failed();
      return hpkeOpen(key, encryptedKey, empty, aad, ciphertext);
    }
    const kemCt = b64u(header.ek);
    const info = concat(ascii('JOSE-HPKE rcpt'), Uint8Array.of(0xff), ascii(enc), Uint8Array.of(0xff));
    const cek = await hpkeOpen(key, kemCt, info, empty, encryptedKey);
    return openContent(content, cek, iv, ciphertext, tag, aad);
  }
  let cek;
  if (RSA_ALGS[alg]) {
    if (rsaBits(b64u(jwk.n)) < 2048) throw failed();
    const { alg: _a, use: _u, key_ops: _k, ext: _e, ...rest } = jwk;
    const key = await subtle().importKey('jwk', { ...rest, alg, ext: false }, { name: 'RSA-OAEP', hash: RSA_ALGS[alg] }, false, ['decrypt']);
    cek = new Uint8Array(await subtle().decrypt({ name: 'RSA-OAEP' }, key, encryptedKey));
  } else if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    const z = await ecdhShared(jwk, header.epk);
    const apu = header.apu === undefined ? empty : b64u(header.apu);
    const apv = header.apv === undefined ? empty : b64u(header.apv);
    if (alg === 'ECDH-ES') {
      if (encryptedKey.length) throw failed();
      cek = await concatKdf(z, enc, apu, apv, content.key);
    } else {
      cek = await aesKwUnwrap(await concatKdf(z, alg, apu, apv, ECDH_KW[alg]), encryptedKey);
    }
  } else {
    const spec = ML_KEM_ALGS[alg];
    const ct = b64u(header.ek);
    if (ct.length !== spec.ct) throw failed();
    const seed = b64u(jwk.priv);
    if (seed.length !== 64) throw failed();
    const impl = (await nobleMlKem())[spec.ml];
    const { publicKey, secretKey } = impl.keygen(seed);
    if (jwk.pub !== undefined && !equal(publicKey, b64u(jwk.pub))) throw failed();
    const ss = impl.decapsulate(ct, secretKey);
    if (spec.kw) {
      cek = await aesKwUnwrap(await mlKemKdf(ss, alg, spec.kw), encryptedKey);
    } else {
      if (encryptedKey.length) throw failed();
      cek = await mlKemKdf(ss, enc, content.key);
    }
  }
  return openContent(content, cek, iv, ciphertext, tag, aad);
}

// ---------------------------------------------------------------------------------------------
// This client's encryption keys

const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv'];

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
    const seed = crypto.getRandomValues(new Uint8Array(64));
    return { kty: 'AKP', pub: base64url((await nobleMlKem())[name].keygen(seed).publicKey), priv: base64url(seed) };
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
        pub = (await nobleMlKem())[ML_KEM_ALGS[alg].ml].keygen(seed).publicKey;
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
