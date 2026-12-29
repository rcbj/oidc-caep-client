// The `iya` JWE provider: this library's own key management for the rows of `src/algorithm-table.js`
// that jose does not do yet. It is the code `src/jwe.js` held until the move to one algorithm table,
// moved as it was and trimmed to those rows:
//
//   ECDH-ES, ECDH-ES+A128KW/A192KW/A256KW with an X448 key (RFC 7518 section 4.6; jose 6 has no X448),
//     and with an X25519 key where the runtime's WebCrypto has no X25519;
//   ML-KEM-512/768/1024 direct and ML-KEM-512+A128KW, -768+A192KW, -1024+A256KW
//     (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: header `ek`, KMAC256 key derivation);
//   HPKE-0, 1, 2, 3, 5, 7, 8, 10, 12, 14, 15, 16 Integrated and their -KE forms
//     (draft-ietf-jose-hpke-encrypt-22, RFC 9180, draft-ietf-hpke-pq; X-Wing, MLKEM768-P256,
//     MLKEM1024-P384 and pure ML-KEM).
//
// It opens the content of those JWEs too (WebCrypto AES-GCM, AES-CBC with HMAC, AES key unwrap), because
// jose has no call that opens content under a key it did not derive. RSA-OAEP and ECDH-ES on P-256,
// P-384, P-521 and (where WebCrypto has it) X25519 are jose's (`src/providers/standard.js`). @noble/curves, @noble/hashes and
// @noble/post-quantum are imported only when a token needs them. Header parsing, the refusals, the
// allow-lists, key selection and the one uniform error are the wrapper's (`src/jwe.js`).

import { b64u, failed } from '../../jwe-common.js';

const subtle = () => globalThis.crypto.subtle;
const utf8 = new TextEncoder();
const ascii = (s) => utf8.encode(s);
const empty = new Uint8Array(0);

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
// Content encryption (WebCrypto), for the JWEs whose key this provider derived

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

export const CURVES = { 'P-256': { name: 'p256', size: 32 }, 'P-384': { name: 'p384', size: 48 }, 'P-521': { name: 'p521', size: 66 } };

export async function curve(crv) {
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
export async function ecPublicRaw(crv, scalar) {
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

export const HPKE = {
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
export async function expandHybrid(kem, seed) {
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
export async function hpkeKey(base, jwk) {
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

export const ML_KEM_ALGS = {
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
// ECDH-ES (RFC 7518 section 4.6) with an X448 key

export const ECDH_KW = { 'ECDH-ES+A128KW': 16, 'ECDH-ES+A192KW': 24, 'ECDH-ES+A256KW': 32 };

async function concatKdf(z, algorithmId, apu, apv, length) {
  const { sha256 } = await nobleSha2();
  const other = concat(lp32(ascii(algorithmId)), lp32(apu), lp32(apv), u32(length * 8));
  const out = [];
  for (let i = 1; out.length * 32 < length; i++) out.push(sha256(concat(u32(i), z, other)));
  return concat(...out).subarray(0, length);
}

/**
 * X448, and X25519 where WebCrypto has no X25519, on both sides: the wrapper has checked the epk's shape,
 * so only the key agreement is here.
 */
async function xdhShared(jwk, epk) {
  if (jwk.kty !== 'OKP' || (jwk.crv !== 'X25519' && jwk.crv !== 'X448')) throw failed();
  if (epk.kty !== 'OKP' || epk.crv !== jwk.crv) throw failed();
  return xdh(jwk.crv, b64u(jwk.d), b64u(epk.x));
}

// ---------------------------------------------------------------------------------------------
// The provider

/** `HPKE-n` and whether it is the Key Encryption (`-KE`) form, or undefined. */
export function hpkeBase(alg) {
  const m = /^(HPKE-\d+)(-KE)?$/.exec(alg);
  if (!m || !Object.hasOwn(HPKE, m[1])) return undefined;
  return { base: m[1], ke: !!m[2] };
}

/**
 * Opens a JWE whose key management is an `iya` row, with one private JWK the wrapper chose. Every failure
 * throws; the wrapper turns each one into its one uniform error.
 * @param {string} alg
 * @param {Record<string, any>} header
 * @param {Record<string, any>} jwk
 * @param {{ kind: string, key: number, hash?: string }|undefined} content the `enc` (none for integrated HPKE)
 * @returns {Promise<Uint8Array>}
 */
export async function decrypt(alg, header, jwk, content, encryptedKey, iv, ciphertext, tag, aad) {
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
  if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    const z = await xdhShared(jwk, header.epk);
    const apu = header.apu === undefined ? empty : b64u(header.apu);
    const apv = header.apv === undefined ? empty : b64u(header.apv);
    if (alg === 'ECDH-ES') {
      if (encryptedKey.length) throw failed();
      cek = await concatKdf(z, enc, apu, apv, content.key);
    } else {
      cek = await aesKwUnwrap(await concatKdf(z, alg, apu, apv, ECDH_KW[alg]), encryptedKey);
    }
  } else if (ML_KEM_ALGS[alg]) {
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
  } else {
    throw failed();
  }
  return openContent(content, cek, iv, ciphertext, tag, aad);
}

// ---------------------------------------------------------------------------------------------
// Keys, for the wrapper's generateEncryptionKey and checkEncryptionKey

/** An ML-KEM key pair from its 64-octet seed; a new seed when none is given. */
export async function mlKemKeygen(name, seed = crypto.getRandomValues(new Uint8Array(64))) {
  return { seed, ...(await nobleMlKem())[name].keygen(seed) };
}
