import { calculateJwkThumbprint, exportJWK, importJWK } from 'jose';
import { algorithmsFor, providerFor } from './algorithm-table.js';
import { byteKey, jwkThumbprint, signCompact } from './providers/iya/signer.js';
import * as standard from './providers/standard.js';
import { base64url, digest } from './util.js';

/** @param {string} s */
const base64urlDecode = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

/**
 * DPoP proof algorithms this library can create, in preference order: the WebCrypto ones first (their
 * private key can be non-extractable), then ES256K and the post-quantum and composite algorithms, whose
 * key is held as bytes in the page and is always extractable. EdDSA is Ed25519; Ed448 is not offered
 * until rcbj/iya-sts#2708. They are the `jws-sign` rows of `src/algorithm-table.js`.
 */
export const DPOP_ALGS = Object.freeze(algorithmsFor('jws-sign'));

/**
 * Where a DPoP key pair is kept between page loads. `extractable: true` says the store can only hold an
 * extractable key (Web Storage holds strings), so `DPoPKey.loadOrCreate` generates one.
 * @typedef {object} KeyStore
 * @property {() => Promise<StoredKey|undefined>} get
 * @property {(value: StoredKey) => Promise<void>} set
 * @property {() => Promise<void>} delete
 * @property {boolean} [extractable]
 */

/**
 * A WebCrypto key pair, or, for an algorithm WebCrypto lacks, the secret key bytes.
 * @typedef {object} StoredKey
 * @property {string} alg
 * @property {CryptoKeyPair} [keyPair]
 * @property {Uint8Array} [secret]
 */

/**
 * A DPoP key pair (RFC 9449) and the proofs made with it.
 *
 * A WebCrypto key (ES*, PS*, RS*, EdDSA with Ed25519) is generated NON-EXTRACTABLE unless its store
 * needs otherwise: script running in the page (including injected script) can ask it to sign while the
 * page is open, but can never read it out, so a stolen access or refresh token is useless anywhere else.
 * `IndexedDBKeyStore` keeps that non-extractable key across page loads. `WebStorageKeyStore` keeps an
 * EXTRACTABLE copy in sessionStorage for this tab (Web Storage holds strings), so script in the page
 * can read it. An ES256K, ML-DSA, SLH-DSA or composite key is held as bytes (WebCrypto has none of
 * these) and is ALWAYS extractable, whatever the store. `extractable` says which a key is. Keep the
 * same key for the lifetime of the tokens it binds.
 */
export class DPoPKey {
  #privateKey;
  /** @type {Uint8Array|undefined} */
  #secret;
  /**
   * Whether script in the page can read the private key: true for a key generated extractable (Web
   * Storage) and for every ES256K, ML-DSA, SLH-DSA and composite key (held as bytes, not by WebCrypto).
   * @type {boolean}
   */
  extractable = false;
  /** The secret key bytes of a byte-held key (ES256K, ML-DSA, SLH-DSA, composites), for a KeyStore. @type {Uint8Array|undefined} */
  secret;
  /** The WebCrypto key pair, for a KeyStore. @type {CryptoKeyPair|undefined} */
  keyPair;
  /** @type {Record<string, any>} */
  publicJwk;
  /** @type {string} */
  alg;
  /** RFC 7638 SHA-256 thumbprint of the public key (the `jkt`). @type {string} */
  thumbprint;

  /**
   * Use `DPoPKey.create()` or `DPoPKey.loadOrCreate()` rather than this.
   * @param {string} alg
   * @param {CryptoKey} privateKey
   * @param {Record<string, string>} publicJwk
   * @param {string} thumbprint
   */
  constructor(alg, privateKey, publicJwk, thumbprint) {
    this.alg = alg;
    this.#privateKey = privateKey;
    this.publicJwk = publicJwk;
    this.thumbprint = thumbprint;
  }

  /**
   * Builds a key from a CryptoKeyPair (or, for ES256K, ML-DSA, SLH-DSA and the composites, from its
   * secret key bytes), generating a new one if none is given. Generated WebCrypto keys are
   * non-extractable unless `extractable` is set, which sessionStorage requires; byte-held keys are
   * always extractable.
   * @param {{ alg?: string, keyPair?: CryptoKeyPair, secret?: Uint8Array, extractable?: boolean }} [opts]
   */
  static async create({ alg = 'ES256', keyPair, secret, extractable = false } = {}) {
    if (!DPOP_ALGS.includes(alg)) {
      throw new TypeError(alg === 'Ed448' || alg === 'EdDSA-Ed448'
        ? 'EdDSA with Ed448 is not offered for DPoP: iya-sts refuses it until rcbj/iya-sts#2708'
        : `${alg} is not a DPoP algorithm this library creates (${DPOP_ALGS.join(', ')})`);
    }
    // The algorithm table decides: jose signs with a WebCrypto key, this library's own signer with a
    // byte-held one (the algorithms WebCrypto lacks in browsers).
    if (providerFor('jws-sign', alg) === 'iya') {
      const held = await byteKey(alg, secret);
      const key = new DPoPKey(alg, undefined, held.publicJwk, await jwkThumbprint(held.publicJwk));
      key.#secret = held.secret;
      key.extractable = true;
      key.secret = held.secret;
      return key;
    }
    // RSA-3072: iya-sts in product mode refuses a peer RSA key under 3072 bits (keys.peerRsaMinBits).
    const pair = keyPair ?? await standard.generateSigningKey(alg, { extractable, ...(/^(RS|PS)/.test(alg) ? { modulusLength: 3072 } : {}) });
    const { kty, crv, x, y, n, e } = await exportJWK(pair.publicKey);
    const publicJwk = Object.fromEntries(Object.entries({ kty, crv, x, y, n, e }).filter(([, v]) => v !== undefined));
    const thumbprint = await calculateJwkThumbprint(publicJwk, 'sha256');
    const key = new DPoPKey(alg, pair.privateKey, publicJwk, thumbprint);
    key.keyPair = pair;
    key.extractable = pair.privateKey.extractable === true;
    return key;
  }

  /**
   * Loads the key held in `store`, or creates one and stores it.
   * @param {{ get(): Promise<{alg: string, keyPair: CryptoKeyPair}|undefined>, set(value): Promise<void> }} store
   * @param {{ alg?: string }} [opts]
   */
  static async loadOrCreate(store, { alg = 'ES256' } = {}) {
    const held = await store.get();
    if (held?.alg === alg && held.keyPair) return DPoPKey.create({ alg, keyPair: held.keyPair });
    if (held?.alg === alg && held.secret) return DPoPKey.create({ alg, secret: held.secret });
    const key = await DPoPKey.create({ alg, extractable: store.extractable === true });
    await store.set(key.secret ? { alg, secret: key.secret } : { alg, keyPair: key.keyPair });
    return key;
  }

  /** What JSON, `String()` and `util.inspect()` show of a key: the public half only, never the private key. */
  toJSON() { return { alg: this.alg, thumbprint: this.thumbprint, publicJwk: this.publicJwk, extractable: this.extractable }; }

  toString() { return `[DPoPKey ${this.alg} ${this.thumbprint}]`; }

  [Symbol.for('nodejs.util.inspect.custom')]() { return `DPoPKey ${JSON.stringify(this.toJSON())}`; }

  /**
   * Creates a DPoP proof JWT (RFC 9449 §4.2).
   * @param {{ method: string, url: string, nonce?: string, accessToken?: string }} opts
   */
  async proof({ method, url, nonce, accessToken }) {
    const claims = { htm: method.toUpperCase(), htu: htuOf(url), jti: crypto.randomUUID() };
    if (nonce) claims.nonce = nonce;
    if (accessToken) claims.ath = base64url(await digest(accessToken, 'SHA-256'));
    if (this.#secret) {
      return signCompact({ typ: 'dpop+jwt', alg: this.alg, jwk: this.publicJwk }, { ...claims, iat: Math.floor(Date.now() / 1000) }, this.alg, this.#secret);
    }
    return standard.sign({ typ: 'dpop+jwt', alg: this.alg, jwk: this.publicJwk }, claims, this.#privateKey);
  }
}

/**
 * The `htu` of a request: its URL without query and fragment (RFC 9449 §4.2).
 * @param {string|URL} url
 * @returns {string}
 */
export function htuOf(url) {
  const u = new URL(url);
  u.search = '';
  u.hash = '';
  return u.href;
}

/** Remembers the most recent `DPoP-Nonce` each server origin handed out (RFC 9449 §8, §9). */
export class DPoPNonceCache {
  #nonces = new Map();

  /**
   * @param {string|URL} url
   * @returns {string|undefined}
   */
  get(url) {
    return this.#nonces.get(new URL(url).origin);
  }

  /**
   * Records the nonce a response carries, if any, and returns it.
   * @param {string|URL} url
   * @param {Response} response
   * @returns {string|undefined}
   */
  update(url, response) {
    const nonce = response?.headers?.get?.('dpop-nonce');
    if (nonce) this.#nonces.set(new URL(url).origin, nonce);
    return nonce ?? undefined;
  }
}

/**
 * Whether a resource server's 401 asks for a (new) DPoP nonce (RFC 9449 §9).
 * @param {Response} response
 * @returns {boolean}
 */
export function wantsDpopNonce(response) {
  if (response.status !== 401) return false;
  const www = response.headers.get('www-authenticate') ?? '';
  return /\bdpop\b/i.test(www) && /error="use_dpop_nonce"/.test(www) && !!response.headers.get('dpop-nonce');
}

/**
 * Keeps one DPoP key pair in IndexedDB. CryptoKeys are stored as-is (structured clone), so a
 * non-extractable private key survives page loads without ever being exported.
 */
export class IndexedDBKeyStore {
  #name;
  #key;

  /** @param {{ database?: string, key?: string }} [opts] */
  constructor({ database = 'oidc-caep-client', key = 'dpop-key' } = {}) {
    this.#name = database;
    this.#key = key;
  }

  #open() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(this.#name, 1);
      req.onupgradeneeded = () => req.result.createObjectStore('keys');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async #tx(mode, fn) {
    const db = await this.#open();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction('keys', mode);
        const req = fn(tx.objectStore('keys'));
        tx.oncomplete = () => resolve(req.result);
        tx.onerror = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  /** @returns {Promise<StoredKey|undefined>} */
  get() { return this.#tx('readonly', (s) => s.get(this.#key)); }
  /** @param {StoredKey} value @returns {Promise<void>} */
  set(value) { return this.#tx('readwrite', (s) => s.put(value, this.#key)); }
  /** @returns {Promise<void>} */
  delete() { return this.#tx('readwrite', (s) => s.delete(this.#key)); }
}

/**
 * Keeps one DPoP key pair in Web Storage, sessionStorage by default. Storage holds strings, so the
 * private key is a JWK and therefore extractable. It survives a reload and the round trip to the
 * identity provider, and it is cleared when the tab closes. `extractable` is what `DPoPKey.loadOrCreate`
 * reads when it has to generate a key this store can keep.
 */
export class WebStorageKeyStore {
  #storage;
  #key;

  /** @param {{ storage?: Storage, key?: string }} [opts] */
  constructor({ storage = globalThis.sessionStorage, key = 'oidc-caep-client:dpop-key' } = {}) {
    if (!storage) throw new TypeError('Web Storage is not available here');
    this.extractable = true;
    this.#storage = storage;
    this.#key = key;
  }

  /** @returns {Promise<StoredKey|undefined>} */
  async get() {
    const raw = this.#storage.getItem(this.#key);
    if (!raw) return undefined;
    const saved = JSON.parse(raw);
    if (saved?.alg && typeof saved.secret === 'string') return { alg: saved.alg, secret: base64urlDecode(saved.secret) };
    if (!saved?.alg || !saved.privateJwk || !saved.publicJwk) return undefined;
    const [privateKey, publicKey] = await Promise.all([
      importJWK(saved.privateJwk, saved.alg, { extractable: true }),
      importJWK(saved.publicJwk, saved.alg),
    ]);
    // An asymmetric JWK always imports as a CryptoKey (only "oct" keys import as bytes).
    return { alg: saved.alg, keyPair: { privateKey: /** @type {CryptoKey} */ (privateKey), publicKey: /** @type {CryptoKey} */ (publicKey) } };
  }

  /** @param {StoredKey} value @returns {Promise<void>} */
  async set(value) {
    if (value?.secret) {
      this.#storage.setItem(this.#key, JSON.stringify({ alg: value.alg, secret: base64url(value.secret) }));
      return;
    }
    const privateKey = value?.keyPair?.privateKey;
    if (!privateKey?.extractable) {
      throw new TypeError('WebStorageKeyStore can only store an extractable private key');
    }
    const [privateJwk, publicJwk] = await Promise.all([
      exportJWK(privateKey),
      exportJWK(value.keyPair.publicKey),
    ]);
    this.#storage.setItem(this.#key, JSON.stringify({ alg: value.alg, privateJwk, publicJwk }));
  }

  async delete() {
    this.#storage.removeItem(this.#key);
  }
}

/** Keeps a DPoP key in memory only (a new key after every page load). */
export class MemoryKeyStore {
  #value;
  /** @returns {Promise<StoredKey|undefined>} */
  async get() { return this.#value; }
  /** @param {StoredKey} value */
  async set(value) { this.#value = value; }
  async delete() { this.#value = undefined; }
}
