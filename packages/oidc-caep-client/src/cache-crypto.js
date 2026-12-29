// Encryption of what the library's stores hold: AES-256-GCM and HMAC-SHA-256 through WebCrypto, never a
// hand-written cipher. Every entry is an envelope `{ v: 1, kid, nonce, ct, version }` (base64url strings);
// `ct` is the ciphertext with its 16-byte tag appended (WebCrypto's layout). The additional authenticated
// data binds the entry to where it was written: "iya-token-cache/v1", the store's namespace, the hashed
// slot key and the key id, each prefixed with its 4-byte big-endian length. An entry copied to another
// slot, another store or another key id does not decrypt.

import { IndexedDBKeyStore } from './dpop.js';
import { base64url, digest, fromBase64url, randomToken, utf8, withLock } from './util.js';

const AAD_LABEL = 'iya-token-cache/v1';
const INSPECT = Symbol.for('nodejs.util.inspect.custom');

/**
 * Where a store's keys come from.
 *
 * - `current()` is the key new entries are written with, and its id.
 * - `byId(kid)` is the key an entry written under `kid` is read with (undefined: unreadable, so the entry
 *   is treated as no session). Keep a rotated-out key here until the entries it wrote have expired.
 * - `indexKey()` is the HMAC-SHA-256 key slot keys are derived with. It must stay the same for as long as
 *   the entries should be found.
 *
 * Keys are `CryptoKey`s (AES-GCM 256 for the first two, HMAC SHA-256 for the third) or their raw bytes
 * (32 bytes for AES), which are imported non-extractable. Any method may answer a promise, so a key
 * management service can sit behind a callback.
 * @typedef {object} CacheKeyProvider
 * @property {() => Promise<{ kid: string, key: CryptoKey|Uint8Array }>|{ kid: string, key: CryptoKey|Uint8Array }} current
 * @property {(kid: string) => Promise<CryptoKey|Uint8Array|undefined>|CryptoKey|Uint8Array|undefined} byId
 * @property {() => Promise<CryptoKey|Uint8Array>|CryptoKey|Uint8Array} indexKey
 */

/** @param {Uint8Array} bytes */
async function importAes(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) {
    throw new TypeError('A cache encryption key is 32 bytes (AES-256-GCM)');
  }
  return crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/** @param {Uint8Array} bytes */
async function importHmac(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 32) {
    throw new TypeError('A cache index key is at least 32 bytes (HMAC-SHA-256)');
  }
  return crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}

// Raw bytes a callback provider answers with are imported once per Uint8Array.
const imported = new WeakMap();

async function asAesKey(key) {
  if (key instanceof CryptoKey) return key;
  if (!(key instanceof Uint8Array)) return undefined;
  if (!imported.has(key)) imported.set(key, importAes(key));
  return imported.get(key);
}

async function asHmacKey(key) {
  if (key instanceof CryptoKey) return key;
  if (!imported.has(key)) imported.set(key, importHmac(key));
  return imported.get(key);
}

/** A fresh non-extractable AES-256-GCM key and HMAC-SHA-256 index key, and a random key id. */
async function generateKeySet() {
  const [key, indexKey] = await Promise.all([
    crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
    crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']),
  ]);
  return { kid: randomToken(9), key, indexKey };
}

function redactedClass(name) {
  return {
    toString() { return `[${name}]`; },
    toJSON() { return `[${name}]`; },
    [INSPECT]() { return `[${name}]`; },
  };
}

/**
 * A random key generated when the provider is first used, held in memory only as a non-extractable
 * CryptoKey: script can ask it to encrypt and decrypt while the page is open, but can never read it out,
 * and nothing it encrypted can be read after the page goes. The default of `MemoryTokenStore`.
 * @implements {CacheKeyProvider}
 */
export class RandomCacheKeyProvider {
  /** @type {Promise<{ kid: string, key: CryptoKey, indexKey: CryptoKey }>|undefined} */
  #keys;

  #load() {
    this.#keys ??= generateKeySet();
    return this.#keys;
  }

  async current() {
    const { kid, key } = await this.#load();
    return { kid, key };
  }

  /** @param {string} kid */
  async byId(kid) {
    const k = await this.#load();
    return kid === k.kid ? k.key : undefined;
  }

  async indexKey() { return (await this.#load()).indexKey; }

  /** Whether what this provider encrypted outlives the page. */
  async isPersistent() { return false; }
}
Object.assign(RandomCacheKeyProvider.prototype, redactedClass('RandomCacheKeyProvider'));

/**
 * Keys the application holds: for an application-supplied store that is shared or persistent, so every
 * process (or every page load) reads what the others wrote.
 *
 * `new StaticCacheKeyProvider({ k2: bytes2, k1: bytes1 }, 'k2', indexBytes)` writes with `k2` and still
 * reads what `k1` wrote. The raw bytes are imported non-extractable and not kept.
 * @implements {CacheKeyProvider}
 */
export class StaticCacheKeyProvider {
  #keys;
  #current;
  #index;

  /**
   * @param {Record<string, CryptoKey|Uint8Array>} keys  Key id to a 32-byte AES-256-GCM key.
   * @param {string} currentKid  The key new entries are written with.
   * @param {CryptoKey|Uint8Array} indexKey  At least 32 bytes, for HMAC-SHA-256 slot keys.
   */
  constructor(keys, currentKid, indexKey) {
    if (!keys || typeof keys !== 'object' || !Object.keys(keys).length) throw new TypeError('keys is required');
    if (!Object.hasOwn(keys, currentKid)) throw new TypeError('currentKid must name one of keys');
    if (!indexKey) throw new TypeError('indexKey is required');
    for (const v of Object.values(keys)) {
      if (!(v instanceof CryptoKey) && !(v instanceof Uint8Array && v.length === 32)) {
        throw new TypeError('A cache encryption key is 32 bytes (AES-256-GCM)');
      }
    }
    if (!(indexKey instanceof CryptoKey) && !(indexKey instanceof Uint8Array && indexKey.length >= 32)) {
      throw new TypeError('A cache index key is at least 32 bytes (HMAC-SHA-256)');
    }
    this.#keys = new Map(Object.entries(keys).map(([kid, k]) => [kid, asAesKey(k)]));
    this.#current = currentKid;
    this.#index = asHmacKey(indexKey);
  }

  async current() { return { kid: this.#current, key: await this.#keys.get(this.#current) }; }

  /** @param {string} kid */
  async byId(kid) { return this.#keys.has(kid) ? this.#keys.get(kid) : undefined; }

  async indexKey() { return this.#index; }
}
Object.assign(StaticCacheKeyProvider.prototype, redactedClass('StaticCacheKeyProvider'));

/**
 * A non-extractable key generated once and kept in IndexedDB (as a CryptoKey, by structured clone, the
 * way `IndexedDBKeyStore` keeps the DPoP key), so what the sessionStorage, localStorage and IndexedDB
 * stores wrote can be read after a reload, by every tab of this origin, and never read out by script.
 *
 * Where IndexedDB is missing or fails (some private browsing modes, a blocked database, a browser that
 * cannot store a CryptoKey), it falls back, silently and for the rest of the page's life, to a random key
 * in memory: the stores still work, and what they hold then lasts as long as the page.
 * `isPersistent()` says which happened.
 * @implements {CacheKeyProvider}
 */
export class IndexedDBCacheKeyProvider {
  #database;
  #name;
  /** @type {Promise<{ current: string, keys: Record<string, CryptoKey>, indexKey: CryptoKey, persistent: boolean }>|undefined} */
  #state;
  #maxKeys;

  /** @param {{ database?: string, key?: string, maxKeys?: number }} [opts] */
  constructor({ database = 'oidc-caep-client', key = 'cache-key', maxKeys = 4 } = {}) {
    this.#database = database;
    this.#name = key;
    this.#maxKeys = maxKeys;
  }

  #store() { return new IndexedDBKeyStore({ database: this.#database, key: this.#name }); }

  #load() {
    this.#state ??= this.#loadOrCreate().catch(async () => {
      const k = await generateKeySet();
      return { current: k.kid, keys: { [k.kid]: k.key }, indexKey: k.indexKey, persistent: false };
    });
    return this.#state;
  }

  async #loadOrCreate() {
    if (typeof indexedDB === 'undefined' || !indexedDB) throw new Error('no IndexedDB');
    // Under a lock shared by the tabs: two tabs loading at once must not each write a key of their own,
    // or what the first one wrote would not decrypt in the second.
    return withLock(`oidc-caep-client:cache-key:${this.#database}:${this.#name}`, async () => {
      const store = this.#store();
      const held = await store.get();
      if (valid(held)) return { ...held, persistent: true };
      const k = await generateKeySet();
      const record = { current: k.kid, keys: { [k.kid]: k.key }, indexKey: k.indexKey };
      await store.set(/** @type {any} */ (record));
      // Read back: a browser that cannot clone a CryptoKey into IndexedDB fails here, not later.
      const back = await store.get();
      if (!valid(back) || back.current !== k.kid) throw new Error('IndexedDB did not keep the key');
      return { ...back, persistent: true };
    });
  }

  async current() {
    const s = await this.#load();
    return { kid: s.current, key: s.keys[s.current] };
  }

  /** @param {string} kid */
  async byId(kid) {
    let s = await this.#load();
    if (!Object.hasOwn(s.keys, kid) && s.persistent) {
      // Another tab may have rotated: read the keys again, once, before calling the entry unreadable.
      const held = await this.#store().get().catch(() => undefined);
      if (valid(held) && Object.hasOwn(held.keys, kid)) {
        s = { ...held, persistent: true };
        this.#state = Promise.resolve(s);
      }
    }
    return Object.hasOwn(s.keys, kid) ? s.keys[kid] : undefined;
  }

  async indexKey() { return (await this.#load()).indexKey; }

  /** Whether the key is held in IndexedDB (true) or fell back to memory (false). */
  async isPersistent() { return (await this.#load()).persistent; }

  /**
   * Starts writing with a new key. The previous keys stay readable (up to `maxKeys`, newest kept), so
   * entries already written are not lost; the index key does not change.
   * @returns {Promise<string>} The new key id.
   */
  async rotate() {
    const loaded = await this.#load();
    const k = await generateKeySet();
    const next = (s) => {
      // The previous current key first after the new one, then the others, newest kept.
      const kids = [k.kid, s.current, ...Object.keys(s.keys).filter((x) => x !== s.current)].slice(0, this.#maxKeys);
      const all = { ...s.keys, [k.kid]: k.key };
      return { current: k.kid, keys: Object.fromEntries(kids.map((x) => [x, all[x]])), indexKey: s.indexKey };
    };
    if (!loaded.persistent) {
      this.#state = Promise.resolve({ ...next(loaded), persistent: false });
      return k.kid;
    }
    // Under the lock the tabs share, from what IndexedDB holds NOW: a rotation another tab made since this
    // one loaded is kept, not overwritten, so the entries it wrote still decrypt.
    const written = await withLock(`oidc-caep-client:cache-key:${this.#database}:${this.#name}`, async () => {
      const store = this.#store();
      const held = await store.get();
      const record = next(valid(held) ? held : loaded);
      await store.set(/** @type {any} */ (record));
      return record;
    });
    this.#state = Promise.resolve({ ...written, persistent: true });
    return k.kid;
  }
}
Object.assign(IndexedDBCacheKeyProvider.prototype, redactedClass('IndexedDBCacheKeyProvider'));

function valid(held) {
  return !!held && typeof held.current === 'string' && held.keys && held.keys[held.current] instanceof CryptoKey
    && held.indexKey instanceof CryptoKey;
}

const sharedProviders = new Map();

/**
 * The one IndexedDB-held provider per database this page uses for the library's own persistent stores,
 * so they share one load (and one key).
 * @param {string} [database]
 * @returns {IndexedDBCacheKeyProvider}
 */
export function defaultPersistentKeyProvider(database = 'oidc-caep-client') {
  if (!sharedProviders.has(database)) sharedProviders.set(database, new IndexedDBCacheKeyProvider({ database }));
  return sharedProviders.get(database);
}

/** The additional authenticated data of an entry: each part length-prefixed (4-byte big-endian). */
export function aadOf(namespace, slot, kid) {
  const parts = [AAD_LABEL, namespace, slot, kid].map((p) => utf8(String(p)));
  const out = new Uint8Array(parts.reduce((n, p) => n + 4 + p.length, 0));
  const view = new DataView(out.buffer);
  let at = 0;
  for (const p of parts) {
    view.setUint32(at, p.length);
    out.set(p, at + 4);
    at += 4 + p.length;
  }
  return out;
}

/**
 * The slot an id is stored under: base64url(HMAC-SHA-256(indexKey, id)) with a provider, else
 * base64url(SHA-256(id)). A store is never keyed by the raw id.
 * @param {CacheKeyProvider|null|undefined} provider
 * @param {string} id
 * @returns {Promise<string>}
 */
export async function slotKey(provider, id) {
  if (!provider) return base64url(await digest(String(id)));
  const key = await asHmacKey(await provider.indexKey());
  return base64url(await crypto.subtle.sign('HMAC', key, utf8(String(id))));
}

/**
 * Encrypts a record for one slot.
 * @param {CacheKeyProvider} provider
 * @param {string} namespace
 * @param {string} slot
 * @param {Record<string, any>} record  JSON-serialisable; `version` is copied outside as well.
 * @returns {Promise<{ v: 1, kid: string, nonce: string, ct: string, version: string|undefined }>}
 */
export async function seal(provider, namespace, slot, record) {
  const { kid, key } = await provider.current();
  const aesKey = await asAesKey(key);
  if (!aesKey || typeof kid !== 'string' || !kid) throw new TypeError('The cache key provider gave no key');
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aadOf(namespace, slot, kid), tagLength: 128 },
    aesKey, utf8(JSON.stringify(record)));
  return { v: 1, kid, nonce: base64url(nonce), ct: base64url(ct), version: record.version };
}

/**
 * Decrypts an envelope written for this slot, and says why when it cannot:
 * - `{ record }`: decrypted and authenticated;
 * - `{ miss: true }`: the provider has no key for its `kid` (yet: during a rolling rotation another
 *   process may already have it), so the entry is kept;
 * - `{ invalid: true }`: not an envelope, a tag that does not authenticate, or an inner version that is
 *   not the outer one. Only this may be deleted.
 * A provider that throws or rejects (an outage) is not an answer about the entry: its error is thrown.
 * @param {CacheKeyProvider} provider
 * @param {string} namespace
 * @param {string} slot
 * @param {unknown} envelope
 * @returns {Promise<{ record?: Record<string, any>, miss?: true, invalid?: true }>}
 */
export async function openEnvelope(provider, namespace, slot, envelope) {
  const e = /** @type {any} */ (envelope);
  if (!e || typeof e !== 'object' || e.v !== 1 || typeof e.kid !== 'string' || typeof e.nonce !== 'string' || typeof e.ct !== 'string') {
    return { invalid: true };
  }
  let nonce;
  let ct;
  try {
    nonce = fromBase64url(e.nonce);
    ct = fromBase64url(e.ct);
  } catch {
    return { invalid: true };
  }
  if (nonce.length !== 12 || ct.length < 16) return { invalid: true };
  const key = await asAesKey(await provider.byId(e.kid)); // a provider error propagates
  if (!key) return { miss: true };
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aadOf(namespace, slot, e.kid), tagLength: 128 }, key, ct);
  } catch {
    return { invalid: true }; // the tag did not authenticate: tampered, moved, or another key under this kid
  }
  try {
    const record = JSON.parse(new TextDecoder().decode(plain));
    if (!record || typeof record !== 'object' || record.version !== e.version) return { invalid: true };
    return { record };
  } catch {
    return { invalid: true };
  }
}

/**
 * Decrypts an envelope written for this slot: the record, or undefined for anything else (see
 * `openEnvelope`). A provider error is undefined here too.
 * @param {CacheKeyProvider} provider
 * @param {string} namespace
 * @param {string} slot
 * @param {unknown} envelope
 * @returns {Promise<Record<string, any>|undefined>}
 */
export async function open(provider, namespace, slot, envelope) {
  try {
    return (await openEnvelope(provider, namespace, slot, envelope)).record;
  } catch {
    return undefined;
  }
}
