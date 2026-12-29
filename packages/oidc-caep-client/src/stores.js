/**
 * Storage for tokens and for in-flight authorization transactions.
 *
 * Every store this library builds keeps ENCRYPTED entries (AES-256-GCM through WebCrypto, see
 * `cache-crypto.js`) under HASHED slot keys, each entry carrying a `version`, `createdAt` and `lastUsedAt`.
 * The value an application reads back is exactly the value it wrote.
 *
 * Token store interface an application may supply instead (async or sync methods). It receives slot keys
 * (base64url HMAC-SHA-256 of the id, or SHA-256 without a `cacheKeyProvider`) and records: an envelope
 * `{ v: 1, kid, nonce, ct, version }` with a `cacheKeyProvider`, else the plaintext record
 * `{ v: 1, version, createdAt, lastUsedAt, value }`. `compareAndSet` is optional: given, it must
 * atomically replace (or, when `next` is undefined, delete) the record at `slot` only when the record
 * there has `version === expectedVersion` (`undefined` meaning no record), and answer whether it did.
 * Without it, the library reads, compares and writes, which is not atomic across processes.
 * @typedef {object} TokenStore
 * @property {(key: string) => Promise<object|undefined>|object|undefined} get
 * @property {(key: string, value: object) => Promise<void>|void} set
 * @property {(key: string) => Promise<void>|void} delete
 * @property {(slot: string, expectedVersion: number|undefined, next: object|undefined) => Promise<boolean>|boolean} [compareAndSet]
 */

/** @typedef {Record<string, any>} StoredTokens  A token set as a store keeps it (`TokenSet#toStorable()`). */

/**
 * One entry as a store holds it.
 * @typedef {object} CacheEntry
 * @property {any} value
 * @property {number} version     Increases with every write of the slot.
 * @property {number} createdAt   When the value was first written (ms); kept across refreshes.
 * @property {number} lastUsedAt  When the value was last read (ms), written back at most once a minute.
 */

import { defaultPersistentKeyProvider, open, RandomCacheKeyProvider, seal, slotKey } from './cache-crypto.js';
import { OIDCClientError } from './errors.js';
import { withLock } from './util.js';

const INSPECT = Symbol.for('nodejs.util.inspect.custom');
const INVALID = Symbol('invalid');

/** The last version this page handed out, for any slot. */
let clock = 0;

/**
 * The next version of a slot: past the previous one, and past any a deleted entry there could have had.
 * It comes from a clock that counts in thousandths of a millisecond and never repeats in this page, so a
 * new entry written right after a delete is past every version the deleted one had, even within one
 * millisecond. It stays a safe integer until the year 2255.
 */
function nextVersion(previous) {
  clock = Math.max(clock + 1, Date.now() * 1000);
  return Math.max((Number.isSafeInteger(previous) ? previous : 0) + 1, clock);
}

// ---------------------------------------------------------------------------------------------------------
// Backends: where the records physically go. Each offers read/remove and an atomic compare-and-set.
// ---------------------------------------------------------------------------------------------------------

class MapBackend {
  /** @param {Map<string, any>} map */
  constructor(map) { this.map = map; }
  read(slot) { return this.map.get(slot); }
  remove(slot) { this.map.delete(slot); }
  cas(slot, expected, next) {
    if (this.map.get(slot)?.version !== expected) return false;
    if (next === undefined) this.map.delete(slot);
    else this.map.set(slot, next);
    return true;
  }
  slots() { return [...this.map.keys()]; }
}

class WebStorageBackend {
  /** @param {Storage} storage @param {string} prefix */
  constructor(storage, prefix) { this.storage = storage; this.prefix = prefix; }
  read(slot) {
    const raw = this.storage.getItem(this.prefix + slot);
    if (raw === null || raw === undefined) return undefined;
    try {
      return JSON.parse(raw);
    } catch {
      return {}; // Not JSON: an entry nobody can read, removed by the reader.
    }
  }
  remove(slot) { this.storage.removeItem(this.prefix + slot); }
  // Read and write run in one synchronous step inside a lock the tabs share (Web Locks), so no other tab's
  // compare-and-set of this slot can come between them.
  cas(slot, expected, next) {
    return withLock(`oidc-caep-client:store:${this.prefix}${slot}`, async () => {
      if (this.read(slot)?.version !== expected) return false;
      if (next === undefined) this.remove(slot);
      else this.storage.setItem(this.prefix + slot, JSON.stringify(next));
      return true;
    });
  }
}

class IndexedDBBackend {
  /** @param {string} database */
  constructor(database) { this.database = database; }

  #open() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(this.database, 1);
      req.onupgradeneeded = () => req.result.createObjectStore('tokens');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async #tx(mode, fn) {
    const db = await this.#open();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction('tokens', mode);
        let result;
        fn(tx.objectStore('tokens'), (r) => { result = r; });
        tx.oncomplete = () => resolve(result);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  read(slot) {
    return this.#tx('readonly', (s, done) => {
      const req = s.get(slot);
      req.onsuccess = () => done(req.result);
    });
  }

  remove(slot) { return this.#tx('readwrite', (s) => s.delete(slot)); }

  // One readwrite transaction: IndexedDB runs them one at a time per object store, across tabs.
  cas(slot, expected, next) {
    return this.#tx('readwrite', (s, done) => {
      done(false);
      const req = s.get(slot);
      req.onsuccess = () => {
        if (req.result?.version !== expected) return;
        if (next === undefined) s.delete(slot);
        else s.put(next, slot);
        done(true);
      };
    });
  }
}

/** An application's store, which is handed slots and records. */
class AppStoreBackend {
  /** @param {TokenStore} store */
  constructor(store) { this.store = store; }
  read(slot) { return this.store.get(slot); }
  remove(slot) { return this.store.delete(slot); }
  async cas(slot, expected, next) {
    if (typeof this.store.compareAndSet === 'function') return !!(await this.store.compareAndSet(slot, expected, next));
    // No compare-and-set: read, compare, write. Not atomic across processes (documented).
    const current = await this.store.get(slot);
    if (/** @type {any} */ (current)?.version !== expected) return false;
    if (next === undefined) await this.store.delete(slot);
    else await this.store.set(slot, next);
    return true;
  }
}

// ---------------------------------------------------------------------------------------------------------

/**
 * What every store of this library is: records under hashed slots, sealed with a `CacheKeyProvider`
 * (or plaintext without one, for an application store that was given none).
 *
 * `get`/`set`/`delete` take the application's key and value, as before; `getEntry`, `compareAndSet` and
 * `deleteIf` expose the entry's version for a compare-and-set.
 */
export class SealedStore {
  #backend;
  #provider;
  #namespace;

  /**
   * @param {{ backend: any, namespace: string, cacheKeyProvider: import('./cache-crypto.js').CacheKeyProvider|null }} opts
   */
  constructor({ backend, namespace, cacheKeyProvider }) {
    this.#backend = backend;
    this.#namespace = namespace;
    this.#provider = cacheKeyProvider ?? null;
  }

  /** Whether entries are encrypted. */
  get encrypted() { return !!this.#provider; }

  /** @protected */
  get backend() { return this.#backend; }

  /**
   * The slot `key` is stored under.
   * @param {string} key
   * @returns {Promise<string>}
   */
  slotOf(key) { return slotKey(this.#provider, key); }

  async #decode(slot, raw) {
    if (raw === undefined || raw === null) return undefined;
    if (this.#provider) return (await open(this.#provider, this.#namespace, slot, raw)) ?? INVALID;
    const ok = typeof raw === 'object' && raw.v === 1 && !('ct' in raw) && 'value' in raw && Number.isSafeInteger(raw.version);
    return ok ? raw : INVALID;
  }

  async #encode(slot, record) {
    if (this.#provider) return seal(this.#provider, this.#namespace, slot, record);
    return { v: 1, ...record };
  }

  /**
   * The entry for `key`. One that does not decrypt or authenticate (a legacy plaintext entry when a key is
   * configured, another key's, a tampered one) is deleted and answered as none.
   * @param {string} key
   * @returns {Promise<CacheEntry|undefined>}
   */
  async getEntry(key) {
    const slot = await this.slotOf(key);
    const raw = await this.#backend.read(slot);
    const record = await this.#decode(slot, raw);
    if (record === INVALID) {
      await this.#backend.cas(slot, raw?.version, undefined);
      return undefined;
    }
    if (!record) return undefined;
    const { value, version, createdAt, lastUsedAt } = record;
    return { value, version, createdAt, lastUsedAt };
  }

  /**
   * @param {string} key
   * @returns {Promise<any>}
   */
  async get(key) { return (await this.getEntry(key))?.value; }

  /**
   * Writes a new value for `key` (a new entry: `createdAt` is now unless given).
   * @param {string} key
   * @param {any} value
   * @param {{ createdAt?: number }} [opts]
   */
  async set(key, value, { createdAt } = {}) {
    const slot = await this.slotOf(key);
    for (let attempt = 0; attempt < 32; attempt++) {
      const raw = await this.#backend.read(slot);
      const now = Date.now();
      const record = { version: nextVersion(raw?.version), createdAt: createdAt ?? now, lastUsedAt: now, value };
      if (await this.#backend.cas(slot, raw?.version, await this.#encode(slot, record))) return;
    }
    throw new OIDCClientError('The store kept changing under this write', { code: 'store_conflict' });
  }

  /**
   * Replaces the value for `key` only if its entry is still at `expectedVersion` (`undefined`: no entry).
   * Never resurrects an entry deleted meanwhile.
   * @param {string} key
   * @param {number|undefined} expectedVersion
   * @param {any} value
   * @param {{ createdAt?: number, lastUsedAt?: number }} [opts]
   * @returns {Promise<boolean>}
   */
  async compareAndSet(key, expectedVersion, value, { createdAt, lastUsedAt } = {}) {
    const slot = await this.slotOf(key);
    const raw = await this.#backend.read(slot);
    if (raw?.version !== expectedVersion) return false;
    const now = Date.now();
    const record = { version: nextVersion(expectedVersion), createdAt: createdAt ?? now, lastUsedAt: lastUsedAt ?? now, value };
    return !!(await this.#backend.cas(slot, expectedVersion, await this.#encode(slot, record)));
  }

  /** @param {string} key */
  async delete(key) { await this.#backend.remove(await this.slotOf(key)); }

  /**
   * Deletes `key`'s entry only if it is still at `version`.
   * @param {string} key
   * @param {number} version
   * @returns {Promise<boolean>}
   */
  async deleteIf(key, version) { return !!(await this.#backend.cas(await this.slotOf(key), version, undefined)); }

  toString() { return `[${this.constructor.name}]`; }
  toJSON() { return `[${this.constructor.name}]`; }
  [INSPECT]() { return `[${this.constructor.name}]`; }
}

let warnedPlaintext = false;

/**
 * The store the token and account managers use: one of this library's as it is, or an application's
 * store wrapped so that it is handed hashed slots and records (encrypted with `cacheKeyProvider`, else
 * plaintext with one console warning per page naming that option).
 * @param {TokenStore|SealedStore} store
 * @param {{ cacheKeyProvider?: import('./cache-crypto.js').CacheKeyProvider, namespace?: string }} [opts]
 * @returns {SealedStore}
 */
export function asSealedStore(store, { cacheKeyProvider, namespace = 'tokens' } = {}) {
  if (store instanceof SealedStore) return store;
  if (!cacheKeyProvider && !warnedPlaintext) {
    warnedPlaintext = true;
    console.warn('[oidc-caep-client] an application-supplied token store keeps its entries in plaintext; '
      + 'set the cacheKeyProvider option to encrypt them.');
  }
  return new SealedStore({ backend: new AppStoreBackend(store), namespace, cacheKeyProvider: cacheKeyProvider ?? null });
}

/**
 * Tokens in memory only (the default, and what the browser-based apps BCP recommends): nothing
 * persists, so a page reload means signing in again, and nothing is left behind in storage for
 * injected script to read later. Entries are encrypted with a random non-extractable key generated in
 * memory (`RandomCacheKeyProvider`), so a heap snapshot holds ciphertext, not tokens.
 */
export class MemoryTokenStore extends SealedStore {
  /**
   * @param {{ cacheKeyProvider?: import('./cache-crypto.js').CacheKeyProvider, map?: Map<string, any>, namespace?: string }} [opts]
   *        `map` shares one backing map between stores (as several processes share one store); give
   *        them the same `cacheKeyProvider` too.
   */
  constructor({ cacheKeyProvider = new RandomCacheKeyProvider(), map = new Map(), namespace = 'memory' } = {}) {
    super({ backend: new MapBackend(map), namespace, cacheKeyProvider });
  }

  /** @returns {string[]} The slots held (hashed keys). */
  keys() { return this.backend.slots(); }
}

/**
 * Tokens in Web Storage (sessionStorage by default), so a reload keeps the session. Entries are
 * encrypted with a non-extractable key kept in IndexedDB (`IndexedDBCacheKeyProvider`); where IndexedDB
 * does not work the key is in memory, and a reload then signs in again. Script running in the page can
 * still ask that key to decrypt: pair this with DPoP so the tokens are useless without the
 * non-extractable DPoP key.
 */
export class WebStorageTokenStore extends SealedStore {
  /** @param {{ storage?: Storage, prefix?: string, cacheKeyProvider?: import('./cache-crypto.js').CacheKeyProvider }} [opts] */
  constructor({ storage = globalThis.sessionStorage, prefix = 'oidc-caep-client:tokens:', cacheKeyProvider } = {}) {
    if (!storage) throw new TypeError('Web Storage is not available here');
    super({ backend: new WebStorageBackend(storage, prefix), namespace: prefix, cacheKeyProvider: cacheKeyProvider ?? defaultPersistentKeyProvider() });
  }
}

/**
 * Tokens in IndexedDB, shared by every tab of this origin and kept until deleted. This is the cache an
 * AccountManager uses for all the accounts signed in in this browser. Entries are encrypted as in
 * `WebStorageTokenStore`; pair it with DPoP all the same.
 */
export class IndexedDBTokenStore extends SealedStore {
  /** @param {{ database?: string, cacheKeyProvider?: import('./cache-crypto.js').CacheKeyProvider }} [opts] */
  constructor({ database = 'oidc-caep-client-tokens', cacheKeyProvider } = {}) {
    if (typeof indexedDB === 'undefined') throw new TypeError('IndexedDB is not available here');
    super({ backend: new IndexedDBBackend(database), namespace: database, cacheKeyProvider: cacheKeyProvider ?? defaultPersistentKeyProvider() });
  }
}

/**
 * Authorization transactions (state, nonce, PKCE verifier) between the redirect to the OP and the
 * callback. Keyed by a hash of `state`; `take()` removes the entry as it reads it, so each transaction —
 * and therefore each authorization response — can be used exactly once.
 *
 * Uses sessionStorage when present (per tab, cleared when the tab closes, survives the round trip to
 * the OP) and memory otherwise. A transaction is encrypted: in sessionStorage with the key kept in
 * IndexedDB (it has to outlive the page, which the redirect unloads), where IndexedDB works; otherwise
 * it is kept as before, in plaintext, because a key in memory would not survive the redirect and the
 * sign-in could never complete. In memory, with a random in-memory key. `cacheKeyProvider` overrides
 * both (`null`: plaintext).
 */
export class TransactionStore {
  #storage;
  #memory = new Map();
  #prefix;
  #provider;
  /** @type {Promise<import('./cache-crypto.js').CacheKeyProvider|null>|undefined} */
  #ready;

  /**
   * @param {{ storage?: Storage|null, prefix?: string, cacheKeyProvider?: import('./cache-crypto.js').CacheKeyProvider|null }} [opts]
   */
  constructor({ storage = globalThis.sessionStorage ?? null, prefix = 'oidc-caep-client:txn:', cacheKeyProvider } = {}) {
    this.#storage = storage;
    this.#prefix = prefix;
    this.#provider = cacheKeyProvider;
  }

  #key() {
    this.#ready ??= (async () => {
      if (this.#provider !== undefined) return this.#provider;
      if (!this.#storage) return new RandomCacheKeyProvider();
      const p = defaultPersistentKeyProvider();
      return (await p.isPersistent()) ? p : null;
    })();
    return this.#ready;
  }

  /** @param {string} id @param {Record<string, any>} transaction */
  async set(id, transaction) {
    const provider = await this.#key();
    const slot = await slotKey(provider, id);
    const value = provider
      ? JSON.stringify({ ...(await seal(provider, this.#prefix, slot, { value: transaction })), createdAt: transaction.createdAt ?? Date.now() })
      : JSON.stringify(transaction);
    if (this.#storage) this.#storage.setItem(this.#prefix + slot, value);
    else this.#memory.set(slot, value);
  }

  /**
   * Reads and removes a transaction.
   * @param {string} id
   * @returns {Promise<Record<string, any>|undefined>}
   */
  async take(id) {
    if (typeof id !== 'string' || !id) return undefined;
    const provider = await this.#key();
    const slot = await slotKey(provider, id);
    // Read and remove in one synchronous step: two callbacks with one state cannot both get it.
    let raw;
    if (this.#storage) {
      raw = this.#storage.getItem(this.#prefix + slot);
      this.#storage.removeItem(this.#prefix + slot);
    } else {
      raw = this.#memory.get(slot);
      this.#memory.delete(slot);
    }
    if (!raw) return undefined;
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return undefined;
    }
    if (!provider) return parsed && typeof parsed === 'object' && !('ct' in parsed) ? parsed : undefined;
    return (await open(provider, this.#prefix, slot, parsed))?.value;
  }

  /**
   * Removes transactions older than `maxAgeMs` (abandoned sign-ins).
   * @param {number} maxAgeMs
   */
  sweep(maxAgeMs) {
    const cutoff = Date.now() - maxAgeMs;
    const expired = (raw) => {
      try {
        return (JSON.parse(raw).createdAt ?? 0) < cutoff;
      } catch {
        return true;
      }
    };
    if (this.#storage) {
      for (let i = this.#storage.length - 1; i >= 0; i--) {
        const k = this.#storage.key(i);
        if (k?.startsWith(this.#prefix) && expired(this.#storage.getItem(k))) this.#storage.removeItem(k);
      }
    } else {
      for (const [k, raw] of this.#memory) if (expired(raw)) this.#memory.delete(k);
    }
  }

  toString() { return '[TransactionStore]'; }
  toJSON() { return '[TransactionStore]'; }
  [INSPECT]() { return '[TransactionStore]'; }
}
