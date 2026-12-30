/**
 * Storage for tokens and for in-flight authorization transactions.
 *
 * Every store this library builds keeps ENCRYPTED entries (AES-256-GCM through WebCrypto, see
 * `cache-crypto.js`) under HASHED slot keys, each entry carrying a `version`, `createdAt` and `lastUsedAt`.
 * The value an application reads back is exactly the value it wrote.
 *
 * WHICH PATH ENCRYPTS. WebCrypto is asynchronous, so encryption is in the asynchronous methods:
 * `getAsync`, `setAsync`, `deleteAsync`, `getEntry`, `compareAndSet`, `deleteIf`, which the library itself
 * uses. `MemoryTokenStore` and `WebStorageTokenStore` keep their synchronous `get`/`set`/`delete` exactly as
 * before, as a PLAINTEXT path under the caller's key: they read and write only what was written through
 * them, and the library encrypts such an entry (and removes the plaintext) the next time it reads that key.
 * `delete` also removes the encrypted entry. The other stores' `get`/`set`/`delete` were asynchronous and
 * are the encrypted path.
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
 * @property {(slot: string, expectedVersion: string|undefined, next: object|undefined) => Promise<boolean>|boolean} [compareAndSet]
 */

/** @typedef {Record<string, any>} StoredTokens  A token set as a store keeps it (`TokenSet#toStorable()`). */

/**
 * One entry as a store holds it.
 * @typedef {object} CacheEntry
 * @property {any} value
 * @property {string} version     `<generation>.<counter>`: a new random generation for a new entry, the
 *           counter raised by every write of it.
 * @property {number} createdAt   When the value was first written (ms); kept across refreshes.
 * @property {number} lastUsedAt  When the value was last read (ms), written back at most once a minute.
 */

import { defaultPersistentKeyProvider, open, openEnvelope, RandomCacheKeyProvider, seal, slotKey } from './cache-crypto.js';
import { OIDCClientError } from './errors.js';
import { randomToken, withLock } from './util.js';

const INSPECT = Symbol.for('nodejs.util.inspect.custom');
const INVALID = Symbol('invalid');

const VERSION = /^([A-Za-z0-9_-]{16})\.([1-9][0-9]{0,14})$/;

/**
 * The next version of a slot. A version is `<generation>.<counter>`: a new entry (nothing in the slot)
 * gets a random 96-bit generation and counter 1, and each write of that entry raises the counter. So a
 * slot that is deleted and written again never comes back to a version an earlier entry had, whichever
 * process or clock wrote it: a refresh that read the old entry cannot compare-and-set over the new one.
 * @param {unknown} previous
 * @returns {string}
 */
function nextVersion(previous) {
  const m = typeof previous === 'string' ? VERSION.exec(previous) : null;
  return m ? `${m[1]}.${Number(m[2]) + 1}` : `${randomToken(12)}.1`;
}

/** @param {unknown} v */
function isVersion(v) { return typeof v === 'string' && VERSION.test(v); }

// ---------------------------------------------------------------------------------------------------------
// Backends: where the records physically go. Each offers read/remove and an atomic compare-and-set.
// ---------------------------------------------------------------------------------------------------------

class MapBackend {
  /** @param {Map<string, any>} map */
  constructor(map) { this.map = map; }
  read(slot) { return this.map.get(slot); }
  write(slot, value) { this.map.set(slot, value); }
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
  write(slot, value) { this.storage.setItem(this.prefix + slot, JSON.stringify(value)); }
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
  /** Keys deleted through a synchronous `delete()` whose encrypted entry is still being removed. */
  #tombstones = new Set();
  /** Per key, a count of synchronous set()/delete() calls, and of setAsync() calls: which write is newer. */
  #syncGen = new Map();
  #asyncGen = new Map();
  /** The keys this instance wrote, and their slots, so `keys()` can name them without the store holding them. */
  #logical = new Map();
  #syncLegacy;

  /**
   * @param {{ backend: any, namespace: string, cacheKeyProvider: import('./cache-crypto.js').CacheKeyProvider|null, syncLegacy?: boolean }} opts
   */
  constructor({ backend, namespace, cacheKeyProvider, syncLegacy = false }) {
    this.#backend = backend;
    this.#namespace = namespace;
    this.#provider = cacheKeyProvider ?? null;
    this.#syncLegacy = syncLegacy;
  }

  /** Whether entries are encrypted. */
  get encrypted() { return !!this.#provider; }

  /** @protected */
  get backend() { return this.#backend; }

  /** @protected The keys this instance wrote whose slot is still held (synchronous backends only). */
  logicalKeys() {
    return [...this.#logical].filter(([, slot]) => this.#backend.read(slot) !== undefined).map(([k]) => k);
  }

  /**
   * The slot `key` is stored under.
   * @param {string} key
   * @returns {Promise<string>}
   */
  async slotOf(key) {
    try {
      return await slotKey(this.#provider, key);
    } catch (err) {
      throw unavailable(err);
    }
  }

  /** What is in a slot: a record, nothing, a miss (keep it), or INVALID (delete it). */
  async #decode(slot, raw) {
    if (raw === undefined || raw === null) return undefined;
    if (!this.#provider) {
      // An envelope is another reader's, one that holds a key: kept for it, a miss here.
      if (raw && typeof raw === 'object' && raw.v === 1 && 'ct' in raw) return MISS;
      return isRecord(raw) ? raw : INVALID;
    }
    let result;
    try {
      result = await openEnvelope(this.#provider, this.#namespace, slot, raw);
    } catch (err) {
      // The provider failed (an outage, a KMS callback that threw): the entry is not touched.
      throw unavailable(err);
    }
    if (result.record) return isVersion(result.record.version) ? result.record : INVALID;
    return result.miss ? MISS : INVALID;
  }

  async #encode(slot, record) {
    if (!this.#provider) return { v: 1, ...record };
    try {
      return await seal(this.#provider, this.#namespace, slot, record);
    } catch (err) {
      throw unavailable(err);
    }
  }

  /**
   * The entry for `key`, or undefined. An entry that does not authenticate or is not an envelope (a
   * plaintext record when a key is configured, a tampered one) is deleted. One written under a key id
   * the provider does not know is a miss and is KEPT: during a rolling rotation another process may
   * know it. A provider that fails throws `cache_key_unavailable` and leaves the entry alone.
   *
   * A plaintext value kept under the caller's own key is migrated (encrypted into its slot and removed)
   * only by a store with a synchronous plaintext path (`MemoryTokenStore`, `WebStorageTokenStore`), or
   * by one with no key configured. Anywhere else it is removed and answered as none.
   *
   * With `{ strict: true }`, an entry that is there but cannot be read yet (an unknown key id) throws
   * `cache_key_unavailable` instead of answering none, for a caller that would otherwise overwrite it.
   * @param {string} key
   * @param {{ strict?: boolean }} [opts]
   * @returns {Promise<CacheEntry|undefined>}
   */
  async getEntry(key, { strict = false } = {}) {
    const slot = await this.slotOf(key);
    // After a synchronous set() or delete(), the encrypted entry is older than the plaintext path.
    const raw = this.#tombstones.has(key) ? undefined : await this.#backend.read(slot);
    const record = await this.#decode(slot, raw);
    if (record === MISS) {
      if (strict) {
        const err = new OIDCClientError('The cache entry is under a key this process does not hold yet', { code: 'cache_key_unavailable' });
        /** @type {any} */ (err).unreadable = true;
        throw err;
      }
      return undefined;
    }
    if (record === INVALID) {
      await this.#backend.cas(slot, raw?.version, undefined);
      return undefined;
    }
    if (!record) {
      const legacy = key === slot ? undefined : await this.#backend.read(key);
      if (legacy === undefined || legacy === null || isEnvelopeOrRecord(legacy)) return undefined;
      if (!this.#syncLegacy && this.#provider) {
        // Not a migration path: with a key configured, only what the key sealed is a session.
        await this.#backend.remove(key);
        return undefined;
      }
      await this.setAsync(key, legacy);
      if (!this.#syncLegacy) await this.#backend.remove(key);
      return this.getEntry(key, { strict });
    }
    this.#logical.set(key, slot);
    const { value, version, createdAt, lastUsedAt } = record;
    return { value, version, createdAt, lastUsedAt };
  }

  /**
   * @param {string} key
   * @returns {Promise<any>}
   */
  async getAsync(key) { return (await this.getEntry(key))?.value; }

  /**
   * Writes a new value for `key` (a new entry: `createdAt` is now unless given). `newGeneration` (a
   * sign-in) starts a new generation in the version even where the slot holds an entry already.
   * @param {string} key
   * @param {any} value
   * @param {{ createdAt?: number, newGeneration?: boolean }} [opts]
   */
  async setAsync(key, value, { createdAt, newGeneration = false } = {}) {
    this.#asyncGen.set(key, (this.#asyncGen.get(key) ?? 0) + 1);
    this.#tombstones.delete(key);
    const syncBefore = this.#syncGen.get(key) ?? 0;
    const slot = await this.slotOf(key);
    for (let attempt = 0; attempt < 32; attempt++) {
      const raw = await this.#backend.read(slot);
      const now = Date.now();
      const record = { version: nextVersion(newGeneration ? undefined : raw?.version), createdAt: createdAt ?? now, lastUsedAt: now, value };
      if (await this.#backend.cas(slot, raw?.version, await this.#encode(slot, record))) {
        if (this.#syncLegacy && (this.#syncGen.get(key) ?? 0) !== syncBefore) {
          // A synchronous set() or delete() came in while this write was being sealed: it is the newer
          // one, so this entry is withdrawn and the plaintext path's value stands.
          await this.#backend.cas(slot, record.version, undefined);
          return;
        }
        this.#logical.set(key, slot);
        // A plaintext value under the caller's key is older than this write and must not come back. It is
        // removed only now, once the write has succeeded.
        if (this.#syncLegacy) this.#backend.remove(key);
        return;
      }
    }
    throw new OIDCClientError('The store kept changing under this write', { code: 'store_conflict' });
  }

  /**
   * Replaces the value for `key` only if its entry is still at `expectedVersion` (`undefined`: no entry).
   * Never resurrects an entry deleted meanwhile, and never writes over a newer entry in the same slot.
   * @param {string} key
   * @param {string|undefined} expectedVersion
   * @param {any} value
   * @param {{ createdAt?: number, lastUsedAt?: number }} [opts]
   * @returns {Promise<boolean>}
   */
  async compareAndSet(key, expectedVersion, value, { createdAt, lastUsedAt } = {}) {
    if (this.#tombstones.has(key)) return false;
    const slot = await this.slotOf(key);
    const raw = await this.#backend.read(slot);
    if (raw?.version !== expectedVersion) return false;
    const now = Date.now();
    const record = { version: nextVersion(expectedVersion), createdAt: createdAt ?? now, lastUsedAt: lastUsedAt ?? now, value };
    const ok = !!(await this.#backend.cas(slot, expectedVersion, await this.#encode(slot, record)));
    if (ok) this.#logical.set(key, slot);
    return ok;
  }

  /** @param {string} key */
  async deleteAsync(key) {
    this.#logical.delete(key);
    await this.#backend.remove(await this.slotOf(key));
    if (this.#syncLegacy) this.#backend.remove(key);
  }

  /**
   * Deletes `key`'s entry only if it is still at `version`.
   * @param {string} key
   * @param {string} version
   * @returns {Promise<boolean>}
   */
  async deleteIf(key, version) {
    return this.#deleteIf(key, version);
  }

  /**
   * The version of `key`'s entry, read without decrypting (undefined: none). Its generation, the part
   * before the dot, is set when a sign-in writes the entry and kept by every later write of it.
   * @param {string} key
   * @returns {Promise<string|undefined>}
   */
  async versionOf(key) {
    if (this.#tombstones.has(key)) return undefined;
    const raw = await this.#backend.read(await this.slotOf(key));
    return isVersion(raw?.version) ? raw.version : undefined;
  }

  /** @param {string} key @param {string} version */
  async #deleteIf(key, version) {
    const ok = !!(await this.#backend.cas(await this.slotOf(key), version, undefined));
    if (ok) this.#logical.delete(key);
    return ok;
  }

  // The asynchronous methods are this store's get/set/delete unless a subclass keeps synchronous ones.

  /** @param {string} key @returns {any} */
  get(key) { return this.getAsync(key); }

  /** @param {string} key @param {any} value @returns {any} */
  set(key, value) { return this.setAsync(key, value); }

  /** @param {string} key @returns {any} */
  delete(key) { return this.deleteAsync(key); }

  /**
   * @protected The synchronous plaintext path of a store whose backend answers synchronously.
   * @param {string} key
   */
  syncGet(key) {
    const v = this.#backend.read(key);
    return v === null || isEnvelopeOrRecord(v) ? undefined : v;
  }

  /** @protected @param {string} key @param {any} value */
  syncSet(key, value) {
    this.#backend.write(key, value);
    // The plaintext value is now the newest; an encrypted one for the key is older and is removed.
    this.#dropSealed(key);
  }

  /** @protected @param {string} key */
  syncDelete(key) {
    this.#backend.remove(key);
    this.#logical.delete(key);
    this.#dropSealed(key);
  }

  /**
   * Removes the encrypted entry for `key` once its slot is known, unless a newer encrypted write has
   * happened meanwhile; until then the key reads as absent (or as its plaintext value).
   */
  #dropSealed(key) {
    const gen = (this.#syncGen.get(key) ?? 0) + 1;
    this.#syncGen.set(key, gen);
    const asyncAt = this.#asyncGen.get(key) ?? 0;
    this.#tombstones.add(key);
    const settle = () => {
      if (this.#syncGen.get(key) === gen) this.#tombstones.delete(key);
    };
    this.slotOf(key).then((slot) => {
      // Not when a setAsync() started since: that write is newer than this call.
      if ((this.#asyncGen.get(key) ?? 0) === asyncAt) this.#backend.remove(slot);
      settle();
    }, settle);
  }

  toString() { return `[${this.constructor.name}]`; }
  toJSON() { return `[${this.constructor.name}]`; }
  [INSPECT]() { return `[${this.constructor.name}]`; }
}

const MISS = Symbol('miss');

/** A provider failure, reported without touching the entry. */
function unavailable(cause) {
  return new OIDCClientError('The cache key provider failed; the entry was left as it is', { code: 'cache_key_unavailable', cause });
}

/** A plaintext record of this library: `{ v: 1, version, createdAt, lastUsedAt, value }`. */
function isRecord(raw) {
  return !!raw && typeof raw === 'object' && raw.v === 1 && 'value' in raw && isVersion(raw.version);
}

/** Something this library wrote into a slot (an envelope or a plaintext record), not a caller's value. */
function isEnvelopeOrRecord(raw) {
  return !!raw && typeof raw === 'object' && raw.v === 1 && ('ct' in raw || isRecord(raw));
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
 * injected script to read later. What the library stores here (`setAsync`) is encrypted with a random
 * non-extractable key the STORE generates in memory (`RandomCacheKeyProvider`): every client and manager
 * over one store instance shares it. A heap snapshot holds ciphertext, not tokens. `get`/`set`/`delete`
 * stay synchronous and plaintext, as before.
 */
export class MemoryTokenStore extends SealedStore {
  /**
   * @param {{ cacheKeyProvider?: import('./cache-crypto.js').CacheKeyProvider, map?: Map<string, any>, namespace?: string }} [opts]
   *        `map` shares one backing map between stores (as several processes share one store); give
   *        them the same `cacheKeyProvider` too.
   */
  constructor({ cacheKeyProvider = new RandomCacheKeyProvider(), map = new Map(), namespace = 'memory' } = {}) {
    super({ backend: new MapBackend(map), namespace, cacheKeyProvider, syncLegacy: true });
  }

  /**
   * The value kept under `key` through `set()` (synchronous, plaintext). What the library wrote is
   * encrypted: read it with `getAsync()`.
   * @param {string} key
   * @returns {StoredTokens|undefined}
   */
  get(key) { return this.syncGet(key); }

  /** @param {string} key @param {StoredTokens} value */
  set(key, value) { this.syncSet(key, value); }

  /** Removes `key`, both its plaintext value and its encrypted entry. @param {string} key */
  delete(key) { this.syncDelete(key); }

  /**
   * The keys held: those written through `set()`, and those this instance encrypted or read (it
   * remembers them in memory; the map holds only their hashed slots). An entry another instance wrote
   * into a shared `map` is listed once this instance has read it.
   * @returns {string[]}
   */
  keys() {
    const out = new Set(this.logicalKeys());
    for (const [k, v] of this.backend.map) if (!isEnvelopeOrRecord(v)) out.add(k);
    return [...out];
  }
}

/**
 * Tokens in Web Storage (sessionStorage by default), so a reload keeps the session. What the library
 * stores here (`setAsync`) is encrypted with a non-extractable key kept in IndexedDB
 * (`IndexedDBCacheKeyProvider`); where IndexedDB does not work the key is in memory, and a reload then
 * signs in again. `get`/`set`/`delete` stay synchronous and plaintext, as before. Script running in the
 * page can still ask that key to decrypt: pair this with DPoP so the tokens are useless without the
 * non-extractable DPoP key.
 */
export class WebStorageTokenStore extends SealedStore {
  /** @param {{ storage?: Storage, prefix?: string, cacheKeyProvider?: import('./cache-crypto.js').CacheKeyProvider }} [opts] */
  constructor({ storage = globalThis.sessionStorage, prefix = 'oidc-caep-client:tokens:', cacheKeyProvider } = {}) {
    if (!storage) throw new TypeError('Web Storage is not available here');
    super({ backend: new WebStorageBackend(storage, prefix), namespace: prefix, cacheKeyProvider: cacheKeyProvider ?? defaultPersistentKeyProvider(), syncLegacy: true });
  }

  /** @param {string} key @returns {StoredTokens|undefined} */
  get(key) { return this.syncGet(key); }

  /** @param {string} key @param {StoredTokens} value */
  set(key, value) { this.syncSet(key, value); }

  /** @param {string} key */
  delete(key) { this.syncDelete(key); }
}

/**
 * Tokens in IndexedDB, shared by every tab of this origin and kept until deleted. This is the cache an
 * AccountManager uses for all the accounts signed in in this browser. Its `get`/`set`/`delete` are
 * asynchronous and encrypted as in `WebStorageTokenStore`; pair it with DPoP all the same.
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
 * callback. `take()` removes the entry as it reads it, so each transaction — and therefore each
 * authorization response — can be used exactly once.
 *
 * Uses sessionStorage when present (per tab, cleared when the tab closes, survives the round trip to
 * the OP) and memory otherwise.
 *
 * WHICH PATH ENCRYPTS: `setAsync`/`takeAsync`, which the client uses. They key a transaction by a hash
 * of `state` and encrypt it: in sessionStorage with the key kept in IndexedDB (it has to outlive the
 * page, which the redirect unloads), where IndexedDB works, and otherwise in plaintext as before,
 * because a key in memory would not survive the redirect and the sign-in could never complete; in
 * memory, with a random in-memory key. `cacheKeyProvider` overrides both (`null`: plaintext).
 * `set`/`take` stay synchronous and plaintext, under `state`, exactly as before; `takeAsync` also finds
 * a transaction `set` wrote.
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

  #put(name, value) {
    if (this.#storage) this.#storage.setItem(this.#prefix + name, value);
    else this.#memory.set(name, value);
  }

  /** Reads and removes in one synchronous step: two callbacks with one state cannot both get it. */
  #pull(name) {
    let raw;
    if (this.#storage) {
      raw = this.#storage.getItem(this.#prefix + name);
      this.#storage.removeItem(this.#prefix + name);
    } else {
      raw = this.#memory.get(name);
      this.#memory.delete(name);
    }
    return raw;
  }

  /**
   * Keeps a transaction in plaintext under `id` (synchronous, as before). The client uses `setAsync`.
   * @param {string} id @param {Record<string, any>} transaction
   */
  set(id, transaction) {
    this.#put(id, JSON.stringify(transaction));
  }

  /**
   * Reads and removes a transaction `set()` kept (synchronous, as before).
   * @param {string} id
   * @returns {Record<string, any>|undefined}
   */
  take(id) {
    if (typeof id !== 'string' || !id) return undefined;
    const raw = this.#pull(id);
    return raw ? JSON.parse(raw) : undefined;
  }

  /**
   * Keeps a transaction encrypted, under a hash of `id`.
   * @param {string} id @param {Record<string, any>} transaction
   */
  async setAsync(id, transaction) {
    const provider = await this.#key();
    const slot = await slotKey(provider, id);
    const value = provider
      ? JSON.stringify({ ...(await seal(provider, this.#prefix, slot, { value: transaction })), createdAt: transaction.createdAt ?? Date.now() })
      : JSON.stringify(transaction);
    this.#put(slot, value);
  }

  /**
   * Reads and removes a transaction, whichever of `setAsync` or `set` kept it.
   * @param {string} id
   * @returns {Promise<Record<string, any>|undefined>}
   */
  async takeAsync(id) {
    if (typeof id !== 'string' || !id) return undefined;
    const provider = await this.#key();
    const slot = await slotKey(provider, id);
    const raw = this.#pull(slot);
    if (!raw) return this.take(id);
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
