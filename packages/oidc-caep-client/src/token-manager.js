import { OAuthError, OIDCClientError } from './errors.js';
import { asSealedStore, MemoryTokenStore } from './stores.js';
import { TokenSet } from './token-set.js';
import { Emitter, withLock } from './util.js';

const MAX_TIMEOUT_MS = 2 ** 31 - 1;
const DAY_MS = 86_400_000;
/** `lastUsedAt` is written back at most this often, so reads stay cheap. */
const TOUCH_INTERVAL_MS = 60_000;

/**
 * Caches TokenSets per key (typically a user session id) and keeps them fresh.
 *
 * - `getAccessToken(key)` always returns a token valid for at least `refreshSkewSec`, refreshing on demand.
 * - With `autoRefresh` (default), a timer refreshes each token `refreshSkewSec` before it expires.
 * - Concurrent refreshes for the same key are coalesced into one token-endpoint call; across tabs sharing
 *   a store, a refresh holds a Web Lock and reuses the tokens another tab has just obtained, so a rotating
 *   refresh token is never presented twice. The new tokens are written back by compare-and-set against
 *   the entry the refresh read, so a refresh never brings back tokens that were deleted while it ran.
 * - An entry unused for `idleTimeout`, or older than `absoluteLifetime`, is deleted when it is read and
 *   answered as no tokens.
 * - `set(key, ts, { schedule: false })` / `unschedule(key)` keep a key's tokens without refreshing them.
 *
 * Events:
 *   "refreshed"      (key, tokenSet)  — new tokens obtained via refresh_token
 *   "refresh_error"  (key, error)     — refresh failed (tokens are dropped if the grant is invalid)
 *   "expired"        (key)            — tokens for key could not be renewed and were removed
 *   "lifetime"       (key, which)     — tokens removed at a read: `which` is "idle" or "absolute"
 *   "removed"        (key)            — tokens deleted via delete()
 */
export class TokenManager extends Emitter {
  #client;
  /** @type {import('./stores.js').SealedStore} */
  #store;
  #timers = new Map();
  #wanted = new Set();
  #inflight = new Map();
  #opts;

  /**
   * @param {import('./oidc-client.js').OIDCClient} client
   * @param {{ store?: import('./stores.js').TokenStore, cacheKeyProvider?: import('./cache-crypto.js').CacheKeyProvider,
   *   idleTimeout?: number, absoluteLifetime?: number, refreshSkewSec?: number, autoRefresh?: boolean,
   *   minRefreshDelayMs?: number, retryDelayMs?: number }} [opts]
   *   `cacheKeyProvider` encrypts an application-supplied `store` (this library's stores have their own).
   *   `idleTimeout` (default 24 h) and `absoluteLifetime` (default 30 days) are milliseconds; 0 turns one off.
   */
  constructor(client, {
    store = new MemoryTokenStore(), cacheKeyProvider, idleTimeout = DAY_MS, absoluteLifetime = 30 * DAY_MS,
    refreshSkewSec = 60, autoRefresh = true, minRefreshDelayMs = 1000, retryDelayMs = 5000,
  } = {}) {
    super();
    for (const [name, v] of Object.entries({ idleTimeout, absoluteLifetime })) {
      if (!Number.isFinite(v) || v < 0) throw new TypeError(`${name} must be a number of milliseconds, 0 for none`);
    }
    this.#client = client;
    this.#store = asSealedStore(store, { cacheKeyProvider });
    this.#opts = { refreshSkewSec, autoRefresh, minRefreshDelayMs, retryDelayMs, idleTimeout, absoluteLifetime };
  }

  /**
   * Stores tokens for a key (a new entry: its absolute lifetime starts now) and, unless `schedule: false`,
   * schedules their proactive refresh.
   * @param {string} key
   * @param {TokenSet|object} tokenSet
   * @param {{ schedule?: boolean }} [opts]
   */
  async set(key, tokenSet, { schedule = true } = {}) {
    const ts = TokenSet.from(tokenSet);
    // A sign-in: a new generation, so a security event recorded against the previous sign-in's entry
    // (see AccountManager) can tell this one apart without decrypting it.
    await this.#store.setAsync(key, ts.toStorable(), { newGeneration: true });
    if (schedule) this.#wanted.add(key);
    else this.unschedule(key);
    this.#schedule(key, ts);
    return ts;
  }

  /**
   * Schedules the proactive refresh of the tokens already stored for key.
   * @param {string} key
   * @returns {Promise<void>}
   */
  async schedule(key) {
    this.#wanted.add(key);
    const ts = await this.get(key);
    if (ts) this.#schedule(key, ts);
  }

  /**
   * Stops refreshing key's tokens in the background; they stay stored.
   * @param {string} key
   */
  unschedule(key) {
    this.#wanted.delete(key);
    clearTimeout(this.#timers.get(key));
    this.#timers.delete(key);
  }

  /**
   * @param {string} key
   * @param {{ strict?: boolean }} [opts] `strict`: an entry under a key this process does not hold is
   *           thrown as `cache_key_unavailable` (with `unreadable`), not answered as no entry.
   * @returns {Promise<TokenSet|undefined>} Cached tokens (possibly expired) for key.
   */
  async get(key, { strict = false } = {}) {
    const entry = await this.#entry(key, { touch: true, strict });
    return entry ? TokenSet.from(entry.value) : undefined;
  }

  /**
   * The entry for key, checked against the lifetimes. An entry past one is deleted (only if nobody has
   * written it since it was read) and is no entry. With `touch`, `lastUsedAt` is written back when it is
   * more than a minute old, by compare-and-set, and a lost race is simply skipped.
   * @param {string} key
   * @param {{ touch?: boolean, strict?: boolean }} [opts]
   * @returns {Promise<import('./stores.js').CacheEntry|undefined>}
   */
  async #entry(key, { touch = false, strict = false } = {}) {
    const entry = await this.#store.getEntry(key, { strict });
    if (!entry) return undefined;
    const now = Date.now();
    const { idleTimeout, absoluteLifetime } = this.#opts;
    const which = absoluteLifetime && now - (entry.createdAt ?? 0) >= absoluteLifetime ? 'absolute'
      : idleTimeout && now - (entry.lastUsedAt ?? 0) >= idleTimeout ? 'idle' : undefined;
    if (which) {
      await this.#store.deleteIf(key, entry.version);
      this.unschedule(key);
      this.emit('lifetime', key, which);
      return undefined;
    }
    if (touch && now - (entry.lastUsedAt ?? 0) >= TOUCH_INTERVAL_MS) {
      const touched = await this.#store.compareAndSet(key, entry.version, entry.value, { createdAt: entry.createdAt, lastUsedAt: now })
        .catch(() => false);
      if (touched) return { ...entry, lastUsedAt: now };
    }
    return entry;
  }

  /**
   * Returns a usable access token for key, refreshing first if it is expired or about to expire.
   * @param {string} key
   * @param {{ forceRefresh?: boolean }} [opts]
   * @returns {Promise<string>}
   */
  async getAccessToken(key, opts) {
    return (await this.getTokenSet(key, opts)).access_token;
  }

  /**
   * Refreshes tokens for key now. Concurrent calls share a single request.
   * @param {string} key
   * @returns {Promise<TokenSet>}
   */
  refresh(key) {
    const existing = this.#inflight.get(key);
    if (existing) return existing;
    const p = (async () => {
      const first = await this.#entry(key);
      if (!first) throw new OIDCClientError('No tokens are cached for this key', { code: 'no_tokens' });
      const before = TokenSet.from(first.value);
      let read;
      try {
        return await withLock(await this.#lockName(key), async () => {
          // Another tab sharing the store may have refreshed while this one waited for the lock.
          read = await this.#entry(key);
          if (!read) throw new OIDCClientError('The tokens for this key were removed', { code: 'no_tokens' });
          const current = TokenSet.from(read.value);
          if (current.access_token !== before.access_token && !current.isExpired(this.#opts.refreshSkewSec)) {
            this.#schedule(key, current);
            return current;
          }
          let next;
          try {
            next = await this.#client.refresh(current);
          } catch (err) {
            // The provider refused the refresh token just sent. If another process rotated it meanwhile
            // (its write is in the store now), the session lives on with the new tokens.
            if (err instanceof OAuthError && err.error === 'invalid_grant') {
              const again = await this.#entry(key);
              const theirs = again && TokenSet.from(again.value);
              if (again) read = again;
              if (theirs && theirs.refresh_token !== current.refresh_token) {
                this.#schedule(key, theirs);
                return theirs;
              }
            }
            throw err;
          }
          return this.#writeBack(key, read, current, next);
        });
      } catch (err) {
        this.emit('refresh_error', key, err);
        if (err instanceof OAuthError && (err.error === 'invalid_grant' || err.error === 'invalid_client')) {
          await this.#drop(key, 'expired', read?.version);
        }
        throw err;
      }
    })().finally(() => this.#inflight.delete(key));
    this.#inflight.set(key, p);
    return p;
  }

  /**
   * Writes refreshed tokens back by compare-and-set against the entry the refresh read. A write that only
   * moved `lastUsedAt` is retried; an entry deleted meanwhile (signed out, revoked) stays deleted and the
   * new tokens are revoked; tokens another process wrote meanwhile win, and these are revoked.
   */
  async #writeBack(key, read, current, next) {
    let expected = read;
    for (let attempt = 0; attempt < 16; attempt++) {
      if (await this.#store.compareAndSet(key, expected.version, next.toStorable(), { createdAt: read.createdAt })) {
        this.#schedule(key, next);
        this.emit('refreshed', key, next);
        return next;
      }
      const now = await this.#store.getEntry(key);
      if (!now) {
        await this.#revoke(next);
        throw new OIDCClientError('The tokens for this key were removed during the refresh', { code: 'no_tokens' });
      }
      const held = TokenSet.from(now.value);
      if (held.access_token !== current.access_token || held.refresh_token !== current.refresh_token) {
        await this.#revoke(next);
        this.#schedule(key, held);
        return held;
      }
      expected = now;
    }
    throw new OIDCClientError('The store kept changing under this refresh', { code: 'store_conflict' });
  }

  async #revoke(ts) {
    await Promise.allSettled([
      ts.refresh_token && this.#client.revoke(ts.refresh_token, 'refresh_token'),
      this.#client.revoke(ts.access_token, 'access_token'),
    ]);
  }

  /**
   * Removes tokens for key, optionally revoking them at the OP (RFC 7009).
   * @param {string} key
   * @param {{ revoke?: boolean }} [opts]
   */
  async delete(key, { revoke = false } = {}) {
    // Under the refresh lock: a refresh in flight finishes first, so it can't write its tokens back after
    // they were removed (e.g. on a CAEP session-revoked).
    const ts = await withLock(await this.#lockName(key), async () => {
      const held = await this.#store.getEntry(key);
      await this.#drop(key, 'removed');
      return held && TokenSet.from(held.value);
    });
    if (revoke && ts) await this.#revoke(ts);
    return ts;
  }

  /**
   * Returns the cached TokenSet for key, refreshing first if the access token is (nearly) expired.
   * Use this rather than getAccessToken() when the token may be DPoP-bound: the caller needs its
   * token_type to build the right Authorization header (OIDCClient.resourceHeaders()).
   * @param {string} key
   * @param {{ forceRefresh?: boolean }} [opts]
   * @returns {Promise<TokenSet>}
   */
  async getTokenSet(key, { forceRefresh = false } = {}) {
    let ts = await this.get(key);
    if (!ts) throw new OIDCClientError('No tokens are cached for this key', { code: 'no_tokens' });
    if (forceRefresh || ts.isExpired(this.#opts.refreshSkewSec)) {
      if (ts.refresh_token) {
        ts = await this.refresh(key);
      } else if (ts.isExpired()) {
        await this.#drop(key, 'expired');
        throw new OIDCClientError('Access token expired and no refresh_token is available', { code: 'token_expired' });
      }
    }
    return ts;
  }

  /** Cancels all refresh timers (call on shutdown). */
  close() {
    for (const t of this.#timers.values()) clearTimeout(t);
    this.#timers.clear();
    this.#wanted.clear();
  }

  /** The lock one key's refreshes and deletes share, across this origin's tabs: named by the slot, not the key. */
  async #lockName(key) {
    return `oidc-caep-client:refresh:${await this.#store.slotOf(key)}`;
  }

  async #drop(key, event, version) {
    this.unschedule(key);
    if (version === undefined) await this.#store.deleteAsync(key);
    else await this.#store.deleteIf(key, version);
    this.emit(event, key);
  }

  #schedule(key, ts) {
    clearTimeout(this.#timers.get(key));
    this.#timers.delete(key);
    if (!this.#opts.autoRefresh || !this.#wanted.has(key) || ts.expires_at === undefined || !ts.refresh_token) return;
    const dueMs = (ts.expires_at - ts.effectiveSkew(this.#opts.refreshSkewSec)) * 1000 - Date.now();
    const delay = Math.min(MAX_TIMEOUT_MS, Math.max(this.#opts.minRefreshDelayMs, dueMs));
    const timer = setTimeout(() => {
      this.#timers.delete(key);
      this.refresh(key).catch(() => this.#retry(key));
    }, delay);
    timer.unref?.();
    this.#timers.set(key, timer);
  }

  /** After a transient background-refresh failure (already surfaced via "refresh_error"), try again later. */
  async #retry(key) {
    const ts = await this.get(key);
    if (!ts || this.#timers.has(key) || !this.#wanted.has(key)) return;
    if (ts.isExpired()) {
      await this.#drop(key, 'expired');
      return;
    }
    const timer = setTimeout(() => {
      this.#timers.delete(key);
      this.refresh(key).catch(() => this.#retry(key));
    }, this.#opts.retryDelayMs);
    timer.unref?.();
    this.#timers.set(key, timer);
  }
}
