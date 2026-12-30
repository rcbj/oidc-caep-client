import { CAEP, RISC } from './caep/constants.js';
import { subjectMatches } from './caep/subjects.js';
import { OAuthError, OIDCClientError } from './errors.js';
import { asSealedStore, IndexedDBTokenStore, MemoryTokenStore, WebStorageTokenStore } from './stores.js';
import { TokenManager } from './token-manager.js';
import { base64url, digest, Emitter, randomToken, withLock } from './util.js';

/**
 * The member of a STORED account record that holds its sign-in id: opaque, new on every sign-in, so a
 * change that started before a sign-in leaves the account to it (#signedInSince). Internal: it is kept in
 * the sealed shared list, and #view() leaves it out of every Account this class hands out.
 */
const SIGN_IN_ID = '_signInId';

/** ID token claims an account record keeps, for display and for naming the account to the OP. No tokens. */
const PROFILE_CLAIMS = ['iss', 'sub', 'sid', 'name', 'given_name', 'family_name', 'preferred_username', 'email',
  'email_verified', 'phone_number', 'phone_number_verified', 'picture', 'acr', 'amr', 'auth_time'];

/**
 * Errors the OP answers a `prompt=none` request with when it would have to show the person a screen
 * (OpenID Connect Core §3.1.2.6). `account_selection_required` is what an OP holding several signed-in
 * accounts answers when nothing in the request says which one.
 */
export const INTERACTION_REQUIRED = Object.freeze(['login_required', 'interaction_required', 'account_selection_required', 'consent_required']);

/**
 * True when `err` is an OAuthError that a request showing the sign-in screen (no `prompt=none`) would get past.
 * @param {unknown} err
 * @returns {boolean}
 */
export function needsInteraction(err) {
  return err instanceof OAuthError && INTERACTION_REQUIRED.includes(err.error);
}

/**
 * What `revokeOnSignals()` does on each Shared Signals event by default: `end` ends every account the
 * event's subject names (a session-scoped subject names only the account signed in with that session) and
 * deletes its tokens; `tokens` deletes the cached tokens only, leaving the account listed and signed in
 * at the OP (`tokens-missing`), so that `resume()` asks the OP for new tokens. The events that do not
 * end a session by themselves (a credential change, new claims, a changed identifier) only drop tokens;
 * name them in `endOn` to end the account instead.
 * @type {Readonly<Record<string, 'end'|'tokens'>>}
 */
export const SIGNAL_REVOCATIONS = Object.freeze({
  [CAEP.SESSION_REVOKED]: 'end',
  [CAEP.CREDENTIAL_CHANGE]: 'tokens',
  [CAEP.TOKEN_CLAIMS_CHANGE]: 'tokens',
  [RISC.SESSIONS_REVOKED]: 'end',
  [RISC.ACCOUNT_DISABLED]: 'end',
  [RISC.ACCOUNT_PURGED]: 'end',
  [RISC.CREDENTIAL_COMPROMISE]: 'end',
  [RISC.IDENTIFIER_CHANGED]: 'tokens',
});

/**
 * @typedef {object} Account  One person signed in through this client in this browser. Holds no token.
 * @property {string} key          Stable id derived from `iss` and `sub`.
 * @property {string} iss
 * @property {string} sub
 * @property {string} [sid]        The OP session (OpenID Connect Front-/Back-Channel Logout `sid`).
 * @property {string} [name]
 * @property {string} [email]
 * @property {string} [preferred_username]
 * @property {'signed-in'|'tokens-missing'|'signed-out'|'ended'} status
 *           `signed-in`: its tokens are in the cache. `tokens-missing`: not signed out, but its cached tokens
 *           could not be used (e.g. expired with no refresh token), or, in one tab only, this tab cannot open
 *           them (a key it does not hold, or a key provider that fails); `resume()` asks the OP for new ones
 *           without a screen while its session there lasts. `ended`: ended by the OP, a security event or a
 *           refused refresh; see `endedReason`.
 * @property {string} [endedReason]
 * @property {number} addedAt
 * @property {number} lastUsedAt
 * @property {number} [changedAt]  When the status last left `signed-in`.
 */

/**
 * @callback AccountHook
 * @param {Account} account
 * @param {{ getTokenSet: (opts?: { forceRefresh?: boolean }) => Promise<import('./token-set.js').TokenSet> }} access
 *        Reaches this account's tokens during the hook (and, for `onActivate`, for as long as it stays active).
 * @returns {unknown} Anything; a promise is awaited.
 */

/**
 * @typedef {object} AccountManagerOptions
 * @property {import('./stores.js').TokenStore} [store]  The cache shared by every tab: the account list and
 *           each account's tokens. Default: IndexedDB (`IndexedDBTokenStore`) when the client has a DPoP key,
 *           else memory. A persistent store without DPoP is allowed, with a console warning.
 * @property {import('./stores.js').TokenStore} [tabStore]  Where this tab remembers its active account.
 *           Default: sessionStorage where it exists, else memory.
 * @property {string} [storeKey]                Default "accounts".
 * @property {number} [refreshSkewSec]          Default 60.
 * @property {number} [maxAccounts]             Default 10. Past it the account signed out longest ago is
 *           forgotten; when every place is held by a signed-in account, a further sign-in is refused.
 * @property {number} [rememberSignedOutDays]   How long a signed-out account stays listed. Default 30.
 * @property {(account: Account) => string|undefined} [loginHint]  What names an account to the OP in
 *           `login_hint`. Default: `preferred_username`, else `email`.
 * @property {AccountHook} [onActivate]  Runs when an account is about to become this tab's active account,
 *           after its tokens are refreshed if due and before "activated" is emitted — e.g. to poll its CAEP
 *           stream and act on the signals queued while it was dormant. Throwing aborts the activation.
 * @property {(account: Account) => void|Promise<void>} [onDeactivate]  Runs when an account stops being
 *           this tab's active account (e.g. to stop polling its stream).
 * @property {AccountHook} [onLeave]  Runs before an account's tokens are deleted by `signOut()` or `end()`
 *           (e.g. to delete its CAEP stream while its tokens still work).
 * @property {boolean} [broadcast]  Tell this origin's other tabs about changes (BroadcastChannel). Default true.
 * @property {import('./cache-crypto.js').CacheKeyProvider} [cacheKeyProvider]  Encrypts an application-supplied
 *           `store` or `tabStore` (this library's stores encrypt with keys of their own). Default none: an
 *           application store is kept in plaintext, with one console warning.
 * @property {number} [idleTimeout]       Milliseconds an account's tokens may go unused. Default 24 h; 0: no limit.
 * @property {number} [absoluteLifetime]  Milliseconds an account's tokens may be kept after sign-in, across
 *           refreshes. Default 30 days; 0: no limit.
 * @property {number} [retryClockSkewMs]  When a security event is applied late, from the receiver's retry
 *           list, it also acts on accounts whose tokens were created up to this long after the SET's `iat`:
 *           the transmitter's clock and this browser's can differ, and signing a new sign-in out once more is
 *           the safer error than missing a revocation. Default 60000; 0: no tolerance.
 */

/**
 * Every account signed in through one client in this browser, with ONE active account per tab — for an
 * OP that keeps several signed-in accounts per browser (e.g. iya-sts `authn.multipleAccounts`).
 *
 * - **One cache, shared by every tab.** Each account's tokens are kept (IndexedDB by default) until it is
 *   signed out or its session ends, so any tab can make any signed-in account active with no trip to the OP.
 * - **One active account per tab.** Only its tokens are reachable (`getTokenSet()`), and only its tokens are
 *   refreshed in the background. The others are dormant: stored, not used, not refreshed. `activate(key)`
 *   refreshes a dormant account's tokens if they are due and runs `onActivate` before it becomes active.
 * - Refreshes hold a lock shared by the tabs (Web Locks), so two tabs never present one rotating refresh
 *   token twice; sign-outs and ended sessions are announced to the other tabs (BroadcastChannel).
 *
 * Signing in: `signIn()` lets the OP decide (its account picker when several are signed in there);
 * `chooseAccount()` always shows the picker (`prompt=select_account`); `addAccount()` is a fresh sign-in
 * (`prompt=login`). `resume(key)` and `reauthenticate(key)` name the account and refuse anybody else.
 * `signOut(key)` revokes that account's tokens and names its ID token at logout, so the OP ends that
 * account's session only.
 *
 * Events: "added" (account), "updated" (account), "activated" (account|undefined, previous|undefined),
 * "refreshed" (account) for the active account, "signed-out" (account), "ended" (account, reason),
 * "forgotten" (account), "activation_error" (account, error), and "change" after any of them, including
 * changes made in another tab.
 */
export class AccountManager extends Emitter {
  #client;
  #tokens;
  #store;
  #tabStore;
  #storeKey;
  #opts;
  /** @type {Map<string, Account>} */
  #accounts = new Map();
  #active;
  #activating;
  /**
   * Signed-in accounts whose tokens this tab could not open when it activated them (a key it does not
   * hold, or a key provider that failed). Shown here as `tokens-missing`; the shared list and the tokens
   * are left as they are, for the tabs that can open them.
   * @type {Set<string>}
   */
  #unopened = new Set();
  /** The change to the shared list this tab is making, if any (see #load). */
  #mutating;
  #channel;

  /**
   * @param {import('./oidc-client.js').OIDCClient} client
   * @param {AccountManagerOptions} [opts]
   */
  constructor(client, {
    store, tabStore, storeKey = 'accounts', refreshSkewSec = 60, maxAccounts = 10, rememberSignedOutDays = 30,
    loginHint, onActivate, onDeactivate, onLeave, broadcast = true, cacheKeyProvider, idleTimeout, absoluteLifetime,
    retryClockSkewMs = 60_000,
  } = {}) {
    super();
    this.#client = client;
    // TOKENS AT REST NEED A SENDER CONSTRAINT (RFC 9700 §2.2.2, OAuth for browser-based apps §8). Refresh
    // tokens kept across browser restarts are only defensible when they are DPoP-bound to a key script
    // can't read out. Without DPoP the default is memory: a reload resumes with prompt=none instead.
    const bound = !!client.dpopKey;
    this.#store = asSealedStore(store ?? (bound && typeof indexedDB !== 'undefined' ? new IndexedDBTokenStore() : new MemoryTokenStore()),
      { cacheKeyProvider, namespace: storeKey });
    if (store && !bound && !(store instanceof MemoryTokenStore)) {
      console.warn('[oidc-caep-client] AccountManager: tokens are kept in persistent browser storage without DPoP. '
        + 'Any script in the page can read them and use them anywhere; turn on DPoP or use MemoryTokenStore.');
    }
    this.#tabStore = asSealedStore(tabStore ?? (globalThis.sessionStorage ? new WebStorageTokenStore({ prefix: 'oidc-caep-client:tab:' }) : new MemoryTokenStore()),
      { cacheKeyProvider, namespace: `tab:${storeKey}` });
    this.#storeKey = storeKey;
    if (!Number.isFinite(retryClockSkewMs) || retryClockSkewMs < 0) throw new TypeError('retryClockSkewMs must be 0 or more');
    this.#opts = {
      maxAccounts, rememberSignedOutDays, refreshSkewSec, onActivate, onDeactivate, onLeave, retryClockSkewMs, absoluteLifetime,
      loginHint: loginHint ?? ((a) => a.preferred_username ?? a.email),
    };
    this.#tokens = new TokenManager(client, { store: this.#store, refreshSkewSec, idleTimeout, absoluteLifetime });
    this.#tokens.on('refreshed', (key, ts) => { this.#onRefreshed(key, ts).catch(() => {}); });
    this.#tokens.on('expired', (key) => { this.end(key, 'Its tokens could not be renewed.').catch(() => {}); });
    this.#tokens.on('lifetime', (key) => { this.#tokensGone(key).catch(() => {}); });
    if (broadcast && typeof BroadcastChannel !== 'undefined') {
      this.#channel = new BroadcastChannel(`oidc-caep-client:${storeKey}`);
      this.#channel.onmessage = (msg) => { this.#onRemoteChange(msg?.data?.key).catch(() => {}); };
      this.#channel.unref?.();
    }
  }

  /**
   * Loads the shared account list and reactivates the account this tab had active (refreshing its tokens
   * if due and running `onActivate`). A failed reactivation leaves the tab with no active account and is
   * emitted as "activation_error".
   */
  async init() {
    const forgetBefore = Date.now() - this.#opts.rememberSignedOutDays * 86_400_000;
    await this.#mutate(() => {
      for (const a of [...this.#accounts.values()]) {
        if (a.status === 'signed-out' && (a.changedAt ?? 0) < forgetBefore) this.#accounts.delete(a.key);
      }
    });
    const remembered = await this.#tabStore.getAsync(this.#tabKey());
    if (remembered && this.#accounts.has(remembered)) {
      try {
        await this.#activate(remembered);
      } catch (err) {
        this.emit('activation_error', this.get(remembered), err);
      }
    }
    return this;
  }

  /** @returns {Account[]} Every account in this browser, in the order added. */
  list() {
    return [...this.#accounts.values()].sort((a, b) => a.addedAt - b.addedAt).map((a) => this.#view(a));
  }

  /** @param {string} key @returns {Account|undefined} */
  get(key) {
    const a = this.#accounts.get(key);
    return a && this.#view(a);
  }

  /**
   * A copy of the account as this tab sees it: one whose tokens it could not open needs a sign-in here.
   * The stored record's internal member (SIGN_IN_ID) is left out.
   * @param {any} a
   * @returns {Account}
   */
  #view(a) {
    const { [SIGN_IN_ID]: _internal, ...rest } = a;
    return a.status === 'signed-in' && this.#unopened.has(a.key) ? { ...rest, status: 'tokens-missing' } : rest;
  }

  /** @returns {Account|undefined} This tab's active account (whatever its status). */
  get active() { return this.get(this.#active); }
  get activeKey() { return this.#active; }

  /** The identity `subjectMatches()` compares a security event's subject with. */
  /**
   * @param {string} key
   * @returns {{ iss: string, sub: string, sid?: string, email?: string, email_verified?: boolean,
   *   phone_number?: string, phone_number_verified?: boolean }|undefined}
   */
  identity(key) {
    const a = this.#accounts.get(key);
    return a && { iss: a.iss, sub: a.sub, sid: a.sid, email: a.email, email_verified: a.email_verified,
      phone_number: a.phone_number, phone_number_verified: a.phone_number_verified };
  }

  /**
   * The accounts a security event's subject (`sub_id`) is about. A subject naming a session (an SSF
   * complex subject with `session`) matches only the account signed in with that session.
   * @param {object} subId
   * @returns {Account[]}
   */
  accountsForSubject(subId) {
    return this.list().filter((a) => subjectMatches(subId, this.identity(a.key)));
  }

  // ---------------------------------------------------------------------------
  // The active account's tokens: the only ones reachable
  // ---------------------------------------------------------------------------

  /**
   * The active account's tokens, refreshed first when (nearly) expired. A dormant account's tokens cannot
   * be reached: activate the account first.
   * @param {{ forceRefresh?: boolean }} [opts]
   * @returns {Promise<import('./token-set.js').TokenSet>}
   */
  getTokenSet(opts) {
    return this.#tokensFor(this.#active, opts);
  }

  /**
   * Refreshes the active account's tokens now.
   * @returns {Promise<import('./token-set.js').TokenSet>}
   */
  refresh() {
    return this.#tokensFor(this.#active, { forceRefresh: true });
  }

  async #tokensFor(key, opts) {
    if (!key || (key !== this.#active && key !== this.#activating)) {
      throw new OIDCClientError('Only the active account\'s tokens can be used; activate the account first', { code: 'not_active' });
    }
    if (this.#accounts.get(key)?.status !== 'signed-in' || this.#unopened.has(key)) {
      throw new OIDCClientError('The active account is not signed in', { code: 'no_tokens' });
    }
    return this.#tokens.getTokenSet(key, opts);
  }

  // ---------------------------------------------------------------------------
  // Signing in
  // ---------------------------------------------------------------------------

  /**
   * A sign-in that leaves the choice to the OP: with several accounts signed in there, it shows its
   * account picker; with one, it answers as that account.
   * @param {Parameters<import('./oidc-client.js').OIDCClient['createAuthorizationRequest']>[0]} [opts]
   * @returns {Promise<{ url: string, state: string }>}
   */
  signIn(opts = {}) {
    return this.#client.createAuthorizationRequest({ ...opts, context: { intent: 'sign-in' } });
  }

  /**
   * A sign-in that always shows the OP's account picker (`prompt=select_account`).
   * @param {Parameters<import('./oidc-client.js').OIDCClient['createAuthorizationRequest']>[0]} [opts]
   * @returns {Promise<{ url: string, state: string }>}
   */
  chooseAccount(opts = {}) {
    return this.#client.createAuthorizationRequest({ ...opts, prompt: 'select_account', context: { intent: 'choose' } });
  }

  /**
   * A fresh sign-in (`prompt=login`), never the OP's picker: whoever signs in is added as an account.
   * @param {Parameters<import('./oidc-client.js').OIDCClient['createAuthorizationRequest']>[0]} [opts]
   * @returns {Promise<{ url: string, state: string }>}
   */
  addAccount(opts = {}) {
    return this.#client.createAuthorizationRequest({ ...opts, prompt: 'login', context: { intent: 'add' } });
  }

  /**
   * Asks the OP for this account's tokens again without showing a screen (`prompt=none`, naming the
   * account with `login_hint` and, where cached, `id_token_hint`). Answers with an OAuthError for which
   * `needsInteraction()` is true when the account's session at the OP has ended; `reauthenticate()` then.
   * @param {string} key
   * @param {Parameters<import('./oidc-client.js').OIDCClient['createAuthorizationRequest']>[0]} [opts]
   * @returns {Promise<{ url: string, state: string }>}
   */
  resume(key, opts = {}) {
    return this.#accountRequest(key, 'resume', { prompt: 'none', ...opts });
  }

  /**
   * Signs this account's person in again at the OP (`prompt=login` by default), e.g. for step-up with
   * `acrValues`/`maxAge`. A sign-in as anybody else is refused at the callback (`account_mismatch`).
   * @param {string} key
   * @param {Parameters<import('./oidc-client.js').OIDCClient['createAuthorizationRequest']>[0]} [opts]
   * @returns {Promise<{ url: string, state: string }>}
   */
  reauthenticate(key, opts = {}) {
    return this.#accountRequest(key, 'reauth', { prompt: 'login', ...opts });
  }

  async #accountRequest(key, intent, opts) {
    const a = this.#mustGet(key);
    // Only a hint: tokens this tab cannot open (see #activate) do not stop the request.
    const cached = await this.#tokens.get(key).catch((err) => {
      if (err?.code !== 'cache_key_unavailable') throw err;
      return undefined;
    });
    return this.#client.createAuthorizationRequest({
      loginHint: this.#opts.loginHint(this.#view(a)),
      idTokenHint: cached?.id_token,
      ...opts,
      expectedSub: a.sub,
      context: { intent, key },
    });
  }

  /**
   * Completes any of the requests above from the redirect. The account signed in is added to the cache
   * (or, when it is already listed, signed in again) and becomes this tab's active account.
   *
   * An error the OP returned is thrown as an OAuthError with `err.context` (`{ intent, key? }`) and, for
   * `resume`/`reauth`, `err.account`.
   * @param {URLSearchParams|Record<string,string>|string} response
   * @returns {Promise<{ account: Account, tokenSet: import('./token-set.js').TokenSet, intent: string, added: boolean }>}
   */
  async handleCallback(response) {
    let result;
    try {
      result = await this.#client.completeAuthorization(response);
    } catch (err) {
      if (err.context?.key) {
        await this.#load();
        err.account = this.get(err.context.key);
      }
      throw err;
    }
    const { tokenSet, context } = result;
    const claims = tokenSet.claims;
    const key = await accountKey(claims.iss, claims.sub);
    let added = false;
    await this.#mutate(async () => {
      let account = this.#accounts.get(key);
      added = !account;
      if (added) {
        this.#makeRoom(tokenSet);
        account = { key, addedAt: Date.now() };
        this.#accounts.set(key, account);
      }
      for (const c of PROFILE_CLAIMS) delete account[c];
      Object.assign(account, pick(claims, PROFILE_CLAIMS), { status: 'signed-in', lastUsedAt: Date.now(), [SIGN_IN_ID]: randomToken(12) });
      delete account.endedReason;
      delete account.changedAt;
      await this.#tokens.set(key, tokenSet, { schedule: false });
    }, key);
    this.#unopened.delete(key);
    this.emit(added ? 'added' : 'updated', this.get(key));
    await this.#activate(key);
    return { account: this.get(key), tokenSet, intent: context?.intent ?? 'sign-in', added };
  }

  // ---------------------------------------------------------------------------
  // Activating
  // ---------------------------------------------------------------------------

  /**
   * Makes a listed account this tab's active account; the previous one becomes dormant. Nothing is sent to
   * the OP unless the account's tokens are due for a refresh. An account that is not `signed-in` becomes
   * active too, with no tokens; `resume()` or `reauthenticate()` it.
   *
   * When the refresh or `onActivate` fails, the previously active account is reactivated and the error thrown.
   * @param {string} key
   * @returns {Promise<Account|undefined>}
   */
  async activate(key) {
    this.#mustGet(key);
    const previous = this.#active;
    try {
      await this.#activate(key);
    } catch (err) {
      if (previous && previous !== key && this.#active !== previous) await this.#activate(previous).catch(() => {});
      throw err;
    }
    return this.active;
  }

  async #activate(key) {
    await this.#load();
    const previous = this.#active;
    if (previous && previous !== key) await this.#deactivate();
    this.#mustGet(key);
    if (this.#accounts.get(key).status === 'signed-in') {
      // Strict: tokens this tab cannot open (a key it does not hold, or a key provider that failed) are
      // not absent. The account needs a sign-in in this tab, and the tokens stay for the tabs that can
      // open them. Only tokens that are absent, or broken (they fail authentication under a key this tab
      // holds, and the store deletes them as it reads), make the account `tokens-missing` for every tab.
      let ts;
      let unopened = false;
      try {
        ts = await this.#tokens.get(key, { strict: true });
        this.#unopened.delete(key);
        if (ts?.isExpired(this.#opts.refreshSkewSec)) {
          ts = ts.refresh_token ? await this.#tokens.refresh(key) : undefined;
        }
      } catch (err) {
        if (err?.code !== 'cache_key_unavailable') throw err;
        unopened = true;
      }
      if (unopened) {
        this.#unopened.add(key);
      } else if (!ts) {
        await this.#tokens.delete(key).catch(() => {});
        await this.#mutate(() => this.#setStatus(key, 'tokens-missing'), key);
      } else if (this.#opts.onActivate) {
        this.#activating = key;
        try {
          await this.#opts.onActivate(this.get(key), { getTokenSet: (opts) => this.#tokensFor(key, opts) });
        } finally {
          this.#activating = undefined;
        }
        await this.#load(); // a signal acted on during onActivate may have ended the account
      }
    }
    this.#active = key;
    await this.#tabStore.setAsync(this.#tabKey(), key);
    if (this.#accounts.get(key)?.status === 'signed-in' && !this.#unopened.has(key)) {
      await this.#mutate(() => { const a = this.#accounts.get(key); if (a) a.lastUsedAt = Date.now(); });
      await this.#tokens.schedule(key);
    }
    if (previous !== key) this.emit('activated', this.get(key), this.get(previous));
    this.emit('change');
  }

  async #deactivate() {
    const key = this.#active;
    if (!key) return;
    this.#tokens.unschedule(key);
    this.#active = undefined;
    await this.#tabStore.deleteAsync(this.#tabKey());
    const a = this.get(key);
    if (a) await Promise.resolve(this.#opts.onDeactivate?.(a)).catch(() => {});
  }

  // ---------------------------------------------------------------------------
  // Signing out, ending, forgetting
  // ---------------------------------------------------------------------------

  /**
   * Signs one account out of this browser: `onLeave` runs, its tokens are revoked (with `revoke`) and
   * removed from the cache, and it stays listed as `signed-out`. When it was this tab's active account,
   * the most recently added signed-in account becomes active. Answers an RP-Initiated Logout request
   * naming that account's ID token, so the OP ends that account's session only (or undefined: no
   * end_session_endpoint, or `endSession: false`).
   * @param {string} [key]  Default: the active account.
   * @param {{ revoke?: boolean, endSession?: boolean, postLogoutRedirectUri?: string }} [opts]
   * @returns {Promise<{ url: string, state: string }|undefined>}
   */
  async signOut(key = this.#active, { revoke = true, endSession = true, postLogoutRedirectUri } = {}) {
    const { account, idToken } = await this.#leave(key, 'signed-out', { revoke });
    await this.#afterLeaving(key);
    this.emit('signed-out', account);
    this.emit('change');
    if (!endSession) return undefined;
    return this.#client.createEndSessionRequest({
      idTokenHint: idToken,
      logoutHint: idToken ? undefined : this.#opts.loginHint(account),
      postLogoutRedirectUri,
      context: { key },
    });
  }

  /**
   * Signs every account out of this browser. Answers one logout request that names nobody, so an OP
   * holding several accounts asks the person which to end (or all of them).
   * @param {{ revoke?: boolean, endSession?: boolean, postLogoutRedirectUri?: string }} [opts]
   */
  async signOutAll({ revoke = true, endSession = true, postLogoutRedirectUri } = {}) {
    await this.#load();
    const previous = this.active;
    for (const a of this.list().filter((x) => x.status === 'signed-in' || x.status === 'tokens-missing')) {
      const { account } = await this.#leave(a.key, 'signed-out', { revoke });
      this.emit('signed-out', account);
    }
    if (this.#active) await this.#deactivate();
    if (previous) this.emit('activated', undefined, this.get(previous.key));
    this.emit('change');
    if (!endSession) return undefined;
    return this.#client.createEndSessionRequest({ postLogoutRedirectUri, context: { all: true } });
  }

  /**
   * Ends an account's session in this browser because the OP or a security event says it has ended:
   * `onLeave` runs, its tokens are removed from the cache (not revoked: the OP already knows), and it stays
   * listed as `ended` with the reason. When it was this tab's active account, the most recently added
   * signed-in account becomes active. Does nothing for an account that is not signed in.
   * @param {string} key
   * @param {string} [reason]
   * @returns {Promise<Account|undefined>}
   */
  async end(key, reason) {
    return this.#end(key, reason);
  }

  /**
   * `strict`: a failure to delete the tokens is thrown, and the account is left as it was. `tokensGone`:
   * the tokens were removed already (see #leave).
   */
  async #end(key, reason, { strict = false, tokensGone = false, seen = undefined } = {}) {
    await this.#load();
    const a = this.#accounts.get(key);
    if (!a || (a.status !== 'signed-in' && a.status !== 'tokens-missing')) return a && this.#view(a);
    const { account, signedInSince } = await this.#leave(key, 'ended', { revoke: false, reason, strict, tokensGone, seen });
    if (signedInSince) return this.get(key);
    // During its onActivate the account is not active yet; #activate sees the status when the hook returns.
    if (this.#activating !== key) await this.#afterLeaving(key);
    this.emit('ended', account, reason);
    this.emit('change');
    return this.get(key);
  }

  /**
   * Removes an account that is not signed in from the list. A signed-in account must be signed out first.
   * @param {string} key
   * @returns {Promise<void>}
   */
  async forget(key) {
    let removed;
    await this.#mutate(() => {
      const a = this.#mustGet(key);
      if (a.status === 'signed-in') throw new OIDCClientError('Sign the account out before forgetting it', { code: 'account_signed_in' });
      this.#accounts.delete(key);
      removed = this.#view(a);
    });
    await this.#tokens.delete(key).catch(() => {});
    if (this.#active === key) {
      this.#active = undefined;
      await this.#tabStore.deleteAsync(this.#tabKey());
      this.emit('activated', undefined, removed);
    }
    this.emit('forgotten', removed);
    this.emit('change');
  }

  // ---------------------------------------------------------------------------
  // Shared Signals
  // ---------------------------------------------------------------------------

  /**
   * Has `receiver` act on this browser's cache: for each event type in `events` (default
   * `SIGNAL_REVOCATIONS`), every account the event's subject names is ended (`end`) or has its tokens
   * deleted (`tokens`), through the shared store, so every tab sees it. Runs beside the receiver's other
   * handlers. Nothing happens for an event the transmitter was not asked for: request the RISC types in
   * the receiver's `eventsRequested` to get them. `new SSFReceiver({ accounts, endOn })` calls this.
   * @param {{ onEvent: (type: string, handler: (evt: any) => unknown) => unknown, useCacheLifetime?: (ms: number) => void }} receiver
   * @param {{ events?: Record<string, 'end'|'tokens'>, endOn?: string[] }} [opts]  `endOn`: event type
   *        URIs that end the account instead of only dropping its tokens (e.g. `CAEP.CREDENTIAL_CHANGE`).
   * @returns {typeof receiver}
   */
  revokeOnSignals(receiver, { events = SIGNAL_REVOCATIONS, endOn = [] } = {}) {
    // The receiver's default retry-list deadline counts this cache's absolute lifetime.
    receiver.useCacheLifetime?.(this.#opts.absoluteLifetime ?? 30 * 86_400_000);
    const actions = { ...events };
    for (const type of endOn) actions[type] = 'end';
    for (const [type, action] of Object.entries(actions)) {
      if (action !== 'end' && action !== 'tokens') throw new TypeError(`Unknown action "${action}" for ${type}`);
      receiver.onEvent(type, (evt) => this.#onSignal(evt, action));
    }
    return receiver;
  }

  /**
   * One security event. Any failure to read or change the cache (a key this process does not hold yet, a
   * key provider or store that failed) is thrown, marked `retryable`, so the receiver neither acknowledges
   * the SET nor reports it, and the transmitter sends it again. Applying an event twice changes nothing
   * the second time.
   */
  async #onSignal(evt, action) {
    try {
      await this.#load();
      // Every account the event names is tried, even past one that fails: each that is ended is announced
      // ('ended' or 'updated') as it goes, and the first failure is thrown once, at the end. A redelivery
      // then finds the accounts already ended unchanged, and announces only the rest.
      let failure;
      // The capture: the accounts whose tokens this tab cannot open, by key, with the generation of their
      // entry. It is taken from a list that was read, so it is handed on even when empty; when the list
      // could not be read (#load threw) there is none, and the receiver keeps the event until a delivery
      // or a retry can read it. `complete` is false when an entry's generation could not be read.
      const state = { capture: {}, complete: true };
      // The sign-in each account was at when the event was read (see #signedInSince).
      const signIns = new Map([...this.#accounts.values()].map((x) => [x.key, x[SIGN_IN_ID]]));
      for (const a of this.list().filter((x) => subjectMatches(signalSubject(evt), this.identity(x.key)))) {
        try {
          const may = await this.#mayApply(a.key, evt, state);
          if (!may) continue;
          // 'removed': #mayApply has removed the tokens itself, by compare-and-set; what is in the slot now
          // is a newer sign-in, which is neither read nor removed.
          const tokensGone = may === 'removed';
          // `seen`: the sign-in the event was read against. When another has happened since (it may have
          // signed out again already), the account is left as that one made it.
          const seen = { signInId: signIns.get(a.key) };
          if (action === 'end') await this.#end(a.key, `The identity provider reported ${evt.name ?? 'a security event'}.`, { strict: true, tokensGone, seen });
          else await this.#tokensGone(a.key, { remove: !tokensGone, strict: true, removed: tokensGone, seen });
        } catch (err) {
          failure ??= err;
        }
      }
      if (failure) {
        if (state.complete) failure.capture = state.capture;
        throw failure;
      }
    } catch (err) {
      const e = new OIDCClientError('The token cache could not be changed for a security event; it is left for redelivery',
        { code: err?.code === 'cache_key_unavailable' ? 'cache_key_unavailable' : 'cache_unavailable', cause: err });
      /** @type {any} */ (e).retryable = true;
      if (err?.capture !== undefined) /** @type {any} */ (e).capture = err.capture;
      throw e;
    }
  }

  /**
   * Whether an event may act on one account's tokens.
   *
   * Readable tokens: yes, except that an event applied late, from the receiver's retry list, leaves
   * tokens created after its iat (plus retryClockSkewMs) alone.
   *
   * Tokens this tab cannot open (under a key it does not hold, or a key provider that failed): on time,
   * they are NOT removed; their generation is recorded in the capture and the failure thrown, so the SET
   * is delivered again. Applied late, the receiver hands back the capture (`evt.captured`):
   * - an entry it recorded, under a key this tab does not hold, is removed by compare-and-set only if it
   *   still carries the generation recorded (the same sign-in); under a key provider that fails, the
   *   event stays pending;
   * - an entry it did not record is a newer sign-in: kept, and not a failure.
   * Applied late with no capture (the list could not be read when it first failed), this listing is the
   * capture: what cannot be opened is recorded and the failure thrown, as on time.
   */
  async #mayApply(key, evt, state) {
    let entry;
    try {
      entry = await this.#store.getEntry(key, { strict: true });
    } catch (err) {
      if (err?.code !== 'cache_key_unavailable') throw err;
      const captured = evt?.deferred ? evt.captured : undefined;
      let version;
      try {
        version = await this.#store.versionOf(key);
      } catch (e) {
        if (!captured) state.complete = false;
        throw e;
      }
      const generation = version?.split('.')[0];
      if (!captured) {
        if (generation) state.capture[key] = generation;
        throw err;
      }
      if (!generation || captured[key] !== generation) return false;
      if (!err.unreadable) throw err;
      if (!(await this.#store.deleteIf(key, /** @type {string} */ (version)))) throw err;
      return 'removed';
    }
    // iat is in whole seconds: compare createdAt at the same precision, so the second of the iat counts.
    if (entry && evt?.deferred && Number.isFinite(evt.iat)
      && Math.floor(entry.createdAt / 1000) * 1000 > evt.iat * 1000 + this.#opts.retryClockSkewMs) return false;
    return true;
  }

  /**
   * The account's tokens are gone (a lifetime passed) or are to go (a claims change): it stays listed as
   * `tokens-missing`, so `resume()` can ask the OP for new ones.
   */
  async #tokensGone(key, { remove = false, strict = false, removed = false, seen = undefined } = {}) {
    if (remove && strict) await this.#tokens.delete(key);
    else if (remove) await this.#tokens.delete(key).catch(() => {});
    let changed = false;
    await this.#mutate(async () => {
      // `removed`: the caller removed them by compare-and-set; an entry there now is a newer sign-in.
      if (removed && await this.#signedInSince(key, seen)) return;
      if (this.#accounts.get(key)?.status === 'signed-in') {
        this.#setStatus(key, 'tokens-missing');
        changed = true;
      }
    }, key);
    if (changed) {
      if (this.#active === key) this.#tokens.unschedule(key);
      this.emit('updated', this.get(key));
      this.emit('change');
    }
  }

  /**
   * Inside #mutate, after the caller removed the account's tokens itself: whether a sign-in has happened
   * since `seen` was read (a new sign-in id, or tokens back in the slot). It may have signed out already.
   * An account stored by a version without sign-in ids (0.2.12) has none, when the event was read and
   * now: then the slot alone decides, so it is still ended unless tokens are back. When only one side has
   * an id, a sign-in has happened that this version made or did not make, and the account is left alone
   * (its tokens are gone already; the next activation finds it `tokens-missing`).
   * @param {string} key
   * @param {{ signInId?: string }} [seen]
   */
  async #signedInSince(key, seen) {
    const now = this.#accounts.get(key);
    const before = seen?.signInId;
    const after = now?.[SIGN_IN_ID];
    if (now && (before !== undefined || after !== undefined) && after !== before) return true;
    return (await this.#store.versionOf(key)) !== undefined;
  }

  /** Cancels refresh timers and stops listening to other tabs (call on shutdown). */
  close() {
    this.#tokens.close();
    this.#channel?.close();
  }

  // ---------------------------------------------------------------------------
  // Internals
  // ---------------------------------------------------------------------------

  #tabKey() { return `active:${this.#storeKey}`; }

  #mustGet(key) {
    const a = this.#accounts.get(key);
    if (!a) throw new OIDCClientError(`No account ${key}`, { code: 'no_account' });
    return a;
  }

  /** Runs onLeave, drops the tokens and records the new status. */
  /**
   * `tokensGone`: the caller removed the tokens already, by compare-and-set. Whatever is in the slot now is
   * a newer sign-in: it is not read (no `onLeave` with it) and not removed, and when it is there under the
   * list's lock the account is left as that sign-in made it (`signedInSince`).
   */
  async #leave(key, status, { revoke, reason, strict = false, tokensGone = false, seen = undefined }) {
    await this.#load();
    const a = this.#mustGet(key);
    const cached = tokensGone ? undefined : await this.#tokens.get(key);
    if (cached && this.#opts.onLeave) {
      await Promise.resolve(this.#opts.onLeave(this.get(key), { getTokenSet: (opts) => this.#tokens.getTokenSet(key, opts) })).catch(() => {});
    }
    if (tokensGone) {
      // Nothing to delete.
    } else if (strict) await this.#tokens.delete(key, { revoke });
    else await this.#tokens.delete(key, { revoke }).catch(() => {});
    let signedInSince = false;
    await this.#mutate(async () => {
      if (tokensGone && await this.#signedInSince(key, seen)) {
        signedInSince = true;
        return;
      }
      this.#setStatus(key, status);
      const x = this.#accounts.get(key);
      if (x && reason !== undefined) x.endedReason = reason;
    }, key);
    return { account: this.get(key) ?? { ...this.#view(a), status }, idToken: cached?.id_token, signedInSince };
  }

  /** When the account that left was this tab's active one, the most recently added signed-in account takes over. */
  async #afterLeaving(key) {
    if (this.#active !== key) return;
    await this.#deactivate();
    const next = [...this.#accounts.values()].filter((a) => a.status === 'signed-in').sort((a, b) => b.addedAt - a.addedAt)[0];
    if (next) {
      await this.#activate(next.key).catch((err) => this.emit('activation_error', this.get(next.key), err));
    } else {
      this.emit('activated', undefined, this.get(key));
    }
  }

  #setStatus(key, status) {
    const a = this.#accounts.get(key);
    if (!a) return;
    a.status = status;
    a.changedAt = Date.now();
    if (status !== 'ended') delete a.endedReason;
  }

  /** Before adding an account at the limit: forget the account that left longest ago, or refuse. */
  #makeRoom(tokenSet) {
    if (this.#accounts.size < this.#opts.maxAccounts) return;
    const droppable = [...this.#accounts.values()].filter((a) => a.status !== 'signed-in')
      .sort((a, b) => (a.changedAt ?? a.lastUsedAt) - (b.changedAt ?? b.lastUsedAt));
    if (!droppable.length) {
      void Promise.allSettled([
        tokenSet.refresh_token && this.#client.revoke(tokenSet.refresh_token, 'refresh_token'),
        this.#client.revoke(tokenSet.access_token, 'access_token'),
      ]);
      throw new OIDCClientError(`${this.#opts.maxAccounts} accounts are signed in already; sign one out first`, { code: 'too_many_accounts' });
    }
    this.#accounts.delete(droppable[0].key);
    this.#tokens.delete(droppable[0].key).catch(() => {});
    this.emit('forgotten', this.#view(droppable[0]));
  }

  async #onRefreshed(key, ts) {
    if (!ts.claims) return;
    await this.#mutate(() => {
      const a = this.#accounts.get(key);
      if (a) Object.assign(a, pick(ts.claims, PROFILE_CLAIMS));
    });
    if (key === this.#active) this.emit('refreshed', this.get(key));
    this.emit('change');
  }

  /**
   * Another tab changed the list. When this tab's active account has left, its tokens stop being refreshed
   * here. A change to one account (`changed`: a sign-in, a sign-out, its tokens gone) clears what this tab
   * noted about not being able to open that account's tokens.
   * @param {string} [changed]
   */
  async #onRemoteChange(changed) {
    if (typeof changed === 'string') this.#unopened.delete(changed);
    await this.#load();
    const key = this.#active;
    if (key && this.#accounts.get(key)?.status !== 'signed-in') this.#tokens.unschedule(key);
    if (key && !this.#accounts.has(key)) {
      this.#active = undefined;
      await this.#tabStore.deleteAsync(this.#tabKey());
      this.emit('activated', undefined, undefined);
    }
    this.emit('change');
  }

  /**
   * Re-reads the shared list. A change in progress in this tab (#mutate) is waited for first: replacing
   * the list under it would lose what it is adding, and its write would then persist the stale list,
   * orphaning the tokens it stored. Never call this from inside a #mutate callback.
   */
  async #load() {
    while (this.#mutating) await this.#mutating.catch(() => {});
    await this.#read();
  }

  async #read() {
    // Strict: a list this process cannot read yet (written under a key it does not hold) must not be taken
    // for an empty one, or the next #mutate would write an empty list over every account in it.
    const saved = (await this.#store.getEntry(this.#storeKey, { strict: true }))?.value;
    this.#accounts = new Map((saved?.accounts ?? []).map((a) => [a.key, a]));
  }

  /**
   * Read-modify-write of the shared list, under a lock shared by the tabs; then tells the other tabs, with
   * `key` when the change is to that one account.
   * @param {() => unknown} fn
   * @param {string} [key]
   */
  async #mutate(fn, key) {
    while (this.#mutating) await this.#mutating.catch(() => {});
    const run = withLock(`oidc-caep-client:${this.#storeKey}`, async () => {
      await this.#read();
      await fn();
      await this.#store.setAsync(this.#storeKey, { accounts: [...this.#accounts.values()] });
    });
    this.#mutating = run;
    try {
      await run;
    } finally {
      if (this.#mutating === run) this.#mutating = undefined;
    }
    this.#channel?.postMessage(key === undefined ? { type: 'change' } : { type: 'change', key });
  }
}

/**
 * The account key for an `iss` and `sub`: stable, opaque, and safe in a storage key or a URL.
 * @param {string} iss
 * @param {string} sub
 * @returns {Promise<string>}
 */
export async function accountKey(iss, sub) {
  return `acct-${base64url(await digest(`${iss}\n${sub}`)).slice(0, 22)}`;
}

function pick(obj, keys) {
  const out = {};
  for (const k of keys) if (obj[k] !== undefined) out[k] = obj[k];
  return out;
}

/**
 * The subject a security event's accounts are found by. Only a CAEP session-revoked event is about one
 * session; for every other event a complex subject's `user` is the whole account, so its `session` (and
 * any other member) does not narrow it to one sign-in.
 * @param {any} evt
 */
function signalSubject(evt) {
  const subject = evt?.subject;
  if (evt?.type === CAEP.SESSION_REVOKED || subject?.format !== 'complex' || !subject.user) return subject;
  return subject.user;
}
