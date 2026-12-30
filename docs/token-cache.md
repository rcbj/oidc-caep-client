---
title: Token cache security
---

# Token cache security

The library keeps tokens, the account list and sign-in transactions in stores. This page lists what it does to protect them, every option, and every default.

Nothing on this page needs a server, an account or extra configuration. A client configured with only its issuer, client id and redirect URI gets every protection marked **on by default**.

What is cached does not change. The ID token, its validated claims and the refresh token are kept, because applications need them.

## Defaults

| Protection | Default | Option |
|---|---|---|
| Encryption of `MemoryTokenStore` entries (AES-256-GCM) | **On** for what the library stores. The store generates a random non-extractable key in memory, and every client and manager over that store shares it. | `cacheKeyProvider` on the store |
| Encryption of `WebStorageTokenStore` and `IndexedDBTokenStore` entries | **On.** A non-extractable key kept in IndexedDB. Where IndexedDB is missing or fails, the key is in memory instead, with no error and no warning. | `cacheKeyProvider` on the store |
| Encryption of sign-in transactions (`TransactionStore`) | **On** in memory (a key in memory), and in sessionStorage where IndexedDB works (the IndexedDB key). Where IndexedDB does not work, a sessionStorage transaction is kept in plaintext, as before. A key in memory would not survive the redirect to the provider, and the sign-in could not complete. | `cacheKeyProvider` (`null`: plaintext). See [When sign-in transactions are not encrypted](#when-sign-in-transactions-are-not-encrypted). |
| Encryption of an application-supplied store | **Off.** Entries are plaintext records, and one console warning per page names `cacheKeyProvider`. | `cacheKeyProvider` on `TokenManager` or `AccountManager` |
| Hashed slot keys | **On.** HMAC-SHA-256 with the provider's index key, or SHA-256 without a provider. | — |
| Synchronous `get`/`set`/`delete` of `MemoryTokenStore` and `WebStorageTokenStore`, and `TransactionStore#set`/`#take` | **Unchanged**: synchronous and plaintext, under the caller's key. See [Which methods encrypt](#which-methods-encrypt). | — |
| Idle timeout | **24 hours** | `idleTimeout` (ms; `0` turns it off) |
| Absolute lifetime | **30 days** from sign-in, kept across refreshes | `absoluteLifetime` (ms; `0` turns it off) |
| Single-flight refresh, within a tab and across tabs (Web Locks) | **On** | — |
| Compare-and-set write-back of refreshed tokens | **On** in the built-in stores. An application store uses its `compareAndSet` if it has one. Without one, the library reads, compares and writes, which is not atomic across processes. | `compareAndSet` on the store |
| Revocation on Shared Signals events | **Off** until the application connects a receiver: `new SSFReceiver({ accounts })` or `accounts.revokeOnSignals(receiver)`. With no receiver, nothing changes. | `accounts`, `revokeOnSignals(receiver, { events })` |
| Redelivery of a SET the cache cannot apply yet | **15 minutes** unacknowledged from its first failure, then refused and kept on a retry list in memory: **10000** events, each until **its deadline** (the first failure + `retryWindowMs` + the cache's absolute lifetime + 60 s; **30 days 16 minutes** with the defaults; `retryListMaxAgeMs` above 0 replaces it), at most **100** tried per poll or **2 s** | `retryWindowMs`, `retryListSize`, `retryListMaxAgeMs`, `cacheLifetimeMs`, `retryBudget`, `retryBudgetMs`, `failureTrackSize` on `SSFReceiver` |
| Clock tolerance for an event applied from the retry list | **60 seconds**: it also acts on accounts whose tokens were created up to 60 s after the SET's `iat` | `retryClockSkewMs` on `AccountManager` (ms; `0` turns it off) |
| DPoP | **Off** (`false`), unchanged. A DPoP-bound token is refused by a resource server that does not accept DPoP. | `dpop: 'auto'`, `'always'` (or `true`), `'never'` (or `false`) |
| Redaction of tokens in `TokenSet#toString` and `util.inspect`; of keys in `toString`, `toJSON` and `util.inspect` of providers, stores and `DPoPKey`; `err.response` not enumerable | **On**. `TokenSet#toJSON` is unchanged. | — |
| Wiping key and token bytes from memory | Not possible in JavaScript (see [Memory](#memory)). | — |

## Encrypted entries

Every entry a store of this library holds is an envelope:

```json
{ "v": 1, "kid": "…", "nonce": "…", "ct": "…", "version": "q3V0bS1nZW4tOTZi.3" }
```

- `ct` is AES-256-GCM ciphertext with its 16-byte tag, from WebCrypto. There is no hand-written cipher.
- `nonce` is 12 random bytes. Every write uses a fresh one.
- `kid` names the key the entry was written with.
- The additional authenticated data is the UTF-8 of `iya-token-cache/v1`, the store's namespace, the hashed slot key and the `kid`. Each is prefixed with its length as 4 bytes, big-endian. An entry copied to another slot, another store or another key does not decrypt.
- The plaintext holds the value with its `version`, `createdAt` and `lastUsedAt`. `version` is also kept outside, so a store can compare-and-set without decrypting. The two must match.
- `version` is `<generation>.<counter>`. A new entry gets a random 96-bit generation and counter 1, and each write of it raises the counter. A sign-in always starts a new generation, even over an entry that is still there; a refresh, a touch and a re-seal under another key keep it. The version is outside the ciphertext, so the generation can be read without the key. A slot that is deleted and written again never comes back to an earlier version, whichever process wrote it. A refresh that read the entry before a sign-out and a new sign-in therefore cannot compare-and-set over the new entry.

An entry whose tag does not authenticate, or that is not an envelope (including a value that is not canonical base64url), is deleted and treated as no session. That covers a tampered or moved entry, and a plaintext record in a slot when a key is configured. The person signs in again. The application never has to handle an error for it.

Two cases keep the entry:

- **An unknown `kid`** is a miss. During a rolling rotation another process may already have the key. The entry stays, and the process that knows the key still reads it.
- **A provider that throws or rejects**, for example a key management service outage, is reported as `OIDCClientError` with code `cache_key_unavailable`. The entry is left as it is, and the next read after the provider recovers finds it.
- **A reader with no key** finds an envelope another process sealed. It is a miss for that reader, and the entry stays.

The account list is read strictly. If it is under a key this process does not hold yet, `AccountManager` throws `cache_key_unavailable` and writes nothing, so the list is never taken for an empty one and overwritten.

Activating an account whose tokens this tab cannot open (they are under a key it does not hold, or the key provider fails) leaves the tokens in the store. In this tab the account shows as `tokens-missing` and has no tokens to use, until another tab announces a change to that account (a sign-in, a sign-out, its tokens gone) or this tab opens its tokens; the shared list is not changed, so a tab that can open the tokens still sees it signed in. `resume()` or `reauthenticate()` signs it in again here. Only tokens that are absent, or broken (they fail authentication under a key this tab holds, and are deleted as they are read), make the account `tokens-missing` for every tab.

An event that names an account whose tokens this tab cannot open (they are under a key it does not hold, or the key provider fails) does not remove them. The other accounts it names are handled as usual, and the event fails once, so the SET is delivered again, maybe to a tab that holds the key. If it goes on the receiver's retry list, a capture goes with it: the generation of each such entry, taken from the account list as it was read then, and handed on even when it names no entry. When the event is applied again from the list:

- an entry the capture names, under a key this tab does not hold, is removed, by compare-and-set, only if it still carries the generation recorded, so it is the same sign-in. A sign-in that lands after that removal is neither read nor removed, and the account is left as it made it, signed out again included. An account last signed in by 0.2.12, before the event was read and still, is judged by its slot alone: it is ended unless tokens are back in it. One that has been signed in by a later version since the event was read, or only before, is left alone: its tokens are gone, and the next activation finds it `tokens-missing`. While the key provider fails for it, the event stays on the list;
- an entry the capture does not name is a newer sign-in. It is kept, and that is not a failure: with nothing else pending, the event leaves the list;
- when the account list could not be read at the first failure, there is no capture. The event stays on the list until a retry can read the list, and that first readable listing becomes the capture; the entries it names are removed by the first rule on a later retry, and entries made after it are kept by the second.

An event leaves the list without being applied only by the list's own bounds: `retryListSize`, and its deadline (above). Each drop is logged once, with fixed text. Entries written before this version carry a generation too, so they are handled the same way.

## Which methods encrypt

WebCrypto is asynchronous, so encryption is in the asynchronous methods: `getAsync`, `setAsync`, `deleteAsync`, `getEntry`, `compareAndSet` and `deleteIf`. The library uses only these.

`MemoryTokenStore` and `WebStorageTokenStore` keep their synchronous `get`, `set` and `delete`, with the same signatures and storage format as before. That path is plaintext, under the caller's own key:

- `get` returns what was written through `set`. What the library wrote is encrypted. Read it with `getAsync`.
- The first time the library reads a key that has a plaintext value, it encrypts the value into its slot, then removes the plaintext once that write has succeeded. This includes a session written by the previous version of the library.
- `delete` removes both the plaintext value and the encrypted entry.
- `MemoryTokenStore#keys()` returns the caller's keys as before. Keys written through `set` are taken from the map. Keys the instance encrypted or read are remembered in memory, because the map holds only their hashed slots. An entry that another instance wrote into a shared `map` is listed once this instance has read it.

`IndexedDBTokenStore` and an application store wrapped by the library were asynchronous already, so their `get`, `set` and `delete` are the encrypted path.

`TransactionStore#set` and `#take` stay synchronous and plaintext, under `state`. The client uses `setAsync` and `takeAsync`, which encrypt. `takeAsync` also finds a transaction that `set` kept. `takeAsync` fails closed: it removes the transaction as it reads it, so a transaction that does not decrypt or authenticate is gone and the callback is refused, never retried. An application `transactionStore` with only `set` and `take` still works.

### When sign-in transactions are not encrypted

A `TransactionStore` in sessionStorage is not encrypted, the same as before this version, in two cases:

- **IndexedDB is missing or fails in the browser.** Examples are some private-browsing modes, a blocked or full IndexedDB, and an embedded web view without it.
- **Under Node.js**, or in any other runtime that has sessionStorage (or a `storage` given to the store) but no IndexedDB.

**Why:** a transaction is written before the browser goes to the provider and read when it comes back. That redirect unloads the page. A key held only in memory goes with the page, so the callback could not decrypt the transaction, and the sign-in could never complete. In these cases the library keeps the transaction readable, so that the sign-in still works. The transaction still lives only in sessionStorage, under a SHA-256 hash of `state`, and is removed when it is used.

**How to have them encrypted:** give the `TransactionStore` a `cacheKeyProvider` whose key survives the redirect. Examples are a `StaticCacheKeyProvider` whose keys the application keeps across page loads, or a callback provider backed by the application's own key service:

```js
new OIDCClient({ ..., transactionStore: new TransactionStore({ cacheKeyProvider: myProvider }) });
```

A `TransactionStore` without `storage` (in memory) is always encrypted with a key held in memory, because its transactions never leave the page.

The key encrypts what is stored. Script running in the page can still ask the key to decrypt while the page is open, because it is the page's key. Encryption keeps tokens out of storage dumps, heap snapshots of the memory store, and copies of the browser profile. For tokens that are useless to anyone who steals them, also turn on DPoP.

## Key providers

A store's keys come from a `CacheKeyProvider`:

```ts
interface CacheKeyProvider {
  current(): { kid: string, key: CryptoKey | Uint8Array } | Promise<…>;  // writes
  byId(kid: string): CryptoKey | Uint8Array | undefined | Promise<…>;     // reads
  indexKey(): CryptoKey | Uint8Array | Promise<…>;                         // slot keys
}
```

| Provider | Where the key is | Used by default for |
|---|---|---|
| `RandomCacheKeyProvider` | Generated in memory when the store is first used. Non-extractable. Never exported or logged. Gone when the page goes. | `MemoryTokenStore`, an in-memory `TransactionStore` |
| `IndexedDBCacheKeyProvider` | Generated once and kept in IndexedDB as a non-extractable `CryptoKey`, the same way `IndexedDBKeyStore` keeps the DPoP key. Shared by every tab of the origin. Falls back to a key in memory, silently, where IndexedDB fails. `isPersistent()` reports which. `rotate()` starts a new key and keeps the old ones readable. It runs under the lock the tabs share, from the keys IndexedDB holds at that moment, so a rotation another tab made meanwhile is kept. | `WebStorageTokenStore`, `IndexedDBTokenStore`, a sessionStorage `TransactionStore` |
| `StaticCacheKeyProvider(keys, currentKid, indexKey)` | Keys the application holds: 32-byte AES keys by id, and an index key of 32 bytes or more. | Nothing. Opt in for an application store. |
| Your own object | For example, a key management service behind a callback. | Nothing. Opt in. |

Rotation writes with `current()` and reads by the entry's `kid`. Old entries stay readable until they expire, as long as `byId` still has their key.

```js
import { AccountManager, StaticCacheKeyProvider } from 'oidc-caep-client';

const accounts = new AccountManager(client, {
  store: myStore,  // { get, set, delete, compareAndSet? }
  cacheKeyProvider: new StaticCacheKeyProvider({ k2: keyBytes2, k1: keyBytes1 }, 'k2', indexBytes),
});
```

## Hashed slot keys

A store is never keyed by the raw id (an account key or a session id). The slot is `base64url(HMAC-SHA-256(indexKey, id))`, or `base64url(SHA-256(id))` for an application store without a provider. The same applies to the sign-in transactions, which are keyed by a hash of `state`, and to the names of the Web Locks a refresh takes.

Upgrading changes the slot keys. Legacy entries are migrated only on the migration path: `MemoryTokenStore` and `WebStorageTokenStore`, whose synchronous methods write plaintext under the caller's key, and an application store with no `cacheKeyProvider`. In those, a session the previous version wrote under its raw key is found and encrypted into its slot. In a store with a key configured and no synchronous path (`IndexedDBTokenStore`, or an application store with a `cacheKeyProvider`), only what that key sealed is a session: a plaintext value under a raw key is removed, and that person signs in once again.

## Lifetimes

Each entry carries `createdAt` and `lastUsedAt`. When `TokenManager` reads an entry:

- if it is older than `absoluteLifetime` (default 30 days), or
- if it has gone unused for longer than `idleTimeout` (default 24 hours),

the entry is deleted and treated as no tokens. `TokenManager` emits `lifetime` with `"absolute"` or `"idle"`. An `AccountManager` account becomes `tokens-missing`, so `resume()` can ask the provider for new tokens without showing a screen, if the provider still has a session for the person.

A refresh keeps `createdAt`, so the absolute lifetime counts from sign-in. `lastUsedAt` is written back at most once a minute, by compare-and-set, so reads stay cheap. There are no timers. The check is made at the read.

## Refresh

- **Single-flight.** Concurrent callers in a page share one token request. Across tabs, a refresh holds a Web Lock, and a tab that waited for the lock uses the tokens the other tab has just obtained.
- **Compare-and-set.** The new tokens are written back only if the entry is still the one the refresh read. If only `lastUsedAt` changed, the write is retried. If the entry was deleted while the refresh ran, for example by a sign-out or a revocation, it stays deleted, and the new tokens are revoked. If another process wrote other tokens, those win, and these are revoked.
- **`invalid_grant`.** If the provider refuses the refresh token just sent, the store is read again once. If another process has rotated it already, its tokens are used. Otherwise the entry is deleted, and the person is signed out.

## Shared Signals

```js
const receiver = new SSFReceiver({ transmitterIssuer, accounts, eventsRequested: [...Object.values(CAEP), RISC.SESSIONS_REVOKED, RISC.ACCOUNT_DISABLED] });
// or: accounts.revokeOnSignals(receiver)
```

With the receiver connected, each event acts on every account whose identity the event's subject matches. The change goes through the shared store, so every tab sees it. For CAEP `session-revoked`, a subject that names a session (`complex` with `session`) matches only the account signed in with that `sid`. Every other event is about the whole account: a complex subject's `user` alone decides which accounts it names.

| Event | What happens by default (`SIGNAL_REVOCATIONS`) |
|---|---|
| CAEP `session-revoked`; RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | The account is ended, and its tokens are deleted. |
| CAEP `credential-change`, `token-claims-change`; RISC `identifier-changed` | Only the cached tokens are deleted. The account stays listed as `tokens-missing`, and `resume()` gets new tokens from the provider without a screen, while the person's session there lasts. |

If the cache cannot be read or changed for an event (a key this process does not hold yet, a key provider or store that fails), the handler throws an error marked `retryable`. Applying an event a second time changes nothing. An event that names several accounts is applied to each one it can, even past one that fails. Each account it ends is announced at once, through the `ended` event (or `updated` for an account whose tokens were dropped), and the first failure is thrown once at the end. A redelivery finds the accounts already ended unchanged, and announces only the rest. The receiver then handles the SET as follows:

- **Within `retryWindowMs` of the first such failure** (default 15 minutes; the first failures of up to `failureTrackSize` SETs are remembered, default 10000, and a SET forgotten from that list is past its window when it fails again; so is a SET whose `iat` is more than `retryWindowMs` ago), the SET is neither acknowledged nor reported, so the transmitter sends it again, maybe to a process that can apply it. These attempts do not count against `maxDeliveryAttempts`, and are not logged one by one. A SET given to `receiveSet()` is rejected in this window with an error marked `retryable` (code `event_not_applied`), so the application's own transport does not acknowledge it, and a redelivery is not taken for a replay.
- **After the window**, a polled SET is refused in `setErrs` (`invalid_request`), so the transmitter stops sending it. `receiveSet()` then accepts the SET, for the caller to acknowledge. The event and the handlers that failed are kept on a list in memory, never in storage. They are run again at the start of every later poll and `receiveSet()`, and each one leaves the list when it succeeds. Each call tries at most `retryBudget` events (default 100) for at most `retryBudgetMs` (default 2000), in turn: an event that was tried goes to the back of the list, so the next call starts after it. Running out of the budget is logged once (`event_retry_budget`) until a call gets through the whole list. An event applied from the list is marked `deferred`, and acts only on what existed at the SET's `iat`, or at the time the SET first failed here if that was earlier, so a late or missing `iat` cannot widen it: an account whose tokens were created after it, by a new sign-in, is left alone. The comparison allows `retryClockSkewMs` (an `AccountManager` option, default 60000; `0` turns it off), so accounts whose tokens were created up to 60 seconds after the `iat` are acted on too. `iat` is in whole seconds, so the creation time is compared in whole seconds as well: with `0`, an account whose tokens were created in the `iat`'s own second is still acted on. The transmitter's clock and the browser's can differ, and signing a new sign-in out once more is the safer error than missing a revocation. The list holds `retryListSize` events (default 10000), and when it is full the oldest is dropped (`event_retry_dropped`). Each event also has a deadline, stamped when it is first listed and counted from its first failure here: by default `retryWindowMs` + the token cache's absolute lifetime + 60 seconds, by when no tokens the event is about can still be in the cache. The lifetime is `AccountManager`'s `absoluteLifetime`, which `revokeOnSignals()` gives the receiver, or the receiver's `cacheLifetimeMs` when the application sets it; with neither, or with no absolute lifetime, it is 30 days, so the default deadline is 30 days and 16 minutes after the first failure. An application's `retryListMaxAgeMs` above 0, counted from the first failure too, replaces it; `0` or less is the default deadline. Every pass over the list first drops the events past their deadline, without applying them, and logs that once per pass (`event_retry_expired`). `deferredCount` says how many are waiting. The list belongs to the receiver instance and lives in the page's memory, so a reload or a closed tab loses it. The transmitter has already been told `setErrs`, so an event lost that way is not applied again in that browser. The next sign-in, refresh or event for that account is what corrects it.
- The receiver logs this once per SET, through `onError`, with code `event_deferred` and a fixed message that names no subject and no identifier.

To have one of the second group end the account, name it in `endOn`: `new SSFReceiver({ accounts, endOn: [CAEP.CREDENTIAL_CHANGE] })` or `accounts.revokeOnSignals(receiver, { endOn: [...] })`. The handlers run beside the application's own handlers. Pass `{ events }` to `revokeOnSignals` to choose a different set. A RISC event arrives only if the stream asked for it (`eventsRequested`).

## DPoP

DPoP stays off by default.

| `dpop` | Effect |
|---|---|
| `false` or `'never'` (default) | Bearer tokens |
| `'auto'` (or `{ mode: 'auto', … }`) | DPoP when the provider advertises `dpop_signing_alg_values_supported`. Bearer otherwise. |
| `true` or `'always'` (or an object) | DPoP. A provider that cannot do it fails at `init()`. |

With DPoP on, a public client's refresh tokens are bound to the key too (RFC 9449 §5). The key is a non-extractable WebCrypto key, except for algorithms WebCrypto lacks (see [Signature and encryption algorithms](algorithms.md#signed-by-the-library)).

## Redaction

`String(tokenSet)`, template strings and `util.inspect(tokenSet)` (so `console.log` in Node.js) show `"[redacted]"` in place of each token, and leave out the claims. `toJSON()` is unchanged and returns every member, tokens included, because applications persist token sets with `JSON.stringify` and read them back with `TokenSet.from()`. Never log `JSON.stringify(tokenSet)`. `toStorable()` returns the same as `toJSON()`.

Key providers, stores and `DPoPKey` show their class name or their public half only, in `toJSON` too. Error messages do not name a cache key or include a response body. The `response` an error carries is unchanged, but it is not enumerable, so `util.inspect`, `JSON.stringify` and error reporters do not show it. Read `err.response` to get it.

## Memory

JavaScript cannot reliably wipe a string or a buffer from memory. Strings are immutable, and the garbage collector copies objects. The library keeps its keys as non-extractable `CryptoKey`s, so their bytes are never in JavaScript memory. Tokens are strings, and they are encrypted at rest in every built-in store. A page cannot turn off crash dumps or lock memory pages, so there is no process-hardening helper here.
