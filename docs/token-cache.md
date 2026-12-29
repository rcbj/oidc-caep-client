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
| Encryption of `MemoryTokenStore` entries (AES-256-GCM) | **On.** A random key, generated in memory, non-extractable. | `cacheKeyProvider` on the store |
| Encryption of `WebStorageTokenStore` and `IndexedDBTokenStore` entries | **On.** A non-extractable key kept in IndexedDB. Where IndexedDB is missing or fails, the key is in memory instead, with no error and no warning. | `cacheKeyProvider` on the store |
| Encryption of sign-in transactions (`TransactionStore`) | **On** in memory (a key in memory), and in sessionStorage where IndexedDB works (the IndexedDB key). Where IndexedDB does not work, a sessionStorage transaction is kept in plaintext, as before. A key in memory would not survive the redirect to the provider, and the sign-in could not complete. | `cacheKeyProvider` (`null`: plaintext) |
| Encryption of an application-supplied store | **Off.** Entries are plaintext records, and one console warning per page names `cacheKeyProvider`. | `cacheKeyProvider` on `TokenManager` or `AccountManager` |
| Hashed slot keys | **On.** HMAC-SHA-256 with the provider's index key, or SHA-256 without a provider. | — |
| Idle timeout | **24 hours** | `idleTimeout` (ms; `0` turns it off) |
| Absolute lifetime | **30 days** from sign-in, kept across refreshes | `absoluteLifetime` (ms; `0` turns it off) |
| Single-flight refresh, within a tab and across tabs (Web Locks) | **On** | — |
| Compare-and-set write-back of refreshed tokens | **On** in the built-in stores. An application store uses its `compareAndSet` if it has one. Without one, the library reads, compares and writes, which is not atomic across processes. | `compareAndSet` on the store |
| Revocation on Shared Signals events | **Off** until the application connects a receiver: `new SSFReceiver({ accounts })` or `accounts.revokeOnSignals(receiver)`. With no receiver, nothing changes. | `accounts`, `revokeOnSignals(receiver, { events })` |
| DPoP | **Off** (`false`), unchanged. A DPoP-bound token is refused by a resource server that does not accept DPoP. | `dpop: 'auto'`, `'always'` (or `true`), `'never'` (or `false`) |
| Redaction of tokens and keys in `toString`, `toJSON`, `util.inspect` and errors | **On** | — |
| Wiping key and token bytes from memory | Not possible in JavaScript (see [Memory](#memory)). | — |

## Encrypted entries

Every entry a store of this library holds is an envelope:

```json
{ "v": 1, "kid": "…", "nonce": "…", "ct": "…", "version": 1767052800000000 }
```

- `ct` is AES-256-GCM ciphertext with its 16-byte tag, from WebCrypto. There is no hand-written cipher.
- `nonce` is 12 random bytes. Every write uses a fresh one.
- `kid` names the key the entry was written with.
- The additional authenticated data is the UTF-8 of `iya-token-cache/v1`, the store's namespace, the hashed slot key and the `kid`. Each is prefixed with its length as 4 bytes, big-endian. An entry copied to another slot, another store or another key does not decrypt.
- The plaintext holds the value with its `version`, `createdAt` and `lastUsedAt`. `version` is also kept outside, so a store can compare-and-set without decrypting. The two must match.

An entry that does not decrypt or authenticate is deleted and treated as no session. That covers a tampered entry, one written by a key the provider no longer has, and a legacy plaintext entry. The person signs in again. The application never has to handle an error for it.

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
| `IndexedDBCacheKeyProvider` | Generated once and kept in IndexedDB as a non-extractable `CryptoKey`, the same way `IndexedDBKeyStore` keeps the DPoP key. Shared by every tab of the origin. Falls back to a key in memory, silently, where IndexedDB fails. `isPersistent()` reports which. `rotate()` starts a new key and keeps the old ones readable. | `WebStorageTokenStore`, `IndexedDBTokenStore`, a sessionStorage `TransactionStore` |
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

**Upgrading changes the slot keys.** Entries written by an earlier version are not found, so a session kept in a persistent store signs in once again after the upgrade.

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

With the receiver connected, these events end every account whose identity the event's subject matches. The account's tokens are deleted through the shared store, so every tab sees the change. A subject that names a session (`complex` with `session`) matches only the account signed in with that `sid`.

| Event | What happens (`SIGNAL_REVOCATIONS`) |
|---|---|
| CAEP `session-revoked` | The account is ended. |
| CAEP `credential-change` | The account is ended. |
| CAEP `token-claims-change` | The tokens are deleted. The account becomes `tokens-missing`, and `resume()` gets tokens with the new claims. |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, `identifier-changed` | The account is ended. |

The handlers run beside the application's own handlers. Pass `{ events }` to `revokeOnSignals` to choose a different set. A RISC event arrives only if the stream asked for it (`eventsRequested`).

## DPoP

DPoP stays off by default.

| `dpop` | Effect |
|---|---|
| `false` or `'never'` (default) | Bearer tokens |
| `'auto'` (or `{ mode: 'auto', … }`) | DPoP when the provider advertises `dpop_signing_alg_values_supported`. Bearer otherwise. |
| `true` or `'always'` (or an object) | DPoP. A provider that cannot do it fails at `init()`. |

With DPoP on, a public client's refresh tokens are bound to the key too (RFC 9449 §5). The key is a non-extractable WebCrypto key, except for algorithms WebCrypto lacks (see [Signature and encryption algorithms](algorithms.md#signed-by-the-library)).

## Redaction

`JSON.stringify(tokenSet)`, `String(tokenSet)` and `util.inspect(tokenSet)` show `"[redacted]"` in place of each token, and leave out the claims. To keep a token set, use `toStorable()`. `TokenSet.from()` reads it back.

Key providers, stores and `DPoPKey` print as their class name or their public half only. Error messages do not name a cache key. The `response` an error carries has `client_secret`, `registration_access_token` and any token replaced by `"[redacted]"`.

**Upgrade note:** `TokenSet#toJSON()` used to return every member. Code that saved token sets with `JSON.stringify` must use `toStorable()` now. `TransactionStore#set` and `#take` return promises, so an application `transactionStore` may be asynchronous too.

## Memory

JavaScript cannot reliably wipe a string or a buffer from memory. Strings are immutable, and the garbage collector copies objects. The library keeps its keys as non-extractable `CryptoKey`s, so their bytes are never in JavaScript memory. Tokens are strings, and they are encrypted at rest in every built-in store. A page cannot turn off crash dumps or lock memory pages, so there is no process-hardening helper here.
