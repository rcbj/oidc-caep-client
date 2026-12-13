---
title: oidc-caep-client
---

# oidc-caep-client

An OpenID Connect client library for **browser single-page apps**. It runs entirely in the page as a **public client**, with no client secret and no server holding tokens. It covers:

- **Signing in:** Authorization Code with PKCE, PAR, DPoP-bound tokens, RFC 9207 mix-up defence, and full ID token validation.
- **Tokens:** caching and refreshing them before they expire, safely across tabs.
- **Several accounts:** several people signed in to one browser, with one active account per tab.
- **CAEP:** subscribing to the identity provider's Shared Signals stream, with one handler per CAEP event and a hook for your own logic.

It uses Web APIs only and depends on [`jose`](https://github.com/panva/jose) and, for the signature algorithms WebCrypto lacks, the audited pure-JavaScript [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), [`@noble/curves`](https://github.com/paulmillr/noble-curves) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) (all MIT). The JWS algorithms it verifies, every one by name, with the runtime each needs, are in [Signature algorithms](reference.md#signature-algorithms); the noble code is loaded only when a token needs it. Under Node.js it needs Node.js 24.22.1 or later.

## Install

```sh
npm install oidc-caep-client
```

That adds the package to your `package.json`:

```json
{
  "dependencies": {
    "oidc-caep-client": "^0.2.0"
  }
}
```

It works from JavaScript and TypeScript: the package ships type declarations, so `import { SSFReceiver, type SecurityEvent } from 'oidc-caep-client'` is typed with no extra setup.

Versions are ordinary semver, so `^0.2.0` takes every later 0.2 release; `npm install oidc-caep-client@next` gets the latest pre-release, when there is one newer than `latest`. [Installing](reference.md#installing) in the reference covers pinning a version and loading the package with or without a bundler.

## Signature algorithms

The JWS algorithms the library verifies are in [Signature algorithms](reference.md#signature-algorithms).

### Signed by the library

A public client holds no secret and no client authentication key, so the one thing it signs is a DPoP proof. It sends no client assertion and no request object (JAR): with PAR the authorization parameters are posted as a form, unsigned.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| DPoP proofs (RFC 9449) on the PAR, token and refresh requests, on UserInfo and `fetchResource`, and on the Shared Signals receiver's calls with a bound token (not on revocation) (`DPoPKey.proof` in `src/dpop.js`; `src/signer.js` for the algorithms WebCrypto lacks) | `ES256`, `ES384`, `ES512`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512`, `EdDSA` (Ed25519), `ES256K`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` (`DPOP_ALGS`, in that order of preference). Not EdDSA with Ed448: iya-sts refuses it for DPoP until rcbj/iya-sts#2708 | the first of `DPOP_ALGS` that the provider lists in `dpop_signing_alg_values_supported`; `ES256` when the provider lists none. A provider that lists none of them fails with `dpop_not_supported` | **WebCrypto** (`jose`): EC P-256/384/521, RSA **3072** bits (iya-sts's product floor for a peer RSA key), Ed25519; non-extractable, except with `WebStorageKeyStore`. **Held as bytes** in the page (`@noble/curves`, `@noble/post-quantum`): secp256k1, ML-DSA (32-octet seed), SLH-DSA (64-octet secret key), the composites (ML-DSA seed then the traditional key; ECDSA half DER-encoded, draft-ietf-jose-pq-composite-sigs-07). These are **always extractable** | `dpop: true` or `dpop: { keyStore, alg, key }`. `alg` (or a given `key`'s algorithm) must be in `DPOP_ALGS` and, when the provider publishes `dpop_signing_alg_values_supported`, in that list, or discovery fails with `dpop_not_supported`. Header `typ: dpop+jwt`, `alg`, the public `jwk` (an `AKP` key for ML-DSA, SLH-DSA and the composites); claims `htm`, `htu` (no query or fragment), `jti` (random UUID), `iat`, `nonce` when the server gave one, `ath` with an access token |

**Key extractability.** `DPoPKey.extractable` says whether script in the page can read the private key. A WebCrypto key in `IndexedDBKeyStore` or `MemoryKeyStore` is non-extractable: it can sign while the page is open but cannot be read out. A key in `WebStorageKeyStore` is extractable, because Web Storage holds strings: it is a private JWK (or, for the byte-held algorithms, the secret key) in `sessionStorage`. An `ES256K`, ML-DSA, SLH-DSA or composite key is always extractable, whatever the store, because WebCrypto has none of these algorithms and the key is held as bytes. Choose a WebCrypto algorithm when a non-extractable key matters more than a post-quantum one.

ML-DSA signing takes a few milliseconds; SLH-DSA signing takes hundreds of milliseconds to seconds per proof in a browser, so SLH-DSA suits a page that signs rarely.

## Encryption algorithms

The library decrypts; it encrypts nothing. Decryption is in `src/jwe.js`: WebCrypto for RSA-OAEP and AES (GCM, CBC with HMAC, key wrap), and `@noble/curves`, `@noble/hashes` and `@noble/post-quantum` (already dependencies, loaded only when a token needs them) for the curves, KMAC256, SHAKE256 and ML-KEM.

| What | Key management (`alg`) | Content encryption (`enc`) | Refused | Config |
|---|---|---|---|---|
| An encrypted (nested: signed, then encrypted) ID token, and a signed-then-encrypted UserInfo response (`application/jwt`) (`OIDCClient.validateIdToken` and `userinfo` in `src/oidc-client.js`, `decryptCompactJwe` in `src/jwe.js`) | `RSA-OAEP`, `RSA-OAEP-256` (RSA 2048 bits or more); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256, P-384, P-521, X25519, X448); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem: header `ek`, KMAC256 key derivation); HPKE Integrated and Key Encryption (draft-ietf-jose-hpke-encrypt): `HPKE-0`, `HPKE-1`, `HPKE-2`, `HPKE-3`, `HPKE-5`, `HPKE-7`, `HPKE-8` (MLKEM768-P256), `HPKE-10` (X-Wing), `HPKE-12` (MLKEM1024-P384), `HPKE-14`, `HPKE-15`, `HPKE-16` (ML-KEM), each also as `-KE` | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe: true` | `RSA1_5`, `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, `zip`, `crit`. **The HPKE suites whose AEAD is ChaCha20-Poly1305 are not supported**: `HPKE-4`, `HPKE-6`, `HPKE-9`, `HPKE-9-KE`, `HPKE-11`, `HPKE-11-KE`, `HPKE-13`, `HPKE-13-KE` (`UNSUPPORTED_HPKE_ALGS`; WebCrypto has no ChaCha20). An unsigned inner token (anything but a compact JWS, or `alg: none`) is refused | `decryptionKeys` (private JWKs), `jweAlgorithms` (default: all of `SUPPORTED_JWE_ALGS`), `allowCbcJwe` (default false). Without `decryptionKeys` an encrypted token is refused |

Every decryption failure after the header is read (wrong key, bad tag, malformed key or ciphertext) is one `ValidationError`, code `jwe_decryption_failed`, message `the JWE could not be decrypted`; an algorithm the library does not open is refused by name (code `jwe_not_supported`).

**Encryption keys.** `generateEncryptionKey(alg)` makes a key for one `alg` and returns `{ privateJwk, publicJwk }`: RSA-3072 for `RSA-OAEP*`, P-256 for `ECDH-ES*`, the suite's curve for `HPKE-0` to `HPKE-7`, and an `AKP` key bound to its `alg` for ML-KEM and `HPKE-8` to `HPKE-16`. Register `publicJwk` (`use: "enc"`, a `kid`) in the client's `jwks` with `id_token_encrypted_response_alg` / `userinfo_encrypted_response_alg`; pass `privateJwk` in `decryptionKeys`. `publicEncryptionJwk` strips a private JWK; `checkEncryptionKey` checks one (RSA under 2048 bits and a `pub` that does not match the private key are refused). These private JWKs are plain data, so they are **extractable**: keep them where the page keeps its secrets, or generate them per session and register them each time.

**iya-sts.** iya-sts encrypts to a client with the post-quantum algorithms (ML-KEM and HPKE-8 to HPKE-16) only when its `keys.offerKemEncryption` setting is on; otherwise it offers the classical ones. It sends CBC content encryption only with `crypto.allowCbcJwe` on.

Tokens, transactions and the DPoP key are kept unencrypted in the store the application picks (memory, `sessionStorage` or IndexedDB); a DPoP-bound token is useless without the key. TLS is the browser's (or Node.js's), not the library's.

**Other cryptography:** PKCE `S256` (RFC 7636, `src/pkce.js`); `state`, `nonce` and the code verifier, 32 random bytes each from `crypto.getRandomValues`; `state` and `nonce` compared in constant time (both SHA-256-hashed first, `timingSafeEqual` in `src/util.js`); DPoP `ath` (SHA-256) and `dpop_jkt` (the RFC 7638 SHA-256 JWK thumbprint, `alg kty pub` for an `AKP` key); `at_hash` per the table above (SHAKE256 from `@noble/hashes` for `ML-DSA-87-Ed448`); an account's id, SHA-256 of its issuer and subject.

**Interop.** `test/outbound.test.js` signs a DPoP proof in every algorithm of `DPOP_ALGS`, verifies it with the library's own verifier, and fails if `DPOP_ALGS` differs from what iya-sts accepts; with `OUTBOUND_ARTIFACTS_DIR` set it writes the proofs for iya-sts's verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accepted all 46 in development mode and all but `ES256K` (a development-only curve there) in product mode. `test/jwe.test.js` decrypts every JWE iya-sts's own encryptor made (`test/fixtures/outbound-jwe`), refuses each wrong-key one with the one uniform error, and fails if a supported `alg` has no decrypting vector.

## Where to read

- **[Building a browser SPA](spa-guide.md)**, the walkthrough:
  - setting up the identity provider and serving the page;
  - signing in and choosing where tokens live;
  - calling your APIs;
  - receiving CAEP events;
  - signing out, errors and troubleshooting.
- **[API reference](reference.md):** the security features, every option, method and event, and the CAEP event table.
- **Generated references**, from the source's JSDoc, for every exported class, function and type:
  - **[TypeScript API](api/)** (TypeDoc), with the TypeScript signatures;
  - **[JavaScript API](jsdoc/)** (JSDoc).
- **[Running the demo](demo.md):** a complete app built this way, with several accounts per browser, a CAEP event log and an event-type picker, and how to register it on iya-sts.
- **[Development and releases](development.md):** tests, CI, branches and versioning.

## Quick look

**JavaScript**

```js
import { logEventReceived, OIDCClient, SSFReceiver, TokenManager } from 'oidc-caep-client';

const client = await OIDCClient.discover({
  issuer: 'https://idp.example.com',
  clientId: 'my-spa',
  redirectUri: `${location.origin}/callback`,
  dpop: true,
});
const tokens = new TokenManager(client);

// Sign in, then on /callback:
await tokens.set('user', await client.callback(location.href));

// React to security events about the signed-in person.
const caep = new SSFReceiver({
  transmitterIssuer: 'https://idp.example.com',
  authorizationHeaders: async (req) => client.resourceHeaders(await tokens.getTokenSet('user'), req),
  // Runs for every event, before the handlers below. The default, logEventReceived, prints
  // the event's name and jti; replace it with your own logic, or pass null to turn it off.
  onEventReceived: async (evt) => {
    logEventReceived(evt);
    await audit.record(evt.name, evt.subject);
  },
});

// One handler per event type. Register your own to decide what each event does.
caep
  .onSessionRevoked(() => signOutLocally('Your session was ended.'))
  .onTokenClaimsChange(() => tokens.refresh('user'))
  .onCredentialChange((evt) => {
    if (['revoke', 'delete'].includes(evt.payload.change_type)) signOutLocally('Sign in again.');
  })
  .onAssuranceLevelChange((evt) => {
    if (evt.payload.change_direction === 'decrease') requireStepUp();
  })
  .onDeviceComplianceChange((evt) => {
    if (evt.payload.current_status === 'not-compliant') signOutLocally('This device no longer meets policy.');
  })
  .onRiskLevelChange((evt) => {
    if (evt.payload.current_level === 'HIGH') signOutLocally('Unusual activity was detected.');
  })
  .onError((err, ctx) => console.warn('CAEP', ctx.phase, err.message));

await caep.start({ catchUp: true });
```

**TypeScript**

The same app, typed. The package ships its declarations, so this needs no extra setup: set `"module": "NodeNext"` (or your bundler's resolution) in `tsconfig.json`.

```ts
import {
  logEventReceived, OIDCClient, SSFReceiver, TokenManager,
  type SecurityEvent, type SSFErrorContext, type TokenSet,
} from 'oidc-caep-client';

// Your app's own functions.
declare function signOutLocally(reason: string): Promise<void>;
declare function requireStepUp(): void;
declare const audit: { record(name: string, subject: unknown): Promise<void> };

const client: OIDCClient = await OIDCClient.discover({
  issuer: 'https://idp.example.com',
  clientId: 'my-spa',
  redirectUri: `${location.origin}/callback`,
  dpop: true,
});
const tokens = new TokenManager(client);

// Sign in, then on /callback:
const signedIn: TokenSet = await client.callback(location.href);
await tokens.set('user', signedIn);

const caep = new SSFReceiver({
  transmitterIssuer: 'https://idp.example.com',
  authorizationHeaders: async (req) => client.resourceHeaders(await tokens.getTokenSet('user'), req),
  onEventReceived: async (evt: SecurityEvent) => {
    logEventReceived(evt);
    await audit.record(evt.name, evt.subject);
  },
});

caep
  .onSessionRevoked(() => signOutLocally('Your session was ended.'))
  .onTokenClaimsChange(() => tokens.refresh('user'))
  .onCredentialChange((evt: SecurityEvent) => {
    if (['revoke', 'delete'].includes(evt.payload.change_type)) return signOutLocally('Sign in again.');
  })
  .onAssuranceLevelChange((evt: SecurityEvent) => {
    if (evt.payload.change_direction === 'decrease') requireStepUp();
  })
  .onDeviceComplianceChange((evt: SecurityEvent) => {
    if (evt.payload.current_status === 'not-compliant') return signOutLocally('This device no longer meets policy.');
  })
  .onRiskLevelChange((evt: SecurityEvent) => {
    if (evt.payload.current_level === 'HIGH') return signOutLocally('Unusual activity was detected.');
  })
  .onError((err: Error & { code?: string }, ctx: SSFErrorContext) => console.warn('CAEP', ctx.phase, err.code, err.message));

await caep.start({ catchUp: true });
```

Registering a handler for an event type adds to what runs; `caep.off(CAEP.SESSION_REVOKED, fn)` removes one again. `onEvent(uri, fn)` handles any other type, such as RISC events. The [guide](spa-guide.md#9-receive-caep-events) suggests a reaction for each event, and the [reference](reference.md) lists every handler and its payload fields.

MIT licensed. © 2026 Iya CyberSecurity Solutions, LLC.
