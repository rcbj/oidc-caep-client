# oidc-caep-client

An OpenID Connect client library for **browser apps**, usable from JavaScript and TypeScript, configured from the provider's metadata document. It runs as a **public client**: no client secret, and `token_endpoint_auth_method: none`. It covers:

- signing users in;
- caching tokens and refreshing them before they expire;
- subscribing to **CAEP** events through the OpenID Shared Signals Framework, with **one handler per CAEP event**.

It uses Web APIs only (`fetch`, WebCrypto, `URL`, Web Storage, IndexedDB), so it runs in browsers and in Node.js 24.22.1 or later (the release that fixes HTTP2Shell, CVE-2026-111497). Its dependencies are [`jose`](https://github.com/panva/jose) and, for the signature algorithms WebCrypto lacks, the audited pure-JavaScript [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), [`@noble/curves`](https://github.com/paulmillr/noble-curves) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) (all MIT).

**New to the library?** [Building a browser single-page app](docs/spa-guide.md) walks through it step by step: setting up the identity provider, serving the page, sign-in, storage, calling APIs, CAEP events and sign-out. This README is the reference.

## Installing

The package is on npm as [`oidc-caep-client`](https://www.npmjs.com/package/oidc-caep-client). Add it to your project:

```sh
npm install oidc-caep-client
```

That adds it to the `dependencies` in your `package.json`:

```json
{
  "dependencies": {
    "oidc-caep-client": "^0.2.0"
  }
}
```

**Versions** are ordinary semver: `0.2.0`, `0.2.1`, … `^0.2.0` takes every later 0.2 release and nothing from 0.3, which may change the API. For a reproducible build, pin one version (`"oidc-caep-client": "0.2.1"`) and let your lock file record it.

**Release channels.** `latest` (the default) is built from `main`. `next` holds pre-releases such as `0.2.1-next.3`, published by hand from `main` when one is needed: `npm install oidc-caep-client@next`. A range like `^0.2.0` never resolves to a pre-release.

**TypeScript.** The package ships type declarations (`types/*.d.ts`, generated from the source's JSDoc), so TypeScript finds them through `package.json` with nothing to install or configure. The library itself stays JavaScript, and works the same from both:

```ts
import { OIDCClient, SSFReceiver, type SecurityEvent, type TokenSet } from 'oidc-caep-client';

const receiver = new SSFReceiver({ transmitterIssuer: 'https://idp.example.com' });
receiver.onSessionRevoked((evt: SecurityEvent) => signOutLocally(evt.reasonUser?.en));
```

The exported types include `OIDCClientConfig`, `SSFReceiverConfig`, `SecurityEvent`, `SecurityEventHandler`, `SSFErrorContext`, `TokenSet`, `Account`, `AccountManagerOptions`, `TokenStore` and `KeyStore`. Use `"module": "NodeNext"` (or a bundler's resolution) so TypeScript reads the package's `exports`; the package is ES modules only. In JavaScript, add `// @ts-check` (or `checkJs`) to get the same checking in your editor.

**Loading it in the browser.**

- **With a bundler** (Vite, webpack, esbuild, Rollup): `import { OIDCClient } from 'oidc-caep-client'`. It's plain ES modules, so nothing needs configuring.
- **Without a bundler:** serve `node_modules/oidc-caep-client/src/`, `jose`'s browser build (`node_modules/jose/dist/webapi/`) and the three `@noble/*` package directories, and map them in an import map, as the demo does:

  ```html
  <script type="importmap">{"imports":{"jose":"/vendor/jose/index.js","oidc-caep-client":"/lib/index.js","@noble/post-quantum/":"/vendor/noble-post-quantum/","@noble/curves/":"/vendor/noble-curves/","@noble/hashes/":"/vendor/noble-hashes/"}}</script>
  ```

Its dependencies, `jose` and the `@noble/*` packages, are installed with it. The `@noble/*` modules are imported only when a token uses an algorithm WebCrypto lacks ([Signature algorithms](#signature-algorithms)). Under Node.js (tests, server-side tools) it needs Node.js 24.22.1 or later (`engines`).

## Signature algorithms

### Verified

ID Tokens, signed UserInfo responses and Security Event Tokens are verified with any of these JWS algorithms (`ASYMMETRIC_JWS_ALGS`, also `SUPPORTED_ID_TOKEN_ALGS`). The verifier chooses the algorithm from its allow-list and the key, never from the token alone (RFC 8725 §3.1).

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5 | ID Tokens, signed UserInfo, SETs | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `RS384` | RSA PKCS#1 v1.5 | ID Tokens, signed UserInfo, SETs | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `RS512` | RSA PKCS#1 v1.5 | ID Tokens, signed UserInfo, SETs | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `PS256` | RSA-PSS | ID Tokens, signed UserInfo, SETs | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `PS384` | RSA-PSS | ID Tokens, signed UserInfo, SETs | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `PS512` | RSA-PSS | ID Tokens, signed UserInfo, SETs | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `ES256` | ECDSA P-256 | ID Tokens, signed UserInfo, SETs | RFC 7518. Verified by jose, WebCrypto. |
| `ES384` | ECDSA P-384 | ID Tokens, signed UserInfo, SETs | RFC 7518. Verified by jose, WebCrypto. |
| `ES512` | ECDSA P-521 | ID Tokens, signed UserInfo, SETs | RFC 7518. Verified by jose, WebCrypto. |
| `ES256K` | ECDSA secp256k1 | ID Tokens, signed UserInfo, SETs | RFC 8812. Verified by @noble/curves. |
| `EdDSA` | EdDSA (Ed25519 and Ed448) | ID Tokens, signed UserInfo, SETs | RFC 8037; the key's `crv` decides the curve, and must be the key actually used. Verified by jose, WebCrypto (Ed25519); @noble/curves (Ed448). |
| `Ed25519` | EdDSA Ed25519 | ID Tokens, signed UserInfo, SETs | RFC 9864. Verified by jose, WebCrypto. |
| `ML-DSA-44` | ML-DSA (post-quantum) | ID Tokens, signed UserInfo, SETs | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Verified by @noble/post-quantum. |
| `ML-DSA-65` | ML-DSA (post-quantum) | ID Tokens, signed UserInfo, SETs | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Verified by @noble/post-quantum. |
| `ML-DSA-87` | ML-DSA (post-quantum) | ID Tokens, signed UserInfo, SETs | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Verified by @noble/post-quantum. |
| `SLH-DSA-SHA2-128s` | SLH-DSA (post-quantum) | ID Tokens, signed UserInfo, SETs | FIPS 205. Verified by @noble/post-quantum. |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (post-quantum) | ID Tokens, signed UserInfo, SETs | FIPS 205. Verified by @noble/post-quantum. |
| `ML-DSA-44-ES256` | Composite ML-DSA + ECDSA P-256 | ID Tokens, signed UserInfo, SETs | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-65-ES256` | Composite ML-DSA + ECDSA P-256 | ID Tokens, signed UserInfo, SETs | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-65-ES384` | Composite ML-DSA + ECDSA P-384 | ID Tokens, signed UserInfo, SETs | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-87-ES384` | Composite ML-DSA + ECDSA P-384 | ID Tokens, signed UserInfo, SETs | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-44-Ed25519` | Composite ML-DSA + Ed25519 | ID Tokens, signed UserInfo, SETs | draft-ietf-jose-pq-composite-sigs-07. Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-65-Ed25519` | Composite ML-DSA + Ed25519 | ID Tokens, signed UserInfo, SETs | draft-ietf-jose-pq-composite-sigs-03 name. Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-87-Ed448` | Composite ML-DSA + Ed448 | ID Tokens, signed UserInfo, SETs | draft-ietf-jose-pq-composite-sigs-03 name; SHAKE256 pre-hash (@noble/hashes). Verified by @noble/post-quantum, @noble/curves. |

**Composites.** Both the draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are accepted for the ECDSA composites: -07 (`0x04 || x || y` key, DER signature) and -03 (`x || y`, `r || s`). A composite signature is valid only when both its ML-DSA half and its traditional half verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964); the composite names are draft names and may change.

**Keys.** The key is chosen by `kid` (when the token names one) from the provider's or transmitter's JWKS and must fit the algorithm: an EC key on the algorithm's curve, an OKP key whose `crv` the algorithm uses, an `AKP` key whose `alg` is the token's. A key whose `use` is not `sig`, or whose `key_ops` lacks `verify`, is not used. RSA keys under 2048 bits are refused.

**Refused.** `none`, and `HS256`/`HS384`/`HS512`: a public client has no secret to check a MAC with. A `crit` header is refused.

**`at_hash`.** An ID Token's `at_hash` uses the hash iya-sts uses for its `alg`, from an explicit table: SHA-256 for RS256/PS256/ES256/ES256K, ML-DSA-44, both SLH-DSA and the ES256 composites; SHA-384 for the 384 algorithms, ML-DSA-65 and the ES384 composites; SHA-512 for the 512 algorithms, `EdDSA` (both curves), `Ed25519`, ML-DSA-87 and the Ed25519 composites; SHAKE256 with a 114-octet output for ML-DSA-87-Ed448.

**Runtime.** jose 6.2 verifies what WebCrypto offers in every browser (RSA, ECDSA P-256/384/521, Ed25519). Browsers' WebCrypto has no ML-DSA, SLH-DSA, Ed448 or secp256k1, so those are verified in JavaScript by the audited, MIT-licensed [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) 0.8, [`@noble/curves`](https://github.com/paulmillr/noble-curves) 2.5 and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) 2.5, imported the first time a token needs them (see [Installing](#installing) for the import map). Under Node.js (tests, tools, the demo server) the library needs Node.js 24.22.1 or later (`engines`): Node.js 24.8 is the oldest whose `node:crypto` has every one of these algorithms, and 24.22.1 is the release that fixes HTTP2Shell (CVE-2026-111497). Continuous integration runs the suite on Node.js 24.22.1 and 26.13.1.

**Interop.** Every algorithm is checked against vectors produced by iya-sts's own signer (`test/fixtures/sig-interop`): each valid one verifies and each altered one is refused through the SET receiver (`SSFReceiver`), and ID Tokens and signed UserInfo in those algorithms are tested in the same file. `test/signature-algorithms.test.js` fails if any algorithm on `ASYMMETRIC_JWS_ALGS` has no passing vector.

The noble modules are loaded with dynamic `import()` the first time a token needs them: a bundler puts them in separate chunks, and a page whose provider signs with RS256 or ES256 never downloads them. Measured with esbuild (minified, gzipped): ML-DSA about 28 KB (10 KB), SLH-DSA 36 KB (12 KB), Ed448 38 KB (14 KB), secp256k1 46 KB (17 KB), SHAKE256 11 KB (4 KB); they share @noble/hashes, so loading several costs less than the sum. Without a bundler, map the `@noble/*` prefixes in the import map (see [Installing](#installing)). An ML-DSA signature takes a few milliseconds to verify and an SLH-DSA one some tens of milliseconds.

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

## Security features

These follow RFC 9700 (the OAuth 2.0 Security Best Current Practice), OpenID Connect Core, and the IETF guidance for browser-based apps.

| Protection | What the library does |
|---|---|
| **Authorization Code + PKCE** | Uses only `response_type=code`, with PKCE `S256`. It refuses an OP whose metadata doesn't offer S256 (downgrade protection). |
| **`state`** | A new random 256-bit value per request, stored with the transaction in `sessionStorage`. On return, `state` is **required** and compared in constant time, and the transaction is **single use** (a replayed response is refused: `state_reused` in the same page, `state_mismatch` after a reload, since the transaction is gone). It **expires** after `transactionTtlSec` (default 10 minutes) and is **bound to the issuer and client** that started it. It is checked *before* an error response is reported. |
| **`nonce`** | A new random 256-bit value per request, compared in constant time with the ID token's `nonce`. |
| **Mix-up defence** | RFC 9207: the `iss` response parameter must match, and is required when the OP advertises it. Transactions are bound to their issuer. |
| **Authorization response hygiene** | Refuses tokens in the front channel (`access_token`, `id_token` and so on, including in the fragment) and repeated parameters. |
| **PAR** (RFC 9126) | The authorization request is pushed to the OP, so only `client_id` and `request_uri` pass through the browser. Used automatically when advertised (`par: 'auto'`), and required when the OP sets `require_pushed_authorization_requests`. |
| **DPoP** (RFC 9449) | Access and refresh tokens are bound to a key. By default (ES256, or any WebCrypto algorithm the provider lists first) it is a **non-extractable** WebCrypto key: script can use it but never read it, so stolen tokens are useless elsewhere. An `ES256K`, ML-DSA, SLH-DSA or composite key is held as bytes and is extractable (see [Key extractability](#signed-by-the-library)). The authorization code is bound too (`dpop_jkt`). Proofs are sent to the token endpoint, UserInfo, the SSF endpoints and your own APIs (`fetchResource()`). Server nonces are handled (a retry on `use_dpop_nonce`). With DPoP on, a `Bearer` token response is refused (`requireDpop`, default on), and a DPoP-bound grant is never refreshed into a Bearer one. `IndexedDBKeyStore` keeps the key across page loads; `WebStorageKeyStore` can hold only an extractable key. The algorithms are under [Signed by the library](#signed-by-the-library). |
| **ID token validation** | Covers everything in OIDC Core §3.1.3.7: signature against the JWKS with the expected `alg` only, `iss`, `aud`, `azp`, `exp`, `iat` (no older than `maxIdTokenAgeSec`), `nonce`, `at_hash`, `max_age`/`auth_time`, and the refresh rules in §12.2. It also refuses other JWT types presented as ID tokens (`typ` `at+jwt`, `logout+jwt` and so on), unknown `crit` headers, and an `acr` outside the requested `acr_values` (`enforceAcr`). |
| **TLS** | Every OP endpoint, every SSF transmitter URL (including the JWKS and the stream's poll endpoint), the registration endpoint and `registration_client_uri`, the redirect URI and every post-logout redirect URI must use `https`. Loopback `http` is allowed for local development. |
| **Audience-restricted tokens** | RFC 8707 resource indicators (`resource`) on the authorization, token and refresh requests. |
| **Refresh tokens** | Rotation is handled. Concurrent refreshes are merged into one request, so rotation stays safe. With DPoP, refresh tokens are sender-constrained, as RFC 9700 §2.2.2 recommends for public clients. A refreshed ID token must keep the original `iss`, `sub`, `aud` and `azp` (OIDC Core §12.2). A deletion waits for a refresh in flight, so revoked tokens are never written back. |
| **Logout** | RP-Initiated Logout with its own single-use, expiring `state`, validated on return (`validateEndSessionCallback()`). `TokenManager.delete(key, { revoke: true })` and `AccountManager.signOut()` revoke the tokens (RFC 7009); `createEndSessionRequest()` alone does not. |
| **Token storage** | A token set's `claims` come only from a validated ID token; a stored record without them is never filled in by decoding the ID token. `TokenManager`: memory by default (`MemoryTokenStore`). `AccountManager`: IndexedDB by default only when DPoP is on, otherwise memory; a persistent store without DPoP logs a warning. The response cannot set the token set's prototype, methods, `claims` or expiry. |
| **UserInfo** | The response `sub` must equal the ID token's: `expectedSub`, or by default the TokenSet's ID token `sub` (OIDC Core §5.3.2). A signed UserInfo response is verified with one of the [signature algorithms](#signature-algorithms) (`userinfoSignedResponseAlg` pins one). |

**Not included:**

- Confidential-client authentication: client secrets, `private_key_jwt`, mTLS. This library is a public client only.
- JAR/JARM (signed request objects and responses).
- Back- and front-channel logout, which need a server endpoint.
- CAEP push delivery, which a browser can't receive.

Your page also needs strict HTTP headers. The demo sets a CSP with no inline script, `Referrer-Policy: no-referrer` (the code arrives in the URL), and `frame-ancestors 'none'`.

## Signing in

```js
import { OIDCClient, TokenManager, IndexedDBKeyStore } from 'oidc-caep-client';

const client = await OIDCClient.discover({
  issuer: 'https://idp.example.com',          // or OIDCClient.fromMetadata(metadataJson, {...})
  clientId: 'my-spa',                         // a PUBLIC client
  redirectUri: `${location.origin}/callback`,
  postLogoutRedirectUri: `${location.origin}/`,
  dpop: { keyStore: new IndexedDBKeyStore() }, // optional but recommended
});
const tokens = new TokenManager(client);      // in-memory, auto-refreshing

// 1. Start: state, nonce and the PKCE verifier go to sessionStorage; PAR is used if offered.
const { url } = await client.createAuthorizationRequest();
location.assign(url);

// 2. On /callback: consumes the transaction for the returned state (once), then validates everything.
const tokenSet = await client.callback(location.href);
history.replaceState(null, '', '/');
await tokens.set('user', tokenSet);

// 3. Call APIs. The token is fresh, and carries a DPoP proof when bound.
const res = await client.fetchResource(await tokens.getTokenSet('user'), 'https://api.example.com/me');

// 4. Sign out.
const logout = await client.createEndSessionRequest({ idTokenHint: tokenSet.id_token });
await tokens.delete('user', { revoke: true });
location.assign(logout.url);
// … and on the post-logout page:
await client.validateEndSessionCallback(location.href);
```

### Dynamic Client Registration

```js
const { client } = await OIDCClient.register(metadata, {
  redirect_uris: [`${location.origin}/callback`],
  id_token_signed_response_alg: 'ES256',        // tells the IdP how to sign ID tokens
  // software_statement: '<signed JWT>',        // if the IdP only accepts trusted statements
}, { initialAccessToken, dpop: true });
```

The registration always requests `token_endpoint_auth_method: none`. It fails if the OP issues a client secret, or registers a different ID token `alg` than requested (`registration_mismatch`). `readClientRegistration()` and `deleteClientRegistration()` implement RFC 7592.

## Several accounts in one browser

Some OPs keep several people signed in in one browser and let each request say which one it is for. iya-sts does this with `authn.multipleAccounts`, which is on by default. `AccountManager` is the relying party's side of that, and it follows two rules:

- **One token cache for the whole browser.** Every signed-in account's tokens are cached until that account is signed out or its session ends. The cache is in IndexedDB by default (`IndexedDBTokenStore`) and shared by every tab of the origin. A trip to the OP, a reload or a new tab doesn't lose any account, and any tab can make any cached account active without a password.
- **One active account per tab.** Only the active account's tokens can be reached: `getTokenSet()` takes no account. Only its tokens are refreshed in the background. The other accounts are **dormant**: their tokens stay stored, but they aren't refreshed or used. Two tabs can have different active accounts; the active account is remembered per tab, in `sessionStorage`.

```js
import { AccountManager, needsInteraction } from 'oidc-caep-client';

const accounts = await new AccountManager(client, {
  // Runs before an account becomes active, with that account's tokens: catch up on its signals.
  onActivate: async (account, { getTokenSet }) => { /* e.g. receiver.start({ catchUp: true }) */ },
  onDeactivate: (account) => { /* stop polling its stream */ },
  onLeave: async (account, { getTokenSet }) => { /* signed out or ended: delete its stream */ },
}).init();                                              // reactivates this tab's account after a reload

location.assign((await accounts.signIn()).url);        // the OP decides (its picker if several are signed in)
location.assign((await accounts.chooseAccount()).url); // prompt=select_account: always the OP's picker
location.assign((await accounts.addAccount()).url);    // prompt=login: a fresh sign-in, added as an account

// On the redirect URI: the account is cached and becomes this tab's active account.
const { account, added } = await accounts.handleCallback(location.href);

await accounts.activate(otherKey);                     // the previous account goes dormant
const tokens = await accounts.getTokenSet();           // the ACTIVE account's, refreshed when due

const logout = await accounts.signOut(key);            // revokes; id_token_hint ends that sid only
```

- **Activating** a dormant account refreshes its tokens first if they are due, then runs `onActivate`, and only then makes the account active. If a signal handled during `onActivate` ends the account, it becomes active with status `ended` and its tokens are never handed out. If the refresh or the hook fails, the previously active account is reactivated.
- **Across tabs:**
  - A refresh holds a Web Lock (`navigator.locks`), so two tabs never present the same rotating refresh token. A tab that was waiting for the lock reuses the tokens the other tab just got.
  - Changes to the account list go through a lock too, and are announced to the other tabs (`BroadcastChannel`). A reload of the list waits for a change this tab is making, so it can't lose an account being added. A tab whose active account was signed out elsewhere sees its status change, and stops refreshing that account.
- **A request that names an account only accepts that account.** `resume(key)` asks without a screen (`prompt=none`); `reauthenticate(key)` uses `prompt=login`. Both send `login_hint` and the cached `id_token_hint`. If the OP signs in somebody else, the callback refuses with `account_mismatch` and revokes the tokens it got. `createAuthorizationRequest({ expectedSub })` gives the same check to any request.
- **`prompt=none` failures say which account they were for.** With several accounts signed in and nothing naming one, the OP answers `account_selection_required` (OpenID Connect Core §3.1.2.6). `needsInteraction(err)` covers it, along with `login_required`, `interaction_required` and `consent_required`. For `resume` and `reauth`, `err.account` is set.
- **Signing out one account leaves the others signed in.** Its logout request names its ID token, so the OP ends that session only. If it was this tab's active account, the most recently added signed-in account becomes active. `signOutAll()` sends one logout request that names nobody, so the OP asks which accounts to end.
- **Security events reach the account they are about.** `accountsForSubject(sub_id)` matches by `iss`/`sub`, a **verified** `email` or phone number (`email_verified` / `phone_number_verified` in the ID token), and `sid`. An SSF complex subject that names a session matches only the account holding that session; an account whose ID token has no `sid` doesn't match it. `end(key, reason)` drops the account's cached tokens; it stays listed as `ended`.
- **Statuses:** `signed-in`, `tokens-missing` (the cached tokens expired and can't be refreshed; `resume()` gets new ones while the OP session lasts), `signed-out` and `ended`. Past `maxAccounts` (default 10), the account that left longest ago is forgotten. If every account is signed in, a new sign-in is refused (`too_many_accounts`).
- **Streams are per person.** iya-sts gives a stream created with a person's token to that person, and sends it only events about them. So each account keeps its own stream. A tab polls only its active account's stream. A dormant account's stream keeps queueing at the transmitter, and `start({ catchUp: true })` in `onActivate` acts on what it queued before the account is used.

The cache is readable by script in the page, like any browser storage, so pair it with DPoP. A DPoP-bound token is useless without the non-extractable key. Cached tokens last until the account is signed out, its session ends, or its refresh is refused; closing the browser doesn't clear them.

## CAEP: one handler per event

```js
import { SSFReceiver, Subject } from 'oidc-caep-client';

const caep = new SSFReceiver({
  transmitterIssuer: 'https://idp.example.com',          // reads /.well-known/ssf-configuration
  // The signed-in user's token authorizes the stream, with a DPoP proof when bound:
  authorizationHeaders: async (req) => client.resourceHeaders(await tokens.getTokenSet('user'), req),
});

caep
  .onSessionRevoked(async (evt) => { /* sign the user out */ })
  .onTokenClaimsChange(async (evt) => { /* evt.payload.claims — refresh tokens */ })
  .onCredentialChange(async (evt) => { /* evt.payload.credential_type, change_type */ })
  .onAssuranceLevelChange(async (evt) => { /* evt.payload.current_level, change_direction */ })
  .onDeviceComplianceChange(async (evt) => { /* evt.payload.current_status */ })
  .onSessionEstablished(async (evt) => { /* evt.payload.acr, amr, fp_ua */ })
  .onSessionPresented(async (evt) => { /* evt.payload.fp_ua, ext_id */ })
  .onRiskLevelChange(async (evt) => { /* evt.payload.current_level, risk_reason */ })
  .onError((err, ctx) => console.warn(ctx.phase, err));

await caep.start();                                      // discover, create the stream, start polling
// caep.start({ catchUp: true }) first acts on the SETs already queued (e.g. while the account was dormant)
await caep.addSubject(Subject.issSub(user.iss, user.sub)); // events about this user only
```

Delivery is **poll** (RFC 8936). If you prefer a static bearer token, pass `accessToken: () => token` instead of `authorizationHeaders`.

| CAEP event | Method | `handlers` key | Notable `payload` fields |
|---|---|---|---|
| session-revoked | `onSessionRevoked` | `sessionRevoked` | — |
| token-claims-change | `onTokenClaimsChange` | `tokenClaimsChange` | `claims` |
| credential-change | `onCredentialChange` | `credentialChange` | `credential_type`, `change_type`, `friendly_name` |
| assurance-level-change | `onAssuranceLevelChange` | `assuranceLevelChange` | `namespace`, `current_level`, `previous_level`, `change_direction` |
| device-compliance-change | `onDeviceComplianceChange` | `deviceComplianceChange` | `previous_status`, `current_status` |
| session-established | `onSessionEstablished` | `sessionEstablished` | `fp_ua`, `acr`, `amr`, `ext_id` |
| session-presented | `onSessionPresented` | `sessionPresented` | `fp_ua`, `ext_id` |
| risk-level-change | `onRiskLevelChange` | `riskLevelChange` | `principal`, `current_level`, `previous_level`, `risk_reason` |
| SSF verification | `onVerification` | `verification` | `state` |
| SSF stream-updated | `onStreamUpdated` | `streamUpdated` | `status`, `reason` |

**Your own logic for every event.** `onEventReceived` in the receiver's options is called once for each accepted event, before the typed handlers below, and is awaited. By default it is `logEventReceived`, which prints `[oidc-caep-client] CAEP event received: <name> (jti …)` to the console. It leaves the payload and subject out, because they can carry personal data. Replace it with your own function, call `logEventReceived` from yours to keep the line, or pass `null` to turn it off. If it throws, `onError` gets the error with `phase: 'hook'`, and the typed handlers still run.

```js
import { logEventReceived, SSFReceiver } from 'oidc-caep-client';

const caep = new SSFReceiver({
  transmitterIssuer: 'https://idp.example.com',
  onEventReceived: async (evt) => {
    logEventReceived(evt);
    await audit.record(evt.name, evt.subject, evt.payload); // your logic
  },
});
```

The receiver also has these generic hooks:

- `onEvent(uri, fn)` handles any event type, for example the RISC events in `RISC.*`.
- `onAnyEvent(fn)` runs for every event.
- `onUnhandledEvent(fn)` runs for events that have no specific handler.
- `onError(fn)` runs on errors.

Every handler receives `{ type, name, payload, subject, eventTimestamp, initiatingEntity, reasonAdmin, reasonUser, jti, iss, aud, iat, txn, set, raw }`. Use `subjectMatches(evt.subject, { iss, sub, sid, email, email_verified })` to tell whether an event is about your user. An email or phone number counts only when verified, and a session-scoped subject matches only the identity holding that `sid`.

**SET validation.** Every SET must meet all of the following, or it is rejected:

- It is a compact JWS with `typ` `secevent+jwt`, signed with one of the [signature algorithms](#signature-algorithms).
- Its signature verifies against the transmitter's JWKS.
- `iss` matches the transmitter.
- `aud` matches the stream's `aud` (or the `audience` option). If neither exists, the check fails closed.
- `jti`, `iat` and `events` are present, and `events` holds exactly one event (SSF 1.0).
- `iat` is not in the future. There is no age limit by default: a polled SET waits at the transmitter until it is read, so catching up after a stop must not throw old signals away. Set `maxSetAgeSec` to impose one.
- A verification or stream-updated event names this stream (an opaque `sub_id`), if it names anything.

In addition, a replayed `jti` is dropped.

**Acknowledgement (RFC 8936).** An acknowledged SET, and one reported back as an error, is never sent again, so the receiver is careful with both:

- A SET is acknowledged only after its handlers ran without throwing. If one throws, the SET is left for the transmitter to send again, up to `maxDeliveryAttempts` times (default 5). After that it is acknowledged and `onError` gets `handler_failed`. Make handlers idempotent: a reload can also bring a handled SET back before its acknowledgement was sent.
- Only a definitely invalid SET is reported as an error (bad signature, issuer, audience, `typ`, claims). One that couldn't be checked for a reason that may pass is left for redelivery for as long as that lasts, and never reported: a network error fetching the JWKS, or a key the cached JWKS doesn't hold yet.
- Polls never overlap: `poll()` during a poll shares it, and `pollNow()` during a poll asks for another right after it. A SET whose handlers are still running is never acknowledged by another poll.
- `stop()` sends the acknowledgements still owed. A handler may await it on its own receiver: it then returns at once, and the poll in flight sends them when it ends.
- The poll endpoint must use TLS and share an origin with the transmitter (`trustedPollOrigins` adds others), because every poll carries the person's access token.
- Errors go to `onError`; without one, they are written to `console.error`, so a lost signal always leaves a trace.

## API summary

**`OIDCClient`**:

- `discover(config)`, `fromMetadata(metadata, config)`, `register(metadata, clientMetadata, config)`
- `createAuthorizationRequest(opts)` (also `idTokenHint`, `expectedSub`, `context`), `callback(url)`, `completeAuthorization(url)` → `{ tokenSet, context }`
- `refresh(tokenSet)`
- `resourceHeaders(token, { method, url })`, `fetchResource(token, url, init)`
- `userinfo(token, { expectedSub })`, `revoke(token, hint)`
- `createEndSessionRequest(opts)` (also `context`), `validateEndSessionCallback(url)`, `completeEndSession(url)` → `{ context }`
- `validateIdToken(jwt, opts)`
- `securityFeatures`: a summary of the protections in effect

These are the `OIDCClient` config options:

| Option | Default |
|---|---|
| `issuer` or `metadata` | one is required |
| `clientId` | required |
| `redirectUri`, `postLogoutRedirectUri` | — |
| `scope` | `openid profile email` + `offline_access` if supported |
| `signals` | `true`. Omitted is on. `false` turns CAEP and RISC off and drops `ssf.read` and `ssf.manage` from authorization and token requests |
| `resource` | — |
| `idTokenSignedResponseAlg` | `RS256` |
| `par` | `'auto'` |
| `dpop` | `false`; `true` or `{ keyStore, alg, key }` (`alg` must be in `DPOP_ALGS` and in the provider's `dpop_signing_alg_values_supported`) |
| `decryptionKeys` | none: an encrypted ID token or UserInfo response is refused. Private JWKs from `generateEncryptionKey` ([Encryption algorithms](#encryption-algorithms)) |
| `jweAlgorithms` | every one in `SUPPORTED_JWE_ALGS` |
| `allowCbcJwe` | `false` (AES-GCM only) |
| `transactionStore` | sessionStorage |
| `transactionTtlSec` | 600 |
| `maxIdTokenAgeSec` | 600 |
| `enforceAcr` | `true` |
| `requireAuthTime` | `false` |
| `allowInsecureRequests` | `false` |
| `clockToleranceSec` | 30 |
| `httpTimeoutMs` | 10000 |
| `fetch` | global `fetch` |

`signals` defaults to on. `"signals": false` in the client configuration turns CAEP and RISC off and drops `ssf.read` and `ssf.manage` from the authorization request, and from a refresh that sends a scope, including when `scope` or the demo's `oidc.json` still lists them. Other scopes stay. Sign-in itself is unchanged: discovery reads the OpenID provider metadata only and does not fetch `/.well-known/ssf-configuration`. The demo page does not contact a transmitter when `signals` is false. The demo's existing `caep.enabled: false` still skips the receiver, and a file value `"signals": false` wins over `caep.enabled: true`.

**`TokenManager(client, { store, refreshSkewSec, autoRefresh })`** (refreshes hold a lock shared by the tabs):

- `set(key, ts, { schedule })`, `get`, `getTokenSet`, `getAccessToken`, `refresh`, `schedule(key)`, `unschedule(key)`, `delete(key, { revoke })`, `close`
- Events: `refreshed`, `refresh_error`, `expired`, `removed`

**`AccountManager(client, { store, tabStore, refreshSkewSec, maxAccounts, rememberSignedOutDays, loginHint, onActivate, onDeactivate, onLeave, broadcast })`**:

- `init`, `list`, `get`, `active`, `activeKey`, `identity(key)`, `accountsForSubject(subId)`
- `signIn`, `chooseAccount`, `addAccount`, `resume(key)`, `reauthenticate(key)`, `handleCallback(url)`
- `activate(key)`, `getTokenSet()` and `refresh()` (the active account's only), `signOut(key?, { revoke, endSession })`, `signOutAll`, `end(key, reason)`, `forget(key)`, `close`
- Events: `added`, `updated`, `activated`, `refreshed`, `signed-out`, `ended`, `forgotten`, `activation_error`, `change`
- Also exported: `needsInteraction(err)`, `INTERACTION_REQUIRED`, `accountKey(iss, sub)`

**Stores:** `MemoryTokenStore` (default), `WebStorageTokenStore`, `IndexedDBTokenStore` (shared by the tabs), `TransactionStore`, `IndexedDBKeyStore` (non-extractable WebCrypto DPoP key), `WebStorageKeyStore` (extractable DPoP key in sessionStorage) and `MemoryKeyStore`.

## Tests

```sh
npm test   # from the repo root: node:test against a strict in-memory OP stub injected via `fetch`
```

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).
