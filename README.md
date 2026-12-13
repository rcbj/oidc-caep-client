# oidc-caep-client

An OpenID Connect client for browser single-page apps, written in JavaScript with TypeScript declarations, and a demo app built on it. The client runs in the page as a public client (PKCE, PAR, DPoP) and receives CAEP security events through the Shared Signals Framework.

**Documentation:** <https://rcbj.github.io/oidc-caep-client/>

| Path | |
|---|---|
| [`packages/oidc-caep-client`](packages/oidc-caep-client) | The library, published to npm as [`oidc-caep-client`](https://www.npmjs.com/package/oidc-caep-client). |
| [`demo`](demo) | A demo single-page app, run in one container. |

## Install

```sh
npm install oidc-caep-client
```

See [Installing](https://rcbj.github.io/oidc-caep-client/reference.html#installing) for version ranges and loading it in the browser, and the [SPA guide](https://rcbj.github.io/oidc-caep-client/spa-guide.html) to build an app with it.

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

**Runtime.** jose 6.2 verifies what WebCrypto offers in every browser (RSA, ECDSA P-256/384/521, Ed25519). Browsers' WebCrypto has no ML-DSA, SLH-DSA, Ed448 or secp256k1, so those are verified in JavaScript by the audited, MIT-licensed [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) 0.8, [`@noble/curves`](https://github.com/paulmillr/noble-curves) 2.5 and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) 2.5, imported the first time a token needs them (see [Installing](https://rcbj.github.io/oidc-caep-client/reference.html#installing) for the import map). Under Node.js (tests, tools, the demo server) the library needs Node.js 24.22.1 or later (`engines`): Node.js 24.8 is the oldest whose `node:crypto` has every one of these algorithms, and 24.22.1 is the release that fixes HTTP2Shell (CVE-2026-111497). Continuous integration runs the suite on Node.js 24.22.1 and 26.13.1.

**Interop.** Every algorithm is checked against vectors produced by iya-sts's own signer (`packages/oidc-caep-client/test/fixtures/sig-interop`): each valid one verifies and each altered one is refused through the SET receiver (`SSFReceiver`), and ID Tokens and signed UserInfo in those algorithms are tested in the same file. `packages/oidc-caep-client/test/signature-algorithms.test.js` fails if any algorithm on `ASYMMETRIC_JWS_ALGS` has no passing vector.

### Signed by the library

A public client holds no secret and no client authentication key, so the one thing it signs is a DPoP proof. It sends no client assertion and no request object (JAR): with PAR the authorization parameters are posted as a form, unsigned.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| DPoP proofs (RFC 9449) on the PAR, token and refresh requests, on UserInfo and `fetchResource`, and on the Shared Signals receiver's calls with a bound token (not on revocation) (`DPoPKey.proof` in `src/dpop.ts`) | `ES256`, `ES384`, `PS256`, `RS256` (`DPOP_ALGS`, in that order of preference) | the first of `DPOP_ALGS` that the provider lists in `dpop_signing_alg_values_supported`; `ES256` when the provider lists none. A provider that lists none of the four fails with `dpop_not_supported` | a WebCrypto key pair generated by `jose`: EC P-256 (`ES256`), EC P-384 (`ES384`), RSA 2048 bits (`PS256`, `RS256`). Non-extractable, except with `WebStorageKeyStore`, which can only hold an extractable key | `dpop: true` or `dpop: { keyStore, alg, key }`. `alg` overrides the choice and is not compared with the provider's list; `key` supplies a `DPoPKey` made elsewhere. Header `typ: dpop+jwt`, `alg`, the public `jwk`; claims `htm`, `htu` (no query or fragment), `jti` (random UUID), `iat`, `nonce` when the server gave one, `ath` with an access token |

The signing runs in the browser's WebCrypto (in Node.js, `node:crypto`'s WebCrypto). A key in `IndexedDBKeyStore` never leaves WebCrypto; one in `WebStorageKeyStore` is a private JWK in `sessionStorage`.

## Encryption algorithms

This library performs no encryption or decryption. It does not decrypt an encrypted (JWE) ID token or UserInfo response, and does not ask for one. Tokens, transactions and the DPoP key are kept unencrypted in the store the application picks (memory, `sessionStorage` or IndexedDB); a DPoP-bound token is useless without the key. TLS is the browser's (or Node.js's), not the library's.

**Other cryptography:** PKCE `S256` (RFC 7636, `src/pkce.ts`); `state`, `nonce` and the code verifier, 32 random bytes each from `crypto.getRandomValues`; `state` and `nonce` compared in constant time (both SHA-256-hashed first, `timingSafeEqual` in `src/util.js`); DPoP `ath` (SHA-256) and `dpop_jkt` (the RFC 7638 SHA-256 JWK thumbprint); `at_hash` per the table above (SHAKE256 from `@noble/hashes` for `ML-DSA-87-Ed448`); an account's id, SHA-256 of its issuer and subject.

## Run the demo

```sh
ADMIN_API_CLIENT_SECRET=… npm run register-iya-sts   # once: register the client on iya-sts
docker compose up --build
```

Open <http://localhost:3000>. See [Running the demo](https://rcbj.github.io/oidc-caep-client/demo.html).

## Develop

```sh
npm install
npm test
```

### Live test against iya-sts

```sh
python3 scripts/live_iya_sts.py
```

It starts a fresh iya-sts from its `main` branch (memory mode, no persistence or clustering), registers the demo, signs in through the demo in headless Chromium (Playwright's official container image), emits a CAEP `credential-change` and then a `session-revoked`, and requires the page to show the first while still signed in and to be signed out after the second. It needs only Docker and the host's Python 3; Node and the browser run in containers. `IYA_STS_IMAGE` starts the fresh container from an image you already have, `IYA_STS_URL` uses a running iya-sts, and `LIVE_STS_PORT` / `LIVE_DEMO_PORT` (default 18504 and 18604) choose the ports. The `Nightly` workflow runs the unit suite and this test every day at 06:15 UTC.

Branch from `develop`. See [Development and releases](https://rcbj.github.io/oidc-caep-client/development.html) for CI, branches and versioning.

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).
