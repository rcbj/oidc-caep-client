---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Who does the cryptography

Every algorithm below has one row in `src/algorithm-table.js`, and that row is the only place the library chooses who does it:

- **jose** ([`jose`](https://github.com/panva/jose) 6.3, on the runtime's WebCrypto) for every algorithm it supports: it verifies the RS\*, PS\*, ES256/384/512, `Ed25519` and Ed25519 `EdDSA` signatures (and ML-DSA where the runtime's WebCrypto has it), decrypts the RSA-OAEP and P-256/P-384/P-521 ECDH-ES JWEs with their content (and X25519 ECDH-ES where the browser offers WebCrypto X25519: Chromium 133 or later, and the Firefox and Safari releases that have it), and signs the WebCrypto DPoP proofs. For these, jose parses the header, refuses `crit`, applies the algorithm allow-list, chooses the key from the JWK Set and checks the claims.
- **This library's own code** (`src/providers/iya/`), for what jose does not do yet: ES256K, Ed448, X448, SLH-DSA, the composite signatures, the ML-KEM and HPKE JWEs, ML-DSA where WebCrypto has none (most browsers today; Chromium 155 and Node.js 24.7 have it), and X25519 ECDH-ES where WebCrypto has no X25519 (browsers before Chromium 133, and the Firefox and Safari releases without it). Whether WebCrypto has ML-DSA or X25519 is asked once per page. jose has no plugin interface, so the library looks the header's `alg` up in the table before it calls jose, and only these algorithms reach its own code. The claims of a token verified that way are still checked by jose (`UnsecuredJWT.decode` on the verified payload, with the same options).

The library's policy sits above both and is the same whichever one runs: every base64url segment of a JWS or JWE, and every base64url member of a key it uses, is decoded strictly (the RFC 7515 alphabet, no padding, no unused bits set) before either provider sees it; the allow-lists, every refusal listed below, CBC only with `allowCbcJwe`, RSA keys of 2048 bits or more, key selection by `kid` from the JWK Set, the one decryption error and the `at_hash` table. `test/algorithm-table.test.js` lists every row still on the library's own code with what has to ship (in jose, a specification or browsers' WebCrypto) before it moves, so moving one is changing its row and that list together.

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
| `ML-DSA-44` | ML-DSA (post-quantum) | ID Tokens, signed UserInfo, SETs | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Verified by jose, WebCrypto where the runtime has ML-DSA; otherwise @noble/post-quantum. |
| `ML-DSA-65` | ML-DSA (post-quantum) | ID Tokens, signed UserInfo, SETs | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Verified by jose, WebCrypto where the runtime has ML-DSA; otherwise @noble/post-quantum. |
| `ML-DSA-87` | ML-DSA (post-quantum) | ID Tokens, signed UserInfo, SETs | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Verified by jose, WebCrypto where the runtime has ML-DSA; otherwise @noble/post-quantum. |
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

**Runtime.** jose 6.3 verifies what WebCrypto offers (RSA, ECDSA P-256/384/521, Ed25519 in every browser; ML-DSA where the runtime has it, which the library asks once per page). Most browsers' WebCrypto has no ML-DSA, and none has SLH-DSA, Ed448 or secp256k1, so those are verified in JavaScript by the audited, MIT-licensed [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) 0.8, [`@noble/curves`](https://github.com/paulmillr/noble-curves) 2.5 and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) 2.5, imported the first time a token needs them (see [Installing](#installing) for the import map). Under Node.js (tests, tools, the demo server) the library needs Node.js 24.22.1 or later (`engines`): Node.js 24.8 is the oldest whose `node:crypto` has every one of these algorithms, and 24.22.1 is the release that fixes HTTP2Shell (CVE-2026-111497). Continuous integration runs the suite on Node.js 24.22.1 and 26.13.1.

**Interop.** Every algorithm is checked against vectors produced by iya-sts's own signer (`test/fixtures/sig-interop`): each valid one verifies and each altered one is refused through the SET receiver (`SSFReceiver`), and ID Tokens and signed UserInfo in those algorithms are tested in the same file. `test/signature-algorithms.test.js` fails if any algorithm on `ASYMMETRIC_JWS_ALGS` has no passing vector.

The noble modules are loaded with dynamic `import()` the first time a token needs them: a bundler puts them in separate chunks, and a page whose provider signs with RS256 or ES256 never downloads them. Measured with esbuild (minified, gzipped): ML-DSA about 28 KB (10 KB), SLH-DSA 36 KB (12 KB), Ed448 38 KB (14 KB), secp256k1 46 KB (17 KB), SHAKE256 11 KB (4 KB); they share @noble/hashes, so loading several costs less than the sum. Without a bundler, map the `@noble/*` prefixes in the import map (see [Installing](#installing)). An ML-DSA signature takes a few milliseconds to verify and an SLH-DSA one some tens of milliseconds.

### Signed by the library

A public client holds no secret and no client authentication key, so the one thing it signs is a DPoP proof. It sends no client assertion and no request object (JAR): with PAR the authorization parameters are posted as a form, unsigned.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| DPoP proofs (RFC 9449) on the PAR, token and refresh requests, on UserInfo and `fetchResource`, and on the Shared Signals receiver's calls with a bound token (not on revocation) (`DPoPKey.proof` in `src/dpop.js`, signed by jose for the WebCrypto algorithms; `src/providers/iya/signer.js` for the ones WebCrypto lacks) | `ES256`, `ES384`, `ES512`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512`, `EdDSA` (Ed25519), `ES256K`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` (`DPOP_ALGS`, in that order of preference). Not EdDSA with Ed448: iya-sts refuses it for DPoP until rcbj/iya-sts#2708 | the first of `DPOP_ALGS` that the provider lists in `dpop_signing_alg_values_supported`; `ES256` when the provider lists none. A provider that lists none of them fails with `dpop_not_supported` | **WebCrypto** (`jose`): EC P-256/384/521, RSA **3072** bits (iya-sts's product floor for a peer RSA key), Ed25519; non-extractable, except with `WebStorageKeyStore`. **Held as bytes** in the page (`@noble/curves`, `@noble/post-quantum`): secp256k1, ML-DSA (32-octet seed), SLH-DSA (64-octet secret key), the composites (ML-DSA seed then the traditional key; ECDSA half DER-encoded, draft-ietf-jose-pq-composite-sigs-07). These are **always extractable** | `dpop: true` or `dpop: { keyStore, alg, key }`. `alg` (or a given `key`'s algorithm) must be in `DPOP_ALGS` and, when the provider publishes `dpop_signing_alg_values_supported`, in that list, or discovery fails with `dpop_not_supported`. Header `typ: dpop+jwt`, `alg`, the public `jwk` (an `AKP` key for ML-DSA, SLH-DSA and the composites); claims `htm`, `htu` (no query or fragment), `jti` (random UUID), `iat`, `nonce` when the server gave one, `ath` with an access token |

**Key extractability.** `DPoPKey.extractable` says whether script in the page can read the private key. A WebCrypto key in `IndexedDBKeyStore` or `MemoryKeyStore` is non-extractable: it can sign while the page is open but cannot be read out. A key in `WebStorageKeyStore` is extractable, because Web Storage holds strings: it is a private JWK (or, for the byte-held algorithms, the secret key) in `sessionStorage`. An `ES256K`, ML-DSA, SLH-DSA or composite key is always extractable, whatever the store, because WebCrypto has none of these algorithms and the key is held as bytes. Choose a WebCrypto algorithm when a non-extractable key matters more than a post-quantum one.

ML-DSA signing takes a few milliseconds; SLH-DSA signing takes hundreds of milliseconds to seconds per proof in a browser, so SLH-DSA suits a page that signs rarely.

## Encryption algorithms

The library decrypts; it encrypts nothing. `src/jwe.js` parses the header, refuses and chooses the key; then **jose** (`compactDecrypt`, WebCrypto) opens RSA-OAEP, RSA-OAEP-256 and ECDH-ES with a P-256, P-384 or P-521 key, and with an X25519 key where the browser offers WebCrypto X25519, content included, and **the library's own code** (`src/providers/iya/jwe.js`) opens ECDH-ES with an X448 key, and with an X25519 key where WebCrypto has no X25519, ML-KEM and HPKE: WebCrypto for AES (GCM, CBC with HMAC, key wrap), and `@noble/curves`, `@noble/hashes` and `@noble/post-quantum` (already dependencies, loaded only when a token needs them) for X25519 (in that case), X448 and the HPKE curves, KMAC256, SHAKE256 and ML-KEM. A page that only ever receives RSA-OAEP or P-256 ECDH-ES JWEs no longer loads any noble module for them. **X25519:** ECDH-ES with an X25519 key works in every browser. It uses jose where the browser offers WebCrypto X25519 (Chromium 133 or later, and the Firefox and Safari releases that have it) and the library's own code otherwise; Node.js 24.22.1, the `engines` floor, has WebCrypto X25519.

| What | Key management (`alg`) | Content encryption (`enc`) | Refused | Config |
|---|---|---|---|---|
| An encrypted (nested: signed, then encrypted) ID token, and a signed-then-encrypted UserInfo response (`application/jwt`) (`OIDCClient.validateIdToken` and `userinfo` in `src/oidc-client.js`, `decryptCompactJwe` in `src/jwe.js`; jose, or `src/providers/iya/jwe.js` for X448, X25519 without WebCrypto X25519, ML-KEM and HPKE) | `RSA-OAEP`, `RSA-OAEP-256` (RSA 2048 bits or more); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256, P-384, P-521, X25519, X448); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem: header `ek`, KMAC256 key derivation); HPKE Integrated and Key Encryption (draft-ietf-jose-hpke-encrypt): `HPKE-0`, `HPKE-1`, `HPKE-2`, `HPKE-3`, `HPKE-5`, `HPKE-7`, `HPKE-8` (MLKEM768-P256), `HPKE-10` (X-Wing), `HPKE-12` (MLKEM1024-P384), `HPKE-14`, `HPKE-15`, `HPKE-16` (ML-KEM), each also as `-KE` | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe: true` | `RSA1_5`, `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, `zip`, `crit`. **The HPKE suites whose AEAD is ChaCha20-Poly1305 are not supported**: `HPKE-4`, `HPKE-6`, `HPKE-9`, `HPKE-9-KE`, `HPKE-11`, `HPKE-11-KE`, `HPKE-13`, `HPKE-13-KE` (`UNSUPPORTED_HPKE_ALGS`; WebCrypto has no ChaCha20). An unsigned inner token (anything but a compact JWS, or `alg: none`) is refused | `decryptionKeys` (private JWKs), `jweAlgorithms` (default: all of `SUPPORTED_JWE_ALGS`), `allowCbcJwe` (default false). Without `decryptionKeys` an encrypted token is refused |

Every decryption failure after the header is read (wrong key, bad tag, malformed key or ciphertext) is one `ValidationError`, code `jwe_decryption_failed`, message `the JWE could not be decrypted`; an algorithm the library does not open is refused by name (code `jwe_not_supported`).

**Encryption keys.** `generateEncryptionKey(alg)` makes a key for one `alg` and returns `{ privateJwk, publicJwk }`: RSA-3072 for `RSA-OAEP*`, P-256 for `ECDH-ES*`, the suite's curve for `HPKE-0` to `HPKE-7`, and an `AKP` key bound to its `alg` for ML-KEM and `HPKE-8` to `HPKE-16`. Register `publicJwk` (`use: "enc"`, a `kid`) in the client's `jwks` with `id_token_encrypted_response_alg` / `userinfo_encrypted_response_alg`; pass `privateJwk` in `decryptionKeys`. `publicEncryptionJwk` strips a private JWK; `checkEncryptionKey` checks one (RSA under 2048 bits and a `pub` that does not match the private key are refused). These private JWKs are plain data, so they are **extractable**: keep them where the page keeps its secrets, or generate them per session and register them each time.

**iya-sts.** iya-sts encrypts to a client with the post-quantum algorithms (ML-KEM and HPKE-8 to HPKE-16) only when its `keys.offerKemEncryption` setting is on; otherwise it offers the classical ones. It sends CBC content encryption only with `crypto.allowCbcJwe` on.

Tokens, transactions and the DPoP key are kept unencrypted in the store the application picks (memory, `sessionStorage` or IndexedDB); a DPoP-bound token is useless without the key. TLS is the browser's (or Node.js's), not the library's.

**Other cryptography:** PKCE `S256` (RFC 7636, `src/pkce.js`); `state`, `nonce` and the code verifier, 32 random bytes each from `crypto.getRandomValues`; `state` and `nonce` compared in constant time (both SHA-256-hashed first, `timingSafeEqual` in `src/util.js`); DPoP `ath` (SHA-256) and `dpop_jkt` (the RFC 7638 SHA-256 JWK thumbprint, `alg kty pub` for an `AKP` key); `at_hash` per the table above (SHAKE256 from `@noble/hashes` for `ML-DSA-87-Ed448`); an account's id, SHA-256 of its issuer and subject.

**Interop.** `test/outbound.test.js` signs a DPoP proof in every algorithm of `DPOP_ALGS`, verifies it with the library's own verifier, and fails if `DPOP_ALGS` differs from what iya-sts accepts; with `OUTBOUND_ARTIFACTS_DIR` set it writes the proofs for iya-sts's verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accepted all 46 in development mode and all but `ES256K` (a development-only curve there) in product mode. `test/jwe.test.js` decrypts every JWE iya-sts's own encryptor made (`test/fixtures/outbound-jwe`), refuses each wrong-key one with the one uniform error, and fails if a supported `alg` has no decrypting vector.
