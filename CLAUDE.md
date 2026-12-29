# oidc-caep-client

A public OpenID Connect client for a browser application, and a CAEP receiver. Authorization Code with PKCE (S256), PAR when the provider offers it, and DPoP. Tokens stay in the page. The source is JavaScript with JSDoc. The runtime dependencies are `jose` and, for the JWS algorithms browsers' WebCrypto lacks, `@noble/post-quantum`, `@noble/curves` and `@noble/hashes` (MIT, audited), which `src/jws.js` imports lazily. It imports no Node.js built-in.

The server-side confidential client is [oidc-caep-risc-nodejs](https://github.com/rcbj/oidc-caep-risc-nodejs). The native macOS counterpart is [swift-oidc-caep-native-app](https://github.com/rcbj/swift-oidc-caep-native-app) (product `OIDCCAEPClient`).

Documentation: <https://rcbj.github.io/oidc-caep-client/>. The license is the MIT License in `LICENSE`. The Business Source License used by iya-sts does not apply here.

Node.js 24.22.1 or later. That is the engines field and `.nvmrc`. Continuous integration runs the suite with `docker build --target test` in the Node 26.13.1 image, and again in node:24.22.1-alpine (the `floor` job in `tests.yml`) so the engines floor stays proven. 24.22.1 is the release that fixes HTTP2Shell (CVE-2026-111497); Node.js 24.8 is the oldest whose `node:crypto` has every signature algorithm the library verifies. Do not lower the floor below either.

Signature algorithms: the "Signature algorithms" section of `docs/algorithms.md` (the docs site publishes it at /algorithms.html; the READMEs link to it) names every JWS algorithm the library verifies, in one table, with the runtime notes. Keep both in step with `ASYMMETRIC_JWS_ALGS` in `src/algs.js`. `packages/oidc-caep-client/test/signature-algorithms.test.js` holds them: it runs the iya-sts interop vectors in `test/fixtures/sig-interop` through the public verification paths and fails if an algorithm on the list has no passing vector. The same section's *Signed by the library* subsection (DPoP only: `DPOP_ALGS` and `DPoPKey` in `src/dpop.js`, the byte-held algorithms in `src/signer.js`, the choice and the `dpop.alg` check in `OIDCClient` discovery in `src/oidc-client.js`) and the *Encryption algorithms* section (JWE decryption of nested ID tokens and UserInfo in `src/jwe.js`: `SUPPORTED_JWE_ALGS`, `UNSUPPORTED_HPKE_ALGS`, `generateEncryptionKey`; plus the other cryptography) say what the library signs and decrypts; it encrypts nothing. Change them with that code. The READMEs and `docs/index.md` link to that page. `test/outbound.test.js` (the DPoP guard, and the iya-sts harness artifacts with `OUTBOUND_ARTIFACTS_DIR`) and `test/jwe.test.js` (every vector in `test/fixtures/outbound-jwe`) hold them.

## Layout

| Path | What it is |
|---|---|
| `packages/oidc-caep-client` | The library published to npm as `oidc-caep-client`, version line 0.3. Source is `src/*.js` (`oidc-client.js`, `jws.js`, `jwe.js`, `dpop.js`, `pkce.js`, `token-manager.js`, `accounts.js`, `stores.js`, `cache-crypto.js`, `caep/`). The JOSE cryptography is in three layers: `algorithm-table.js` is the one place a provider is chosen for each JWS and JWE algorithm; `jws.js`, `jwe.js` and `dpop.js` hold the policy and dispatch on the header's `alg` before calling a provider; `providers/standard.js` is jose, and `providers/iya/` is the library's own code for what jose lacks (post-quantum and hybrid, ES256K, Ed448, X448, ML-DSA, and X25519 ECDH-ES where WebCrypto has no X25519). A row moves to jose by changing it in the table and in the checklist in `test/algorithm-table.test.js`. `stores.js` and `cache-crypto.js` are the token cache: AES-256-GCM envelopes, hashed slot keys, versions for compare-and-set; `docs/token-cache.md` lists every option and default. Tests are `test/`. The package is published from the source. `npm run build:types` writes declarations under `types/`, which is not committed. |
| `demo` | The static demo. `demo/server.js` serves `demo/public/` (`app.js`, `oidc.json`). |
| `scripts` | `register-iya-sts-client.mjs` registers the public client on iya-sts; it verifies every call against `--ca` (the live driver passes the root it checked), or against the root taken on first use, and writes a generated test-user password to `demo/generated/<user>.password` (0600) rather than printing it. `version.mjs` stamps the published version. |
| `docs` | The GitHub Pages site. |
| `tools/apidocs` | TypeDoc and JSDoc. It is outside the npm workspace because TypeDoc runs on a different TypeScript than the declaration build. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose publishes `PORT` to the same host port. |

The root `package.json` is a private workspace named `oidc-caep-client-monorepo`. Committed manifests stay at `M.N.0` from the root `VERSION` file. The current line is 0.3, so the committed version is 0.3.0.

## Usage

```sh
npm install oidc-caep-client
```

```js
import { OIDCClient, TokenManager, IndexedDBKeyStore } from 'oidc-caep-client';

const client = await OIDCClient.discover({
  issuer: 'https://idp.example.com',
  clientId: 'my-spa',
  redirectUri: `${location.origin}/callback`,
  postLogoutRedirectUri: `${location.origin}/`,
  dpop: { keyStore: new IndexedDBKeyStore() },
});
const tokens = new TokenManager(client);
const { url } = await client.createAuthorizationRequest();
```

The redirect is `location.origin` plus `/callback`. The package README and the guide on the documentation site are the reference.

## Tests

```sh
docker build --target test .
```

The test stage runs `npm test`, `npm run test:types` and the manifest check. `npm test` runs `node:test` on `packages/oidc-caep-client/test/*.test.js` and `scripts/*.test.mjs`, against a strict in-memory provider and SSF transmitter injected through the library's `fetch` option. `test/signature-algorithms.test.js` runs the iya-sts interop vectors in `test/fixtures/sig-interop/` (data only; regenerate with `sig-interop-vectors/generate.mjs`) through `SSFReceiver.validateSet`, signs an ID token in every listed algorithm (`test/support/test-signers.js`), and fails if an algorithm in `ASYMMETRIC_JWS_ALGS` has no passing vector. `test:types` builds the declarations and type-checks a TypeScript consumer and a `// @ts-check` consumer, including the `ts` examples in the documentation. `version:check` fails unless every manifest is `M.N.0`. The stage installs `openssl` because the TLS suite mints certificates with it. It is not the default target, so `docker build .` still produces the demo. Do not run Node or npm on the host for the suite.

`.github/workflows/tests.yml` runs that build on every push and pull request, then builds the demo image and checks the page. The demo job publishes host port 3000. Do not run it while a demo is already bound there.

## Live test and the nightly suite

`scripts/live_iya_sts.py` is host Python, standard library only. It starts a fresh iya-sts (`IYA_STS_IMAGE`, or a clone of `main` built here, or a running one at `IYA_STS_URL` that it never stops) on `127.0.0.1:${LIVE_STS_PORT:-18504}` with `STS_PERSISTENCE_MODE=memory`, `STS_CLUSTER_MODE=off` and no workers. It runs `scripts/register-iya-sts-client.mjs` in `node:24.22.1-alpine` against an `oidc.json` pointing at that iya-sts, with `--public-url http://127.0.0.1:${LIVE_DEMO_PORT:-18604}` (the page's redirect is `location.origin`, so that origin is exactly what is registered) and the test user `caep-demo-user`. It serves the demo image with that `oidc.json` mounted over `demo/public/oidc.json`, on the host network.

`scripts/live_browser.py` runs only in `oidc-caep-client-live:browser`, built by `scripts/live-browser.Dockerfile` from `mcr.microsoft.com/playwright/python:v1.55.0-noble` (that image has the browsers but not the `playwright` package or `certutil`), and drives headless Chromium: Sign in on the page, then iya-sts's `/authn` screens (username and password, consent, an optional step's skip). It keeps the page open and answers `status` on stdin with the page's `#live-status` JSON. The host script emits `credential-change` and `session-revoked` through `POST /admin-api/caep/emit` and requires the first while `signedIn` is true and the second with `signedIn` false. The page receives both by polling its own SSF stream from the browser.

`#live-status` is a hidden element `app.js` redraws with every log render: `signedIn`, the active account's `subject`, the receiver state (`connected` while polling) and its last poll error, and each received event's `type` URI and `jti`. Never a token or a payload. It reports the last account the tab had active, because an ended account stops being active.

The demo's signal handlers await `accounts.end()`. Ending an account stops its stream from inside the handler; until #55 `SSFReceiver.stop()` waited for the poll in flight, which was the one running the handler, so the demo had to start the end on a timer. Now `stop()` called while a polled SET's handlers run returns at once and leaves the acknowledgements (and `deleteStream`) to the end of the poll.

TLS: the host script takes the one self-signed certificate from the chain `GET /tls/server-certificate` serves (`CN = sts Root CA`), verifies iya-sts against it, and mounts it into the browser container, which adds it to Chromium's NSS database (`certutil`, trust `C,,`). The browser is never told to ignore certificate errors. Container names: `iya-sts-live-oidc-caep-client`, `oidc-caep-client-live-demo`, `oidc-caep-client-live-browser`; images `oidc-caep-client-live:demo` and `oidc-caep-client-live:browser`. Never bind 3000, 8081 or 18481 to 18495.

`.github/workflows/nightly.yml` runs at 06:15 UTC (`15 6 * * *`) and on demand: `docker build --target test .`, then the live test. The test stage installs `openssl` because `scripts/register-iya-sts-client.test.mjs` mints the TLS suite's certificates with it (#74). `tests.yml` has no schedule.

## Demo

Compose maps `${PORT:-3000}:${PORT:-3000}`. The page's redirect is `location.origin`, so the client registered on iya-sts has to use that same origin. `scripts/register-iya-sts-client.mjs` follows `PORT` unless an explicit public URL is set.

```sh
npm install
ADMIN_API_CLIENT_SECRET=… npm run register-iya-sts
docker compose up --build
```

Open <http://localhost:3000>. The image health check requests `http://127.0.0.1:${PORT}/`.

An explicit `PUBLIC_URL` replaces the origin and keeps the path. The default `http://localhost:3000` is not explicit. `pollIntervalMs` is a millisecond pause, not a port.

## Releases

`main` publishes `M.N.P` as npm `latest`. `develop` publishes nothing, so every release tag is on `main`. `M.N.P-next.R` under `next` comes only from running the workflow by hand on `main`. The patch is chosen at publish time by `scripts/version.mjs` from the versions already on npm. After bumping `VERSION`, run `npm run version:sync`.

`.github/workflows/npm-publish.yml` runs only when the push changes the package directory (not its tests), `VERSION`, or `package-lock.json`. A change that is only this file, the demo, the docs, the tests, `scripts/version.mjs`, or that workflow does not publish. Every publish, `latest` and `next`, gets a tag and a GitHub Release; `next` is marked a pre-release. A pull request packs and publishes nothing.

## Changes

Branch from `develop`. Open a pull request into `develop` and merge it there. The default branch is `main`, so a closing keyword on that pull request does not close the issue. Close the issue in a comment that names the `develop` commit. Then merge `develop` into `main`, and fast-forward `develop` to that same commit so both branches name one hash.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
