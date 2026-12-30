import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { calculateJwkThumbprint, createLocalJWKSet, decodeProtectedHeader, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT } from 'jose';
import {
  AccountManager, CAEP, clearDiscoveryCache, DPoPKey, logEventReceived, needsInteraction, OAuthError, OIDCClient, registerClient, SETValidationError, SSF, SSFReceiver, Subject,
  DPOP_ALGS, generateEncryptionKey, JWE_DECRYPT_FAILED, MemoryKeyStore, MemoryTokenStore, subjectMatches, TokenManager, TransactionStore, WebStorageKeyStore,
  RandomCacheKeyProvider, RISC, SIGNAL_REVOCATIONS, StaticCacheKeyProvider, TokenSet,
} from '../src/index.js';
import { inspect } from 'node:util';
import { onceEvent } from '../src/util.js';
import { verifyJwt } from '../src/jws.js';
import { encryptJwe } from './support/jwe-encrypt.js';
import { jwkThumbprint } from '../src/providers/iya/signer.js';

/**
 * In-memory test double for an OpenID Provider + SSF transmitter that ENFORCES what a strict OP would:
 * public clients only, PKCE S256, PAR, DPoP (proof signature, htm/htu/ath, jkt binding, nonces).
 * Injected through the library's `fetch` option — no network.
 */
async function createStubProvider(opts = {}) {
  const { issuer = 'https://op.test', accessTokenTtl = 3600, registrationOverride = {}, metadataOverride = {}, encryptTo } = opts;
  // encryptTo { jwk, alg, enc, inner? }: ID tokens and a signed UserInfo response are signed, then encrypted.
  const seal = async (jws) => (encryptTo ? encryptJwe(encryptTo.inner ?? jws, encryptTo.jwk, encryptTo.alg, encryptTo.enc, { cty: 'JWT' }) : jws);
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const kid = 'k1';
  const jwks = { keys: [{ ...(await exportJWK(publicKey)), kid, alg: 'RS256', use: 'sig' }] };
  const clientId = 'spa';
  const state = {
    registrations: [], codes: new Map(), par: new Map(), accessTokens: new Map(), refreshTokens: new Map(),
    tokenCalls: 0, parCalls: 0, streams: new Map(), lastAuthorize: null, lastToken: null,
    requireNonce: { token: false, resource: false }, nonce: 'n-' + randomUUID(), acr: 'urn:acr:pwd',
  };
  const now = () => Math.floor(Date.now() / 1000);
  const rnd = () => randomUUID().replaceAll('-', '');

  const metadata = {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/jwks`,
    end_session_endpoint: `${issuer}/logout`,
    revocation_endpoint: `${issuer}/revoke`,
    registration_endpoint: `${issuer}/register`,
    pushed_authorization_request_endpoint: `${issuer}/par`,
    grant_types_supported: ['authorization_code', 'refresh_token'],
    scopes_supported: ['openid', 'profile', 'email', 'offline_access', 'ssf:read', 'ssf:write'],
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256', 'ES256'],
    token_endpoint_auth_methods_supported: ['none'],
    code_challenge_methods_supported: ['S256'],
    dpop_signing_alg_values_supported: ['ES256'],
    authorization_response_iss_parameter_supported: true,
    ...metadataOverride,
  };
  const ssfMetadata = {
    spec_version: '1_0',
    issuer,
    jwks_uri: `${issuer}/jwks`,
    delivery_methods_supported: ['urn:ietf:rfc:8936'],
    configuration_endpoint: `${issuer}/ssf/stream`,
    status_endpoint: `${issuer}/ssf/status`,
    add_subject_endpoint: `${issuer}/ssf/subjects/add`,
    verification_endpoint: `${issuer}/ssf/verify`,
  };

  const json = (body, status = 200, headers = {}) => new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
  const sign = (claims, typ, sub) => {
    const jwt = new SignJWT(claims).setProtectedHeader({ alg: 'RS256', kid, ...(typ ? { typ } : {}) }).setIssuer(issuer).setIssuedAt();
    if (sub) jwt.setSubject(sub);
    return jwt;
  };
  const b64sha = (v) => createHash('sha256').update(v).digest('base64url');

  async function idToken(sub, { nonce, accessToken, authTime, typ, iat, sid }) {
    return new SignJWT({ nonce, at_hash: createHash('sha256').update(accessToken).digest().subarray(0, 16).toString('base64url'), auth_time: authTime, acr: state.acr, email: `${sub}@example.com`, email_verified: true, preferred_username: sub, sid })
      .setProtectedHeader({ alg: 'RS256', kid, ...(typ ? { typ } : {}) }).setIssuer(issuer).setSubject(sub)
      .setAudience(clientId).setIssuedAt(iat ?? now()).setExpirationTime('5m').sign(privateKey).then(seal);
  }

  /** Verifies a DPoP proof; answers { jkt } or { error }. */
  async function checkProof(proof, method, url, accessToken, where) {
    if (!proof) return {};
    try {
      const header = decodeProtectedHeader(proof);
      // The library's own verifier: every DPoP algorithm, post-quantum and composite included.
      if (!(metadata.dpop_signing_alg_values_supported ?? []).includes(header.alg)) return { error: 'invalid_dpop_proof' };
      const { payload } = await verifyJwt(proof, createLocalJWKSet({ keys: [{ ...header.jwk, alg: header.alg }] }), { typ: 'dpop+jwt', maxTokenAge: 60 });
      state.dpopAlgs = [...(state.dpopAlgs ?? []), header.alg];
      const u = new URL(url);
      if (payload.htm !== method || payload.htu !== `${u.origin}${u.pathname}`) return { error: 'invalid_dpop_proof' };
      if (accessToken && payload.ath !== b64sha(accessToken)) return { error: 'invalid_dpop_proof' };
      if (state.requireNonce[where] && payload.nonce !== nonceFor(where)) return { error: 'use_dpop_nonce' };
      return { jkt: await jwkThumbprint(header.jwk) };
    } catch {
      return { error: 'invalid_dpop_proof' };
    }
  }

  async function makeSet(stream, eventType, payload, subId) {
    return sign({ jti: rnd(), sub_id: subId, events: { [eventType]: payload } }, 'secevent+jwt').setAudience(stream.aud).sign(privateKey);
  }

  /** Checks an Authorization header against issued tokens (Bearer or DPoP-bound). */
  async function resourceAuth(headers, method, url) {
    const [scheme, token] = (headers.get('authorization') ?? '').split(' ');
    const at = state.accessTokens.get(token);
    if (!at) return { error: 'invalid_token' };
    if (at.jkt) {
      if (!/^dpop$/i.test(scheme)) return { error: 'invalid_token' };
      const proof = await checkProof(headers.get('dpop'), method, url, token, 'resource');
      if (proof.error) return proof;
      if (proof.jkt !== at.jkt) return { error: 'invalid_dpop_proof' };
    } else if (!/^bearer$/i.test(scheme)) {
      return { error: 'invalid_token' };
    }
    return { at };
  }

  // One nonce for every server, or one each (state.nonces.token / .resource), as RFC 9449 §8 and §9 allow.
  const nonceFor = (where) => state.nonces?.[where] ?? state.nonce;
  const nonceChallenge = () => new Response(null, { status: 401, headers: { 'www-authenticate': 'DPoP error="use_dpop_nonce"', 'dpop-nonce': nonceFor('resource') } });

  async function handle(url, init) {
    const u = new URL(url);
    const method = init?.method ?? 'GET';
    const headers = new Headers(init?.headers);
    const body = init?.body;
    const form = body instanceof URLSearchParams ? body : new URLSearchParams(typeof body === 'string' && !body.startsWith('{') ? body : '');
    const data = typeof body === 'string' && body.startsWith('{') ? JSON.parse(body) : {};
    const p = u.pathname;

    if (p === '/.well-known/openid-configuration') return json(metadata);
    if (p === '/.well-known/ssf-configuration') return json(ssfMetadata);
    if (p === '/jwks') return json(jwks);

    if (p === '/par') {
      state.parCalls++;
      if (form.get('client_id') !== clientId || headers.get('authorization')) return json({ error: 'invalid_client' }, 401);
      const requestUri = `urn:ietf:params:oauth:request_uri:${rnd()}`;
      state.par.set(requestUri, new URLSearchParams(form));
      return json({ request_uri: requestUri, expires_in: 60 }, 201);
    }

    if (p === '/token') {
      state.tokenCalls++;
      if (form.get('client_id') !== clientId || headers.get('authorization') || form.get('client_secret')) return json({ error: 'invalid_client' }, 401);
      const proof = await checkProof(headers.get('dpop'), 'POST', url, undefined, 'token');
      if (proof.error === 'use_dpop_nonce') return json({ error: 'use_dpop_nonce' }, 400, { 'dpop-nonce': nonceFor('token') });
      if (proof.error) return json({ error: proof.error }, 400);
      state.lastToken = new URLSearchParams(form);
      const issue = (sub, scope) => {
        const at = `at-${rnd()}`;
        state.accessTokens.set(at, { sub, scope, jkt: proof.jkt });
        return at;
      };
      const tokenType = proof.jkt ? 'DPoP' : 'Bearer';
      if (form.get('grant_type') === 'authorization_code') {
        const code = state.codes.get(form.get('code'));
        state.codes.delete(form.get('code'));
        if (!code || code.redirectUri !== form.get('redirect_uri')) return json({ error: 'invalid_grant' }, 400);
        if (b64sha(form.get('code_verifier') ?? '') !== code.challenge) return json({ error: 'invalid_grant', error_description: 'PKCE' }, 400);
        if (code.dpopJkt && code.dpopJkt !== proof.jkt) return json({ error: 'invalid_grant', error_description: 'dpop_jkt' }, 400);
        const at = issue(code.sub, code.scope);
        const rt = `rt-${rnd()}`;
        state.refreshTokens.set(rt, { sub: code.sub, authTime: code.authTime, jkt: proof.jkt, scope: code.scope, sid: code.sid });
        return json({ access_token: at, token_type: tokenType, expires_in: accessTokenTtl, refresh_token: rt, scope: code.scope,
          id_token: await idToken(code.sub, { nonce: code.nonce, accessToken: at, authTime: code.authTime, sid: code.sid }) });
      }
      if (form.get('grant_type') === 'refresh_token') {
        const rt = state.refreshTokens.get(form.get('refresh_token'));
        if (!rt || rt.jkt !== proof.jkt) return json({ error: 'invalid_grant' }, 400);
        state.refreshTokens.delete(form.get('refresh_token'));
        const at = issue(rt.sub, rt.scope);
        const next = `rt-${rnd()}`;
        state.refreshTokens.set(next, rt);
        return json({ access_token: at, token_type: tokenType, expires_in: accessTokenTtl, refresh_token: next,
          id_token: await idToken(rt.sub, { accessToken: at, authTime: rt.authTime, sid: rt.sid }) });
      }
      return json({ error: 'unauthorized_client' }, 400);
    }

    if (p === '/userinfo') {
      const auth = await resourceAuth(headers, method, url);
      if (auth.error === 'use_dpop_nonce') return nonceChallenge();
      if (auth.error) return new Response(null, { status: 401, headers: { 'www-authenticate': `Bearer error="${auth.error}"` } });
      if (encryptTo) {
        const signed = await new SignJWT({ email: `${auth.at.sub}@example.com` }).setProtectedHeader({ alg: 'RS256', kid })
          .setIssuer(issuer).setSubject(auth.at.sub).setAudience(clientId).setIssuedAt().sign(privateKey);
        return new Response(await seal(signed), { status: 200, headers: { 'content-type': 'application/jwt' } });
      }
      return json({ sub: auth.at.sub, email: `${auth.at.sub}@example.com` });
    }
    if (p === '/revoke') {
      if (form.get('client_id') !== clientId) return json({ error: 'invalid_client' }, 401);
      state.refreshTokens.delete(form.get('token'));
      state.accessTokens.delete(form.get('token'));
      return new Response(null, { status: 200 });
    }
    if (p === '/register' && method === 'POST') {
      state.registrations.push({ body: data, authorization: headers.get('authorization') });
      return json({ ...data, client_id: clientId, registration_access_token: 'rat', ...registrationOverride }, 201);
    }

    if (p.startsWith('/ssf/')) {
      const auth = await resourceAuth(headers, method, url);
      if (auth.error === 'use_dpop_nonce') return nonceChallenge();
      if (auth.error) return json({ error: 'invalid_token' }, 401);
      if (p === '/ssf/stream' && method === 'POST') {
        // iya-sts past ssf.maxStreams: 403, never 409.
        if (state.streamLimit != null && state.streams.size >= state.streamLimit) {
          return json({ err: 'access_denied', description: 'at the stream limit' }, 403);
        }
        const id = rnd();
        const stream = { stream_id: id, iss: issuer, aud: clientId, delivery: { method: data.delivery.method, endpoint_url: `${issuer}/ssf/poll/${id}` },
          events_requested: data.events_requested, events_delivered: data.events_requested, description: data.description,
          status: 'enabled', subjects: [], queue: new Map() };
        state.streams.set(id, stream);
        const { subjects, queue, ...pub } = stream;
        return json(pub, 201);
      }
      if (p === '/ssf/stream' && method === 'GET' && !u.searchParams.get('stream_id')) {
        return json([...state.streams.values()].map(({ subjects, queue, ...pub }) => pub));
      }
      const stream = state.streams.get(u.searchParams.get('stream_id') ?? data.stream_id ?? p.split('/').pop());
      if (!stream) return json({ error: 'not_found' }, 404);
      if (p === '/ssf/stream' && method === 'PATCH') {
        for (const [k, v] of Object.entries(data)) if (k !== 'stream_id') stream[k] = v;
        const { subjects, queue, ...pub } = stream;
        return json(pub);
      }
      if (p === '/ssf/stream' && method === 'GET') {
        const { subjects, queue, ...pub } = stream;
        return json(pub);
      }
      if (p === '/ssf/stream' && method === 'DELETE') {
        state.streams.delete(stream.stream_id);
        return new Response(null, { status: 204 });
      }
      if (p === '/ssf/status') {
        if (method === 'POST') stream.status = data.status;
        return json({ stream_id: stream.stream_id, status: stream.status });
      }
      if (p === '/ssf/subjects/add') {
        stream.subjects.push(data.subject);
        return new Response(null, { status: 200 });
      }
      if (p === '/ssf/verify') {
        stream.queue.set(rnd(), await makeSet(stream, SSF.VERIFICATION, { state: data.state }, { format: 'opaque', id: stream.stream_id }));
        return new Response(null, { status: 204 });
      }
      if (p.startsWith('/ssf/poll/')) {
        for (const jti of data.ack ?? []) stream.queue.delete(jti);
        for (const [jti, err] of Object.entries(data.setErrs ?? {})) {
          (stream.errs ??= {})[jti] = err;
          stream.queue.delete(jti);
        }
        state.lastPoll = data;
        return json({ sets: Object.fromEntries(stream.queue), moreAvailable: false });
      }
    }
    return json({ error: 'not_found' }, 404);
  }

  return {
    issuer, clientId, metadata, state, privateKey, makeSet, idToken,
    fetch: (input, init) => handle(String(input instanceof Request ? input.url : input), init),
    /** Simulates the user signing in at the authorization endpoint; returns the redirect back to the RP. */
    authorize(authorizationUrl, sub = 'alice') {
      let q = new URL(authorizationUrl).searchParams;
      if (q.get('request_uri')) {
        const pushed = state.par.get(q.get('request_uri'));
        state.par.delete(q.get('request_uri'));
        if (!pushed || q.get('client_id') !== clientId) throw new Error('unknown request_uri');
        q = pushed;
      }
      state.lastAuthorize = new URLSearchParams(q);
      const code = rnd();
      state.codes.set(code, { sub, nonce: q.get('nonce'), challenge: q.get('code_challenge'), redirectUri: q.get('redirect_uri'),
        authTime: now(), dpopJkt: q.get('dpop_jkt'), scope: q.get('scope'), sid: `sid-${sub}-${rnd().slice(0, 8)}` });
      return `${q.get('redirect_uri')}?${new URLSearchParams({ code, state: q.get('state'), iss: issuer })}`;
    },
    /** The OP answering an authorization request with an error (e.g. login_required to prompt=none). */
    deny(authorizationUrl, error) {
      let q = new URL(authorizationUrl).searchParams;
      if (q.get('request_uri')) q = state.par.get(q.get('request_uri'));
      state.lastAuthorize = new URLSearchParams(q);
      return `${q.get('redirect_uri')}?${new URLSearchParams({ error, state: q.get('state'), iss: issuer })}`;
    },
  };
}

let op;
beforeEach(async () => {
  clearDiscoveryCache();
  op = await createStubProvider();
});

const REDIRECT = 'https://app.test/callback';
const memoryStore = () => new TransactionStore({ storage: null });
const newClient = (extra = {}) => OIDCClient.discover({ issuer: op.issuer, clientId: op.clientId, redirectUri: REDIRECT, fetch: op.fetch, transactionStore: memoryStore(), ...extra });

async function signIn(client, sub, authOpts) {
  const { url } = await client.createAuthorizationRequest(authOpts);
  return client.callback(op.authorize(url, sub));
}

describe('configuration', () => {
  it('discovers OP metadata and uses PAR when it is advertised', async () => {
    const client = await newClient();
    assert.equal(client.metadata.issuer, op.issuer);
    assert.equal(client.config.tokenEndpointAuthMethod, 'none');
    assert.equal(client.config.par, true);
    assert.match(client.config.scope, /offline_access/);
  });

  it('is a public client only: secrets and confidential auth are refused', () => {
    assert.throws(() => new OIDCClient({ issuer: op.issuer, clientId: 'x', clientSecret: 's' }), /public client/);
    assert.throws(() => new OIDCClient({ issuer: op.issuer, clientId: 'x', tokenEndpointAuthMethod: 'client_secret_basic' }), /public client/);
    assert.throws(() => new OIDCClient({ issuer: op.issuer, clientId: 'x', privateJwk: {} }), /public client/);
  });

  it('refuses an OP that does not accept public clients or does not offer PKCE S256', async () => {
    await assert.rejects(OIDCClient.fromMetadata({ ...op.metadata, token_endpoint_auth_methods_supported: ['client_secret_basic'] }, { clientId: 'x' }),
      (e) => e.code === 'public_client_not_supported');
    await assert.rejects(OIDCClient.fromMetadata({ ...op.metadata, code_challenge_methods_supported: ['plain'] }, { clientId: 'x' }),
      (e) => e.code === 'pkce_not_supported');
  });

  it('requires TLS for OP endpoints and redirect URIs, except loopback', async () => {
    await assert.rejects(OIDCClient.fromMetadata({ ...op.metadata, token_endpoint: 'http://op.test/token' }, { clientId: 'x' }), (e) => e.code === 'insecure_endpoint');
    await assert.rejects(OIDCClient.fromMetadata(op.metadata, { clientId: 'x', redirectUri: 'http://app.test/cb' }), (e) => e.code === 'insecure_redirect_uri');
    await OIDCClient.fromMetadata(op.metadata, { clientId: 'x', redirectUri: 'http://localhost:3000/callback' });
    await OIDCClient.fromMetadata(op.metadata, { clientId: 'x', redirectUri: 'http://127.0.0.1:3000/callback' });
    await OIDCClient.fromMetadata({ ...op.metadata, token_endpoint: 'http://op.test/token' }, { clientId: 'x', allowInsecureRequests: true });
  });

  it('configures from a supplied metadata document, and rejects incomplete ones', async () => {
    const client = await OIDCClient.fromMetadata(op.metadata, { clientId: op.clientId, redirectUri: REDIRECT, fetch: op.fetch, transactionStore: memoryStore() });
    assert.equal((await signIn(client)).claims.sub, 'alice');
    const { jwks_uri: _, ...incomplete } = op.metadata;
    await assert.rejects(OIDCClient.fromMetadata(incomplete, { clientId: 'x' }), /jwks_uri/);
  });

  it('honours require_pushed_authorization_requests and par settings', async () => {
    await assert.rejects(OIDCClient.fromMetadata({ ...op.metadata, require_pushed_authorization_requests: true }, { clientId: 'x', par: 'never' }), /requires PAR/);
    const noPar = { ...op.metadata };
    delete noPar.pushed_authorization_request_endpoint;
    const client = await OIDCClient.fromMetadata(noPar, { clientId: op.clientId, redirectUri: REDIRECT, fetch: op.fetch, transactionStore: memoryStore() });
    const { url } = await client.createAuthorizationRequest();
    assert.ok(new URL(url).searchParams.get('code_challenge'), 'without PAR the parameters are in the URL');
    await assert.rejects(OIDCClient.fromMetadata(noPar, { clientId: 'x', par: 'always' }), /no pushed_authorization_request_endpoint/);
  });
});

describe('signals', () => {
  const scope = 'openid profile email ssf.read ssf.manage';
  const withoutPar = () => {
    const metadata = { ...op.metadata };
    delete metadata.pushed_authorization_request_endpoint;
    return metadata;
  };
  const scopeOf = (url) => new URL(url).searchParams.get('scope').split(' ');
  const clientWith = (extra) => OIDCClient.fromMetadata(withoutPar(), {
    clientId: op.clientId, redirectUri: REDIRECT, fetch: op.fetch, transactionStore: memoryStore(), ...extra,
  });

  it('drops ssf.read and ssf.manage from authorization and refresh requests when signals is false', async () => {
    const client = await clientWith({ signals: false, scope });
    assert.equal(client.config.signals, false);
    const sent = scopeOf((await client.createAuthorizationRequest()).url);
    assert.deepEqual(sent, ['openid', 'profile', 'email']);
    const overridden = scopeOf((await client.createAuthorizationRequest({ scope: 'openid ssf.read ssf.manage address' })).url);
    assert.ok(overridden.includes('openid'));
    assert.ok(overridden.includes('address'));
    assert.equal(overridden.includes('ssf.read'), false);
    assert.equal(overridden.includes('ssf.manage'), false);

    const tokens = await signIn(client);
    await client.refresh(tokens, { scope: 'openid ssf.read ssf.manage profile' });
    const refreshed = op.state.lastToken.get('scope').split(' ');
    assert.ok(refreshed.includes('openid'));
    assert.ok(refreshed.includes('profile'));
    assert.equal(refreshed.includes('ssf.read'), false);
    assert.equal(refreshed.includes('ssf.manage'), false);

    const defaults = await clientWith({ signals: false });
    assert.equal(defaults.config.scope, 'openid profile email offline_access');
  });

  it('keeps caller ssf scopes when signals is omitted or true', async () => {
    const omitted = await clientWith({ scope });
    assert.equal(omitted.config.signals, true);
    const sent = scopeOf((await omitted.createAuthorizationRequest()).url);
    assert.ok(sent.includes('openid'));
    assert.ok(sent.includes('ssf.read'));
    assert.ok(sent.includes('ssf.manage'));
    assert.deepEqual(scopeOf((await omitted.createAuthorizationRequest({ scope: 'openid ssf.read' })).url), ['openid', 'ssf.read']);

    const on = await clientWith({ signals: true, scope });
    assert.equal(scopeOf((await on.createAuthorizationRequest()).url).join(' '), scope);
  });

  it('rejects a non-boolean signals', () => {
    assert.throws(
      () => new OIDCClient({ issuer: op.issuer, clientId: 'x', signals: 'no' }),
      (e) => e instanceof TypeError && e.message === 'signals must be true or false',
    );
  });
});

describe('authorization request', () => {
  it('pushes the request (PAR) and sends only client_id + request_uri through the browser', async () => {
    const client = await newClient();
    const { url } = await client.createAuthorizationRequest();
    assert.deepEqual([...new URL(url).searchParams.keys()].sort(), ['client_id', 'request_uri']);
    assert.equal(op.state.parCalls, 1);
  });

  it('carries state, nonce, PKCE S256 and resource indicators', async () => {
    const client = await newClient({ resource: ['https://api.test/', 'https://ssf.test/'] });
    const tokens = await signIn(client);
    const a = op.state.lastAuthorize;
    assert.equal(a.get('code_challenge_method'), 'S256');
    assert.equal(a.get('state').length, 43);
    assert.equal(a.get('nonce').length, 43);
    assert.deepEqual(a.getAll('resource'), ['https://api.test/', 'https://ssf.test/']);
    assert.deepEqual(op.state.lastToken.getAll('resource'), ['https://api.test/', 'https://ssf.test/']);
    assert.equal(tokens.claims.sub, 'alice');
  });
});

describe('state and the authorization response', () => {
  it('signs in and validates the ID token', async () => {
    const client = await newClient();
    const tokens = await signIn(client);
    assert.equal(tokens.claims.sub, 'alice');
    assert.equal(tokens.token_type, 'Bearer');
    assert.ok(tokens.refresh_token);
    assert.equal((await client.userinfo(tokens, { expectedSub: 'alice' })).email, 'alice@example.com');
  });

  it('accepts each authorization response once (state is single use)', async () => {
    const client = await newClient();
    const { url } = await client.createAuthorizationRequest();
    const redirect = op.authorize(url);
    await client.callback(redirect);
    await assert.rejects(client.callback(redirect), (e) => e.code === 'state_reused');
  });

  it('rejects an unknown, missing or tampered state', async () => {
    const client = await newClient();
    const { url } = await client.createAuthorizationRequest();
    const redirect = new URL(op.authorize(url));
    const tampered = new URL(redirect);
    tampered.searchParams.set('state', redirect.searchParams.get('state').replace(/.$/, (c) => (c === 'A' ? 'B' : 'A')));
    await assert.rejects(client.callback(tampered.href), (e) => e.code === 'state_mismatch');
    const missing = new URL(redirect);
    missing.searchParams.delete('state');
    await assert.rejects(client.callback(missing.href), (e) => e.code === 'state_missing');
    assert.equal((await client.callback(redirect.href)).claims.sub, 'alice', 'the genuine response still works');
  });

  it('expires an authorization request after transactionTtlSec', async () => {
    const store = memoryStore();
    const client = await newClient({ transactionStore: store, transactionTtlSec: 60 });
    const { url, state } = await client.createAuthorizationRequest();
    const txn = await store.takeAsync(state);
    await store.setAsync(state, { ...txn, createdAt: Date.now() - 61_000 });
    await assert.rejects(client.callback(op.authorize(url)), (e) => e.code === 'transaction_expired');
  });

  it('binds a transaction to the OP and client that started it', async () => {
    const store = memoryStore();
    const client = await newClient({ transactionStore: store });
    const { url, state } = await client.createAuthorizationRequest();
    const txn = await store.takeAsync(state);
    await store.setAsync(state, { ...txn, issuer: 'https://other-op.test' });
    await assert.rejects(client.callback(op.authorize(url)), (e) => e.code === 'issuer_mismatch');
  });

  it('rejects tokens in the front channel and repeated parameters', async () => {
    const client = await newClient();
    const { url } = await client.createAuthorizationRequest();
    const redirect = op.authorize(url);
    await assert.rejects(client.callback(`${redirect}&access_token=stolen`), (e) => e.code === 'front_channel_token');
    await assert.rejects(client.callback(`${redirect}#id_token=x`), (e) => e.code === 'front_channel_token');
    await assert.rejects(client.callback(`${redirect}&code=other`), (e) => e.code === 'duplicate_parameter');
  });

  it('enforces RFC 9207 iss when the OP advertises it', async () => {
    const client = await newClient();
    let { url } = await client.createAuthorizationRequest();
    const wrong = new URL(op.authorize(url));
    wrong.searchParams.set('iss', 'https://evil.test');
    await assert.rejects(client.callback(wrong.href), (e) => e.code === 'issuer_mismatch');
    ({ url } = await client.createAuthorizationRequest());
    const none = new URL(op.authorize(url));
    none.searchParams.delete('iss');
    await assert.rejects(client.callback(none.href), (e) => e.code === 'issuer_missing');
  });

  it('checks state before reporting an authorization error', async () => {
    const client = await newClient();
    const { state } = await client.createAuthorizationRequest();
    const iss = encodeURIComponent(op.issuer);
    await assert.rejects(client.callback(`${REDIRECT}?error=access_denied&state=${state}&iss=${iss}`), (e) => e instanceof OAuthError && e.error === 'access_denied');
    await assert.rejects(client.callback(`${REDIRECT}?error=access_denied&state=forged&iss=${iss}`), (e) => e.code === 'state_mismatch');
  });

  it('rejects a wrong PKCE verifier or nonce', async () => {
    const store = memoryStore();
    const client = await newClient({ transactionStore: store });
    let { url, state } = await client.createAuthorizationRequest();
    let txn = await store.takeAsync(state);
    await store.setAsync(state, { ...txn, codeVerifier: 'x'.repeat(43) });
    await assert.rejects(client.callback(op.authorize(url)), (e) => e instanceof OAuthError && e.error === 'invalid_grant');
    ({ url, state } = await client.createAuthorizationRequest());
    txn = await store.takeAsync(state);
    await store.setAsync(state, { ...txn, nonce: 'other' });
    await assert.rejects(client.callback(op.authorize(url)), (e) => e.code === 'nonce_mismatch');
  });
});

describe('ID token', () => {
  it('rejects a token of another type presented as an ID token (token confusion)', async () => {
    const client = await newClient();
    const at = await op.idToken('alice', { accessToken: 'a', authTime: 1, typ: 'at+jwt' });
    await assert.rejects(client.validateIdToken(at), /not an ID token/);
  });

  it('rejects a stale iat and a forged signature', async () => {
    const client = await newClient({ maxIdTokenAgeSec: 300 });
    const old = await op.idToken('alice', { accessToken: 'a', authTime: 1, iat: Math.floor(Date.now() / 1000) - 3600 });
    await assert.rejects(client.validateIdToken(old), (e) => e.code === 'invalid_id_token');
    const { privateKey } = await generateKeyPair('RS256');
    const forged = await new SignJWT({}).setProtectedHeader({ alg: 'RS256', kid: 'k1' }).setIssuer(op.issuer).setSubject('alice')
      .setAudience(op.clientId).setIssuedAt().setExpirationTime('5m').sign(privateKey);
    await assert.rejects(client.validateIdToken(forged), (e) => e.code === 'invalid_id_token');
  });

  it('enforces requested acr_values', async () => {
    const client = await newClient();
    await assert.rejects(signIn(client, 'alice', { acrValues: 'urn:acr:mfa' }), (e) => e.code === 'acr_mismatch');
    const ok = await signIn(client, 'alice', { acrValues: 'urn:acr:mfa urn:acr:pwd' });
    assert.equal(ok.claims.acr, 'urn:acr:pwd');
    const lax = await newClient({ enforceAcr: false });
    await signIn(lax, 'alice', { acrValues: 'urn:acr:mfa' });
  });
});

describe('DPoP (RFC 9449)', () => {
  it('keeps an extractable DPoP key in session storage and reloads the same thumbprint', async () => {
    const map = new Map();
    const storage = {
      getItem: (k) => (map.has(k) ? map.get(k) : null),
      setItem: (k, v) => map.set(k, String(v)),
      removeItem: (k) => map.delete(k),
    };
    const store = new WebStorageKeyStore({ storage, key: 'dpop' });
    const key = await DPoPKey.loadOrCreate(store);
    assert.equal(key.keyPair.privateKey.extractable, true);
    const saved = JSON.parse(storage.getItem('dpop'));
    assert.equal(saved.alg, 'ES256');
    assert.equal(typeof saved.privateJwk.d, 'string');
    const again = await DPoPKey.loadOrCreate(new WebStorageKeyStore({ storage, key: 'dpop' }));
    assert.equal(again.thumbprint, key.thumbprint);
    const proof = await again.proof({ method: 'POST', url: 'https://op.test/token' });
    const { payload, protectedHeader } = await jwtVerify(proof, await importJWK(saved.publicJwk, 'ES256'), { typ: 'dpop+jwt' });
    assert.equal(payload.htm, 'POST');
    assert.equal(protectedHeader.jwk.x, saved.publicJwk.x);
  });

  it('binds the code and tokens to a non-extractable key and uses it for resources and refresh', async () => {
    const client = await newClient({ dpop: true });
    assert.equal(client.dpopKey.alg, 'ES256');
    assert.equal(client.dpopKey.keyPair.privateKey.extractable, false);
    const tokens = await signIn(client);
    assert.equal(tokens.token_type, 'DPoP');
    assert.equal(op.state.lastAuthorize.get('dpop_jkt'), client.dpopKey.thumbprint);
    assert.equal((await client.userinfo(tokens, { expectedSub: 'alice' })).sub, 'alice');
    assert.equal((await client.refresh(tokens)).token_type, 'DPoP');
    // The same token presented as a plain bearer token is refused by the resource server.
    await assert.rejects(client.userinfo(tokens.access_token, { expectedSub: 'alice' }), (e) => e.status === 401);
  });

  it('retries with the server nonce at the token endpoint and at a resource server', async () => {
    const client = await newClient({ dpop: true });
    op.state.requireNonce = { token: true, resource: true };
    const tokens = await signIn(client);
    assert.equal(tokens.token_type, 'DPoP');
    assert.equal((await client.userinfo(tokens)).sub, 'alice');
  });

  it('refuses to use a DPoP-bound token without the DPoP key', async () => {
    const tokens = await signIn(await newClient({ dpop: true }));
    const plain = await newClient();
    await assert.rejects(plain.resourceHeaders(tokens, { url: 'https://api.test/' }), (e) => e.code === 'dpop_key_missing');
  });
});

describe('logout', () => {
  it('sends and validates a single-use state on RP-initiated logout', async () => {
    const client = await newClient({ postLogoutRedirectUri: 'https://app.test/' });
    const { url, state } = await client.createEndSessionRequest({ idTokenHint: 'hint' });
    const q = new URL(url).searchParams;
    assert.equal(q.get('state'), state);
    assert.equal(q.get('client_id'), op.clientId);
    assert.equal(q.get('id_token_hint'), 'hint');
    assert.equal(await client.validateEndSessionCallback(`https://app.test/?state=${state}`), true);
    await assert.rejects(client.validateEndSessionCallback(`https://app.test/?state=${state}`), (e) => e.code === 'state_mismatch');
  });
});

describe('AccountManager (one token cache for the browser, one active account per tab)', () => {
  const managers = [];
  afterEach(() => { for (const m of managers.splice(0)) m.close(); });
  /** A "tab": its own tab store, sharing the browser-wide cache `shared`. */
  const tab = async (client, shared, opts = {}) => {
    const m = new AccountManager(client, { store: shared, tabStore: new MemoryTokenStore(), broadcast: false, ...opts });
    managers.push(m);
    return m.init();
  };
  const add = async (accounts, sub, request = (a) => a.addAccount()) => {
    const { url } = await request(accounts);
    return accounts.handleCallback(op.authorize(url, sub));
  };

  it('caches every account, but only the active account\'s tokens are reachable', async () => {
    const client = await newClient();
    const accounts = await tab(client, new MemoryTokenStore());
    const activated = [];
    accounts.on('activated', (a, prev) => activated.push([a?.sub, prev?.sub]));
    const a = await add(accounts, 'alice');
    assert.equal(a.added, true);
    assert.equal(a.intent, 'add');
    assert.equal(op.state.lastAuthorize.get('prompt'), 'login');
    const b = await add(accounts, 'bob');
    assert.equal(accounts.active.sub, 'bob');
    assert.deepEqual(accounts.list().map((x) => [x.sub, x.status]), [['alice', 'signed-in'], ['bob', 'signed-in']]);
    assert.equal((await accounts.getTokenSet()).claims.sub, 'bob');
    assert.equal(accounts.getTokenSet.length, 1, 'getTokenSet takes no account key');
    const calls = op.state.tokenCalls;
    await accounts.activate(a.account.key);
    assert.equal(op.state.tokenCalls, calls, 'activating a cached account sends nothing to the OP');
    assert.equal((await accounts.getTokenSet()).claims.sub, 'alice');
    assert.deepEqual(activated, [['alice', undefined], ['bob', 'alice'], ['alice', 'bob']]);
    assert.notEqual(a.account.key, b.account.key);
    assert.doesNotMatch(JSON.stringify(accounts.list()), /at-|rt-|eyJ/, 'the account list holds no token');
  });

  it('refreshes only the active account; a dormant account is refreshed when it is activated', async () => {
    op = await createStubProvider({ accessTokenTtl: 2 });
    const client = await newClient();
    const accounts = await tab(client, new MemoryTokenStore(), { refreshSkewSec: 1 });
    const alice = await add(accounts, 'alice');
    await add(accounts, 'bob');
    const refreshed = [];
    accounts.on('refreshed', (x) => refreshed.push(x.sub));
    await new Promise((r) => setTimeout(r, 2600));
    assert.ok(refreshed.length >= 1);
    assert.ok(refreshed.every((s) => s === 'bob'), 'only the active account is refreshed in the background');
    const lastAuthCode = op.state.lastToken;
    await accounts.activate(alice.account.key);
    assert.equal(op.state.lastToken.get('grant_type'), 'refresh_token');
    assert.notEqual(op.state.lastToken, lastAuthCode);
    assert.equal((await accounts.getTokenSet()).claims.sub, 'alice');
  });

  it('runs onActivate with the account\'s tokens before it becomes active, and aborts on failure', async () => {
    const client = await newClient();
    let fail = false;
    const seen = [];
    const accounts = await tab(client, new MemoryTokenStore(), {
      onActivate: async (account, { getTokenSet }) => {
        seen.push([account.sub, (await getTokenSet()).claims.sub, accounts.activeKey === account.key]);
        if (fail && account.sub === 'alice') throw new Error('catch-up failed');
      },
    });
    const a = await add(accounts, 'alice');
    await add(accounts, 'bob');
    assert.deepEqual(seen, [['alice', 'alice', false], ['bob', 'bob', false]]);
    seen.length = 0;
    fail = true;
    await assert.rejects(accounts.activate(a.account.key), /catch-up failed/);
    assert.equal(accounts.active.sub, 'bob', 'the previous account is active again');
  });

  it('a signal that ends the account during onActivate stops its activation', async () => {
    const client = await newClient();
    let endIt = false;
    const accounts = await tab(client, new MemoryTokenStore(), {
      onActivate: async (account) => { if (endIt) await accounts.end(account.key, 'session-revoked while dormant'); },
    });
    const a = await add(accounts, 'alice');
    await add(accounts, 'bob');
    endIt = true;
    await accounts.activate(a.account.key);
    assert.equal(accounts.active.status, 'ended');
    await assert.rejects(accounts.getTokenSet(), (e) => e.code === 'no_tokens');
  });

  it('tabs share the cache, each with its own active account; refreshes are not repeated across tabs', async () => {
    const client = await newClient();
    const shared = new MemoryTokenStore();
    const tab1 = await tab(client, shared);
    const alice = await add(tab1, 'alice');
    const bob = await add(tab1, 'bob');
    const tab2 = await tab(client, shared);
    assert.equal(tab2.active, undefined, 'a new tab has no active account');
    assert.deepEqual(tab2.list().map((x) => x.sub), ['alice', 'bob']);
    const calls = op.state.tokenCalls;
    await tab2.activate(alice.account.key);
    assert.equal(op.state.tokenCalls, calls, 'no sign-in needed: the tokens are in the shared cache');
    assert.equal((await tab2.getTokenSet()).claims.sub, 'alice');
    assert.equal((await tab1.getTokenSet()).claims.sub, 'bob');
    // Both tabs active on bob refresh at once: one token-endpoint call, the other tab reuses its result.
    await tab2.activate(bob.account.key);
    const before = op.state.tokenCalls;
    const [r1, r2] = await Promise.all([tab1.refresh(), tab2.refresh()]);
    assert.equal(op.state.tokenCalls, before + 1);
    assert.equal(r1.access_token, r2.access_token);
  });

  it('a sign-out in one tab reaches the others (BroadcastChannel)', async () => {
    const client = await newClient();
    const shared = new MemoryTokenStore();
    const tab1 = await tab(client, shared, { broadcast: true, storeKey: 'bc-test' });
    const alice = await add(tab1, 'alice');
    const tab2 = await tab(client, shared, { broadcast: true, storeKey: 'bc-test' });
    await tab2.activate(alice.account.key);
    const changed = new Promise((resolve) => tab2.once('change', resolve));
    const keepAlive = setTimeout(() => {}, 5000); // the library's channel does not hold the event loop open
    await tab1.signOut(alice.account.key, { endSession: false });
    await changed;
    clearTimeout(keepAlive);
    assert.equal(tab2.active.status, 'signed-out');
    await assert.rejects(tab2.getTokenSet(), (e) => e.code === 'no_tokens');
  });

  it('signing in again as a listed person updates that account instead of adding one', async () => {
    const accounts = await tab(await newClient(), new MemoryTokenStore());
    const first = await add(accounts, 'alice');
    const again = await add(accounts, 'alice', (x) => x.signIn());
    assert.equal(again.added, false);
    assert.equal(accounts.list().length, 1);
    assert.notEqual(again.account.sid, first.account.sid);
  });

  it('chooseAccount asks the OP for its picker; resume and reauthenticate name the account', async () => {
    const accounts = await tab(await newClient(), new MemoryTokenStore());
    const { account } = await add(accounts, 'alice');
    const picker = await accounts.chooseAccount();
    assert.equal(op.state.par.get(new URL(picker.url).searchParams.get('request_uri')).get('prompt'), 'select_account');
    const { url } = await accounts.resume(account.key);
    const pushed = op.state.par.get(new URL(url).searchParams.get('request_uri'));
    assert.equal(pushed.get('prompt'), 'none');
    assert.equal(pushed.get('login_hint'), 'alice');
    assert.ok(pushed.get('id_token_hint'));
    const done = await accounts.handleCallback(op.authorize(url, 'alice'));
    assert.equal(done.intent, 'resume');
    assert.equal(done.added, false);
  });

  it('refuses a sign-in as another person when an account was named (account_mismatch)', async () => {
    const accounts = await tab(await newClient(), new MemoryTokenStore());
    const { account } = await add(accounts, 'alice');
    const { url } = await accounts.reauthenticate(account.key);
    await assert.rejects(accounts.handleCallback(op.authorize(url, 'mallory')), (e) => e.code === 'account_mismatch');
    assert.equal(accounts.list().length, 1);
    assert.equal(op.state.refreshTokens.size, 1, 'the mismatched tokens were revoked');
  });

  it('reports which account a prompt=none failure was for', async () => {
    const accounts = await tab(await newClient(), new MemoryTokenStore());
    const { account } = await add(accounts, 'alice');
    const { url } = await accounts.resume(account.key);
    await assert.rejects(accounts.handleCallback(op.deny(url, 'login_required')), (e) => needsInteraction(e) && e.account.key === account.key && e.context.intent === 'resume');
    const { url: url2 } = await accounts.signIn({ prompt: 'none' });
    await assert.rejects(accounts.handleCallback(op.deny(url2, 'account_selection_required')), (e) => needsInteraction(e) && e.account === undefined);
  });

  it('signs one account out with a logout request naming its ID token; the others stay cached', async () => {
    const client = await newClient({ postLogoutRedirectUri: 'https://app.test/' });
    const left = [];
    const accounts = await tab(client, new MemoryTokenStore(), { onLeave: async (x, { getTokenSet }) => left.push([x.sub, (await getTokenSet()).claims.sub]) });
    const a = await add(accounts, 'alice');
    const b = await add(accounts, 'bob');
    const c = await add(accounts, 'carol');
    await accounts.activate(b.account.key);
    const bobTokens = await accounts.getTokenSet();
    const logout = await accounts.signOut();
    assert.deepEqual(left, [['bob', 'bob']]);
    assert.equal(new URL(logout.url).searchParams.get('id_token_hint'), bobTokens.id_token);
    assert.equal(op.state.accessTokens.has(bobTokens.access_token), false, 'revoked');
    assert.equal(accounts.active.key, c.account.key, 'the most recently added signed-in account becomes active');
    assert.deepEqual(accounts.list().map((x) => x.status), ['signed-in', 'signed-out', 'signed-in']);
    assert.deepEqual(await client.completeEndSession(`https://app.test/?state=${logout.state}`), { context: { key: b.account.key } });
    await assert.rejects(accounts.forget(a.account.key), (e) => e.code === 'account_signed_in');
    await accounts.forget(b.account.key);
    assert.equal(accounts.list().length, 2);
    const all = await accounts.signOutAll();
    assert.equal(new URL(all.url).searchParams.get('id_token_hint'), null);
    assert.equal(accounts.active, undefined);
  });

  it('routes a security event to the account (and session) it is about, and ends that account only', async () => {
    const accounts = await tab(await newClient(), new MemoryTokenStore());
    const a = await add(accounts, 'alice');
    const b = await add(accounts, 'bob');
    assert.deepEqual(accounts.accountsForSubject(Subject.issSub(op.issuer, 'alice')).map((x) => x.sub), ['alice']);
    assert.deepEqual(accounts.accountsForSubject(Subject.email('bob@example.com')).map((x) => x.sub), ['bob']);
    const session = (sid) => Subject.complex({ user: Subject.issSub(op.issuer, 'alice'), session: Subject.opaque(sid) });
    assert.equal(accounts.accountsForSubject(session('another-sid')).length, 0);
    assert.equal(accounts.accountsForSubject(session(a.account.sid)).length, 1);
    await accounts.activate(a.account.key);
    const ended = [];
    accounts.on('ended', (x, why) => ended.push([x.sub, why]));
    await accounts.end(a.account.key, 'session-revoked');
    assert.deepEqual(ended, [['alice', 'session-revoked']]);
    assert.equal(accounts.get(a.account.key).status, 'ended');
    assert.equal(accounts.active.key, b.account.key);
    assert.equal((await accounts.getTokenSet()).claims.sub, 'bob');
  });

  it('a tab reactivates its account after a reload; unusable cached tokens become tokens-missing', async () => {
    const client = await newClient();
    const shared = new MemoryTokenStore();
    const tabStore = new MemoryTokenStore();
    const first = await tab(client, shared, { tabStore });
    const a = await add(first, 'alice');
    await add(first, 'bob');
    first.close();
    const cached = await shared.getAsync(a.account.key);
    await shared.setAsync(a.account.key, { ...cached, refresh_token: undefined, expires_at: 1 });
    const reloaded = await tab(client, shared, { tabStore });
    assert.equal(reloaded.active.sub, 'bob');
    assert.equal((await reloaded.getTokenSet()).claims.sub, 'bob');
    await reloaded.activate(a.account.key);
    assert.equal(reloaded.active.status, 'tokens-missing');
  });

  it('a reload while a sign-in is being recorded does not drop the new account', async () => {
    // The shared store holds the token write of the new account until the test lets it go.
    let release;
    let hold = false;
    const gate = new Promise((r) => { release = r; });
    class SlowStore extends MemoryTokenStore {
      async setAsync(key, value, opts) {
        if (hold && key.startsWith('acct-')) await gate;
        return super.setAsync(key, value, opts);
      }
    }
    const accounts = await tab(await newClient(), new SlowStore());
    const bob = await add(accounts, 'bob');
    hold = true;
    const { url } = await accounts.addAccount();
    const signingIn = accounts.handleCallback(op.authorize(url, 'alice'));
    await new Promise((r) => setTimeout(r, 20));
    // A reload during the write: before the fix it replaced the list, and alice's record was lost.
    const ending = accounts.end(bob.account.key, 'session-revoked');
    release();
    const { account } = await signingIn;
    await ending;
    assert.equal(account.sub, 'alice');
    assert.deepEqual(accounts.list().map((x) => x.sub).sort(), ['alice', 'bob']);
    assert.equal(accounts.get(bob.account.key).status, 'ended');
  });

  it('holds at most maxAccounts: forgets the account that left longest ago, else refuses', async () => {
    const accounts = await tab(await newClient(), new MemoryTokenStore(), { maxAccounts: 2 });
    const a = await add(accounts, 'alice');
    await add(accounts, 'bob');
    await assert.rejects(add(accounts, 'carol'), (e) => e.code === 'too_many_accounts');
    await accounts.signOut(a.account.key, { endSession: false });
    await add(accounts, 'carol');
    assert.deepEqual(accounts.list().map((x) => x.sub), ['bob', 'carol']);
  });
});

describe('dynamic client registration', () => {
  const request = () => ({ redirect_uris: [REDIRECT], grant_types: ['authorization_code'], id_token_signed_response_alg: 'ES256' });

  it('registers a public client with the requested ID token alg', async () => {
    const { client } = await OIDCClient.register(op.metadata, request(), { fetch: op.fetch, initialAccessToken: 'iat', dpop: true, transactionStore: memoryStore() });
    const sent = op.state.registrations[0];
    assert.equal(sent.body.token_endpoint_auth_method, 'none');
    assert.equal(sent.body.dpop_bound_access_tokens, true);
    assert.equal(Object.hasOwn(sent.body, 'authorization_grant_profiles_supported'), false);
    assert.equal(Object.hasOwn(client.config, 'authorizationGrantProfilesSupported'), false);
    assert.equal(sent.authorization, 'Bearer iat');
    assert.equal(client.config.idTokenSignedResponseAlg, 'ES256');
  });

  it('advertises an authorization grant profile only when the application sets it, with the ID-JAG grant types', async () => {
    const profile = 'urn:ietf:params:oauth:grant-profile:id-jag';
    const grants = ['authorization_code', 'urn:ietf:params:oauth:grant-type:token-exchange', 'urn:ietf:params:oauth:grant-type:jwt-bearer'];
    await assert.rejects(
      OIDCClient.register(op.metadata, { ...request(), authorization_grant_profiles_supported: [profile] }, { fetch: op.fetch }),
      /token-exchange/,
    );
    assert.equal(op.state.registrations.length, 0);
    const { client } = await OIDCClient.register(op.metadata, {
      ...request(),
      grant_types: grants,
      authorizationGrantProfilesSupported: [profile],
    }, { fetch: op.fetch });
    const sent = op.state.registrations[0];
    assert.deepEqual(sent.body.authorization_grant_profiles_supported, [profile]);
    assert.equal(Object.hasOwn(sent.body, 'authorizationGrantProfilesSupported'), false);
    assert.deepEqual(client.config.authorizationGrantProfilesSupported, [profile]);
    const fromConfig = await OIDCClient.register(op.metadata, { ...request(), grant_types: grants }, {
      fetch: op.fetch,
      authorizationGrantProfilesSupported: [profile],
    });
    assert.deepEqual(op.state.registrations.at(-1).body.authorization_grant_profiles_supported, [profile]);
    assert.deepEqual(fromConfig.client.config.authorizationGrantProfilesSupported, [profile]);
  });

  it('refuses a profiles list in the registration metadata that disagrees with the config, and stores what it registered', async () => {
    const profile = 'urn:ietf:params:oauth:grant-profile:id-jag';
    const grants = ['authorization_code', 'urn:ietf:params:oauth:grant-type:token-exchange', 'urn:ietf:params:oauth:grant-type:jwt-bearer'];
    await assert.rejects(
      OIDCClient.register(op.metadata, {
        ...request(),
        grant_types: grants,
        authorization_grant_profiles_supported: ['urn:example:other'],
      }, { fetch: op.fetch, authorizationGrantProfilesSupported: [profile] }),
      (e) => /disagree/.test(e.message),
    );
    assert.equal(op.state.registrations.length, 0);
    const { client } = await OIDCClient.register(op.metadata, {
      ...request(),
      grant_types: grants,
      authorization_grant_profiles_supported: [` ${profile} `],
    }, { fetch: op.fetch, authorizationGrantProfilesSupported: [profile] });
    assert.deepEqual(op.state.registrations[0].body.authorization_grant_profiles_supported, [profile]);
    assert.deepEqual(client.config.authorizationGrantProfilesSupported, [profile]);
  });

  it('stores the requested profiles the server echoes, never more, and never fails over the echo', async () => {
    const profile = 'urn:ietf:params:oauth:grant-profile:id-jag';
    const grants = ['authorization_code', 'urn:ietf:params:oauth:grant-type:token-exchange', 'urn:ietf:params:oauth:grant-type:jwt-bearer'];
    const stored = async (echo, requested) => {
      op = await createStubProvider({ registrationOverride: echo === undefined ? {} : { authorization_grant_profiles_supported: echo } });
      const { client } = await OIDCClient.register(op.metadata, {
        ...request(),
        grant_types: grants,
        ...(requested ? { authorization_grant_profiles_supported: requested } : {}),
      }, { fetch: op.fetch });
      assert.equal(op.state.registrations.length, 1);
      return client.config.authorizationGrantProfilesSupported;
    };
    const requested = [profile, 'urn:example:a'];
    // A server that adds ID-JAG does not make this client claim it.
    assert.deepEqual(await stored([profile, 'urn:example:a'], ['urn:example:a']), ['urn:example:a']);
    assert.equal(await stored([profile], ['urn:example:a']), undefined);
    // Narrowed, kept in the requested order.
    assert.deepEqual(await stored(['urn:example:a'], requested), ['urn:example:a']);
    assert.deepEqual(await stored(['urn:example:a', ` ${profile} `], requested), requested);
    // An empty or null echo stores none, and the registration still succeeds.
    assert.equal(await stored([], requested), undefined);
    assert.equal(await stored(null, requested), undefined);
    // A malformed echo is ignored: what was sent is stored.
    assert.deepEqual(await stored('urn:example:a', requested), requested);
    assert.deepEqual(await stored([profile, 7], requested), requested);
    assert.deepEqual(await stored({ profile }, requested), requested);
    // An echo when nothing was requested is ignored.
    assert.equal(await stored([profile], undefined), undefined);
    // A list from the config is narrowed the same way, under either name.
    for (const name of ['authorizationGrantProfilesSupported', 'authorization_grant_profiles_supported']) {
      op = await createStubProvider({ registrationOverride: { authorization_grant_profiles_supported: [] } });
      const { client } = await OIDCClient.register(op.metadata, { ...request(), grant_types: grants }, { fetch: op.fetch, [name]: [profile] });
      assert.deepEqual(op.state.registrations[0].body.authorization_grant_profiles_supported, [profile]);
      assert.equal(Object.hasOwn(client.config, 'authorizationGrantProfilesSupported'), false);
      assert.equal(Object.hasOwn(client.config, 'authorization_grant_profiles_supported'), false);
    }
  });

  it('refuses a confidential registration or a substituted alg', async () => {
    op = await createStubProvider({ registrationOverride: { client_secret: 'oops' } });
    await assert.rejects(OIDCClient.register(op.metadata, request(), { fetch: op.fetch }), /confidential/);
    op = await createStubProvider({ registrationOverride: { id_token_signed_response_alg: 'RS256' } });
    await assert.rejects(OIDCClient.register(op.metadata, request(), { fetch: op.fetch }), (e) => e.code === 'registration_mismatch');
    await assert.rejects(registerClient(op.metadata, { ...request(), id_token_signed_response_alg: 'HS256' }, { fetch: op.fetch }), /cannot verify/);
  });
});

describe('TokenManager', () => {
  it('refreshes on demand once inside the skew window, keeping the DPoP binding', async () => {
    op = await createStubProvider({ accessTokenTtl: 2 });
    const client = await newClient({ dpop: true });
    const tm = new TokenManager(client, { refreshSkewSec: 5, autoRefresh: false });
    const initial = await tm.set('s1', await signIn(client));
    assert.equal(await tm.getAccessToken('s1'), initial.access_token);
    await new Promise((r) => setTimeout(r, 1100));
    const ts = await tm.getTokenSet('s1');
    assert.notEqual(ts.access_token, initial.access_token);
    assert.equal(ts.token_type, 'DPoP');
  });

  it('coalesces concurrent refreshes (refresh-token rotation safe)', async () => {
    const client = await newClient();
    const tm = new TokenManager(client, { autoRefresh: false });
    await tm.set('s1', await signIn(client));
    const before = op.state.tokenCalls;
    const [a, b] = await Promise.all([tm.refresh('s1'), tm.refresh('s1')]);
    assert.equal(op.state.tokenCalls - before, 1);
    assert.equal(a.access_token, b.access_token);
  });

  it('refreshes automatically in the background before expiry', async () => {
    op = await createStubProvider({ accessTokenTtl: 2 });
    const client = await newClient();
    const tm = new TokenManager(client, { refreshSkewSec: 1, minRefreshDelayMs: 50 });
    const initial = await tm.set('s1', await signIn(client));
    const keepAlive = setInterval(() => {}, 100);
    try {
      const [key, refreshed] = await onceEvent(tm, 'refreshed');
      assert.equal(key, 's1');
      assert.notEqual(refreshed.access_token, initial.access_token);
    } finally {
      clearInterval(keepAlive);
      tm.close();
    }
  });

  it('drops tokens when the refresh token is revoked', async () => {
    const client = await newClient();
    const tm = new TokenManager(client, { autoRefresh: false });
    const ts = await tm.set('s1', await signIn(client));
    await client.revoke(ts.refresh_token, 'refresh_token');
    const expired = onceEvent(tm, 'expired');
    await assert.rejects(tm.refresh('s1'), (e) => e.error === 'invalid_grant');
    await expired;
    assert.equal(await tm.get('s1'), undefined);
  });
});

describe('SSF / CAEP receiver (poll)', () => {
  async function receiver(opts = {}) {
    const { dpop, ...rest } = opts;
    const client = await newClient({ dpop });
    const tokens = await signIn(client);
    return new SSFReceiver({
      transmitterIssuer: op.issuer,
      authorizationHeaders: (req) => client.resourceHeaders(tokens, req),
      fetch: op.fetch,
      pollIntervalMs: 50,
      // Quiet unless a test is about the hook: the default prints every event.
      onEventReceived: null,
      ...rest,
    });
  }
  const stream = (r) => op.state.streams.get(r.stream.stream_id);
  const waitFor = async (fn, label = 'condition') => {
    const end = Date.now() + 3000;
    while (!(await fn())) {
      if (Date.now() > end) throw new Error(`Timed out waiting for ${label}`);
      await new Promise((res) => setTimeout(res, 20));
    }
  };

  it('refuses push delivery: a browser cannot receive one', () => {
    assert.throws(() => new SSFReceiver({ transmitterIssuer: op.issuer, deliveryMethod: 'push' }), /poll/);
  });

  it('reuses an existing stream when the transmitter refuses a new one at its limit (403), preferring its own description', async () => {
    op.state.streams.clear();
    const other = await receiver({ description: 'another app', pollIntervalMs: 60_000 });
    await other.start();
    await other.stop();
    const mine = await receiver({ description: 'this app', pollIntervalMs: 60_000 });
    await mine.start();
    await mine.stop();
    const mineId = mine.stream.stream_id;
    op.state.streamLimit = 2;
    try {
      const again = await receiver({ description: 'this app', pollIntervalMs: 60_000 });
      await again.start();
      await again.stop();
      assert.equal(again.stream.stream_id, mineId);
      assert.equal(op.state.streams.size, 2);
      op.state.streams.clear();
      const none = await receiver({ description: 'this app', pollIntervalMs: 60_000 });
      op.state.streamLimit = 0;
      await assert.rejects(none.start(), (e) => e.status === 403);
    } finally {
      op.state.streamLimit = null;
      op.state.streams.clear();
    }
  });

  it('deleteOnPageHide deletes the stream with keepalive when the page goes for good, not for the back/forward cache, and is off by default', async () => {
    const listeners = new Map();
    const pageEvents = {
      addEventListener: (type, fn) => listeners.set(type, fn),
      removeEventListener: (type, fn) => { if (listeners.get(type) === fn) listeners.delete(type); },
    };
    const kept = await receiver({ pageEvents, pollIntervalMs: 60_000 });
    await kept.start();
    assert.equal(listeners.size, 0, 'off by default');
    await kept.stop({ deleteStream: true });

    const seen = [];
    const fetchSpy = (url, init) => { seen.push({ method: init?.method, keepalive: init?.keepalive }); return op.fetch(url, init); };
    const r = await receiver({ pageEvents, deleteOnPageHide: true, fetch: fetchSpy, pollIntervalMs: 60_000 });
    await r.start();
    const id = r.stream.stream_id;
    listeners.get('pagehide')({ persisted: true });
    assert.ok(op.state.streams.has(id), 'a page entering the back/forward cache keeps its stream');
    listeners.get('pagehide')({ persisted: false });
    await waitFor(() => !op.state.streams.has(id), 'the stream deleted');
    assert.ok(seen.some((x) => x.method === 'DELETE' && x.keepalive === true));
    await r.stop();
    assert.equal(listeners.size, 0, 'stop() removes the listener');
  });

  it('creates a poll stream with a DPoP-bound user token, verifies it and dispatches to named handlers', async () => {
    const got = [];
    const r = await receiver({ dpop: true });
    r.onDeviceComplianceChange((e) => got.push(e));
    op.state.requireNonce = { token: false, resource: true };
    await r.start();
    assert.match(r.stream.delivery.endpoint_url, /\/ssf\/poll\//);
    assert.equal((await r.requestVerification({ timeoutMs: 2000 })).type, SSF.VERIFICATION);
    await r.addSubject(Subject.issSub(op.issuer, 'alice'));
    stream(r).queue.set('j1', await op.makeSet(stream(r), CAEP.DEVICE_COMPLIANCE_CHANGE, { current_status: 'not-compliant' }, Subject.issSub(op.issuer, 'alice')));
    await waitFor(() => got.length === 1, 'event');
    assert.ok(subjectMatches(got[0].subject, { iss: op.issuer, sub: 'alice' }));
    await waitFor(() => stream(r).queue.size === 0, 'acknowledgement');
    await r.stop({ deleteStream: true });
    assert.equal(op.state.streams.size, 0);
  });

  it('catches up on the SETs queued while stopped before start({ catchUp }) resolves', async () => {
    const r1 = await receiver({ pollIntervalMs: 60_000 });
    await r1.start();
    await r1.stop();
    const s = stream(r1);
    s.queue.set('j1', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, Subject.issSub(op.issuer, 'alice')));
    const got = [];
    const r2 = await receiver({ streamId: s.stream_id, pollIntervalMs: 60_000 });
    r2.onSessionRevoked((e) => got.push(e.name));
    await r2.start({ catchUp: true });
    assert.deepEqual(got, ['session-revoked']);
    await r2.stop({ deleteStream: true });
  });

  it('calls every CAEP handler type via constructor config', async () => {
    const seen = new Set();
    const names = ['sessionRevoked', 'tokenClaimsChange', 'credentialChange', 'assuranceLevelChange', 'deviceComplianceChange', 'sessionEstablished', 'sessionPresented', 'riskLevelChange'];
    const r = await receiver({ handlers: Object.fromEntries(names.map((n) => [n, (e) => seen.add(e.name)])) });
    await r.start();
    for (const type of Object.values(CAEP)) await r.receiveSet(await op.makeSet(stream(r), type, {}, Subject.email('bob@example.com')));
    assert.equal(seen.size, 8);
    await r.stop();
  });

  it('calls onEventReceived for every event before the typed handlers, and logs by default', async () => {
    const order = [];
    const r = await receiver({ onEventReceived: (e) => order.push(`hook:${e.name}`) });
    r.onSessionRevoked((e) => order.push(`typed:${e.name}`));
    await r.start();
    await r.receiveSet(await op.makeSet(stream(r), CAEP.SESSION_REVOKED, {}, Subject.email('bob@example.com')));
    await r.receiveSet(await op.makeSet(stream(r), CAEP.RISK_LEVEL_CHANGE, {}, Subject.email('bob@example.com')));
    assert.deepEqual(order, ['hook:session-revoked', 'typed:session-revoked', 'hook:risk-level-change']);
    await r.stop();

    const errors = [];
    const failing = await receiver({ onEventReceived: () => { throw new Error('boom'); } });
    failing.onError((err, ctx) => errors.push(`${ctx.phase}:${err.message}`));
    let typed = 0;
    failing.onSessionRevoked(() => { typed += 1; });
    await failing.start();
    await failing.receiveSet(await op.makeSet(stream(failing), CAEP.SESSION_REVOKED, {}, Subject.email('bob@example.com')));
    assert.deepEqual(errors, ['hook:boom']);
    assert.equal(typed, 1);
    await failing.stop();

    const lines = [];
    const original = console.log;
    console.log = (...args) => lines.push(args);
    try {
      const quiet = await receiver();
      const loud = await receiver({ onEventReceived: logEventReceived });
      await quiet.start();
      await loud.start();
      await quiet.receiveSet(await op.makeSet(stream(quiet), CAEP.CREDENTIAL_CHANGE, {}, Subject.email('bob@example.com')));
      await loud.receiveSet(await op.makeSet(stream(loud), CAEP.CREDENTIAL_CHANGE, {}, Subject.email('bob@example.com')));
      await quiet.stop();
      await loud.stop();
    } finally {
      console.log = original;
    }
    assert.equal(lines.length, 1);
    assert.equal(lines[0].length, 1, 'the default log line carries no event body (personal data)');
    assert.match(lines[0][0], /^\[oidc-caep-client\] CAEP event received: credential-change \(jti /);
    assert.throws(() => new SSFReceiver({ transmitterIssuer: op.issuer, onEventReceived: 'log' }), /function/);
  });

  // --- the 2026-10-26 security review --------------------------------------------------------------
  // start() polls once in the background; with a long interval, that is the only background poll.
  const settle = () => new Promise((resolve) => setTimeout(resolve, 50));
  const signSet = (s, claims, header = {}) => new SignJWT({ jti: randomUUID(), ...claims })
    .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'secevent+jwt', ...header })
    .setIssuer(op.issuer).setAudience(s.aud).sign(op.privateKey);
  const alice = () => Subject.issSub(op.issuer, 'alice');

  it('acts on a queued SET however old it is, and refuses only an iat in the future', async () => {
    const got = [];
    const r = await receiver({ pollIntervalMs: 60_000 });
    r.onSessionRevoked((e) => got.push(e.jti));
    await r.start();
    await settle(); // the poll start() kicks off, before this test drives poll() itself
    const s = stream(r);
    const old = await signSet(s, { iat: Math.floor(Date.now() / 1000) - 2 * 3600, sub_id: alice(), events: { [CAEP.SESSION_REVOKED]: {} } });
    const future = await signSet(s, { iat: Math.floor(Date.now() / 1000) + 3600, sub_id: alice(), events: { [CAEP.SESSION_REVOKED]: {} } });
    s.queue.set('old', old);
    s.queue.set('future', future);
    await r.poll();
    assert.equal(got.length, 1, 'the two-hour-old session-revoked is handled');
    await r.poll();
    assert.ok(!s.queue.has('old'), 'acknowledged');
    assert.deepEqual(op.state.lastPoll.ack, ['old']);
    assert.match(s.errs.future.description, /future/);
    await r.stop();
  });

  it('a handler may await stop() on its own receiver: no deadlock, its SET acknowledged, then the stream deleted', async () => {
    const r = await receiver({ pollIntervalMs: 60_000 });
    r.onError(() => {});
    let stopped = false;
    r.onSessionRevoked(async () => {
      await r.stop({ deleteStream: true });
      stopped = true;
    });
    await r.start();
    await settle();
    const s = stream(r);
    s.queue.set('j1', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
    const polled = r.poll();
    await waitFor(() => stopped, 'stop() to resolve inside the handler');
    await polled;
    await waitFor(() => s.queue.size === 0, 'the acknowledgement sent once the poll ended');
    await waitFor(() => !op.state.streams.has(s.stream_id), 'the stream deleted after the acknowledgement');
  });

  it('leaves a SET for redelivery when its signing keys cannot be fetched, instead of reporting it invalid', async () => {
    let failJwks = 1;
    const fetch = (input, init) => {
      if (String(input).endsWith('/jwks') && failJwks-- > 0) return Promise.reject(new TypeError('fetch failed: ECONNRESET'));
      return op.fetch(input, init);
    };
    const got = [];
    const errors = [];
    const r = await receiver({ fetch, pollIntervalMs: 60_000 });
    r.onSessionRevoked((e) => got.push(e.jti)).onError((err, ctx) => errors.push(ctx));
    await r.start();
    await settle(); // the poll start() kicks off, before this test drives poll() itself
    const s = stream(r);
    s.queue.set('j1', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
    await r.poll();
    assert.equal(got.length, 0);
    assert.equal(errors[0].willRetry, true);
    await r.poll();
    assert.equal(s.errs, undefined, 'nothing was reported to the transmitter as an error');
    assert.equal(got.length, 1, 'the redelivered SET is handled');
    await r.poll();
    assert.equal(s.queue.size, 0, 'and acknowledged');
    await r.stop();
  });

  it('acknowledges a SET only once its handlers succeed, and gives up after maxDeliveryAttempts', async () => {
    let calls = 0;
    const r = await receiver({ pollIntervalMs: 60_000 });
    r.onSessionRevoked(() => { calls += 1; if (calls === 1) throw new Error('storage unavailable'); });
    r.onError(() => {});
    await r.start();
    await settle(); // the poll start() kicks off, before this test drives poll() itself
    const s = stream(r);
    s.queue.set('j1', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
    await r.poll();
    await r.poll();
    assert.equal(calls, 2, 'redelivered after the handler threw, and not dropped as a replay');
    await r.poll();
    assert.equal(s.queue.size, 0);
    await r.stop();

    const errors = [];
    const r2 = await receiver({ pollIntervalMs: 60_000, maxDeliveryAttempts: 2 });
    r2.onSessionRevoked(() => { throw new Error('always'); }).onError((err) => errors.push(err.code));
    await r2.start();
    await settle(); // the poll start() kicks off, before this test drives poll() itself
    const s2 = stream(r2);
    s2.queue.set('j2', await op.makeSet(s2, CAEP.SESSION_REVOKED, {}, alice()));
    await r2.poll();
    await r2.poll();
    await r2.poll();
    assert.ok(errors.includes('handler_failed'));
    assert.equal(s2.queue.size, 0);
    await r2.stop();
  });

  it('a retryable handler error leaves the SET unacknowledged and unreported, however often, until it succeeds', async () => {
    let ready = false;
    const errors = [];
    const r = await receiver({ pollIntervalMs: 60_000, maxDeliveryAttempts: 1 });
    r.onSessionRevoked(() => {
      if (!ready) throw Object.assign(new Error('key not held yet'), { retryable: true, code: 'cache_key_unavailable' });
    }).onError((err, ctx) => errors.push({ code: err.code, willRetry: ctx.willRetry }));
    await r.start();
    await settle();
    const s = stream(r);
    s.queue.set('j1', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
    for (let i = 0; i < 3; i++) await r.poll();
    assert.equal(s.queue.size, 1, 'not acknowledged');
    assert.equal(s.errs, undefined, 'not reported');
    assert.ok(!errors.some((e) => e.code === 'handler_failed'), 'not given up on');
    assert.ok(errors.every((e) => e.willRetry === true));
    ready = true;
    await r.poll();
    await r.poll();
    assert.equal(s.queue.size, 0, 'acknowledged once handled');
    await r.stop();
  });

  describe('a SET whose cache change keeps failing (retryWindowMs)', () => {
    const notYet = () => Object.assign(new Error('key not held yet'), { retryable: true, code: 'cache_key_unavailable' });

    it('stays unacknowledged and unreported within the window, then is refused and applied again here', async () => {
      const seen = [];
      let t = 1_000_000;
      let ready = false;
      const applied = [];
      const errors = [];
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t });
      r.onSessionRevoked((e) => {
        if (!ready) throw notYet();
        applied.push(e.type);
        assert.equal(e.deferred, true, 'marked as applied late');
        assert.equal(typeof e.iat, 'number', 'with the SET\'s iat');
      }).onError((err) => errors.push(err.code));
      await r.start();
      await settle();
      const s = stream(r);
      s.queue.set('j1', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      await r.poll();
      t += 14 * 60_000;
      await r.poll();
      assert.equal(s.queue.size, 1, '(1) within the window: not acknowledged');
      assert.equal(s.errs, undefined, '(1) and not reported');
      assert.equal(r.deferredCount, 0);
      t += 60_000;
      await r.poll(); // the window has passed: refused, and listed here
      assert.equal(r.deferredCount, 1, '(2) on the retry list');
      await r.poll(); // sends the setErrs
      assert.equal(s.errs?.j1?.err, 'invalid_request', '(2) refused in setErrs');
      assert.equal(s.queue.size, 0);
      assert.deepEqual(errors, ['event_deferred'], '(5) logged once, with a fixed code');
      ready = true;
      r.onSessionRevoked((e) => { if (ready) seen.push(e); });
      await r.poll();
      assert.deepEqual(applied, [CAEP.SESSION_REVOKED], '(3) applied again once it can be');
      assert.equal(seen.length, 0, 'only the handler that failed runs again');
      assert.equal(r.deferredCount, 0, '(3) and the list is empty');
      await r.stop();
    });

    it('a late re-apply uses the earlier of the SET\'s iat and its first failure: an account signed in between survives', async () => {
      const real = Date.now();
      let t = real - 300_000; // this receiver's clock: the SET first fails 5 minutes before its iat
      let down = true;
      const base = new StaticCacheKeyProvider({ k1: new Uint8Array(32).fill(1) }, 'k1', new Uint8Array(32).fill(3));
      const provider = {
        current: () => base.current(),
        byId: async (kid) => { if (down) throw new Error('KMS unavailable'); return base.byId(kid); },
        indexKey: () => base.indexKey(),
      };
      const client = await newClient();
      const store = new MemoryTokenStore({ cacheKeyProvider: provider });
      down = false;
      const m = await new AccountManager(client, { store, tabStore: new MemoryTokenStore(), broadcast: false }).init();
      const { url } = await m.addAccount();
      const signedIn = await m.handleCallback(op.authorize(url, 'alice')); // after the first failure, before the iat
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 0 });
      m.revokeOnSignals(r);
      r.onError(() => {});
      await r.start();
      await settle();
      const s = stream(r);
      s.queue.set('late', await signSet(s, { iat: Math.floor(Date.now() / 1000), sub_id: alice(), events: { [RISC.ACCOUNT_DISABLED]: {} } }));
      down = true;
      await r.poll();
      assert.equal(r.deferredCount, 1);
      down = false;
      t += 1000;
      await r.poll();
      assert.equal(r.deferredCount, 0, 'applied');
      assert.equal(m.get(signedIn.account.key).status, 'signed-in', 'the account signed in after the first failure survives');
      await r.stop();
      m.close();
    });

    describe('tokens this tab cannot open, applied late', () => {
      /**
       * Tab B holds k1; process A holds k1 and k2 and re-seals what B signs in under k2, so B cannot open
       * it. B's key provider can be made to fail (`down`), which also makes the account list unreadable.
       */
      const build = async (opts = {}) => {
        const map = new Map();
        const index = new Uint8Array(32).fill(3);
        const keys = { k1: new Uint8Array(32).fill(1), k2: new Uint8Array(32).fill(2) };
        const box = { down: false, t: Date.now() };
        const providerA = { current: async () => ({ kid: 'k2', key: keys.k2 }), byId: async (kid) => keys[kid], indexKey: async () => index };
        const providerB = {
          current: async () => ({ kid: 'k1', key: keys.k1 }),
          byId: async (kid) => {
            if (box.down) throw new Error('KMS unavailable');
            return kid === 'k1' ? keys.k1 : undefined;
          },
          indexKey: async () => index,
        };
        const storeA = new MemoryTokenStore({ map, cacheKeyProvider: providerA });
        const storeB = new MemoryTokenStore({ map, cacheKeyProvider: providerB });
        const m = await new AccountManager(await newClient(), { store: storeB, tabStore: new MemoryTokenStore(), broadcast: false }).init();
        const signIn = async (sub) => {
          const { url } = await m.addAccount();
          return (await m.handleCallback(op.authorize(url, sub))).account.key;
        };
        const reseal = async (key) => {
          const e = await storeA.getEntry(key);
          assert.ok(await storeA.compareAndSet(key, e.version, e.value, { createdAt: e.createdAt, lastUsedAt: e.lastUsedAt }));
        };
        const errors = [];
        const r = await receiver({ pollIntervalMs: 60_000, now: () => box.t, retryWindowMs: 0, ...opts });
        m.revokeOnSignals(r);
        r.onError((err) => errors.push(err));
        await r.start();
        await settle();
        const s = stream(r);
        const both = { format: 'aliases', identifiers: [Subject.issSub(op.issuer, 'dave'), Subject.issSub(op.issuer, 'erin')] };
        const queue = async () => s.queue.set('u', await signSet(s, { iat: Math.floor(Date.now() / 1000), sub_id: both, events: { [RISC.ACCOUNT_DISABLED]: {} } }));
        const poll = async () => {
          box.t += 1000;
          await r.poll();
        };
        const close = async () => {
          await r.stop();
          m.close();
        };
        return { box, m, storeA, storeB, signIn, reseal, errors, r, queue, poll, close };
      };

      it('(a) the list was read at the first failure: an entry it did not record is kept, and the event settles', async () => {
        const { m, storeA, storeB, signIn, reseal, r, queue, poll, close } = await build();
        const erin = await signIn('erin');
        const backend = storeB.backend;
        const remove = backend.remove.bind(backend);
        let fail = true;
        backend.remove = async (slot) => {
          if (fail) {
            fail = false;
            throw new Error('store unavailable');
          }
          return remove(slot);
        };
        await queue();
        await poll(); // erin's tokens cannot be removed yet; nothing is unreadable, so the capture is empty
        assert.equal(r.deferredCount, 1);
        const dave = await signIn('dave');
        await reseal(dave); // a sign-in after the first failure, that this tab cannot open
        await poll();
        assert.equal(r.deferredCount, 0, 'settled');
        assert.equal(m.get(erin).status, 'ended');
        assert.ok(await storeA.getAsync(dave), 'the entry it did not record is kept');
        assert.equal(m.get(dave).status, 'signed-in');
        await close();
      });

      it('(b) the list was unreadable at the first failure: pending until it is read, then that listing is the capture', async () => {
        const { box, m, storeA, signIn, reseal, r, queue, poll, close } = await build();
        const dave = await signIn('dave');
        await reseal(dave);
        await queue();
        box.down = true;
        await poll(); // the list cannot be read: no capture
        assert.equal(r.deferredCount, 1);
        await poll();
        await poll();
        assert.equal(r.deferredCount, 1, 'pending while the list cannot be read');
        box.down = false;
        await poll(); // the first readable listing: dave's entry is recorded, and kept for now
        assert.equal(r.deferredCount, 1, 'still pending');
        assert.ok(await storeA.getAsync(dave), 'not removed on the listing that recorded it');
        const erin = await signIn('erin');
        await reseal(erin); // after that listing
        await poll();
        assert.equal(r.deferredCount, 0, 'settled');
        assert.equal(await storeA.getAsync(dave), undefined, 'the recorded entry is removed by its marker');
        assert.equal(m.get(dave).status, 'ended');
        assert.ok(await storeA.getAsync(erin), 'the entry made after the listing is kept');
        assert.notEqual(m.get(erin).status, 'ended');
        await close();
      });

      it('(c) an event past retryListMaxAgeMs is dropped, and that is logged once with fixed text', async () => {
        const { box, signIn, reseal, errors, r, queue, poll, close } = await build({ retryListMaxAgeMs: 2500 });
        const dave = await signIn('dave');
        await reseal(dave);
        await queue();
        box.down = true;
        await poll(); // listed at t0
        await poll(); // t0 + 1 s
        await poll(); // t0 + 2 s
        assert.equal(r.deferredCount, 1);
        await poll(); // t0 + 3 s: past the deadline
        assert.equal(r.deferredCount, 0, 'dropped');
        await poll();
        await poll();
        const expired = errors.filter((e) => e.code === 'event_retry_expired');
        assert.equal(expired.length, 1, 'logged once');
        assert.equal(expired[0].message, 'Security events that could not be applied to the token cache for too long were dropped');
        await close();
      });
    });

    it('the log is fixed text, with no subject or identifier, and appears once', async () => {
      let t = 0;
      const lines = [];
      const original = console.error;
      console.error = (...args) => lines.push(args.join(' '));
      try {
        const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 10 });
        r.onSessionRevoked(() => { throw notYet(); });
        await r.start();
        await settle();
        const s = stream(r);
        s.queue.set('jti-secretive', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
        for (let i = 0; i < 4; i++) {
          await r.poll();
          t += 20;
        }
        await r.stop();
      } finally {
        console.error = original;
      }
      const deferred = lines.filter((l) => l.includes('could not be applied'));
      assert.equal(deferred.length, 1, lines.join('\n'));
      assert.ok(!deferred[0].includes('jti-secretive') && !deferred[0].includes('alice'));
      assert.equal(lines.filter((l) => l.includes('key not held yet')).length, 0, 'the retryable failures are not logged one by one');
    });

    it('the retry list is bounded, the oldest dropped, and that is logged; the defaults are 15 minutes and 10000', async () => {
      let t = 0;
      const errors = [];
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 0, retryListSize: 2 });
      r.onSessionRevoked(() => { throw notYet(); }).onError((err) => errors.push(err.code));
      await r.start();
      await settle();
      const s = stream(r);
      for (const j of ['a', 'b', 'c']) s.queue.set(j, await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      await r.poll();
      assert.equal(r.deferredCount, 2);
      assert.deepEqual(errors.filter((c) => c === 'event_retry_dropped'), ['event_retry_dropped']);
      await r.stop();

      // The defaults: 10000 listed, and not before 15 minutes.
      let u = 0;
      const d = await receiver({ pollIntervalMs: 60_000, now: () => u });
      d.onSessionRevoked(() => { throw notYet(); }).onError(() => {});
      await d.start();
      await settle();
      const ds = stream(d);
      ds.queue.set('x', await op.makeSet(ds, CAEP.SESSION_REVOKED, {}, alice()));
      await d.poll();
      u = 15 * 60_000 - 1;
      await d.poll();
      assert.equal(d.deferredCount, 0);
      u = 15 * 60_000;
      await d.poll();
      assert.equal(d.deferredCount, 1);
      await d.stop();
    });

    it('the default deadline is the first failure + retryWindowMs + the cache lifetime + 60 s: past it an event is dropped, not applied', async () => {
      const DAY = 86_400_000;
      const run = async (opts, at) => {
        let t = 0;
        let ready = false;
        let applied = 0;
        const errors = [];
        const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 60_000, ...opts });
        r.onSessionRevoked(() => {
          if (!ready) throw notYet();
          applied += 1;
        }).onError((err) => errors.push(err));
        await r.start();
        await settle();
        const s = stream(r);
        s.queue.set('x', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
        await r.poll(); // the first failure, at 0
        t = 60_000;
        await r.poll(); // past the window: listed
        assert.equal(r.deferredCount, 1);
        t = at;
        ready = true;
        await r.poll();
        await r.poll();
        await r.stop();
        return { applied, expired: errors.filter((e) => e.code === 'event_retry_expired'), left: r.deferredCount };
      };
      const deadline = 60_000 + 30 * DAY + 60_000;
      const inside = await run({}, deadline - 1);
      assert.equal(inside.applied, 1, 'just inside its deadline: applied');
      assert.equal(inside.expired.length, 0);
      const past = await run({}, deadline);
      assert.equal(past.applied, 0, 'past its deadline: not applied');
      assert.equal(past.left, 0, 'and dropped');
      assert.equal(past.expired.length, 1, 'logged once');
      assert.equal(past.expired[0].message, 'Security events that could not be applied to the token cache for too long were dropped');
      // The cache's lifetime given by the application, or by revokeOnSignals(); 0 counts as 30 days.
      assert.equal((await run({ cacheLifetimeMs: DAY }, 60_000 + DAY + 60_000)).applied, 0);
      assert.equal((await run({ cacheLifetimeMs: DAY }, 60_000 + DAY + 59_999)).applied, 1);
      assert.equal((await run({ cacheLifetimeMs: 0 }, deadline - 1)).applied, 1);
      assert.equal((await run({ cacheLifetimeMs: 0 }, deadline)).applied, 0);
      // An explicit retryListMaxAgeMs above 0 wins, counted from the first failure.
      assert.equal((await run({ retryListMaxAgeMs: 120_000 }, 120_000)).applied, 0);
      assert.equal((await run({ retryListMaxAgeMs: 120_000 }, 119_999)).applied, 1);
    });

    it('a retryListMaxAgeMs of 0 or less is the default deadline, not no deadline', async () => {
      const DAY = 86_400_000;
      const deadline = 60_000 + 30 * DAY + 60_000;
      for (const retryListMaxAgeMs of [0, -1]) {
        for (const [at, applied] of [[deadline - 1, 1], [deadline, 0]]) {
          let t = 0;
          let ready = false;
          let n = 0;
          const errors = [];
          const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 60_000, retryListMaxAgeMs });
          r.onSessionRevoked(() => {
            if (!ready) throw notYet();
            n += 1;
          }).onError((err) => errors.push(err.code));
          await r.start();
          await settle();
          const s = stream(r);
          s.queue.set('z', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
          await r.poll();
          t = 60_000;
          await r.poll();
          assert.equal(r.deferredCount, 1);
          t = at;
          ready = true;
          await r.poll();
          await r.stop();
          assert.equal(n, applied, `${retryListMaxAgeMs} at ${at}`);
          assert.equal(errors.filter((c) => c === 'event_retry_expired').length, 1 - applied);
        }
      }
    });

    it('revokeOnSignals() gives the receiver the cache\'s absolute lifetime, unless the application set one', async () => {
      const client = await newClient();
      const given = [];
      const spy = { onEvent() { return this; }, useCacheLifetime: (ms) => given.push(ms) };
      const m1 = new AccountManager(client, { store: new MemoryTokenStore(), tabStore: new MemoryTokenStore(), broadcast: false, absoluteLifetime: 3_600_000 });
      const m2 = new AccountManager(client, { store: new MemoryTokenStore(), tabStore: new MemoryTokenStore(), broadcast: false });
      m1.revokeOnSignals(spy);
      m2.revokeOnSignals(spy);
      assert.deepEqual(given, [3_600_000, 30 * 86_400_000]);
      m1.close();
      m2.close();
      let t = 0;
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 0 });
      const m = new AccountManager(client, { store: new MemoryTokenStore(), tabStore: new MemoryTokenStore(), broadcast: false, absoluteLifetime: 3_600_000 });
      m.revokeOnSignals(r);
      let ready = false;
      let applied = 0;
      r.onSessionRevoked(() => {
        if (!ready) throw notYet();
        applied += 1;
      }).onError(() => {});
      await r.start();
      await settle();
      const s = stream(r);
      s.queue.set('y', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      await r.poll();
      t = 3_600_000 + 60_000; // the first failure + 0 + one hour + 60 s
      ready = true;
      await r.poll();
      assert.equal(applied, 0, 'dropped at the deadline the cache\'s lifetime gives');
      await r.stop();
      m.close();
    });

    it('a SET forgotten from the first-failure map is past its window when it fails again', async () => {
      let t = 0;
      const errors = [];
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t, failureTrackSize: 1 });
      r.onSessionRevoked(() => { throw notYet(); }).onError((err) => errors.push(err.code));
      await r.start();
      await settle();
      const s = stream(r);
      s.queue.set('A', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      await r.poll(); // A fails: its window starts
      s.queue.set('B', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      t += 1000;
      await r.poll(); // A is redelivered and waits; B fails for the first time and pushes A out of the map of one
      assert.equal(r.deferredCount, 0);
      t += 1000;
      await r.poll(); // A fails again, forgotten, well inside 15 minutes
      assert.equal(r.deferredCount, 1, 'A went straight to the retry list');
      await r.poll();
      assert.equal(s.errs?.A?.err, 'invalid_request', 'and was refused');
      assert.equal(s.errs?.B, undefined, 'B keeps its window');
      assert.equal(s.queue.has('B'), true);
      await r.stop();
    });

    it('a SET issued more than retryWindowMs ago is refused at its first failure, and applied later from the list', async () => {
      let t = Date.now();
      let ready = false;
      const applied = [];
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t });
      r.onSessionRevoked((e) => {
        if (!ready) throw notYet();
        applied.push(e.jti);
      }).onError(() => {});
      await r.start();
      await settle();
      const s = stream(r);
      s.queue.set('old', await signSet(s, { iat: Math.floor(Date.now() / 1000) - 3600, sub_id: alice(), events: { [CAEP.SESSION_REVOKED]: {} } }));
      await r.poll(); // never seen before, and fails: no fresh window for a SET issued an hour ago
      assert.equal(r.deferredCount, 1, 'listed at once');
      await r.poll();
      assert.equal(s.errs?.old?.err, 'invalid_request', 'refused at once');
      ready = true;
      t += 1000;
      await r.poll();
      assert.equal(r.deferredCount, 0);
      assert.equal(applied.length, 1, 'applied from the list');
      await r.stop();
    });

    it('what a handler recorded when the event went on the list is handed back to it on every re-apply', async () => {
      let t = 0;
      const seen = [];
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 0 });
      let n = 0;
      r.onSessionRevoked((e) => {
        n += 1;
        if (e.deferred) seen.push(e.captured);
        throw Object.assign(notYet(), { capture: { first: n } });
      }).onError(() => {});
      await r.start();
      await settle();
      const s = stream(r);
      s.queue.set('c', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      await r.poll();
      await r.poll();
      await r.poll();
      assert.deepEqual(seen, [{ first: 1 }, { first: 1 }], 'the capture from when it was listed, each time');
      await r.stop();
    });

    it('a handler that had no capture when the event was listed gets the first one a re-apply reports, and keeps it', async () => {
      let t = 0;
      const seen = [];
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 0 });
      let n = 0;
      r.onSessionRevoked((e) => {
        n += 1;
        if (e.deferred) seen.push(e.captured);
        throw n === 1 ? notYet() : Object.assign(notYet(), { capture: { at: n } });
      }).onError(() => {});
      await r.start();
      await settle();
      const s = stream(r);
      s.queue.set('d', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      await r.poll(); // listed, with no capture
      await r.poll(); // re-applied: reports { at: 2 }
      await r.poll();
      await r.poll();
      assert.deepEqual(seen, [undefined, { at: 2 }, { at: 2 }], 'the first capture reported, from then on');
      assert.equal(r.deferredCount, 1);
      await r.stop();
    });

    it('the default retry budget is 100 entries per call', async () => {
      let t = 0;
      let tries = 0;
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 0, maxEvents: 200 });
      r.onSessionRevoked(() => {
        tries += 1;
        throw notYet();
      }).onError(() => {});
      await r.start();
      await settle();
      const s = stream(r);
      for (let i = 0; i < 150; i++) s.queue.set(`b${i}`, await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      while (s.queue.size && r.deferredCount < 150) await r.poll();
      assert.equal(r.deferredCount, 150);
      tries = 0;
      await r.poll();
      assert.equal(tries, 100, 'one pass tries exactly 100');
      await r.stop();
    });

    it('re-applying the retry list keeps to a budget per call, in turn, and says so once', async () => {
      let t = 0;
      const errors = [];
      const tries = [];
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 0, retryBudget: 2 });
      r.onSessionRevoked((e) => {
        tries.push(e.jti);
        throw notYet();
      }).onError((err) => errors.push(err.code));
      await r.start();
      await settle();
      const s = stream(r);
      for (const j of ['a', 'b', 'c', 'd', 'e']) s.queue.set(j, await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      await r.poll();
      assert.equal(r.deferredCount, 5);
      tries.length = 0;
      await r.poll();
      const first = tries.splice(0);
      assert.equal(first.length, 2, 'one call tries exactly the budget');
      await r.poll();
      const second = tries.splice(0);
      assert.equal(second.length, 2);
      assert.equal(second.filter((j) => first.includes(j)).length, 0, 'the next call starts after them');
      assert.equal(errors.filter((c) => c === 'event_retry_budget').length, 1, 'logged once');
      await r.stop();
    });

    it('an event that stays on the list past retryListMaxAgeMs is dropped, and that is logged', async () => {
      let t = 0;
      const errors = [];
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t, retryWindowMs: 0, retryListMaxAgeMs: 1000 });
      r.onSessionRevoked(() => { throw notYet(); }).onError((err) => errors.push(err.code));
      await r.start();
      await settle();
      const s = stream(r);
      s.queue.set('a', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
      await r.poll();
      assert.equal(r.deferredCount, 1);
      t = 999;
      await r.poll();
      assert.equal(r.deferredCount, 1);
      t = 1000;
      await r.poll();
      assert.equal(r.deferredCount, 0);
      assert.ok(errors.includes('event_retry_expired'));
      await r.stop();
    });

    it('receiveSet(): rejects with a retryable error within the window, a redelivery is no replay, then it is deferred and applied again', async () => {
      let t = 0;
      let ready = false;
      const applied = [];
      const errors = [];
      const r = await receiver({ pollIntervalMs: 60_000, now: () => t });
      r.onSessionRevoked((e) => {
        if (!ready) throw notYet();
        applied.push(e.jti);
      }).onError((err) => errors.push(err.code));
      await r.start();
      await settle();
      const s = stream(r);
      const token = await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice());
      for (let i = 0; i < 6; i++) {
        await assert.rejects(r.receiveSet(token), (e) => e.retryable === true && e.code === 'event_not_applied');
        t += 60_000;
      }
      t = 15 * 60_000;
      const events = await r.receiveSet(token);
      assert.equal(events.length, 1, 'after the window: accepted, for the caller to acknowledge');
      assert.equal(r.deferredCount, 1);
      assert.deepEqual(errors, ['event_deferred']);
      ready = true;
      const other = await op.makeSet(s, CAEP.TOKEN_CLAIMS_CHANGE, {}, alice());
      await r.receiveSet(other);
      assert.equal(r.deferredCount, 0, 'applied again at the start of the next receive');
      assert.equal(applied.length, 1);
      await r.stop();
    });
  });

  it('reports a handler failure on the console when no onError is registered', async () => {
    const lines = [];
    const original = console.error;
    console.error = (...args) => lines.push(args.join(' '));
    try {
      const r = await receiver();
      r.onSessionRevoked(() => { throw new Error('boom'); });
      await r.start();
      await r.receiveSet(await op.makeSet(stream(r), CAEP.SESSION_REVOKED, {}, alice()));
      await r.stop();
    } finally {
      console.error = original;
    }
    assert.ok(lines.some((l) => /handler: boom/.test(l)), lines.join('\n'));
  });

  it('sends acknowledgements still owed when stopped', async () => {
    const r = await receiver({ pollIntervalMs: 60_000 });
    r.onSessionRevoked(() => {});
    await r.start();
    await settle(); // the poll start() kicks off, before this test drives poll() itself
    const s = stream(r);
    s.queue.set('j1', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
    await r.poll();
    await r.stop();
    assert.deepEqual(op.state.lastPoll.ack, ['j1']);
    assert.equal(op.state.lastPoll.maxEvents, 0);
    assert.equal(s.queue.size, 0);
  });

  it('never sends the access token to a poll endpoint off the transmitter, or to an http SSF URL', async () => {
    const seen = [];
    const fetch = (input, init) => { seen.push(String(input)); return op.fetch(input, init); };
    const r = await receiver({ fetch, pollIntervalMs: 60_000 });
    await r.start();
    await settle(); // the poll start() kicks off, before this test drives poll() itself
    r.stream.delivery.endpoint_url = 'https://evil.example/poll';
    await assert.rejects(r.poll(), (e) => e.code === 'untrusted_endpoint');
    r.stream.delivery.endpoint_url = `${op.issuer.replace('https:', 'http:')}/ssf/poll/x`;
    await assert.rejects(r.poll(), (e) => e.code === 'insecure_endpoint');
    // Parsed, not a prefix: a prefix check passes https://evil.example.com and https://evil.example@op.test.
    assert.ok(!seen.some((u) => {
      const url = new URL(u);
      return url.hostname === 'evil.example' || url.protocol !== 'https:';
    }));
    await r.stop();

    const httpJwks = async (input, init) => {
      const res = await op.fetch(input, init);
      if (!String(input).endsWith('/.well-known/ssf-configuration')) return res;
      return new Response(JSON.stringify({ ...(await res.json()), jwks_uri: 'http://op.test/jwks' }), { headers: { 'content-type': 'application/json' } });
    };
    clearDiscoveryCache();
    const r2 = await receiver({ fetch: httpJwks });
    await assert.rejects(r2.discover(), (e) => e.code === 'insecure_endpoint');
    await assert.rejects(new SSFReceiver({ transmitterIssuer: 'http://op.test' }).discover(), (e) => e.code === 'insecure_endpoint');
  });

  it('refuses a SET with more than one event, and a stream event about another stream', async () => {
    const r = await receiver();
    await r.start();
    const s = stream(r);
    const two = await signSet(s, { iat: Math.floor(Date.now() / 1000), sub_id: alice(),
      events: { [CAEP.SESSION_REVOKED]: {}, [CAEP.CREDENTIAL_CHANGE]: { credential_type: 'password', change_type: 'update' } } });
    await assert.rejects(r.receiveSet(two), /exactly one event/);
    const otherStream = await signSet(s, { iat: Math.floor(Date.now() / 1000), sub_id: { format: 'opaque', id: 'another-stream' },
      events: { [SSF.STREAM_UPDATED]: { status: 'disabled' } } });
    await assert.rejects(r.receiveSet(otherStream), /not about this stream/);
    assert.equal(r.stream.status, 'enabled');
    const notOpaque = await signSet(s, { iat: Math.floor(Date.now() / 1000), sub_id: alice(), events: { [SSF.VERIFICATION]: { state: 'x' } } });
    await assert.rejects(r.receiveSet(notOpaque), /not about this stream/);
    await r.stop();
  });

  it('never acknowledges a SET whose handler is still running when another poll receives it', async () => {
    let release;
    const gate = new Promise((r) => { release = r; });
    let calls = 0;
    const r = await receiver({ pollIntervalMs: 60_000 });
    r.onSessionRevoked(async () => {
      calls += 1;
      if (calls === 1) {
        await gate;
        throw new Error('storage unavailable');
      }
    }).onError(() => {});
    await r.start();
    await settle();
    const s = stream(r);
    s.queue.set('j1', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
    const first = r.poll();
    await new Promise((res) => setTimeout(res, 20));
    const second = r.poll();
    r.pollNow();
    // Long enough for an overlapping poll to receive j1 again while its first handling is still running.
    await new Promise((res) => setTimeout(res, 20));
    release();
    await Promise.all([first, second]);
    assert.equal(s.queue.has('j1'), true, 'not acknowledged: its handler failed');
    await r.poll();
    assert.equal(calls, 2, 'redelivered and handled');
    await r.poll();
    assert.equal(s.queue.size, 0, 'acknowledged once handled');
    await r.stop();
  });

  it('pollNow() during a poll does not start a second poll loop', async () => {
    let polls = 0;
    // Each poll takes 30 ms, so the pollNow() calls below land while one is in flight.
    const fetch = async (input, init) => {
      if (String(input).includes('/ssf/poll/')) {
        polls += 1;
        await new Promise((res) => setTimeout(res, 30));
      }
      return op.fetch(input, init);
    };
    const r = await receiver({ fetch, pollIntervalMs: 100 });
    await r.start();
    for (let i = 0; i < 5; i++) {
      await new Promise((res) => setTimeout(res, 10));
      r.pollNow();
      await new Promise((res) => setTimeout(res, 120));
    }
    polls = 0;
    await new Promise((res) => setTimeout(res, 1000));
    await r.stop();
    // One loop: a poll every 100 ms plus 30 ms for the request, about 8 a second.
    assert.ok(polls <= 10, `one poll loop, not ${polls} polls a second`);
  });

  it('never reports a SET it could not check for a passing reason, however many polls that takes', async () => {
    let failJwks = 8;
    const fetch = (input, init) => {
      if (String(input).endsWith('/jwks') && failJwks-- > 0) return Promise.reject(new TypeError('fetch failed: network down'));
      return op.fetch(input, init);
    };
    const got = [];
    const r = await receiver({ fetch, pollIntervalMs: 60_000, maxDeliveryAttempts: 2 });
    r.onSessionRevoked((e) => got.push(e.jti)).onError(() => {});
    await r.start();
    await settle();
    const s = stream(r);
    s.queue.set('j1', await op.makeSet(s, CAEP.SESSION_REVOKED, {}, alice()));
    for (let i = 0; i < 8; i++) await r.poll();
    assert.equal(s.errs, undefined, 'not reported to the transmitter');
    assert.equal(got.length, 0);
    await r.poll();
    assert.equal(got.length, 1, 'handled once the keys can be fetched');
    await r.stop();
  });

  it('catches a rejection from an async onError handler', async () => {
    const unhandled = [];
    const onUnhandled = (err) => unhandled.push(err);
    process.on('unhandledRejection', onUnhandled);
    try {
      const r = await receiver();
      r.onSessionRevoked(() => { throw new Error('boom'); });
      r.onError(async () => { throw new Error('error handler failed'); });
      await r.start();
      await r.receiveSet(await op.makeSet(stream(r), CAEP.SESSION_REVOKED, {}, alice()));
      await new Promise((res) => setTimeout(res, 20));
      await r.stop();
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
    assert.deepEqual(unhandled, []);
  });

  it('validates SETs: signature, audience, typ, age, replay', async () => {
    const r = await receiver({ maxSetAgeSec: 600 });
    await r.start();
    const { privateKey } = await generateKeyPair('RS256');
    const forged = await new SignJWT({ jti: 'x', events: { [CAEP.SESSION_REVOKED]: {} } }).setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'secevent+jwt' })
      .setIssuer(op.issuer).setAudience(r.stream.aud).setIssuedAt().sign(privateKey);
    await assert.rejects(r.receiveSet(forged), (e) => e instanceof SETValidationError && e.code === 'invalid_key');
    await assert.rejects(r.receiveSet(await op.makeSet({ ...stream(r), aud: 'other' }, CAEP.SESSION_REVOKED, {}, Subject.opaque('x'))), (e) => e.code === 'invalid_audience');
    const old = await new SignJWT({ jti: randomUUID(), events: { [CAEP.SESSION_REVOKED]: {} } }).setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'secevent+jwt' })
      .setIssuer(op.issuer).setAudience(r.stream.aud).setIssuedAt(Math.floor(Date.now() / 1000) - 3600).sign(op.privateKey);
    await assert.rejects(r.receiveSet(old), /too old/);
    const wrongTyp = await new SignJWT({ jti: 'y', events: { [CAEP.SESSION_REVOKED]: {} } }).setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'JWT' })
      .setIssuer(op.issuer).setAudience(r.stream.aud).setIssuedAt().sign(op.privateKey);
    await assert.rejects(r.receiveSet(wrongTyp), /typ/);
    const set = await op.makeSet(stream(r), CAEP.CREDENTIAL_CHANGE, {}, Subject.opaque('x'));
    assert.equal((await r.receiveSet(set)).length, 1);
    assert.deepEqual(await r.receiveSet(set), []);
    r.stream = { ...r.stream, aud: undefined };
    await assert.rejects(r.receiveSet(await op.makeSet(stream(r), CAEP.SESSION_REVOKED, {}, Subject.opaque('x'))), /No expected SET audience/);
    await r.stop();
  });

  it('manages stream status', async () => {
    const r = await receiver();
    await r.start();
    assert.equal((await r.getStatus()).status, 'enabled');
    assert.equal((await r.updateStatus('paused')).status, 'paused');
    await r.stop();
  });

  /** The stub's fetch, with the poll endpoint answering `status` while `answer.status` is set. */
  function pollAnswering(answer) {
    const counts = { polls: 0 };
    const fetch = (input, init) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.includes('/ssf/poll')) {
        counts.polls += 1;
        if (answer.status) {
          return Promise.resolve(new Response(JSON.stringify({ error: 'invalid_token', error_description: 'token unknown, revoked or expired' }),
            { status: answer.status, headers: { 'content-type': 'application/json' } }));
        }
      }
      return op.fetch(input, init);
    };
    return { fetch, counts };
  }

  it('stops polling on a 401 from the transmitter and tells the application, once; resume() polls again with a new token', async () => {
    const answer = { status: 0 };
    const { fetch, counts } = pollAnswering(answer);
    const r = await receiver({ fetch, pollIntervalMs: 20 });
    const refusals = [];
    const errors = [];
    r.onUnauthorized((err, ctx) => refusals.push({ status: err.status, ...ctx }));
    r.onError((err, ctx) => errors.push(ctx));
    await r.start();
    await waitFor(() => counts.polls >= 2, 'polling');
    answer.status = 401;
    await waitFor(() => refusals.length === 1, 'the 401 reported');
    assert.equal(r.polling, false);
    assert.deepEqual(refusals[0], { status: 401, consecutive: 1 });
    assert.ok(errors.some((c) => c.phase === 'poll' && c.unauthorized === true));
    // No loop: the refused token is never sent again by itself.
    const after = counts.polls;
    await new Promise((res) => setTimeout(res, 200));
    assert.equal(counts.polls, after);
    assert.equal(refusals.length, 1);

    // A new token accepted: resume() polls at once, and a queued SET is delivered.
    answer.status = 0;
    const got = [];
    r.onEvent(CAEP.CREDENTIAL_CHANGE, (e) => got.push(e.name));
    stream(r).queue.set('j-after-401', await op.makeSet(stream(r), CAEP.CREDENTIAL_CHANGE, {}, Subject.opaque('x')));
    r.resume();
    assert.equal(r.polling, true);
    await waitFor(() => got.length === 1, 'a poll that succeeds after resume()');

    // A success resets the count; a new token refused straight after a resume() counts 2.
    answer.status = 401;
    await waitFor(() => refusals.length === 2, 'the second 401');
    assert.equal(refusals[1].consecutive, 1);
    r.resume();
    await waitFor(() => refusals.length === 3, 'the 401 after resume()');
    assert.equal(refusals[2].consecutive, 2);
    assert.equal(r.polling, false);
    await r.stop();
  });

  it('takes handlers.unauthorized from the configuration', async () => {
    const answer = { status: 401 };
    const { fetch } = pollAnswering(answer);
    const seen = [];
    const r = await receiver({ fetch, pollIntervalMs: 20, handlers: { unauthorized: (err) => seen.push(err.status), error: () => {} } });
    await r.start();
    await waitFor(() => seen.length === 1, 'handlers.unauthorized');
    assert.deepEqual(seen, [401]);
    await r.stop();
  });

  it('backs off after a failed poll, doubling up to maxPollBackoffMs, and goes back to the interval after a success', async () => {
    const answer = { status: 503 };
    const { fetch, counts } = pollAnswering(answer);
    const r = await receiver({ fetch, pollIntervalMs: 10, maxPollBackoffMs: 80 });
    const waits = [];
    const refusals = [];
    r.onError((err, ctx) => { if (ctx.phase === 'poll') waits.push(ctx.retryInMs); });
    r.onUnauthorized(() => refusals.push(1));
    await r.start();
    await waitFor(() => waits.length >= 5, 'five failed polls');
    assert.deepEqual(waits.slice(0, 5), [20, 40, 80, 80, 80]);
    answer.status = 0;
    const ok = counts.polls;
    await waitFor(() => counts.polls >= ok + 3, 'polls succeeding');
    answer.status = 503;
    const before = waits.length;
    await waitFor(() => waits.length >= before + 1, 'a failure after a success');
    assert.equal(waits[before], 20);
    assert.equal(refusals.length, 0);
    assert.equal(r.polling, true);
    await r.stop();
  });
});

describe('subjectMatches', () => {
  it('matches the RFC 9493 formats', () => {
    const id = { iss: 'https://op', sub: 'u1', email: 'A@x.com', email_verified: true, sid: 's9' };
    assert.ok(subjectMatches(Subject.issSub('https://op', 'u1'), id));
    assert.ok(!subjectMatches(Subject.issSub('https://other', 'u1'), id));
    assert.ok(subjectMatches(Subject.email('a@X.com'), id));
    assert.ok(subjectMatches(Subject.opaque('u1'), id));
    assert.ok(subjectMatches(Subject.aliases(Subject.email('no@x'), Subject.issSub('https://op', 'u1')), id));
    assert.ok(subjectMatches(Subject.complex({ user: Subject.issSub('https://op', 'u1'), session: Subject.opaque('s9') }), id));
    assert.ok(!subjectMatches(Subject.complex({ user: Subject.issSub('https://op', 'u1'), session: Subject.opaque('s1') }), id));
  });

  it('refuses subjects that could name somebody else', () => {
    const id = { iss: 'https://op', sub: 'u1', email: 'a@x.com', phone_number: '+15550100', sid: 's9' };
    // An email or phone number the OP did not verify identifies nobody (OIDC Core §5.7).
    assert.ok(!subjectMatches(Subject.email('a@x.com'), id));
    assert.ok(!subjectMatches(Subject.phone('+15550100'), id));
    assert.ok(!subjectMatches(Subject.account('acct:a@x.com'), id));
    assert.ok(subjectMatches(Subject.phone('+15550100'), { ...id, phone_number_verified: true }));
    // A session-scoped event matches only an identity holding that session.
    const sessionEvent = Subject.complex({ user: Subject.issSub('https://op', 'u1'), session: Subject.opaque('s9') });
    assert.ok(!subjectMatches(sessionEvent, { ...id, sid: undefined }));
    // An opaque id must be a string, and a top-level one is a subject, not a session.
    assert.ok(!subjectMatches({ format: 'opaque' }, { sub: 'u1' }));
    assert.ok(!subjectMatches({ format: 'opaque' }, { iss: 'https://op', sub: undefined }));
    assert.ok(!subjectMatches(Subject.opaque('s9'), id));
    assert.ok(!subjectMatches(Subject.complex({ user: Subject.issSub('https://op', 'u1'), session: { format: 'opaque' } }), id));
  });
});

describe('security review fixes (client)', () => {
  // Rewrites one endpoint's JSON answer.
  const rewrite = (path, change) => async (input, init) => {
    const res = await op.fetch(input, init);
    if (new URL(String(input)).pathname !== path || !res.ok) return res;
    const body = change(await res.json());
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status: res.status, headers: { 'content-type': 'application/json' } });
  };

  it('refuses a refreshed ID token whose aud or azp changed (OIDC Core §12.2)', async () => {
    let swap = false;
    const fetch = async (input, init) => {
      const res = await op.fetch(input, init);
      if (!swap || !String(input).endsWith('/token')) return res;
      const body = await res.json();
      body.id_token = await new SignJWT({ sub: 'alice', azp: op.clientId, auth_time: Math.floor(Date.now() / 1000),
        at_hash: createHash('sha256').update(body.access_token).digest().subarray(0, 16).toString('base64url') })
        .setProtectedHeader({ alg: 'RS256', kid: 'k1' }).setIssuer(op.issuer).setAudience([op.clientId, 'another-api'])
        .setIssuedAt().setExpirationTime('5m').sign(op.privateKey);
      return new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });
    };
    const client = await newClient({ fetch });
    const tokens = await signIn(client);
    swap = true;
    await assert.rejects(client.refresh(tokens), (e) => e.code === 'invalid_id_token' && /(azp|aud) changed/.test(e.message));
  });

  it('refuses an ID token from a refresh with no previous claims to hold it to', async () => {
    const client = await newClient();
    const tokens = await signIn(client);
    await assert.rejects(client.refresh(tokens.refresh_token), (e) => e.code === 'invalid_id_token' && /previousClaims/.test(e.message));
    const again = await signIn(client);
    assert.equal((await client.refresh(again.refresh_token, { previousClaims: again.claims })).claims.sub, 'alice');
  });

  it('refuses a Bearer token when DPoP is on, and never refreshes DPoP-bound tokens into Bearer ones', async () => {
    let downgrade = false;
    const fetch = rewrite('/token', (b) => (downgrade ? { ...b, token_type: 'Bearer' } : b));
    const client = await newClient({ dpop: true, fetch });
    const tokens = await signIn(client);
    downgrade = true;
    await assert.rejects(client.refresh(tokens), (e) => e.code === 'dpop_downgrade');
    await assert.rejects(signIn(client), (e) => e.code === 'dpop_downgrade');
    const lenient = await newClient({ dpop: true, requireDpop: false, fetch });
    const signedIn = await signIn(lenient);
    assert.equal(signedIn.token_type, 'Bearer');
  });

  it('checks the UserInfo sub against the ID token by default, and refuses a non-object answer', async () => {
    let mode = 'other';
    const fetch = rewrite('/userinfo', (b) => (mode === 'other' ? { ...b, sub: 'mallory' } : 'null'));
    const client = await newClient({ fetch });
    const tokens = await signIn(client);
    await assert.rejects(client.userinfo(tokens), (e) => e.code === 'sub_mismatch');
    await assert.rejects(client.userinfo(tokens.access_token), (e) => e.code === 'sub_mismatch' && /expectedSub/.test(e.message));
    mode = 'null';
    await assert.rejects(client.userinfo(tokens), (e) => e.code === 'invalid_userinfo');
  });

  it('requires TLS for registration, registration management and a per-request logout redirect', async () => {
    await assert.rejects(registerClient({ registration_endpoint: 'http://op.example/register' }, { redirect_uris: [REDIRECT] }),
      (e) => e.code === 'insecure_endpoint');
    const { readClientRegistration } = await import('../src/index.js');
    await assert.rejects(readClientRegistration({ registration_client_uri: 'http://op.example/reg/1', registration_access_token: 'rat' }),
      (e) => e.code === 'insecure_endpoint');
    const client = await newClient();
    await assert.rejects(client.createEndSessionRequest({ postLogoutRedirectUri: 'http://evil.example/' }), (e) => e.code === 'insecure_redirect_uri');
  });

  it('builds a TokenSet without letting the response set its prototype, claims or expiry', async () => {
    const { TokenSet } = await import('../src/index.js');
    const ts = new TokenSet(JSON.parse('{"access_token":"a","token_type":"Bearer","__proto__":{"polluted":true},"claims":{"sub":"evil"},"expires_in":60}'));
    assert.ok(ts instanceof TokenSet);
    assert.equal(typeof ts.isExpired, 'function');
    assert.equal(ts.polluted, undefined);
    assert.equal(ts.claims, undefined);
    const client = await newClient({ fetch: rewrite('/token', (b) => ({ ...b, expires_at: 1, issued_at: 1 })) });
    const tokens = await signIn(client);
    assert.ok(tokens.expires_at > Math.floor(Date.now() / 1000), 'expires_at comes from expires_in, not the response');
  });

  it('keeps AccountManager tokens in memory without DPoP, and warns about a persistent store without it', async () => {
    const warnings = [];
    const original = console.warn;
    console.warn = (...args) => warnings.push(args.join(' '));
    try {
      const storage = new Map();
      const fakeStorage = { getItem: (k) => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, v), removeItem: (k) => storage.delete(k),
        key: (i) => [...storage.keys()][i] ?? null, get length() { return storage.size; } };
      const { WebStorageTokenStore } = await import('../src/index.js');
      new AccountManager(await newClient(), { store: new WebStorageTokenStore({ storage: fakeStorage }), broadcast: false });
      assert.equal(warnings.length, 1);
      new AccountManager(await newClient({ dpop: true }), { store: new WebStorageTokenStore({ storage: fakeStorage }), broadcast: false });
      new AccountManager(await newClient(), { store: new MemoryTokenStore(), broadcast: false });
      assert.equal(warnings.length, 1);
    } finally {
      console.warn = original;
    }
  });

  it('a delete waits for a refresh in flight, so the refresh cannot write the tokens back', async () => {
    let release;
    const gate = new Promise((r) => { release = r; });
    let hold = false;
    const fetch = async (input, init) => {
      if (hold && String(input).endsWith('/token')) await gate;
      return op.fetch(input, init);
    };
    const client = await newClient({ fetch });
    const tm = new TokenManager(client, { autoRefresh: false });
    await tm.set('u', await signIn(client), { schedule: false });
    hold = true;
    const refreshing = tm.refresh('u').catch(() => {});
    await new Promise((r) => setTimeout(r, 10));
    const deleting = tm.delete('u');
    release();
    await Promise.all([refreshing, deleting]);
    assert.equal(await tm.get('u'), undefined);
    tm.close();
  });
});

describe('second security review fixes (client)', () => {
  it('refuses extraParams that would replace the parameters the client sets, and passes others through', async () => {
    const client = await newClient({ dpop: true });
    for (const name of ['response_type', 'code_challenge_method', 'redirect_uri', 'state', 'dpop_jkt']) {
      await assert.rejects(client.createAuthorizationRequest({ extraParams: { [name]: 'x' } }), (e) => e instanceof TypeError && e.message.includes(name));
    }
    const claims = JSON.stringify({ id_token: { email: null } });
    await client.createAuthorizationRequest({ extraParams: { claims } });
    assert.equal(op.state.par.size ? [...op.state.par.values()].pop().get('claims') : op.state.lastAuthorize?.get('claims'), claims);
  });

  it('keeps TokenSet methods whatever the response contains, and never decodes an unverified ID token', async () => {
    const { TokenSet } = await import('../src/index.js');
    const ts = new TokenSet({ access_token: 'a', token_type: 'Bearer', expires_in: 60, isExpired: true, toJSON: 'x', expiresIn: 1 });
    assert.equal(ts.isExpired(), false);
    assert.equal(typeof ts.toJSON(), 'object');
    const client = await newClient();
    const signedIn = await signIn(client);
    const stored = TokenSet.from({ ...signedIn.toStorable(), claims: undefined });
    assert.equal(stored.claims, undefined, 'the id_token is not decoded without validation');
    await assert.rejects(client.userinfo(stored), (e) => e.code === 'sub_mismatch');
  });

  it('keeps the authorization server\'s and a resource server\'s DPoP nonces apart on one origin', async () => {
    const client = await newClient({ dpop: true });
    op.state.requireNonce = { token: true, resource: true };
    op.state.nonces = { token: 'n-token', resource: 'n-resource' };
    const tokens = await signIn(client);
    await client.userinfo(tokens);
    const before = op.state.tokenCalls;
    await client.refresh(tokens);
    assert.equal(op.state.tokenCalls - before, 1, 'the refresh presents the token endpoint\'s nonce, with no retry');
  });

  it('reports a failing listener without rethrowing it', async () => {
    const { Emitter } = await import('../src/index.js');
    const lines = [];
    const original = console.error;
    console.error = (...args) => lines.push(args.join(' '));
    const uncaught = [];
    const onUncaught = (err) => uncaught.push(err);
    process.on('uncaughtException', onUncaught);
    try {
      const e = new Emitter();
      const seen = [];
      e.on('x', () => { throw new Error('first'); });
      e.on('x', async () => { throw new Error('second'); });
      e.on('x', () => seen.push('third'));
      e.emit('x');
      await new Promise((res) => setTimeout(res, 10));
      assert.deepEqual(seen, ['third']);
    } finally {
      console.error = original;
      process.off('uncaughtException', onUncaught);
    }
    assert.deepEqual(uncaught, []);
    assert.equal(lines.length, 2);
  });
});

describe('browser compatibility', () => {
  it('the library imports no Node.js built-ins', async () => {
    const { readdir, readFile } = await import('node:fs/promises');
    const { join } = await import('node:path');
    const root = new URL('../src/', import.meta.url).pathname;
    for (const dir of ['', 'caep/']) {
      for (const f of await readdir(join(root, dir))) {
        if (!f.endsWith('.js')) continue;
        const text = await readFile(join(root, dir, f), 'utf8');
        assert.doesNotMatch(text, /from ['"]node:|require\(|\bBuffer\b|\bprocess\./, join(dir, f));
      }
    }
  });
});

describe('DPoP with every algorithm (iya-sts outbound)', () => {
  for (const alg of DPOP_ALGS) {
    it(`signs in with a ${alg} DPoP key when the provider lists ${alg}`, async () => {
      const provider = await createStubProvider({ metadataOverride: { dpop_signing_alg_values_supported: [alg] } });
      const client = await OIDCClient.discover({ issuer: provider.issuer, clientId: provider.clientId, redirectUri: REDIRECT, fetch: provider.fetch, transactionStore: memoryStore(), dpop: true });
      assert.equal(client.dpopKey.alg, alg);
      assert.equal(client.dpopKey.extractable, !['ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512', 'RS256', 'RS384', 'RS512', 'EdDSA'].includes(alg));
      const { url } = await client.createAuthorizationRequest();
      const tokens = await client.callback(provider.authorize(url, 'alice'));
      assert.equal(tokens.token_type, 'DPoP');
      assert.ok(provider.state.dpopAlgs.every((a) => a === alg));
    });
  }

  it('checks dpop.alg (and a given key) against what the library creates and what the provider lists', async () => {
    const provider = await createStubProvider({ metadataOverride: { dpop_signing_alg_values_supported: ['ES256', 'ML-DSA-65'] } });
    const make = (dpop) => OIDCClient.discover({ issuer: provider.issuer, clientId: provider.clientId, redirectUri: REDIRECT, fetch: provider.fetch, transactionStore: memoryStore(), dpop });
    assert.equal((await make({ alg: 'ML-DSA-65' })).dpopKey.alg, 'ML-DSA-65');
    await assert.rejects(make({ alg: 'PS256' }), /does not accept DPoP proofs signed PS256/);
    await assert.rejects(make({ alg: 'HS256' }), /not a DPoP algorithm this library creates/);
    await assert.rejects(make({ alg: 'Ed448' }), /rcbj\/iya-sts#2708/);
    await assert.rejects(make({ key: await DPoPKey.create({ alg: 'ES384' }) }), /does not accept DPoP proofs signed ES384/);
    await assert.rejects(DPoPKey.create({ alg: 'Ed448' }), /rcbj\/iya-sts#2708/);
  });

  it('keeps a byte-held key (ML-DSA-44) in Web Storage and reloads the same thumbprint; it is extractable', async () => {
    const data = new Map();
    const storage = { getItem: (k) => data.get(k) ?? null, setItem: (k, v) => data.set(k, v), removeItem: (k) => data.delete(k) };
    const key = await DPoPKey.loadOrCreate(new WebStorageKeyStore({ storage, key: 'd' }), { alg: 'ML-DSA-44' });
    const again = await DPoPKey.loadOrCreate(new WebStorageKeyStore({ storage, key: 'd' }), { alg: 'ML-DSA-44' });
    assert.equal(again.thumbprint, key.thumbprint);
    assert.equal(again.extractable, true);
    const mem = new MemoryKeyStore();
    const k2 = await DPoPKey.loadOrCreate(mem, { alg: 'ML-DSA-87-Ed448' });
    assert.equal((await DPoPKey.loadOrCreate(mem, { alg: 'ML-DSA-87-Ed448' })).thumbprint, k2.thumbprint);
  });
});

describe('encrypted ID tokens and UserInfo (nested JWT: signed, then encrypted)', () => {
  const signInWith = async (provider, extra) => {
    const client = await OIDCClient.discover({ issuer: provider.issuer, clientId: provider.clientId, redirectUri: REDIRECT, fetch: provider.fetch, transactionStore: memoryStore(), ...extra });
    const { url } = await client.createAuthorizationRequest();
    return { client, tokens: await client.callback(provider.authorize(url, 'alice')) };
  };

  for (const alg of ['RSA-OAEP-256', 'ECDH-ES', 'ECDH-ES+A256KW', 'ML-KEM-768', 'ML-KEM-1024+A256KW']) {
    it(`decrypts, then verifies, an ID token and a UserInfo response encrypted with ${alg}`, async () => {
      const { privateJwk, publicJwk } = await generateEncryptionKey(alg);
      const provider = await createStubProvider({ encryptTo: { jwk: publicJwk, alg, enc: 'A256GCM' } });
      const { client, tokens } = await signInWith(provider, { decryptionKeys: [privateJwk] });
      assert.equal(tokens.id_token.split('.').length, 5);
      assert.equal(tokens.claims.sub, 'alice');
      assert.equal((await client.userinfo(tokens)).email, 'alice@example.com');
      assert.equal(JSON.stringify(client.config).includes(privateJwk.d ?? privateJwk.priv), false);
    });
  }

  it('refuses an encrypted ID token without decryption keys, with the wrong key, or unsigned inside', async () => {
    const { privateJwk, publicJwk } = await generateEncryptionKey('ML-KEM-768');
    const other = (await generateEncryptionKey('ML-KEM-768')).privateJwk;
    const provider = await createStubProvider({ encryptTo: { jwk: publicJwk, alg: 'ML-KEM-768', enc: 'A256GCM' } });
    await assert.rejects(signInWith(provider, {}), (e) => e.code === 'invalid_id_token' && /no decryptionKeys/.test(e.message));
    await assert.rejects(signInWith(provider, { decryptionKeys: [{ ...other, kid: publicJwk.kid }] }), (e) => e.message === JWE_DECRYPT_FAILED);
    const unsigned = await createStubProvider({ encryptTo: { jwk: publicJwk, alg: 'ML-KEM-768', enc: 'A256GCM', inner: JSON.stringify({ iss: 'https://op.test', sub: 'alice', aud: 'spa' }) } });
    await assert.rejects(signInWith(unsigned, { decryptionKeys: [privateJwk] }), (e) => e.code === 'invalid_id_token' && /not signed inside/.test(e.message));
    const none = `${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from('{"sub":"alice"}').toString('base64url')}.`;
    const noneProvider = await createStubProvider({ encryptTo: { jwk: publicJwk, alg: 'ML-KEM-768', enc: 'A256GCM', inner: none } });
    await assert.rejects(signInWith(noneProvider, { decryptionKeys: [privateJwk] }), (e) => /not signed inside/.test(e.message));
  });

  it('accepts CBC content encryption only with allowCbcJwe', async () => {
    const { privateJwk, publicJwk } = await generateEncryptionKey('RSA-OAEP-256');
    const provider = await createStubProvider({ encryptTo: { jwk: publicJwk, alg: 'RSA-OAEP-256', enc: 'A128CBC-HS256' } });
    await assert.rejects(signInWith(provider, { decryptionKeys: [privateJwk] }), (e) => e.code === 'jwe_not_supported' && /allowCbc/.test(e.message));
    const { tokens } = await signInWith(provider, { decryptionKeys: [privateJwk], allowCbcJwe: true });
    assert.equal(tokens.claims.sub, 'alice');
  });
});

describe('token cache with a provider: lifetimes, refresh races, signals, DPoP modes, redaction', () => {
  const managers = [];
  afterEach(() => { for (const m of managers.splice(0)) m.close(); });
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  /** Two "processes" over one backing map, with one key between them. */
  const twoStores = () => {
    const map = new Map();
    const cacheKeyProvider = new RandomCacheKeyProvider();
    return [new MemoryTokenStore({ map, cacheKeyProvider }), new MemoryTokenStore({ map, cacheKeyProvider }), map];
  };
  /** A fetch that holds the next refresh_token request until `release()`; `before()` runs first. */
  const holdingRefresh = (before) => {
    let release;
    const held = new Promise((r) => { release = r; });
    let reached;
    const atRefresh = new Promise((r) => { reached = r; });
    let armed = false;
    const fetch = async (input, init) => {
      if (armed && String(input).endsWith('/token') && String(init?.body ?? '').includes('grant_type=refresh_token')) {
        armed = false;
        reached();
        await held;
        await before?.();
      }
      return op.fetch(input, init);
    };
    return { fetch, arm: () => { armed = true; }, release: () => release(), atRefresh };
  };

  it('defaults: an idle or too-old entry is removed at the read; 0 turns each off', async () => {
    const client = await newClient();
    const idle = new TokenManager(client, { autoRefresh: false, idleTimeout: 40 });
    managers.push(idle);
    await idle.set('s', await signIn(client));
    const gone = onceEvent(idle, 'lifetime');
    await sleep(60);
    assert.equal(await idle.get('s'), undefined);
    assert.deepEqual(await gone, ['s', 'idle']);

    const old = new TokenManager(client, { autoRefresh: false, idleTimeout: 0, absoluteLifetime: 40 });
    managers.push(old);
    await old.set('s', await signIn(client));
    await sleep(60);
    await assert.rejects(old.getTokenSet('s'), (e) => e.code === 'no_tokens');

    const off = new TokenManager(client, { autoRefresh: false, idleTimeout: 0, absoluteLifetime: 0 });
    managers.push(off);
    await off.set('s', await signIn(client));
    await sleep(60);
    assert.ok(await off.get('s'));
    assert.throws(() => new TokenManager(client, { idleTimeout: -1 }), /idleTimeout/);
  });

  it('a refresh keeps the absolute lifetime of the sign-in; lastUsedAt is written back at most once a minute', async () => {
    const client = await newClient();
    const store = new MemoryTokenStore();
    const tm = new TokenManager(client, { store, autoRefresh: false });
    managers.push(tm);
    await tm.set('s', await signIn(client));
    const signedIn = await store.getEntry('s');
    await tm.getTokenSet('s', { forceRefresh: true });
    const refreshed = await store.getEntry('s');
    assert.equal(refreshed.createdAt, signedIn.createdAt);
    assert.equal(refreshed.version.split('.')[0], signedIn.version.split('.')[0], 'the same entry, the same generation');
    assert.ok(Number(refreshed.version.split('.')[1]) > Number(signedIn.version.split('.')[1]));
    await tm.get('s');
    assert.equal((await store.getEntry('s')).version, refreshed.version, 'a read within the minute writes nothing');
    await store.compareAndSet('s', refreshed.version, refreshed.value, { createdAt: refreshed.createdAt, lastUsedAt: Date.now() - 61_000 });
    await tm.get('s');
    assert.ok(Date.now() - (await store.getEntry('s')).lastUsedAt < 5000);
  });

  it('single-flight: barrier-started callers share one refresh, round after round, across two managers on one store', async () => {
    const client = await newClient();
    const [a, b] = twoStores();
    const one = new TokenManager(client, { store: a, autoRefresh: false });
    const two = new TokenManager(client, { store: b, autoRefresh: false });
    managers.push(one, two);
    await one.set('s', await signIn(client));
    for (let round = 0; round < 10; round++) {
      const before = op.state.tokenCalls;
      let go;
      const gate = new Promise((r) => { go = r; });
      const callers = Array.from({ length: 12 }, (_, i) => gate.then(() => (i % 2 ? one : two).refresh('s')));
      go();
      const results = await Promise.all(callers);
      assert.equal(op.state.tokenCalls - before, 1, `round ${round}: one token request`);
      assert.equal(new Set(results.map((r) => r.access_token)).size, 1);
      assert.equal((await two.get('s')).refresh_token, results[0].refresh_token);
    }
  });

  it('a sign-out racing a refresh wins: the refreshed tokens are not written back, and are revoked', async () => {
    const h = holdingRefresh();
    const client = await newClient({ fetch: h.fetch });
    const [a, b] = twoStores();
    const tm = new TokenManager(client, { store: a, autoRefresh: false });
    managers.push(tm);
    await tm.set('s', await signIn(client));
    h.arm();
    const refreshing = tm.refresh('s');
    await h.atRefresh;
    await b.deleteAsync('s'); // another process signs out while the request is out
    h.release();
    await assert.rejects(refreshing, (e) => e.code === 'no_tokens');
    assert.equal(await a.getAsync('s'), undefined, 'not resurrected');
    assert.equal(op.state.refreshTokens.size, 0, 'the refreshed refresh token was revoked');
  });

  it('a refresh started before a sign-out and a new sign-in in another process leaves the new sign-in alone', async () => {
    const h = holdingRefresh();
    const client = await newClient({ fetch: h.fetch });
    const [a, b] = twoStores();
    const tm = new TokenManager(client, { store: a, autoRefresh: false });
    const other = new TokenManager(await newClient(), { store: b, autoRefresh: false });
    managers.push(tm, other);
    await tm.set('s', await signIn(client));
    h.arm();
    const refreshing = tm.refresh('s');
    await h.atRefresh;
    await b.deleteAsync('s'); // another tab signs out ...
    const fresh = await other.set('s', await signIn(client)); // ... and in again, at once
    h.release();
    const got = await refreshing;
    assert.equal(got.refresh_token, fresh.refresh_token, 'the refresh answers the new sign-in');
    const kept = await b.getAsync('s');
    assert.equal(kept.refresh_token, fresh.refresh_token, 'the new entry is untouched');
    assert.equal(kept.access_token, fresh.access_token);
  });

  it('a touch racing a refresh does not lose the refreshed tokens', async () => {
    let store;
    const h = holdingRefresh(async () => {
      const e = await store.getEntry('s');
      await store.compareAndSet('s', e.version, e.value, { createdAt: e.createdAt, lastUsedAt: Date.now() });
    });
    const client = await newClient({ fetch: h.fetch });
    store = new MemoryTokenStore();
    const tm = new TokenManager(client, { store, autoRefresh: false });
    managers.push(tm);
    const first = await tm.set('s', await signIn(client));
    h.arm();
    const p = tm.refresh('s');
    h.release();
    const next = await p;
    assert.notEqual(next.refresh_token, first.refresh_token);
    assert.equal((await store.getAsync('s')).refresh_token, next.refresh_token);
  });

  it('invalid_grant after another process rotated the refresh token: its tokens are used, nothing is dropped', async () => {
    let other;
    let rotated;
    const h = holdingRefresh(async () => {
      // "Process B" refreshes with the same refresh token first and writes its result.
      const e = await other.store.getEntry('s');
      rotated = await other.client.refresh(TokenSet.from(e.value));
      await other.store.compareAndSet('s', e.version, rotated.toStorable(), { createdAt: e.createdAt });
    });
    const client = await newClient({ fetch: h.fetch });
    const [a, b] = twoStores();
    other = { client: await newClient(), store: b };
    const tm = new TokenManager(client, { store: a, autoRefresh: false });
    managers.push(tm);
    await tm.set('s', await signIn(client));
    h.arm();
    const p = tm.refresh('s');
    h.release();
    const got = await p;
    assert.equal(got.refresh_token, rotated.refresh_token);
    assert.equal((await a.getAsync('s')).refresh_token, rotated.refresh_token, 'kept, not dropped');
  });

  it('invalid_grant with nobody else\'s rotation drops the entry (signed out)', async () => {
    const client = await newClient();
    const store = new MemoryTokenStore();
    const tm = new TokenManager(client, { store, autoRefresh: false });
    managers.push(tm);
    const ts = await tm.set('s', await signIn(client));
    await client.revoke(ts.refresh_token, 'refresh_token');
    await assert.rejects(tm.refresh('s'), (e) => e.error === 'invalid_grant');
    assert.equal(await store.getAsync('s'), undefined);
  });

  it('the default path needs no key provider, no IndexedDB and no receiver, and keeps DPoP off', async () => {
    const client = await newClient();
    assert.equal(client.dpopKey, undefined, 'DPoP stays off by default even where the OP offers it');
    const tm = new TokenManager(client, { autoRefresh: false });
    managers.push(tm);
    await tm.set('s', await signIn(client));
    assert.equal((await tm.getTokenSet('s', { forceRefresh: true })).token_type, 'Bearer');
  });

  it('dpop "auto" is on only where the provider advertises DPoP; "always" is always on', async () => {
    assert.ok((await newClient({ dpop: 'auto' })).dpopKey);
    assert.ok((await newClient({ dpop: { mode: 'auto' } })).dpopKey);
    assert.ok((await newClient({ dpop: 'always' })).dpopKey);
    assert.equal((await newClient({ dpop: 'never' })).dpopKey, undefined);
    op = await createStubProvider({ metadataOverride: { dpop_signing_alg_values_supported: undefined } });
    clearDiscoveryCache();
    const auto = await newClient({ dpop: 'auto' });
    assert.equal(auto.dpopKey, undefined);
    assert.equal((await signIn(auto)).token_type, 'Bearer');
    assert.ok((await newClient({ dpop: 'always' })).dpopKey);
  });

  describe('Shared Signals revoke through the store', () => {
    const tab = async (client, shared, opts = {}) => {
      const m = new AccountManager(client, { store: shared, tabStore: new MemoryTokenStore(), broadcast: false, ...opts });
      managers.push(m);
      return m.init();
    };
    const add = async (accounts, sub) => {
      const { url } = await accounts.addAccount();
      return accounts.handleCallback(op.authorize(url, sub));
    };
    /** Stands in for an SSFReceiver: keeps the handlers and delivers events to them. */
    const fakeReceiver = () => {
      const handlers = new Map();
      return {
        onEvent(type, fn) { (handlers.get(type) ?? handlers.set(type, []).get(type)).push(fn); return this; },
        async deliver(type, subject, extra = {}) {
          for (const fn of handlers.get(type) ?? []) await fn({ type, name: type.slice(type.lastIndexOf('/') + 1), subject, ...extra });
        },
        types: () => [...handlers.keys()].sort(),
      };
    };

    it('nothing is registered unless the application gives the receiver the accounts', async () => {
      const calls = [];
      const accounts = { revokeOnSignals: (r) => calls.push(r) };
      const plain = new SSFReceiver({ transmitterIssuer: op.issuer, onEventReceived: null });
      assert.equal(calls.length, 0);
      const bound = new SSFReceiver({ transmitterIssuer: op.issuer, onEventReceived: null, accounts });
      assert.deepEqual(calls, [bound]);
      assert.notEqual(plain, bound);
      const r = fakeReceiver();
      const m = await tab(await newClient(), new MemoryTokenStore());
      m.revokeOnSignals(r);
      assert.deepEqual(r.types(), Object.keys(SIGNAL_REVOCATIONS).sort());
    });

    it('each event removes exactly the accounts it names, seen by a second tab on the same store', async () => {
      const [shared, sharedTwo] = twoStores();
      const client = await newClient();
      const first = await tab(client, shared);
      const alice = await add(first, 'alice');
      const bob = await add(first, 'bob');
      const carol = await add(first, 'carol');
      const second = await tab(client, sharedTwo);
      const r = fakeReceiver();
      second.revokeOnSignals(r);
      const status = async (m, k) => { await m.init(); return m.get(k)?.status; };

      await r.deliver(CAEP.SESSION_REVOKED, Subject.complex({ user: Subject.issSub(op.issuer, 'alice'), session: Subject.opaque('another-sid') }));
      assert.equal(await status(first, alice.account.key), 'signed-in', 'another session of alice: nothing');
      await r.deliver(RISC.ACCOUNT_DISABLED, Subject.issSub('https://other-op.test', 'alice'));
      assert.equal(await status(first, alice.account.key), 'signed-in', 'another issuer: nothing');

      await r.deliver(CAEP.SESSION_REVOKED, Subject.complex({ user: Subject.issSub(op.issuer, 'alice'), session: Subject.opaque(alice.account.sid) }));
      assert.equal(await status(first, alice.account.key), 'ended');
      assert.equal(await shared.getAsync(alice.account.key), undefined, 'its tokens are gone from the shared store');
      assert.equal(await status(first, bob.account.key), 'signed-in');

      await r.deliver(CAEP.TOKEN_CLAIMS_CHANGE, Subject.issSub(op.issuer, 'bob'));
      assert.equal(await status(first, bob.account.key), 'tokens-missing');
      assert.equal(await shared.getAsync(bob.account.key), undefined);
      assert.ok(await shared.getAsync(carol.account.key), 'carol untouched');

      const outcomes = {
        [RISC.SESSIONS_REVOKED]: 'ended', [RISC.ACCOUNT_PURGED]: 'ended', [RISC.CREDENTIAL_COMPROMISE]: 'ended',
        [RISC.ACCOUNT_DISABLED]: 'ended', [CAEP.SESSION_REVOKED]: 'ended',
        // These do not end a session by themselves: only the cached tokens go.
        [RISC.IDENTIFIER_CHANGED]: 'tokens-missing', [CAEP.CREDENTIAL_CHANGE]: 'tokens-missing', [CAEP.TOKEN_CLAIMS_CHANGE]: 'tokens-missing',
      };
      for (const [type, expected] of Object.entries(outcomes)) {
        const store = new MemoryTokenStore();
        const m = await tab(client, store);
        const who = await add(m, 'dave');
        const other = await add(m, 'erin');
        const rr = fakeReceiver();
        m.revokeOnSignals(rr);
        await rr.deliver(type, Subject.issSub(op.issuer, 'dave'));
        assert.equal(m.get(who.account.key).status, expected, type);
        assert.equal(await store.getAsync(who.account.key), undefined, `${type}: the tokens are gone`);
        assert.equal(m.get(other.account.key).status, 'signed-in', type);
      }
    });

    it('an account-wide event with a complex subject ends the user\'s accounts whatever session it names', async () => {
      const client = await newClient();
      const m = await tab(client, new MemoryTokenStore());
      const one = await add(m, 'dave');
      const other = await add(m, 'erin');
      const rr = fakeReceiver();
      m.revokeOnSignals(rr);
      const complex = { format: 'complex', user: Subject.issSub(op.issuer, 'dave'), session: { format: 'opaque', id: 'some-other-session' } };
      await rr.deliver(RISC.ACCOUNT_DISABLED, complex);
      assert.equal(m.get(one.account.key).status, 'ended');
      assert.equal(m.get(other.account.key).status, 'signed-in');
      // session-revoked alone is narrowed to the session it names.
      const n = await tab(client, new MemoryTokenStore());
      const kept = await add(n, 'dave');
      const nr = fakeReceiver();
      n.revokeOnSignals(nr);
      await nr.deliver(CAEP.SESSION_REVOKED, complex);
      assert.equal(n.get(kept.account.key).status, 'signed-in');
    });

    it('a cache this process cannot read yet is neither taken for empty nor changed, and the event is left for redelivery', async () => {
      const client = await newClient();
      const map = new Map();
      const k1 = new Uint8Array(32).fill(1);
      const k2 = new Uint8Array(32).fill(2);
      const index = new Uint8Array(32).fill(3);
      // Process A holds k1 and k2 and writes with k2; process B holds k1 only.
      const storeA = new MemoryTokenStore({ map, cacheKeyProvider: new StaticCacheKeyProvider({ k2, k1 }, 'k2', index) });
      const storeB = new MemoryTokenStore({ map, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', index) });
      const a = await tab(client, storeA);
      const dave = await add(a, 'dave');
      const before = new Map(map);

      const b = new AccountManager(client, { store: storeB, tabStore: new MemoryTokenStore(), broadcast: false });
      managers.push(b);
      await assert.rejects(b.init(), (e) => e.code === 'cache_key_unavailable');
      const br = fakeReceiver();
      b.revokeOnSignals(br);
      await assert.rejects(br.deliver(RISC.ACCOUNT_DISABLED, Subject.issSub(op.issuer, 'dave')),
        (e) => e.retryable === true && e.code === 'cache_key_unavailable');
      assert.deepEqual([...map.keys()].sort(), [...before.keys()].sort(), 'B wrote nothing');
      for (const [k, v] of before) assert.equal(map.get(k), v, 'and changed nothing');

      // A, which holds the key, applies it; a redelivery changes nothing.
      const ar = fakeReceiver();
      a.revokeOnSignals(ar);
      await ar.deliver(RISC.ACCOUNT_DISABLED, Subject.issSub(op.issuer, 'dave'));
      assert.equal(a.get(dave.account.key).status, 'ended');
      assert.equal(await storeA.getAsync(dave.account.key), undefined);
      await ar.deliver(RISC.ACCOUNT_DISABLED, Subject.issSub(op.issuer, 'dave'));
      assert.equal(a.get(dave.account.key).status, 'ended');
    });

    it('an event applied late from the retry list ends only what was signed in at or before its iat, within retryClockSkewMs', async () => {
      const client = await newClient();
      /** Signs dave in on a store of its own, and delivers the event late, `afterIat` ms after the sign-in. */
      const lateEvent = async (afterIat, opts = {}, iatOf = (createdAt) => (createdAt - afterIat) / 1000) => {
        const store = new MemoryTokenStore();
        const m = await tab(client, store, opts);
        const signedIn = await add(m, 'dave');
        const { createdAt } = await store.getEntry(signedIn.account.key);
        const rr = fakeReceiver();
        m.revokeOnSignals(rr);
        await rr.deliver(RISC.ACCOUNT_DISABLED, Subject.issSub(op.issuer, 'dave'), { iat: iatOf(createdAt), deferred: true });
        return m.get(signedIn.account.key).status;
      };
      assert.equal(await lateEvent(-1000), 'ended', 'signed in before the iat: ended');
      assert.equal(await lateEvent(30_000), 'ended', 'signed in 30 s after the iat: within the default 60 s, ended');
      assert.equal(await lateEvent(90_000), 'signed-in', 'signed in 90 s after the iat: survives');
      assert.equal(await lateEvent(30_000, { retryClockSkewMs: 0 }), 'signed-in', 'with no tolerance, 30 s after survives');
      // iat is in whole seconds: with no tolerance, a sign-in in the iat's own second is still ended.
      assert.equal(await lateEvent(0, { retryClockSkewMs: 0 }, (createdAt) => Math.floor(createdAt / 1000)), 'ended',
        'signed in within the iat\'s second: ended');
      assert.throws(() => new AccountManager(client, { retryClockSkewMs: -1 }), /retryClockSkewMs/);
      // On time (not deferred), the event acts as before, whenever the sign-in was.
      const m = await tab(client, new MemoryTokenStore());
      const fresh = await add(m, 'dave');
      const rr = fakeReceiver();
      m.revokeOnSignals(rr);
      await rr.deliver(RISC.ACCOUNT_DISABLED, Subject.issSub(op.issuer, 'dave'), { iat: Date.now() / 1000 - 3600 });
      assert.equal(m.get(fresh.account.key).status, 'ended');
    });

    it('two accounts, the second\'s removal fails: the first is announced now, the redelivery announces only the second', async () => {
      const { slotKey } = await import('../src/cache-crypto.js');
      const client = await newClient();
      const map = new Map();
      let failSlot;
      const app = {
        get: async (k) => map.get(k),
        set: async (k, v) => { map.set(k, v); },
        delete: async (k) => {
          if (k === failSlot) throw new Error('store unavailable');
          map.delete(k);
        },
      };
      const m = await tab(client, app);
      const dave = await add(m, 'dave');
      const erin = await add(m, 'erin');
      const ended = [];
      m.on('ended', (a) => ended.push(a.sub));
      const rr = fakeReceiver();
      m.revokeOnSignals(rr);
      const both = { format: 'aliases', identifiers: [Subject.issSub(op.issuer, 'dave'), Subject.issSub(op.issuer, 'erin')] };
      failSlot = await slotKey(null, erin.account.key);
      await assert.rejects(rr.deliver(RISC.ACCOUNT_DISABLED, both), (e) => e.retryable === true);
      assert.deepEqual(ended, ['dave'], 'the account removed before the failure is announced');
      assert.equal(m.get(dave.account.key).status, 'ended');
      assert.equal(m.get(erin.account.key).status, 'signed-in');
      failSlot = undefined;
      ended.length = 0;
      await rr.deliver(RISC.ACCOUNT_DISABLED, both);
      assert.deepEqual(ended, ['erin'], 'the redelivery announces only the account still to end');
    });

    describe('tokens this tab cannot read', () => {
      /**
       * Tab B holds k1. Process A holds k1, k2 and k3, and has re-sealed dave's tokens under k2 (the same
       * sign-in), so B cannot read them; erin's are readable. An event names both.
       */
      const setup = async () => {
        const client = await newClient();
        const map = new Map();
        const index = new Uint8Array(32).fill(3);
        const keys = { k1: new Uint8Array(32).fill(1), k2: new Uint8Array(32).fill(2), k3: new Uint8Array(32).fill(4) };
        const a = { current: 'k2' };
        const providerA = { current: async () => ({ kid: a.current, key: keys[a.current] }), byId: async (kid) => keys[kid], indexKey: async () => index };
        const storeA = new MemoryTokenStore({ map, cacheKeyProvider: providerA });
        const storeB = new MemoryTokenStore({ map, cacheKeyProvider: new StaticCacheKeyProvider({ k1: keys.k1 }, 'k1', index) });
        const m = await tab(client, storeB);
        const erin = await add(m, 'erin');
        const dave = await add(m, 'dave'); // the active account, so ending erin activates nothing
        const reseal = async () => {
          const e = await storeA.getEntry(dave.account.key);
          assert.ok(await storeA.compareAndSet(dave.account.key, e.version, e.value, { createdAt: e.createdAt, lastUsedAt: e.lastUsedAt }));
        };
        await reseal();
        const generation = (await storeA.versionOf(dave.account.key)).split('.')[0];
        const rr = fakeReceiver();
        m.revokeOnSignals(rr);
        const ended = [];
        m.on('ended', (x) => ended.push(x.sub));
        const both = { format: 'aliases', identifiers: [Subject.issSub(op.issuer, 'dave'), Subject.issSub(op.issuer, 'erin')] };
        const late = (captured) => ({ iat: Date.now() / 1000 + 3600, deferred: true, captured });
        return { client, m, a, map, storeA, storeB, dave, erin, reseal, generation, rr, ended, both, late };
      };

      it('activating an account whose tokens are under a key this tab does not hold leaves them, and it needs a sign-in here', async () => {
        const { client, m, storeA, dave, erin } = await setup();
        await m.activate(erin.account.key);
        await m.activate(dave.account.key);
        assert.equal(m.activeKey, dave.account.key);
        assert.equal(m.get(dave.account.key).status, 'tokens-missing', 'needs a sign-in in this tab');
        assert.equal(m.list().find((x) => x.key === dave.account.key).status, 'tokens-missing');
        assert.ok(await storeA.getAsync(dave.account.key), 'the tokens are still in the store');
        await assert.rejects(m.getTokenSet(), (e) => e.code === 'no_tokens');
        await m.activate(erin.account.key);
        assert.ok(await storeA.getAsync(dave.account.key), 'and moving on leaves them too');
        // Last: a tab that opens may write the list under its own key.
        const other = await tab(client, storeA);
        assert.equal(other.get(dave.account.key).status, 'signed-in', 'a tab that holds the key sees it signed in');
      });

      it('activating an account whose tokens the key provider fails to open leaves them, and it needs a sign-in here', async () => {
        const client = await newClient();
        const map = new Map();
        const index = new Uint8Array(32).fill(3);
        const k1 = new Uint8Array(32).fill(1);
        const k2 = new Uint8Array(32).fill(2);
        const providerA = { current: async () => ({ kid: 'k2', key: k2 }), byId: async (kid) => ({ k1, k2 })[kid], indexKey: async () => index };
        const providerB = {
          current: async () => ({ kid: 'k1', key: k1 }),
          byId: async (kid) => {
            if (kid === 'k1') return k1;
            throw new Error('KMS unavailable');
          },
          indexKey: async () => index,
        };
        const storeA = new MemoryTokenStore({ map, cacheKeyProvider: providerA });
        const m = await tab(client, new MemoryTokenStore({ map, cacheKeyProvider: providerB }));
        const erin = await add(m, 'erin');
        const dave = await add(m, 'dave');
        const e = await storeA.getEntry(dave.account.key);
        assert.ok(await storeA.compareAndSet(dave.account.key, e.version, e.value, { createdAt: e.createdAt, lastUsedAt: e.lastUsedAt }));
        await m.activate(erin.account.key);
        await m.activate(dave.account.key);
        assert.equal(m.activeKey, dave.account.key);
        assert.equal(m.get(dave.account.key).status, 'tokens-missing', 'needs a sign-in in this tab');
        assert.ok(await storeA.getAsync(dave.account.key), 'the tokens are still in the store');
        assert.equal((await tab(client, storeA)).get(dave.account.key).status, 'signed-in');
      });

      for (const [type, what] of [[RISC.ACCOUNT_DISABLED, 'ended'], [CAEP.TOKEN_CLAIMS_CHANGE, 'tokens dropped']]) {
        it(`late (${what}): a new sign-in that lands between the removal and the account change survives`, async () => {
          const { m, storeA, storeB, dave, generation, rr, ended, both, late } = await setup();
          const value = (await storeA.getEntry(dave.account.key)).value;
          const backend = storeB.backend;
          const cas = backend.cas.bind(backend);
          let armed = true;
          backend.cas = async (slot, expected, next) => {
            const ok = await cas(slot, expected, next);
            if (armed && ok && next === undefined && slot === await storeB.slotOf(dave.account.key)) {
              armed = false;
              await storeA.setAsync(dave.account.key, value, { newGeneration: true }); // a new sign-in in process A
            }
            return ok;
          };
          await rr.deliver(type, both, late({ [dave.account.key]: generation }));
          assert.equal(armed, false, 'the recorded entry was removed');
          assert.ok(await storeA.getAsync(dave.account.key), 'the new sign-in\'s tokens are kept');
          assert.notEqual((await storeA.versionOf(dave.account.key)).split('.')[0], generation);
          assert.equal(m.get(dave.account.key).status, 'signed-in', 'and the account is left as that sign-in made it');
          assert.ok(!ended.includes('dave'));
        });
      }

      /** The shared list as 0.2.12 stored it: no internal sign-in id on any account. */
      const as0212 = async (storeB) => {
        const list = await storeB.getAsync('accounts');
        assert.ok(list?.accounts?.length, 'the shared list');
        assert.ok(list.accounts.every((x) => '_signInId' in x), 'written with ids by this version');
        await storeB.setAsync('accounts', { accounts: list.accounts.map(({ _signInId, ...rest }) => rest) });
      };

      it('late: an account stored by 0.2.12 is still ended when its recorded entry is removed', async () => {
        const { m, storeA, storeB, dave, generation, rr, ended, both, late } = await setup();
        await as0212(storeB);
        await rr.deliver(RISC.ACCOUNT_DISABLED, both, late({ [dave.account.key]: generation }));
        assert.equal(await storeA.getAsync(dave.account.key), undefined, 'removed');
        assert.equal(m.get(dave.account.key).status, 'ended');
        assert.ok(ended.includes('dave'), 'and announced');
      });

      it('late: an account stored by 0.2.12 is left alone when tokens are back in its slot', async () => {
        const { m, storeA, storeB, dave, generation, rr, ended, both, late } = await setup();
        await as0212(storeB);
        const value = (await storeA.getEntry(dave.account.key)).value;
        const backend = storeB.backend;
        const cas = backend.cas.bind(backend);
        const daveSlot = await storeB.slotOf(dave.account.key);
        let armed = true;
        backend.cas = async (slot, expected, next) => {
          const ok = await cas(slot, expected, next);
          if (armed && ok && next === undefined && slot === daveSlot) {
            armed = false;
            await storeA.setAsync(dave.account.key, value, { newGeneration: true }); // a sign-in in process A
          }
          return ok;
        };
        await rr.deliver(RISC.ACCOUNT_DISABLED, both, late({ [dave.account.key]: generation }));
        assert.equal(armed, false, 'the recorded entry was removed');
        assert.ok(await storeA.getAsync(dave.account.key), 'the tokens back in the slot are kept');
        assert.equal(m.get(dave.account.key).status, 'signed-in');
        assert.ok(!ended.includes('dave'));
      });

      it('late: a new sign-in that signs out again before the account change keeps its sign-out', async () => {
        const { m, storeB, dave, generation, rr, ended, both, late } = await setup();
        const backend = storeB.backend;
        const cas = backend.cas.bind(backend);
        const read = backend.read.bind(backend);
        const daveSlot = await storeB.slotOf(dave.account.key);
        let removed = false;
        let reads = 0;
        let injected = false;
        backend.cas = async (slot, expected, next) => {
          const ok = await cas(slot, expected, next);
          if (!removed && ok && next === undefined && slot === daveSlot) removed = true;
          return ok;
        };
        backend.read = async (slot) => {
          const value = await read(slot);
          // After the removal, the account change reads the list twice (#end's, then #leave's) before it
          // changes it: a sign-in and its sign-out land in between.
          if (removed && !injected && slot !== daveSlot && ++reads === 2) {
            injected = true;
            await add(m, 'dave');
            await m.signOut(dave.account.key, { endSession: false });
          }
          return value;
        };
        await rr.deliver(RISC.ACCOUNT_DISABLED, both, late({ [dave.account.key]: generation }));
        assert.equal(injected, true, 'the sign-in and sign-out landed in between');
        assert.equal(m.get(dave.account.key).status, 'signed-out', 'the sign-out stands');
        assert.ok(!ended.includes('dave'), 'and no ended event fires for it');
      });

      it('an Account handed out carries no member that develop\'s did not, in list(), get(), events and JSON', async () => {
        const MEMBERS = new Set(['key', 'addedAt', 'lastUsedAt', 'status', 'changedAt', 'endedReason',
          'iss', 'sub', 'sid', 'name', 'given_name', 'family_name', 'preferred_username', 'email',
          'email_verified', 'phone_number', 'phone_number_verified', 'picture', 'acr', 'amr', 'auth_time']);
        const seen = [];
        const given = { loginHint: 0, onActivate: 0, onLeave: 0, onDeactivate: 0 };
        const hook = (name) => (x) => {
          given[name] += 1;
          seen.push(x);
        };
        const m = await tab(await newClient(), new MemoryTokenStore(), {
          loginHint: hook('loginHint'), onActivate: hook('onActivate'), onLeave: hook('onLeave'), onDeactivate: hook('onDeactivate'),
        });
        for (const name of ['added', 'updated', 'activated', 'signed-out', 'ended', 'forgotten']) {
          m.on(name, (...args) => { for (const x of args) if (x && typeof x === 'object' && 'key' in x) seen.push(x); });
        }
        const erin = await add(m, 'erin');
        const dave = await add(m, 'dave');
        await add(m, 'dave'); // a second sign-in of a listed person
        await m.end(erin.account.key, 'test');
        await m.signOut(dave.account.key, { endSession: false });
        await m.resume(erin.account.key); // loginHint, for a listed account
        await m.forget(dave.account.key);
        const all = [...m.list(), m.get(erin.account.key), erin.account, dave.account, ...seen];
        assert.ok(seen.length >= 6);
        for (const [name, n] of Object.entries(given)) assert.ok(n > 0, `${name} was given an Account`);
        for (const x of all) {
          for (const k of Object.keys(x)) assert.ok(MEMBERS.has(k), `unexpected member ${k}`);
          const json = JSON.parse(JSON.stringify(x));
          for (const k of Object.keys(json)) assert.ok(MEMBERS.has(k), `unexpected member ${k} in JSON`);
          assert.equal(JSON.stringify(x).includes('signIn'), false);
        }
      });

      it('a change another tab announces for an account clears what this tab noted about not opening its tokens', async () => {
        const client = await newClient();
        const map = new Map();
        const index = new Uint8Array(32).fill(3);
        const k1 = new Uint8Array(32).fill(1);
        const k2 = new Uint8Array(32).fill(2);
        const storeA = new MemoryTokenStore({ map, cacheKeyProvider: { current: async () => ({ kid: 'k2', key: k2 }), byId: async (kid) => ({ k1, k2 })[kid], indexKey: async () => index } });
        const onlyK1 = () => new MemoryTokenStore({ map, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', index) });
        const opts = { broadcast: true, storeKey: 'bc-unopened' };
        const b = await tab(client, onlyK1(), opts);
        const erin = await add(b, 'erin');
        const dave = await add(b, 'dave');
        const e = await storeA.getEntry(dave.account.key);
        assert.ok(await storeA.compareAndSet(dave.account.key, e.version, e.value, { createdAt: e.createdAt, lastUsedAt: e.lastUsedAt }));
        await b.activate(erin.account.key);
        await b.activate(dave.account.key);
        assert.equal(b.get(dave.account.key).status, 'tokens-missing');
        const c = await tab(client, onlyK1(), opts);
        const keepAlive = setTimeout(() => {}, 5000); // the library's channel does not hold the event loop open
        const changed = new Promise((resolve) => b.on('change', () => {
          if (b.get(dave.account.key).status === 'signed-in') resolve();
        }));
        await add(c, 'dave'); // a sign-in in another tab, under a key this tab holds
        await changed;
        clearTimeout(keepAlive);
        assert.equal(b.get(dave.account.key).status, 'signed-in');
        assert.ok(await b.getTokenSet(), 'its tokens can be used here again');
      });

      it('activating an account whose tokens are broken under a key this tab holds removes them', async () => {
        const { client, m, map, storeA, storeB, erin } = await setup();
        const slot = await storeB.slotOf(erin.account.key);
        const env = map.get(slot);
        const ct = Buffer.from(env.ct, 'base64url');
        ct[0] ^= 1;
        map.set(slot, { ...env, ct: ct.toString('base64url') });
        await m.activate(erin.account.key);
        assert.equal(map.has(slot), false, 'removed');
        assert.equal(m.get(erin.account.key).status, 'tokens-missing');
        assert.equal((await tab(client, storeA)).get(erin.account.key).status, 'tokens-missing', 'for every tab');
      });

      it('(a) on time: the unreadable tokens stay, the readable account is ended, and the event fails once for redelivery', async () => {
        const { m, storeA, dave, erin, generation, rr, ended, both } = await setup();
        let failures = 0;
        await rr.deliver(RISC.ACCOUNT_DISABLED, both).catch((e) => {
          failures += 1;
          assert.equal(e.retryable, true);
          assert.deepEqual(e.capture, { [dave.account.key]: generation }, 'the unreadable entry is recorded');
        });
        assert.equal(failures, 1);
        assert.deepEqual(ended, ['erin'], 'what was removed is announced');
        assert.equal(m.get(erin.account.key).status, 'ended');
        assert.ok(await storeA.getAsync(dave.account.key), 'the tokens this tab cannot read are still there');
        assert.notEqual(m.get(dave.account.key).status, 'ended');
      });

      it('(b) late: the recorded entry is removed while it is the same sign-in, after a touch and after a re-seal', async () => {
        const { m, a, storeA, dave, reseal, generation, rr, ended, both, late } = await setup();
        await reseal(); // a touch by the process that holds the key
        a.current = 'k3';
        await reseal(); // and a re-seal under another key
        assert.equal((await storeA.versionOf(dave.account.key)).split('.')[0], generation, 'the generation is unchanged');
        await rr.deliver(RISC.ACCOUNT_DISABLED, both, late({ [dave.account.key]: generation }));
        assert.equal(await storeA.getAsync(dave.account.key), undefined, 'removed');
        assert.equal(m.get(dave.account.key).status, 'ended');
        assert.ok(ended.includes('dave'));
      });

      it('(c) late: a new sign-in since, or an entry that was not recorded, is kept', async () => {
        const { m, storeA, dave, generation, rr, both, late } = await setup();
        const e = await storeA.getEntry(dave.account.key);
        await storeA.setAsync(dave.account.key, e.value, { newGeneration: true }); // a new sign-in in process A
        assert.notEqual((await storeA.versionOf(dave.account.key)).split('.')[0], generation);
        await rr.deliver(RISC.ACCOUNT_DISABLED, both, late({ [dave.account.key]: generation }));
        assert.ok(await storeA.getAsync(dave.account.key), 'the new sign-in is kept');
        assert.notEqual(m.get(dave.account.key).status, 'ended');
        await rr.deliver(RISC.ACCOUNT_DISABLED, both, late({}));
        assert.ok(await storeA.getAsync(dave.account.key), 'an entry that was not recorded is kept');
        // A sign-in always starts a new generation, even over an entry that is still there.
        const [g1] = (await storeA.versionOf(dave.account.key)).split('.');
        const tm = new TokenManager(await newClient(), { store: storeA, autoRefresh: false });
        await tm.set(dave.account.key, TokenSet.from((await storeA.getAsync(dave.account.key))));
        assert.notEqual((await storeA.versionOf(dave.account.key)).split('.')[0], g1);
        tm.close();
      });

      it('(d) late: an entry that changes between the read and the removal is not removed', async () => {
        const { storeA, storeB, dave, reseal, generation, rr, both, late } = await setup();
        const backend = storeB.backend;
        const cas = backend.cas.bind(backend);
        let armed = true;
        backend.cas = async (slot, expected, next) => {
          if (armed && next === undefined) {
            armed = false;
            await reseal(); // process A writes in between
          }
          return cas(slot, expected, next);
        };
        await assert.rejects(rr.deliver(RISC.ACCOUNT_DISABLED, both, late({ [dave.account.key]: generation })), (e) => e.retryable === true);
        assert.ok(await storeA.getAsync(dave.account.key), 'not removed blindly');
      });
    });

    it('a key provider that fails while an event is applied leaves the account and the event for redelivery', async () => {
      const client = await newClient();
      const real = new StaticCacheKeyProvider({ k1: new Uint8Array(32).fill(1) }, 'k1', new Uint8Array(32).fill(3));
      let down = false;
      const provider = {
        current: () => real.current(),
        byId: async (kid) => { if (down) throw new Error('KMS unavailable'); return real.byId(kid); },
        indexKey: () => real.indexKey(),
      };
      const store = new MemoryTokenStore({ cacheKeyProvider: provider });
      const m = await tab(client, store);
      const dave = await add(m, 'dave');
      const rr = fakeReceiver();
      m.revokeOnSignals(rr);
      down = true;
      await assert.rejects(rr.deliver(CAEP.TOKEN_CLAIMS_CHANGE, Subject.issSub(op.issuer, 'dave')), (e) => e.retryable === true);
      down = false;
      assert.equal(m.get(dave.account.key).status, 'signed-in');
      assert.ok(await store.getAsync(dave.account.key), 'the tokens are still there');
      await rr.deliver(CAEP.TOKEN_CLAIMS_CHANGE, Subject.issSub(op.issuer, 'dave'));
      assert.equal(m.get(dave.account.key).status, 'tokens-missing');
    });

    it('endOn makes a credential change, new claims or a changed identifier end the account', async () => {
      const client = await newClient();
      for (const type of [CAEP.CREDENTIAL_CHANGE, CAEP.TOKEN_CLAIMS_CHANGE, RISC.IDENTIFIER_CHANGED]) {
        const m = await tab(client, new MemoryTokenStore());
        const who = await add(m, 'dave');
        const rr = fakeReceiver();
        m.revokeOnSignals(rr, { endOn: [type] });
        await rr.deliver(type, Subject.issSub(op.issuer, 'dave'));
        assert.equal(m.get(who.account.key).status, 'ended', type);
      }
      const calls = [];
      new SSFReceiver({ transmitterIssuer: op.issuer, onEventReceived: null, endOn: [CAEP.CREDENTIAL_CHANGE],
        accounts: { revokeOnSignals: (r, opts) => calls.push(opts) } });
      assert.deepEqual(calls, [{ endOn: [CAEP.CREDENTIAL_CHANGE] }]);
    });

    it('a revocation racing a refresh: the account ends and no tokens are left', async () => {
      const h = holdingRefresh();
      const client = await newClient({ fetch: h.fetch });
      const shared = new MemoryTokenStore();
      const accounts = await tab(client, shared);
      const alice = await add(accounts, 'alice');
      const r = fakeReceiver();
      accounts.revokeOnSignals(r);
      h.arm();
      const refreshing = accounts.refresh().catch((e) => e);
      await h.atRefresh;
      const revoking = r.deliver(CAEP.SESSION_REVOKED, Subject.issSub(op.issuer, 'alice'));
      h.release();
      await Promise.all([refreshing, revoking]);
      assert.equal(accounts.get(alice.account.key).status, 'ended');
      assert.equal(await shared.getAsync(alice.account.key), undefined);
    });
  });

  it('errors and logs carry no token, key or client secret', async () => {
    op = await createStubProvider({ registrationOverride: { client_secret: 'oops-secret' } });
    const err = await OIDCClient.register(op.metadata, { redirect_uris: [REDIRECT] }, { fetch: op.fetch }).catch((e) => e);
    assert.match(err.message, /confidential/);
    assert.ok(!inspect(err, { depth: 9 }).includes('oops-secret'));
    assert.ok(!JSON.stringify(err).includes('oops-secret'));
    assert.ok(!err.message.includes('oops-secret'));
    assert.equal(Object.getOwnPropertyDescriptor(err, 'response').enumerable, false);
    assert.equal(err.response.client_secret, 'oops-secret', 'still there for code that reads it');

    op = await createStubProvider();
    clearDiscoveryCache();
    const client = await newClient({ dpop: 'always' });
    const tm = new TokenManager(client, { autoRefresh: false });
    managers.push(tm);
    const ts = await tm.set('session-key-1', await signIn(client));
    const missing = await tm.getTokenSet('nobody-session').catch((e) => e);
    assert.ok(!missing.message.includes('nobody-session'));
    const shown = [inspect(ts, { depth: 9 }), String(ts), inspect(client.dpopKey, { depth: 9 }),
      JSON.stringify(client.dpopKey), inspect(tm, { depth: 9 })].join('\n');
    for (const secret of [ts.access_token, ts.refresh_token, ts.id_token]) assert.ok(!shown.includes(secret));
  });
});
