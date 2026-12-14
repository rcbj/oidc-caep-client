import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { after, before, describe, it } from 'node:test';
import { ASYMMETRIC_JWS_ALGS, clearDiscoveryCache, OIDCClient, SETValidationError, SSFReceiver, SUPPORTED_ID_TOKEN_ALGS, ValidationError } from '../src/index.js';
import { testSigner } from './support/test-signers.js';

/**
 * Every signature algorithm iya-sts can put on a Security Event Token, an ID token or a signed UserInfo
 * response, through the library's public verification paths: `SSFReceiver.validateSet` for the interop
 * vectors in fixtures/sig-interop (made by iya-sts's signer), and `OIDCClient.validateIdToken` / `userinfo`
 * for tokens the tests sign.
 */

const FIXTURES = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', FIXTURES), 'utf8'));
const vectors = index.vectors.filter((v) => v.kind === 'jws').map((entry) => ({
  ...entry,
  name: entry.file.replace(/^jws\/|\.json$/g, ''),
  data: JSON.parse(readFileSync(new URL(entry.file, FIXTURES), 'utf8')),
}));

const json = (body) => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });

/** A transmitter that serves only its SSF configuration and the given JWK Set. */
function transmitterFetch(issuer, jwks) {
  return async (input) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    if (url.pathname.includes('/.well-known/ssf-configuration')) {
      return json({ spec_version: '1_0', issuer, jwks_uri: 'https://keys.example.test/jwks', delivery_methods_supported: ['urn:ietf:rfc:8936'] });
    }
    if (url.href === 'https://keys.example.test/jwks') return json(jwks);
    return new Response(null, { status: 404 });
  };
}

function vectorReceiver(data, jwks = data.jwks) {
  clearDiscoveryCache();
  return new SSFReceiver({
    transmitterIssuer: data.payload.iss,
    audience: data.payload.aud,
    fetch: transmitterFetch(data.payload.iss, jwks),
    onEventReceived: null,
  });
}

describe('signature algorithms: iya-sts interop vectors through SSFReceiver.validateSet', () => {
  const passed = new Set();

  it('has the vectors', () => {
    assert.ok(vectors.filter((v) => v.expect === 'valid').length >= 30);
    assert.ok(vectors.filter((v) => v.expect === 'invalid').length >= 100);
  });

  for (const v of vectors) {
    const { alg } = v.data;
    if (alg.startsWith('HS')) {
      it(`${v.name}: refused, a public client verifies no HMAC`, async () => {
        assert.ok(!ASYMMETRIC_JWS_ALGS.includes(alg));
        await assert.rejects(vectorReceiver(v.data).validateSet(v.data.token), (e) => e instanceof SETValidationError && e.code === 'invalid_key');
      });
      continue;
    }
    if (v.expect === 'valid') {
      it(`${v.name}: verifies`, async () => {
        const events = await vectorReceiver(v.data).validateSet(v.data.token);
        assert.equal(events.length, 1);
        assert.equal(events[0].jti, v.data.payload.jti);
        passed.add(alg);
      });
    } else {
      it(`${v.name}: rejected`, async () => {
        await assert.rejects(vectorReceiver(v.data).validateSet(v.data.token), (e) => e instanceof SETValidationError && e.code === 'invalid_key' && !e.retryable);
      });
    }
  }

  it('EdDSA: the key\'s crv decides, and a key that claims the other curve does not verify', async () => {
    const ed448 = vectors.find((v) => v.name === 'EdDSA-ed448').data;
    const ed25519 = vectors.find((v) => v.name === 'EdDSA-ed25519').data;
    const relabel = (data, crv) => ({ keys: data.jwks.keys.map((k) => ({ ...k, crv })) });
    // An Ed448 signature under a key published as Ed25519 (wrong length for that curve), and the reverse.
    await assert.rejects(vectorReceiver(ed448, relabel(ed448, 'Ed25519')).validateSet(ed448.token), SETValidationError);
    await assert.rejects(vectorReceiver(ed25519, relabel(ed25519, 'Ed448')).validateSet(ed25519.token), SETValidationError);
    // Both curves published at once, under their own kids: each token picks its key by kid.
    const both = { keys: [...ed448.jwks.keys, ...ed25519.jwks.keys] };
    assert.equal((await vectorReceiver(ed448, both).validateSet(ed448.token)).length, 1);
    assert.equal((await vectorReceiver(ed25519, both).validateSet(ed25519.token)).length, 1);
  });

  it('an AKP key bound to another algorithm is not used', async () => {
    const v = vectors.find((x) => x.name === 'ML-DSA-65').data;
    const jwks = { keys: v.jwks.keys.map((k) => ({ ...k, alg: 'ML-DSA-44' })) };
    await assert.rejects(vectorReceiver(v, jwks).validateSet(v.token), (e) => e instanceof SETValidationError && e.code === 'invalid_key');
  });

  it('a composite token whose signature or key has the wrong length is rejected', async () => {
    const v = vectors.find((x) => x.name === 'ML-DSA-44-ES256-draft07').data;
    const [h, p, s] = v.token.split('.');
    const short = `${h}.${p}.${Buffer.from(s, 'base64url').subarray(0, 2420 + 7).toString('base64url')}`;
    await assert.rejects(vectorReceiver(v).validateSet(short), SETValidationError);
    const truncated = { keys: v.jwks.keys.map((k) => ({ ...k, pub: Buffer.from(k.pub, 'base64url').subarray(0, 1312 + 63).toString('base64url') })) };
    await assert.rejects(vectorReceiver(v, truncated).validateSet(v.token), SETValidationError);
  });

  it('claims are still checked on the algorithms jose does not verify itself', async () => {
    const v = vectors.find((x) => x.name === 'ML-DSA-44').data;
    clearDiscoveryCache();
    const r = new SSFReceiver({ transmitterIssuer: v.payload.iss, audience: 'https://someone-else.test', fetch: transmitterFetch(v.payload.iss, v.jwks), onEventReceived: null });
    await assert.rejects(r.validateSet(v.token), (e) => e.code === 'invalid_audience');
  });

  it('every algorithm on the allow-list has a passing vector or signed token', async () => {
    // Ed25519 (RFC 9864) is not a name iya-sts uses in JOSE, so it has no vector: the test signs one.
    const signer = await testSigner('Ed25519', 'fully-specified');
    const sample = vectors.find((x) => x.name === 'ES256').data;
    const token = await signer.sign({ typ: 'secevent+jwt' }, sample.payload);
    assert.equal((await vectorReceiver(sample, { keys: [signer.jwk] }).validateSet(token)).length, 1);
    passed.add('Ed25519');
    const missing = ASYMMETRIC_JWS_ALGS.filter((alg) => !passed.has(alg));
    assert.deepEqual(missing, [], `listed but not proven to verify: ${missing.join(', ')}`);
  });
});

describe('signature algorithms: ID tokens and signed UserInfo', () => {
  const issuer = 'https://op.example.test';
  const clientId = 'spa';
  const signers = new Map();
  const jwks = { keys: [] };
  let userinfoJwt;

  const fetchStub = async (input) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    if (url.href === `${issuer}/jwks`) return json(jwks);
    if (url.href === `${issuer}/userinfo`) return new Response(userinfoJwt, { status: 200, headers: { 'content-type': 'application/jwt' } });
    return new Response(null, { status: 404 });
  };
  const metadata = {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/jwks`,
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: [...SUPPORTED_ID_TOKEN_ALGS],
    token_endpoint_auth_methods_supported: ['none'],
    code_challenge_methods_supported: ['S256'],
  };
  const client = (idTokenSignedResponseAlg, extra = {}) => OIDCClient.fromMetadata(metadata, {
    clientId, redirectUri: 'https://app.example.test/callback', fetch: fetchStub, idTokenSignedResponseAlg, ...extra,
  });
  const claims = (sub = 'alice') => {
    const now = Math.floor(Date.now() / 1000);
    return { iss: issuer, sub, aud: clientId, iat: now, exp: now + 300 };
  };
  // EdDSA is signed on both curves: the same alg, the key's crv decides.
  const cases = SUPPORTED_ID_TOKEN_ALGS.flatMap((alg) => (alg === 'EdDSA' ? ['EdDSA', 'EdDSA-Ed448'] : [alg]));

  before(async () => {
    for (const name of cases) {
      const signer = await testSigner(name, `kid-${name}`);
      signers.set(name, signer);
      jwks.keys.push(signer.jwk);
    }
  });
  after(() => clearDiscoveryCache());

  for (const name of cases) {
    it(`${name}: an ID token verifies, and a forged one does not`, async () => {
      const signer = signers.get(name);
      const c = await client(signer.alg);
      assert.equal((await c.validateIdToken(await signer.sign({ typ: 'JWT' }, claims()))).sub, 'alice');

      const token = await signer.sign({ typ: 'JWT' }, claims());
      const [h, p, s] = token.split('.');
      const sig = Buffer.from(s, 'base64url');
      sig[sig.length >> 1] ^= 1;
      await assert.rejects(c.validateIdToken(`${h}.${p}.${sig.toString('base64url')}`), (e) => e instanceof ValidationError && e.code === 'invalid_id_token');
      // Another payload under the same signature.
      const other = Buffer.from(JSON.stringify(claims('mallory'))).toString('base64url');
      await assert.rejects(c.validateIdToken(`${h}.${other}.${s}`), (e) => e instanceof ValidationError && e.code === 'invalid_id_token');
    });
  }

  // at_hash (OIDC Core §3.1.3.6) per alg: iya-sts's table (sig-interop-vectors/SPEC.md, addendum), one row each.
  const AT_HASH = {
    RS256: 'sha256', PS256: 'sha256', ES256: 'sha256', ES256K: 'sha256',
    RS384: 'sha384', PS384: 'sha384', ES384: 'sha384',
    RS512: 'sha512', PS512: 'sha512', ES512: 'sha512',
    EdDSA: 'sha512', 'EdDSA-Ed448': 'sha512', Ed25519: 'sha512',
    'ML-DSA-44': 'sha256', 'ML-DSA-65': 'sha384', 'ML-DSA-87': 'sha512',
    'SLH-DSA-SHA2-128s': 'sha256', 'SLH-DSA-SHAKE-128s': 'sha256',
    'ML-DSA-44-ES256': 'sha256', 'ML-DSA-65-ES256': 'sha256',
    'ML-DSA-65-ES384': 'sha384', 'ML-DSA-87-ES384': 'sha384',
    'ML-DSA-44-Ed25519': 'sha512', 'ML-DSA-65-Ed25519': 'sha512',
    'ML-DSA-87-Ed448': 'shake256/114',
  };
  const accessToken = 'at-0123456789abcdef';
  const atHash = (hash) => {
    const d = hash === 'shake256/114' ? createHash('shake256', { outputLength: 114 }).update(accessToken).digest() : createHash(hash).update(accessToken).digest();
    return d.subarray(0, d.length / 2).toString('base64url');
  };

  it('the at_hash table has a row for every case', () => {
    assert.deepEqual(Object.keys(AT_HASH).sort(), [...cases].sort());
    // The known-answer check for the one row no other library computes: SHAKE256, 114 octets, left 57.
    assert.equal(Buffer.from(atHash('shake256/114'), 'base64url').length, 57);
  });

  for (const [name, hash] of Object.entries(AT_HASH)) {
    it(`${name}: at_hash is the left half of ${hash.toUpperCase()}, and another hash is refused`, async () => {
      const signer = signers.get(name);
      const c = await client(signer.alg);
      const good = await signer.sign({}, { ...claims(), at_hash: atHash(hash) });
      assert.equal((await c.validateIdToken(good, { accessToken })).sub, 'alice');
      const other = hash === 'sha256' ? 'sha512' : 'sha256';
      const bad = await signer.sign({}, { ...claims(), at_hash: atHash(other) });
      await assert.rejects(c.validateIdToken(bad, { accessToken }), /at_hash/);
    });
  }

  it('a token in another algorithm than the configured one is refused', async () => {
    const c = await client('ML-DSA-65');
    const token = await signers.get('ML-DSA-44').sign({}, claims());
    await assert.rejects(c.validateIdToken(token), /Unexpected ID token alg ML-DSA-44/);
  });

  it('expired ID tokens are refused on the algorithms jose does not verify itself', async () => {
    const c = await client('ML-DSA-87-Ed448');
    const stale = { ...claims(), exp: Math.floor(Date.now() / 1000) - 3600, iat: Math.floor(Date.now() / 1000) - 4000 };
    await assert.rejects(c.validateIdToken(await signers.get('ML-DSA-87-Ed448').sign({}, stale)), (e) => e.code === 'invalid_id_token');
  });

  it('signed UserInfo in a post-quantum and a composite algorithm', async () => {
    for (const name of ['SLH-DSA-SHA2-128s', 'ML-DSA-65-ES384']) {
      const signer = signers.get(name);
      const c = await client('RS256', { userinfoSignedResponseAlg: signer.alg });
      userinfoJwt = await signer.sign({}, { ...claims(), email: 'alice@example.com' });
      assert.equal((await c.userinfo('at', { expectedSub: 'alice' })).email, 'alice@example.com');
    }
  });

  it('HS256 is refused for ID tokens: a public client has no secret', async () => {
    assert.ok(!SUPPORTED_ID_TOKEN_ALGS.some((alg) => alg.startsWith('HS')));
    await assert.rejects(client('HS256'), /cannot be verified by this library/);
  });
});
