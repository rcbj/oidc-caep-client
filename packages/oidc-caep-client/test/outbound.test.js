// What this library signs and sends to iya-sts (sig-interop-vectors/OUTBOUND_SPEC.md): DPoP proofs in
// every algorithm iya-sts accepts. Each proof is verified here with the library's own verifier. With
// OUTBOUND_ARTIFACTS_DIR set, the proofs are also written there in the iya-sts harness input format
// (sig-interop-vectors/outbound/tools/sts-verify.mjs) so iya-sts itself can verify them.
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { createLocalJWKSet, decodeProtectedHeader } from 'jose';
import { DPOP_ALGS, DPoPKey } from '../src/index.js';
import { verifyJwt } from '../src/jws.js';
import { BYTE_KEY_ALGS, jwkThumbprint, WEBCRYPTO_ALGS } from '../src/providers/iya/signer.js';

const artifacts = process.env.OUTBOUND_ARTIFACTS_DIR;
if (artifacts) mkdirSync(artifacts, { recursive: true });
function artifact(name, body) {
  if (!artifacts) return;
  // iya-sts's product mode refuses ES256K (secp256k1 is a development-only curve there).
  if (body.alg === 'ES256K') {
    delete body.expect;
    body.expect_by_mode = { development: 'accepted', product: 'refused' };
  }
  writeFileSync(join(artifacts, `${name}.json`), JSON.stringify(body, null, 2));
}

/** OUTBOUND_SPEC.md section 1.1: every classical algorithm but EdDSA on Ed448 (rcbj/iya-sts#2708), and all 12 PQ. */
const IYA_STS_DPOP_ALGS = [
  'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'ES256K', 'EdDSA',
  'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s',
  'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448',
];

describe('DPoP proofs in every algorithm iya-sts accepts', () => {
  it('guard: DPOP_ALGS is exactly what iya-sts accepts for DPoP (Ed448 waits for rcbj/iya-sts#2708)', () => {
    assert.deepEqual([...DPOP_ALGS].sort(), [...IYA_STS_DPOP_ALGS].sort());
    assert.deepEqual([...DPOP_ALGS].sort(), [...WEBCRYPTO_ALGS, ...BYTE_KEY_ALGS].sort());
  });

  for (const alg of DPOP_ALGS) {
    it(`${alg}: signs a proof the library's verifier accepts, with the right header and ath`, async () => {
      const key = await DPoPKey.create({ alg });
      assert.equal(key.extractable, BYTE_KEY_ALGS.includes(alg));
      const htu = 'https://as.example.test/oauth2/token';
      const proof = await key.proof({ method: 'post', url: `${htu}?x=1#f` });
      const header = decodeProtectedHeader(proof);
      assert.equal(header.typ, 'dpop+jwt');
      assert.equal(header.alg, alg);
      for (const m of ['d', 'p', 'q', 'priv']) assert.equal(header.jwk[m], undefined);
      assert.equal(await jwkThumbprint(header.jwk), key.thumbprint);
      const jwks = createLocalJWKSet({ keys: [{ ...header.jwk, alg }] });
      const { payload } = await verifyJwt(proof, jwks, { typ: 'dpop+jwt', algorithms: [alg], maxTokenAge: 60 });
      assert.equal(payload.htm, 'POST');
      assert.equal(payload.htu, htu);
      artifact(`dpop--${alg}`, { kind: 'dpop', alg, htm: 'POST', htu, proof, expect: 'accepted' });

      const withToken = await key.proof({ method: 'GET', url: 'https://rs.example.test/api', accessToken: 'at-123' });
      const { payload: p2 } = await verifyJwt(withToken, jwks, { typ: 'dpop+jwt' });
      assert.equal(p2.ath, Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('at-123'))).toString('base64url'));
      artifact(`dpop--${alg}--with-ath`, { kind: 'dpop', alg, htm: 'GET', htu: 'https://rs.example.test/api', access_token: 'at-123', proof: withToken, expect: 'accepted' });

      // A flipped signature octet fails.
      const parts = proof.split('.');
      const sig = Buffer.from(parts[2], 'base64url');
      sig[sig.length >> 1] ^= 1;
      await assert.rejects(verifyJwt(`${parts[0]}.${parts[1]}.${sig.toString('base64url')}`, jwks, { typ: 'dpop+jwt' }));
    });
  }
});

describe('DPoP RSA keys', () => {
  it('are RSA-3072, the floor iya-sts holds a peer key to in product mode', async () => {
    for (const alg of ['RS256', 'PS256']) {
      const key = await DPoPKey.create({ alg });
      assert.equal(Buffer.from(key.publicJwk.n, 'base64url').length * 8, 3072);
    }
  });
});
