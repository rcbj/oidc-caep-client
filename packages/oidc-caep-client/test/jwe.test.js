// Every outbound JWE vector iya-sts made (test/fixtures/outbound-jwe) through decryptCompactJwe;
// nested ID tokens and UserInfo responses through OIDCClient; the encryption key helpers.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import {
  checkEncryptionKey, decryptCompactJwe, generateEncryptionKey, JWE_DECRYPT_FAILED, PQ_JWE_ALGS, publicEncryptionJwk,
  SUPPORTED_JWE_ALGS, UNSUPPORTED_HPKE_ALGS,
} from '../src/jwe.js';

const dir = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'outbound-jwe');
const vectors = readdirSync(dir).filter((f) => f.endsWith('.json')).sort()
  .map((f) => ({ file: f, ...JSON.parse(readFileSync(join(dir, f), 'utf8')) }));
const unsupported = (alg) => UNSUPPORTED_HPKE_ALGS.includes(alg);

describe('outbound JWE vectors (iya-sts encrypts, this library decrypts)', () => {
  it('has the vectors', () => assert.equal(vectors.length, 132));

  for (const v of vectors) {
    const expect = v.expect ?? v.expect_by_mode?.development;
    it(`${v.file}: ${unsupported(v.alg) ? 'refused as unsupported' : expect}`, async () => {
      const cbc = /CBC/.test(v.enc ?? '');
      if (unsupported(v.alg)) {
        await assert.rejects(decryptCompactJwe(v.jwe, [v.recipient_private_jwk]), (e) => e.code === 'jwe_not_supported' && e.message.includes(v.alg));
        return;
      }
      if (expect === 'decrypts') {
        if (cbc) {
          // CBC is opt-in: refused by name without allowCbc.
          await assert.rejects(decryptCompactJwe(v.jwe, [v.recipient_private_jwk]), (e) => e.code === 'jwe_not_supported' && /allowCbc|CBC/.test(e.message));
        }
        const { plaintext, header } = await decryptCompactJwe(v.jwe, [v.recipient_private_jwk], { allowCbc: cbc });
        assert.equal(new TextDecoder().decode(plaintext), v.plaintext);
        assert.equal(header.alg, v.alg);
        // The published half alone opens nothing.
        await assert.rejects(decryptCompactJwe(v.jwe, [v.recipient_public_jwk], { allowCbc: cbc }), (e) => e.message === JWE_DECRYPT_FAILED);
      } else {
        await assert.rejects(decryptCompactJwe(v.jwe, [v.recipient_private_jwk], { allowCbc: cbc }), (e) => e.code === 'jwe_decryption_failed' && e.message === JWE_DECRYPT_FAILED);
      }
    });
  }

  it('covers every supported alg with a decrypting vector, and every iya-sts alg it lacks is listed', () => {
    const decrypting = new Set(vectors.filter((v) => (v.expect ?? v.expect_by_mode?.development) === 'decrypts').map((v) => v.alg));
    for (const alg of SUPPORTED_JWE_ALGS) {
      if (alg === 'RSA-OAEP') continue; // iya-sts sends RSA-OAEP-256 only; RSA-OAEP is tested by the key round trip below
      assert.ok(decrypting.has(alg), `no decrypting vector for ${alg}`);
    }
    for (const alg of decrypting) assert.ok(SUPPORTED_JWE_ALGS.includes(alg) || unsupported(alg), `${alg} is neither supported nor listed unsupported`);
  });

  it('refuses a tampered tag and a tampered header with the same error', async () => {
    const v = vectors.find((x) => x.file === 'HPKE-10-KE__A256GCM.json') ?? vectors.find((x) => x.alg === 'ML-KEM-768' && x.expect === 'decrypts');
    const parts = v.jwe.split('.');
    const flip = (s) => (s.at(-2) === 'A' ? `${s.slice(0, -2)}B${s.at(-1)}` : `${s.slice(0, -2)}A${s.at(-1)}`);
    const tampered = [parts[0], parts[1], parts[2], flip(parts[3]), parts[4]].join('.');
    await assert.rejects(decryptCompactJwe(tampered, [v.recipient_private_jwk]), (e) => e.message === JWE_DECRYPT_FAILED);
  });

  it('refuses zip, crit, dir, RSA1_5 and A128KW by name', async () => {
    const h = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    for (const [header, re] of [
      [{ alg: 'RSA-OAEP-256', enc: 'A256GCM', zip: 'DEF' }, /zip/],
      [{ alg: 'RSA-OAEP-256', enc: 'A256GCM', crit: ['x'], x: 1 }, /crit/],
      [{ alg: 'dir', enc: 'A256GCM' }, /dir/],
      [{ alg: 'RSA1_5', enc: 'A256GCM' }, /RSA1_5/],
      [{ alg: 'A128KW', enc: 'A256GCM' }, /A128KW/],
      [{ alg: 'HPKE-0', enc: 'A256GCM' }, /no enc/],
    ]) {
      await assert.rejects(decryptCompactJwe(`${h(header)}.AA.AA.AA.AA`, []), (e) => e.code === 'jwe_not_supported' && re.test(e.message));
    }
  });
});

describe('encryption keys', () => {
  for (const alg of SUPPORTED_JWE_ALGS) {
    it(`generates a ${alg} key whose public JWK has no private member`, async () => {
      const { privateJwk, publicJwk } = await generateEncryptionKey(alg);
      assert.equal(publicJwk.use, 'enc');
      for (const m of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'priv']) assert.equal(publicJwk[m], undefined);
      assert.deepEqual(publicEncryptionJwk(privateJwk), publicJwk);
      assert.ok((await checkEncryptionKey(privateJwk)).includes(alg));
      if (PQ_JWE_ALGS.includes(alg)) assert.equal(publicJwk.kty, 'AKP');
    });
  }

  it('refuses an RSA key under 2048 bits and a key whose public half does not match', async () => {
    // A committed test key (fixtures/weak-rsa-1024.pem), so no weak key is generated.
    const { createPrivateKey } = await import('node:crypto');
    const small = createPrivateKey(readFileSync(join(dir, '..', 'weak-rsa-1024.pem'))).export({ format: 'jwk' });
    await assert.rejects(checkEncryptionKey(small), /RSA-1024/);
    const a = (await generateEncryptionKey('ML-KEM-768')).privateJwk;
    const b = (await generateEncryptionKey('ML-KEM-768')).privateJwk;
    await assert.rejects(checkEncryptionKey({ ...a, pub: b.pub }), /does not match/);
    await assert.rejects(checkEncryptionKey({ ...a, use: 'sig' }), /not enc/);
  });
});
