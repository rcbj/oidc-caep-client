// The algorithm table (src/algorithm-table.js): what it covers, the checklist of every row still on this
// library's own code (`iya`) and what has to ship before it moves to jose, the rows on both sides proved
// through the route the table names, and both providers running at once.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { createLocalJWKSet, CompactEncrypt, importJWK, base64url, errors, jwtVerify as joseVerify } from 'jose';
import { ALGORITHM_TABLE, algorithmsFor, providerFor } from '../src/algorithm-table.js';
import { ASYMMETRIC_JWS_ALGS } from '../src/algs.js';
import { DPOP_ALGS } from '../src/dpop.js';
import { decryptCompactJwe, JWE_DECRYPT_FAILED, publicEncryptionJwk, SUPPORTED_JWE_ALGS, SUPPORTED_JWE_ENCS } from '../src/jwe.js';
import { verifyJwt } from '../src/jws.js';
import { IYA_JWS_ALGS, verifySignature } from '../src/providers/iya/jws.js';
import { BYTE_KEY_ALGS, WEBCRYPTO_ALGS } from '../src/providers/iya/signer.js';
import { setWebCryptoAnswerForTests, webCryptoHas } from '../src/providers/standard.js';
import { encryptX448 } from './support/jwe-encrypt.js';

const here = dirname(fileURLToPath(import.meta.url));
const jwsDir = join(here, 'fixtures', 'sig-interop', 'jws');
const jweDir = join(here, 'fixtures', 'outbound-jwe');
const jws = (name) => JSON.parse(readFileSync(join(jwsDir, `${name}.json`), 'utf8'));
const jwe = (name) => JSON.parse(readFileSync(join(jweDir, `${name}.json`), 'utf8'));

/**
 * THE CHECKLIST: every row the table routes to this library's own code, and what has to ship first. Moving
 * a row to jose is changing its provider in src/algorithm-table.js and deleting its line here; this test
 * fails until both are done, so the switch cannot happen by accident or be half done.
 */
const SECP256K1 = 'none announced: jose 6 does only what WebCrypto offers, and WebCrypto has no secp256k1';
const X25519 = 'jose 6.3 already decrypts X25519 ECDH-ES through WebCrypto; this fallback goes when every supported browser has WebCrypto X25519 (Chrome and Edge 133, Firefox 130, Safari 17)';
const ED448 = 'none announced: jose 6 dropped Ed448 and X448 because browsers\' WebCrypto lacks them; moves when they ship there';
const ML_DSA = 'Node and the browsers mark WebCrypto ML-DSA stable (none announced as of 2026-12-29)';
const ML_DSA_SIGN = 'jose 6.3 signs ML-DSA with a WebCrypto key; moves when every supported browser has WebCrypto ML-DSA (the DPoP key then becomes non-extractable)';
const SLH_DSA = 'none announced: needs a JOSE registration for SLH-DSA and WebCrypto SLH-DSA';
const COMPOSITE = 'none announced: waits for draft-ietf-jose-pq-composite-sigs to become an RFC';
const ML_KEM = 'none announced: waits for draft-ietf-jose-pqc-kem to become an RFC, and WebCrypto ML-KEM';
const HPKE = 'none announced: waits for draft-ietf-jose-hpke-encrypt to become an RFC, and WebCrypto HPKE';
const COMPOSITES = ['ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448'];
const HPKES = ['HPKE-0', 'HPKE-1', 'HPKE-2', 'HPKE-3', 'HPKE-5', 'HPKE-7', 'HPKE-8', 'HPKE-10', 'HPKE-12', 'HPKE-14', 'HPKE-15', 'HPKE-16'];
const IYA_CHECKLIST = [
  // [use, alg, key curve or '', what has to ship]
  ['jws-verify', 'ES256K', '', SECP256K1],
  ['jws-verify', 'EdDSA', 'Ed448', ED448],
  ['jws-verify', 'ML-DSA-44', '', ML_DSA],
  ['jws-verify', 'ML-DSA-65', '', ML_DSA],
  ['jws-verify', 'ML-DSA-87', '', ML_DSA],
  ['jws-verify', 'SLH-DSA-SHA2-128s', '', SLH_DSA],
  ['jws-verify', 'SLH-DSA-SHAKE-128s', '', SLH_DSA],
  ...COMPOSITES.map((alg) => ['jws-verify', alg, '', COMPOSITE]),
  ['jws-sign', 'ES256K', '', SECP256K1],
  ['jws-sign', 'ML-DSA-44', '', ML_DSA_SIGN],
  ['jws-sign', 'ML-DSA-65', '', ML_DSA_SIGN],
  ['jws-sign', 'ML-DSA-87', '', ML_DSA_SIGN],
  ['jws-sign', 'SLH-DSA-SHA2-128s', '', SLH_DSA],
  ['jws-sign', 'SLH-DSA-SHAKE-128s', '', SLH_DSA],
  ...COMPOSITES.map((alg) => ['jws-sign', alg, '', COMPOSITE]),
  ...['ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW'].flatMap((alg) => [
    ['jwe-alg', alg, 'X25519', X25519],
    ['jwe-alg', alg, 'X448', ED448],
  ]),
  ...['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024', 'ML-KEM-512+A128KW', 'ML-KEM-768+A192KW', 'ML-KEM-1024+A256KW'].map((alg) => ['jwe-alg', alg, '', ML_KEM]),
  ...[...HPKES, ...HPKES.map((a) => `${a}-KE`)].map((alg) => ['jwe-alg', alg, '', HPKE]),
];

describe('the algorithm table', () => {
  it('lists every iya row, with what has to ship before it moves (the migration checklist)', () => {
    const iyaRows = ALGORITHM_TABLE.filter((r) => r.provider === 'iya' || r.otherwise === 'iya')
      .map((r) => [r.use, r.alg, r.key ?? '', r.expected]);
    assert.deepEqual(iyaRows, IYA_CHECKLIST, 'a row moved between providers: update the checklist in this test with it');
    for (const row of ALGORITHM_TABLE) {
      if (row.provider === 'standard' && !row.otherwise) assert.equal(row.expected, undefined, `${row.use} ${row.alg} is jose's and needs no "expected"`);
    }
  });

  it('is the source of every public algorithm list, and each provider has the algorithms routed to it', () => {
    assert.deepEqual(algorithmsFor('jws-verify'), [...ASYMMETRIC_JWS_ALGS]);
    assert.deepEqual(algorithmsFor('jws-sign'), [...DPOP_ALGS]);
    assert.deepEqual(algorithmsFor('jwe-alg'), [...SUPPORTED_JWE_ALGS]);
    assert.deepEqual(algorithmsFor('jwe-enc'), [...SUPPORTED_JWE_ENCS]);
    assert.deepEqual(DPOP_ALGS.filter((a) => providerFor('jws-sign', a) === 'iya'), [...BYTE_KEY_ALGS]);
    assert.deepEqual(DPOP_ALGS.filter((a) => providerFor('jws-sign', a) === 'standard'), [...WEBCRYPTO_ALGS]);
    for (const row of ALGORITHM_TABLE.filter((r) => r.use === 'jws-verify' && (r.provider === 'iya' || r.otherwise === 'iya'))) {
      assert.ok(IYA_JWS_ALGS.includes(row.alg), `${row.alg} is routed to iya, which cannot verify it`);
    }
  });

  it('chooses by curve where the curve decides, and X25519 by what WebCrypto has', async () => {
    assert.equal(providerFor('jws-verify', 'EdDSA', 'Ed25519'), 'standard');
    assert.equal(providerFor('jws-verify', 'EdDSA', 'Ed448'), 'iya');
    for (const crv of ['P-256', 'P-384', 'P-521']) assert.equal(providerFor('jwe-alg', 'ECDH-ES+A256KW', crv), 'standard');
    assert.equal(providerFor('jwe-alg', 'ECDH-ES+A256KW', 'X25519', { webCrypto: true }), 'standard');
    assert.equal(providerFor('jwe-alg', 'ECDH-ES+A256KW', 'X25519', { webCrypto: false }), 'iya');
    assert.equal(providerFor('jwe-alg', 'ECDH-ES', 'X448'), 'iya');
    assert.equal(providerFor('jwe-alg', 'RSA-OAEP-256'), 'standard');
    assert.equal(providerFor('jwe-alg', 'HPKE-0', 'P-256'), 'iya');
    assert.equal(providerFor('jws-verify', 'ML-DSA-65', undefined, { webCrypto: true }), 'iya');
    assert.equal(providerFor('jws-verify', 'HS256'), undefined);
    assert.equal(providerFor('jwe-alg', 'RSA1_5'), undefined);
    assert.equal(await webCryptoHas('RS256'), false, 'only X25519 is probed');
    assert.equal(await webCryptoHas('ML-DSA-65'), false, 'ML-DSA is never probed');
  });
});

describe('ML-DSA through the library\'s own code', () => {
  for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
    it(`${alg}: verifies the iya-sts vector, refuses the altered ones`, async () => {
      for (const [name, ok] of [[alg, true], [`${alg}--payload-altered`, false], [`${alg}--sig-flipped`, false], [`${alg}--wrong-key`, false]]) {
        const v = jws(name);
        const [h, p, s] = v.token.split('.');
        const key = v.jwks.keys.find((k) => k.kid === v.header.kid) ?? v.jwks.keys[0];
        assert.equal(await verifySignature(alg, key, new TextEncoder().encode(`${h}.${p}`), base64url.decode(s)), ok, name);
      }
    });
  }
});

describe('ML-DSA on jose (the checklist item: it moves when WebCrypto ML-DSA is stable)', () => {
  // jose 6.3 verifies iya-sts's ML-DSA vectors through WebCrypto where the runtime has it. The library does
  // not route ML-DSA there while Node.js flags WebCrypto ML-DSA experimental; this test keeps the move one
  // row away, and is the only place in the suite that asks WebCrypto for ML-DSA.
  for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
    it(`${alg}: jose verifies the vector and refuses the altered ones`, async () => {
      const v = jws(alg);
      const { payload } = await joseVerify(v.token, createLocalJWKSet(v.jwks), { algorithms: [alg] });
      assert.equal(payload.jti, v.payload.jti);
      for (const bad of ['payload-altered', 'sig-flipped', 'wrong-key']) {
        const w = jws(`${alg}--${bad}`);
        await assert.rejects(joseVerify(w.token, createLocalJWKSet(w.jwks), { algorithms: [alg] }), (e) => e instanceof errors.JOSEError, bad);
      }
    });
  }
});

describe('ML-DSA through the library raises no experimental-feature warning', () => {
  it('verifies every ML-DSA vector in a fresh process that fails on any ExperimentalWarning', () => {
    const child = spawnSync(process.execPath, [join(here, 'support', 'ml-dsa-no-warning.mjs')], { encoding: 'utf8' });
    assert.equal(child.status, 0, `${child.stdout}${child.stderr}`);
    assert.match(child.stdout, /verified 3 ML-DSA vectors, no warning/);
  });
});

describe('ECDH-ES on the curves iya-sts sends none of', () => {
  const x448 = () => {
    const jwk = generateKeyPairSync('x448').privateKey.export({ format: 'jwk' });
    return { ...jwk, use: 'enc', kid: 'x448-test' };
  };

  for (const alg of ['ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW']) {
    it(`${alg} with X448 (iya): decrypts, and the wrong key fails with the one error`, async () => {
      const priv = x448();
      const token = await encryptX448('hello x448', publicEncryptionJwk(priv), alg);
      const { plaintext } = await decryptCompactJwe(token, [priv]);
      assert.equal(new TextDecoder().decode(plaintext), 'hello x448');
      await assert.rejects(decryptCompactJwe(token, [x448()]), (e) => e.code === 'jwe_decryption_failed' && e.message === JWE_DECRYPT_FAILED);
    });
  }

  for (const [alg, crv] of [['ECDH-ES', 'X25519'], ['ECDH-ES+A256KW', 'X25519'], ['ECDH-ES+A256KW', 'P-384'], ['ECDH-ES+A128KW', 'P-521']]) {
    it(`${alg} with ${crv} (jose): decrypts, and the wrong key fails with the one error`, async () => {
      const make = () => {
        const kp = crv === 'X25519' ? generateKeyPairSync('x25519') : generateKeyPairSync('ec', { namedCurve: crv });
        return { ...kp.privateKey.export({ format: 'jwk' }), use: 'enc' };
      };
      const priv = make();
      const token = await new CompactEncrypt(new TextEncoder().encode('hello'))
        .setProtectedHeader({ alg, enc: 'A256GCM' }).encrypt(await importJWK(publicEncryptionJwk(priv), alg));
      assert.equal(new TextDecoder().decode((await decryptCompactJwe(token, [priv])).plaintext), 'hello');
      await assert.rejects(decryptCompactJwe(token, [make()]), (e) => e.code === 'jwe_decryption_failed' && e.message === JWE_DECRYPT_FAILED);
    });
  }

  it('X25519 where WebCrypto has no X25519 (iya fallback): decrypts ECDH-ES and ECDH-ES+A128KW, refuses the wrong key', async () => {
    assert.equal(await webCryptoHas('X25519'), true, 'this runtime has WebCrypto X25519, so the jose route is the default here');
    setWebCryptoAnswerForTests('X25519', false);
    try {
      for (const alg of ['ECDH-ES', 'ECDH-ES+A128KW']) {
        const make = () => ({ ...generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' }), use: 'enc' });
        const priv = make();
        const token = await new CompactEncrypt(new TextEncoder().encode(`fallback ${alg}`))
          .setProtectedHeader({ alg, enc: 'A256GCM' }).encrypt(await importJWK(publicEncryptionJwk(priv), alg));
        assert.equal(new TextDecoder().decode((await decryptCompactJwe(token, [priv])).plaintext), `fallback ${alg}`);
        await assert.rejects(decryptCompactJwe(token, [make()]), (e) => e.code === 'jwe_decryption_failed' && e.message === JWE_DECRYPT_FAILED);
        // Strict base64url and the epk checks hold on this route too.
        const [h, ...rest] = token.split('.');
        const header = JSON.parse(Buffer.from(h, 'base64url').toString());
        for (const epk of [{ ...header.epk, d: priv.d }, { ...header.epk, crv: 'X448' }]) {
          const forged = [Buffer.from(JSON.stringify({ ...header, epk })).toString('base64url'), ...rest].join('.');
          await assert.rejects(decryptCompactJwe(forged, [priv]), (e) => e.message === JWE_DECRYPT_FAILED);
        }
        const respelled = { ...priv, d: priv.d.slice(0, -1) + 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'['ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.indexOf(priv.d.at(-1)) ^ 1] };
        await assert.rejects(decryptCompactJwe(token, [respelled]), (e) => e.message === JWE_DECRYPT_FAILED);
      }
    } finally {
      setWebCryptoAnswerForTests('X25519', undefined);
    }
  });

  it('refuses an ephemeral key carrying a private member, or on another curve, with the one error', async () => {
    const priv = { ...generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }), use: 'enc' };
    const other = generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey.export({ format: 'jwk' });
    const token = await new CompactEncrypt(new TextEncoder().encode('x')).setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM' })
      .encrypt(await importJWK(publicEncryptionJwk(priv), 'ECDH-ES'));
    const [h, ...rest] = token.split('.');
    const header = JSON.parse(Buffer.from(h, 'base64url').toString());
    for (const epk of [{ ...header.epk, d: priv.d }, { kty: 'EC', crv: 'P-384', x: other.x, y: other.y }]) {
      const forged = [Buffer.from(JSON.stringify({ ...header, epk })).toString('base64url'), ...rest].join('.');
      await assert.rejects(decryptCompactJwe(forged, [priv]), (e) => e.code === 'jwe_decryption_failed' && e.message === JWE_DECRYPT_FAILED);
    }
  });
});

describe('both providers at once', () => {
  it('verifies and decrypts standard and iya algorithms concurrently, all started by one barrier', async () => {
    const valid = ['RS256', 'PS384', 'ES256', 'ES512', 'EdDSA-ed25519', 'ML-DSA-65', 'ES256K', 'EdDSA-ed448', 'SLH-DSA-SHA2-128s', 'ML-DSA-65-ES256-draft07', 'ML-DSA-87-Ed448-draft03'];
    const invalid = ['RS256--sig-flipped', 'ES256--wrong-key', 'ES256K--payload-altered', 'EdDSA-ed448--sig-flipped', 'ML-DSA-44-ES256-draft07--trad-half-corrupted'];
    const decrypting = readdirSync(jweDir).filter((f) => /^(RSA-OAEP-256__A256GCM|ECDH-ES\+A256KW__A256GCM|ECDH-ES__A256GCM|ML-KEM-768__A256GCM|ML-KEM-1024\+A256KW__A256GCM|HPKE-0|HPKE-10-KE__A256GCM|HPKE-15-KE__A256GCM)\.json$/.test(f))
      .map((f) => f.replace(/\.json$/, ''));
    assert.equal(decrypting.length, 8);
    const x448Key = { ...generateKeyPairSync('x448').privateKey.export({ format: 'jwk' }), use: 'enc' };
    const x448Token = await encryptX448('concurrent', publicEncryptionJwk(x448Key), 'ECDH-ES+A192KW');

    /** @type {Array<() => Promise<void>>} */
    const jobs = [];
    for (const name of valid) {
      const v = jws(name);
      jobs.push(async () => {
        const { payload } = await verifyJwt(v.token, createLocalJWKSet(v.jwks), { algorithms: [v.alg] });
        assert.equal(payload.jti, v.payload.jti, name);
      });
    }
    for (const name of invalid) {
      const v = jws(name);
      jobs.push(() => assert.rejects(verifyJwt(v.token, createLocalJWKSet(v.jwks), { algorithms: [v.alg] }), (e) => e instanceof errors.JOSEError, name));
    }
    for (const name of decrypting) {
      const v = jwe(name);
      jobs.push(async () => {
        const { plaintext } = await decryptCompactJwe(v.jwe, [v.recipient_private_jwk]);
        assert.equal(new TextDecoder().decode(plaintext), v.plaintext, name);
      });
      jobs.push(() => assert.rejects(decryptCompactJwe(v.jwe, [v.recipient_public_jwk]), (e) => e.message === JWE_DECRYPT_FAILED, `${name} public key`));
    }
    jobs.push(async () => {
      assert.equal(new TextDecoder().decode((await decryptCompactJwe(x448Token, [x448Key])).plaintext), 'concurrent');
    });

    // Every job, eight times over, waits at the barrier; the last to arrive releases them all at once.
    const rounds = 8;
    const total = jobs.length * rounds;
    let arrived = 0;
    let release;
    const barrier = new Promise((resolve) => { release = resolve; });
    const arrive = () => {
      arrived += 1;
      if (arrived === total) release();
      return barrier;
    };
    const results = await Promise.allSettled(Array.from({ length: rounds }, () => jobs).flat().map(async (job) => {
      await arrive();
      await job();
    }));
    const failures = results.filter((r) => r.status === 'rejected');
    assert.equal(failures.length, 0, failures.map((f) => String(f.reason?.message ?? f.reason)).join('\n'));
    assert.equal(results.length, total);
  });
});

describe('base64url segments are decoded strictly', () => {
  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  // The same octets, spelled with an unused low bit set in the last character.
  const respell = (s) => {
    assert.notEqual(s.length % 4, 0, 'needs a segment whose last character has unused bits');
    return s.slice(0, -1) + ALPHABET[ALPHABET.indexOf(s.at(-1)) ^ 1];
  };
  const verify = (v, token = v.token, jwks = v.jwks) => verifyJwt(token, createLocalJWKSet(jwks), { algorithms: [v.alg] });

  for (const [name, provider] of [['ES256', 'standard'], ['ML-DSA-44', 'iya'], ['ES256K', 'iya'], ['SLH-DSA-SHA2-128s', 'iya']]) {
    it(`${name} (${provider}): a signature segment spelled differently is refused`, async () => {
      const v = jws(name);
      await verify(v);
      const [h, p, s] = v.token.split('.');
      await assert.rejects(verify(v, `${h}.${p}.${respell(s)}`), (e) => e instanceof errors.JOSEError);
    });
  }

  it('a header or payload segment spelled differently is refused, on both providers', async () => {
    for (const [name, i] of [['ES256K', 0], ['ML-DSA-44', 0], ['ES256', 1], ['SLH-DSA-SHA2-128s', 1]]) {
      const v = jws(name);
      const parts = v.token.split('.');
      parts[i] = respell(parts[i]);
      await assert.rejects(verify(v, parts.join('.')), (e) => e instanceof errors.JWSInvalid, `${name} segment ${i}`);
    }
  });

  it('a verification key member spelled differently is refused, on both providers', async () => {
    for (const [name, member] of [['ES256', 'x'], ['ES256K', 'y'], ['ML-DSA-44', 'pub'], ['SLH-DSA-SHA2-128s', 'pub']]) {
      const v = jws(name);
      const keys = v.jwks.keys.map((k) => ({ ...k, [member]: respell(k[member]) }));
      await assert.rejects(verify(v, v.token, { keys }), (e) => e instanceof errors.JOSEError, `${name} ${member}`);
    }
  });

  it('a member that is not strict is never used, and does not stop the strict member from being used', async () => {
    for (const name of ['ES256', 'ES256K', 'ML-DSA-44']) {
      const v = jws(name);
      const good = v.jwks.keys.find((k) => k.kid === v.header.kid);
      const member = good.pub === undefined ? 'x' : 'pub';
      const unrelated = { ...good, kid: 'unrelated', [member]: respell(good[member]) };
      const { payload } = await verify(v, v.token, { keys: [unrelated, good] });
      assert.equal(payload.jti, v.payload.jti, name);
      // The same key spelled differently under the token's own kid is never used.
      const respelled = { ...good, [member]: respell(good[member]) };
      await assert.rejects(verify(v, v.token, { keys: [respelled] }), (e) => e instanceof errors.JOSEError, `${name}: the only key is not strict`);
      const both = await verify(v, v.token, { keys: [respelled, { ...good, kid: v.header.kid }] }).then(() => 'verified', (e) => e.code);
      assert.ok(both === 'verified', `${name}: a strict member beside one that is not: ${both}`);
    }
  });

  it('ECDH-ES PartyUInfo and PartyVInfo spelled differently fail with the one error', async () => {
    const priv = { ...generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }), use: 'enc' };
    const pub = await importJWK(publicEncryptionJwk(priv), 'ECDH-ES+A128KW');
    for (const member of ['apu', 'apv']) {
      const strict = await new CompactEncrypt(new TextEncoder().encode('x')).setProtectedHeader({ alg: 'ECDH-ES+A128KW', enc: 'A256GCM', [member]: 'YQ' }).encrypt(pub);
      assert.equal(new TextDecoder().decode((await decryptCompactJwe(strict, [priv])).plaintext), 'x', member);
      const token = await new CompactEncrypt(new TextEncoder().encode('x')).setProtectedHeader({ alg: 'ECDH-ES+A128KW', enc: 'A256GCM', [member]: respell('YQ') }).encrypt(pub);
      await assert.rejects(decryptCompactJwe(token, [priv]), (e) => e.message === JWE_DECRYPT_FAILED, member);
    }
  });

  it('a JWE segment, header member or decryption key member spelled differently fails with the one error', async () => {
    const cases = [
      ['RSA-OAEP-256__A256GCM', (p) => { p[4] = respell(p[4]); }],
      ['ECDH-ES+A256KW__A256GCM', (p) => { p[1] = respell(p[1]); }],
      ['HPKE-0', (p) => { p[3] = respell(p[3]); }],
      ['ML-KEM-768__A256GCM', (p) => {
        const h = JSON.parse(Buffer.from(p[0], 'base64url').toString());
        p[0] = Buffer.from(JSON.stringify({ ...h, ek: respell(h.ek) })).toString('base64url');
      }],
    ];
    for (const [name, change] of cases) {
      const v = jwe(name);
      const parts = v.jwe.split('.');
      change(parts);
      await assert.rejects(decryptCompactJwe(parts.join('.'), [v.recipient_private_jwk]), (e) => e.message === JWE_DECRYPT_FAILED, name);
    }
    for (const [name, member] of [['ECDH-ES__A256GCM', 'd'], ['ECDH-ES__A256GCM', 'x'], ['HPKE-10-KE__A256GCM', 'pub'], ['ML-KEM-768__A256GCM', 'priv']]) {
      const v = jwe(name);
      const key = { ...v.recipient_private_jwk, [member]: respell(v.recipient_private_jwk[member]) };
      await assert.rejects(decryptCompactJwe(v.jwe, [key]), (e) => e.message === JWE_DECRYPT_FAILED, `${name} ${member}`);
    }
  });
});
