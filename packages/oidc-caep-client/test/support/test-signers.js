/**
 * Test-only JWS signers for the algorithms jose cannot sign in every runtime, written from
 * draft-ietf-jose-pq-composite-sigs-07, RFC 9964, FIPS 204/205, RFC 8037 and RFC 8812. They make ID tokens and
 * UserInfo JWTs for the tests; the library itself only verifies. Composites are signed in the -07 form.
 */
import { createHash } from 'node:crypto';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { p256, p384 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s, slh_dsa_shake_128s } from '@noble/post-quantum/slh-dsa.js';

const b64u = (bytes) => Buffer.from(bytes).toString('base64url');
const cat = (...a) => Buffer.concat(a.map((x) => Buffer.from(x)));
const ML = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
const SLH = { 'SLH-DSA-SHA2-128s': slh_dsa_sha2_128s, 'SLH-DSA-SHAKE-128s': slh_dsa_shake_128s };
const COMPOSITE = {
  'ML-DSA-44-ES256': ['ML-DSA-44', 'p256', 'sha256', 'COMPSIG-MLDSA44-ECDSA-P256-SHA256'],
  'ML-DSA-65-ES256': ['ML-DSA-65', 'p256', 'sha512', 'COMPSIG-MLDSA65-ECDSA-P256-SHA512'],
  'ML-DSA-65-ES384': ['ML-DSA-65', 'p384', 'sha512', 'COMPSIG-MLDSA65-ECDSA-P384-SHA512'],
  'ML-DSA-87-ES384': ['ML-DSA-87', 'p384', 'sha512', 'COMPSIG-MLDSA87-ECDSA-P384-SHA512'],
  'ML-DSA-44-Ed25519': ['ML-DSA-44', 'ed25519', 'sha512', 'COMPSIG-MLDSA44-Ed25519-SHA512'],
  'ML-DSA-65-Ed25519': ['ML-DSA-65', 'ed25519', 'sha512', 'COMPSIG-MLDSA65-Ed25519-SHA512'],
  'ML-DSA-87-Ed448': ['ML-DSA-87', 'ed448', 'shake256', 'COMPSIG-MLDSA87-Ed448-SHAKE256'],
};
const TRAD = {
  p256: { keygen: () => p256.keygen(), pub: (sk) => p256.getPublicKey(sk, false), sign: (m, sk) => p256.sign(m, sk, { format: 'der' }) },
  p384: { keygen: () => p384.keygen(), pub: (sk) => p384.getPublicKey(sk, false), sign: (m, sk) => p384.sign(m, sk, { format: 'der' }) },
  ed25519: { keygen: () => ed25519.keygen(), pub: (sk) => ed25519.getPublicKey(sk), sign: (m, sk) => ed25519.sign(m, sk) },
  ed448: { keygen: () => ed448.keygen(), pub: (sk) => ed448.getPublicKey(sk), sign: (m, sk) => ed448.sign(m, sk) },
};

/**
 * A key pair for `alg`: `jwk` is the public JWK to publish, `sign(header, claims)` a compact JWS.
 * @param {string} alg
 * @param {string} kid
 */
export async function testSigner(alg, kid) {
  if (!['ES256K', 'EdDSA-Ed448', ...Object.keys(ML), ...Object.keys(SLH), ...Object.keys(COMPOSITE)].includes(alg)) {
    // Everything jose signs itself (RS*, PS*, ES256/384/512, EdDSA on Ed25519, Ed25519).
    const { privateKey, publicKey } = await generateKeyPair(alg === 'EdDSA' ? 'Ed25519' : alg, { extractable: true });
    const jwk = { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' };
    return { alg, jwk, sign: (header, claims) => new SignJWT(claims).setProtectedHeader({ ...header, alg, kid }).sign(privateKey) };
  }
  let jwk;
  let signBytes;
  if (alg === 'ES256K') {
    const { secretKey } = secp256k1.keygen();
    const pub = secp256k1.getPublicKey(secretKey, false);
    jwk = { kty: 'EC', crv: 'secp256k1', x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33)) };
    signBytes = (m) => secp256k1.sign(m, secretKey);
  } else if (alg === 'EdDSA-Ed448') {
    const { secretKey, publicKey } = ed448.keygen();
    jwk = { kty: 'OKP', crv: 'Ed448', x: b64u(publicKey) };
    signBytes = (m) => ed448.sign(m, secretKey);
  } else if (ML[alg] || SLH[alg]) {
    const scheme = ML[alg] ?? SLH[alg];
    const { secretKey, publicKey } = scheme.keygen();
    jwk = { kty: 'AKP', alg, pub: b64u(publicKey) };
    signBytes = (m) => scheme.sign(m, secretKey);
  } else {
    const [mlName, tradName, ph, label] = COMPOSITE[alg];
    const ml = ML[mlName].keygen();
    const trad = TRAD[tradName];
    const { secretKey: tradSk } = trad.keygen();
    jwk = { kty: 'AKP', alg, pub: b64u(cat(ml.publicKey, trad.pub(tradSk))) };
    signBytes = (m) => {
      const digest = ph === 'shake256' ? shake256(m, { dkLen: 64 }) : createHash(ph).update(m).digest();
      const mPrime = cat(Buffer.from('CompositeAlgorithmSignatures2025'), Buffer.from(label), [0], digest);
      return cat(ML[mlName].sign(mPrime, ml.secretKey, { context: Buffer.from(label) }), trad.sign(mPrime, tradSk));
    };
  }
  const joseAlg = alg === 'EdDSA-Ed448' ? 'EdDSA' : alg;
  jwk = { ...jwk, kid, use: 'sig' };
  return {
    alg: joseAlg,
    jwk,
    sign: async (header, claims) => {
      const input = `${b64u(JSON.stringify({ ...header, alg: joseAlg, kid }))}.${b64u(JSON.stringify(claims))}`;
      return `${input}.${b64u(signBytes(Buffer.from(input)))}`;
    },
  };
}
