// Run by test/algorithm-table.test.js in a process of its own: verifies iya-sts's ML-DSA vectors through
// the library (SSFReceiver's verifier) and exits non-zero on any ExperimentalWarning, so the library is
// shown never to touch a WebCrypto feature Node.js flags experimental.
import { readFileSync } from 'node:fs';
import { createLocalJWKSet } from 'jose';
import { verifyJwt } from '../../src/jws.js';

const warnings = [];
process.on('warning', (w) => warnings.push(`${w.name}: ${w.message}`));

let verified = 0;
for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
  const v = JSON.parse(readFileSync(new URL(`../fixtures/sig-interop/jws/${alg}.json`, import.meta.url), 'utf8'));
  const { payload } = await verifyJwt(v.token, createLocalJWKSet(v.jwks), { algorithms: [alg] });
  if (payload.jti !== v.payload.jti) throw new Error(`${alg}: wrong payload`);
  verified += 1;
}
// Warnings are emitted on the next tick.
await new Promise((resolve) => setImmediate(resolve));
if (warnings.some((w) => w.startsWith('ExperimentalWarning'))) {
  console.error(warnings.join('\n'));
  process.exit(1);
}
console.log(`verified ${verified} ML-DSA vectors, no warning`);
