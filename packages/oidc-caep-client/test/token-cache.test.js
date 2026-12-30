// The token cache's own guarantees, store by store, with no provider involved: encrypted entries,
// hashed slots, key rotation, compare-and-set, the IndexedDB key and its silent fallback, redaction.
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { inspect } from 'node:util';
import { afterEach, describe, it } from 'node:test';
import {
  IndexedDBCacheKeyProvider, IndexedDBTokenStore, MemoryTokenStore, RandomCacheKeyProvider, SealedStore,
  StaticCacheKeyProvider, TokenSet, TransactionStore, WebStorageTokenStore,
} from '../src/index.js';
import { aadOf } from '../src/cache-crypto.js';

const TOKENS = { access_token: 'AT-secret-value', refresh_token: 'RT-secret-value', id_token: 'ID-secret-value', token_type: 'DPoP', expires_in: 300 };
const bytes = (n, fill) => new Uint8Array(n).fill(fill);
const b64u = (buf) => Buffer.from(buf).toString('base64url');

/** A Web Storage double over a Map. */
function fakeStorage() {
  const m = new Map();
  return {
    map: m,
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => { m.set(k, String(v)); },
    removeItem: (k) => { m.delete(k); },
    key: (i) => [...m.keys()][i] ?? null,
    get length() { return m.size; },
  };
}

/**
 * A minimal IndexedDB double: databases of object stores of Maps, values structured-cloned (so a
 * CryptoKey is stored as itself, as a browser does), requests answered asynchronously, a transaction
 * completing after its last request.
 */
function fakeIndexedDB() {
  const dbs = new Map();
  const later = (fn) => setTimeout(fn, 0);
  return {
    dbs,
    open(name) {
      const req = {};
      later(() => {
        const fresh = !dbs.has(name);
        if (fresh) dbs.set(name, new Map());
        const stores = dbs.get(name);
        req.result = {
          createObjectStore(s) { if (!stores.has(s)) stores.set(s, new Map()); },
          close() {},
          transaction(s) {
            const map = stores.get(s);
            const tx = {};
            let pending = 0;
            const request = (fn) => {
              pending++;
              const r = {};
              queueMicrotask(() => {
                r.result = fn();
                r.onsuccess?.();
                if (--pending === 0) later(() => tx.oncomplete?.());
              });
              return r;
            };
            tx.objectStore = () => ({
              get: (k) => request(() => (map.has(k) ? structuredClone(map.get(k)) : undefined)),
              put: (v, k) => request(() => { map.set(k, structuredClone(v)); }),
              delete: (k) => request(() => { map.delete(k); }),
            });
            return tx;
          },
        };
        if (fresh) req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
  };
}

let savedIndexedDB;
const installIndexedDB = (value) => {
  savedIndexedDB = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  Object.defineProperty(globalThis, 'indexedDB', { value, configurable: true, writable: true });
};
afterEach(() => {
  if (savedIndexedDB) Object.defineProperty(globalThis, 'indexedDB', savedIndexedDB);
  else delete globalThis.indexedDB;
  savedIndexedDB = undefined;
});

describe('token cache: encrypted entries', () => {
  it('the default memory store keeps an envelope under a hashed slot, and nothing readable', async () => {
    const map = new Map();
    const store = new MemoryTokenStore({ map });
    await store.setAsync('session-123', TokenSet.from(TOKENS).toStorable());
    assert.equal(map.size, 1);
    const [[slot, envelope]] = map;
    assert.notEqual(slot, 'session-123');
    assert.match(slot, /^[A-Za-z0-9_-]{43}$/);
    assert.deepEqual(Object.keys(envelope).sort(), ['ct', 'kid', 'nonce', 'v', 'version']);
    assert.equal(envelope.v, 1);
    assert.equal(Buffer.from(envelope.nonce, 'base64url').length, 12);
    const dump = JSON.stringify([...map]) + inspect(map, { depth: 9 });
    for (const secret of ['AT-secret', 'RT-secret', 'ID-secret', 'session-123']) assert.ok(!dump.includes(secret), secret);
    assert.equal((await store.getAsync('session-123')).access_token, TOKENS.access_token);
    assert.equal((await store.getAsync('session-124')), undefined);
  });

  it('a fresh nonce for every write', async () => {
    const map = new Map();
    const store = new MemoryTokenStore({ map });
    const nonces = new Set();
    for (let i = 0; i < 50; i++) {
      await store.setAsync('k', { i });
      nonces.add([...map.values()][0].nonce);
    }
    assert.equal(nonces.size, 50);
  });

  it('an entry that is tampered with, moved to another slot or store, or written by another key is no entry, and is deleted', async () => {
    const provider = new RandomCacheKeyProvider();
    const map = new Map();
    const store = new MemoryTokenStore({ map, cacheKeyProvider: provider });
    await store.setAsync('a', { x: 1 });
    await store.setAsync('b', { x: 2 });
    const slotA = await store.slotOf('a');
    const slotB = await store.slotOf('b');

    // Tampered ciphertext.
    const env = map.get(slotA);
    const ct = Buffer.from(env.ct, 'base64url');
    ct[0] ^= 1;
    map.set(slotA, { ...env, ct: ct.toString('base64url') });
    assert.equal(await store.getAsync('a'), undefined);
    assert.equal(map.has(slotA), false, 'deleted');

    // Moved from slot b to slot a: the slot is in the authenticated data.
    map.set(slotA, map.get(slotB));
    assert.equal(await store.getAsync('a'), undefined);
    assert.equal(await store.getAsync('b').then((v) => v.x), 2);

    // Another namespace over the same map and key.
    const other = new MemoryTokenStore({ map, cacheKeyProvider: provider, namespace: 'elsewhere' });
    assert.equal(await other.getAsync('b'), undefined);

    // Another key.
    await store.setAsync('c', { x: 3 });
    const stranger = new MemoryTokenStore({ map, cacheKeyProvider: new RandomCacheKeyProvider() });
    map.set(await stranger.slotOf('c'), map.get(await store.slotOf('c')));
    assert.equal(await stranger.getAsync('c'), undefined);

    // A version swapped outside the ciphertext.
    await store.setAsync('d', { x: 4 });
    const slotD = await store.slotOf('d');
    map.set(slotD, { ...map.get(slotD), version: 1 });
    assert.equal(await store.getAsync('d'), undefined);
  });

  it('a legacy plaintext entry is no session when a key is configured, and is deleted', async () => {
    const map = new Map();
    const store = new MemoryTokenStore({ map });
    const slot = await store.slotOf('k');
    map.set(slot, { v: 1, version: 5, createdAt: 0, lastUsedAt: 0, value: TOKENS });
    assert.equal(await store.getAsync('k'), undefined);
    assert.equal(map.size, 0);
    map.set(slot, TOKENS);
    assert.equal(await store.getEntry('k'), undefined);
    assert.equal(map.size, 0);
  });

  it('the additional authenticated data is the length-prefixed label, namespace, slot and kid', () => {
    const aad = Buffer.from(aadOf('ns', 'slot', 'kid'));
    const part = (s) => Buffer.concat([Buffer.from([0, 0, 0, Buffer.byteLength(s)]), Buffer.from(s)]);
    assert.deepEqual(aad, Buffer.concat(['iya-token-cache/v1', 'ns', 'slot', 'kid'].map(part)));
  });
});

describe('token cache: key providers and slots', () => {
  it('slot keys are HMAC-SHA-256 of the id with a provider, and SHA-256 without', async () => {
    const index = bytes(32, 7);
    const provider = new StaticCacheKeyProvider({ k1: bytes(32, 1) }, 'k1', index);
    const store = new MemoryTokenStore({ cacheKeyProvider: provider });
    assert.equal(await store.slotOf('sess'), createHmac('sha256', Buffer.from(index)).update('sess').digest('base64url'));
    const plain = new SealedStore({ backend: { read() {}, remove() {}, cas() { return true; } }, namespace: 'x', cacheKeyProvider: null });
    assert.equal(await plain.slotOf('sess'), createHash('sha256').update('sess').digest('base64url'));
  });

  it('rotation: written with the current key, read by the entry\'s kid until the key is dropped', async () => {
    const index = bytes(32, 9);
    const map = new Map();
    const v1 = new MemoryTokenStore({ map, cacheKeyProvider: new StaticCacheKeyProvider({ k1: bytes(32, 1) }, 'k1', index) });
    await v1.setAsync('old', { n: 1 });
    const v2 = new MemoryTokenStore({ map, cacheKeyProvider: new StaticCacheKeyProvider({ k2: bytes(32, 2), k1: bytes(32, 1) }, 'k2', index) });
    assert.equal((await v2.getAsync('old')).n, 1, 'the old entry is still readable');
    await v2.setAsync('new', { n: 2 });
    assert.equal(map.get(await v2.slotOf('new')).kid, 'k2');
    const v3 = new MemoryTokenStore({ map, cacheKeyProvider: new StaticCacheKeyProvider({ k2: bytes(32, 2) }, 'k2', index) });
    assert.equal((await v3.getAsync('new')).n, 2);
    assert.equal(await v3.getAsync('old'), undefined, 'k1 is gone: the entry is no session');
  });

  it('a callback provider (a KMS behind it) may answer raw bytes, asynchronously', async () => {
    const keys = { a: bytes(32, 3) };
    const provider = {
      current: async () => ({ kid: 'a', key: keys.a }),
      byId: async (kid) => keys[kid],
      indexKey: async () => bytes(32, 4),
    };
    const store = new MemoryTokenStore({ cacheKeyProvider: provider });
    await store.setAsync('x', { ok: true });
    assert.equal((await store.getAsync('x')).ok, true);
  });

  it('refuses keys of the wrong size', () => {
    assert.throws(() => new StaticCacheKeyProvider({ k: bytes(16, 1) }, 'k', bytes(32, 1)), /32 bytes/);
    assert.throws(() => new StaticCacheKeyProvider({ k: bytes(32, 1) }, 'k', bytes(16, 1)), /at least 32/);
    assert.throws(() => new StaticCacheKeyProvider({ k: bytes(32, 1) }, 'other', bytes(32, 1)), /currentKid/);
  });

  it('an application store with no provider keeps plaintext records, warns once, and still works', async () => {
    const { asSealedStore } = await import(`../src/stores.js?fresh=${Date.now()}`);
    const warnings = [];
    const warn = console.warn;
    console.warn = (...a) => warnings.push(a.join(' '));
    try {
      const backing = new Map();
      const app = { get: (k) => backing.get(k), set: (k, v) => { backing.set(k, v); }, delete: (k) => { backing.delete(k); } };
      const s1 = asSealedStore(app);
      asSealedStore(app);
      await s1.setAsync('sid-1', { a: 1 });
      assert.equal(warnings.length, 1);
      assert.match(warnings[0], /cacheKeyProvider/);
      const [[slot, record]] = backing;
      assert.equal(slot, createHash('sha256').update('sid-1').digest('base64url'));
      assert.deepEqual(record.value, { a: 1 });
      assert.equal((await s1.getAsync('sid-1')).a, 1);
      // With a provider the same store holds envelopes, and no warning.
      const sealed = asSealedStore(app, { cacheKeyProvider: new RandomCacheKeyProvider() });
      await sealed.setAsync('sid-2', { b: 2 });
      assert.equal(warnings.length, 1);
      assert.ok('ct' in backing.get(await sealed.slotOf('sid-2')));
    } finally {
      console.warn = warn;
    }
  });

  it('an application store\'s own compareAndSet is used when it has one', async () => {
    const { asSealedStore } = await import('../src/stores.js');
    const backing = new Map();
    const calls = [];
    const app = {
      get: (k) => backing.get(k), set: (k, v) => { backing.set(k, v); }, delete: (k) => { backing.delete(k); },
      compareAndSet: (slot, expected, next) => {
        calls.push(expected);
        if (backing.get(slot)?.version !== expected) return false;
        if (next === undefined) backing.delete(slot);
        else backing.set(slot, next);
        return true;
      },
    };
    const store = asSealedStore(app, { cacheKeyProvider: new RandomCacheKeyProvider() });
    await store.setAsync('k', { n: 1 });
    const entry = await store.getEntry('k');
    assert.equal(await store.compareAndSet('k', 'AAAAAAAAAAAAAAAA.1', { n: 2 }), false);
    assert.equal(await store.compareAndSet('k', entry.version, { n: 2 }), true);
    assert.equal((await store.getAsync('k')).n, 2);
    assert.ok(calls.length >= 2);
  });
});

describe('token cache: compare-and-set', () => {
  it('versions only increase, and a compare-and-set never resurrects a deleted entry', async () => {
    const store = new MemoryTokenStore();
    await store.setAsync('k', { n: 1 });
    const a = await store.getEntry('k');
    await store.setAsync('k', { n: 2 });
    const b = await store.getEntry('k');
    const [genA, nA] = a.version.split('.');
    const [genB, nB] = b.version.split('.');
    assert.equal(genB, genA, 'one entry keeps its generation');
    assert.equal(Number(nB), Number(nA) + 1);
    assert.equal(await store.compareAndSet('k', a.version, { n: 'stale' }), false);
    await store.deleteAsync('k');
    assert.equal(await store.compareAndSet('k', b.version, { n: 'ghost' }), false);
    assert.equal(await store.getAsync('k'), undefined);
  });

  it('read, delete, create again: a compare-and-set against the old version fails and leaves the new entry', async () => {
    // A refresh in another tab read the entry; the person signed out and in again; the refresh writes back.
    const provider = new RandomCacheKeyProvider();
    const map = new Map();
    const refresher = new MemoryTokenStore({ map, cacheKeyProvider: provider });
    const signer = new MemoryTokenStore({ map, cacheKeyProvider: provider });
    for (let round = 0; round < 200; round++) {
      await signer.setAsync('acct', { rt: `old-${round}` });
      const seen = await refresher.getEntry('acct');
      await signer.deleteAsync('acct');
      await signer.setAsync('acct', { rt: `new-${round}` });
      const fresh = await signer.getEntry('acct');
      assert.notEqual(fresh.version, seen.version);
      assert.notEqual(fresh.version.split('.')[0], seen.version.split('.')[0], 'a new entry gets a new generation');
      assert.equal(await refresher.compareAndSet('acct', seen.version, { rt: 'revoked-tokens' }), false);
      assert.equal(await refresher.deleteIf('acct', seen.version), false);
      assert.equal((await signer.getAsync('acct')).rt, `new-${round}`);
    }
  });

  it('barrier-started writers over two store instances on one backing map: exactly one wins each round', async () => {
    const provider = new RandomCacheKeyProvider();
    const map = new Map();
    const stores = [new MemoryTokenStore({ map, cacheKeyProvider: provider }), new MemoryTokenStore({ map, cacheKeyProvider: provider })];
    await stores[0].setAsync('k', { round: -1 });
    for (let round = 0; round < 25; round++) {
      const seen = await stores[1].getEntry('k');
      let release;
      const gate = new Promise((r) => { release = r; });
      const writers = Array.from({ length: 16 }, (_, i) => (async () => {
        await gate;
        return stores[i % 2].compareAndSet('k', seen.version, { round, writer: i });
      })());
      release();
      const results = await Promise.all(writers);
      assert.equal(results.filter(Boolean).length, 1, `round ${round}`);
      assert.equal((await stores[0].getAsync('k')).round, round);
    }
  });

  it('Web Storage: compare-and-set across two store instances on one storage', async () => {
    const storage = fakeStorage();
    const provider = new RandomCacheKeyProvider();
    const one = new WebStorageTokenStore({ storage, cacheKeyProvider: provider });
    const two = new WebStorageTokenStore({ storage, cacheKeyProvider: provider });
    await one.setAsync('k', { n: 0 });
    for (let round = 1; round <= 10; round++) {
      const seen = await two.getEntry('k');
      const results = await Promise.all(Array.from({ length: 8 }, (_, i) => (i % 2 ? one : two).compareAndSet('k', seen.version, { n: round })));
      assert.equal(results.filter(Boolean).length, 1);
    }
    for (const v of storage.map.values()) assert.ok(!v.includes('"n"'), 'the value is not readable in storage');
  });
});

describe('token cache: the IndexedDB-held key', () => {
  it('without IndexedDB the provider falls back silently to a memory key, and the stores work', async () => {
    delete globalThis.indexedDB;
    const logged = [];
    const { warn, error, log } = console;
    console.warn = console.error = console.log = (...a) => logged.push(a.join(' '));
    try {
      const provider = new IndexedDBCacheKeyProvider({ database: 'none' });
      assert.equal(await provider.isPersistent(), false);
      const store = new WebStorageTokenStore({ storage: fakeStorage(), cacheKeyProvider: provider });
      await store.setAsync('k', { ok: 1 });
      assert.equal((await store.getAsync('k')).ok, 1);
      assert.deepEqual(logged, []);
    } finally {
      Object.assign(console, { warn, error, log });
    }
  });

  it('a failing IndexedDB (open throws, open errors, a CryptoKey it cannot keep) falls back silently too', async () => {
    const failures = {
      throws: { open() { throw new Error('SecurityError'); } },
      errors: { open() { const r = {}; setTimeout(() => { r.error = new Error('blocked'); r.onerror?.(); }); return r; } },
      forgets: (() => { const f = fakeIndexedDB(); const open = f.open.bind(f); return { open: (n) => { const r = open(n); setTimeout(() => f.dbs.clear(), 0); return r; } }; })(),
    };
    for (const [name, idb] of Object.entries(failures)) {
      installIndexedDB(idb);
      const provider = new IndexedDBCacheKeyProvider({ database: `fail-${name}` });
      const store = new WebStorageTokenStore({ storage: fakeStorage(), cacheKeyProvider: provider });
      await store.setAsync('k', { name });
      assert.equal((await store.getAsync('k')).name, name, name);
      if (name !== 'forgets') assert.equal(await provider.isPersistent(), false, name);
    }
  });

  it('with a working IndexedDB the key is non-extractable, shared by the tabs and kept across reloads', async () => {
    const idb = fakeIndexedDB();
    installIndexedDB(idb);
    const storage = fakeStorage();
    const tab1 = new IndexedDBCacheKeyProvider({ database: 'keys-ok' });
    const tab2 = new IndexedDBCacheKeyProvider({ database: 'keys-ok' });
    const [p1, p2] = await Promise.all([tab1.isPersistent(), tab2.isPersistent()]);
    assert.ok(p1 && p2);
    const held = idb.dbs.get('keys-ok').get('keys').get('cache-key');
    assert.ok(held.keys[held.current] instanceof CryptoKey);
    assert.equal(held.keys[held.current].extractable, false);
    assert.equal(held.indexKey.extractable, false);
    await new WebStorageTokenStore({ storage, cacheKeyProvider: tab1 }).setAsync('k', { from: 'tab1' });
    assert.equal((await new WebStorageTokenStore({ storage, cacheKeyProvider: tab2 }).getAsync('k')).from, 'tab1', 'both tabs loaded one key');
    const reloaded = new IndexedDBCacheKeyProvider({ database: 'keys-ok' });
    assert.equal((await new WebStorageTokenStore({ storage, cacheKeyProvider: reloaded }).getAsync('k')).from, 'tab1');
    // Rotation in one tab: the other reads the new key's entries.
    await tab1.rotate();
    await new WebStorageTokenStore({ storage, cacheKeyProvider: tab1 }).setAsync('k2', { from: 'rotated' });
    assert.equal((await new WebStorageTokenStore({ storage, cacheKeyProvider: tab2 }).getAsync('k2')).from, 'rotated');
    assert.equal((await new WebStorageTokenStore({ storage, cacheKeyProvider: tab2 }).getAsync('k')).from, 'tab1');
  });

  it('IndexedDBTokenStore keeps envelopes and its compare-and-set is one transaction', async () => {
    const idb = fakeIndexedDB();
    installIndexedDB(idb);
    const provider = new IndexedDBCacheKeyProvider({ database: 'keys-tok' });
    const a = new IndexedDBTokenStore({ database: 'tok', cacheKeyProvider: provider });
    const b = new IndexedDBTokenStore({ database: 'tok', cacheKeyProvider: provider });
    await a.setAsync('acct', TokenSet.from(TOKENS).toStorable());
    const raw = [...idb.dbs.get('tok').get('tokens').values()][0];
    assert.ok(!JSON.stringify(raw).includes('secret'));
    const seen = await b.getEntry('acct');
    const results = await Promise.all(Array.from({ length: 6 }, (_, i) => (i % 2 ? a : b).compareAndSet('acct', seen.version, { i })));
    assert.equal(results.filter(Boolean).length, 1);
    await a.deleteAsync('acct');
    assert.equal(await b.getAsync('acct'), undefined);
  });
});

describe('token cache: authorization transactions', () => {
  it('in memory: encrypted under a hashed state, taken once', async () => {
    const store = new TransactionStore({ storage: null });
    await store.setAsync('state-1', { state: 'state-1', codeVerifier: 'verifier-secret', createdAt: Date.now() });
    assert.equal((await store.takeAsync('state-1')).codeVerifier, 'verifier-secret');
    assert.equal(await store.takeAsync('state-1'), undefined);
  });

  it('in sessionStorage with an IndexedDB key: nothing readable, and readable after the redirect', async () => {
    installIndexedDB(fakeIndexedDB());
    const storage = fakeStorage();
    const provider = new IndexedDBCacheKeyProvider({ database: 'txn' });
    await new TransactionStore({ storage, cacheKeyProvider: provider }).setAsync('st', { state: 'st', codeVerifier: 'verifier-secret', nonce: 'n-secret', createdAt: Date.now() });
    const [[k, v]] = storage.map;
    assert.ok(!k.endsWith(':st'), 'the slot is a hash of the state');
    assert.ok(!v.includes('secret'));
    const afterRedirect = new TransactionStore({ storage, cacheKeyProvider: new IndexedDBCacheKeyProvider({ database: 'txn' }) });
    afterRedirect.sweep(60_000);
    assert.equal(storage.map.size, 1, 'sweep reads createdAt without decrypting');
    assert.equal((await afterRedirect.takeAsync('st')).codeVerifier, 'verifier-secret');
  });

  it('in sessionStorage where IndexedDB does not work: kept as before, so the sign-in still completes', async () => {
    delete globalThis.indexedDB;
    const storage = fakeStorage();
    await new TransactionStore({ storage, cacheKeyProvider: undefined }).setAsync('st', { state: 'st', createdAt: Date.now() });
    assert.equal((await new TransactionStore({ storage }).takeAsync('st')).state, 'st');
  });
});

describe('token cache: redaction', () => {
  it('no token, key or secret in inspect, JSON or String', async () => {
    const ts = new TokenSet(TOKENS, { sub: 'alice', email: 'alice@example.com' });
    const index = bytes(32, 0xab);
    const provider = new StaticCacheKeyProvider({ k1: bytes(32, 0xcd) }, 'k1', index);
    const store = new MemoryTokenStore({ cacheKeyProvider: provider });
    await store.setAsync('k', ts.toStorable());
    const shown = [
      inspect(ts, { depth: 9 }), String(ts), `${ts}`,
      inspect(provider, { depth: 9 }), JSON.stringify(provider), String(provider),
      inspect(new RandomCacheKeyProvider()), inspect(new IndexedDBCacheKeyProvider()),
      inspect(store, { depth: 9 }), JSON.stringify(store), String(store),
      inspect(new TransactionStore({ storage: null })),
    ].join('\n');
    for (const secret of ['AT-secret', 'RT-secret', 'ID-secret', b64u(bytes(32, 0xcd)), b64u(index), 'q83N', 'alice@example.com']) {
      assert.ok(!shown.includes(secret), secret);
    }
    // toJSON is unchanged, because applications persist token sets with it.
    assert.equal(JSON.parse(JSON.stringify(ts)).access_token, TOKENS.access_token);
    assert.deepEqual(TokenSet.from(JSON.parse(JSON.stringify(ts))).claims, ts.claims);
    assert.equal(ts.toStorable().access_token, TOKENS.access_token);
    assert.equal(TokenSet.from(ts.toStorable()).refresh_token, TOKENS.refresh_token);
  });
});

describe('token cache: the synchronous methods keep their behaviour', () => {
  it('MemoryTokenStore get/set/delete are synchronous, and the library encrypts what set() wrote at its next read', async () => {
    const map = new Map();
    const store = new MemoryTokenStore({ map });
    assert.equal(store.set('k', { v: 1 }), undefined);
    assert.deepEqual(store.get('k'), { v: 1 });
    assert.equal(store.get('missing'), undefined);
    assert.deepEqual(store.keys(), ['k']);
    assert.deepEqual((await store.getEntry('k')).value, { v: 1 }, 'the library reads it');
    assert.equal(map.has('k'), false, 'and encrypts it: no plaintext left under the key');
    assert.ok([...map.values()].every((e) => 'ct' in e));
    assert.equal(store.get('k'), undefined, 'the synchronous path sees plaintext only');
    assert.deepEqual(store.keys(), ['k'], 'keys() still names it, without the map holding the key');
    store.set('k', { v: 2 });
    assert.deepEqual((await store.getAsync('k')).v, 2, 'a later set() wins over the encrypted entry');
    store.delete('k');
    assert.equal(await store.getAsync('k'), undefined);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(map.size, 0, 'delete() removed the encrypted entry too');
    assert.deepEqual(store.keys(), []);
  });

  it('keys() names what this instance wrote or read, never a slot', async () => {
    const store = new MemoryTokenStore();
    await store.setAsync('acct-1', { a: 1 });
    await store.setAsync('acct-2', { a: 2 });
    store.set('plain', { a: 3 });
    assert.deepEqual(store.keys().sort(), ['acct-1', 'acct-2', 'plain']);
    await store.deleteAsync('acct-1');
    assert.deepEqual(store.keys().sort(), ['acct-2', 'plain']);
  });

  it('WebStorageTokenStore get/set/delete are synchronous and keep their storage format', async () => {
    const storage = fakeStorage();
    const store = new WebStorageTokenStore({ storage, cacheKeyProvider: new RandomCacheKeyProvider() });
    store.set('k', { v: 1 });
    assert.equal(storage.getItem('oidc-caep-client:tokens:k'), JSON.stringify({ v: 1 }));
    assert.deepEqual(store.get('k'), { v: 1 });
    store.delete('k');
    assert.equal(storage.length, 0);
    // A session the previous version wrote is found and encrypted.
    storage.setItem('oidc-caep-client:tokens:old', JSON.stringify(TOKENS));
    assert.equal((await store.getAsync('old')).access_token, TOKENS.access_token);
    assert.equal(storage.getItem('oidc-caep-client:tokens:old'), null);
  });

  it('TransactionStore set/take are synchronous, as before, and takeAsync finds what set() kept', async () => {
    const store = new TransactionStore({ storage: null });
    assert.equal(store.set('s1', { state: 's1', createdAt: Date.now() }), undefined);
    assert.equal(store.take('s1').state, 's1');
    assert.equal(store.take('s1'), undefined);
    store.set('s2', { state: 's2', createdAt: Date.now() });
    assert.equal((await store.takeAsync('s2')).state, 's2');
    assert.equal(store.take('s2'), undefined);
  });
});

describe('token cache: provider failures, unknown keys, and one key per store', () => {
  it('a provider that throws once leaves the entry, and finds it when it works again', async () => {
    const keys = { k1: bytes(32, 5) };
    let failNext = false;
    const provider = {
      current: async () => ({ kid: 'k1', key: keys.k1 }),
      byId: async (kid) => {
        if (failNext) { failNext = false; throw new Error('KMS unavailable'); }
        return keys[kid];
      },
      indexKey: async () => bytes(32, 6),
    };
    const store = new MemoryTokenStore({ cacheKeyProvider: provider });
    await store.setAsync('k', { ok: 1 });
    failNext = true;
    await assert.rejects(store.getEntry('k'), (e) => e.code === 'cache_key_unavailable');
    assert.equal((await store.getAsync('k')).ok, 1, 'the entry was kept');
    let indexFails = true;
    const flaky = { ...provider, indexKey: async () => { if (indexFails) { indexFails = false; throw new Error('down'); } return bytes(32, 6); } };
    const again = new MemoryTokenStore({ cacheKeyProvider: flaky, map: store.backend.map });
    await assert.rejects(again.getEntry('k'), (e) => e.code === 'cache_key_unavailable');
    assert.equal((await again.getAsync('k')).ok, 1);
  });

  it('an unknown kid is a miss: the entry survives for the process that knows the key', async () => {
    const index = bytes(32, 8);
    const map = new Map();
    const a = new MemoryTokenStore({ map, cacheKeyProvider: new StaticCacheKeyProvider({ k2: bytes(32, 2), k1: bytes(32, 1) }, 'k2', index) });
    const b = new MemoryTokenStore({ map, cacheKeyProvider: new StaticCacheKeyProvider({ k1: bytes(32, 1) }, 'k1', index) });
    await a.setAsync('k', { from: 'a' });
    assert.equal(await b.getAsync('k'), undefined, 'B misses');
    assert.equal(map.size, 1, 'the entry survives');
    assert.equal((await a.getAsync('k')).from, 'a', 'A still reads it');
  });

  it('a tag that does not authenticate, or a malformed envelope, is still deleted', async () => {
    const map = new Map();
    const store = new MemoryTokenStore({ map });
    await store.setAsync('k', { x: 1 });
    const slot = await store.slotOf('k');
    map.set(slot, { ...map.get(slot), nonce: '%%%' });
    assert.equal(await store.getAsync('k'), undefined);
    assert.equal(map.size, 0);
  });

  it('the memory store\'s key belongs to the store: two clients over one store read each other\'s entries', async () => {
    const { TokenManager, AccountManager } = await import('../src/index.js');
    const client = { dpopKey: undefined, refresh: async () => { throw new Error('unused'); }, revoke: async () => {} };
    const shared = new MemoryTokenStore();
    const one = new TokenManager(/** @type {any} */ ({ ...client }), { store: shared, autoRefresh: false });
    const two = new TokenManager(/** @type {any} */ ({ ...client }), { store: shared, autoRefresh: false });
    await one.set('sess', new TokenSet(TOKENS));
    assert.equal((await two.get('sess')).access_token, TOKENS.access_token);
    const m1 = new AccountManager(/** @type {any} */ ({ ...client }), { store: shared, tabStore: new MemoryTokenStore(), broadcast: false });
    const m2 = new AccountManager(/** @type {any} */ ({ ...client }), { store: shared, tabStore: new MemoryTokenStore(), broadcast: false });
    await shared.setAsync('accounts', { accounts: [{ key: 'acct-x', iss: 'https://op', sub: 'x', status: 'tokens-missing', addedAt: 1, lastUsedAt: 1 }] });
    await m1.init();
    await m2.init();
    assert.deepEqual(m1.list().map((a) => a.key), ['acct-x']);
    assert.deepEqual(m2.list().map((a) => a.key), ['acct-x']);
    for (const m of [m1, m2, one, two]) m.close();
  });
});

describe('token cache: review fixes', () => {
  /** An application store over a Map, as `asSealedStore` is handed one. */
  const mapStore = (map = new Map()) => ({
    map,
    get: async (k) => map.get(k),
    set: async (k, v) => { map.set(k, v); },
    delete: async (k) => { map.delete(k); },
  });
  const index = bytes(32, 9);

  it('a reader with no key keeps an envelope another reader sealed (a miss, not deleted)', async () => {
    const { asSealedStore } = await import('../src/stores.js');
    const app = mapStore();
    const sealed = asSealedStore(app, { cacheKeyProvider: new StaticCacheKeyProvider({ k1: bytes(32, 1) }, 'k1', index) });
    await sealed.setAsync('acct', { a: 1 });
    // A process with no key reads the slot its own (SHA-256) slot function names: put the envelope there.
    const plain = asSealedStore(app);
    const envelope = app.map.get(await sealed.slotOf('acct'));
    app.map.set(await plain.slotOf('acct'), envelope);
    assert.equal(await plain.getAsync('acct'), undefined);
    assert.equal(app.map.get(await plain.slotOf('acct')), envelope, 'the envelope is still there');
    assert.equal((await sealed.getAsync('acct')).a, 1);
  });

  it('with a key configured, a plaintext value planted at a raw key is removed, never served; the migration path still migrates', async () => {
    const { asSealedStore } = await import('../src/stores.js');
    const app = mapStore();
    const store = asSealedStore(app, { cacheKeyProvider: new StaticCacheKeyProvider({ k1: bytes(32, 1) }, 'k1', index) });
    app.map.set('acct', { ...TOKENS, access_token: 'planted' });
    assert.equal(await store.getAsync('acct'), undefined);
    assert.equal(app.map.has('acct'), false, 'removed');
    assert.equal(app.map.size, 0, 'and not sealed into a slot');

    // The migration path is unchanged: MemoryTokenStore's synchronous set() is still read back.
    const memory = new MemoryTokenStore();
    memory.set('acct', { ...TOKENS });
    assert.equal((await memory.getAsync('acct')).access_token, TOKENS.access_token);
  });

  it('a failed write leaves the plaintext value a synchronous set() kept', async () => {
    let fail = false;
    const provider = new StaticCacheKeyProvider({ k1: bytes(32, 1) }, 'k1', index);
    const flaky = {
      current: async () => { if (fail) throw new Error('KMS unavailable'); return provider.current(); },
      byId: (kid) => provider.byId(kid),
      indexKey: () => provider.indexKey(),
    };
    const store = new MemoryTokenStore({ cacheKeyProvider: flaky });
    store.set('k', { v: 'plain' });
    await new Promise((r) => setTimeout(r, 5));
    fail = true;
    await assert.rejects(store.setAsync('k', { v: 'sealed' }), (e) => e.code === 'cache_key_unavailable');
    assert.deepEqual(store.get('k'), { v: 'plain' }, 'not removed before the write succeeded');
    fail = false;
    await store.setAsync('k', { v: 'sealed' });
    assert.equal(store.get('k'), undefined, 'removed once it did');
    assert.equal((await store.getAsync('k')).v, 'sealed');
  });

  it('a synchronous set() during a setAsync() of the same key wins, whichever finishes last', async () => {
    let release;
    let gated = false;
    const provider = new StaticCacheKeyProvider({ k1: bytes(32, 1) }, 'k1', index);
    const slow = {
      current: async () => {
        if (gated) await new Promise((r) => { release = r; });
        return provider.current();
      },
      byId: (kid) => provider.byId(kid),
      indexKey: () => provider.indexKey(),
    };
    const store = new MemoryTokenStore({ cacheKeyProvider: slow });
    store.set('k', { v: 'old' });
    await new Promise((r) => setTimeout(r, 5));
    gated = true;
    const writing = store.setAsync('k', { v: 'async' });
    while (!release) await new Promise((r) => setTimeout(r, 1));
    store.set('k', { v: 'sync' }); // newer than the write being sealed
    await new Promise((r) => setTimeout(r, 5));
    gated = false;
    release();
    await writing;
    assert.deepEqual(store.get('k'), { v: 'sync' }, 'the plaintext path keeps the newer value');
    assert.equal((await store.getAsync('k')).v, 'sync', 'and the library reads the same value');
  });

  it('two tabs rotating the IndexedDB key keep each other\'s new keys', async () => {
    installIndexedDB(fakeIndexedDB());
    const a = new IndexedDBCacheKeyProvider({ database: 'rot' });
    const b = new IndexedDBCacheKeyProvider({ database: 'rot' });
    await a.current();
    await b.current();
    const kidA = await a.rotate();
    const kidB = await b.rotate();
    const later = new IndexedDBCacheKeyProvider({ database: 'rot' });
    assert.ok(await later.byId(kidA), 'the first rotation survives the second tab\'s');
    assert.ok(await later.byId(kidB));
    assert.equal((await later.current()).kid, kidB);
  });

  it('a base64url value that does not re-encode to itself is malformed', async () => {
    const { fromBase64url } = await import('../src/util.js');
    assert.deepEqual([...fromBase64url('AA')], [0]);
    assert.throws(() => fromBase64url('AB'), /canonical/);
    assert.throws(() => fromBase64url('A='), /base64url/);
    const map = new Map();
    const store = new MemoryTokenStore({ map });
    // Find a value whose ciphertext leaves unused bits in its last base64url character.
    for (let n = 0; ; n++) {
      await store.setAsync('k', { pad: 'x'.repeat(n) });
      const slot = await store.slotOf('k');
      const env = map.get(slot);
      if (env.ct.length % 4 === 0) continue;
      const last = env.ct.at(-1);
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
      const twin = alphabet[alphabet.indexOf(last) ^ 1];
      map.set(slot, { ...env, ct: env.ct.slice(0, -1) + twin });
      assert.equal(await store.getAsync('k'), undefined, 'not decrypted');
      assert.equal(map.has(slot), false, 'deleted as malformed');
      break;
    }
  });
});
