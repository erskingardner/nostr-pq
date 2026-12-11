// Library behavior beyond the vectors: hedged (production) signing round-trips, and the strict
// event-JSON rules of §9.1 step 1 on inputs the vectors don't spell out.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  bytesEqual, defaultConfig, deriveIdentity, freshPqSeed, generateHotKey, hotEntry, MLDSA44, nextHostKey, pqIdTag, rootChainAt,
  MLDSA87, SCHNORR, signDaily, signKeyState, toHex, validateKeyState, Verifier,
} from '../src/index.ts';

describe('hedged signing round-trips (production mode)', () => {
  const pqSeed = freshPqSeed();
  const id = deriveIdentity(pqSeed, null, 1);
  const home = nextHostKey(pqSeed, 0);
  const device = generateHotKey(SCHNORR);
  const pq = generateHotKey(MLDSA44);
  const pq87 = generateHotKey(MLDSA87); // optional algorithm (§2)
  const { rootSk, ...chain } = rootChainAt(id, 0);
  const body = {
    ...chain, seq: 0, home: home.pubkey, kem: null, hotMin: null,
    hot: [hotEntry(SCHNORR, device.pk, 'active', 1_800_000_000 + 86400), hotEntry(MLDSA44, pq.pk, 'active'), hotEntry(MLDSA87, pq87.pk, 'active')],
  };
  const config = { ...defaultConfig(), kindKeyState: 30999 }; // the kind is configuration, not a constant
  const sign = () => signKeyState({ body, createdAt: 1_800_000_000, rootSk, hostSecret: home.secret, kindKeyState: config.kindKeyState });

  it('two hedged signings of one state differ in bytes but share the state digest', () => {
    const [a, b] = [sign(), sign()];
    assert.notEqual(a.sig, b.sig);
    const [ra, rb] = [validateKeyState(a, config), validateKeyState(b, config)];
    assert.ok(ra.ok && rb.ok);
    assert.ok(bytesEqual(ra.state.digest, rb.state.digest));
    assert.ok(!bytesEqual(ra.state.rootsig, rb.state.rootsig));
    const v = new Verifier(config);
    assert.equal(v.offerKeyState(a), 'accepted');
    assert.equal(v.offerKeyState(JSON.stringify(b)), 'duplicate');
  });

  it('hedged daily events verify on both paths', () => {
    const v = new Verifier(config);
    v.offerKeyState(sign());
    const tags = [pqIdTag(id.pqId, home.pubkey)];
    const base = { createdAt: 1_800_000_100, kind: 1, tags, content: 'hi' };
    const schnorrEvent = signDaily({ ...base, carrierSecret: device.secret });
    const carrier = generateHotKey(SCHNORR);
    const pqEvent = signDaily({ ...base, carrierSecret: carrier.secret, pq });
    assert.equal(v.verifyDaily(schnorrEvent, 1_800_000_200).outcome, 'valid');
    const r = v.verifyDaily(pqEvent, 1_800_000_200);
    assert.equal(r.outcome, 'valid');
    assert.equal(r.pqId, toHex(id.pqId));
  });

  it('an optional-algorithm pqsig is valid, or unsupported where not implemented', () => {
    const state = sign();
    const ev = signDaily({ createdAt: 1_800_000_100, kind: 1, tags: [pqIdTag(id.pqId, home.pubkey)], content: 'hi', carrierSecret: generateHotKey(SCHNORR).secret, pq: pq87 });
    const full = new Verifier(config);
    full.offerKeyState(state);
    assert.equal(full.verifyDaily(ev, 1_800_000_200).outcome, 'valid');
    const minimal = new Verifier({ ...config, hotAlgs: [SCHNORR, MLDSA44] });
    assert.equal(minimal.offerKeyState(state), 'accepted'); // key-state validity never depends on hotAlgs
    assert.equal(minimal.verifyDaily(ev, 1_800_000_200).outcome, 'unsupported');
    assert.throws(() => new Verifier({ ...config, hotAlgs: [SCHNORR] }), /ml-dsa-44/);
  });
});

describe('strict event JSON (§9.1 step 1)', () => {
  const ev = { id: '00'.repeat(32), pubkey: '00'.repeat(32), created_at: 1, kind: 1, tags: [], content: '', sig: '00'.repeat(64) };
  const text = JSON.stringify(ev);
  const code = (s: string) => { const r = validateKeyState(s, defaultConfig()); return r.ok ? 'ok' : r.code; };
  it('well-formed text gets past bad_event_json', () => assert.equal(code(text), 'bad_event_id'));
  for (const [what, s] of [
    ['created_at as 1.0', text.replace('"created_at":1', '"created_at":1.0')],
    ['created_at as 1e0', text.replace('"created_at":1', '"created_at":1e0')],
    ['kind beyond 2^53 (lossy in JSON.parse)', text.replace('"kind":1', '"kind":18446744073709551617')],
    ['duplicate key', text.replace('"kind":1', '"kind":1,"kind":1')],
    ['lone surrogate escape in content', text.replace('"content":""', '"content":"\\udc00"')],
    ['created_at as -0', text.replace('"created_at":1', '"created_at":-0')],
    ['kind with a + sign', text.replace('"kind":1', '"kind":+1')],
    ['a top-level array', JSON.stringify(Object.values(ev))],
    ['raw control character', text.replace('"content":""', '"content":"\u0001"')],
  ]) {
    it(`${what} → bad_event_json`, () => assert.equal(code(s), 'bad_event_json'));
  }
  it('a parsed object with an extra key or -0 → bad_event_json', () => {
    const r1 = validateKeyState({ ...ev, relay: 'x' }, defaultConfig());
    const r2 = validateKeyState({ ...ev, created_at: -0 }, defaultConfig());
    assert.deepEqual([r1.ok || r1.code, r2.ok || r2.code], ['bad_event_json', 'bad_event_json']);
  });
  it('invalid UTF-8 bytes → bad_event_json', () => {
    const r = validateKeyState(Uint8Array.of(0x7b, 0xff, 0x7d), defaultConfig());
    assert.equal(r.ok ? 'ok' : r.code, 'bad_event_json');
  });
});
