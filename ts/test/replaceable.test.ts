// Multi-device replaceable-event resolution (wire §10.5, XX.md Open Question 3).
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  defaultConfig, deriveIdentity, generateHotKey, hotEntry, MLDSA44, nextHostKey, pqIdTag,
  resolveReplaceable, rootChainAt, SCHNORR, signDaily, signKeyState, slotKey, toHex, Verifier,
} from '../src/index.ts';

const T0 = 1_800_000_000;
const EXP = T0 + 10_000_000;

describe('multi-device replaceable-event resolution', () => {
  const pqSeed = new Uint8Array(32).fill(10);
  const id = deriveIdentity(pqSeed, null, 2);
  const pqIdHex = toHex(id.pqId);
  const home = nextHostKey(pqSeed, 0);
  const phone = generateHotKey(SCHNORR);
  const laptopCarrier = generateHotKey(SCHNORR);
  const laptopPq = generateHotKey(MLDSA44);
  const mallory = generateHotKey(SCHNORR);
  const cfg = defaultConfig();
  const { rootSk, ...chain } = rootChainAt(id, 0);

  const pqTag = () => pqIdTag(id.pqId, home.pubkey);
  const slot0 = slotKey(pqIdHex, { type: 'regular', kind: 0 });

  it('merges across home/device/PQ keys, falls back on revocation, preserves anchors & clean retirement', () => {
    const body0 = {
      ...chain, seq: 0, home: home.pubkey, kem: null, hotMin: null,
      hot: [
        hotEntry(SCHNORR, home.pubkey, 'active', EXP),
        hotEntry(SCHNORR, phone.pk, 'active', EXP),
        hotEntry(MLDSA44, laptopPq.pk, 'active'),
      ],
    };
    const ks0 = signKeyState({ body: body0, createdAt: T0, rootSk, hostSecret: home.secret, kindKeyState: cfg.kindKeyState, rand: 'deterministic' });
    const v = new Verifier(cfg);
    assert.equal(v.offerKeyState(ks0), 'accepted');

    const homeP0 = signDaily({ carrierSecret: home.secret, createdAt: T0 + 10, kind: 0, tags: [], content: '{"name":"Alice (home)"}', rand: 'deterministic' });
    const phoneP0 = signDaily({ carrierSecret: phone.secret, createdAt: T0 + 20, kind: 0, tags: [pqTag()], content: '{"name":"Alice (phone)"}', rand: 'deterministic' });
    const impostorP0 = signDaily({ carrierSecret: mallory.secret, createdAt: T0 + 99, kind: 0, tags: [pqTag()], content: '{"name":"Mallory"}', rand: 'deterministic' });
    const note = signDaily({ carrierSecret: phone.secret, createdAt: T0 + 30, kind: 1, tags: [pqTag()], content: 'hello', rand: 'deterministic' });

    const before = resolveReplaceable(v, [ks0, homeP0, phoneP0, impostorP0, note], T0 + 200);
    assert.equal(before.size, 1);
    assert.equal(before.get(slot0)?.id, phoneP0.id);

    // Phone is stolen: thief posts a newer kind:0 and a backdated one before revoked_at.
    const thiefAfter = signDaily({ carrierSecret: phone.secret, createdAt: T0 + 60, kind: 0, tags: [pqTag()], content: '{"name":"pwned"}', rand: 'deterministic' });
    const thiefBackdated = signDaily({ carrierSecret: phone.secret, createdAt: T0 + 40, kind: 0, tags: [pqTag()], content: '{"name":"backdated"}', rand: 'deterministic' });

    const body1 = {
      ...body0, seq: 1,
      hot: [
        hotEntry(SCHNORR, home.pubkey, 'active', EXP),
        hotEntry(SCHNORR, phone.pk, 'revoked', T0 + 50),
        hotEntry(MLDSA44, laptopPq.pk, 'active'),
      ],
    };
    const ks1 = signKeyState({ body: body1, createdAt: T0 + 100, rootSk, hostSecret: home.secret, kindKeyState: cfg.kindKeyState, rand: 'deterministic' });
    assert.equal(v.offerKeyState(ks1), 'accepted');

    const all = [homeP0, phoneP0, thiefAfter, thiefBackdated, impostorP0];
    // Without anchors, every unanchored phone event is dropped -> falls back to homeP0.
    assert.equal(resolveReplaceable(v, all, T0 + 200).get(slot0)?.id, homeP0.id);

    // With an anchor on phoneP0 before revoked_at, phoneP0 stays valid_historical and wins over homeP0.
    const anchored = resolveReplaceable(v, all, T0 + 200, (ev) => (ev.id === phoneP0.id ? T0 + 45 : undefined));
    assert.equal(anchored.get(slot0)?.id, phoneP0.id);

    // Laptop publishes a PQ-signed kind:0 -> wins over everything.
    const laptopP0 = signDaily({
      carrierSecret: laptopCarrier.secret, createdAt: T0 + 150, kind: 0, tags: [pqTag()],
      content: '{"name":"Alice (laptop PQ)"}', pq: laptopPq, rand: 'deterministic',
    });
    assert.equal(resolveReplaceable(v, [homeP0, phoneP0, thiefAfter, laptopP0], T0 + 200).get(slot0)?.id, laptopP0.id);

    // Clean retirement keeps laptopP0 as valid_historical.
    const body2 = {
      ...body1, seq: 2,
      hot: [
        hotEntry(SCHNORR, home.pubkey, 'active', EXP),
        hotEntry(SCHNORR, phone.pk, 'revoked', T0 + 50),
        hotEntry(MLDSA44, laptopPq.pk, 'retired', T0 + 180),
      ],
    };
    const ks2 = signKeyState({ body: body2, createdAt: T0 + 190, rootSk, hostSecret: home.secret, kindKeyState: cfg.kindKeyState, rand: 'deterministic' });
    assert.equal(v.offerKeyState(ks2), 'accepted');
    assert.equal(resolveReplaceable(v, [homeP0, laptopP0], T0 + 200).get(slot0)?.id, laptopP0.id);
  });

  it('breaks created_at ties by lowest id and separates addressable d tags', () => {
    const body0 = {
      ...chain, seq: 0, home: home.pubkey, kem: null, hotMin: null,
      hot: [
        hotEntry(SCHNORR, home.pubkey, 'active', EXP),
        hotEntry(SCHNORR, phone.pk, 'active', EXP),
      ],
    };
    const ks0 = signKeyState({ body: body0, createdAt: T0, rootSk, hostSecret: home.secret, kindKeyState: cfg.kindKeyState, rand: 'deterministic' });
    const v = new Verifier(cfg);
    assert.equal(v.offerKeyState(ks0), 'accepted');

    const a = signDaily({ carrierSecret: home.secret, createdAt: T0 + 50, kind: 3, tags: [], content: 'A', rand: 'deterministic' });
    const b = signDaily({ carrierSecret: phone.secret, createdAt: T0 + 50, kind: 3, tags: [pqTag()], content: 'B', rand: 'deterministic' });
    const expected = a.id < b.id ? a.id : b.id;
    const slot3 = slotKey(pqIdHex, { type: 'regular', kind: 3 });
    assert.equal(resolveReplaceable(v, [a, b], T0 + 100).get(slot3)?.id, expected);
    assert.equal(resolveReplaceable(v, [b, a], T0 + 100).get(slot3)?.id, expected);

    const p1v1 = signDaily({ carrierSecret: home.secret, createdAt: T0 + 10, kind: 30023, tags: [['d', 'hello']], content: 'v1', rand: 'deterministic' });
    const p1v2 = signDaily({ carrierSecret: phone.secret, createdAt: T0 + 20, kind: 30023, tags: [['d', 'hello'], pqTag()], content: 'v2', rand: 'deterministic' });
    const p2 = signDaily({ carrierSecret: phone.secret, createdAt: T0 + 15, kind: 30023, tags: [['d', 'other'], pqTag()], content: 'other', rand: 'deterministic' });
    const res = resolveReplaceable(v, [p1v1, p1v2, p2], T0 + 100);
    assert.equal(res.get(slotKey(pqIdHex, { type: 'addressable', kind: 30023, d: 'hello' }))?.id, p1v2.id);
    assert.equal(res.get(slotKey(pqIdHex, { type: 'addressable', kind: 30023, d: 'other' }))?.id, p2.id);
  });
});
