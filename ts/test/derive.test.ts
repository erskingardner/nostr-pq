// vectors/derive.json (§4, §6)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  bip39Seed, derive, fromHex, hostKey, hotKeyFromSecret, kemKey, keyId, pqSeedFromMnemonic, rootKey, toHex,
} from '../src/index.ts';
import { loadVectors } from './helpers.ts';

const v = loadVectors('derive.json');
const attempt = <T>(f: () => T): T | null => { try { return f(); } catch { return null; } };

describe('derive.json', () => {
  for (const [i, c] of v.mnemonic.entries()) {
    it(`mnemonic[${i}] ${c.mnemonic.split(' ').length} words`, () => {
      const seed = attempt(() => bip39Seed(c.mnemonic, c.passphrase));
      assert.equal(seed && toHex(seed), c.bip39_seed);
      const pq = attempt(() => pqSeedFromMnemonic(c.mnemonic, c.passphrase));
      assert.equal(pq && toHex(pq), c.pq_seed);
    });
  }
  for (const [i, c] of v.derive.entries()) {
    it(`derive[${i}] ${c.purpose}/${c.index}/${c.alg}`, () =>
      assert.equal(toHex(derive(fromHex(c.seed), c.purpose, BigInt(c.index), c.alg, c.len)), c.out));
  }
  for (const [i, c] of v.root.entries()) {
    it(`root[${i}] index ${c.index}`, () => {
      const r = rootKey(fromHex(c.seed), c.index);
      assert.equal(toHex(r.seed96), c.seed96);
      assert.equal(toHex(r.pk), c.pk);
    });
  }
  for (const [i, c] of v.kem.entries()) {
    it(`kem[${i}] index ${c.index}`, () => {
      const k = kemKey(fromHex(c.pq_seed), c.index);
      assert.equal(toHex(k.seed), c.seed);
      assert.equal(toHex(k.pk), c.pk);
    });
  }
  for (const [i, c] of v.host.entries()) {
    it(`host[${i}] index ${c.index}`, () => {
      const h = hostKey(fromHex(c.pq_seed), c.index);
      assert.ok(h);
      assert.equal(toHex(h.secret), c.secret);
      assert.equal(toHex(h.pubkey), c.pubkey);
    });
  }
  for (const [i, c] of v.hot.entries()) {
    it(`hot[${i}] ${c.alg}`, () => {
      const k = hotKeyFromSecret(c.alg, fromHex(c.secret));
      assert.equal(toHex(k.pk), c.pk);
      assert.equal(toHex(keyId(c.alg, k.pk)), c.key_id);
    });
  }
});
