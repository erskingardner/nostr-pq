// vectors/identity.json (§5)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { isOffSecp256k1, pqIdCandidate, toHex } from '../src/index.ts';
import { identityFor, loadVectors } from './helpers.ts';

const v = loadVectors('identity.json');

describe('identity.json', () => {
  for (const c of v.cases) {
    it(c.name, () => {
      const id = identityFor(c.pq_seed, c.standby_seed, c.chain_len);
      assert.deepEqual(id.roots.map((r) => toHex(r.pk)), c.roots);
      assert.deepEqual(id.next.map(toHex), c.next);
      assert.equal(id.nonce, c.nonce);
      assert.equal(toHex(id.pqId), c.pq_id);
      const candidates = Array.from({ length: c.nonce + 1 }, (_, i) => pqIdCandidate(i, id.roots[0], id.next[0]));
      assert.deepEqual(candidates.map(toHex), c.candidates);
      candidates.forEach((x, i) => assert.equal(isOffSecp256k1(x), i === c.nonce));
    });
  }
});
