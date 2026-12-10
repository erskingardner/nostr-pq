// vectors/serialization.json (§1.4)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { eventId, serialize, toHex } from '../src/index.ts';
import { loadVectors } from './helpers.ts';

const v = loadVectors('serialization.json');

describe('serialization.json', () => {
  for (const [i, c] of v.cases.entries()) {
    it(`case ${i}`, () => {
      const s = serialize(c.pubkey, c.created_at, c.kind, c.tags, c.content);
      assert.equal(toHex(s), c.serialized);
      assert.equal(eventId(c), c.id);
      // §1.4 says this is exactly JSON.stringify's output; check that claim too.
      assert.equal(new TextDecoder().decode(s), JSON.stringify([0, c.pubkey, c.created_at, c.kind, c.tags, c.content]));
    });
  }
});
