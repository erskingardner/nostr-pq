// vectors/framing.json (§3)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { enc, fromHex, H, toHex } from '../src/index.ts';
import { loadVectors } from './helpers.ts';

const v = loadVectors('framing.json');

describe('framing.json', () => {
  for (const [i, c] of v.enc.entries()) {
    it(`enc[${i}]`, () => assert.equal(toHex(enc(...c.fields.map(fromHex))), c.out));
  }
  for (const [i, c] of v.h.entries()) {
    it(`h[${i}] ${c.label}`, () => assert.equal(toHex(H(c.label, ...c.fields.map(fromHex))), c.out));
  }
});
