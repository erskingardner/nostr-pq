// vectors/encoding.json (§1.1–1.3)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseB64, parseDec, parseHex, toB64, toHex } from '../src/index.ts';
import { loadVectors } from './helpers.ts';

const v = loadVectors('encoding.json');

describe('encoding.json', () => {
  for (const c of v.base64) {
    it(`base64 ${JSON.stringify(c.input)} len=${c.len}`, () => {
      const b = parseB64(c.input, c.len);
      assert.equal(b !== null, c.valid);
      if (c.valid) { assert.equal(toHex(b!), c.bytes); assert.equal(toB64(b!), c.input); }
    });
  }
  for (const c of v.hex) {
    it(`hex ${JSON.stringify(c.input)} len=${c.len}`, () => {
      const b = parseHex(c.input, c.len);
      assert.equal(b !== null, c.valid);
      if (c.valid) assert.equal(toHex(b!), c.bytes);
    });
  }
  for (const c of v.decimal) {
    it(`decimal ${JSON.stringify(c.input)}`, () => assert.equal(parseDec(c.input), c.valid ? c.value : null));
  }
});
