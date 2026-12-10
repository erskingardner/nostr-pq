// vectors/keystate-valid.json (§7, §8, §9.1)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { toHex, validateKeyState } from '../src/index.ts';
import { buildKeyState, loadVectors, nip01, toConfig } from './helpers.ts';

const v = loadVectors('keystate-valid.json');

describe('keystate-valid.json', () => {
  for (const c of v.cases) {
    it(c.name, () => {
      const config = toConfig(c.config);
      assert.deepEqual(nip01(buildKeyState(c.input, config.kindKeyState)), c.event, 'rebuilt event differs');
      const r = validateKeyState(c.event, config);
      assert.ok(r.ok, r.ok ? '' : `rejected: ${r.code}`);
      assert.equal(toHex(r.state.digest), c.digest);
    });
  }
});
