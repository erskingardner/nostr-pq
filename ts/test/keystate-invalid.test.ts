// vectors/keystate-invalid.json (§9.1)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validateKeyState } from '../src/index.ts';
import { caseEvent, loadVectors, toConfig } from './helpers.ts';

const v = loadVectors('keystate-invalid.json');

describe('keystate-invalid.json', () => {
  for (const c of v.cases) {
    it(`${c.name} → ${c.code}`, () => {
      const r = validateKeyState(caseEvent(c), toConfig(c.config));
      assert.equal(r.ok ? 'ok' : r.code, c.code);
    });
  }
});
