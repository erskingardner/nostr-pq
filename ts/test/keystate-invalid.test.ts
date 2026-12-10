// vectors/keystate-invalid.json (§9.1). Rejection is normative; the code is recommended (D-037).
// `advisory` cases test strict JSON (a SHOULD). This implementation is strict, so it asserts the
// code for every case and labels advisory ones in the test name.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validateKeyState } from '../src/index.ts';
import { caseEvent, loadVectors, toConfig } from './helpers.ts';

const v = loadVectors('keystate-invalid.json');

describe('keystate-invalid.json', () => {
  for (const c of v.cases) {
    it(`${c.name} → ${c.code}${c.advisory ? ' [advisory]' : ''}`, () => {
      const r = validateKeyState(caseEvent(c), toConfig(c.config));
      assert.equal(r.ok ? 'ok' : r.code, c.code);
    });
  }
});
