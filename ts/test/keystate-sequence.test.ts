// vectors/keystate-sequence.json (§9.2)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { Verifier } from '../src/index.ts';
import { caseEvent, loadVectors, toConfig } from './helpers.ts';

const v = loadVectors('keystate-sequence.json');

describe('keystate-sequence.json', () => {
  for (const c of v.cases) {
    it(c.name, () => {
      const verifier = new Verifier(toConfig(c.config));
      for (const [i, s] of c.steps.entries()) {
        const result = verifier.offerKeyState(caseEvent(s));
        const recs = [...verifier.records.values()];
        assert.ok(recs.length <= 1, 'a sequence case uses one identity');
        const rec = recs[0];
        assert.deepEqual(
          { result, current: rec ? [rec.current.rootEpoch, rec.current.seq] : null, tainted_epoch: rec?.taintedEpoch ?? null },
          { result: s.result, current: s.current, tainted_epoch: s.tainted_epoch },
          `step ${i}`,
        );
      }
    });
  }
});
