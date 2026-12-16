// Guards that the checker covers every vector file and every case array in it.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { loadVectors, vectorFiles } from './helpers.ts';

const HANDLED: Record<string, string[]> = {
  'framing.json': ['enc', 'h'],
  'encoding.json': ['base64', 'hex', 'decimal'],
  'serialization.json': ['cases'],
  'derive.json': ['mnemonic', 'derive', 'root', 'kem', 'host', 'hot'],
  'identity.json': ['cases'],
  'keystate-valid.json': ['cases'],
  'keystate-invalid.json': ['cases'],
  'keystate-sequence.json': ['cases'],
  'daily.json': ['cases', 'key_states', 'key_state_inputs'],
  'nip44-v3.json': ['padded_len', 'valid', 'valid_long', 'invalid_decrypt'],
};

describe('vector coverage', () => {
  it('every vector file is checked', () => assert.deepEqual(vectorFiles(), Object.keys(HANDLED).sort()));
  for (const f of vectorFiles()) {
    it(`${f}: every field is handled, spec_version 0.5`, () => {
      const v = loadVectors(f);
      assert.equal(v.spec_version, '0.5');
      const fields = Object.keys(v).filter((k) => k !== 'spec_version' && k !== 'description').sort();
      assert.deepEqual(fields, [...(HANDLED[f] ?? [])].sort());
    });
  }
});
