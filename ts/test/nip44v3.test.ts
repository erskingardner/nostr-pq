// NIP-44 v3 (X-Wing) shared vectors + randomized / multi-KEM-key round-trips.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  calcPaddedLen, freshPqSeed, fromHex, kemKey, nip44V3Decrypt, nip44V3DecryptAny,
  nip44V3Encrypt, nip44V3EncryptDeterministic, Nip44V3Error, toHex, utf8,
} from '../src/index.ts';
import { loadVectors } from './helpers.ts';

const v = loadVectors('nip44-v3.json');

describe('nip44-v3.json', () => {
  it('calcPaddedLen matches every boundary', () => {
    for (const [unpadded, padded] of v.padded_len as [number, number][]) {
      assert.equal(calcPaddedLen(unpadded), padded, `len=${unpadded}`);
    }
  });

  for (const c of v.valid) {
    it(`valid: ${c.name}`, () => {
      const payload = nip44V3EncryptDeterministic(c.plaintext, fromHex(c.recipient_pk), fromHex(c.eseed), fromHex(c.nonce));
      assert.equal(payload, c.payload);
      assert.equal(nip44V3Decrypt(payload, fromHex(c.recipient_seed)), c.plaintext);
    });
  }

  for (const c of v.valid_long) {
    it(`valid_long: ${c.name}`, () => {
      const pt = c.plaintext_char.repeat(c.plaintext_len);
      const payload = nip44V3EncryptDeterministic(pt, fromHex(c.recipient_pk), fromHex(c.eseed), fromHex(c.nonce));
      assert.equal(toHex(sha256(utf8(payload))), c.payload_sha256);
      assert.equal(nip44V3Decrypt(payload, fromHex(c.recipient_seed)), pt);
    });
  }

  for (const c of v.invalid_decrypt) {
    it(`invalid: ${c.name} → ${c.error}`, () => {
      assert.throws(
        () => nip44V3Decrypt(c.payload, fromHex(c.recipient_seed)),
        (e: unknown) => e instanceof Nip44V3Error && e.code === c.error,
      );
    });
  }
});

describe('nip44-v3 randomized & multi-KEM rotation', () => {
  it('randomized encrypt differs on each call and decrypts across rotated KEM keys', () => {
    const seed = freshPqSeed();
    const k0 = kemKey(seed, 0);
    const k1 = kemKey(seed, 1);
    const a = nip44V3Encrypt('secret rumor', k0.pk);
    const b = nip44V3Encrypt('secret rumor', k0.pk);
    assert.notEqual(a, b);
    assert.equal(nip44V3Decrypt(a, k0.seed), 'secret rumor');

    const c = nip44V3Encrypt('after rotation', k1.pk);
    assert.deepEqual(nip44V3DecryptAny(a, [k1.seed, k0.seed]), { index: 1, plaintext: 'secret rumor' });
    assert.deepEqual(nip44V3DecryptAny(c, [k1.seed, k0.seed]), { index: 0, plaintext: 'after rotation' });
  });
});
