// Known-answer tests for the third-party primitives the TypeScript implementation composes.
// Data comes from kat/data/ (see kat/data/SOURCES.json). Run with `node kat.mjs`.
import { readFileSync } from 'node:fs';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { schnorr } from '@noble/curves/secp256k1.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { hexToBytes as hx, bytesToHex as toHex } from '@noble/hashes/utils.js';
import { entropyToMnemonic, mnemonicToSeedSync } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

const load = (n) => JSON.parse(readFileSync(new URL(`../data/${n}`, import.meta.url)));
const tests = (groups) => groups.flatMap((g) => g.tests.map((t) => [g, t]));
const eq = (a, hex) => toHex(a) === hex.toLowerCase();
const attempt = (f) => { try { return f(); } catch { return false; } };

let allOk = true;
function tally(name, body) {
  let pass = 0, fail = 0;
  body((ok, what) => { if (ok) pass++; else { fail++; console.error(`FAIL ${name}: ${what}`); } });
  console.log(`${name.padEnd(22)} ${String(pass).padStart(4)} passed ${String(fail).padStart(3)} failed`);
  allOk &&= fail === 0 && pass > 0;
}

tally('is_off_secp256k1', (check) => {
  // lift_x failure, as implemented by noble-curves (BIP-340 lift_x).
  for (const v of load('offcurve.json')) {
    const off = attempt(() => (schnorr.utils.lift_x(BigInt('0x' + v.x)), 'on')) !== 'on';
    check(off === v.off_curve, v.x);
  }
});

tally('HKDF-SHA512', (check) => {
  for (const v of load('hkdf-sha512.json')) {
    const okm = attempt(() => hkdf(sha512, hx(v.ikm), hx(v.salt), hx(v.info), v.size));
    check(v.result === 'valid' ? okm && eq(okm, v.okm) : okm === false, `tc ${v.tcId}`);
  }
});

tally('BIP-39', (check) => {
  const d = load('bip39.json');
  for (const v of d.vectors) {
    check(entropyToMnemonic(hx(v.entropy), wordlist) === v.mnemonic, 'mnemonic');
    check(eq(mnemonicToSeedSync(v.mnemonic, d.passphrase), v.seed), 'seed');
  }
});

tally('BIP-340', (check) => {
  for (const v of load('bip340.json')) {
    const msg = hx(v.message);
    if (v.secret_key) check(eq(schnorr.sign(msg, hx(v.secret_key), hx(v.aux_rand)), v.signature), `sign ${v.index}`);
    const ok = attempt(() => schnorr.verify(hx(v.signature), msg, hx(v.public_key)));
    check(ok === v.valid, `verify ${v.index} ${v.comment}`);
  }
});

tally('X-Wing (draft-11)', (check) => {
  for (const v of load('x-wing.json')) {
    const { publicKey, secretKey } = xwing.keygen(hx(v.seed));
    check(eq(publicKey, v.pk), 'pk');
    const { cipherText, sharedSecret } = xwing.encapsulate(publicKey, hx(v.eseed));
    check(eq(cipherText, v.ct) && eq(sharedSecret, v.ss), 'encap');
    check(eq(xwing.decapsulate(cipherText, secretKey), v.ss), 'decap');
  }
});

tally('ML-KEM-768', (check) => {
  const d = load('ml-kem-768.json');
  for (const [, v] of tests(d.keyGen)) {
    const { publicKey, secretKey } = ml_kem768.keygen(hx(v.d + v.z));
    check(eq(publicKey, v.ek) && eq(secretKey, v.dk), `keyGen ${v.tcId}`);
  }
  for (const [g, v] of tests(d.encapDecap)) {
    if (g.function === 'encapsulation') {
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(hx(v.ek), hx(v.m));
      check(eq(cipherText, v.c) && eq(sharedSecret, v.k), `encap ${v.tcId}`);
    } else {
      check(eq(ml_kem768.decapsulate(hx(v.c), hx(v.dk)), v.k), `decap ${v.tcId} (${v.reason})`);
    }
  }
});

for (const [level, ml_dsa] of [['44', ml_dsa44], ['65', ml_dsa65], ['87', ml_dsa87]]) {
  tally(`ML-DSA-${level}`, (check) => {
    const d = load(`ml-dsa-${level}.json`);
    for (const [, v] of tests(d.keyGen)) {
      const { publicKey, secretKey } = ml_dsa.keygen(hx(v.seed));
      check(eq(publicKey, v.pk) && eq(secretKey, v.sk), `keyGen ${v.tcId}`);
    }
    for (const [g, v] of tests(d.sigGen)) {
      const extraEntropy = g.deterministic ? false : hx(v.rnd);
      const sig = ml_dsa.sign(hx(v.message), hx(v.sk), { context: hx(v.context), extraEntropy });
      check(eq(sig, v.signature), `sigGen ${v.tcId}`);
    }
    for (const [, v] of tests(d.sigVer)) {
      const ok = attempt(() => ml_dsa.verify(hx(v.signature), hx(v.message), hx(v.pk), { context: hx(v.context) }));
      check(ok === v.testPassed, `sigVer ${v.tcId} (${v.reason})`);
    }
  });
}

tally('SLH-DSA-SHA2-256s', (check) => {
  const d = load('slh-dsa-sha2-256s.json');
  for (const [, v] of tests(d.keyGen)) {
    const { publicKey, secretKey } = slh_dsa_sha2_256s.keygen(hx(v.skSeed + v.skPrf + v.pkSeed));
    check(eq(publicKey, v.pk) && eq(secretKey, v.sk), `keyGen ${v.tcId}`);
  }
  for (const [g, v] of tests(d.sigGen)) {
    const extraEntropy = g.deterministic ? false : hx(v.additionalRandomness);
    const sig = slh_dsa_sha2_256s.sign(hx(v.message), hx(v.sk), { context: hx(v.context), extraEntropy });
    check(eq(sig, v.signature), `sigGen ${v.tcId}`);
  }
  for (const [, v] of tests(d.sigVer)) {
    const ok = attempt(() => slh_dsa_sha2_256s.verify(hx(v.signature), hx(v.message), hx(v.pk), { context: hx(v.context) }));
    check(ok === v.testPassed, `sigVer ${v.tcId} (${v.reason})`);
  }
});

process.exit(allOk ? 0 : 1);
