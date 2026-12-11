# Primitive known-answer tests

These check that the third-party libraries both implementations compose actually
implement the standards, using upstream vectors only. They test the libraries, not
our protocol. Protocol vectors live in `../vectors/`.

| File | Source | Checks |
| --- | --- | --- |
| `slh-dsa-sha2-256s.json` | NIST ACVP (FIPS 205) | seeded keygen (SK.seed ‖ SK.prf ‖ PK.seed), pure sign with context (deterministic and hedged), verify incl. negative cases |
| `ml-dsa-44.json`, `ml-dsa-65.json`, `ml-dsa-87.json` | NIST ACVP (FIPS 204) | keygen from ξ, pure sign with context (rnd = 0³² and explicit rnd), verify incl. negative cases |
| `ml-kem-768.json` | NIST ACVP (FIPS 203) | keygen from d ‖ z, encapsulation with fixed m, decapsulation incl. implicit rejection |
| `x-wing.json` | draft-connolly-cfrg-xwing-kem-11, Appendix C | keygen from 32-byte seed, derandomized encapsulation, decapsulation |
| `bip340.json` | bitcoin/bips | Schnorr sign with aux_rand, verify incl. negative cases |
| `bip39.json` | trezor/python-mnemonic | entropy → mnemonic, mnemonic → 64-byte seed |
| `hkdf-sha512.json` | Wycheproof | HKDF-SHA512 incl. over-length output rejection |
| `offcurve.json` | `offcurve_cases.py` (Euler criterion, no EC library) | that the library `lift_x` / x-only parse agrees with the arithmetic definition of `is_off_secp256k1` |

Exact upstream commits and file hashes: `data/SOURCES.json`.

Run both stacks: `./run.sh`. Regenerate data: see the usage line in `extract.py`.
