# NIP-44 v3 (X-Wing): Provisional Encryption Envelope Specification

**Version 0.1** · 2026-12-14 · status: provisional; implemented in `rust/` and `ts/`

This document specifies **NIP-44 version `0x03`**: a post-quantum hybrid encrypted payload
format built on **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`), designed as the Phase 1
message encryption envelope for [NIP-XX](https://github.com/nostr-protocol/nips/pull/2566)
and a drop-in payload format for NIP-59 seals (`kind: 13`), NIP-59 gift wraps (`kind: 1059` /
`21059`), NIP-17 direct messages, and Marmot/MLS Welcomes.

It stays as close to NIP-44 v2 (`44.md`) as possible: identical padding (including the
extended length prefix), HKDF-SHA256, ChaCha20, HMAC-SHA256 (Encrypt-then-MAC), and standard
padded Base64. Only the key agreement changes—from static-static `secp256k1` ECDH to one-way
X-Wing encapsulation—with explicit AAD binding of the algorithm, version, recipient public
key, and KEM ciphertext.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

## 1. Primitives and constants

| Constant | Value | Meaning |
| --- | --- | --- |
| `VERSION` | `0x03` (`3`) | NIP-44 version byte for X-Wing. |
| `SALT` | `"nip44-v3"` (8 ASCII bytes) | HKDF-SHA256 salt. |
| `KEM_ALG` | `"x-wing"` (6 ASCII bytes) | KEM algorithm identifier (wire spec §2). |
| `PK_LEN` | `1216` bytes | X-Wing encapsulation (public) key length. |
| `CT_LEN` | `1120` bytes | X-Wing ciphertext length. |
| `SS_LEN` | `32` bytes | X-Wing shared secret length. |
| `NONCE_LEN` | `32` bytes | Per-message random nonce length. |
| `MAC_LEN` | `32` bytes | HMAC-SHA256 tag length. |
| `MIN_PLAINTEXT_LEN` | `1` byte | Smallest UTF-8 plaintext (matches NIP-44 v2). |
| `MAX_PLAINTEXT_LEN` | `4294967295` (`2³² − 1`) | Largest UTF-8 plaintext (matches NIP-44 v2). |
| `EXTENDED_PREFIX_THRESHOLD` | `65536` | Plaintext length at which the 6-byte length prefix is used. |
| `MIN_RAW_LEN` | `1219` bytes | `1 + 1120 + 32 + 34 + 32` (header + smallest padded body + MAC). |
| `MIN_B64_LEN` | `1628` chars | Canonical padded Base64 length of `MIN_RAW_LEN`. |

Primitives:

- **X-Wing:** `draft-connolly-cfrg-xwing-kem-11` (ML-KEM-768 + X25519 + SHA3-256 combiner),
  checked by `kat/data/x-wing.json`.
- **HKDF-SHA256:** RFC 5869 with SHA-256 (`hkdf_extract`, `hkdf_expand`).
- **ChaCha20:** RFC 8439 with 32-byte key, 12-byte nonce, initial block counter `0`.
- **HMAC-SHA256:** RFC 2104 with SHA-256.
- **Base64:** canonical RFC 4648 §4 standard alphabet with `=` padding (wire spec §1.2).
- **Framing:** `enc(x_1, …, x_n) = u32be(len(x_1)) ‖ x_1 ‖ … ‖ u32be(len(x_n)) ‖ x_n`
  (wire spec §3).

## 2. Padding

Identical to NIP-44 v2 (`44.md`), including the extended length prefix:

```text
calc_padded_len(unpadded_len):
  if unpadded_len <= 32: return 32
  next_power = 1 << (floor(log2(unpadded_len - 1)) + 1)
  chunk = 32 if next_power <= 256 else next_power / 8
  return chunk * (floor((unpadded_len - 1) / chunk) + 1)
```

- **`pad(plaintext)`**: encode `plaintext` as UTF-8 (`unpadded`, length `L`). Require
  `MIN_PLAINTEXT_LEN ≤ L ≤ MAX_PLAINTEXT_LEN`.
  - If `L < 65536`: `prefix = u16be(L)` (2 bytes).
  - If `L ≥ 65536`: `prefix = 0x0000 ‖ u32be(L)` (6 bytes).
  - `suffix = zeros(calc_padded_len(L) - L)`.
  - Return `prefix ‖ unpadded ‖ suffix`.
- **`unpad(padded)`**: require `len(padded) ≥ 34`. Read `first_two = u16be(padded[0..2])`.
  - If `first_two == 0`: require `len(padded) ≥ 6`, read `L = u32be(padded[2..6])`, require
    `L ≥ 65536`, `prefix_len = 6`.
  - Else: `L = first_two`, `prefix_len = 2`.
  - Require `L ≥ 1`, `len(padded) == prefix_len + calc_padded_len(L)`, every byte of
    `padded[prefix_len + L ..]` is `0x00`, and `padded[prefix_len .. prefix_len + L]` is valid
    UTF-8. Return the decoded UTF-8 string.

## 3. AAD and key derivation

Given the recipient's 1,216-byte X-Wing public key `pk_R` and the message's 1,120-byte KEM
ciphertext `kem_ct`:

```text
aad_hash = SHA-256(enc("nip44-v3", [0x03], "x-wing", pk_R, kem_ct))    # 32 bytes
```

`aad_hash` binds the protocol label, version byte, KEM algorithm, recipient public key, and
KEM ciphertext. `pk_R` is not transmitted in the payload (the recipient already knows their
own public key); binding it prevents recipient-substitution attacks at zero byte cost.

No sender static key appears anywhere in `aad_hash`, the KDF, or the payload. Outer NIP-59
gift wraps (`kind: 1059`) therefore preserve full sender anonymity.

From the 32-byte X-Wing shared secret `ss` and the 32-byte per-message `nonce`:

```text
prk = HKDF-SHA256-Extract(salt = "nip44-v3", ikm = ss)                  # 32 bytes
okm = HKDF-SHA256-Expand(prk = prk, info = nonce ‖ aad_hash, L = 76)
chacha_key   = okm[0..32]
chacha_nonce = okm[32..44]
hmac_key     = okm[44..76]
```

## 4. Wire format

Raw payload bytes:

```text
raw = [0x03] ‖ kem_ct (1,120 B) ‖ nonce (32 B) ‖ ciphertext (padded_len B) ‖ mac (32 B)
```

Encoded payload: `b64(raw)` (canonical RFC 4648 §4 standard Base64 with `=` padding).

## 5. Encryption

Input: UTF-8 `plaintext`, recipient's 1,216-byte X-Wing public key `pk_R` (from their
verified key-state's `["kem", "x-wing", <b64 pk>]` tag).

1. Validate `len(pk_R) == 1216` and `MIN_PLAINTEXT_LEN ≤ len(utf8(plaintext)) ≤ MAX_PLAINTEXT_LEN`.
2. `(kem_ct, ss) = XWing.Encap(pk_R)` using fresh CSPRNG randomness (64-byte seed in
   deterministic test mode).
3. `nonce = CSPRNG(32)` (must be fresh per message; must not be derived from `plaintext`).
4. Compute `aad_hash`, `prk`, `(chacha_key, chacha_nonce, hmac_key)` per §3.
5. `padded = pad(plaintext)` per §2.
6. `ciphertext = ChaCha20(chacha_key, chacha_nonce, counter = 0, padded)`.
7. `mac = HMAC-SHA256(hmac_key, aad_hash ‖ nonce ‖ ciphertext)`.
8. Return `b64([0x03] ‖ kem_ct ‖ nonce ‖ ciphertext ‖ mac)`.

## 6. Decryption

Input: `payload` string, recipient's 32-byte X-Wing decapsulation seed `sk_R` (which derives
`pk_R` as well).

1. Reject if `payload` is empty, starts with `'#'` (NIP-44 reserved non-base64 prefix), or
   `len(payload) < MIN_B64_LEN`.
2. Decode `payload` with canonical RFC 4648 §4 Base64 (reject non-canonical encodings,
   whitespace, or non-zero trailing bits).
3. Reject if `len(raw) < MIN_RAW_LEN` or `raw[0] != 0x03`.
4. Split:
   - `kem_ct = raw[1 .. 1121]`
   - `nonce = raw[1121 .. 1153]`
   - `ciphertext = raw[1153 .. len(raw) - 32]`
   - `mac = raw[len(raw) - 32 .. len(raw)]`
5. `ss = XWing.Decap(sk_R, kem_ct)`.
6. Compute `aad_hash` (using `pk_R`), `prk`, `(chacha_key, chacha_nonce, hmac_key)` per §3.
7. `expected_mac = HMAC-SHA256(hmac_key, aad_hash ‖ nonce ‖ ciphertext)`.
8. Constant-time compare `expected_mac == mac`; reject on mismatch before decrypting.
9. `padded = ChaCha20(chacha_key, chacha_nonce, counter = 0, ciphertext)`.
10. Return `unpad(padded)` per §2.

### Multiple KEM keys (rotation)

A recipient who has rotated from `KEM_0` to `KEM_k` MAY try decryption with each key in
reverse order (`KEM_k … KEM_0`) until one succeeds. X-Wing decapsulation is ~50–100 µs and
omitting a key-index header leaks no rotation metadata.

## 7. Use with NIP-59 / NIP-17

- **Seal (`kind: 13`)**: encrypt the serialized unsigned rumor JSON to the recipient's `pk_R`
  using §5, place the Base64 payload in `seal.content`, and sign the seal as usual.
- **Gift wrap (`kind: 1059` / `21059`)**: encrypt the serialized seal JSON to the recipient's
  `pk_R` using §5, place the Base64 payload in `wrap.content`, and sign the wrap with a fresh
  one-time secp256k1 key. Because §5 uses no sender static key, the outer wrap reveals nothing
  about the sender.
- **Sender self-copy**: to retain a readable copy of a sent DM, wrap a second copy encrypted to
  the sender's own `pk_R` (the same pattern NIP-17 already uses).
- **Version dispatch**: because the first decoded byte is `0x02` for NIP-44 v2 and `0x03` for
  NIP-44 v3, clients can dispatch decryption by inspecting the version byte.

## 8. Sizes

- Fixed overhead: `1,185` raw bytes (`1,580` Base64 chars).
- 1-byte plaintext (`"a"`): `1,219` raw bytes (`1,628` Base64 chars).
- Typical 200-byte DM rumor: `1,443` raw bytes (`1,924` Base64 chars).
- Typical NIP-59 gift wrap containing a v3 seal: ~`3.5 KB` total event JSON.
