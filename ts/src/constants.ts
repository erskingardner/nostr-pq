// §0 Notation and constants.

/** Default key-state kind. Provisional: every API takes the kind from `Config`, never from here directly. */
export const DEFAULT_KIND_KEY_STATE = 10203;
export const VERSION_TAG = 'nostr-pq/v1';
/** FIPS 204 / FIPS 205 context string, and the HKDF salt (same 11 bytes). */
export const CTX = new TextEncoder().encode('nostr-pq-v1');
export const HKDF_SALT = CTX;
export const CHAIN_END = new Uint8Array(32);
export const MAX_ROOT_EPOCH = 16;
export const DEFAULT_CHAIN_LEN = 10;
export const MAX_CLASSICAL_EXP = 31622400;
export const MAX_HOT_KEYS = 512;
export const MAX_INT = 9007199254740991;
export const MIN_RELAY_EVENT_SIZE = 1048576;

/** secp256k1 field prime and group order. */
export const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/** §3 labels. */
export const LABEL = {
  pqSeed: 'nostr-pq-v1/pq-seed',
  derive: 'nostr-pq-v1/derive',
  nextRoot: 'nostr-pq-v1/next-root',
  pqId: 'nostr-pq-v1/pq-id',
  keyId: 'nostr-pq-v1/key-id',
  sig: 'nostr-pq-v1/sig',
} as const;

/**
 * Verifier configuration. `sunset` maps a classical alg id to a Unix time (entries for PQ algs
 * are ignored). `hotAlgs` lists the hot algorithms whose signatures this verifier checks (§2);
 * it must include `schnorr-secp256k1` and `ml-dsa-44`, and never affects key-state validity.
 */
export interface Config {
  kindKeyState: number;
  sunset: Record<string, number>;
  hotAlgs: string[];
}

export const defaultConfig = (): Config => ({
  kindKeyState: DEFAULT_KIND_KEY_STATE,
  sunset: {},
  hotAlgs: ['schnorr-secp256k1', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'],
});
