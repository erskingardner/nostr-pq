//! Standby root chain, `pq_id` and the identity check (wire §5).

use crate::alg::Alg;
use crate::code::Code;
use crate::consts::{CHAIN_END, label};
use crate::crypto::is_valid_xonly;
use crate::framing::h;

/// An `(alg, pk)` pair: a root, or a hot key without its status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PubKey {
    pub alg: Alg,
    pub pk: Vec<u8>,
}

/// True iff BIP-340 `lift_x` fails on `b` (§5.3). libsecp256k1's x-only parser is exactly
/// `lift_x`; `kat/` checks it against the arithmetic definition.
pub fn is_off_secp256k1(b: &[u8; 32]) -> bool {
    !is_valid_xonly(b)
}

/// `H("nostr-pq-v1/next-root", alg_j, pk_j, next_j)`: the commitment one step before `R_j`.
pub fn commit_step(r: &PubKey, next: &[u8; 32]) -> [u8; 32] {
    h(label::NEXT_ROOT, &[r.alg.id().as_bytes(), &r.pk, next])
}

/// `[next_0, …, next_N]` for the roots `R_0 … R_N` (§5.1).
pub fn chain_commitments(roots: &[PubKey]) -> Vec<[u8; 32]> {
    let n = roots.len() - 1;
    let mut next = vec![CHAIN_END; n + 1];
    for j in (0..n).rev() {
        next[j] = commit_step(&roots[j + 1], &next[j + 1]);
    }
    next
}

pub fn pq_id_candidate(nonce: u8, r0: &PubKey, next0: &[u8; 32]) -> [u8; 32] {
    h(label::PQ_ID, &[&[nonce], r0.alg.id().as_bytes(), &r0.pk, next0])
}

/// `pq_id` with the smallest off-curve nonce (§5.2); `None` if no nonce qualifies.
pub fn compute_pq_id(r0: &PubKey, next0: &[u8; 32]) -> Option<([u8; 32], u8)> {
    (0..=255u8).map(|n| (pq_id_candidate(n, r0, next0), n)).find(|(id, _)| is_off_secp256k1(id))
}

/// §5.4: hash the revealed roots `R_0 … R_e` and `next_e` back up to `pq_id`.
pub fn check_identity(pq_id: &[u8; 32], nonce: u8, roots: &[PubKey], next_root: &[u8; 32]) -> Result<(), Code> {
    let mut c = *next_root;
    for r in roots[1..].iter().rev() {
        c = commit_step(r, &c);
    }
    if pq_id_candidate(nonce, &roots[0], &c) != *pq_id {
        return Err(Code::PqIdMismatch);
    }
    if !is_off_secp256k1(pq_id) {
        return Err(Code::PqIdOnCurve);
    }
    if (0..nonce).any(|i| is_off_secp256k1(&pq_id_candidate(i, &roots[0], &c))) {
        return Err(Code::PqIdNonceNotMinimal);
    }
    Ok(())
}
